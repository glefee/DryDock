package auth_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"drydock/internal/auth"
	"drydock/internal/devidp"
)

const redirectURL = "http://127.0.0.1:8443/auth/callback"

// setup starts a development identity provider and an authenticator bound to it.
func setup(t *testing.T) *auth.Authenticator {
	t.Helper()
	var handler http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	t.Cleanup(srv.Close)

	provider, err := devidp.New(devidp.Config{Issuer: srv.URL, ClientID: "drydock", ClientSecret: "secret", RedirectURL: redirectURL})
	if err != nil {
		t.Fatal(err)
	}
	handler = provider.Handler()

	authenticator, err := auth.NewAuthenticator(t.Context(), auth.OIDCConfig{
		Issuer: srv.URL, ClientID: "drydock", ClientSecret: "secret", RedirectURL: redirectURL, GroupsClaim: "groups",
	})
	if err != nil {
		t.Fatal(err)
	}
	return authenticator
}

// approve plays the user's part.
func approve(ctx context.Context, t *testing.T, authURL, user string) (code, state string) {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	approval := *u
	approval.Path = "/approve"
	q := approval.Query()
	q.Set("user", user)
	approval.RawQuery = q.Encode()

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, approval.String(), http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("approval status = %d, want 302", resp.StatusCode)
	}
	back, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return back.Query().Get("code"), back.Query().Get("state")
}

func TestLoginRoundTrip(t *testing.T) {
	a := setup(t)
	ctx := t.Context()
	state, authURL := a.Begin("/inventory", false)
	code, callbackState := approve(ctx, t, authURL, "alice")

	claims, err := a.Complete(ctx, state, callbackState, code)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "alice" || claims.Email != "alice@drydock.test" || claims.Name != "Alice Martin" {
		t.Errorf("unexpected claims: %+v", claims)
	}
	if len(claims.Groups) != 1 || claims.Groups[0] != "drydock-admins" {
		t.Errorf("groups = %v", claims.Groups)
	}
	if state.ReturnTo != "/inventory" {
		t.Errorf("ReturnTo = %q", state.ReturnTo)
	}
}

func TestGroupsFollowTheUser(t *testing.T) {
	a := setup(t)
	ctx := t.Context()
	for user, group := range map[string]string{"oscar": "drydock-operators", "victor": "drydock-viewers", "nora": "accounting"} {
		state, authURL := a.Begin("/", false)
		code, callbackState := approve(ctx, t, authURL, user)
		claims, err := a.Complete(ctx, state, callbackState, code)
		if err != nil {
			t.Fatalf("%s: %v", user, err)
		}
		if claims.Subject != user || len(claims.Groups) != 1 || claims.Groups[0] != group {
			t.Errorf("%s: claims = %+v, want group %s", user, claims, group)
		}
	}
}

func TestLoginRejections(t *testing.T) {
	a := setup(t)
	ctx := t.Context()

	t.Run("state from another login", func(t *testing.T) {
		state, authURL := a.Begin("/", false)
		code, _ := approve(ctx, t, authURL, "alice")
		if _, err := a.Complete(ctx, state, "forged-state", code); !errors.Is(err, auth.ErrLoginRejected) {
			t.Errorf("error = %v, want ErrLoginRejected", err)
		}
	})

	t.Run("no login in progress", func(t *testing.T) {
		if _, err := a.Complete(ctx, auth.LoginState{}, "", "code"); !errors.Is(err, auth.ErrLoginRejected) {
			t.Errorf("error = %v, want ErrLoginRejected", err)
		}
	})

	t.Run("code replayed", func(t *testing.T) {
		state, authURL := a.Begin("/", false)
		code, callbackState := approve(ctx, t, authURL, "alice")
		if _, err := a.Complete(ctx, state, callbackState, code); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Complete(ctx, state, callbackState, code); !errors.Is(err, auth.ErrLoginRejected) {
			t.Errorf("replay error = %v, want ErrLoginRejected", err)
		}
	})

	t.Run("code stolen without its verifier", func(t *testing.T) {
		state, authURL := a.Begin("/", false)
		code, callbackState := approve(ctx, t, authURL, "alice")
		state.Verifier = "attacker-does-not-know-the-verifier-of-the-victim"
		if _, err := a.Complete(ctx, state, callbackState, code); !errors.Is(err, auth.ErrLoginRejected) {
			t.Errorf("error = %v, want ErrLoginRejected", err)
		}
	})

	t.Run("token minted for another login", func(t *testing.T) {
		state, authURL := a.Begin("/", false)
		code, callbackState := approve(ctx, t, authURL, "alice")
		state.Nonce = "another-nonce"
		if _, err := a.Complete(ctx, state, callbackState, code); !errors.Is(err, auth.ErrLoginRejected) {
			t.Errorf("error = %v, want ErrLoginRejected", err)
		}
	})

	t.Run("empty code", func(t *testing.T) {
		state, _ := a.Begin("/", false)
		if _, err := a.Complete(ctx, state, state.State, ""); !errors.Is(err, auth.ErrLoginRejected) {
			t.Errorf("error = %v, want ErrLoginRejected", err)
		}
	})
}

func TestEachLoginIsUnique(t *testing.T) {
	a := setup(t)
	first, _ := a.Begin("/", false)
	second, _ := a.Begin("/", false)
	if first.State == second.State || first.Nonce == second.Nonce || first.Verifier == second.Verifier {
		t.Error("two logins share a secret")
	}
}

func TestFreshLoginAsksTheProviderAgain(t *testing.T) {
	a := setup(t)
	ctx := t.Context()
	state, authURL := a.Begin("/", true)
	if u, err := url.Parse(authURL); err != nil || u.Query().Get("max_age") != "0" || !state.Fresh {
		t.Fatalf("authorisation URL = %q, state = %+v", authURL, state)
	}
	code, callbackState := approve(ctx, t, authURL, "alice")
	claims, err := a.Complete(ctx, state, callbackState, code)
	if err != nil || !auth.Recent(claims.AuthTime, time.Now()) {
		t.Fatalf("claims = %+v, %v", claims, err)
	}
	_, plain := a.Begin("/", false)
	if u, _ := url.Parse(plain); u.Query().Has("max_age") {
		t.Error("an ordinary login asked for a new authentication")
	}
}

func TestRecent(t *testing.T) {
	now := time.Now()
	for at, want := range map[time.Time]bool{
		now.Add(-time.Minute):      true,
		now.Add(-16 * time.Minute): false,
		now.Add(10 * time.Minute):  false,
		{}:                         false,
	} {
		if got := auth.Recent(at, now); got != want {
			t.Errorf("Recent(%v) = %v, want %v", at.Sub(now), got, want)
		}
	}
}
