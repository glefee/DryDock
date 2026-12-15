package server

import (
	"encoding/base32"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"drydock/internal/api"
	"drydock/internal/auth"
	"drydock/internal/secretbox"
	"drydock/internal/store"
	"drydock/internal/storetest"
)

// localApp is a server without identity provider, on a real database.
type localApp struct {
	t       *testing.T
	db      *store.Store
	handler http.Handler
	// enrolledCode is the code the last enrollment used.
	enrolledCode string
}

func newLocalApp(t *testing.T) *localApp {
	t.Helper()
	db := storetest.Open(t)
	secrets, err := secretbox.New("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("https://drydock.example.org")
	return &localApp{t: t, db: db, handler: Handler(Options{Version: "test", DB: db, UI: testUI, Docs: testDocs, PublicURL: u, Secrets: secrets})}
}

func (a *localApp) send(cookies []*http.Cookie, method, target string, body any) *httptest.ResponseRecorder {
	a.t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequestWithContext(a.t.Context(), method, target, strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	a.handler.ServeHTTP(rec, req)
	return rec
}

func cookie(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if strings.HasSuffix(c.Name, name) && c.Value != "" {
			return c
		}
	}
	return nil
}

// enroll follows a link and returns the second-factor secret it set.
func (a *localApp) enroll(link, password string) []byte {
	a.t.Helper()
	token := link[strings.Index(link, "#")+1:]
	rec := a.send(nil, http.MethodPost, "/auth/enroll/start", map[string]string{"token": token})
	if rec.Code != http.StatusOK {
		a.t.Fatalf("enroll start: %d %s", rec.Code, rec.Body)
	}
	var e enrollment
	_ = json.Unmarshal(rec.Body.Bytes(), &e)
	if !strings.HasPrefix(e.QR, "<svg") || !strings.HasPrefix(e.URI, "otpauth://totp/Drydock:") {
		a.t.Errorf("enrollment = %+v", e)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(e.Secret)
	if err != nil {
		a.t.Fatal(err)
	}
	a.enrolledCode = auth.TOTPCode(secret, time.Now())
	finish := map[string]string{"token": token, "password": password, "code": a.enrolledCode}
	if rec := a.send(nil, http.MethodPost, "/auth/enroll/finish", finish); rec.Code != http.StatusNoContent {
		a.t.Fatalf("enroll finish: %d %s", rec.Code, rec.Body)
	}
	return secret
}

// signIn runs both steps with the code of the next time step, the current
// one being spent by the enrollment.
func (a *localApp) signIn(username, password string, secret []byte, at time.Time) *http.Cookie {
	a.t.Helper()
	rec := a.send(nil, http.MethodPost, "/auth/password", map[string]string{"username": username, "password": password})
	challenge := cookie(rec, "drydock_challenge")
	if rec.Code != http.StatusOK || challenge == nil {
		a.t.Fatalf("password: %d %s", rec.Code, rec.Body)
	}
	rec = a.send([]*http.Cookie{challenge}, http.MethodPost, "/auth/second-factor", map[string]string{"code": auth.TOTPCode(secret, at), "return": "/settings"})
	session := cookie(rec, "drydock_session")
	if rec.Code != http.StatusOK || session == nil {
		a.t.Fatalf("second factor: %d %s", rec.Code, rec.Body)
	}
	return session
}

func TestLocalAccountsFromRecoveryToFourEyes(t *testing.T) {
	a := newLocalApp(t)
	ctx := t.Context()
	const password = "correct horse battery staple"

	if rec := a.send(nil, http.MethodGet, "/auth/methods", nil); !strings.Contains(rec.Body.String(), `"local":false`) || !strings.Contains(rec.Body.String(), `"oidc":false`) {
		t.Errorf("methods before recovery: %s", rec.Body)
	}
	link, err := a.db.RecoverAdministrator(ctx, "alice", "Alice Martin", store.AuditEvent{Actor: "test", Action: "authentication.recover", Outcome: store.OutcomeSuccess})
	if err != nil {
		t.Fatal(err)
	}
	token := "x#" + link

	weak := a.send(nil, http.MethodPost, "/auth/enroll/start", map[string]string{"token": link})
	if weak.Code != http.StatusOK {
		t.Fatalf("start: %d", weak.Code)
	}
	if rec := a.send(nil, http.MethodPost, "/auth/enroll/finish", map[string]string{"token": link, "password": "martin-alice-2026", "code": "000000"}); !strings.Contains(rec.Body.String(), "password_personal") {
		t.Errorf("personal password: %d %s", rec.Code, rec.Body)
	}
	aliceSecret := a.enroll(token, password)
	if rec := a.send(nil, http.MethodPost, "/auth/enroll/start", map[string]string{"token": link}); rec.Code != http.StatusNotFound {
		t.Errorf("link used twice: %d", rec.Code)
	}

	// A wrong password and an unknown user get the same answer.
	wrong := a.send(nil, http.MethodPost, "/auth/password", map[string]string{"username": "alice", "password": "not the password at all"})
	unknown := a.send(nil, http.MethodPost, "/auth/password", map[string]string{"username": "nobody", "password": password})
	if wrong.Code != http.StatusUnauthorized || wrong.Body.String() != unknown.Body.String() {
		t.Errorf("wrong password %d %s, unknown user %d %s", wrong.Code, wrong.Body, unknown.Code, unknown.Body)
	}

	// The code the enrollment used is spent.
	rec := a.send(nil, http.MethodPost, "/auth/password", map[string]string{"username": "Alice", "password": password})
	replay := a.send([]*http.Cookie{cookie(rec, "drydock_challenge")}, http.MethodPost, "/auth/second-factor", map[string]string{"code": a.enrolledCode})
	if replay.Code != http.StatusUnauthorized {
		t.Errorf("replayed code: %d", replay.Code)
	}
	alice := a.signIn("alice", password, aliceSecret, time.Now().Add(30*time.Second))

	// Alone, Alice creates Bob at once and receives his link.
	rec = a.send([]*http.Cookie{alice}, http.MethodPost, "/api/v1/authentication/local-users", map[string]string{"username": "bob", "name": "Bob", "role": "admin"})
	var created api.AuthChangeResult
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if rec.Code != http.StatusOK || created.Link == nil || !strings.HasPrefix(*created.Link, "https://drydock.example.org/enroll#") {
		t.Fatalf("create bob: %d %s", rec.Code, rec.Body)
	}
	bobSecret := a.enroll(*created.Link, password+" for bob")
	bob := a.signIn("bob", password+" for bob", bobSecret, time.Now().Add(30*time.Second))

	// Two administrators: a change waits for the other one.
	var view api.Authentication
	_ = json.Unmarshal(a.send([]*http.Cookie{alice}, http.MethodGet, "/api/v1/authentication", nil).Body.Bytes(), &view)
	if !view.FourEyes || view.Administrators != 2 || len(view.Users) != 2 {
		t.Fatalf("authentication = %+v", view)
	}
	rec = a.send([]*http.Cookie{alice}, http.MethodPost, "/api/v1/authentication/local-users/"+created.Change.TargetId.String()+"/reset", nil)
	var pending api.AuthChangeResult
	_ = json.Unmarshal(rec.Body.Bytes(), &pending)
	if rec.Code != http.StatusAccepted || pending.Link != nil {
		t.Fatalf("reset with two administrators: %d %s", rec.Code, rec.Body)
	}
	approve := "/api/v1/authentication/changes/" + pending.Change.Id.String() + "/approve"
	if rec := a.send([]*http.Cookie{alice}, http.MethodPost, approve, nil); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "own_change") {
		t.Errorf("approved by its author: %d %s", rec.Code, rec.Body)
	}
	rec = a.send([]*http.Cookie{bob}, http.MethodPost, approve, nil)
	var approved api.AuthChangeResult
	_ = json.Unmarshal(rec.Body.Bytes(), &approved)
	if rec.Code != http.StatusOK || approved.Link == nil {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	// The reset ended Bob's own session.
	if rec := a.send([]*http.Cookie{bob}, http.MethodGet, "/api/v1/authentication", nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("session after reset: %d", rec.Code)
	}
}

func TestLocalSignInIsClosedWhileLocalAccountsAreOff(t *testing.T) {
	a := newLocalApp(t)
	if rec := a.send(nil, http.MethodPost, "/auth/password", map[string]string{"username": "alice", "password": "whatever it may be"}); rec.Code != http.StatusNotFound {
		t.Errorf("password while off: %d", rec.Code)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/auth/password", strings.NewReader(`{}`))
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	a.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("cross-site password: %d", rec.Code)
	}
	login := a.send(nil, http.MethodGet, "/auth/login?return=/inventory&fresh=1", nil)
	if login.Code != http.StatusFound || login.Header().Get("Location") != "/login?fresh=1&return=%2Finventory" {
		t.Errorf("login without provider: %d %s", login.Code, login.Header().Get("Location"))
	}
}
