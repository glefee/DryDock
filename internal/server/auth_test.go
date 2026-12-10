package server

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"drydock/internal/api"
	"drydock/internal/auth"
	"drydock/internal/store"
)

const secureURL = "https://drydock.example.org"

func TestProtectedOperationsNeedAuthentication(t *testing.T) {
	a := newApp(t, secureURL)
	for _, target := range []string{"/api/v1/info", "/api/v1/session", "/api/v1/tokens", "/api/v1/audit", "/api/v1/audit/verification"} {
		rec := a.get(nil, target)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: status = %d, want 401", target, rec.Code)
		}
		if got := decode[api.Error](t, rec); got.Code != "unauthenticated" {
			t.Errorf("%s: code = %q, want unauthenticated", target, got.Code)
		}
	}
	for _, target := range []string{"/healthz", "/readyz"} {
		if rec := a.get(nil, target); rec.Code != http.StatusOK {
			t.Errorf("%s: status = %d, want 200 without authentication", target, rec.Code)
		}
	}
}

func TestLoginOpensASession(t *testing.T) {
	a := newApp(t, secureURL)
	session := a.login("alice")

	rec := a.get(session, "/api/v1/session")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	got := decode[api.Session](t, rec)
	if got.Email != "alice@drydock.test" || got.Role != api.Admin || got.Via != api.SessionViaSession {
		t.Errorf("unexpected session: %+v", got)
	}

	events := a.db.events("session.login")
	if len(events) != 1 || events[0].Outcome != store.OutcomeSuccess || events[0].Detail["role"] != "admin" {
		t.Errorf("unexpected audit events: %+v", events)
	}
}

func TestSessionCookieIsHardened(t *testing.T) {
	session := newApp(t, secureURL).login("alice")
	if session.Name != "__Host-drydock_session" {
		t.Errorf("cookie name = %q, want the __Host- prefix over HTTPS", session.Name)
	}
	if !session.HttpOnly || !session.Secure || session.SameSite != http.SameSiteStrictMode || session.Path != "/" || session.Domain != "" {
		t.Errorf("cookie is not hardened: %+v", session)
	}

	local := newApp(t, "http://127.0.0.1:8443").login("alice")
	if local.Name != "drydock_session" || local.Secure {
		t.Errorf("loopback cookie = %q secure=%v", local.Name, local.Secure)
	}
	if !local.HttpOnly || local.SameSite != http.SameSiteStrictMode {
		t.Errorf("loopback cookie lost its other protections: %+v", local)
	}
}

func TestLoginKeepsItsStateInAShortLivedCookie(t *testing.T) {
	a := newApp(t, secureURL)
	rec := a.do(newRequest(t, http.MethodGet, "/auth/login?return=/inventory"))
	if got := rec.Header().Get("Location"); !strings.HasPrefix(got, "https://idp.test/authorize") {
		t.Errorf("Location = %q, want the identity provider", got)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("got %d cookies, want 1", len(cookies))
	}
	c := cookies[0]
	if c.Name != "__Host-drydock_login" || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.MaxAge != 600 {
		t.Errorf("unexpected login cookie: %+v", c)
	}
}

func TestCallbackSendsTheBrowserOnWithoutARedirect(t *testing.T) {
	a := newApp(t, secureURL)
	start := a.do(newRequest(t, http.MethodGet, "/auth/login?return=/inventory"))
	callback := newRequest(t, http.MethodGet, "/auth/callback?state=state-1&code=alice")
	callback.AddCookie(start.Result().Cookies()[0])
	rec := a.do(callback)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: a redirect would drop the SameSite=Strict cookie", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `content="0;url=/inventory"`) {
		t.Errorf("body = %q, want a refresh to /inventory", rec.Body.String())
	}
}

func TestCallbackRefusesAForgedOrMissingState(t *testing.T) {
	a := newApp(t, secureURL)
	start := a.do(newRequest(t, http.MethodGet, "/auth/login"))

	tests := map[string]*http.Request{
		"no login cookie": newRequest(t, http.MethodGet, "/auth/callback?state=state-1&code=alice"),
		"forged state": func() *http.Request {
			r := newRequest(t, http.MethodGet, "/auth/callback?state=forged&code=alice")
			r.AddCookie(start.Result().Cookies()[0])
			return r
		}(),
		"garbage cookie": func() *http.Request {
			r := newRequest(t, http.MethodGet, "/auth/callback?state=state-1&code=alice")
			r.AddCookie(&http.Cookie{Name: "__Host-drydock_login", Value: "%%%not-base64"}) //nolint:gosec // a request cookie carries no attribute
			return r
		}(),
	}
	for name, req := range tests {
		rec := a.do(req)
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/?login=failed" {
			t.Errorf("%s: status = %d, location = %q; want a redirect to /?login=failed", name, rec.Code, rec.Header().Get("Location"))
		}
		for _, c := range rec.Result().Cookies() {
			if strings.HasSuffix(c.Name, "drydock_session") && c.Value != "" {
				t.Errorf("%s: a session was opened", name)
			}
		}
	}
	if events := a.db.events("session.login"); len(events) != len(tests) {
		t.Errorf("got %d audit events, want one per refused login", len(events))
	}
}

func TestLoginIsRefusedWithoutARole(t *testing.T) {
	a := newApp(t, secureURL)
	start := a.do(newRequest(t, http.MethodGet, "/auth/login"))
	callback := newRequest(t, http.MethodGet, "/auth/callback?state=state-1&code=nora")
	callback.AddCookie(start.Result().Cookies()[0])
	rec := a.do(callback)

	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/?login=denied" {
		t.Fatalf("status = %d, location = %q", rec.Code, rec.Header().Get("Location"))
	}
	events := a.db.events("session.login")
	if len(events) != 1 || events[0].Outcome != store.OutcomeDenied || events[0].Actor != "nora@drydock.test" {
		t.Errorf("unexpected audit events: %+v", events)
	}
}

func TestReturnAddressStaysOnTheSite(t *testing.T) {
	tests := map[string]string{
		"/inventory":            "/inventory",
		"/a?b=c":                "/a?b=c",
		"":                      "/",
		"//evil.example":        "/",
		"/\\evil.example":       "/",
		"https://evil.example/": "/",
		"javascript:alert(1)":   "/",
		"evil.example":          "/",
	}
	for target, want := range tests {
		if got := localPath(target); got != want {
			t.Errorf("localPath(%q) = %q, want %q", target, got, want)
		}
	}
}

func TestRolesAreEnforced(t *testing.T) {
	a := newApp(t, secureURL)
	tests := []struct {
		user, target string
		want         int
	}{
		{"victor", "/api/v1/info", http.StatusOK},
		{"victor", "/api/v1/audit", http.StatusForbidden},
		{"victor", "/api/v1/audit/verification", http.StatusForbidden},
		{"oscar", "/api/v1/audit", http.StatusOK},
		{"oscar", "/api/v1/audit/verification", http.StatusForbidden},
		{"alice", "/api/v1/audit", http.StatusOK},
		{"alice", "/api/v1/audit/verification", http.StatusOK},
	}
	for _, tt := range tests {
		rec := a.get(a.login(tt.user), tt.target)
		if rec.Code != tt.want {
			t.Errorf("%s on %s: status = %d, want %d", tt.user, tt.target, rec.Code, tt.want)
		}
	}

	denied := a.db.events("access.denied")
	if len(denied) != 3 {
		t.Fatalf("got %d access.denied events, want 3", len(denied))
	}
	if denied[0].Actor != "victor@drydock.test" || denied[0].Target != "ListAudit" || denied[0].Outcome != store.OutcomeDenied {
		t.Errorf("unexpected event: %+v", denied[0])
	}
}

func TestUnknownOperationIsRefused(t *testing.T) {
	a := &authn{audit: func(context.Context, store.AuditEvent) {}, logger: slog.New(slog.DiscardHandler)}
	called := false
	next := func(context.Context, http.ResponseWriter, *http.Request, any) (any, error) {
		called = true
		return nil, nil
	}
	admin := auth.Principal{Role: auth.RoleAdmin}
	ctx := context.WithValue(t.Context(), principalKey, admin)
	rec := httptest.NewRecorder()

	if _, err := a.authorize(next, "OperationAddedWithoutARule")(ctx, rec, newRequest(t, http.MethodGet, "/"), nil); err != nil {
		t.Fatal(err)
	}
	if called || rec.Code != http.StatusForbidden {
		t.Errorf("called = %v, status = %d; want the operation refused even for an administrator", called, rec.Code)
	}
}

func TestEveryOperationHasAnAccessRule(t *testing.T) {
	for name, policy := range api.OperationPolicies {
		if policy.Public {
			continue
		}
		if _, err := auth.ParseRole(policy.Role); err != nil {
			t.Errorf("operation %s: %v", name, err)
		}
	}
	public := 0
	for _, policy := range api.OperationPolicies {
		if policy.Public {
			public++
		}
	}
	if public != 2 {
		t.Errorf("%d public operations, want only the two health probes", public)
	}
}

func createToken(t *testing.T, a *app, session *http.Cookie, body string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/tokens", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	for name, value := range headers {
		if value == "" {
			req.Header.Del(name)
		} else {
			req.Header.Set(name, value)
		}
	}
	if session != nil {
		req.AddCookie(session)
	}
	return a.do(req)
}

func TestTokenLifecycle(t *testing.T) {
	a := newApp(t, secureURL)
	session := a.login("oscar")

	rec := createToken(t, a, session, `{"name":"ci","role":"viewer","expiresInDays":30}`, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status = %d, body = %s", rec.Code, rec.Body.String())
	}
	created := decode[api.CreatedToken](t, rec)
	if !strings.HasPrefix(created.Secret, store.TokenPrefix) || created.Role != api.Viewer {
		t.Errorf("unexpected token: %+v", created)
	}

	bearer := func(target string) *httptest.ResponseRecorder {
		req := newRequest(t, http.MethodGet, target)
		req.Header.Set("Authorization", "Bearer "+created.Secret)
		return a.do(req)
	}
	who := bearer("/api/v1/session")
	if who.Code != http.StatusOK {
		t.Fatalf("token status = %d, want 200", who.Code)
	}
	if got := decode[api.Session](t, who); got.Role != api.Viewer || got.Via != api.SessionViaToken {
		t.Errorf("the token acts as %+v, want a viewer token", got)
	}
	if rec := bearer("/api/v1/audit"); rec.Code != http.StatusForbidden {
		t.Errorf("a viewer token read the audit log: status = %d", rec.Code)
	}

	list := decode[[]api.Token](t, a.get(session, "/api/v1/tokens"))
	if len(list) != 1 || list[0].Name != "ci" {
		t.Errorf("unexpected token list: %+v", list)
	}
	if bytes.Contains(a.get(session, "/api/v1/tokens").Body.Bytes(), []byte(created.Secret)) {
		t.Error("the token list exposes a secret")
	}

	revoke := newRequest(t, http.MethodDelete, "/api/v1/tokens/"+created.Id.String())
	revoke.Header.Set("Sec-Fetch-Site", "same-origin")
	revoke.AddCookie(session)
	if rec := a.do(revoke); rec.Code != http.StatusNoContent {
		t.Fatalf("revoke status = %d, want 204", rec.Code)
	}
	if rec := bearer("/api/v1/session"); rec.Code != http.StatusUnauthorized {
		t.Errorf("a revoked token still works: status = %d", rec.Code)
	}

	if len(a.db.events("token.create")) != 1 || len(a.db.events("token.revoke")) != 1 {
		t.Error("token creation and revocation must each be audited")
	}
	for _, e := range a.db.audit {
		for _, v := range e.Detail {
			if strings.Contains(v, created.Secret) {
				t.Error("the audit log holds a token secret")
			}
		}
	}
}

func TestTokenCannotExceedItsCreator(t *testing.T) {
	a := newApp(t, secureURL)
	rec := createToken(t, a, a.login("oscar"), `{"name":"escalate","role":"admin","expiresInDays":1}`, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if events := a.db.events("token.create"); len(events) != 1 || events[0].Outcome != store.OutcomeDenied {
		t.Errorf("unexpected audit events: %+v", events)
	}
}

func TestTokenCannotCreateTokens(t *testing.T) {
	a := newApp(t, secureURL)
	created := decode[api.CreatedToken](t, createToken(t, a, a.login("alice"), `{"name":"seed","role":"admin","expiresInDays":1}`, nil))

	rec := createToken(t, a, nil, `{"name":"spawn","role":"admin","expiresInDays":1}`, map[string]string{"Authorization": "Bearer " + created.Secret})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if got := decode[api.Error](t, rec); got.Code != "session_required" {
		t.Errorf("code = %q, want session_required", got.Code)
	}
}

func TestTokenRequestIsValidated(t *testing.T) {
	a := newApp(t, secureURL)
	session := a.login("alice")
	for _, body := range []string{
		`{"name":"","role":"viewer","expiresInDays":1}`,
		`{"name":"   ","role":"viewer","expiresInDays":1}`,
		`{"name":"` + strings.Repeat("x", 81) + `","role":"viewer","expiresInDays":1}`,
		`{"name":"x","role":"root","expiresInDays":1}`,
		`{"name":"x","role":"viewer","expiresInDays":0}`,
		`{"name":"x","role":"viewer","expiresInDays":366}`,
		`{"name":"x","role":"viewer"}`,
		`not json`,
	} {
		if rec := createToken(t, a, session, body, nil); rec.Code != http.StatusBadRequest {
			t.Errorf("%.60s: status = %d, want 400", body, rec.Code)
		}
	}
}

func TestTokenOfAnotherUserCannotBeRevoked(t *testing.T) {
	a := newApp(t, secureURL)
	created := decode[api.CreatedToken](t, createToken(t, a, a.login("oscar"), `{"name":"mine","role":"viewer","expiresInDays":1}`, nil))

	revoke := newRequest(t, http.MethodDelete, "/api/v1/tokens/"+created.Id.String())
	revoke.Header.Set("Sec-Fetch-Site", "same-origin")
	revoke.AddCookie(a.login("alice"))
	if rec := a.do(revoke); rec.Code != http.StatusNotFound {
		t.Errorf("an administrator revoked someone else's token through this endpoint: status = %d", rec.Code)
	}
}

func TestCrossSiteRequestsAreRefused(t *testing.T) {
	a := newApp(t, secureURL)
	session := a.login("alice")
	body := `{"name":"x","role":"viewer","expiresInDays":1}`
	tests := map[string]map[string]string{
		"cross-site fetch":     {"Sec-Fetch-Site": "cross-site"},
		"same-site subdomain":  {"Sec-Fetch-Site": "same-site"},
		"foreign origin":       {"Sec-Fetch-Site": "", "Origin": "https://evil.example"},
		"no provenance at all": {"Sec-Fetch-Site": ""},
		"origin of other port": {"Sec-Fetch-Site": "", "Origin": "https://drydock.example.org:8443"},
	}
	for name, headers := range tests {
		rec := createToken(t, a, session, body, headers)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s: status = %d, want 403", name, rec.Code)
		}
	}
	if rec := createToken(t, a, session, body, map[string]string{"Sec-Fetch-Site": "", "Origin": secureURL}); rec.Code != http.StatusCreated {
		t.Errorf("same origin by Origin header: status = %d, want 201", rec.Code)
	}
	if len(a.db.tokens) != 1 {
		t.Errorf("%d tokens were created, want only the legitimate one", len(a.db.tokens))
	}
}

func TestLogout(t *testing.T) {
	a := newApp(t, secureURL)
	session := a.login("alice")

	crossSite := newRequest(t, http.MethodPost, "/auth/logout")
	crossSite.Header.Set("Sec-Fetch-Site", "cross-site")
	crossSite.AddCookie(session)
	if rec := a.do(crossSite); rec.Code != http.StatusForbidden {
		t.Errorf("cross-site logout: status = %d, want 403", rec.Code)
	}
	if rec := a.get(session, "/api/v1/session"); rec.Code != http.StatusOK {
		t.Fatal("a cross-site request ended the session")
	}

	logout := newRequest(t, http.MethodPost, "/auth/logout")
	logout.Header.Set("Sec-Fetch-Site", "same-origin")
	logout.AddCookie(session)
	rec := a.do(logout)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	if rec := a.get(session, "/api/v1/session"); rec.Code != http.StatusUnauthorized {
		t.Errorf("the session survived the logout: status = %d", rec.Code)
	}
	if len(a.db.events("session.logout")) != 1 {
		t.Error("the logout was not audited")
	}
	if rec := a.do(newRequest(t, http.MethodGet, "/auth/logout")); rec.Code == http.StatusNoContent {
		t.Error("logout must not be reachable by a link")
	}
}

func TestInvalidCredentialsAreNotAuthenticated(t *testing.T) {
	a := newApp(t, secureURL)
	session := a.login("alice")
	tests := map[string]func(*http.Request){
		"unknown session": func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: session.Name, Value: "dds_unknown"}) //nolint:gosec // a request cookie carries no attribute
		},
		"unknown token":                func(r *http.Request) { r.Header.Set("Authorization", "Bearer ddk_unknown") },
		"session secret sent as token": func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+session.Value) },
		"basic authentication":         func(r *http.Request) { r.Header.Set("Authorization", "Basic YWxpY2U6eA==") },
		"bad token with a good cookie": func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer ddk_unknown")
			r.AddCookie(session)
		},
	}
	for name, prepare := range tests {
		req := newRequest(t, http.MethodGet, "/api/v1/session")
		prepare(req)
		if rec := a.do(req); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: status = %d, want 401", name, rec.Code)
		}
	}
}

func TestAuditLogPagination(t *testing.T) {
	a := newApp(t, secureURL)
	admin := a.login("alice")
	for range 4 {
		a.login("victor")
	}
	page := decode[[]api.AuditEntry](t, a.get(admin, "/api/v1/audit?limit=2"))
	if len(page) != 2 || page[0].Seq != 5 || page[1].Seq != 4 {
		t.Fatalf("first page = %+v", page)
	}
	next := decode[[]api.AuditEntry](t, a.get(admin, "/api/v1/audit?limit=2&before=4"))
	if len(next) != 2 || next[0].Seq != 3 {
		t.Errorf("second page = %+v", next)
	}
	for _, bad := range []string{"limit=0", "limit=201", "limit=x", "before=-1"} {
		if rec := a.get(admin, "/api/v1/audit?"+bad); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", bad, rec.Code)
		}
	}
}

func userID(t *testing.T, a *app, session *http.Cookie, email string) string {
	t.Helper()
	for _, u := range decode[[]api.User](t, a.get(session, "/api/v1/users")) {
		if u.Email == email {
			return u.Id.String()
		}
	}
	t.Fatalf("user %s not found", email)
	return ""
}

func adminDelete(t *testing.T, a *app, session *http.Cookie, target string) *httptest.ResponseRecorder {
	t.Helper()
	req := newRequest(t, http.MethodDelete, target)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.AddCookie(session)
	return a.do(req)
}

func TestRevokingAccessTakesEffectImmediately(t *testing.T) {
	a := newApp(t, secureURL)
	admin := a.login("alice")
	oscar := a.login("oscar")
	token := decode[api.CreatedToken](t, createToken(t, a, oscar, `{"name":"ci","role":"viewer","expiresInDays":1}`, nil))

	users := decode[[]api.User](t, a.get(admin, "/api/v1/users"))
	if len(users) != 2 {
		t.Fatalf("got %d users, want 2", len(users))
	}
	id := userID(t, a, admin, "oscar@drydock.test")

	if rec := adminDelete(t, a, admin, "/api/v1/users/"+id+"/access"); rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	if rec := a.get(oscar, "/api/v1/session"); rec.Code != http.StatusUnauthorized {
		t.Errorf("the session survived: status = %d", rec.Code)
	}
	bearer := newRequest(t, http.MethodGet, "/api/v1/session")
	bearer.Header.Set("Authorization", "Bearer "+token.Secret)
	if rec := a.do(bearer); rec.Code != http.StatusUnauthorized {
		t.Errorf("the token survived: status = %d", rec.Code)
	}
	if events := a.db.events("user.revoke"); len(events) != 1 || events[0].Target != "oscar@drydock.test" {
		t.Errorf("unexpected audit events: %+v", events)
	}
	// Not blocked: signing in again works.
	if rec := a.get(a.login("oscar"), "/api/v1/session"); rec.Code != http.StatusOK {
		t.Errorf("a revoked, unblocked user could not sign in again: status = %d", rec.Code)
	}
}

func TestBlockedUserCannotSignIn(t *testing.T) {
	a := newApp(t, secureURL)
	admin := a.login("alice")
	a.login("victor")
	id := userID(t, a, admin, "victor@drydock.test")

	if rec := adminDelete(t, a, admin, "/api/v1/users/"+id+"/access?block=true"); rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	start := a.do(newRequest(t, http.MethodGet, "/auth/login"))
	callback := newRequest(t, http.MethodGet, "/auth/callback?state=state-1&code=victor")
	callback.AddCookie(start.Result().Cookies()[0])
	rec := a.do(callback)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/?login=denied" {
		t.Fatalf("blocked login: status = %d, location = %q", rec.Code, rec.Header().Get("Location"))
	}

	if rec := adminDelete(t, a, admin, "/api/v1/users/"+id+"/block"); rec.Code != http.StatusNoContent {
		t.Fatalf("unblock status = %d, want 204", rec.Code)
	}
	if rec := a.get(a.login("victor"), "/api/v1/session"); rec.Code != http.StatusOK {
		t.Errorf("an unblocked user could not sign in: status = %d", rec.Code)
	}
	if len(a.db.events("user.block")) != 1 || len(a.db.events("user.unblock")) != 1 {
		t.Error("blocking and unblocking must each be audited")
	}
}

func TestAdministratorCannotBlockThemselves(t *testing.T) {
	a := newApp(t, secureURL)
	admin := a.login("alice")
	id := userID(t, a, admin, "alice@drydock.test")
	rec := adminDelete(t, a, admin, "/api/v1/users/"+id+"/access?block=true")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	if got := decode[api.Error](t, rec); got.Code != "cannot_block_self" {
		t.Errorf("code = %q", got.Code)
	}
	if rec := a.get(admin, "/api/v1/session"); rec.Code != http.StatusOK {
		t.Error("the administrator lost their session")
	}
}

func TestUserAdministrationIsForAdministrators(t *testing.T) {
	a := newApp(t, secureURL)
	admin := a.login("alice")
	id := userID(t, a, admin, "alice@drydock.test")
	for _, user := range []string{"victor", "oscar"} {
		session := a.login(user)
		if rec := a.get(session, "/api/v1/users"); rec.Code != http.StatusForbidden {
			t.Errorf("%s listed users: status = %d", user, rec.Code)
		}
		if rec := adminDelete(t, a, session, "/api/v1/users/"+id+"/access"); rec.Code != http.StatusForbidden {
			t.Errorf("%s revoked an administrator: status = %d", user, rec.Code)
		}
	}
	if rec := a.get(admin, "/api/v1/session"); rec.Code != http.StatusOK {
		t.Error("the administrator lost their session")
	}
	unknown := "/api/v1/users/7b0c2f0e-52f1-4f0a-9d0f-6d1f3a2b4c5d/access"
	if rec := adminDelete(t, a, admin, unknown); rec.Code != http.StatusNotFound {
		t.Errorf("unknown user: status = %d, want 404", rec.Code)
	}
}

func TestNoActionWithoutItsAuditEntry(t *testing.T) {
	a := newApp(t, secureURL)
	session := a.login("alice")
	a.db.err = errDown
	if rec := createToken(t, a, session, `{"name":"x","role":"viewer","expiresInDays":1}`, nil); rec.Code == http.StatusCreated {
		t.Error("a token was created although nothing could be written")
	}
	a.db.err = nil
	if len(a.db.tokens) != 0 {
		t.Error("a token exists without its audit entry")
	}
}

func TestDatabaseFailureDuringAuthenticationIsNotAnAuthorisation(t *testing.T) {
	a := newApp(t, secureURL)
	session := a.login("alice")
	a.db.err = errDown
	rec := a.get(session, "/api/v1/session")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "10.0.0.5") {
		t.Errorf("response leaks the internal error: %s", rec.Body.String())
	}
}
