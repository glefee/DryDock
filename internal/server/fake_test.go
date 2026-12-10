package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"drydock/internal/auth"
	"drydock/internal/netscan"
	"drydock/internal/secretbox"
	"drydock/internal/store"
)

var testInstance = store.Instance{ID: uuid.MustParse("7b0c2f0e-52f1-4f0a-9d0f-6d1f3a2b4c5d"), SchemaVersion: 2}

type fakeToken struct {
	store.APIToken
	userID  uuid.UUID
	secret  string
	revoked bool
}

// fakeDB is an in-memory Database; when err is set every call fails.
type fakeDB struct {
	err error

	mu         sync.Mutex
	users      map[string]uuid.UUID
	people     map[uuid.UUID]store.Identity
	sessions   map[string]auth.Principal
	blocked    map[uuid.UUID]bool
	inv        fakeInventory
	eval       fakeEvaluation
	alerts     fakeAlerts
	vulns      fakeVulns
	tokens     []*fakeToken
	audit      []store.AuditEvent
	dashboards map[uuid.UUID]store.Dashboard
}

func newFakeDB() *fakeDB {
	return &fakeDB{users: map[string]uuid.UUID{}, people: map[uuid.UUID]store.Identity{}, sessions: map[string]auth.Principal{}, blocked: map[uuid.UUID]bool{}, inv: newFakeInventory()}
}

func brokenDB(err error) *fakeDB {
	db := newFakeDB()
	db.err = err
	return db
}

func (f *fakeDB) Ping(context.Context) error { return f.err }

func (f *fakeDB) Instance(context.Context) (store.Instance, error) {
	if f.err != nil {
		return store.Instance{}, f.err
	}
	return testInstance, nil
}

func (f *fakeDB) Login(_ context.Context, id store.Identity, role auth.Role, event store.AuditEvent) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	key := id.Issuer + "\x00" + id.Subject
	userID, ok := f.users[key]
	if !ok {
		userID = uuid.New()
		f.users[key] = userID
	}
	f.people[userID] = id
	if f.blocked[userID] {
		return "", store.ErrBlocked
	}
	secret := "dds_" + uuid.NewString()
	p := auth.Principal{UserID: userID, Name: id.Name, Email: id.Email, Role: role}
	if !id.AuthenticatedAt.IsZero() {
		p.AuthenticatedAt = &id.AuthenticatedAt
	}
	f.sessions[secret] = p
	event.ActorID = &userID
	f.audit = append(f.audit, event)
	return secret, nil
}

func (f *fakeDB) SessionPrincipal(_ context.Context, secret string) (auth.Principal, error) {
	if f.err != nil {
		return auth.Principal{}, f.err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.sessions[secret]
	if !ok || f.blocked[p.UserID] {
		return auth.Principal{}, store.ErrNotFound
	}
	return p, nil
}

func (f *fakeDB) Logout(_ context.Context, secret string, event store.AuditEvent) error {
	if f.err != nil {
		return f.err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.sessions, secret)
	f.audit = append(f.audit, event)
	return nil
}

func (f *fakeDB) TokenPrincipal(_ context.Context, secret string) (auth.Principal, error) {
	if f.err != nil {
		return auth.Principal{}, f.err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, t := range f.tokens {
		if t.secret == secret && !t.revoked && !f.blocked[t.userID] && t.ExpiresAt.After(time.Now()) {
			person := f.people[t.userID]
			id := t.ID
			return auth.Principal{UserID: t.userID, Name: person.Name, Email: person.Email, Role: t.Role, TokenID: &id}, nil
		}
	}
	return auth.Principal{}, store.ErrNotFound
}

func (f *fakeDB) CreateAPIToken(_ context.Context, userID uuid.UUID, name string, role auth.Role, expiresAt time.Time, event store.AuditEvent) (store.APIToken, string, error) {
	if f.err != nil {
		return store.APIToken{}, "", f.err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	t := &fakeToken{APIToken: store.APIToken{ID: uuid.New(), Name: name, Role: role, CreatedAt: time.Now(), ExpiresAt: expiresAt}, userID: userID, secret: store.TokenPrefix + uuid.NewString()}
	f.tokens = append(f.tokens, t)
	event.Detail = map[string]string{"token": t.ID.String(), "role": string(role)}
	f.audit = append(f.audit, event)
	return t.APIToken, t.secret, nil
}

func (f *fakeDB) ListAPITokens(_ context.Context, userID uuid.UUID) ([]store.APIToken, error) {
	if f.err != nil {
		return nil, f.err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var list []store.APIToken
	for _, t := range f.tokens {
		if t.userID == userID && !t.revoked {
			list = append(list, t.APIToken)
		}
	}
	return list, nil
}

func (f *fakeDB) RevokeAPIToken(_ context.Context, userID, tokenID uuid.UUID, event store.AuditEvent) error {
	if f.err != nil {
		return f.err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, t := range f.tokens {
		if t.ID == tokenID && t.userID == userID && !t.revoked {
			t.revoked = true
			event.Target = t.Name
			f.audit = append(f.audit, event)
			return nil
		}
	}
	return store.ErrNotFound
}

func (f *fakeDB) ListUsers(context.Context) ([]store.User, error) {
	if f.err != nil {
		return nil, f.err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var users []store.User
	for id, person := range f.people {
		u := store.User{ID: id, Email: person.Email, Name: person.Name, Blocked: f.blocked[id]}
		for _, p := range f.sessions {
			if p.UserID == id {
				u.Sessions++
			}
		}
		for _, t := range f.tokens {
			if t.userID == id && !t.revoked {
				u.Tokens++
			}
		}
		users = append(users, u)
	}
	return users, nil
}

func (f *fakeDB) RevokeUserAccess(_ context.Context, userID uuid.UUID, block bool, event store.AuditEvent) error {
	if f.err != nil {
		return f.err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	person, ok := f.people[userID]
	if !ok {
		return store.ErrNotFound
	}
	for secret, p := range f.sessions {
		if p.UserID == userID {
			delete(f.sessions, secret)
		}
	}
	for _, t := range f.tokens {
		if t.userID == userID {
			t.revoked = true
		}
	}
	f.blocked[userID] = block
	event.Target = person.Email
	f.audit = append(f.audit, event)
	return nil
}

func (f *fakeDB) UnblockUser(_ context.Context, userID uuid.UUID, event store.AuditEvent) error {
	if f.err != nil {
		return f.err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	person, ok := f.people[userID]
	if !ok {
		return store.ErrNotFound
	}
	f.blocked[userID] = false
	event.Target = person.Email
	f.audit = append(f.audit, event)
	return nil
}

func (f *fakeDB) AppendAudit(_ context.Context, event store.AuditEvent) error {
	if f.err != nil {
		return f.err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.audit = append(f.audit, event)
	return nil
}

func (f *fakeDB) ListAudit(_ context.Context, before int64, limit int) ([]store.AuditEntry, error) {
	if f.err != nil {
		return nil, f.err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var entries []store.AuditEntry
	for i := len(f.audit) - 1; i >= 0 && len(entries) < limit; i-- {
		seq := int64(i + 1)
		if before == 0 || seq < before {
			entries = append(entries, store.AuditEntry{Seq: seq, OccurredAt: time.Unix(0, 0).UTC(), AuditEvent: f.audit[i], Hash: []byte{byte(seq % 256)}})
		}
	}
	return entries, nil
}

func (f *fakeDB) VerifyAudit(context.Context) (store.AuditVerification, error) {
	if f.err != nil {
		return store.AuditVerification{}, f.err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return store.AuditVerification{Entries: int64(len(f.audit))}, nil
}

// events returns the recorded audit events for an action.
func (f *fakeDB) events(action string) []store.AuditEvent {
	f.mu.Lock()
	defer f.mu.Unlock()
	var matching []store.AuditEvent
	for _, e := range f.audit {
		if e.Action == action {
			matching = append(matching, e)
		}
	}
	return matching
}

// fakeLogin is a LoginFlow where the authorisation code names the user.
type fakeLogin struct {
	users map[string]auth.Claims
}

var testLogin = fakeLogin{users: map[string]auth.Claims{
	"alice":  {Issuer: "https://idp.test", Subject: "alice", Email: "alice@drydock.test", Name: "Alice Martin", Groups: []string{"drydock-admins"}},
	"oscar":  {Issuer: "https://idp.test", Subject: "oscar", Email: "oscar@drydock.test", Name: "Oscar Petit", Groups: []string{"drydock-operators"}},
	"victor": {Issuer: "https://idp.test", Subject: "victor", Email: "victor@drydock.test", Name: "Victor Roux", Groups: []string{"drydock-viewers"}},
	"zoe":    {Issuer: "https://idp.test", Subject: "zoe", Email: "zoe@drydock.test", Name: "Zoé Garnier", Groups: []string{"drydock-admins"}},
	"nora":   {Issuer: "https://idp.test", Subject: "nora", Email: "nora@drydock.test", Name: "Nora Blanc", Groups: []string{"accounting"}},
}}

var testRoles = auth.RoleMapping{Admin: []string{"drydock-admins"}, Operator: []string{"drydock-operators"}, Viewer: []string{"drydock-viewers"}}

func (f fakeLogin) Begin(returnTo string, fresh bool) (auth.LoginState, string) {
	return auth.LoginState{State: "state-1", Nonce: "nonce-1", Verifier: "verifier-1", ReturnTo: returnTo, Fresh: fresh}, "https://idp.test/authorize?state=state-1"
}

func (f fakeLogin) Complete(_ context.Context, state auth.LoginState, callbackState, code string) (auth.Claims, error) {
	claims, ok := f.users[code]
	if state.State == "" || state.State != callbackState || !ok {
		return auth.Claims{}, auth.ErrLoginRejected
	}
	if state.Fresh {
		claims.AuthTime = time.Now()
	}
	return claims, nil
}

// app is a server under test, reached over HTTPS as far as it knows.
type app struct {
	t       *testing.T
	db      *fakeDB
	handler http.Handler
	runner  *Runner
	// scan stands for the network during a scan; nothing answers when nil.
	scan ScanFunc
}

func newApp(t *testing.T, publicURL string, edits ...func(*Options)) *app {
	t.Helper()
	u, err := url.Parse(publicURL)
	if err != nil {
		t.Fatal(err)
	}
	db := newFakeDB()
	secrets, err := secretbox.New("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	if err != nil {
		t.Fatal(err)
	}
	a := &app{t: t, db: db, runner: NewRunner(db, secrets, nil)}
	opts := Options{
		Version: "test", DB: db, UI: testUI, Docs: testDocs, Login: testLogin, Roles: testRoles, PublicURL: u, Secrets: secrets,
		Runner: a.runner,
		Scan: func(ctx context.Context, addresses []netip.Addr, port int) []netscan.Host {
			if a.scan == nil {
				return nil
			}
			return a.scan(ctx, addresses, port)
		},
	}
	for _, edit := range edits {
		edit(&opts)
	}
	a.handler = Handler(opts)
	return a
}

func (a *app) do(req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	a.handler.ServeHTTP(rec, req)
	return rec
}

// login runs the whole login flow for a user and returns the session cookie.
func (a *app) login(user string) *http.Cookie {
	a.t.Helper()
	return a.loginAt(user, "/auth/login")
}

// loginFresh logs in with credentials the provider has just checked.
func (a *app) loginFresh(user string) *http.Cookie {
	a.t.Helper()
	return a.loginAt(user, "/auth/login?fresh=1")
}

func (a *app) loginAt(user, path string) *http.Cookie {
	a.t.Helper()
	start := a.do(newRequest(a.t, http.MethodGet, path))
	if start.Code != http.StatusFound {
		a.t.Fatalf("login status = %d, want 302", start.Code)
	}
	callback := newRequest(a.t, http.MethodGet, "/auth/callback?state=state-1&code="+user)
	for _, c := range start.Result().Cookies() {
		callback.AddCookie(c)
	}
	rec := a.do(callback)
	for _, c := range rec.Result().Cookies() {
		if c.Name == "__Host-drydock_session" || c.Name == "drydock_session" {
			if c.Value != "" {
				return c
			}
		}
	}
	a.t.Fatalf("no session cookie after the login of %s (status %d, location %q)", user, rec.Code, rec.Header().Get("Location"))
	return nil
}

// get performs an authenticated GET.
func (a *app) get(session *http.Cookie, target string) *httptest.ResponseRecorder {
	a.t.Helper()
	req := newRequest(a.t, http.MethodGet, target)
	if session != nil {
		req.AddCookie(session)
	}
	return a.do(req)
}

var errDown = errors.New("dial tcp 10.0.0.5:5432: connection refused")

func (f *fakeDB) LocalAccountsEnabled(context.Context) (bool, error) { return false, f.err }
func (f *fakeDB) LocalAccount(context.Context, string) (store.LocalAccount, error) {
	return store.LocalAccount{}, store.ErrNotFound
}

func (f *fakeDB) ListLocalAccounts(context.Context) ([]store.LocalAccount, error) { return nil, f.err }

func (f *fakeDB) RecordFailedLogin(context.Context, uuid.UUID, store.AuditEvent) (*time.Time, error) {
	return nil, store.ErrNotFound
}

func (f *fakeDB) CreateLoginChallenge(context.Context, uuid.UUID) (string, error) {
	return "", store.ErrNotFound
}

func (f *fakeDB) ChallengeAccount(context.Context, string) (store.LocalAccount, error) {
	return store.LocalAccount{}, store.ErrNotFound
}

func (f *fakeDB) CompleteLocalLogin(context.Context, string, int64, *store.KeyUse, store.AuditEvent) (string, error) {
	return "", store.ErrNotFound
}

func (f *fakeDB) UnlockLocalAccount(context.Context, uuid.UUID, store.AuditEvent) error {
	return store.ErrNotFound
}

func (f *fakeDB) CredentialLink(context.Context, string) (store.CredentialLink, error) {
	return store.CredentialLink{}, store.ErrNotFound
}

func (f *fakeDB) OfferTOTP(context.Context, string, []byte) ([]byte, error) {
	return nil, store.ErrNotFound
}

func (f *fakeDB) FinishEnrollment(context.Context, string, string, int64, store.AuditEvent) error {
	return store.ErrNotFound
}
func (f *fakeDB) ActiveAdministrators(context.Context) (int, error) { return 1, f.err }
func (f *fakeDB) ProposeAuthChange(context.Context, store.AuthChange, store.AuditEvent) (store.AuthChange, error) {
	return store.AuthChange{}, store.ErrNotFound
}

func (f *fakeDB) ApplyAuthChange(context.Context, store.AuthChange, store.AuditEvent) (store.AuthChange, store.AuthChangeResult, error) {
	return store.AuthChange{}, store.AuthChangeResult{}, store.ErrNotFound
}

func (f *fakeDB) DecideAuthChange(context.Context, uuid.UUID, bool, uuid.UUID, string, store.AuditEvent) (store.AuthChange, store.AuthChangeResult, error) {
	return store.AuthChange{}, store.AuthChangeResult{}, store.ErrNotFound
}

func (f *fakeDB) ListAuthChanges(context.Context, int) ([]store.AuthChange, error) { return nil, f.err }

func (f *fakeDB) MailServer(context.Context) (store.MailServer, error) {
	return store.MailServer{}, store.ErrNotFound
}

func (f *fakeDB) LDAPDirectory(context.Context) (store.LDAPDirectory, error) {
	return store.LDAPDirectory{}, store.ErrNotFound
}

func (f *fakeDB) SignInMethods(context.Context) (bool, bool, error) { return false, false, f.err }

func (f *fakeDB) SessionPolicy(context.Context) (store.SessionPolicy, error) {
	return store.SessionPolicy{Lifetime: 8 * time.Hour, Idle: 30 * time.Minute}, f.err
}

func (f *fakeDB) SyncDirectoryAccount(context.Context, store.DirectoryPerson) (store.LocalAccount, error) {
	return store.LocalAccount{}, store.ErrNotFound
}

func (f *fakeDB) LocalAccountByID(context.Context, uuid.UUID) (store.LocalAccount, error) {
	return store.LocalAccount{}, store.ErrNotFound
}

func (f *fakeDB) SecurityKeys(context.Context, uuid.UUID) ([]store.SecurityKey, error) {
	return nil, f.err
}

func (f *fakeDB) AddSecurityKey(_ context.Context, k store.SecurityKey, _ store.AuditEvent) (store.SecurityKey, error) {
	return k, f.err
}

func (f *fakeDB) DeleteSecurityKey(context.Context, uuid.UUID, uuid.UUID, store.AuditEvent) error {
	return store.ErrNotFound
}

func (f *fakeDB) SaveCeremony(context.Context, uuid.UUID, string, []byte) error { return f.err }

func (f *fakeDB) TakeCeremony(context.Context, uuid.UUID, string) ([]byte, error) {
	return nil, store.ErrNotFound
}
