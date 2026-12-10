package store

import (
	"bytes"
	"context"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"drydock/internal/auth"
)

// openTestStore returns a migrated store in a throwaway schema.
func openTestStore(t *testing.T) *Store {
	t.Helper()
	base := os.Getenv("DRYDOCK_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("DRYDOCK_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	schema := "test_" + strings.ReplaceAll(uuid.NewString(), "-", "")

	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
		_ = admin.Close(ctx)
	})

	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()

	s, err := Open(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	if _, err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	return s
}

var loginEvent = AuditEvent{Actor: "test", Action: "session.login", Outcome: OutcomeSuccess}

// signIn logs a user in and returns their identifier and session secret.
func signIn(t *testing.T, s *Store, subject string, role auth.Role) (uuid.UUID, string) {
	t.Helper()
	secret, err := s.Login(t.Context(), Identity{Issuer: "https://idp.test", Subject: subject, Email: subject + "@drydock.test", Name: subject}, role, loginEvent)
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.SessionPrincipal(t.Context(), secret)
	if err != nil {
		t.Fatal(err)
	}
	return p.UserID, secret
}

func testUser(t *testing.T, s *Store, subject string) uuid.UUID {
	t.Helper()
	id, _ := signIn(t, s, subject, auth.RoleViewer)
	return id
}

func TestMigrateIsIdempotent(t *testing.T) {
	s := openTestStore(t)
	first, err := s.Migrate(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.Migrate(t.Context())
	if err != nil || first != second || first < 2 {
		t.Errorf("Migrate = %d then %d, %v", first, second, err)
	}
	inst, err := s.Instance(t.Context())
	if err != nil || inst.ID == uuid.Nil || inst.SchemaVersion != first {
		t.Errorf("Instance = %+v, %v", inst, err)
	}

	// A newer version upgraded the database: this one refuses to run on it.
	if _, err := s.pool.Exec(t.Context(), `INSERT INTO schema_migrations (version, name) VALUES ($1, 'from_the_future')`, first+1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Migrate(t.Context()); !errors.Is(err, ErrSchemaAhead) {
		t.Errorf("Migrate on a newer schema = %v, want ErrSchemaAhead", err)
	}
}

func TestLoginKeepsOneUserPerIdentity(t *testing.T) {
	s := openTestStore(t)
	first, _ := signIn(t, s, "alice", auth.RoleViewer)
	again, _ := signIn(t, s, "alice", auth.RoleAdmin)
	if again != first {
		t.Errorf("second login gave user %v, want %v", again, first)
	}
	secret, err := s.Login(t.Context(), Identity{Issuer: "https://other.test", Subject: "alice"}, auth.RoleViewer, loginEvent)
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := s.SessionPrincipal(t.Context(), secret); p.UserID == first {
		t.Error("the same subject at another issuer is the same user")
	}
}

func TestSessionLifecycle(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	userID, secret := signIn(t, s, "alice", auth.RoleOperator)

	p, err := s.SessionPrincipal(ctx, secret)
	if err != nil {
		t.Fatal(err)
	}
	if p.UserID != userID || p.Role != auth.RoleOperator || p.Email != "alice@drydock.test" || p.TokenID != nil {
		t.Errorf("unexpected principal: %+v", p)
	}

	var stored int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM sessions WHERE encode(id_hash, 'escape') LIKE '%' || $1 || '%'`, secret).Scan(&stored); err != nil || stored != 0 {
		t.Errorf("the session secret is stored in clear (%d rows, %v)", stored, err)
	}
	if _, err := s.SessionPrincipal(ctx, secret+"x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown secret: error = %v, want ErrNotFound", err)
	}
	if err := s.Logout(ctx, secret, AuditEvent{Actor: "alice", Action: "session.logout", Outcome: OutcomeSuccess}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SessionPrincipal(ctx, secret); !errors.Is(err, ErrNotFound) {
		t.Errorf("after logout: error = %v, want ErrNotFound", err)
	}
}

func TestSessionExpiry(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	_, expired := signIn(t, s, "alice", auth.RoleViewer)
	_, idle := signIn(t, s, "alice", auth.RoleViewer)
	_, live := signIn(t, s, "alice", auth.RoleViewer)
	if _, err := s.pool.Exec(ctx, `UPDATE sessions SET expires_at = now() - interval '1 second' WHERE id_hash = $1`, hashSecret(expired)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE sessions SET last_seen_at = now() - $2::interval WHERE id_hash = $1`, hashSecret(idle), (31 * time.Minute).String()); err != nil {
		t.Fatal(err)
	}

	if _, err := s.SessionPrincipal(ctx, expired); !errors.Is(err, ErrNotFound) {
		t.Errorf("expired session: error = %v, want ErrNotFound", err)
	}
	if _, err := s.SessionPrincipal(ctx, idle); !errors.Is(err, ErrNotFound) {
		t.Errorf("idle session: error = %v, want ErrNotFound", err)
	}
	if _, err := s.SessionPrincipal(ctx, live); err != nil {
		t.Errorf("live session: %v", err)
	}
	if err := s.DeleteExpiredSessions(ctx); err != nil {
		t.Fatal(err)
	}
	var remaining int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM sessions`).Scan(&remaining); err != nil || remaining != 1 {
		t.Errorf("%d sessions remain after the sweep, want 1 (%v)", remaining, err)
	}
}

func TestRevokeUserAccess(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	alice, session := signIn(t, s, "alice", auth.RoleOperator)
	_, other := signIn(t, s, "bob", auth.RoleViewer)
	_, token, err := s.CreateAPIToken(ctx, alice, "ci", auth.RoleViewer, time.Now().Add(time.Hour), AuditEvent{Actor: "alice", Action: "token.create", Outcome: OutcomeSuccess})
	if err != nil {
		t.Fatal(err)
	}

	event := AuditEvent{Actor: "admin", Action: "user.block", Outcome: OutcomeSuccess}
	if err := s.RevokeUserAccess(ctx, alice, true, event); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SessionPrincipal(ctx, session); !errors.Is(err, ErrNotFound) {
		t.Errorf("session after revocation: error = %v", err)
	}
	if _, err := s.TokenPrincipal(ctx, token); !errors.Is(err, ErrNotFound) {
		t.Errorf("token after revocation: error = %v", err)
	}
	if _, err := s.SessionPrincipal(ctx, other); err != nil {
		t.Errorf("another user lost their session: %v", err)
	}
	if _, err := s.Login(ctx, Identity{Issuer: "https://idp.test", Subject: "alice"}, auth.RoleOperator, loginEvent); !errors.Is(err, ErrBlocked) {
		t.Errorf("blocked login: error = %v, want ErrBlocked", err)
	}

	users, err := s.ListUsers(ctx)
	if err != nil || len(users) != 2 {
		t.Fatalf("ListUsers = %d users, %v", len(users), err)
	}
	if u := users[0]; u.Email != "alice@drydock.test" || !u.Blocked || u.Sessions != 0 || u.Tokens != 0 {
		t.Errorf("unexpected user: %+v", u)
	}
	entries, _ := s.ListAudit(ctx, 0, 1)
	if e := entries[0]; e.Action != "user.block" || e.Target != "alice@drydock.test" || e.Detail["sessions"] != "1" || e.Detail["tokens"] != "1" {
		t.Errorf("unexpected audit entry: %+v", e)
	}

	if err := s.UnblockUser(ctx, alice, AuditEvent{Actor: "admin", Action: "user.unblock", Outcome: OutcomeSuccess}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Login(ctx, Identity{Issuer: "https://idp.test", Subject: "alice"}, auth.RoleOperator, loginEvent); err != nil {
		t.Errorf("login after unblock: %v", err)
	}
	if err := s.RevokeUserAccess(ctx, uuid.New(), false, event); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown user: error = %v, want ErrNotFound", err)
	}
}

func TestNoChangeWithoutItsAuditEntry(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	alice, session := signIn(t, s, "alice", auth.RoleAdmin)
	count := func(table string) (n int) {
		if err := s.pool.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	sessions, tokens := count("sessions"), count("api_tokens")

	// Make every audit write fail.
	if _, err := s.pool.Exec(ctx, `ALTER TABLE audit_log RENAME TO audit_log_away`); err != nil {
		t.Fatal(err)
	}
	event := AuditEvent{Actor: "alice", Action: "test", Outcome: OutcomeSuccess}

	if _, err := s.Login(ctx, Identity{Issuer: "https://idp.test", Subject: "bob"}, auth.RoleViewer, event); err == nil {
		t.Error("a login succeeded without its audit entry")
	}
	if _, _, err := s.CreateAPIToken(ctx, alice, "ci", auth.RoleViewer, time.Now().Add(time.Hour), event); err == nil {
		t.Error("a token was created without its audit entry")
	}
	if err := s.Logout(ctx, session, event); err == nil {
		t.Error("a logout succeeded without its audit entry")
	}
	if err := s.RevokeUserAccess(ctx, alice, true, event); err == nil {
		t.Error("access was revoked without its audit entry")
	}

	if got := count("sessions"); got != sessions {
		t.Errorf("%d sessions, want %d: a change was kept", got, sessions)
	}
	if got := count("api_tokens"); got != tokens {
		t.Errorf("%d tokens, want %d: a change was kept", got, tokens)
	}
	if _, err := s.SessionPrincipal(ctx, session); err != nil {
		t.Errorf("the session was ended or the user blocked: %v", err)
	}
}

func TestAPITokenLifecycle(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	alice, bob := testUser(t, s, "alice"), testUser(t, s, "bob")

	tokenEvent := AuditEvent{Actor: "alice", Action: "token", Outcome: OutcomeSuccess}
	token, secret, err := s.CreateAPIToken(ctx, alice, "ci", auth.RoleViewer, time.Now().Add(time.Hour), tokenEvent)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(secret, TokenPrefix) {
		t.Errorf("secret = %q, want the %q prefix", secret, TokenPrefix)
	}

	p, err := s.TokenPrincipal(ctx, secret)
	if err != nil {
		t.Fatal(err)
	}
	if p.UserID != alice || p.Role != auth.RoleViewer || p.TokenID == nil || *p.TokenID != token.ID {
		t.Errorf("unexpected principal: %+v", p)
	}

	list, err := s.ListAPITokens(ctx, alice)
	if err != nil || len(list) != 1 || list[0].LastUsedAt == nil {
		t.Errorf("list = %+v, %v; want one token with its last use", list, err)
	}
	if others, _ := s.ListAPITokens(ctx, bob); len(others) != 0 {
		t.Errorf("bob sees %d tokens of alice", len(others))
	}

	if err := s.RevokeAPIToken(ctx, bob, token.ID, tokenEvent); !errors.Is(err, ErrNotFound) {
		t.Errorf("bob revoked alice's token: error = %v", err)
	}
	if err := s.RevokeAPIToken(ctx, alice, token.ID, tokenEvent); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeAPIToken(ctx, alice, token.ID, tokenEvent); !errors.Is(err, ErrNotFound) {
		t.Errorf("second revocation: error = %v, want ErrNotFound", err)
	}
	if _, err := s.TokenPrincipal(ctx, secret); !errors.Is(err, ErrNotFound) {
		t.Errorf("revoked token: error = %v, want ErrNotFound", err)
	}
	if list, _ := s.ListAPITokens(ctx, alice); len(list) != 0 {
		t.Errorf("a revoked token is still listed")
	}
}

func TestExpiredAPITokenIsRefused(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	_, secret, err := s.CreateAPIToken(ctx, testUser(t, s, "alice"), "old", auth.RoleAdmin, time.Now().Add(-time.Second), AuditEvent{Actor: "alice", Action: "token.create", Outcome: OutcomeSuccess})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.TokenPrincipal(ctx, secret); !errors.Is(err, ErrNotFound) {
		t.Errorf("expired token: error = %v, want ErrNotFound", err)
	}
}

func appendEvents(t *testing.T, s *Store, n int) {
	t.Helper()
	actor := uuid.New()
	for i := range n {
		err := s.AppendAudit(t.Context(), AuditEvent{
			Actor: "alice@drydock.test", ActorID: &actor, Action: "test.event", Target: "target",
			Outcome: OutcomeSuccess, Detail: map[string]string{"n": string(rune('a' + i)), "é": "ü"}, SourceIP: "127.0.0.1",
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestAuditChain(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	appendEvents(t, s, 5)

	result, err := s.VerifyAudit(ctx)
	if err != nil || result.Entries != 5 || result.BrokenAt != 0 {
		t.Fatalf("VerifyAudit = %+v, %v; want 5 intact entries", result, err)
	}

	entries, err := s.ListAudit(ctx, 0, 10)
	if err != nil || len(entries) != 5 || entries[0].Seq != 5 || entries[4].Seq != 1 {
		t.Fatalf("ListAudit = %d entries, %v", len(entries), err)
	}
	for i := 0; i < len(entries)-1; i++ {
		if !bytes.Equal(entries[i].PrevHash, entries[i+1].Hash) {
			t.Errorf("entry %d does not point to entry %d", entries[i].Seq, entries[i+1].Seq)
		}
	}
	if entries[0].Detail["é"] != "ü" {
		t.Errorf("detail did not round-trip: %v", entries[0].Detail)
	}

	page, err := s.ListAudit(ctx, 4, 2)
	if err != nil || len(page) != 2 || page[0].Seq != 3 {
		t.Errorf("page before 4 = %+v, %v", page, err)
	}
}

func TestAuditLogIsAppendOnly(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	appendEvents(t, s, 2)

	for name, statement := range map[string]string{
		"update":   `UPDATE audit_log SET actor = 'mallory' WHERE seq = 1`,
		"delete":   `DELETE FROM audit_log WHERE seq = 1`,
		"truncate": `TRUNCATE audit_log`,
	} {
		if _, err := s.pool.Exec(ctx, statement); err == nil || !strings.Contains(err.Error(), "append-only") {
			t.Errorf("%s: error = %v, want the database to refuse", name, err)
		}
	}
	if result, err := s.VerifyAudit(ctx); err != nil || result.Entries != 2 || result.BrokenAt != 0 {
		t.Errorf("after the refused changes: %+v, %v", result, err)
	}
}

func TestAuditVerificationDetectsTampering(t *testing.T) {
	tests := map[string]struct {
		statement string
		brokenAt  int64
	}{
		"altered actor":   {`UPDATE audit_log SET actor = 'mallory' WHERE seq = 2`, 2},
		"altered detail":  {`UPDATE audit_log SET detail = '{"n": "z"}' WHERE seq = 3`, 3},
		"altered time":    {`UPDATE audit_log SET occurred_at = occurred_at + interval '1 hour' WHERE seq = 1`, 1},
		"removed entry":   {`DELETE FROM audit_log WHERE seq = 2`, 3},
		"removed first":   {`DELETE FROM audit_log WHERE seq = 1`, 2},
		"rewritten hash":  {`UPDATE audit_log SET hash = decode(repeat('00', 32), 'hex') WHERE seq = 2`, 2},
		"altered outcome": {`UPDATE audit_log SET outcome = 'denied' WHERE seq = 4`, 4},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			s := openTestStore(t)
			ctx := t.Context()
			appendEvents(t, s, 4)

			if _, err := s.pool.Exec(ctx, `ALTER TABLE audit_log DISABLE TRIGGER USER`); err != nil {
				t.Fatal(err)
			}
			if _, err := s.pool.Exec(ctx, tt.statement); err != nil {
				t.Fatal(err)
			}
			result, err := s.VerifyAudit(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if result.BrokenAt != tt.brokenAt {
				t.Errorf("BrokenAt = %d, want %d", result.BrokenAt, tt.brokenAt)
			}
		})
	}
}

func TestConcurrentAuditWritersKeepOneChain(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	const writers, each = 8, 5
	errs := make(chan error, writers)
	for range writers {
		go func() {
			var err error
			for range each {
				if e := s.AppendAudit(ctx, AuditEvent{Actor: "worker", Action: "test.concurrent", Outcome: OutcomeSuccess}); e != nil {
					err = e
				}
			}
			errs <- err
		}()
	}
	for range writers {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	result, err := s.VerifyAudit(ctx)
	if err != nil || result.Entries != writers*each || result.BrokenAt != 0 {
		t.Errorf("VerifyAudit = %+v, %v; want %d intact entries", result, err, writers*each)
	}
}

func TestAPITokenIsStoredHashed(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	_, secret, err := s.CreateAPIToken(ctx, testUser(t, s, "alice"), "ci", auth.RoleViewer, time.Now().Add(time.Hour), AuditEvent{Actor: "alice", Action: "token.create", Outcome: OutcomeSuccess})
	if err != nil {
		t.Fatal(err)
	}
	var row string
	if err := s.pool.QueryRow(ctx, `SELECT t::text FROM api_tokens t`).Scan(&row); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(row, secret) {
		t.Error("the token secret is stored as it was given")
	}
	if _, err := s.TokenPrincipal(ctx, secret); err != nil {
		t.Errorf("the token is not recognised: %v", err)
	}
}

func TestSettingsKeepEachValue(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	event := AuditEvent{Actor: "alice", Action: "settings.update", Outcome: OutcomeSuccess}
	if got, err := s.Settings(ctx); err != nil || got.ComplianceTarget != DefaultComplianceTarget || got.WebhookPrivateNetworks || got.UpdatedBy != nil {
		t.Fatalf("defaults = %+v, %v", got, err)
	}
	if _, err := s.SetSettings(ctx, Settings{WebhookPrivateNetworks: true, ComplianceTarget: 85}, "alice", event); err != nil {
		t.Fatal(err)
	}
	got, err := s.SetSettings(ctx, Settings{WebhookPrivateNetworks: true, ComplianceTarget: 75}, "anna", event)
	if err != nil || got.ComplianceTarget != 75 || !got.WebhookPrivateNetworks || got.UpdatedBy == nil || *got.UpdatedBy != "anna" {
		t.Errorf("settings = %+v, %v", got, err)
	}
}
