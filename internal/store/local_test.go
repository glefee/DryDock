package store

import (
	"errors"
	"testing"

	"github.com/google/uuid"

	"drydock/internal/auth"
)

var changeEvent = AuditEvent{Actor: "test", Action: "authentication.change", Outcome: OutcomeSuccess}

// enrolledAdmin recovers a local administrator and gives them credentials.
func enrolledAdmin(t *testing.T, s *Store) LocalAccount {
	const username = "alice"
	t.Helper()
	ctx := t.Context()
	link, err := s.RecoverAdministrator(ctx, username, username, changeEvent)
	if err != nil {
		t.Fatal(err)
	}
	enroll(t, s, link)
	a, err := s.LocalAccount(ctx, username)
	if err != nil || !a.Enrolled || a.Role != auth.RoleAdmin {
		t.Fatalf("account = %+v, %v", a, err)
	}
	return a
}

func enroll(t *testing.T, s *Store, link string) {
	t.Helper()
	ctx := t.Context()
	if _, err := s.OfferTOTP(ctx, link, []byte("sealed")); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishEnrollment(ctx, link, "hash", 1, changeEvent); err != nil {
		t.Fatal(err)
	}
}

func TestLocalLoginTakesAPasswordThenACodeUsedOnce(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	a := enrolledAdmin(t, s)

	challenge, err := s.CreateLoginChallenge(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.ChallengeAccount(ctx, challenge); err != nil || got.ID != a.ID {
		t.Fatalf("challenge account = %v, %v", got.ID, err)
	}
	secret, err := s.CompleteLocalLogin(ctx, challenge, 10, nil, loginEvent)
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.SessionPrincipal(ctx, secret)
	if err != nil || p.Role != auth.RoleAdmin || p.AuthenticatedAt == nil {
		t.Fatalf("principal = %+v, %v", p, err)
	}
	if _, err := s.CompleteLocalLogin(ctx, challenge, 11, nil, loginEvent); !errors.Is(err, ErrNotFound) {
		t.Errorf("challenge used twice: error = %v", err)
	}
	again, _ := s.CreateLoginChallenge(ctx, a.ID)
	if _, err := s.CompleteLocalLogin(ctx, again, 10, nil, loginEvent); !errors.Is(err, ErrNotFound) {
		t.Errorf("code replayed: error = %v", err)
	}
}

func TestFailedLoginsCloseTheAccountForLongerEachTime(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	a := enrolledAdmin(t, s)
	for i := 1; i < LockThreshold; i++ {
		if until, err := s.RecordFailedLogin(ctx, a.ID, loginEvent); err != nil || until != nil {
			t.Fatalf("failure %d: locked until %v, %v", i, until, err)
		}
	}
	first, err := s.RecordFailedLogin(ctx, a.ID, loginEvent)
	if err != nil || first == nil {
		t.Fatalf("locked until %v, %v", first, err)
	}
	second, _ := s.RecordFailedLogin(ctx, a.ID, loginEvent)
	if second == nil || second.Sub(*first) < lockBase-1e9 {
		t.Errorf("second lock %v does not double the first %v", second, first)
	}
	challenge, _ := s.CreateLoginChallenge(ctx, a.ID)
	if _, err := s.CompleteLocalLogin(ctx, challenge, 10, nil, loginEvent); !errors.Is(err, ErrNotFound) {
		t.Errorf("login while locked: error = %v", err)
	}
	if err := s.UnlockLocalAccount(ctx, a.ID, changeEvent); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.LocalAccount(ctx, "alice"); got.FailedLogins != 0 || got.LockedUntil != nil {
		t.Errorf("after unlock: %+v", got)
	}
	if lockDuration(LockThreshold+20) != lockMax {
		t.Errorf("lock is not capped")
	}
}

func TestEnrollmentLinkOffersOneFactorAndServesOnce(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	link, err := s.RecoverAdministrator(ctx, "alice", "Alice", changeEvent)
	if err != nil {
		t.Fatal(err)
	}
	first, _ := s.OfferTOTP(ctx, link, []byte("one"))
	second, _ := s.OfferTOTP(ctx, link, []byte("two"))
	if string(first) != "one" || string(second) != "one" {
		t.Errorf("offered %q then %q", first, second)
	}
	if err := s.FinishEnrollment(ctx, link, "hash", 1, changeEvent); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishEnrollment(ctx, link, "other", 1, changeEvent); !errors.Is(err, ErrNotFound) {
		t.Errorf("link used twice: error = %v", err)
	}
	if _, err := s.CredentialLink(ctx, link); !errors.Is(err, ErrNotFound) {
		t.Errorf("used link still readable: %v", err)
	}
}

func TestAuthChangesNeedASecondAdministratorAndKeepOne(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	alice := enrolledAdmin(t, s)
	if n, _ := s.ActiveAdministrators(ctx); n != 1 {
		t.Fatalf("administrators = %d", n)
	}

	// Alone, Alice applies at once and receives the link of the new account.
	_, result, err := s.ApplyAuthChange(ctx, AuthChange{
		Action: ChangeCreateUser, ProposedBy: alice.ID, Proposer: "alice",
		Payload: AuthChangePayload{Username: "bob", Name: "Bob", Role: auth.RoleAdmin},
	}, changeEvent)
	if err != nil || result.Link == "" {
		t.Fatalf("create: %+v, %v", result, err)
	}
	enroll(t, s, result.Link)
	bob, _ := s.LocalAccount(ctx, "bob")
	if n, _ := s.ActiveAdministrators(ctx); n != 2 {
		t.Fatalf("administrators = %d", n)
	}

	removal, err := s.ProposeAuthChange(ctx, AuthChange{
		Action: ChangeDeleteUser, TargetID: &bob.ID, TargetLabel: "bob", ProposedBy: alice.ID, Proposer: "alice",
	}, changeEvent)
	if err != nil || removal.Outcome != ChangePending {
		t.Fatalf("propose: %+v, %v", removal, err)
	}
	if _, _, err := s.DecideAuthChange(ctx, removal.ID, true, alice.ID, "alice", changeEvent); !errors.Is(err, ErrOwnChange) {
		t.Errorf("approved by its author: error = %v", err)
	}
	if _, _, err := s.DecideAuthChange(ctx, removal.ID, true, bob.ID, "bob", changeEvent); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.DecideAuthChange(ctx, removal.ID, true, bob.ID, "bob", changeEvent); !errors.Is(err, ErrExpired) {
		t.Errorf("decided twice: error = %v", err)
	}

	// The last administrator can neither leave nor turn local accounts off.
	if _, _, err := s.ApplyAuthChange(ctx, AuthChange{
		Action: ChangeUserRole, TargetID: &alice.ID, ProposedBy: alice.ID, Proposer: "alice",
		Payload: AuthChangePayload{Role: auth.RoleViewer},
	}, changeEvent); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("last administrator demoted: error = %v", err)
	}
	off := false
	if _, err := s.ProposeAuthChange(ctx, AuthChange{
		Action: ChangeLocalAccounts, ProposedBy: alice.ID, Proposer: "alice", Payload: AuthChangePayload{Enabled: &off},
	}, changeEvent); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("local accounts turned off by the last administrator: error = %v", err)
	}

	// With an administrator from the identity provider, they can.
	signIn(t, s, "carol", auth.RoleAdmin)
	if _, _, err := s.ApplyAuthChange(ctx, AuthChange{
		Action: ChangeLocalAccounts, ProposedBy: alice.ID, Proposer: "alice", Payload: AuthChangePayload{Enabled: &off},
	}, changeEvent); err != nil {
		t.Fatal(err)
	}
	if challenge, err := s.CreateLoginChallenge(ctx, alice.ID); err == nil {
		if _, err := s.CompleteLocalLogin(ctx, challenge, 99, nil, loginEvent); !errors.Is(err, ErrNotFound) {
			t.Errorf("local login while turned off: error = %v", err)
		}
	}
	changes, err := s.ListAuthChanges(ctx, 10)
	if err != nil || len(changes) != 3 {
		t.Fatalf("changes = %d, %v", len(changes), err)
	}
}

func TestResetEndsAccessAndIssuesANewLink(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	alice := enrolledAdmin(t, s)
	_, created, _ := s.ApplyAuthChange(ctx, AuthChange{
		Action: ChangeCreateUser, ProposedBy: alice.ID, Proposer: "alice",
		Payload: AuthChangePayload{Username: "dave", Name: "Dave", Role: auth.RoleViewer},
	}, changeEvent)
	enroll(t, s, created.Link)
	challenge, _ := s.CreateLoginChallenge(ctx, created.UserID)
	session, err := s.CompleteLocalLogin(ctx, challenge, 5, nil, loginEvent)
	if err != nil {
		t.Fatal(err)
	}

	_, reset, err := s.ApplyAuthChange(ctx, AuthChange{
		Action: ChangeResetUser, TargetID: &created.UserID, ProposedBy: alice.ID, Proposer: "alice",
	}, changeEvent)
	if err != nil || reset.Link == "" {
		t.Fatalf("reset: %+v, %v", reset, err)
	}
	if _, err := s.SessionPrincipal(ctx, session); !errors.Is(err, ErrNotFound) {
		t.Errorf("session survives the reset: %v", err)
	}
	dave, _ := s.LocalAccount(ctx, "dave")
	if dave.Enrolled || dave.LinkPurpose != "reset" {
		t.Errorf("after reset: %+v", dave)
	}
	unknown := uuid.New()
	if _, _, err := s.ApplyAuthChange(ctx, AuthChange{
		Action: ChangeResetUser, TargetID: &unknown, ProposedBy: alice.ID, Proposer: "alice",
	}, changeEvent); !errors.Is(err, ErrNotFound) {
		t.Errorf("reset of an unknown account: error = %v", err)
	}
	if _, _, err := s.ApplyAuthChange(ctx, AuthChange{
		Action: ChangeCreateUser, ProposedBy: alice.ID, Proposer: "alice",
		Payload: AuthChangePayload{Username: "dave", Role: auth.RoleViewer},
	}, changeEvent); !errors.Is(err, ErrConflict) {
		t.Errorf("duplicate user name: error = %v", err)
	}
}

func TestMailServerChangesKeepOrReplaceThePassword(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	alice := enrolledAdmin(t, s)
	if _, err := s.MailServer(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("mail server before any change: %v", err)
	}
	set := func(host string, keep bool, sealed []byte) {
		t.Helper()
		_, _, err := s.ApplyAuthChange(ctx, AuthChange{
			Action: ChangeMailServer, ProposedBy: alice.ID, Proposer: "alice", Sealed: sealed,
			Payload: AuthChangePayload{Mail: &MailPayload{Host: host, Port: 587, Security: "starttls", Username: "u", Sender: "drydock@example.org", KeepPassword: keep}},
		}, changeEvent)
		if err != nil {
			t.Fatal(err)
		}
	}
	set("smtp.example.org", false, []byte("first"))
	set("in-v3.mailjet.com", true, nil)
	m, err := s.MailServer(ctx)
	if err != nil || m.Host != "in-v3.mailjet.com" || string(m.Password) != "first" || m.UpdatedBy != "alice" {
		t.Fatalf("mail server = %+v, %v", m, err)
	}
	set("in-v3.mailjet.com", false, []byte("second"))
	if m, _ := s.MailServer(ctx); string(m.Password) != "second" {
		t.Errorf("password = %q", m.Password)
	}
	if _, _, err := s.ApplyAuthChange(ctx, AuthChange{Action: ChangeMailRemove, ProposedBy: alice.ID, Proposer: "alice"}, changeEvent); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MailServer(ctx); !errors.Is(err, ErrNotFound) {
		t.Errorf("mail server after removal: %v", err)
	}
}
