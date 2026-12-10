package store

import (
	"errors"
	"fmt"
	"testing"

	"github.com/google/uuid"
)

var keyEvent = AuditEvent{Actor: "alice", Action: "account.key", Outcome: OutcomeSuccess}

func TestSecurityKeysSignInAndGoWithAReset(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	alice := enrolledAdmin(t, s)

	key, err := s.AddSecurityKey(ctx, SecurityKey{UserID: alice.ID, Name: "desk", CredentialID: []byte("cred-1"), Credential: []byte(`{"n":1}`)}, keyEvent)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddSecurityKey(ctx, SecurityKey{UserID: alice.ID, Name: "copy", CredentialID: []byte("cred-1"), Credential: []byte(`{}`)}, keyEvent); !errors.Is(err, ErrConflict) {
		t.Errorf("same credential twice: %v", err)
	}
	for i := 2; i <= MaxSecurityKeys; i++ {
		if _, err := s.AddSecurityKey(ctx, SecurityKey{UserID: alice.ID, Name: "spare", CredentialID: fmt.Appendf(nil, "cred-%d", i), Credential: []byte(`{}`)}, keyEvent); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.AddSecurityKey(ctx, SecurityKey{UserID: alice.ID, Name: "one more", CredentialID: []byte("cred-x"), Credential: []byte(`{}`)}, keyEvent); !errors.Is(err, ErrTooManyKeys) {
		t.Errorf("past the bound: %v", err)
	}
	if err := s.DeleteSecurityKey(ctx, uuid.New(), key.ID, keyEvent); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted the key of someone else: %v", err)
	}

	// A key completes the sign-in without consuming a TOTP step.
	challenge, _ := s.CreateLoginChallenge(ctx, alice.ID)
	if _, err := s.CompleteLocalLogin(ctx, challenge, 0, &KeyUse{ID: uuid.New(), Credential: []byte(`{}`)}, loginEvent); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown key signed in: %v", err)
	}
	challenge, _ = s.CreateLoginChallenge(ctx, alice.ID)
	if _, err := s.CompleteLocalLogin(ctx, challenge, 0, &KeyUse{ID: key.ID, Credential: []byte(`{"n":2}`)}, loginEvent); err != nil {
		t.Fatal(err)
	}
	keys, err := s.SecurityKeys(ctx, alice.ID)
	if err != nil || len(keys) != MaxSecurityKeys || string(keys[0].Credential) != `{"n": 2}` || keys[0].LastUsedAt == nil {
		t.Errorf("keys = %d, first = %s %v, %v", len(keys), keys[0].Credential, keys[0].LastUsedAt, err)
	}
	challenge, _ = s.CreateLoginChallenge(ctx, alice.ID)
	if _, err := s.CompleteLocalLogin(ctx, challenge, 2, nil, loginEvent); err != nil {
		t.Errorf("the next code after a key: %v", err)
	}

	// The ceremony state serves once, and not past its lifetime.
	if err := s.SaveCeremony(ctx, alice.ID, CeremonyRegister, []byte(`{"challenge":"a"}`)); err != nil {
		t.Fatal(err)
	}
	if got, err := s.TakeCeremony(ctx, alice.ID, CeremonyRegister); err != nil || string(got) != `{"challenge": "a"}` {
		t.Errorf("ceremony = %s, %v", got, err)
	}
	if _, err := s.TakeCeremony(ctx, alice.ID, CeremonyRegister); !errors.Is(err, ErrNotFound) {
		t.Errorf("ceremony taken twice: %v", err)
	}
	_ = s.SaveCeremony(ctx, alice.ID, CeremonyLogin, []byte(`{}`))
	if _, err := s.pool.Exec(ctx, `UPDATE key_ceremonies SET expires_at = now() - interval '1 second'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TakeCeremony(ctx, alice.ID, CeremonyLogin); !errors.Is(err, ErrNotFound) {
		t.Errorf("expired ceremony: %v", err)
	}

	bob, err := s.RecoverAdministrator(ctx, "bob", "bob", changeEvent)
	if err != nil {
		t.Fatal(err)
	}
	enroll(t, s, bob)
	if _, _, err := s.ApplyAuthChange(ctx, AuthChange{Action: ChangeResetUser, TargetID: &alice.ID, Proposer: "bob"}, changeEvent); err != nil {
		t.Fatal(err)
	}
	if keys, _ := s.SecurityKeys(ctx, alice.ID); len(keys) != 0 {
		t.Errorf("keys after a reset = %d", len(keys))
	}
}
