package store

import (
	"errors"
	"testing"

	"drydock/internal/auth"
)

func ldapChange(keep bool) AuthChange {
	c := AuthChange{Action: ChangeLDAPServer, Proposer: "alice", Payload: AuthChangePayload{LDAP: &LDAPPayload{
		URLs: []string{"ldaps://dir.example.org"}, BindDN: "uid=svc,dc=example,dc=org", UserBase: "ou=people,dc=example,dc=org",
		UserAttr: "uid", GroupMode: "memberof", AdminGroup: "cn=admins,dc=example,dc=org", KeepPassword: keep,
	}}}
	if !keep {
		c.Sealed = []byte("sealed service password")
	}
	return c
}

func TestDirectoryAccountsFollowTheDirectoryAndItsSetting(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	enrolledAdmin(t, s)

	if _, _, err := s.ApplyAuthChange(ctx, ldapChange(true), changeEvent); !errors.Is(err, ErrInvalidReference) {
		t.Errorf("keeping a password that does not exist: %v", err)
	}
	if _, _, err := s.ApplyAuthChange(ctx, ldapChange(false), changeEvent); err != nil {
		t.Fatal(err)
	}
	if local, ldap, err := s.SignInMethods(ctx); err != nil || !local || !ldap {
		t.Fatalf("methods = %v %v %v", local, ldap, err)
	}
	if _, _, err := s.ApplyAuthChange(ctx, ldapChange(true), changeEvent); err != nil {
		t.Fatalf("keep the password: %v", err)
	}
	if d, err := s.LDAPDirectory(ctx); err != nil || string(d.BindPassword) != "sealed service password" {
		t.Errorf("directory = %+v, %v", d, err)
	}

	if _, err := s.SyncDirectoryAccount(ctx, DirectoryPerson{Username: "alice", Name: "Mallory", Role: auth.RoleAdmin}); !errors.Is(err, ErrConflict) {
		t.Errorf("a directory person takes a local account: %v", err)
	}
	if a, _ := s.LocalAccount(ctx, "alice"); a.Name == "Mallory" || a.Directory {
		t.Errorf("local account changed: %+v", a)
	}

	oscar, err := s.SyncDirectoryAccount(ctx, DirectoryPerson{Username: "o.petit", Name: "Oscar Petit", Email: "oscar@example.org", Role: auth.RoleAdmin})
	if err != nil || !oscar.Directory || oscar.Enrolled || oscar.Role != auth.RoleAdmin {
		t.Fatalf("oscar = %+v, %v", oscar, err)
	}
	_, issued, err := s.ApplyAuthChange(ctx, AuthChange{Action: ChangeResetUser, TargetID: &oscar.ID, Proposer: "alice"}, changeEvent)
	if err != nil {
		t.Fatal(err)
	}
	link := issued.Link
	if l, err := s.CredentialLink(ctx, link); err != nil || !l.Directory {
		t.Fatalf("link = %+v, %v", l, err)
	}
	if _, err := s.OfferTOTP(ctx, link, []byte("sealed")); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishEnrollment(ctx, link, "a hash", 1, changeEvent); !errors.Is(err, ErrNotFound) {
		t.Errorf("a directory account took a password: %v", err)
	}
	if err := s.FinishEnrollment(ctx, link, "", 1, changeEvent); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.ActiveAdministrators(ctx); n != 2 {
		t.Errorf("administrators with the directory = %d", n)
	}

	challenge, _ := s.CreateLoginChallenge(ctx, oscar.ID)
	session, err := s.CompleteLocalLogin(ctx, challenge, 5, nil, loginEvent)
	if err != nil {
		t.Fatal(err)
	}
	// Losing every role ends the sessions; the account stays.
	if a, err := s.SyncDirectoryAccount(ctx, DirectoryPerson{Username: "o.petit", Name: "Oscar Petit"}); err != nil || !a.NoRole {
		t.Fatalf("without role: %+v, %v", a, err)
	}
	if _, err := s.SessionPrincipal(ctx, session); err == nil {
		t.Error("session survived the loss of the role")
	}
	challenge, _ = s.CreateLoginChallenge(ctx, oscar.ID)
	if _, err := s.CompleteLocalLogin(ctx, challenge, 6, nil, loginEvent); !errors.Is(err, ErrNotFound) {
		t.Errorf("login without role: %v", err)
	}

	// Removing the directory closes its accounts, and local ones stay open.
	if _, err := s.SyncDirectoryAccount(ctx, DirectoryPerson{Username: "o.petit", Role: auth.RoleViewer}); err != nil {
		t.Fatal(err)
	}
	challenge, _ = s.CreateLoginChallenge(ctx, oscar.ID)
	if _, _, err := s.ApplyAuthChange(ctx, AuthChange{Action: ChangeLDAPRemove, Proposer: "alice"}, changeEvent); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CompleteLocalLogin(ctx, challenge, 7, nil, loginEvent); !errors.Is(err, ErrNotFound) {
		t.Errorf("directory login after removal: %v", err)
	}
	if n, _ := s.ActiveAdministrators(ctx); n != 1 {
		t.Errorf("administrators without the directory = %d", n)
	}
}
