package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"drydock/internal/api"
	"drydock/internal/directory/ldaptest"
	"drydock/internal/store"
)

const (
	ldapBase   = "dc=example,dc=org"
	ldapPeople = "ou=people," + ldapBase
	ldapAdmins = "cn=drydock-admins,ou=groups," + ldapBase
)

func startDirectory(t *testing.T) (*ldaptest.Server, string) {
	t.Helper()
	config, ca, err := ldaptest.Certificate()
	if err != nil {
		t.Fatal(err)
	}
	server, err := ldaptest.Start("127.0.0.1:0", ldaptest.LDAPS, config, []ldaptest.Entry{
		{DN: "uid=svc-drydock,ou=services," + ldapBase, Password: "service secret"},
		{DN: "uid=o.petit," + ldapPeople, Password: "oscar directory password", Attrs: map[string][]string{
			"objectClass": {"person"}, "uid": {"o.petit"}, "cn": {"Oscar Petit"}, "memberOf": {ldapAdmins},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	return server, ca
}

func TestDirectoryPeopleSignInWithTheirPasswordAndADrydockFactor(t *testing.T) {
	a := newLocalApp(t)
	ctx := t.Context()
	server, ca := startDirectory(t)

	const password = "correct horse battery staple"
	link, err := a.db.RecoverAdministrator(ctx, "alice", "Alice Martin", store.AuditEvent{Actor: "test", Action: "authentication.recover", Outcome: store.OutcomeSuccess})
	if err != nil {
		t.Fatal(err)
	}
	aliceSecret := a.enroll("x#"+link, password)
	alice := []*http.Cookie{a.signIn("alice", password, aliceSecret, time.Now().Add(30*time.Second))}

	settings := map[string]any{
		"urls": []string{"ldaps://" + server.Addr()}, "ca": ca, "bindDN": "uid=svc-drydock,ou=services," + ldapBase,
		"password": "service secret", "userBase": ldapPeople, "userAttr": "uid", "userFilter": "(objectClass=person)",
		"groupMode": "memberof", "adminGroup": ldapAdmins,
	}
	if rec := a.send(alice, http.MethodPut, "/api/v1/ldap", settings); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "ldap_test_required") {
		t.Fatalf("saved without a test: %d %s", rec.Code, rec.Body)
	}
	var result api.LDAPTestResult
	rec := a.send(alice, http.MethodPost, "/api/v1/ldap/test", map[string]any{"settings": settings, "username": "o.petit", "password": "wrong"})
	_ = json.Unmarshal(rec.Body.Bytes(), &result)
	if result.Ok || result.Failed == nil || *result.Failed != api.LDAPTestResultFailedPassword {
		t.Fatalf("test with a wrong password: %s", rec.Body)
	}
	result = api.LDAPTestResult{}
	rec = a.send(alice, http.MethodPost, "/api/v1/ldap/test", map[string]any{"settings": settings, "username": "o.petit", "password": "oscar directory password"})
	_ = json.Unmarshal(rec.Body.Bytes(), &result)
	if !result.Ok || result.Person == nil || result.Person.Role == nil || *result.Person.Role != api.Admin || strings.Contains(rec.Body.String(), "oscar directory password") {
		t.Fatalf("test: %s", rec.Body)
	}
	if rec := a.send(alice, http.MethodPut, "/api/v1/ldap", settings); rec.Code != http.StatusOK {
		t.Fatalf("save: %d %s", rec.Code, rec.Body)
	}
	if rec := a.send(nil, http.MethodGet, "/auth/methods", nil); !strings.Contains(rec.Body.String(), `"ldap":true`) {
		t.Errorf("methods: %s", rec.Body)
	}

	// The first sign-in records the person, who has no second factor yet.
	first := a.send(nil, http.MethodPost, "/auth/password", map[string]string{"username": "O.Petit", "password": "oscar directory password"})
	wrong := a.send(nil, http.MethodPost, "/auth/password", map[string]string{"username": "o.petit", "password": "not it"})
	injected := a.send(nil, http.MethodPost, "/auth/password", map[string]string{"username": "*", "password": "oscar directory password"})
	if first.Code != http.StatusUnauthorized || first.Body.String() != wrong.Body.String() || injected.Code != http.StatusUnauthorized {
		t.Fatalf("first %d %s, wrong %d, injected %d", first.Code, first.Body, wrong.Code, injected.Code)
	}
	oscar, err := a.db.LocalAccount(ctx, "o.petit")
	if err != nil || !oscar.Directory || oscar.Enrolled || oscar.PasswordHash != "" {
		t.Fatalf("oscar = %+v, %v", oscar, err)
	}

	var issued api.AuthChangeResult
	rec = a.send(alice, http.MethodPost, "/api/v1/authentication/local-users/"+oscar.ID.String()+"/reset", nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &issued)
	if rec.Code != http.StatusOK || issued.Link == nil {
		t.Fatalf("link for oscar: %d %s", rec.Code, rec.Body)
	}
	token := (*issued.Link)[strings.Index(*issued.Link, "#")+1:]
	if rec := a.send(nil, http.MethodPost, "/auth/enroll/start", map[string]string{"token": token}); !strings.Contains(rec.Body.String(), `"directory":true`) {
		t.Fatalf("enroll start: %s", rec.Body)
	}
	badPassword := map[string]string{"token": token, "code": "000000"}
	badPassword["password"] = "a strong but local password"
	if rec := a.send(nil, http.MethodPost, "/auth/enroll/finish", badPassword); !strings.Contains(rec.Body.String(), "directory_password") {
		t.Errorf("enroll with another password: %d %s", rec.Code, rec.Body)
	}
	oscarSecret := a.enroll(*issued.Link, "oscar directory password")
	session := a.signIn("o.petit", "oscar directory password", oscarSecret, time.Now().Add(30*time.Second))
	if rec := a.send([]*http.Cookie{session}, http.MethodGet, "/api/v1/session", nil); !strings.Contains(rec.Body.String(), `"role":"admin"`) {
		t.Errorf("oscar's session: %s", rec.Body)
	}
	if stored, _ := a.db.LocalAccount(ctx, "o.petit"); stored.PasswordHash != "" {
		t.Error("a directory password was kept")
	}

	// A directory that does not answer is told apart, without detail.
	server.Close()
	if rec := a.send(nil, http.MethodPost, "/auth/password", map[string]string{"username": "o.petit", "password": "oscar directory password"}); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("directory down: %d %s", rec.Code, rec.Body)
	}
	// Local accounts do not depend on it.
	if rec := a.send(nil, http.MethodPost, "/auth/password", map[string]string{"username": "alice", "password": password}); rec.Code != http.StatusOK {
		t.Errorf("local account with the directory down: %d %s", rec.Code, rec.Body)
	}
}
