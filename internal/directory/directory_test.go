package directory

import (
	"errors"
	"testing"

	"drydock/internal/auth"
	"drydock/internal/directory/ldaptest"
)

const (
	base   = "dc=example,dc=org"
	people = "ou=people," + base
	groups = "ou=groups," + base
	admins = "cn=drydock-admins," + groups
	ops    = "cn=exploitation," + groups
)

func entries() []ldaptest.Entry {
	return []ldaptest.Entry{
		{DN: "uid=svc-drydock,ou=services," + base, Password: "service secret"},
		{DN: "uid=o.petit," + people, Password: "oscar password", Attrs: map[string][]string{
			"objectClass": {"person"}, "uid": {"o.petit"}, "cn": {"Oscar Petit"}, "mail": {"oscar@example.org"}, "memberOf": {admins, ops},
		}},
		{DN: "uid=l.moreau," + people, Password: "lea password", Attrs: map[string][]string{
			"objectClass": {"person"}, "uid": {"l.moreau"}, "cn": {"Léa Moreau"}, "memberOf": {ops},
		}},
		{DN: "uid=nobody," + people, Password: "nobody password", Attrs: map[string][]string{
			"objectClass": {"person"}, "uid": {"nobody"}, "cn": {"No Body"},
		}},
		{DN: "uid=gone," + people, Password: "gone password", Attrs: map[string][]string{
			"objectClass": {"person"}, "uid": {"gone"}, "nsAccountLock": {"TRUE"}, "memberOf": {admins},
		}},
		{DN: admins, Attrs: map[string][]string{"objectClass": {"groupOfNames"}, "cn": {"drydock-admins"}, "member": {"uid=o.petit," + people}}},
		{DN: ops, Attrs: map[string][]string{"objectClass": {"groupOfNames"}, "cn": {"exploitation"}, "member": {"uid=o.petit," + people, "uid=l.moreau," + people}}},
	}
}

func start(t *testing.T, mode ldaptest.Mode) Config {
	t.Helper()
	config, ca, err := ldaptest.Certificate()
	if err != nil {
		t.Fatal(err)
	}
	server, err := ldaptest.Start("127.0.0.1:0", mode, config, entries())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	scheme := "ldap://"
	if mode == ldaptest.LDAPS {
		scheme = "ldaps://"
	}
	return Config{
		URLs: []string{scheme + server.Addr()}, CA: ca,
		BindDN: "uid=svc-drydock,ou=services," + base, BindPassword: "service secret",
		UserBase: people, UserAttr: "uid", UserFilter: "(&(objectClass=person)(!(nsAccountLock=TRUE)))",
		GroupMode: GroupsMemberOf, AdminGroup: admins, OperatorGroup: ops,
	}
}

func failedAt(err error) string {
	var s *StageError
	if errors.As(err, &s) {
		return s.Stage
	}
	return ""
}

func TestAuthenticateGivesTheHighestRoleOverLDAPSAndStartTLS(t *testing.T) {
	for _, mode := range []ldaptest.Mode{ldaptest.LDAPS, ldaptest.StartTLS} {
		c := start(t, mode)
		if err := c.Check(); err != nil {
			t.Fatal(err)
		}
		p, err := c.Authenticate("O.Petit", "oscar password")
		if err != nil || p.Role != auth.RoleAdmin || p.Name != "Oscar Petit" || p.Email != "oscar@example.org" || p.Username != "o.petit" {
			t.Fatalf("mode %d: %+v, %v", mode, p, err)
		}
		c.GroupMode, c.GroupBase = GroupsMember, groups
		if p, err := c.Authenticate("l.moreau", "lea password"); err != nil || p.Role != auth.RoleOperator {
			t.Errorf("mode %d, member groups: %+v, %v", mode, p, err)
		}
	}
}

func TestAuthenticateRefusesAtTheRightStage(t *testing.T) {
	c := start(t, ldaptest.LDAPS)
	cases := []struct {
		name, username, password, stage string
	}{
		{"wrong password", "o.petit", "not it", StagePassword},
		{"empty password, an unauthenticated bind", "o.petit", "", StagePassword},
		{"unknown person", "x.inconnu", "whatever", StageSearch},
		{"filter injection", "*)(uid=*", "oscar password", StageSearch},
		{"locked by the filter", "gone", "gone password", StageSearch},
		{"no role", "nobody", "nobody password", StageGroups},
	}
	for _, tc := range cases {
		if _, err := c.Authenticate(tc.username, tc.password); failedAt(err) != tc.stage {
			t.Errorf("%s: %v, want stage %s", tc.name, err, tc.stage)
		}
	}
	if _, err := c.Authenticate("nobody", "nobody password"); !errors.Is(err, ErrNoRole) {
		t.Errorf("no role: %v", err)
	}

	wrong := c
	wrong.BindPassword = "not the service secret"
	if _, err := wrong.Authenticate("o.petit", "oscar password"); failedAt(err) != StageBind {
		t.Errorf("service account: %v", err)
	}
	untrusted := c
	untrusted.CA = ""
	if _, err := untrusted.Authenticate("o.petit", "oscar password"); failedAt(err) != StageTLS {
		t.Errorf("unknown authority: %v", err)
	}
	closed := c
	closed.URLs = []string{"ldaps://127.0.0.1:1"}
	if _, err := closed.Authenticate("o.petit", "oscar password"); failedAt(err) != StageReach {
		t.Errorf("closed port: %v", err)
	}
	fallback := c
	fallback.URLs = []string{"ldaps://127.0.0.1:1", c.URLs[0]}
	if _, err := fallback.Authenticate("o.petit", "oscar password"); err != nil {
		t.Errorf("second address: %v", err)
	}
}

func TestStartTLSIsRequired(t *testing.T) {
	c := start(t, ldaptest.Plain)
	if _, err := c.Authenticate("o.petit", "oscar password"); failedAt(err) != StageTLS {
		t.Errorf("cleartext directory: %v", err)
	}
}

func TestCheckRefusesWhatCannotBeUsed(t *testing.T) {
	ok := start(t, ldaptest.LDAPS)
	cases := map[string]func(c *Config){
		"scheme":   func(c *Config) { c.URLs = []string{"http://dir.example.org"} },
		"no url":   func(c *Config) { c.URLs = nil },
		"bind dn":  func(c *Config) { c.BindDN = "not a dn" },
		"password": func(c *Config) { c.BindPassword = "" },
		"attr":     func(c *Config) { c.UserAttr = "uid)(x" },
		"filter":   func(c *Config) { c.UserFilter = "(objectClass=person" },
		"mode":     func(c *Config) { c.GroupMode = "nested" },
		"base":     func(c *Config) { c.GroupMode, c.GroupBase = GroupsMember, "" },
		"no role":  func(c *Config) { c.AdminGroup, c.OperatorGroup, c.ViewerGroup = "", "", "" },
		"ca":       func(c *Config) { c.CA = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----" },
	}
	for name, change := range cases {
		c := ok
		change(&c)
		if err := c.Check(); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
