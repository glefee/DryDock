package auth

import "testing"

func TestRoleAllows(t *testing.T) {
	tests := []struct {
		have, need Role
		want       bool
	}{
		{RoleViewer, RoleViewer, true},
		{RoleViewer, RoleOperator, false},
		{RoleViewer, RoleAdmin, false},
		{RoleOperator, RoleViewer, true},
		{RoleOperator, RoleOperator, true},
		{RoleOperator, RoleAdmin, false},
		{RoleAdmin, RoleViewer, true},
		{RoleAdmin, RoleAdmin, true},
		{"", RoleViewer, false},
		{"root", RoleViewer, false},
		{RoleAdmin, "", false},
		{RoleAdmin, "superuser", false},
	}
	for _, tt := range tests {
		if got := tt.have.Allows(tt.need); got != tt.want {
			t.Errorf("%q.Allows(%q) = %v, want %v", tt.have, tt.need, got, tt.want)
		}
	}
}

func TestParseRole(t *testing.T) {
	for _, valid := range []string{"viewer", "operator", "admin"} {
		if _, err := ParseRole(valid); err != nil {
			t.Errorf("ParseRole(%q): %v", valid, err)
		}
	}
	for _, invalid := range []string{"", "Admin", "root", "admin "} {
		if _, err := ParseRole(invalid); err == nil {
			t.Errorf("ParseRole(%q) succeeded, want an error", invalid)
		}
	}
}

func TestRoleMapping(t *testing.T) {
	mapping := RoleMapping{Admin: []string{"drydock-admins"}, Operator: []string{"ops", "sre"}, Viewer: []string{"staff"}}
	tests := []struct {
		groups []string
		want   Role
		ok     bool
	}{
		{[]string{"drydock-admins"}, RoleAdmin, true},
		{[]string{"staff", "sre"}, RoleOperator, true},
		{[]string{"staff", "ops", "drydock-admins"}, RoleAdmin, true},
		{[]string{"staff"}, RoleViewer, true},
		{[]string{"other"}, "", false},
		{nil, "", false},
		{[]string{""}, "", false},
	}
	for _, tt := range tests {
		got, ok := mapping.RoleFor(tt.groups)
		if got != tt.want || ok != tt.ok {
			t.Errorf("RoleFor(%v) = %q, %v; want %q, %v", tt.groups, got, ok, tt.want, tt.ok)
		}
	}

	if _, ok := (RoleMapping{}).RoleFor([]string{"anything"}); ok {
		t.Error("an empty mapping granted a role")
	}
	if _, ok := (RoleMapping{Admin: []string{""}}).RoleFor([]string{""}); ok {
		t.Error("an empty group name granted a role")
	}
}

func TestPrincipalLabel(t *testing.T) {
	if got := (Principal{Email: "a@example.org", Name: "Alice"}).Label(); got != "a@example.org" {
		t.Errorf("Label = %q, want the email", got)
	}
	if got := (Principal{Name: "Alice"}).Label(); got != "Alice" {
		t.Errorf("Label = %q, want the name", got)
	}
}
