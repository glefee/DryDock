// Package auth holds the identity and authorisation model of Drydock.
package auth

import (
	"fmt"
	"time"

	"github.com/google/uuid"
)

// Role is an ordered level of rights.
type Role string

// The roles, from least to most privileged.
const (
	RoleViewer   Role = "viewer"
	RoleOperator Role = "operator"
	RoleAdmin    Role = "admin"
)

var rank = map[Role]int{RoleViewer: 1, RoleOperator: 2, RoleAdmin: 3}

// ParseRole converts a stored or submitted value into a Role.
func ParseRole(value string) (Role, error) {
	role := Role(value)
	if rank[role] == 0 {
		return "", fmt.Errorf("unknown role %q", value)
	}
	return role, nil
}

// Allows reports whether r includes required.
func (r Role) Allows(required Role) bool {
	return rank[r] != 0 && rank[required] != 0 && rank[r] >= rank[required]
}

// Principal is the authenticated caller of a request.
type Principal struct {
	UserID  uuid.UUID
	Name    string
	Email   string
	Role    Role
	TokenID *uuid.UUID
	// AuthenticatedAt is when the person of a session proved who they are;
	// nil for an API token or when the provider did not say.
	AuthenticatedAt *time.Time
}

// Label names the principal in the audit log.
func (p Principal) Label() string {
	switch {
	case p.Email != "":
		return p.Email
	case p.Name != "":
		return p.Name
	default:
		return p.UserID.String()
	}
}

// RoleMapping assigns a role to the members of identity-provider groups.
type RoleMapping struct {
	Admin    []string
	Operator []string
	Viewer   []string
}

// RoleFor returns the highest role granted by groups, if any.
func (m RoleMapping) RoleFor(groups []string) (Role, bool) {
	member := make(map[string]bool, len(groups))
	for _, group := range groups {
		member[group] = true
	}
	for _, candidate := range []struct {
		role   Role
		groups []string
	}{{RoleAdmin, m.Admin}, {RoleOperator, m.Operator}, {RoleViewer, m.Viewer}} {
		for _, group := range candidate.groups {
			if group != "" && member[group] {
				return candidate.role, true
			}
		}
	}
	return "", false
}
