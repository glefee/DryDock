package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"drydock/internal/auth"
)

// LDAP directory changes.
const (
	ChangeLDAPServer = "ldap.server"
	ChangeLDAPRemove = "ldap.remove"
)

// LDAPDirectory is the directory set from the console. BindPassword is sealed.
type LDAPDirectory struct {
	ID           uuid.UUID
	BindPassword []byte
	LDAPPayload
	UpdatedBy string
	UpdatedAt time.Time
}

// LDAPPayload is what a directory change sets; the service password, when
// it changes, travels sealed beside the change.
type LDAPPayload struct {
	URLs          []string `json:"urls"`
	CA            string   `json:"ca,omitempty"`
	BindDN        string   `json:"bindDN"`
	UserBase      string   `json:"userBase"`
	UserAttr      string   `json:"userAttr"`
	UserFilter    string   `json:"userFilter,omitempty"`
	GroupMode     string   `json:"groupMode"`
	GroupBase     string   `json:"groupBase,omitempty"`
	AdminGroup    string   `json:"adminGroup,omitempty"`
	OperatorGroup string   `json:"operatorGroup,omitempty"`
	ViewerGroup   string   `json:"viewerGroup,omitempty"`
	KeepPassword  bool     `json:"keepPassword"`
}

const ldapColumns = `id, bind_password, urls, ca_pem, bind_dn, user_base, user_attr, user_filter, group_mode, group_base,
	admin_group, operator_group, viewer_group, updated_by, updated_at`

// LDAPDirectory returns the directory set from the console, or ErrNotFound.
func (s *Store) LDAPDirectory(ctx context.Context) (LDAPDirectory, error) {
	var d LDAPDirectory
	err := s.pool.QueryRow(ctx, `SELECT `+ldapColumns+` FROM ldap_directory`).Scan(
		&d.ID, &d.BindPassword, &d.URLs, &d.CA, &d.BindDN, &d.UserBase, &d.UserAttr, &d.UserFilter, &d.GroupMode, &d.GroupBase,
		&d.AdminGroup, &d.OperatorGroup, &d.ViewerGroup, &d.UpdatedBy, &d.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return LDAPDirectory{}, ErrNotFound
	}
	if err != nil {
		return LDAPDirectory{}, fmt.Errorf("read directory: %w", err)
	}
	return d, nil
}

func ldapEnabled(ctx context.Context, q rowQuerier) (bool, error) {
	var on bool
	err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM ldap_directory)`).Scan(&on)
	return on, err
}

// SignInMethods reports whether local accounts and the directory are on.
func (s *Store) SignInMethods(ctx context.Context) (local, ldap bool, err error) {
	if local, err = localAccountsEnabled(ctx, s.pool); err != nil {
		return false, false, fmt.Errorf("read sign-in methods: %w", err)
	}
	if ldap, err = ldapEnabled(ctx, s.pool); err != nil {
		return false, false, fmt.Errorf("read sign-in methods: %w", err)
	}
	return local, ldap, nil
}

func applyLDAP(ctx context.Context, tx pgx.Tx, c *AuthChange) error {
	if c.Action == ChangeLDAPRemove {
		if _, err := tx.Exec(ctx, `DELETE FROM ldap_directory`); err != nil {
			return err
		}
		return endDirectoryAccess(ctx, tx)
	}
	d := c.Payload.LDAP
	if d == nil || len(d.URLs) == 0 || (len(c.Sealed) == 0 && !d.KeepPassword) {
		return ErrInvalidReference
	}
	if d.KeepPassword {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM ldap_directory)`).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrInvalidReference
		}
	}
	c.TargetLabel = d.URLs[0]
	_, err := tx.Exec(ctx, `
		INSERT INTO ldap_directory (urls, ca_pem, bind_dn, bind_password, user_base, user_attr, user_filter, group_mode, group_base,
			admin_group, operator_group, viewer_group, updated_by)
		VALUES ($1, $2, $3, coalesce($4, ''::bytea), $5, $6, $7, $8, $9, $10, $11, $12, $13)
		ON CONFLICT (singleton) DO UPDATE SET urls = EXCLUDED.urls, ca_pem = EXCLUDED.ca_pem, bind_dn = EXCLUDED.bind_dn,
			user_base = EXCLUDED.user_base, user_attr = EXCLUDED.user_attr, user_filter = EXCLUDED.user_filter,
			group_mode = EXCLUDED.group_mode, group_base = EXCLUDED.group_base, admin_group = EXCLUDED.admin_group,
			operator_group = EXCLUDED.operator_group, viewer_group = EXCLUDED.viewer_group, updated_by = EXCLUDED.updated_by,
			updated_at = now(), bind_password = CASE WHEN $14 THEN ldap_directory.bind_password ELSE EXCLUDED.bind_password END`,
		d.URLs, d.CA, d.BindDN, c.Sealed, d.UserBase, d.UserAttr, d.UserFilter, d.GroupMode, d.GroupBase,
		d.AdminGroup, d.OperatorGroup, d.ViewerGroup, c.Proposer, d.KeepPassword)
	if err != nil {
		return err
	}
	// The sessions of directory accounts were opened under the former settings.
	return endDirectoryAccess(ctx, tx)
}

// endDirectoryAccess closes the sessions and challenges of directory accounts.
func endDirectoryAccess(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `DELETE FROM login_challenges c USING users u WHERE u.id = c.user_id AND u.from_directory`); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `DELETE FROM sessions s USING users u WHERE u.id = s.user_id AND u.from_directory`)
	return err
}

// DirectoryPerson is what the directory says of someone who just proved
// their password. An empty Role means no group gives one.
type DirectoryPerson struct {
	Username, Name, Email string
	Role                  auth.Role
}

// SyncDirectoryAccount records a directory person as an account, creating
// it on first sight, and returns it. A person who lost every role keeps the
// account without a role, and loses its sessions. ErrConflict reports a
// local account of the same name.
func (s *Store) SyncDirectoryAccount(ctx context.Context, p DirectoryPerson) (LocalAccount, error) {
	var role *string
	if p.Role != "" {
		r := string(p.Role)
		role = &r
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var (
			id        uuid.UUID
			directory bool
		)
		err := tx.QueryRow(ctx, `
			INSERT INTO users (issuer, subject, display_name, email, role, from_directory) VALUES ($1, $2, $3, $4, $5, true)
			ON CONFLICT (issuer, subject) DO UPDATE SET
				display_name = CASE WHEN users.from_directory THEN EXCLUDED.display_name ELSE users.display_name END,
				email = CASE WHEN users.from_directory THEN EXCLUDED.email ELSE users.email END,
				role = CASE WHEN users.from_directory THEN EXCLUDED.role ELSE users.role END
			RETURNING id, from_directory`, LocalIssuer, p.Username, p.Name, p.Email, role).Scan(&id, &directory)
		if err != nil {
			return err
		}
		if !directory {
			return ErrConflict
		}
		if role == nil {
			_, err = tx.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1`, id)
		}
		return err
	})
	if err != nil {
		return LocalAccount{}, passthrough("record directory account", err)
	}
	return s.LocalAccount(ctx, p.Username)
}
