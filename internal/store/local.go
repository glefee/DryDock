package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"drydock/internal/auth"
)

// LocalIssuer is the issuer of the accounts Drydock keeps itself.
const LocalIssuer = "drydock:local"

// Lifetimes and thresholds of local accounts.
const (
	LinkLifetime      = 24 * time.Hour
	ChallengeLifetime = 5 * time.Minute
	ChangeLifetime    = 24 * time.Hour
	LockThreshold     = 5
	lockBase          = 15 * time.Minute
	lockMax           = 24 * time.Hour
	linkPrefix        = "ddl_"
	challengePrefix   = "ddc_"
)

// Errors of local accounts and authentication changes.
var (
	// ErrLastAdmin reports a change that would leave no administrator able to sign in.
	ErrLastAdmin = errors.New("the change would leave no administrator")
	// ErrOwnChange reports a change approved by the person who proposed it.
	ErrOwnChange = errors.New("a change is approved by someone else than its author")
)

// Authentication changes.
const (
	ChangeLocalAccounts = "local_accounts"
	ChangeCreateUser    = "user.create"
	ChangeResetUser     = "user.reset"
	ChangeUserRole      = "user.role"
	ChangeDeleteUser    = "user.delete"
)

// Outcomes of an authentication change.
const (
	ChangePending  = "pending"
	ChangeApproved = "approved"
	ChangeRejected = "rejected"
	ChangeExpired  = "expired"
)

// LocalAccount is an account Drydock keeps itself. TOTPSecret is sealed.
type LocalAccount struct {
	ID           uuid.UUID
	Username     string
	Name         string
	Email        string
	Role         auth.Role
	PasswordHash string
	TOTPSecret   []byte
	TOTPStep     int64
	FailedLogins int
	LockedUntil  *time.Time
	Blocked      bool
	LastLoginAt  *time.Time
	// Directory reports an account whose password the directory checks and
	// whose role comes from its groups; NoRole, that no group gives one.
	Directory bool
	NoRole    bool
	// Enrolled reports whether the account has a password and a second factor.
	Enrolled bool
	// LinkPurpose and LinkExpiresAt describe the pending link, if any.
	LinkPurpose   string
	LinkExpiresAt *time.Time
	// Keys counts the security keys of the account.
	Keys int
}

// Locked reports whether failed logins keep the account closed at now.
func (a LocalAccount) Locked(now time.Time) bool {
	return a.LockedUntil != nil && a.LockedUntil.After(now)
}

// CredentialLink is a one-time link to choose credentials.
type CredentialLink struct {
	UserID     uuid.UUID
	Username   string
	Name       string
	Purpose    string
	ExpiresAt  time.Time
	TOTPSecret []byte
	Directory  bool
}

// AuthChangePayload is what a change sets.
type AuthChangePayload struct {
	Enabled  *bool          `json:"enabled,omitempty"`
	Username string         `json:"username,omitempty"`
	Name     string         `json:"name,omitempty"`
	Email    string         `json:"email,omitempty"`
	Role     auth.Role      `json:"role,omitempty"`
	Mail     *MailPayload   `json:"mail,omitempty"`
	LDAP     *LDAPPayload   `json:"ldap,omitempty"`
	Sessions *SessionPolicy `json:"sessions,omitempty"`
	// Directory creates an account whose password the directory checks.
	Directory bool `json:"directory,omitempty"`
}

// AuthChange is a change of the authentication, applied or waiting for a
// second administrator.
type AuthChange struct {
	ID          uuid.UUID
	Action      string
	TargetID    *uuid.UUID
	TargetLabel string
	Payload     AuthChangePayload
	// Sealed is a secret the change sets, such as a mail password.
	Sealed     []byte
	ProposedBy uuid.UUID
	Proposer   string
	ProposedAt time.Time
	ExpiresAt  time.Time
	Decider    string
	DecidedAt  *time.Time
	Outcome    string
}

// AuthChangeResult is what applying a change produced.
type AuthChangeResult struct {
	UserID uuid.UUID
	// Link is the secret of the credential link the change issued, if any.
	Link string
}

// LocalAccountsEnabled reports whether people may sign in with a local account.
func (s *Store) LocalAccountsEnabled(ctx context.Context) (bool, error) {
	enabled, err := localAccountsEnabled(ctx, s.pool)
	if err != nil {
		return false, fmt.Errorf("read local accounts setting: %w", err)
	}
	return enabled, nil
}

type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func localAccountsEnabled(ctx context.Context, q rowQuerier) (bool, error) {
	var value []byte
	err := q.QueryRow(ctx, `SELECT value FROM settings WHERE key = 'local_accounts'`).Scan(&value)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var enabled bool
	err = json.Unmarshal(value, &enabled)
	return enabled, err
}

const localAccountColumns = `
	u.id, u.subject, u.display_name, u.email, coalesce(u.role, 'viewer'), coalesce(u.password_hash, ''),
	u.totp_secret, u.totp_step, u.failed_logins, u.locked_until, u.blocked, u.last_login_at,
	coalesce(l.purpose, ''), l.expires_at, u.from_directory, u.role IS NULL,
	(SELECT count(*) FROM security_keys k WHERE k.user_id = u.id)`

const localAccountJoin = `
	FROM users u
	LEFT JOIN LATERAL (
		SELECT purpose, expires_at FROM credential_links
		WHERE user_id = u.id AND used_at IS NULL AND expires_at > now()
		ORDER BY created_at DESC LIMIT 1
	) l ON true`

func scanLocalAccount(row pgx.Row) (LocalAccount, error) {
	var (
		a    LocalAccount
		role string
	)
	err := row.Scan(&a.ID, &a.Username, &a.Name, &a.Email, &role, &a.PasswordHash,
		&a.TOTPSecret, &a.TOTPStep, &a.FailedLogins, &a.LockedUntil, &a.Blocked, &a.LastLoginAt,
		&a.LinkPurpose, &a.LinkExpiresAt, &a.Directory, &a.NoRole, &a.Keys)
	if err != nil {
		return LocalAccount{}, err
	}
	a.Enrolled = (a.PasswordHash != "" || a.Directory) && len(a.TOTPSecret) > 0
	a.Role, err = auth.ParseRole(role)
	return a, err
}

// LocalAccount returns the account of a user name, or ErrNotFound.
func (s *Store) LocalAccount(ctx context.Context, username string) (LocalAccount, error) {
	a, err := scanLocalAccount(s.pool.QueryRow(ctx, `SELECT `+localAccountColumns+localAccountJoin+`
		WHERE u.issuer = $1 AND u.subject = $2`, LocalIssuer, username))
	if errors.Is(err, pgx.ErrNoRows) {
		return LocalAccount{}, ErrNotFound
	}
	if err != nil {
		return LocalAccount{}, fmt.Errorf("read local account: %w", err)
	}
	return a, nil
}

// LocalAccountByID returns the local or directory account of a user, or ErrNotFound.
func (s *Store) LocalAccountByID(ctx context.Context, id uuid.UUID) (LocalAccount, error) {
	a, err := scanLocalAccount(s.pool.QueryRow(ctx, `SELECT `+localAccountColumns+localAccountJoin+`
		WHERE u.issuer = $1 AND u.id = $2`, LocalIssuer, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return LocalAccount{}, ErrNotFound
	}
	if err != nil {
		return LocalAccount{}, fmt.Errorf("read local account: %w", err)
	}
	return a, nil
}

// ListLocalAccounts returns the local accounts, without their secrets.
func (s *Store) ListLocalAccounts(ctx context.Context) ([]LocalAccount, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+localAccountColumns+localAccountJoin+`
		WHERE u.issuer = $1 ORDER BY u.subject`, LocalIssuer)
	if err != nil {
		return nil, fmt.Errorf("list local accounts: %w", err)
	}
	accounts, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (LocalAccount, error) {
		a, err := scanLocalAccount(row)
		a.PasswordHash, a.TOTPSecret = "", nil
		return a, err
	})
	if err != nil {
		return nil, fmt.Errorf("list local accounts: %w", err)
	}
	return accounts, nil
}

// lockDuration is how long an account stays closed after failed logins.
func lockDuration(failed int) time.Duration {
	if failed < LockThreshold {
		return 0
	}
	d := lockBase
	for range failed - LockThreshold {
		if d *= 2; d >= lockMax {
			return lockMax
		}
	}
	return d
}

// RecordFailedLogin counts a failed password or code and closes the account
// once failures reach LockThreshold. It returns when the account reopens.
func (s *Store) RecordFailedLogin(ctx context.Context, userID uuid.UUID, event AuditEvent) (*time.Time, error) {
	var lockedUntil *time.Time
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		var failed int
		err := tx.QueryRow(ctx, `
			UPDATE users SET failed_logins = failed_logins + 1 WHERE id = $1 AND issuer = $2
			RETURNING failed_logins, subject`, userID, LocalIssuer).Scan(&failed, &event.Target)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		event.Detail = map[string]string{"failures": strconv.Itoa(failed)}
		if d := lockDuration(failed); d > 0 {
			var until time.Time
			if err := tx.QueryRow(ctx, `UPDATE users SET locked_until = now() + $2::interval WHERE id = $1 RETURNING locked_until`,
				userID, d.String()).Scan(&until); err != nil {
				return err
			}
			lockedUntil = &until
			event.Detail["locked_until"] = until.UTC().Format(time.RFC3339)
		}
		return nil
	})
	if err != nil {
		return nil, passthrough("record failed login", err)
	}
	return lockedUntil, nil
}

// CreateLoginChallenge records a checked password and returns the secret that
// lets the second factor complete the login.
func (s *Store) CreateLoginChallenge(ctx context.Context, userID uuid.UUID) (string, error) {
	secret := newSecret(challengePrefix)
	_, err := s.pool.Exec(ctx, `
		WITH gone AS (DELETE FROM login_challenges WHERE expires_at <= now())
		INSERT INTO login_challenges (id_hash, user_id, expires_at) VALUES ($1, $2, now() + $3::interval)`,
		hashSecret(secret), userID, ChallengeLifetime.String())
	if err != nil {
		return "", fmt.Errorf("create login challenge: %w", err)
	}
	return secret, nil
}

// ChallengeAccount returns the account a live challenge belongs to, or ErrNotFound.
func (s *Store) ChallengeAccount(ctx context.Context, secret string) (LocalAccount, error) {
	a, err := scanLocalAccount(s.pool.QueryRow(ctx, `SELECT `+localAccountColumns+localAccountJoin+`
		JOIN login_challenges c ON c.user_id = u.id
		WHERE c.id_hash = $1 AND c.expires_at > now() AND u.issuer = $2`, hashSecret(secret), LocalIssuer))
	if errors.Is(err, pgx.ErrNoRows) {
		return LocalAccount{}, ErrNotFound
	}
	if err != nil {
		return LocalAccount{}, fmt.Errorf("read login challenge: %w", err)
	}
	return a, nil
}

// CompleteLocalLogin consumes a challenge and opens a session. With a code,
// it records its time step so that it is never accepted again; with a
// security key, it records the updated key. It returns ErrNotFound for a
// used challenge or code, an unknown key, or local accounts turned off.
func (s *Store) CompleteLocalLogin(ctx context.Context, challenge string, step int64, key *KeyUse, event AuditEvent) (string, error) {
	secret := newSecret(sessionPrefix)
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		var userID uuid.UUID
		err := tx.QueryRow(ctx, `DELETE FROM login_challenges WHERE id_hash = $1 AND expires_at > now() RETURNING user_id`,
			hashSecret(challenge)).Scan(&userID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		open, err := methodOpen(ctx, tx, userID)
		if err != nil {
			return err
		}
		if !open {
			return ErrNotFound
		}
		var role string
		err = tx.QueryRow(ctx, `
			UPDATE users SET totp_step = CASE WHEN $4 THEN totp_step ELSE $2 END,
				failed_logins = 0, locked_until = NULL, last_login_at = now(), last_role = role
			WHERE id = $1 AND issuer = $3 AND ($4 OR totp_step < $2) AND role IS NOT NULL AND NOT blocked
			  AND (locked_until IS NULL OR locked_until <= now())
			RETURNING role, subject`, userID, step, LocalIssuer, key != nil).Scan(&role, &event.Target)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		factor := "totp"
		if key != nil {
			factor = "key"
			tag, err := tx.Exec(ctx, `UPDATE security_keys SET credential = $1, last_used_at = now() WHERE id = $2 AND user_id = $3`,
				key.Credential, key.ID, userID)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return ErrNotFound
			}
		}
		event.ActorID = &userID
		event.Detail = map[string]string{"role": role, "method": "local", "factor": factor}
		if directory, _ := isDirectory(ctx, tx, userID); directory {
			event.Detail["method"] = "ldap"
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO sessions (id_hash, user_id, role, expires_at, authenticated_at)
			SELECT $1, $2, $3, now() + lifetime, now() FROM session_policy`,
			hashSecret(secret), userID, role)
		return err
	})
	if err != nil {
		return "", passthrough("complete local login", err)
	}
	return secret, nil
}

// UnlockLocalAccount reopens an account closed by failed logins.
func (s *Store) UnlockLocalAccount(ctx context.Context, userID uuid.UUID, event AuditEvent) error {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = $1 AND issuer = $2 RETURNING subject`,
			userID, LocalIssuer).Scan(&event.Target)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return passthrough("unlock local account", err)
}

// CredentialLink returns a live link, or ErrNotFound.
func (s *Store) CredentialLink(ctx context.Context, secret string) (CredentialLink, error) {
	var l CredentialLink
	err := s.pool.QueryRow(ctx, `
		SELECT l.user_id, u.subject, u.display_name, l.purpose, l.expires_at, l.totp_secret, u.from_directory
		FROM credential_links l JOIN users u ON u.id = l.user_id
		WHERE l.id_hash = $1 AND l.used_at IS NULL AND l.expires_at > now() AND u.issuer = $2 AND NOT u.blocked`,
		hashSecret(secret), LocalIssuer).Scan(&l.UserID, &l.Username, &l.Name, &l.Purpose, &l.ExpiresAt, &l.TOTPSecret, &l.Directory)
	if errors.Is(err, pgx.ErrNoRows) {
		return CredentialLink{}, ErrNotFound
	}
	if err != nil {
		return CredentialLink{}, fmt.Errorf("read credential link: %w", err)
	}
	return l, nil
}

// OfferTOTP attaches a sealed second-factor secret to a link that has none,
// and returns the one the link holds from then on.
func (s *Store) OfferTOTP(ctx context.Context, secret string, sealed []byte) ([]byte, error) {
	var held []byte
	err := s.pool.QueryRow(ctx, `
		UPDATE credential_links SET totp_secret = coalesce(totp_secret, $2)
		WHERE id_hash = $1 AND used_at IS NULL AND expires_at > now() RETURNING totp_secret`,
		hashSecret(secret), sealed).Scan(&held)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("offer second factor: %w", err)
	}
	return held, nil
}

// FinishEnrollment consumes a link: it sets the password and the second
// factor the link offered, and ends the sessions of the account. A
// directory account keeps no password: passwordHash is empty.
func (s *Store) FinishEnrollment(ctx context.Context, secret, passwordHash string, step int64, event AuditEvent) error {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		var (
			userID  uuid.UUID
			purpose string
		)
		err := tx.QueryRow(ctx, `
			UPDATE credential_links SET used_at = now()
			WHERE id_hash = $1 AND used_at IS NULL AND expires_at > now() AND totp_secret IS NOT NULL
			RETURNING user_id, purpose`, hashSecret(secret)).Scan(&userID, &purpose)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `
			UPDATE users u SET password_hash = NULLIF($2, ''), totp_secret = l.totp_secret, totp_step = $3, failed_logins = 0, locked_until = NULL
			FROM credential_links l
			WHERE u.id = $1 AND l.id_hash = $4 AND u.issuer = $5 AND NOT u.blocked AND u.from_directory = ($2 = '')
			RETURNING u.subject`, userID, passwordHash, step, hashSecret(secret), LocalIssuer).Scan(&event.Target)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		event.ActorID = &userID
		event.Detail = map[string]string{"purpose": purpose}
		if _, err := tx.Exec(ctx, `DELETE FROM credential_links WHERE user_id = $1 AND used_at IS NULL`, userID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1`, userID)
		return err
	})
	return passthrough("finish enrollment", err)
}

// ActiveAdministrators counts the administrators able to sign in: local
// administrators with credentials, while local accounts are on, and the
// people whose last sign-in through the identity provider was as administrator.
func (s *Store) ActiveAdministrators(ctx context.Context) (int, error) {
	n, err := activeAdministrators(ctx, s.pool)
	if err != nil {
		return 0, fmt.Errorf("count administrators: %w", err)
	}
	return n, nil
}

func activeAdministrators(ctx context.Context, q rowQuerier) (int, error) {
	local, err := localAccountsEnabled(ctx, q)
	if err != nil {
		return 0, err
	}
	directory, err := ldapEnabled(ctx, q)
	if err != nil {
		return 0, err
	}
	var n int
	err = q.QueryRow(ctx, `
		SELECT count(*) FROM users
		WHERE NOT blocked AND (
			(issuer = $1 AND role = 'admin' AND totp_secret IS NOT NULL AND (
				(NOT from_directory AND $2 AND password_hash IS NOT NULL) OR (from_directory AND $3)))
			OR (issuer <> $1 AND last_role = 'admin'))`, LocalIssuer, local, directory).Scan(&n)
	return n, err
}

// methodOpen reports whether the way an account signs in is turned on.
func methodOpen(ctx context.Context, q rowQuerier, userID uuid.UUID) (bool, error) {
	directory, err := isDirectory(ctx, q, userID)
	if err != nil {
		return false, err
	}
	if directory {
		return ldapEnabled(ctx, q)
	}
	return localAccountsEnabled(ctx, q)
}

func isDirectory(ctx context.Context, q rowQuerier, userID uuid.UUID) (bool, error) {
	var directory bool
	err := q.QueryRow(ctx, `SELECT from_directory FROM users WHERE id = $1`, userID).Scan(&directory)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, ErrNotFound
	}
	return directory, err
}

// ProposeAuthChange records a change for a second administrator to decide.
// The change is tried first, and refused if it could not be applied now.
func (s *Store) ProposeAuthChange(ctx context.Context, c AuthChange, event AuditEvent) (AuthChange, error) {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		if err := tryAuthChange(ctx, tx, c); err != nil {
			return err
		}
		c.ID, c.Outcome = uuid.New(), ChangePending
		if err := insertAuthChange(ctx, tx, &c, ChangeLifetime); err != nil {
			return err
		}
		event.Target = c.TargetLabel
		event.Detail = changeDetail(c)
		return nil
	})
	if err != nil {
		return AuthChange{}, passthrough("propose authentication change", err)
	}
	return c, nil
}

// ApplyAuthChange applies a change at once, as the only administrator may.
func (s *Store) ApplyAuthChange(ctx context.Context, c AuthChange, event AuditEvent) (AuthChange, AuthChangeResult, error) {
	var result AuthChangeResult
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		c.ID, c.Outcome, c.Decider = uuid.New(), ChangeApproved, c.Proposer
		var err error
		if result, err = applyAuthChange(ctx, tx, &c); err != nil {
			return err
		}
		if err := insertAuthChange(ctx, tx, &c, 0); err != nil {
			return err
		}
		event.Target = c.TargetLabel
		event.Detail = changeDetail(c)
		return nil
	})
	if err != nil {
		return AuthChange{}, AuthChangeResult{}, passthrough("apply authentication change", err)
	}
	return c, result, nil
}

// DecideAuthChange approves or rejects a pending change. Only someone else
// than its author approves it; the author may withdraw it.
func (s *Store) DecideAuthChange(ctx context.Context, id uuid.UUID, approve bool, deciderID uuid.UUID, decider string, event AuditEvent) (AuthChange, AuthChangeResult, error) {
	var (
		c      AuthChange
		result AuthChangeResult
	)
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		var err error
		c, err = scanAuthChange(tx.QueryRow(ctx, `SELECT `+authChangeColumns+` FROM auth_changes WHERE id = $1 FOR UPDATE`, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if c.Outcome != ChangePending || !c.ExpiresAt.After(time.Now()) {
			return ErrExpired
		}
		if approve && c.ProposedBy == deciderID {
			return ErrOwnChange
		}
		c.Outcome = ChangeRejected
		if approve {
			c.Outcome = ChangeApproved
			if result, err = applyAuthChange(ctx, tx, &c); err != nil {
				return err
			}
		}
		err = tx.QueryRow(ctx, `
			UPDATE auth_changes SET outcome = $2, decided_by = $3, decider = $4, decided_at = now(), target_id = $5, target_label = $6
			WHERE id = $1 RETURNING decided_at`, id, c.Outcome, deciderID, decider, c.TargetID, c.TargetLabel).Scan(&c.DecidedAt)
		c.Decider = decider
		event.Target = c.TargetLabel
		event.Detail = changeDetail(c)
		return err
	})
	if err != nil {
		return AuthChange{}, AuthChangeResult{}, passthrough("decide authentication change", err)
	}
	return c, result, nil
}

// ListAuthChanges returns the pending changes and the latest decided ones.
func (s *Store) ListAuthChanges(ctx context.Context, limit int) ([]AuthChange, error) {
	if _, err := s.pool.Exec(ctx, `
		UPDATE auth_changes SET outcome = 'expired' WHERE outcome = 'pending' AND expires_at <= now()`); err != nil {
		return nil, fmt.Errorf("expire authentication changes: %w", err)
	}
	rows, err := s.pool.Query(ctx, `SELECT `+authChangeColumns+` FROM auth_changes
		ORDER BY outcome = 'pending' DESC, coalesce(decided_at, proposed_at) DESC, id LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("list authentication changes: %w", err)
	}
	changes, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (AuthChange, error) { return scanAuthChange(row) })
	if err != nil {
		return nil, fmt.Errorf("list authentication changes: %w", err)
	}
	return changes, nil
}

// RecoverAdministrator turns local accounts on and makes username a local
// administrator without credentials, for when nobody can sign in any more.
// It returns the secret of the link that sets the credentials.
func (s *Store) RecoverAdministrator(ctx context.Context, username, name string, event AuditEvent) (string, error) {
	var link string
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		if err := setLocalAccounts(ctx, tx, true, event.Actor); err != nil {
			return err
		}
		var userID uuid.UUID
		err := tx.QueryRow(ctx, `
			INSERT INTO users (issuer, subject, display_name, role) VALUES ($1, $2, $3, 'admin')
			ON CONFLICT (issuer, subject) DO UPDATE SET role = 'admin', blocked = false,
				password_hash = NULL, totp_secret = NULL, totp_step = 0, failed_logins = 0, locked_until = NULL
			RETURNING id`, LocalIssuer, username, name).Scan(&userID)
		if err != nil {
			return err
		}
		if err := endAccess(ctx, tx, userID); err != nil {
			return err
		}
		link, err = issueLink(ctx, tx, userID, "reset", event.Actor)
		event.Target = username
		return err
	})
	if err != nil {
		return "", fmt.Errorf("recover administrator: %w", err)
	}
	return link, nil
}

const authChangeColumns = `id, action, target_id, target_label, payload, sealed, proposed_by, proposer, proposed_at, expires_at, decider, decided_at, outcome`

func scanAuthChange(row pgx.Row) (AuthChange, error) {
	var (
		c       AuthChange
		payload []byte
	)
	err := row.Scan(&c.ID, &c.Action, &c.TargetID, &c.TargetLabel, &payload, &c.Sealed, &c.ProposedBy, &c.Proposer,
		&c.ProposedAt, &c.ExpiresAt, &c.Decider, &c.DecidedAt, &c.Outcome)
	if err != nil {
		return AuthChange{}, err
	}
	err = json.Unmarshal(payload, &c.Payload)
	return c, err
}

func insertAuthChange(ctx context.Context, tx pgx.Tx, c *AuthChange, lifetime time.Duration) error {
	payload, err := json.Marshal(c.Payload)
	if err != nil {
		return err
	}
	return tx.QueryRow(ctx, `
		INSERT INTO auth_changes (id, action, target_id, target_label, payload, proposed_by, proposer, expires_at,
			outcome, decided_by, decider, decided_at, sealed)
		VALUES ($1, $2, $3, $4, $5, $6, $7, now() + $8::interval, $9,
			CASE WHEN $9 = 'pending' THEN NULL ELSE $6::uuid END,
			CASE WHEN $9 = 'pending' THEN '' ELSE $7 END,
			CASE WHEN $9 = 'pending' THEN NULL ELSE now() END, $10)
		RETURNING proposed_at, expires_at, decided_at`,
		c.ID, c.Action, c.TargetID, c.TargetLabel, payload, c.ProposedBy, c.Proposer, lifetime.String(), c.Outcome, c.Sealed,
	).Scan(&c.ProposedAt, &c.ExpiresAt, &c.DecidedAt)
}

func changeDetail(c AuthChange) map[string]string {
	detail := map[string]string{"change": c.ID.String(), "action": c.Action, "outcome": c.Outcome}
	if c.Payload.Enabled != nil {
		detail["enabled"] = strconv.FormatBool(*c.Payload.Enabled)
	}
	if c.Payload.Role != "" {
		detail["role"] = string(c.Payload.Role)
	}
	return detail
}

// tryAuthChange applies a change inside a savepoint and undoes it.
func tryAuthChange(ctx context.Context, tx pgx.Tx, c AuthChange) error {
	trial, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = trial.Rollback(ctx) }()
	_, err = applyAuthChange(ctx, trial, &c)
	return err
}

// applyAuthChange carries out a change, then refuses it if no administrator
// could sign in afterwards.
func applyAuthChange(ctx context.Context, tx pgx.Tx, c *AuthChange) (AuthChangeResult, error) {
	var (
		result AuthChangeResult
		err    error
	)
	switch c.Action {
	case ChangeLocalAccounts:
		if c.Payload.Enabled == nil {
			return result, ErrInvalidReference
		}
		err = setLocalAccounts(ctx, tx, *c.Payload.Enabled, c.Proposer)
	case ChangeCreateUser:
		err = tx.QueryRow(ctx, `
			INSERT INTO users (issuer, subject, display_name, email, role, from_directory)
			VALUES ($1, $2, $3, $4, CASE WHEN $6 THEN NULL ELSE $5 END, $6)
			ON CONFLICT (issuer, subject) DO NOTHING RETURNING id`,
			LocalIssuer, c.Payload.Username, c.Payload.Name, c.Payload.Email, string(c.Payload.Role), c.Payload.Directory).Scan(&result.UserID)
		if errors.Is(err, pgx.ErrNoRows) {
			return result, ErrConflict
		}
		if err == nil {
			c.TargetID, c.TargetLabel = &result.UserID, c.Payload.Username
			result.Link, err = issueLink(ctx, tx, result.UserID, "enroll", c.Proposer)
		}
	case ChangeResetUser, ChangeUserRole, ChangeDeleteUser:
		if c.TargetID == nil {
			return result, ErrNotFound
		}
		result.UserID = *c.TargetID
		var tag string
		switch c.Action {
		case ChangeResetUser:
			err = tx.QueryRow(ctx, `
				UPDATE users SET password_hash = NULL, totp_secret = NULL, totp_step = 0, failed_logins = 0, locked_until = NULL
				WHERE id = $1 AND issuer = $2 RETURNING subject`, *c.TargetID, LocalIssuer).Scan(&tag)
			if err == nil {
				_, err = tx.Exec(ctx, `DELETE FROM security_keys WHERE user_id = $1`, *c.TargetID)
			}
		case ChangeUserRole:
			err = tx.QueryRow(ctx, `UPDATE users SET role = $3 WHERE id = $1 AND issuer = $2 AND NOT from_directory RETURNING subject`,
				*c.TargetID, LocalIssuer, string(c.Payload.Role)).Scan(&tag)
		case ChangeDeleteUser:
			err = tx.QueryRow(ctx, `DELETE FROM users WHERE id = $1 AND issuer = $2 RETURNING subject`,
				*c.TargetID, LocalIssuer).Scan(&tag)
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return result, ErrNotFound
		}
		if err != nil {
			return result, err
		}
		c.TargetLabel = tag
		if c.Action != ChangeDeleteUser {
			err = endAccess(ctx, tx, *c.TargetID)
		}
		if err == nil && c.Action == ChangeResetUser {
			result.Link, err = issueLink(ctx, tx, *c.TargetID, "reset", c.Proposer)
		}
	case ChangeMailServer, ChangeMailRemove:
		err = applyMail(ctx, tx, c)
	case ChangeLDAPServer, ChangeLDAPRemove:
		err = applyLDAP(ctx, tx, c)
	case ChangeSessionPolicy:
		err = applySessionPolicy(ctx, tx, c)
	default:
		return result, ErrInvalidReference
	}
	if err != nil {
		return result, err
	}
	n, err := activeAdministrators(ctx, tx)
	if err != nil {
		return result, err
	}
	if n == 0 {
		return result, ErrLastAdmin
	}
	return result, nil
}

func setLocalAccounts(ctx context.Context, tx pgx.Tx, enabled bool, by string) error {
	value, _ := json.Marshal(enabled)
	if _, err := tx.Exec(ctx, `
		INSERT INTO settings (key, value, updated_by) VALUES ('local_accounts', $1, $2)
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_by = EXCLUDED.updated_by, updated_at = now()`,
		value, by); err != nil {
		return err
	}
	if enabled {
		return nil
	}
	if _, err := tx.Exec(ctx, `DELETE FROM login_challenges c USING users u WHERE u.id = c.user_id AND NOT u.from_directory`); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `DELETE FROM sessions s USING users u WHERE u.id = s.user_id AND u.issuer = $1 AND NOT u.from_directory`, LocalIssuer)
	return err
}

// endAccess ends the sessions, challenges and links of a user.
func endAccess(ctx context.Context, tx pgx.Tx, userID uuid.UUID) error {
	for _, q := range []string{
		`DELETE FROM sessions WHERE user_id = $1`,
		`DELETE FROM login_challenges WHERE user_id = $1`,
		`DELETE FROM credential_links WHERE user_id = $1 AND used_at IS NULL`,
		`UPDATE api_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`,
	} {
		if _, err := tx.Exec(ctx, q, userID); err != nil {
			return err
		}
	}
	return nil
}

func issueLink(ctx context.Context, tx pgx.Tx, userID uuid.UUID, purpose, by string) (string, error) {
	secret := newSecret(linkPrefix)
	_, err := tx.Exec(ctx, `
		INSERT INTO credential_links (id_hash, user_id, purpose, created_by, expires_at) VALUES ($1, $2, $3, $4, now() + $5::interval)`,
		hashSecret(secret), userID, purpose, by, LinkLifetime.String())
	return secret, err
}
