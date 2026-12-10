package store

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"drydock/internal/auth"
)

// ErrNotFound reports a missing, expired or revoked record.
var ErrNotFound = errors.New("not found")

// ErrBlocked reports a login by a user an administrator has blocked.
var ErrBlocked = errors.New("user is blocked")

// sessionTouchInterval is how often a session in use records it.
const sessionTouchInterval = time.Minute

// Prefixes of the secrets Drydock issues.
const (
	sessionPrefix = "dds_"
	TokenPrefix   = "ddk_"
)

// Identity is what the identity provider asserts about a person.
type Identity struct {
	Issuer  string
	Subject string
	Email   string
	Name    string
	// AuthenticatedAt is when the provider checked the credentials; zero if unknown.
	AuthenticatedAt time.Time
}

// Login records the user, opens a session and audits it, atomically.
// It returns ErrBlocked, without a session, for a blocked user.
func (s *Store) Login(ctx context.Context, id Identity, role auth.Role, event AuditEvent) (string, error) {
	secret := newSecret(sessionPrefix)
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		var (
			userID  uuid.UUID
			blocked bool
		)
		err := tx.QueryRow(ctx, `
			INSERT INTO users (issuer, subject, email, display_name, last_login_at, last_role)
			VALUES ($1, $2, $3, $4, now(), $5)
			ON CONFLICT (issuer, subject) DO UPDATE
			SET email = EXCLUDED.email, display_name = EXCLUDED.display_name, last_login_at = now(), last_role = EXCLUDED.last_role
			RETURNING id, blocked`, id.Issuer, id.Subject, id.Email, id.Name, string(role)).Scan(&userID, &blocked)
		if err != nil {
			return err
		}
		if blocked {
			return ErrBlocked
		}
		event.ActorID = &userID
		var authenticatedAt *time.Time
		if !id.AuthenticatedAt.IsZero() {
			authenticatedAt = &id.AuthenticatedAt
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO sessions (id_hash, user_id, role, expires_at, authenticated_at)
			SELECT $1, $2, $3, now() + lifetime, $4 FROM session_policy`,
			hashSecret(secret), userID, string(role), authenticatedAt)
		return err
	})
	if err != nil {
		if errors.Is(err, ErrBlocked) {
			return "", ErrBlocked
		}
		return "", fmt.Errorf("login: %w", err)
	}
	return secret, nil
}

// SessionPrincipal returns the principal of a live session, or ErrNotFound.
func (s *Store) SessionPrincipal(ctx context.Context, secret string) (auth.Principal, error) {
	var (
		p        auth.Principal
		role     string
		lastSeen time.Time
	)
	err := s.pool.QueryRow(ctx, `
		SELECT u.id, u.display_name, u.email, s.role, s.last_seen_at, s.authenticated_at
		FROM sessions s JOIN users u ON u.id = s.user_id, session_policy p
		WHERE s.id_hash = $1 AND NOT u.blocked
		  AND s.expires_at > now() AND s.last_seen_at > now() - p.idle`,
		hashSecret(secret)).Scan(&p.UserID, &p.Name, &p.Email, &role, &lastSeen, &p.AuthenticatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.Principal{}, ErrNotFound
	}
	if err != nil {
		return auth.Principal{}, fmt.Errorf("read session: %w", err)
	}
	if p.Role, err = auth.ParseRole(role); err != nil {
		return auth.Principal{}, fmt.Errorf("read session: %w", err)
	}
	if time.Since(lastSeen) > sessionTouchInterval {
		if _, err := s.pool.Exec(ctx, `UPDATE sessions SET last_seen_at = now() WHERE id_hash = $1`, hashSecret(secret)); err != nil {
			return auth.Principal{}, fmt.Errorf("touch session: %w", err)
		}
	}
	return p, nil
}

// Logout ends a session and audits it, atomically.
func (s *Store) Logout(ctx context.Context, secret string, event AuditEvent) error {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM sessions WHERE id_hash = $1`, hashSecret(secret))
		return err
	})
	if err != nil {
		return fmt.Errorf("logout: %w", err)
	}
	return nil
}

// DeleteExpiredSessions removes sessions that can no longer be used.
func (s *Store) DeleteExpiredSessions(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `
		DELETE FROM sessions WHERE expires_at <= now() OR last_seen_at <= now() - (SELECT idle FROM session_policy)`)
	if err != nil {
		return fmt.Errorf("delete expired sessions: %w", err)
	}
	return nil
}

// APIToken describes a token without its secret.
type APIToken struct {
	ID         uuid.UUID
	Name       string
	Role       auth.Role
	CreatedAt  time.Time
	ExpiresAt  time.Time
	LastUsedAt *time.Time
}

// CreateAPIToken issues a token and returns it with its secret.
func (s *Store) CreateAPIToken(ctx context.Context, userID uuid.UUID, name string, role auth.Role, expiresAt time.Time, event AuditEvent) (APIToken, string, error) {
	secret := newSecret(TokenPrefix)
	token := APIToken{Name: name, Role: role}
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			INSERT INTO api_tokens (user_id, name, token_hash, role, expires_at) VALUES ($1, $2, $3, $4, $5)
			RETURNING id, created_at, expires_at`, userID, name, hashSecret(secret), string(role), expiresAt,
		).Scan(&token.ID, &token.CreatedAt, &token.ExpiresAt)
		if err != nil {
			return err
		}
		event.Detail = map[string]string{
			"token": token.ID.String(), "role": string(role), "expires": token.ExpiresAt.UTC().Format(time.RFC3339),
		}
		return nil
	})
	if err != nil {
		return APIToken{}, "", fmt.Errorf("create api token: %w", err)
	}
	return token, secret, nil
}

// ListAPITokens returns the usable tokens of a user, newest first.
func (s *Store) ListAPITokens(ctx context.Context, userID uuid.UUID) ([]APIToken, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, name, role, created_at, expires_at, last_used_at FROM api_tokens
		WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now()
		ORDER BY created_at DESC, id`, userID)
	if err != nil {
		return nil, fmt.Errorf("list api tokens: %w", err)
	}
	tokens, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (APIToken, error) {
		var (
			t    APIToken
			role string
		)
		if err := row.Scan(&t.ID, &t.Name, &role, &t.CreatedAt, &t.ExpiresAt, &t.LastUsedAt); err != nil {
			return APIToken{}, err
		}
		var err error
		t.Role, err = auth.ParseRole(role)
		return t, err
	})
	if err != nil {
		return nil, fmt.Errorf("list api tokens: %w", err)
	}
	return tokens, nil
}

// RevokeAPIToken revokes one of the user's tokens, or returns ErrNotFound.
func (s *Store) RevokeAPIToken(ctx context.Context, userID, tokenID uuid.UUID, event AuditEvent) error {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		var name string
		err := tx.QueryRow(ctx, `
			UPDATE api_tokens SET revoked_at = now()
			WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL
			RETURNING name`, tokenID, userID).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		event.Target = name
		event.Detail = map[string]string{"token": tokenID.String()}
		return err
	})
	if errors.Is(err, ErrNotFound) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("revoke api token: %w", err)
	}
	return nil
}

// TokenPrincipal returns the principal of a valid API token, or ErrNotFound.
func (s *Store) TokenPrincipal(ctx context.Context, secret string) (auth.Principal, error) {
	var (
		p       auth.Principal
		role    string
		tokenID uuid.UUID
	)
	err := s.pool.QueryRow(ctx, `
		UPDATE api_tokens t SET last_used_at = now()
		FROM users u
		WHERE u.id = t.user_id AND NOT u.blocked
		  AND t.token_hash = $1 AND t.revoked_at IS NULL AND t.expires_at > now()
		RETURNING u.id, u.display_name, u.email, t.role, t.id`, hashSecret(secret),
	).Scan(&p.UserID, &p.Name, &p.Email, &role, &tokenID)
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.Principal{}, ErrNotFound
	}
	if err != nil {
		return auth.Principal{}, fmt.Errorf("read api token: %w", err)
	}
	if p.Role, err = auth.ParseRole(role); err != nil {
		return auth.Principal{}, fmt.Errorf("read api token: %w", err)
	}
	p.TokenID = &tokenID
	return p, nil
}

// User is a person who has logged in at least once.
type User struct {
	ID          uuid.UUID
	Email       string
	Name        string
	LastLoginAt *time.Time
	Blocked     bool
	Sessions    int
	Tokens      int
}

// ListUsers returns every user with their live sessions and tokens.
func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT u.id, u.email, u.display_name, u.last_login_at, u.blocked,
		       (SELECT count(*) FROM sessions s WHERE s.user_id = u.id
		          AND s.expires_at > now() AND s.last_seen_at > now() - (SELECT idle FROM session_policy)),
		       (SELECT count(*) FROM api_tokens t WHERE t.user_id = u.id
		          AND t.revoked_at IS NULL AND t.expires_at > now())
		FROM users u ORDER BY lower(u.email), u.id`)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	users, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (User, error) {
		var u User
		err := row.Scan(&u.ID, &u.Email, &u.Name, &u.LastLoginAt, &u.Blocked, &u.Sessions, &u.Tokens)
		return u, err
	})
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	return users, nil
}

// RevokeUserAccess ends every session and revokes every token of a user, and
// sets whether the user may log in again. It returns ErrNotFound for an
// unknown user.
func (s *Store) RevokeUserAccess(ctx context.Context, userID uuid.UUID, block bool, event AuditEvent) error {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		var email string
		err := tx.QueryRow(ctx, `UPDATE users SET blocked = $2 WHERE id = $1 RETURNING email`, userID, block).Scan(&email)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		sessions, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1`, userID)
		if err != nil {
			return err
		}
		tokens, err := tx.Exec(ctx, `UPDATE api_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, userID)
		if err != nil {
			return err
		}
		event.Target = email
		event.Detail = map[string]string{
			"sessions": strconv.FormatInt(sessions.RowsAffected(), 10),
			"tokens":   strconv.FormatInt(tokens.RowsAffected(), 10),
			"blocked":  strconv.FormatBool(block),
		}
		return nil
	})
	if errors.Is(err, ErrNotFound) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("revoke user access: %w", err)
	}
	return nil
}

// UnblockUser lets a blocked user log in again.
func (s *Store) UnblockUser(ctx context.Context, userID uuid.UUID, event AuditEvent) error {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		var email string
		err := tx.QueryRow(ctx, `UPDATE users SET blocked = false WHERE id = $1 RETURNING email`, userID).Scan(&email)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		event.Target = email
		return err
	})
	if errors.Is(err, ErrNotFound) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("unblock user: %w", err)
	}
	return nil
}
