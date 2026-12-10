package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Bounds of security keys.
const (
	MaxSecurityKeys  = 10
	CeremonyLifetime = 5 * time.Minute
)

// Purposes of a WebAuthn ceremony.
const (
	CeremonyRegister = "register"
	CeremonyLogin    = "login"
)

// ErrTooManyKeys reports an account that already holds the most keys allowed.
var ErrTooManyKeys = errors.New("too many security keys")

// SecurityKey is a WebAuthn credential of an account, public part only.
type SecurityKey struct {
	ID           uuid.UUID
	UserID       uuid.UUID
	Name         string
	CredentialID []byte
	// Credential is the credential record, as JSON.
	Credential []byte
	CreatedAt  time.Time
	LastUsedAt *time.Time
}

// KeyUse is a security key that just completed a sign-in, with its record
// updated by the ceremony.
type KeyUse struct {
	ID         uuid.UUID
	Credential []byte
}

// SecurityKeys lists the keys of an account, oldest first.
func (s *Store) SecurityKeys(ctx context.Context, userID uuid.UUID) ([]SecurityKey, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, user_id, name, credential_id, credential, created_at, last_used_at
		FROM security_keys WHERE user_id = $1 ORDER BY created_at, id`, userID)
	if err != nil {
		return nil, fmt.Errorf("list security keys: %w", err)
	}
	keys, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (SecurityKey, error) {
		var k SecurityKey
		err := row.Scan(&k.ID, &k.UserID, &k.Name, &k.CredentialID, &k.Credential, &k.CreatedAt, &k.LastUsedAt)
		return k, err
	})
	if err != nil {
		return nil, fmt.Errorf("list security keys: %w", err)
	}
	return keys, nil
}

// AddSecurityKey records a key and audits it. It returns ErrConflict for a
// key already recorded, and ErrTooManyKeys past the bound.
func (s *Store) AddSecurityKey(ctx context.Context, k SecurityKey, event AuditEvent) (SecurityKey, error) {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM security_keys WHERE user_id = $1`, k.UserID).Scan(&n); err != nil {
			return err
		}
		if n >= MaxSecurityKeys {
			return ErrTooManyKeys
		}
		err := tx.QueryRow(ctx, `
			INSERT INTO security_keys (user_id, name, credential_id, credential) VALUES ($1, $2, $3, $4)
			ON CONFLICT (credential_id) DO NOTHING RETURNING id, created_at`,
			k.UserID, k.Name, k.CredentialID, k.Credential).Scan(&k.ID, &k.CreatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		}
		return err
	})
	if err != nil {
		return SecurityKey{}, passthrough("add security key", err)
	}
	return k, nil
}

// DeleteSecurityKey removes a key of an account and audits it.
func (s *Store) DeleteSecurityKey(ctx context.Context, userID, id uuid.UUID, event AuditEvent) error {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `DELETE FROM security_keys WHERE id = $1 AND user_id = $2 RETURNING name`, id, userID).Scan(&event.Target)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return passthrough("delete security key", err)
}

// SaveCeremony keeps the state of a ceremony, replacing an earlier one of
// the same purpose.
func (s *Store) SaveCeremony(ctx context.Context, userID uuid.UUID, purpose string, session []byte) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO key_ceremonies (user_id, purpose, session, expires_at) VALUES ($1, $2, $3, now() + $4::interval)
		ON CONFLICT (user_id, purpose) DO UPDATE SET session = EXCLUDED.session, expires_at = EXCLUDED.expires_at`,
		userID, purpose, session, CeremonyLifetime.String())
	if err != nil {
		return fmt.Errorf("save ceremony: %w", err)
	}
	return nil
}

// TakeCeremony returns the state of a live ceremony once, or ErrNotFound.
func (s *Store) TakeCeremony(ctx context.Context, userID uuid.UUID, purpose string) ([]byte, error) {
	var (
		session []byte
		live    bool
	)
	err := s.pool.QueryRow(ctx, `
		DELETE FROM key_ceremonies WHERE user_id = $1 AND purpose = $2 RETURNING session, expires_at > now()`,
		userID, purpose).Scan(&session, &live)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !live) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("take ceremony: %w", err)
	}
	return session, nil
}
