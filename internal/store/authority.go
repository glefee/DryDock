package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrNoAuthority reports a certificate asked for while Drydock has no SSH
// certificate authority.
var ErrNoAuthority = errors.New("no ssh certificate authority")

// SSHAuthority is the SSH certificate authority of Drydock.
type SSHAuthority struct {
	ID          uuid.UUID
	PublicKey   string
	Fingerprint string
	CreatedBy   string
	CreatedAt   time.Time
}

// SealedAuthority is the authority with its sealed private key.
type SealedAuthority struct {
	ID        uuid.UUID
	SealedKey []byte
}

// CreateSSHAuthority stores the authority, whose private key is already
// sealed. There is one only: ErrConflict when it exists.
func (s *Store) CreateSSHAuthority(ctx context.Context, a SSHAuthority, sealedKey []byte, event AuditEvent) (SSHAuthority, error) {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			INSERT INTO ssh_authorities (id, public_key, fingerprint, private_key, created_by)
			VALUES ($1, $2, $3, $4, $5) RETURNING created_at`,
			a.ID, a.PublicKey, a.Fingerprint, sealedKey, a.CreatedBy).Scan(&a.CreatedAt)
		event.Detail = map[string]string{"fingerprint": a.Fingerprint}
		return mapConstraint(err)
	})
	if err != nil {
		return SSHAuthority{}, passthrough("create ssh authority", err)
	}
	return a, nil
}

// SSHAuthority returns the authority in force, or ErrNotFound.
func (s *Store) SSHAuthority(ctx context.Context) (SSHAuthority, error) {
	var a SSHAuthority
	err := s.pool.QueryRow(ctx, `
		SELECT id, public_key, fingerprint, created_by, created_at FROM ssh_authorities WHERE retired_at IS NULL`).
		Scan(&a.ID, &a.PublicKey, &a.Fingerprint, &a.CreatedBy, &a.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return SSHAuthority{}, ErrNotFound
	}
	if err != nil {
		return SSHAuthority{}, fmt.Errorf("read ssh authority: %w", err)
	}
	return a, nil
}

// SetIdentityCertified says whether connections with an identity present a
// certificate of the authority. It needs an authority: ErrNoAuthority.
func (s *Store) SetIdentityCertified(ctx context.Context, id uuid.UUID, certified bool, event AuditEvent) (SSHIdentity, error) {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		if certified {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM ssh_authorities WHERE retired_at IS NULL)`).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return ErrNoAuthority
			}
		}
		var name string
		err := tx.QueryRow(ctx, `UPDATE ssh_identities SET certified = $2 WHERE id = $1 RETURNING name`, id, certified).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		event.Target = name
		event.Detail = map[string]string{"identity": id.String(), "certified": fmt.Sprint(certified)}
		return err
	})
	if err != nil {
		return SSHIdentity{}, passthrough("certify identity", err)
	}
	identities, err := s.ListSSHIdentities(ctx)
	if err != nil {
		return SSHIdentity{}, err
	}
	for _, i := range identities {
		if i.ID == id {
			return i, nil
		}
	}
	return SSHIdentity{}, ErrNotFound
}
