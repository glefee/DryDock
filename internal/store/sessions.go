package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// ChangeSessionPolicy sets how long sessions last.
const ChangeSessionPolicy = "sessions.policy"

// Bounds of the session policy; the database holds the same.
const (
	MinSessionLifetime = time.Hour
	MaxSessionLifetime = 12 * time.Hour
	MinSessionIdle     = 5 * time.Minute
	MaxSessionIdle     = 120 * time.Minute
)

// SessionPolicy is how long a session lasts.
type SessionPolicy struct {
	Lifetime time.Duration `json:"lifetime"`
	Idle     time.Duration `json:"idle"`
}

// Valid reports whether the policy stays within the bounds.
func (p SessionPolicy) Valid() bool {
	return p.Lifetime >= MinSessionLifetime && p.Lifetime <= MaxSessionLifetime &&
		p.Idle >= MinSessionIdle && p.Idle <= MaxSessionIdle
}

// SessionPolicy returns how long sessions last.
func (s *Store) SessionPolicy(ctx context.Context) (SessionPolicy, error) {
	var lifetime, idle int64
	err := s.pool.QueryRow(ctx, `
		SELECT extract(epoch FROM lifetime)::bigint, extract(epoch FROM idle)::bigint FROM session_policy`).Scan(&lifetime, &idle)
	if err != nil {
		return SessionPolicy{}, fmt.Errorf("read session policy: %w", err)
	}
	return SessionPolicy{Lifetime: time.Duration(lifetime) * time.Second, Idle: time.Duration(idle) * time.Second}, nil
}

// applySessionPolicy sets the policy, and shortens the sessions already open
// to the new lifetime.
func applySessionPolicy(ctx context.Context, tx pgx.Tx, c *AuthChange) error {
	p := c.Payload.Sessions
	if p == nil || !p.Valid() {
		return ErrInvalidReference
	}
	if _, err := tx.Exec(ctx, `UPDATE session_policy SET lifetime = $1::interval, idle = $2::interval, updated_by = $3, updated_at = now()`,
		p.Lifetime.String(), p.Idle.String(), c.Proposer); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE sessions SET expires_at = created_at + $1::interval WHERE expires_at > created_at + $1::interval`, p.Lifetime.String())
	return err
}
