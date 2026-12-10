package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrSamePerson reports a waiver approved by its own author.
var ErrSamePerson = errors.New("a waiver is approved by someone else than its author")

// Waiver states.
const (
	WaiverPending  = "pending"
	WaiverActive   = "active"
	WaiverExpired  = "expired"
	WaiverRevoked  = "revoked"
	WaiverRejected = "rejected"
)

// Waiver is an accepted failure of a rule, for a machine or a group.
type Waiver struct {
	ID             uuid.UUID
	BaselineID     uuid.UUID
	BaselineName   string
	RuleID         string
	RuleTitle      string
	MachineID      *uuid.UUID
	GroupID        *uuid.UUID
	Target         string
	Justification  string
	ExpiresAt      time.Time
	RequestedBy    uuid.UUID
	RequestedLabel string
	ApprovedLabel  *string
	ApprovedAt     *time.Time
	RevokedLabel   *string
	RevokedAt      *time.Time
	CreatedAt      time.Time
	State          string
}

// WaiverInput is a waiver someone asks for.
type WaiverInput struct {
	BaselineID     uuid.UUID
	RuleID         string
	MachineID      *uuid.UUID
	GroupID        *uuid.UUID
	Justification  string
	ExpiresAt      time.Time
	RequestedBy    uuid.UUID
	RequestedLabel string
}

const waiverColumns = `w.id, w.baseline_id, b.name, w.rule_id, br.title, w.machine_id, w.group_id, coalesce(m.name, g.name),
	w.justification, w.expires_at, w.requested_by, w.requested_label, w.approved_label, w.approved_at, w.revoked_label, w.revoked_at, w.created_at,
	CASE WHEN w.revoked_at IS NOT NULL AND w.approved_at IS NULL THEN 'rejected'
	     WHEN w.revoked_at IS NOT NULL THEN 'revoked'
	     WHEN w.expires_at <= now() THEN 'expired'
	     WHEN w.approved_at IS NULL THEN 'pending'
	     ELSE 'active' END`

const waiverJoins = ` FROM waivers w JOIN baselines b ON b.id = w.baseline_id
	JOIN baseline_rules br ON br.baseline_id = w.baseline_id AND br.rule_id = w.rule_id
	LEFT JOIN machines m ON m.id = w.machine_id LEFT JOIN machine_groups g ON g.id = w.group_id `

func scanWaiver(row pgx.CollectableRow) (Waiver, error) {
	var w Waiver
	err := row.Scan(&w.ID, &w.BaselineID, &w.BaselineName, &w.RuleID, &w.RuleTitle, &w.MachineID, &w.GroupID, &w.Target,
		&w.Justification, &w.ExpiresAt, &w.RequestedBy, &w.RequestedLabel, &w.ApprovedLabel, &w.ApprovedAt, &w.RevokedLabel, &w.RevokedAt, &w.CreatedAt, &w.State)
	return w, err
}

// CreateWaiver records a waiver that waits for its approval.
func (s *Store) CreateWaiver(ctx context.Context, in WaiverInput, event AuditEvent) (Waiver, error) {
	var id uuid.UUID
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			INSERT INTO waivers (baseline_id, rule_id, machine_id, group_id, justification, expires_at, requested_by, requested_label)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id`,
			in.BaselineID, in.RuleID, in.MachineID, in.GroupID, in.Justification, in.ExpiresAt, in.RequestedBy, in.RequestedLabel).Scan(&id)
		if err != nil {
			return mapConstraint(err)
		}
		event.Detail = map[string]string{"waiver": id.String(), "rule": in.RuleID, "expires": in.ExpiresAt.UTC().Format(time.RFC3339)}
		return nil
	})
	if err != nil {
		return Waiver{}, passthrough("create waiver", err)
	}
	return s.Waiver(ctx, id)
}

// ApproveWaiver makes a pending waiver count. The approver is not its author.
func (s *Store) ApproveWaiver(ctx context.Context, id, approver uuid.UUID, label string, event AuditEvent) (Waiver, error) {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		var author uuid.UUID
		err := tx.QueryRow(ctx, `
			SELECT requested_by FROM waivers
			WHERE id = $1 AND approved_at IS NULL AND revoked_at IS NULL AND expires_at > now() FOR UPDATE`, id).Scan(&author)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if author == approver {
			return ErrSamePerson
		}
		event.Detail = map[string]string{"waiver": id.String()}
		_, err = tx.Exec(ctx, `UPDATE waivers SET approved_by = $2, approved_label = $3, approved_at = now() WHERE id = $1`, id, approver, label)
		return err
	})
	if errors.Is(err, ErrSamePerson) {
		return Waiver{}, ErrSamePerson
	}
	if err != nil {
		return Waiver{}, passthrough("approve waiver", err)
	}
	return s.Waiver(ctx, id)
}

// RevokeWaiver ends a waiver, or rejects it while it is pending.
func (s *Store) RevokeWaiver(ctx context.Context, id uuid.UUID, label string, event AuditEvent) (Waiver, error) {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE waivers SET revoked_at = now(), revoked_label = $2 WHERE id = $1 AND revoked_at IS NULL`, id, label)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		event.Detail = map[string]string{"waiver": id.String()}
		return err
	})
	if err != nil {
		return Waiver{}, passthrough("revoke waiver", err)
	}
	return s.Waiver(ctx, id)
}

// Waiver returns one waiver.
func (s *Store) Waiver(ctx context.Context, id uuid.UUID) (Waiver, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+waiverColumns+waiverJoins+`WHERE w.id = $1`, id)
	if err != nil {
		return Waiver{}, fmt.Errorf("read waiver: %w", err)
	}
	w, err := pgx.CollectExactlyOneRow(rows, scanWaiver)
	if errors.Is(err, pgx.ErrNoRows) {
		return Waiver{}, ErrNotFound
	}
	if err != nil {
		return Waiver{}, fmt.Errorf("read waiver: %w", err)
	}
	return w, nil
}

// ListWaivers returns the waivers, newest first. With machineID, only those
// that cover the machine, directly or through one of its groups.
func (s *Store) ListWaivers(ctx context.Context, machineID *uuid.UUID) ([]Waiver, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+waiverColumns+waiverJoins+`
		WHERE $1::uuid IS NULL OR w.machine_id = $1
		   OR w.group_id IN (SELECT gm.group_id FROM machine_group_members gm WHERE gm.machine_id = $1)
		ORDER BY w.created_at DESC, w.id LIMIT 500`, machineID)
	if err != nil {
		return nil, fmt.Errorf("list waivers: %w", err)
	}
	waivers, err := pgx.CollectRows(rows, scanWaiver)
	if err != nil {
		return nil, fmt.Errorf("list waivers: %w", err)
	}
	return waivers, nil
}
