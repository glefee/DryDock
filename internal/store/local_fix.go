package store

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrHasFix reports a local fix proposed for a rule the baseline can fix.
var ErrHasFix = errors.New("the baseline already has an Ansible fix for this rule")

// Local fix states.
const (
	LocalFixPending  = "pending"
	LocalFixApproved = "approved"
	LocalFixRejected = "rejected"
	LocalFixRetired  = "retired"
)

// LocalFix is a version of the Ansible code written for a rule.
type LocalFix struct {
	ID            uuid.UUID
	BaselineID    uuid.UUID
	BaselineName  string
	RuleID        string
	RuleTitle     string
	Version       int
	Code          string
	SHA256        []byte
	Note          string
	CreatedBy     uuid.UUID
	CreatedLabel  string
	CreatedAt     time.Time
	ApprovedLabel *string
	ApprovedAt    *time.Time
	RetiredLabel  *string
	RetiredAt     *time.Time
	State         string
}

// LocalFixInput is a local fix someone proposes.
type LocalFixInput struct {
	BaselineID   uuid.UUID
	RuleID       string
	Code         string
	SHA256       []byte
	Note         string
	CreatedBy    uuid.UUID
	CreatedLabel string
}

const localFixColumns = `f.id, f.baseline_id, b.name, f.rule_id, br.title, f.version, f.code, f.sha256, f.note, f.created_by, f.created_label, f.created_at,
	f.approved_label, f.approved_at, f.retired_label, f.retired_at,
	CASE WHEN f.retired_at IS NOT NULL AND f.approved_at IS NULL THEN 'rejected'
	     WHEN f.retired_at IS NOT NULL THEN 'retired'
	     WHEN f.approved_at IS NULL THEN 'pending'
	     ELSE 'approved' END`

const localFixJoins = ` FROM local_fixes f JOIN baselines b ON b.id = f.baseline_id
	JOIN baseline_rules br ON br.baseline_id = f.baseline_id AND br.rule_id = f.rule_id `

// CreateLocalFix records a new version that waits for its review.
func (s *Store) CreateLocalFix(ctx context.Context, in LocalFixInput, event AuditEvent) (LocalFix, error) {
	var id uuid.UUID
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		var hasFix bool
		err := tx.QueryRow(ctx, `SELECT ansible_fix IS NOT NULL FROM baseline_rules WHERE baseline_id = $1 AND rule_id = $2 FOR UPDATE`, in.BaselineID, in.RuleID).Scan(&hasFix)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalidReference
		}
		if err != nil {
			return err
		}
		if hasFix {
			return ErrHasFix
		}
		var version int
		err = tx.QueryRow(ctx, `
			INSERT INTO local_fixes (baseline_id, rule_id, version, code, sha256, note, created_by, created_label)
			SELECT $1, $2, coalesce(max(version), 0) + 1, $3, $4, $5, $6, $7 FROM local_fixes WHERE baseline_id = $1 AND rule_id = $2
			RETURNING id, version`, in.BaselineID, in.RuleID, in.Code, in.SHA256, in.Note, in.CreatedBy, in.CreatedLabel).Scan(&id, &version)
		if err != nil {
			return mapConstraint(err)
		}
		event.Target = in.RuleID
		event.Detail = map[string]string{"fix": id.String(), "baseline": in.BaselineID.String(), "version": strconv.Itoa(version), "sha256": fmt.Sprintf("%x", in.SHA256)}
		return nil
	})
	if err != nil {
		return LocalFix{}, passthrough("create local fix", err)
	}
	return s.LocalFix(ctx, id)
}

// ApproveLocalFix puts a pending version in force, in place of the one
// before. The approver is not its author.
func (s *Store) ApproveLocalFix(ctx context.Context, id, approver uuid.UUID, label string, event AuditEvent) (LocalFix, error) {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		var author, baselineID uuid.UUID
		var sha []byte
		err := tx.QueryRow(ctx, `
			SELECT created_by, baseline_id, rule_id, sha256 FROM local_fixes WHERE id = $1 AND approved_at IS NULL AND retired_at IS NULL FOR UPDATE`, id).
			Scan(&author, &baselineID, &event.Target, &sha)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if author == approver {
			return ErrSamePerson
		}
		if _, err := tx.Exec(ctx, `
			UPDATE local_fixes SET retired_at = now(), retired_label = $3
			WHERE baseline_id = $1 AND rule_id = $2 AND approved_at IS NOT NULL AND retired_at IS NULL`, baselineID, event.Target, label); err != nil {
			return err
		}
		event.Detail = map[string]string{"fix": id.String(), "sha256": fmt.Sprintf("%x", sha)}
		_, err = tx.Exec(ctx, `UPDATE local_fixes SET approved_by = $2, approved_label = $3, approved_at = now() WHERE id = $1`, id, approver, label)
		return err
	})
	if err != nil {
		return LocalFix{}, passthrough("approve local fix", err)
	}
	return s.LocalFix(ctx, id)
}

// RetireLocalFix rejects a pending version or withdraws the one in force.
func (s *Store) RetireLocalFix(ctx context.Context, id uuid.UUID, label string, event AuditEvent) (LocalFix, error) {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `UPDATE local_fixes SET retired_at = now(), retired_label = $2 WHERE id = $1 AND retired_at IS NULL RETURNING rule_id`, id, label).Scan(&event.Target)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		event.Detail = map[string]string{"fix": id.String()}
		return err
	})
	if err != nil {
		return LocalFix{}, passthrough("retire local fix", err)
	}
	return s.LocalFix(ctx, id)
}

// LocalFix returns one version.
func (s *Store) LocalFix(ctx context.Context, id uuid.UUID) (LocalFix, error) {
	rows, _ := s.pool.Query(ctx, `SELECT `+localFixColumns+localFixJoins+`WHERE f.id = $1`, id)
	fix, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[LocalFix])
	if errors.Is(err, pgx.ErrNoRows) {
		return LocalFix{}, ErrNotFound
	}
	if err != nil {
		return LocalFix{}, fmt.Errorf("read local fix: %w", err)
	}
	return fix, nil
}

// ListLocalFixes returns the versions, newest first; those of one rule when
// baselineID and ruleID are set.
func (s *Store) ListLocalFixes(ctx context.Context, baselineID *uuid.UUID, ruleID string) ([]LocalFix, error) {
	rows, _ := s.pool.Query(ctx, `
		SELECT `+localFixColumns+localFixJoins+`
		WHERE ($1::uuid IS NULL OR f.baseline_id = $1) AND ($2 = '' OR f.rule_id = $2)
		ORDER BY f.created_at DESC, f.id LIMIT 500`, baselineID, ruleID)
	fixes, err := pgx.CollectRows(rows, pgx.RowToStructByPos[LocalFix])
	if err != nil {
		return nil, fmt.Errorf("list local fixes: %w", err)
	}
	return fixes, nil
}
