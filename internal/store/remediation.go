package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"drydock/internal/maintenance"
	"drydock/internal/scap"
)

// Errors of the remediation workflow.
var (
	// ErrChanged reports a playbook that is not the one the caller read.
	ErrChanged = errors.New("the playbook is not the one that was read")
	// ErrExpired reports a remediation prepared too long ago, or already applied.
	ErrExpired = errors.New("the remediation can no longer be applied")
	// ErrNoRemediationProfile reports a machine without the remediation sudo profile.
	ErrNoRemediationProfile = errors.New("the machine does not accept remediations")
	// ErrSecondPerson reports an application by the person who prepared it.
	ErrSecondPerson = errors.New("a remediation is applied by someone else than its author")
)

// RemediationLifetime is how long a prepared remediation may be applied: the
// machine changes, and the report it comes from ages.
const RemediationLifetime = 24 * time.Hour

// Remediation statuses.
const (
	RemediationDraft    = "draft"
	RemediationApplying = "applying"
	RemediationApplied  = "applied"
	RemediationFailed   = "failed"
	RemediationExpired  = "expired"
)

// Reasons a rule is left out of a remediation.
const (
	SkippedWaived = "waived"
	SkippedNoFix  = "no_fix"
)

// RemediationRule is a rule a remediation was asked for.
type RemediationRule struct {
	RuleID   string
	Title    string
	Severity string
	Included bool
	// Reason says why the rule is left out.
	Reason string
	// LocalFixID is set when the rule is fixed by a local fix.
	LocalFixID *uuid.UUID
}

// Remediation is a frozen playbook for a machine.
type Remediation struct {
	ID          uuid.UUID
	MachineID   uuid.UUID
	MachineName string
	SudoProfile string
	// Kind is RemediationCompliance or RemediationUpdate; an update has no
	// report and no baseline.
	Kind         string
	ReportID     *uuid.UUID
	BaselineID   *uuid.UUID
	BaselineName string
	ProfileID    string
	ProfileTitle string
	SHA256       []byte
	Status       string
	CreatedBy    string
	CreatedAt    time.Time
	ExpiresAt    time.Time
	Included     int
	// LastRun is the latest simulation or application, nil when there is none.
	LastRun *RunSummary
	// BatchID is shared by the remediations prepared together for a group.
	BatchID *uuid.UUID
	// Playbook, Rules and Runs are filled by Remediation, not by ListRemediations.
	Playbook string
	Rules    []RemediationRule
	Packages []UpdatePackage
	Runs     []Job
}

// Remediation kinds.
const (
	RemediationCompliance = "compliance"
	RemediationUpdate     = "update"
)

// UpdatePackage is a package an update raises.
type UpdatePackage struct {
	Package   string
	Installed string
	Fixed     string
	CVEs      []string
}

// UpdateInput is an update playbook to freeze.
type UpdateInput struct {
	MachineID   uuid.UUID
	Playbook    string
	SHA256      []byte
	CreatedBy   string
	CreatedByID uuid.UUID
	Packages    []UpdatePackage
	BatchID     *uuid.UUID
}

// CreateUpdate freezes an update playbook for a machine.
func (s *Store) CreateUpdate(ctx context.Context, in UpdateInput, event AuditEvent) (Remediation, error) {
	var id uuid.UUID
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			INSERT INTO remediations (kind, machine_id, playbook, sha256, created_by, created_by_id, batch_id)
			SELECT 'update', m.id, $2, $3, $4, $5, $6 FROM machines m WHERE m.id = $1 AND m.archived_at IS NULL
			RETURNING id, (SELECT name FROM machines WHERE id = $1)`,
			in.MachineID, in.Playbook, in.SHA256, in.CreatedBy, in.CreatedByID, in.BatchID).Scan(&id, &event.Target)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return mapConstraint(err)
		}
		rows := make([][]any, 0, len(in.Packages))
		for i, p := range in.Packages {
			rows = append(rows, []any{id, i, p.Package, p.Installed, p.Fixed, nonNil(p.CVEs)})
		}
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"remediation_packages"}, []string{"remediation_id", "position", "package", "installed", "fixed", "cves"}, pgx.CopyFromRows(rows)); err != nil {
			return err
		}
		event.Detail = map[string]string{
			"remediation": id.String(), "machine": in.MachineID.String(), "sha256": fmt.Sprintf("%x", in.SHA256), "packages": fmt.Sprint(len(in.Packages)),
		}
		return nil
	})
	if err != nil {
		return Remediation{}, passthrough("create update", err)
	}
	return s.Remediation(ctx, id)
}

// RunSummary is the outcome of a run, without what the machine printed.
type RunSummary struct {
	Kind   string
	Status string
	Error  string
}

// RemediationInput is a playbook to freeze.
type RemediationInput struct {
	MachineID   uuid.UUID
	ReportID    uuid.UUID
	BaselineID  uuid.UUID
	ProfileID   string
	Playbook    string
	SHA256      []byte
	CreatedBy   string
	CreatedByID uuid.UUID
	Rules       []RemediationRule
	BatchID     *uuid.UUID
}

func fixJSON(f scap.Fix) any {
	if len(f) == 0 {
		return nil
	}
	raw, err := json.Marshal(f)
	if err != nil {
		return nil
	}
	return string(raw)
}

func insertValues(ctx context.Context, tx pgx.Tx, baselineID uuid.UUID, values map[string]map[string]string) error {
	var rows [][]any
	for profile, byID := range values {
		for id, value := range byID {
			rows = append(rows, []any{baselineID, profile, id, value})
		}
	}
	_, err := tx.CopyFrom(ctx, pgx.Identifier{"baseline_values"}, []string{"baseline_id", "profile_id", "value_id", "value"}, pgx.CopyFromRows(rows))
	return err
}

// UnindexedBaselines returns the baselines loaded before fixes were kept.
func (s *Store) UnindexedBaselines(ctx context.Context) ([]uuid.UUID, error) {
	rows, err := s.pool.Query(ctx, `SELECT id FROM baselines WHERE NOT fixes_indexed ORDER BY created_at`)
	if err != nil {
		return nil, fmt.Errorf("list unindexed baselines: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, fmt.Errorf("list unindexed baselines: %w", err)
	}
	return ids, nil
}

// IndexBaseline stores the fixes and values read again from the content of
// a baseline. The content itself never changes.
func (s *Store) IndexBaseline(ctx context.Context, id uuid.UUID, rules []BaselineRule, values map[string]map[string]string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("index baseline: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	batch := &pgx.Batch{}
	for _, r := range rules {
		batch.Queue(`UPDATE baseline_rules SET ansible_fix = $3, bash_fix = $4 WHERE baseline_id = $1 AND rule_id = $2`, id, r.ID, fixJSON(r.Ansible), fixJSON(r.Bash))
	}
	batch.Queue(`DELETE FROM baseline_values WHERE baseline_id = $1`, id)
	batch.Queue(`UPDATE baselines SET fixes_indexed = true WHERE id = $1`, id)
	if err := tx.SendBatch(ctx, batch).Close(); err != nil {
		return fmt.Errorf("index baseline: %w", err)
	}
	if err := insertValues(ctx, tx, id, values); err != nil {
		return fmt.Errorf("index baseline: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("index baseline: %w", err)
	}
	return nil
}

// RuleFix is the remediation code of a rule for a profile, variables resolved.
// A language is empty when the rule has no usable fix in it.
type RuleFix struct {
	Ansible string
	Bash    string
	// Local is set when Ansible is a local fix, not a fix of the baseline.
	Local *LocalFixRef
}

// LocalFixRef names the version of a local fix.
type LocalFixRef struct {
	ID         uuid.UUID
	Version    int
	SHA256     []byte
	ApprovedBy string
}

// Fixes returns the fixes of rules of a baseline, as a profile sets them.
func (s *Store) Fixes(ctx context.Context, baselineID uuid.UUID, profileID string, ruleIDs []string) (map[string]RuleFix, error) {
	values := map[string]string{}
	rows, err := s.pool.Query(ctx, `SELECT value_id, value FROM baseline_values WHERE baseline_id = $1 AND profile_id = $2`, baselineID, profileID)
	if err != nil {
		return nil, fmt.Errorf("read values: %w", err)
	}
	var id, value string
	if _, err := pgx.ForEachRow(rows, []any{&id, &value}, func() error {
		values[id] = value
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read values: %w", err)
	}

	rows, err = s.pool.Query(ctx, `
		SELECT rule_id, ansible_fix, bash_fix FROM baseline_rules
		WHERE baseline_id = $1 AND rule_id = ANY($2) AND (ansible_fix IS NOT NULL OR bash_fix IS NOT NULL)`, baselineID, ruleIDs)
	if err != nil {
		return nil, fmt.Errorf("read fixes: %w", err)
	}
	out := map[string]RuleFix{}
	var ansible, bash scap.Fix
	if _, err := pgx.ForEachRow(rows, []any{&id, &ansible, &bash}, func() error {
		var fix RuleFix
		fix.Ansible, _ = ansible.Resolve(values)
		fix.Bash, _ = bash.Resolve(values)
		out[id] = fix
		ansible, bash = nil, nil
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read fixes: %w", err)
	}

	// The local fix in force stands in where the baseline has no Ansible fix.
	rows, err = s.pool.Query(ctx, `
		SELECT rule_id, id, version, sha256, coalesce(approved_label, ''), code FROM local_fixes
		WHERE baseline_id = $1 AND rule_id = ANY($2) AND approved_at IS NOT NULL AND retired_at IS NULL`, baselineID, ruleIDs)
	if err != nil {
		return nil, fmt.Errorf("read local fixes: %w", err)
	}
	var ref LocalFixRef
	var code string
	if _, err := pgx.ForEachRow(rows, []any{&id, &ref.ID, &ref.Version, &ref.SHA256, &ref.ApprovedBy, &code}, func() error {
		if fix := out[id]; fix.Ansible == "" {
			local := ref
			fix.Ansible, fix.Local = code, &local
			out[id] = fix
		}
		ref.SHA256 = nil
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read local fixes: %w", err)
	}
	return out, nil
}

// CreateRemediation freezes a playbook for a machine.
func (s *Store) CreateRemediation(ctx context.Context, in RemediationInput, event AuditEvent) (Remediation, error) {
	var id uuid.UUID
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			INSERT INTO remediations (machine_id, report_id, baseline_id, profile_id, playbook, sha256, created_by, created_by_id, batch_id)
			SELECT r.machine_id, r.id, r.baseline_id, r.profile_id, $3, $4, $5, $6, $9
			FROM reports r JOIN machines m ON m.id = r.machine_id
			WHERE r.id = $2 AND r.machine_id = $1 AND r.baseline_id = $7 AND r.profile_id = $8 AND m.archived_at IS NULL
			RETURNING id, (SELECT name FROM machines WHERE id = $1)`,
			in.MachineID, in.ReportID, in.Playbook, in.SHA256, in.CreatedBy, in.CreatedByID, in.BaselineID, in.ProfileID, in.BatchID).Scan(&id, &event.Target)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return mapConstraint(err)
		}
		rows := make([][]any, 0, len(in.Rules))
		included := 0
		for i, r := range in.Rules {
			rows = append(rows, []any{id, r.RuleID, i, r.Included, r.Reason, r.LocalFixID})
			if r.Included {
				included++
			}
		}
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"remediation_rules"}, []string{"remediation_id", "rule_id", "position", "included", "reason", "local_fix_id"}, pgx.CopyFromRows(rows)); err != nil {
			return err
		}
		event.Detail = map[string]string{
			"remediation": id.String(), "machine": in.MachineID.String(), "report": in.ReportID.String(),
			"sha256": fmt.Sprintf("%x", in.SHA256), "rules": fmt.Sprint(included),
		}
		return nil
	})
	if err != nil {
		return Remediation{}, passthrough("create remediation", err)
	}
	return s.Remediation(ctx, id)
}

const remediationColumns = `x.id, x.machine_id, m.name, m.sudo_profile, x.kind, x.report_id, x.baseline_id, coalesce(b.name, ''), coalesce(x.profile_id, ''),
	coalesce(p.title, ''), x.sha256, x.created_by, x.created_at, x.batch_id,
	(SELECT count(*) FROM remediation_rules rr WHERE rr.remediation_id = x.id AND rr.included)
	  + (SELECT count(*) FROM remediation_packages rp WHERE rp.remediation_id = x.id),
	(SELECT j.status FROM jobs j WHERE j.remediation_id = x.id AND j.kind = 'apply' AND j.status <> 'cancelled' ORDER BY j.created_at DESC, j.id LIMIT 1),
	l.kind, l.status, l.error`

const remediationJoins = ` FROM remediations x JOIN machines m ON m.id = x.machine_id LEFT JOIN baselines b ON b.id = x.baseline_id
	LEFT JOIN baseline_profiles p ON p.baseline_id = x.baseline_id AND p.profile_id = x.profile_id
	LEFT JOIN LATERAL (SELECT j.kind, j.status, j.error FROM jobs j WHERE j.remediation_id = x.id ORDER BY j.created_at DESC, j.id LIMIT 1) l ON true `

func scanRemediation(row pgx.CollectableRow) (Remediation, error) {
	var x Remediation
	var apply, kind, status, failure *string
	err := row.Scan(&x.ID, &x.MachineID, &x.MachineName, &x.SudoProfile, &x.Kind, &x.ReportID, &x.BaselineID, &x.BaselineName, &x.ProfileID, &x.ProfileTitle,
		&x.SHA256, &x.CreatedBy, &x.CreatedAt, &x.BatchID, &x.Included, &apply, &kind, &status, &failure)
	if kind != nil && status != nil && failure != nil {
		x.LastRun = &RunSummary{Kind: *kind, Status: *status, Error: *failure}
	}
	x.ExpiresAt = x.CreatedAt.Add(RemediationLifetime)
	x.Status = remediationStatus(apply, x.ExpiresAt)
	return x, err
}

// remediationStatus derives the status from the latest application.
func remediationStatus(apply *string, expires time.Time) string {
	switch {
	case apply != nil && *apply == JobSucceeded:
		return RemediationApplied
	case apply != nil && (*apply == JobQueued || *apply == JobRunning):
		return RemediationApplying
	case time.Now().After(expires):
		return RemediationExpired
	case apply != nil:
		return RemediationFailed
	default:
		return RemediationDraft
	}
}

// ListRemediations returns the latest remediations, of one machine or of one
// batch when the filters are set.
func (s *Store) ListRemediations(ctx context.Context, machineID, batchID *uuid.UUID, limit int) ([]Remediation, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+remediationColumns+remediationJoins+`
		WHERE ($1::uuid IS NULL OR x.machine_id = $1) AND ($3::uuid IS NULL OR x.batch_id = $3)
		ORDER BY x.created_at DESC, lower(m.name), x.id LIMIT $2`, machineID, limit, batchID)
	if err != nil {
		return nil, fmt.Errorf("list remediations: %w", err)
	}
	list, err := pgx.CollectRows(rows, scanRemediation)
	if err != nil {
		return nil, fmt.Errorf("list remediations: %w", err)
	}
	return list, nil
}

// Remediation returns one remediation with its playbook, rules and runs.
func (s *Store) Remediation(ctx context.Context, id uuid.UUID) (Remediation, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+remediationColumns+remediationJoins+`WHERE x.id = $1`, id)
	if err != nil {
		return Remediation{}, fmt.Errorf("read remediation: %w", err)
	}
	x, err := pgx.CollectExactlyOneRow(rows, scanRemediation)
	if errors.Is(err, pgx.ErrNoRows) {
		return Remediation{}, ErrNotFound
	}
	if err != nil {
		return Remediation{}, fmt.Errorf("read remediation: %w", err)
	}
	if err := s.pool.QueryRow(ctx, `SELECT playbook FROM remediations WHERE id = $1`, id).Scan(&x.Playbook); err != nil {
		return Remediation{}, fmt.Errorf("read remediation: %w", err)
	}
	rows, err = s.pool.Query(ctx, `
		SELECT rr.rule_id, coalesce(br.title, ''), coalesce(br.severity, 'unknown'), rr.included, rr.reason, rr.local_fix_id
		FROM remediation_rules rr LEFT JOIN baseline_rules br ON br.baseline_id = $2 AND br.rule_id = rr.rule_id
		WHERE rr.remediation_id = $1 ORDER BY rr.position`, id, x.BaselineID)
	if err != nil {
		return Remediation{}, fmt.Errorf("read remediation rules: %w", err)
	}
	if x.Rules, err = pgx.CollectRows(rows, pgx.RowToStructByPos[RemediationRule]); err != nil {
		return Remediation{}, fmt.Errorf("read remediation rules: %w", err)
	}
	rows, _ = s.pool.Query(ctx, `SELECT package, installed, fixed, cves FROM remediation_packages WHERE remediation_id = $1 ORDER BY position`, id)
	if x.Packages, err = pgx.CollectRows(rows, pgx.RowToStructByPos[UpdatePackage]); err != nil {
		return Remediation{}, fmt.Errorf("read update packages: %w", err)
	}
	rows, err = s.pool.Query(ctx, `SELECT `+jobColumns+`, j.output`+jobJoins+`WHERE j.remediation_id = $1 ORDER BY j.created_at DESC, j.id LIMIT 20`, id)
	if err != nil {
		return Remediation{}, fmt.Errorf("read remediation runs: %w", err)
	}
	x.Runs, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (Job, error) {
		var j Job
		err := row.Scan(&j.ID, &j.Kind, &j.MachineID, &j.MachineName, &j.BaselineID, &j.BaselineName, &j.ProfileID, &j.ProfileTitle,
			&j.Status, &j.Error, &j.RequestedBy, &j.Attempts, &j.CreatedAt, &j.StartedAt, &j.FinishedAt, &j.ReportID, &j.RemediationID, &j.Snapshot, &j.Output)
		return j, err
	})
	if err != nil {
		return Remediation{}, fmt.Errorf("read remediation runs: %w", err)
	}
	// The runs were read after the status: a job may have ended in between.
	// The status follows the runs, so that the two never disagree.
	var apply *string
	for i := range x.Runs {
		if run := &x.Runs[i]; run.Kind == JobApply && run.Status != JobCancelled {
			apply = &run.Status
			break
		}
	}
	if len(x.Runs) > 0 {
		x.Status = remediationStatus(apply, x.ExpiresAt)
		x.LastRun = &RunSummary{Kind: x.Runs[0].Kind, Status: x.Runs[0].Status, Error: x.Runs[0].Error}
	}
	return x, nil
}

// RunRequest asks for a simulation or an application of a remediation.
type RunRequest struct {
	// Kind is JobCheck or JobApply.
	Kind string
	// SHA256 is the fingerprint of the playbook the caller read.
	SHA256 []byte
	// ActorID is the caller; SecondPerson refuses an application by the author.
	ActorID      uuid.UUID
	SecondPerson bool
}

// EnqueueRemediation queues a run of a remediation.
func (s *Store) EnqueueRemediation(ctx context.Context, id uuid.UUID, req RunRequest, event AuditEvent) (Job, error) {
	var jobID uuid.UUID
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		var (
			machineID, author uuid.UUID
			baselineID        *uuid.UUID
			profileID         *string
			sudo              string
			sha               []byte
			createdAt         time.Time
			archived          bool
			apply             *string
		)
		// The row is locked: two requests cannot both find the remediation not applied.
		err := tx.QueryRow(ctx, `
			SELECT x.machine_id, x.baseline_id, x.profile_id, x.sha256, x.created_by_id, x.created_at, m.name, m.sudo_profile, m.archived_at IS NOT NULL,
			       (SELECT j.status FROM jobs j WHERE j.remediation_id = x.id AND j.kind = 'apply' AND j.status <> 'cancelled' ORDER BY j.created_at DESC, j.id LIMIT 1)
			FROM remediations x JOIN machines m ON m.id = x.machine_id WHERE x.id = $1 FOR UPDATE OF x`, id).
			Scan(&machineID, &baselineID, &profileID, &sha, &author, &createdAt, &event.Target, &sudo, &archived, &apply)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		status := remediationStatus(apply, createdAt.Add(RemediationLifetime))
		switch {
		case archived:
			return ErrNotFound
		case !bytes.Equal(sha, req.SHA256):
			return ErrChanged
		case sudo != "remediation":
			return ErrNoRemediationProfile
		case status != RemediationDraft && status != RemediationFailed:
			return ErrExpired
		case req.Kind == JobApply && req.SecondPerson && author == req.ActorID:
			return ErrSecondPerson
		}
		if req.Kind == JobApply {
			windows, err := s.windows(ctx, tx, machineWindowsSQL, machineID)
			if err != nil {
				return err
			}
			if !maintenance.Allowed(windows, time.Now()) {
				return ErrOutsideWindow
			}
			if err := checkBatch(ctx, tx, id); err != nil {
				return err
			}
		}
		err = tx.QueryRow(ctx, `
			INSERT INTO jobs (kind, machine_id, baseline_id, profile_id, requested_by, remediation_id) VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (machine_id) WHERE status IN ('queued', 'running') AND kind <> 'evaluation' DO NOTHING RETURNING id`,
			req.Kind, machineID, baselineID, profileID, event.Actor, id).Scan(&jobID)
		// The same kind pending trips the other unique index.
		if errors.Is(err, pgx.ErrNoRows) || errors.Is(mapConstraint(err), ErrConflict) {
			return ErrBusy
		}
		if err != nil {
			return err
		}
		event.Detail = map[string]string{"remediation": id.String(), "machine": machineID.String(), "job": jobID.String(), "sha256": fmt.Sprintf("%x", sha)}
		return nil
	})
	if err != nil {
		return Job{}, passthrough("enqueue remediation", err)
	}
	return s.Job(ctx, jobID)
}

// checkBatch applies a batch progressively: its first application runs
// alone, and once one has failed the others wait. The failed one may be
// applied again.
func checkBatch(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	var batch *uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT batch_id FROM remediations WHERE id = $1`, id).Scan(&batch); err != nil || batch == nil {
		return err
	}
	// The members of the batch are locked in a fixed order: two requests
	// cannot both see no application running.
	if _, err := tx.Exec(ctx, `SELECT id FROM remediations WHERE batch_id = $1 ORDER BY id FOR UPDATE`, *batch); err != nil {
		return err
	}
	var succeeded, pending int
	var failedOther bool
	err := tx.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE l.status = 'succeeded'),
		       count(*) FILTER (WHERE l.status IN ('queued', 'running')),
		       coalesce(bool_or(l.status = 'failed' AND x.id <> $2), false)
		FROM remediations x
		LEFT JOIN LATERAL (SELECT j.status FROM jobs j WHERE j.remediation_id = x.id AND j.kind = 'apply' AND j.status <> 'cancelled'
		                   ORDER BY j.created_at DESC, j.id LIMIT 1) l ON true
		WHERE x.batch_id = $1`, *batch, id).Scan(&succeeded, &pending, &failedOther)
	switch {
	case err != nil:
		return err
	case failedOther:
		return ErrBatchHalted
	case succeeded == 0 && pending > 0:
		return ErrCanary
	}
	return nil
}

// RemediationPlaybook returns the playbook of a remediation and its fingerprint.
func (s *Store) RemediationPlaybook(ctx context.Context, id uuid.UUID) (string, []byte, error) {
	var playbook string
	var sha []byte
	err := s.pool.QueryRow(ctx, `SELECT playbook, sha256 FROM remediations WHERE id = $1`, id).Scan(&playbook, &sha)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil, ErrNotFound
	}
	if err != nil {
		return "", nil, fmt.Errorf("read playbook: %w", err)
	}
	return playbook, sha, nil
}

// CompleteRun ends a running simulation or application with what the machine
// printed. code is empty on success. An application of a compliance
// remediation, even a failed one, may have changed the machine: it queues
// the evaluation that measures its effect. It returns ErrNotFound when the job was cancelled meanwhile.
func (s *Store) CompleteRun(ctx context.Context, jobID uuid.UUID, code, output string, event AuditEvent) error {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		status := JobSucceeded
		if code != "" {
			status = JobFailed
		}
		var machineID uuid.UUID
		var baselineID, remediationID *uuid.UUID
		var profileID *string
		var kind string
		err := tx.QueryRow(ctx, `
			UPDATE jobs j SET status = $2, error = $3, output = $4, finished_at = now() FROM machines m
			WHERE j.id = $1 AND m.id = j.machine_id AND j.status = 'running' AND j.kind <> 'evaluation'
			RETURNING j.kind, j.machine_id, j.baseline_id, j.profile_id, j.remediation_id, m.name`, jobID, status, code, output).
			Scan(&kind, &machineID, &baselineID, &profileID, &remediationID, &event.Target)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		event.Detail = map[string]string{"job": jobID.String(), "machine": machineID.String(), "remediation": remediationID.String()}
		if code != "" {
			event.Detail["error"] = code
		}
		// An update is measured by collecting the software again, not by an evaluation.
		if kind != JobApply || baselineID == nil {
			return nil
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO jobs (kind, machine_id, baseline_id, profile_id, requested_by) VALUES ('evaluation', $1, $2, $3, 'drydock')
			ON CONFLICT (machine_id, kind) WHERE status IN ('queued', 'running') DO NOTHING`, machineID, baselineID, profileID)
		return err
	})
	return passthrough("complete run", err)
}
