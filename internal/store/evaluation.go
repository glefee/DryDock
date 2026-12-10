package store

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"drydock/internal/scap"
)

// ErrNoBaseline reports an evaluation asked for a machine without a profile.
var ErrNoBaseline = errors.New("no baseline assigned")

// ErrBusy reports a machine that already has an evaluation pending.
var ErrBusy = errors.New("an evaluation is already pending")

// Job statuses.
const (
	JobQueued    = "queued"
	JobRunning   = "running"
	JobSucceeded = "succeeded"
	JobFailed    = "failed"
	JobCancelled = "cancelled"
)

// Job kinds.
const (
	JobEvaluation = "evaluation"
	JobCheck      = "check"
	JobApply      = "apply"
)

// maxAttempts bounds how often a job interrupted by a restart is run again.
const maxAttempts = 3

// BaselineProfile is a profile of a loaded baseline.
type BaselineProfile struct {
	ID          string
	Title       string
	Description string
	Rules       int
	Ansible     int
	Bash        int
}

// BaselineRule is a rule of a loaded baseline.
type BaselineRule struct {
	ID          string
	Title       string
	Severity    string
	Description string
	Rationale   string
	HasAnsible  bool
	HasBash     bool
	// Groups and Weight place the rule in the score.
	Groups []string
	Weight float64
	// Ansible and Bash are the fixes to store; BaselineRule does not read them back.
	Ansible scap.Fix
	Bash    scap.Fix
}

// Baseline is a version of a SCAP data stream.
type Baseline struct {
	ID          uuid.UUID
	Name        string
	BenchmarkID string
	Title       string
	Version     string
	SHA256      []byte
	Size        int64
	Rules       int
	CreatedBy   string
	CreatedAt   time.Time
	Profiles    []BaselineProfile
}

// BaselineInput is a parsed data stream to store. Content is gzipped.
type BaselineInput struct {
	Name        string
	BenchmarkID string
	Title       string
	Version     string
	SHA256      []byte
	Size        int64
	Content     []byte
	CreatedBy   string
	Profiles    []BaselineProfile
	Rules       []BaselineRule
	// Values gives, per profile, the value of the variables the fixes use.
	Values map[string]map[string]string
}

// ProfileRef names a profile of a baseline.
type ProfileRef struct {
	BaselineID uuid.UUID `json:"baselineId"`
	ProfileID  string    `json:"profileId"`
	// EveryHours is the period of the scheduled evaluations; nil for none.
	EveryHours *int `json:"everyHours"`
}

// Assignment is the profile a machine or a group is evaluated against.
type Assignment struct {
	ProfileRef
	BaselineName string `json:"baselineName"`
	ProfileTitle string `json:"profileTitle"`
	// Group names the group the assignment comes from, when it is inherited.
	Group *string `json:"group"`
}

// CreateBaseline stores a data stream with its profiles and rules.
func (s *Store) CreateBaseline(ctx context.Context, in BaselineInput, event AuditEvent) (Baseline, error) {
	var id uuid.UUID
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			INSERT INTO baselines (name, benchmark_id, title, version, sha256, size_bytes, content, rule_count, created_by, fixes_indexed)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, true) RETURNING id`,
			in.Name, in.BenchmarkID, in.Title, in.Version, in.SHA256, in.Size, in.Content, len(in.Rules), in.CreatedBy).Scan(&id)
		if err != nil {
			return mapConstraint(err)
		}
		profiles := make([][]any, 0, len(in.Profiles))
		for i, p := range in.Profiles {
			profiles = append(profiles, []any{id, p.ID, i, p.Title, p.Description, p.Rules, p.Ansible, p.Bash})
		}
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"baseline_profiles"},
			[]string{"baseline_id", "profile_id", "position", "title", "description", "rule_count", "ansible_count", "bash_count"},
			pgx.CopyFromRows(profiles)); err != nil {
			return err
		}
		rules := make([][]any, 0, len(in.Rules))
		for _, r := range in.Rules {
			groups := r.Groups
			if groups == nil {
				groups = []string{}
			}
			rules = append(rules, []any{id, r.ID, r.Title, r.Severity, r.Description, r.Rationale, r.HasAnsible, r.HasBash, groups, r.Weight, fixJSON(r.Ansible), fixJSON(r.Bash)})
		}
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"baseline_rules"},
			[]string{"baseline_id", "rule_id", "title", "severity", "description", "rationale", "has_ansible", "has_bash", "groups", "weight", "ansible_fix", "bash_fix"},
			pgx.CopyFromRows(rules)); err != nil {
			return err
		}
		if err := insertValues(ctx, tx, id, in.Values); err != nil {
			return err
		}
		event.Detail = map[string]string{"baseline": id.String(), "sha256": fmt.Sprintf("%x", in.SHA256), "benchmark": in.BenchmarkID}
		return nil
	})
	if err != nil {
		return Baseline{}, passthrough("create baseline", err)
	}
	return s.Baseline(ctx, id)
}

const baselineColumns = `b.id, b.name, b.benchmark_id, b.title, b.version, b.sha256, b.size_bytes, b.rule_count, b.created_by, b.created_at`

func scanBaseline(row pgx.CollectableRow) (Baseline, error) {
	var b Baseline
	err := row.Scan(&b.ID, &b.Name, &b.BenchmarkID, &b.Title, &b.Version, &b.SHA256, &b.Size, &b.Rules, &b.CreatedBy, &b.CreatedAt)
	return b, err
}

// ListBaselines returns the baselines with their profiles, by name.
func (s *Store) ListBaselines(ctx context.Context) ([]Baseline, error) {
	return s.baselines(ctx, nil)
}

// Baseline returns one baseline with its profiles.
func (s *Store) Baseline(ctx context.Context, id uuid.UUID) (Baseline, error) {
	list, err := s.baselines(ctx, &id)
	if err != nil {
		return Baseline{}, err
	}
	if len(list) == 0 {
		return Baseline{}, ErrNotFound
	}
	return list[0], nil
}

func (s *Store) baselines(ctx context.Context, id *uuid.UUID) ([]Baseline, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+baselineColumns+` FROM baselines b WHERE $1::uuid IS NULL OR b.id = $1 ORDER BY lower(b.name)`, id)
	if err != nil {
		return nil, fmt.Errorf("list baselines: %w", err)
	}
	list, err := pgx.CollectRows(rows, scanBaseline)
	if err != nil {
		return nil, fmt.Errorf("list baselines: %w", err)
	}
	index := make(map[uuid.UUID]*Baseline, len(list))
	for i := range list {
		list[i].Profiles = []BaselineProfile{}
		index[list[i].ID] = &list[i]
	}
	rows, err = s.pool.Query(ctx, `
		SELECT baseline_id, profile_id, title, description, rule_count, ansible_count, bash_count
		FROM baseline_profiles WHERE $1::uuid IS NULL OR baseline_id = $1 ORDER BY baseline_id, position`, id)
	if err != nil {
		return nil, fmt.Errorf("list profiles: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var baselineID uuid.UUID
		var p BaselineProfile
		if err := rows.Scan(&baselineID, &p.ID, &p.Title, &p.Description, &p.Rules, &p.Ansible, &p.Bash); err != nil {
			return nil, fmt.Errorf("list profiles: %w", err)
		}
		if b := index[baselineID]; b != nil {
			b.Profiles = append(b.Profiles, p)
		}
	}
	return list, rows.Err()
}

// BaselineContent returns the gzipped data stream of a baseline.
func (s *Store) BaselineContent(ctx context.Context, id uuid.UUID) ([]byte, error) {
	var content []byte
	err := s.pool.QueryRow(ctx, `SELECT content FROM baselines WHERE id = $1`, id).Scan(&content)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("read baseline content: %w", err)
	}
	return content, nil
}

// BaselineRule returns one rule of a baseline.
func (s *Store) BaselineRule(ctx context.Context, baselineID uuid.UUID, ruleID string) (BaselineRule, error) {
	r := BaselineRule{ID: ruleID}
	err := s.pool.QueryRow(ctx, `
		SELECT title, severity, description, rationale, has_ansible, has_bash
		FROM baseline_rules WHERE baseline_id = $1 AND rule_id = $2`, baselineID, ruleID).
		Scan(&r.Title, &r.Severity, &r.Description, &r.Rationale, &r.HasAnsible, &r.HasBash)
	if errors.Is(err, pgx.ErrNoRows) {
		return BaselineRule{}, ErrNotFound
	}
	if err != nil {
		return BaselineRule{}, fmt.Errorf("read baseline rule: %w", err)
	}
	return r, nil
}

// DeleteBaseline removes a baseline that no machine, group, job or report uses.
func (s *Store) DeleteBaseline(ctx context.Context, id uuid.UUID, event AuditEvent) error {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		var name string
		err := tx.QueryRow(ctx, `DELETE FROM baselines WHERE id = $1 RETURNING name`, id).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		event.Target = name
		event.Detail = map[string]string{"baseline": id.String()}
		return mapConstraint(err)
	})
	return passthrough("delete baseline", err)
}

// SetMachineBaseline assigns a profile to a machine; nil clears it.
func (s *Store) SetMachineBaseline(ctx context.Context, id uuid.UUID, ref *ProfileRef, event AuditEvent) (Machine, error) {
	if err := s.assign(ctx, `UPDATE machines SET baseline_id = $2, profile_id = $3, every_hours = $4 WHERE id = $1 AND archived_at IS NULL RETURNING name`, id, ref, &event); err != nil {
		return Machine{}, passthrough("assign baseline", err)
	}
	return s.Machine(ctx, id)
}

// SetGroupBaseline assigns a profile to the machines of a group; nil clears it.
func (s *Store) SetGroupBaseline(ctx context.Context, id uuid.UUID, ref *ProfileRef, event AuditEvent) error {
	err := s.assign(ctx, `UPDATE machine_groups SET baseline_id = $2, profile_id = $3, every_hours = $4 WHERE id = $1 RETURNING name`, id, ref, &event)
	return passthrough("assign baseline", err)
}

func (s *Store) assign(ctx context.Context, query string, id uuid.UUID, ref *ProfileRef, event *AuditEvent) error {
	return s.audited(ctx, event, func(tx pgx.Tx) error {
		var baselineID *uuid.UUID
		var profileID *string
		var every *int
		event.Detail = map[string]string{"id": id.String()}
		if ref != nil {
			baselineID, profileID, every = &ref.BaselineID, &ref.ProfileID, ref.EveryHours
			event.Detail["baseline"], event.Detail["profile"] = ref.BaselineID.String(), ref.ProfileID
			if every != nil {
				event.Detail["everyHours"] = strconv.Itoa(*every)
			}
		}
		err := tx.QueryRow(ctx, query, id, baselineID, profileID, every).Scan(&event.Target)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return mapConstraint(err)
	})
}

// assignmentJSON is the profile a machine is evaluated against: its own, or
// that of its first group, by name, that has one.
const assignmentRows = `(
	SELECT a.baseline_id, a.profile_id, a.every_hours, a.group_name
	FROM (
		SELECT m.baseline_id, m.profile_id, m.every_hours, NULL::text AS group_name, 0 AS rank, '' AS sort WHERE m.baseline_id IS NOT NULL
		UNION ALL
		SELECT g.baseline_id, g.profile_id, g.every_hours, g.name, 1, lower(g.name)
		FROM machine_group_members gm JOIN machine_groups g ON g.id = gm.group_id
		WHERE gm.machine_id = m.id AND g.baseline_id IS NOT NULL
	) a
	ORDER BY a.rank, a.sort LIMIT 1)`

const assignmentJSON = `(
	SELECT json_build_object('baselineId', a.baseline_id, 'profileId', a.profile_id, 'everyHours', a.every_hours,
		'baselineName', b.name, 'profileTitle', p.title, 'group', a.group_name)
	FROM ` + assignmentRows + ` a
	JOIN baselines b ON b.id = a.baseline_id
	JOIN baseline_profiles p ON p.baseline_id = a.baseline_id AND p.profile_id = a.profile_id)`

// DueEvaluations returns the machines whose scheduled evaluation is due,
// the longest overdue first. A machine whose host key is not verified waits.
func (s *Store) DueEvaluations(ctx context.Context, limit int) ([]uuid.UUID, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT m.id
		FROM machines m
		CROSS JOIN LATERAL `+assignmentRows+` a
		LEFT JOIN LATERAL (
			SELECT max(j.created_at) AS at, bool_or(j.status IN ('queued', 'running')) AS pending
			FROM jobs j WHERE j.machine_id = m.id AND j.kind = 'evaluation'
		) last ON true
		WHERE m.archived_at IS NULL AND m.host_key IS NOT NULL AND a.every_hours IS NOT NULL
		  AND last.pending IS NOT TRUE
		  AND (last.at IS NULL OR last.at <= now() - make_interval(hours => a.every_hours))
		ORDER BY last.at NULLS FIRST, m.id LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("list due evaluations: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, fmt.Errorf("list due evaluations: %w", err)
	}
	return ids, nil
}

// Job is a task run on a machine.
type Job struct {
	ID          uuid.UUID
	Kind        string
	MachineID   uuid.UUID
	MachineName string
	// BaselineID is nil for a job that does not use a baseline: an update.
	BaselineID   *uuid.UUID
	BaselineName string
	ProfileID    string
	ProfileTitle string
	Status       string
	Error        string
	RequestedBy  string
	Attempts     int
	CreatedAt    time.Time
	StartedAt    *time.Time
	FinishedAt   *time.Time
	ReportID     *uuid.UUID
	// RemediationID is set for the "check" and "apply" kinds.
	RemediationID *uuid.UUID
	// Output is what the machine printed; filled by Job, not by ListJobs.
	Output string
	// Snapshot names the snapshot taken before an application, if any.
	Snapshot string
}

// SetJobSnapshot records the snapshot taken for a running job.
func (s *Store) SetJobSnapshot(ctx context.Context, id uuid.UUID, name string) error {
	if _, err := s.pool.Exec(ctx, `UPDATE jobs SET snapshot = $2 WHERE id = $1 AND status = 'running'`, id, name); err != nil {
		return fmt.Errorf("record snapshot: %w", err)
	}
	return nil
}

const jobColumns = `j.id, j.kind, j.machine_id, m.name, j.baseline_id, coalesce(b.name, ''), coalesce(j.profile_id, ''), coalesce(p.title, ''), j.status, j.error,
	j.requested_by, j.attempts, j.created_at, j.started_at, j.finished_at, (SELECT r.id FROM reports r WHERE r.job_id = j.id), j.remediation_id, j.snapshot`

const jobJoins = ` FROM jobs j JOIN machines m ON m.id = j.machine_id LEFT JOIN baselines b ON b.id = j.baseline_id
	LEFT JOIN baseline_profiles p ON p.baseline_id = j.baseline_id AND p.profile_id = j.profile_id `

func scanJob(row pgx.CollectableRow) (Job, error) {
	var j Job
	err := row.Scan(&j.ID, &j.Kind, &j.MachineID, &j.MachineName, &j.BaselineID, &j.BaselineName, &j.ProfileID, &j.ProfileTitle,
		&j.Status, &j.Error, &j.RequestedBy, &j.Attempts, &j.CreatedAt, &j.StartedAt, &j.FinishedAt, &j.ReportID, &j.RemediationID, &j.Snapshot)
	return j, err
}

// EnqueueEvaluation queues the evaluation of a machine against ref, or
// against the profile assigned to it when ref is nil.
func (s *Store) EnqueueEvaluation(ctx context.Context, machineID uuid.UUID, ref *ProfileRef, event AuditEvent) (Job, error) {
	var id uuid.UUID
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		var assigned *ProfileRef
		err := tx.QueryRow(ctx, `SELECT m.name, `+assignmentJSON+` FROM machines m WHERE m.id = $1 AND m.archived_at IS NULL`, machineID).
			Scan(&event.Target, &assigned)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if ref == nil {
			ref = assigned
		}
		if ref == nil {
			return ErrNoBaseline
		}
		err = tx.QueryRow(ctx, `
			INSERT INTO jobs (kind, machine_id, baseline_id, profile_id, requested_by) VALUES ('evaluation', $1, $2, $3, $4)
			ON CONFLICT (machine_id, kind) WHERE status IN ('queued', 'running') DO NOTHING RETURNING id`,
			machineID, ref.BaselineID, ref.ProfileID, event.Actor).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrBusy
		}
		if err != nil {
			return mapConstraint(err)
		}
		event.Detail = map[string]string{"machine": machineID.String(), "job": id.String(), "baseline": ref.BaselineID.String(), "profile": ref.ProfileID}
		return nil
	})
	if err != nil {
		return Job{}, passthrough("enqueue evaluation", err)
	}
	return s.Job(ctx, id)
}

// Job returns one job.
func (s *Store) Job(ctx context.Context, id uuid.UUID) (Job, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+jobColumns+jobJoins+`WHERE j.id = $1`, id)
	if err != nil {
		return Job{}, fmt.Errorf("read job: %w", err)
	}
	job, err := pgx.CollectExactlyOneRow(rows, scanJob)
	if errors.Is(err, pgx.ErrNoRows) {
		return Job{}, ErrNotFound
	}
	if err != nil {
		return Job{}, fmt.Errorf("read job: %w", err)
	}
	if job.Kind != JobEvaluation {
		if err := s.pool.QueryRow(ctx, `SELECT output FROM jobs WHERE id = $1`, id).Scan(&job.Output); err != nil {
			return Job{}, fmt.Errorf("read job: %w", err)
		}
	}
	return job, nil
}

// ListJobs returns the latest jobs, of one machine when machineID is set.
func (s *Store) ListJobs(ctx context.Context, machineID *uuid.UUID, limit int) ([]Job, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+jobColumns+jobJoins+`WHERE $1::uuid IS NULL OR j.machine_id = $1 ORDER BY j.created_at DESC, j.id LIMIT $2`, machineID, limit)
	if err != nil {
		return nil, fmt.Errorf("list jobs: %w", err)
	}
	jobs, err := pgx.CollectRows(rows, scanJob)
	if err != nil {
		return nil, fmt.Errorf("list jobs: %w", err)
	}
	return jobs, nil
}

// ClaimJob takes the oldest queued job and marks it running. It returns
// ErrNotFound when the queue is empty.
func (s *Store) ClaimJob(ctx context.Context) (Job, error) {
	var id uuid.UUID
	err := s.pool.QueryRow(ctx, `
		UPDATE jobs SET status = 'running', started_at = now(), attempts = attempts + 1
		WHERE id = (SELECT id FROM jobs WHERE status = 'queued' ORDER BY created_at, id FOR UPDATE SKIP LOCKED LIMIT 1)
		RETURNING id`).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return Job{}, ErrNotFound
	}
	if err != nil {
		return Job{}, fmt.Errorf("claim job: %w", err)
	}
	return s.Job(ctx, id)
}

// RecoverJobs puts back in the queue the jobs a stopped server left running.
// A job interrupted too often fails instead, and so does a simulation or an
// application: a change is never replayed unattended. It returns how many
// were queued.
func (s *Store) RecoverJobs(ctx context.Context) (int, error) {
	if _, err := s.pool.Exec(ctx, `
		UPDATE jobs SET status = 'failed', error = 'interrupted', finished_at = now()
		WHERE status = 'running' AND (attempts >= $1 OR kind <> 'evaluation')`, maxAttempts); err != nil {
		return 0, fmt.Errorf("recover jobs: %w", err)
	}
	tag, err := s.pool.Exec(ctx, `UPDATE jobs SET status = 'queued', started_at = NULL WHERE status = 'running'`)
	if err != nil {
		return 0, fmt.Errorf("recover jobs: %w", err)
	}
	return int(tag.RowsAffected()), nil
}

// FailJob ends a running job with an error code.
func (s *Store) FailJob(ctx context.Context, id uuid.UUID, code string, event AuditEvent) error {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE jobs SET status = 'failed', error = $2, finished_at = now() WHERE id = $1 AND status = 'running'`, id, code)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return err
	})
	return passthrough("fail job", err)
}

// CancelJob cancels a job that is queued or running.
func (s *Store) CancelJob(ctx context.Context, id uuid.UUID, event AuditEvent) (Job, error) {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			UPDATE jobs j SET status = 'cancelled', finished_at = now() FROM machines m
			WHERE j.id = $1 AND m.id = j.machine_id AND j.status IN ('queued', 'running') RETURNING m.name`, id).Scan(&event.Target)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		event.Detail = map[string]string{"job": id.String()}
		return err
	})
	if err != nil {
		return Job{}, passthrough("cancel job", err)
	}
	return s.Job(ctx, id)
}

// RuleResult is the outcome of a rule in a report.
type RuleResult struct {
	RuleID   string
	Title    string
	Severity string
	Result   string
	// Waiver is the waiver that covers the failure today, if any.
	Waiver *WaiverRef
	// Previous is the outcome in the previous report, when it differs.
	Previous string

	groups []string
	weight float64
}

// WaiverRef is a waiver as a report shows it.
type WaiverRef struct {
	ID            uuid.UUID
	Justification string
	ExpiresAt     time.Time
	ApprovedBy    string
}

// Report is the outcome of an evaluation.
type Report struct {
	ID           uuid.UUID
	JobID        uuid.UUID
	MachineID    uuid.UUID
	MachineName  string
	BaselineID   uuid.UUID
	BaselineName string
	ProfileID    string
	ProfileTitle string
	// Score, Failed and Waived take today's waivers into account; RawScore
	// is what OpenSCAP computed.
	Score    float64
	RawScore float64
	Passed   int
	Failed   int
	Waived   int
	Other    int
	// PreviousID is the report before this one for the same profile;
	// Regressions and Fixed count the rules that changed since. Set by Report.
	PreviousID  *uuid.UUID
	Regressions int
	Fixed       int
	StartedAt   time.Time
	FinishedAt  time.Time
	CreatedAt   time.Time
	// Rules is filled by Report, not by ListReports.
	Rules []RuleResult
}

// ReportInput is what an evaluation found.
type ReportInput struct {
	Score      float64
	StartedAt  time.Time
	FinishedAt time.Time
	Rules      []RuleResult
}

// CompleteEvaluation stores the report of a running job and ends the job. It
// returns ErrNotFound when the job was cancelled meanwhile.
func (s *Store) CompleteEvaluation(ctx context.Context, jobID uuid.UUID, in ReportInput, event AuditEvent) (uuid.UUID, error) {
	var reportID uuid.UUID
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		var machineID, baselineID uuid.UUID
		var profileID string
		err := tx.QueryRow(ctx, `
			UPDATE jobs j SET status = 'succeeded', finished_at = now() FROM machines m
			WHERE j.id = $1 AND m.id = j.machine_id AND j.status = 'running'
			RETURNING j.machine_id, j.baseline_id, j.profile_id, m.name`, jobID).Scan(&machineID, &baselineID, &profileID, &event.Target)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var passed, failed, other int
		rows := make([][]any, 0, len(in.Rules))
		for _, r := range in.Rules {
			switch r.Result {
			case "pass", "fixed":
				passed++
			case "fail":
				failed++
			default:
				other++
			}
			rows = append(rows, []any{nil, r.RuleID, r.Result, r.Severity})
		}
		err = tx.QueryRow(ctx, `
			INSERT INTO reports (job_id, machine_id, baseline_id, profile_id, score, passed, failed, other, started_at, finished_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id`,
			jobID, machineID, baselineID, profileID, in.Score, passed, failed, other, in.StartedAt, in.FinishedAt).Scan(&reportID)
		if err != nil {
			return err
		}
		for _, row := range rows {
			row[0] = reportID
		}
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"report_rules"}, []string{"report_id", "rule_id", "result", "severity"}, pgx.CopyFromRows(rows)); err != nil {
			return err
		}
		var regressions int
		err = tx.QueryRow(ctx, `
			SELECT count(*) FROM report_rules n JOIN report_rules p ON p.rule_id = n.rule_id
			WHERE n.report_id = $1 AND n.result = 'fail' AND p.result IN ('pass', 'fixed') AND p.report_id = (
				SELECT id FROM reports WHERE machine_id = $2 AND baseline_id = $3 AND profile_id = $4 AND id <> $1
				ORDER BY created_at DESC, id LIMIT 1)`, reportID, machineID, baselineID, profileID).Scan(&regressions)
		if err != nil {
			return err
		}
		event.Detail = map[string]string{
			"machine": machineID.String(), "job": jobID.String(), "report": reportID.String(),
			"score": fmt.Sprintf("%.2f", in.Score), "failed": fmt.Sprint(failed), "regressions": fmt.Sprint(regressions),
		}
		return nil
	})
	if err != nil {
		return uuid.Nil, passthrough("complete evaluation", err)
	}
	return reportID, nil
}

const reportColumns = `r.id, r.job_id, r.machine_id, m.name, r.baseline_id, b.name, r.profile_id, p.title,
	r.score::float8, r.passed, r.failed, r.other, r.started_at, r.finished_at, r.created_at`

const reportJoins = ` FROM reports r JOIN machines m ON m.id = r.machine_id JOIN baselines b ON b.id = r.baseline_id
	JOIN baseline_profiles p ON p.baseline_id = r.baseline_id AND p.profile_id = r.profile_id `

func scanReport(row pgx.CollectableRow) (Report, error) {
	var r Report
	err := row.Scan(&r.ID, &r.JobID, &r.MachineID, &r.MachineName, &r.BaselineID, &r.BaselineName, &r.ProfileID, &r.ProfileTitle,
		&r.Score, &r.Passed, &r.Failed, &r.Other, &r.StartedAt, &r.FinishedAt, &r.CreatedAt)
	return r, err
}

// ListReports returns the reports of a machine, newest first, without rules.
func (s *Store) ListReports(ctx context.Context, machineID uuid.UUID, limit int) ([]Report, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+reportColumns+reportJoins+`WHERE r.machine_id = $1 ORDER BY r.created_at DESC, r.id LIMIT $2`, machineID, limit)
	if err != nil {
		return nil, fmt.Errorf("list reports: %w", err)
	}
	reports, err := pgx.CollectRows(rows, scanReport)
	if err != nil {
		return nil, fmt.Errorf("list reports: %w", err)
	}
	if err := s.loadRules(ctx, reports); err != nil {
		return nil, err
	}
	for i := range reports {
		reports[i].Rules = nil
	}
	return reports, nil
}

// Report returns a report with the outcome of each rule, failures first,
// then by severity, and what changed since the previous report.
func (s *Store) Report(ctx context.Context, id uuid.UUID) (Report, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+reportColumns+reportJoins+`WHERE r.id = $1`, id)
	if err != nil {
		return Report{}, fmt.Errorf("read report: %w", err)
	}
	found, err := pgx.CollectRows(rows, scanReport)
	if err != nil {
		return Report{}, fmt.Errorf("read report: %w", err)
	}
	if len(found) == 0 {
		return Report{}, ErrNotFound
	}
	if err := s.loadRules(ctx, found); err != nil {
		return Report{}, err
	}
	report := found[0]
	if report.Rules == nil {
		report.Rules = []RuleResult{}
	}

	rows, err = s.pool.Query(ctx, `
		SELECT p.report_id, p.rule_id, p.result FROM report_rules p
		WHERE p.report_id = (
			SELECT id FROM reports WHERE machine_id = $1 AND baseline_id = $2 AND profile_id = $3 AND (created_at, id) < ($4, $5)
			ORDER BY created_at DESC, id DESC LIMIT 1)`,
		report.MachineID, report.BaselineID, report.ProfileID, report.CreatedAt, report.ID)
	if err != nil {
		return Report{}, fmt.Errorf("read previous report: %w", err)
	}
	defer rows.Close()
	before := map[string]string{}
	for rows.Next() {
		var previous uuid.UUID
		var rule, result string
		if err := rows.Scan(&previous, &rule, &result); err != nil {
			return Report{}, fmt.Errorf("read previous report: %w", err)
		}
		report.PreviousID = &previous
		before[rule] = result
	}
	if err := rows.Err(); err != nil {
		return Report{}, fmt.Errorf("read previous report: %w", err)
	}
	for i := range report.Rules {
		rule := &report.Rules[i]
		was, known := before[rule.RuleID]
		if !known || was == rule.Result {
			continue
		}
		rule.Previous = was
		switch {
		case rule.Result == "fail" && (was == "pass" || was == "fixed"):
			report.Regressions++
		case was == "fail" && (rule.Result == "pass" || rule.Result == "fixed"):
			report.Fixed++
		}
	}
	return report, nil
}

// loadRules fills the rules of the reports and derives their score and
// counts from them, with the waivers in force today.
func (s *Store) loadRules(ctx context.Context, reports []Report) error {
	if len(reports) == 0 {
		return nil
	}
	index := make(map[uuid.UUID]*Report, len(reports))
	ids := make([]uuid.UUID, 0, len(reports))
	for i := range reports {
		index[reports[i].ID] = &reports[i]
		ids = append(ids, reports[i].ID)
	}
	rows, err := s.pool.Query(ctx, `
		SELECT rr.report_id, rr.rule_id, coalesce(br.title, rr.rule_id), rr.severity, rr.result,
		       coalesce(br.groups, '{}'), coalesce(br.weight, 1), w.id, w.justification, w.expires_at, w.approved_label
		FROM report_rules rr
		JOIN reports r ON r.id = rr.report_id
		LEFT JOIN baseline_rules br ON br.baseline_id = r.baseline_id AND br.rule_id = rr.rule_id
		LEFT JOIN LATERAL (
			SELECT w.id, w.justification, w.expires_at, w.approved_label FROM waivers w
			WHERE rr.result = 'fail' AND w.baseline_id = r.baseline_id AND w.rule_id = rr.rule_id
			  AND w.approved_at IS NOT NULL AND w.revoked_at IS NULL AND w.expires_at > now()
			  AND (w.machine_id = r.machine_id
			       OR w.group_id IN (SELECT gm.group_id FROM machine_group_members gm WHERE gm.machine_id = r.machine_id))
			ORDER BY (w.machine_id IS NULL), w.expires_at DESC LIMIT 1) w ON true
		WHERE rr.report_id = ANY ($1)
		ORDER BY rr.report_id, (rr.result <> 'fail'), array_position(ARRAY['high', 'medium', 'low', 'info', 'unknown'], rr.severity), rr.rule_id`, ids)
	if err != nil {
		return fmt.Errorf("read report rules: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var reportID uuid.UUID
		var rule RuleResult
		var waiverID *uuid.UUID
		var justification, approvedBy *string
		var expiresAt *time.Time
		if err := rows.Scan(&reportID, &rule.RuleID, &rule.Title, &rule.Severity, &rule.Result, &rule.groups, &rule.weight,
			&waiverID, &justification, &expiresAt, &approvedBy); err != nil {
			return fmt.Errorf("read report rules: %w", err)
		}
		if waiverID != nil {
			rule.Waiver = &WaiverRef{ID: *waiverID, Justification: *justification, ExpiresAt: *expiresAt, ApprovedBy: *approvedBy}
		}
		index[reportID].Rules = append(index[reportID].Rules, rule)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read report rules: %w", err)
	}
	for i := range reports {
		summarise(&reports[i])
	}
	return nil
}

// summarise counts the rules of a report and scores it. A waived failure
// leaves the score, as a rule that does not apply would.
func summarise(r *Report) {
	r.RawScore = r.Score
	r.Passed, r.Failed, r.Waived, r.Other = 0, 0, 0, 0
	scored := make([]scap.Scored, 0, len(r.Rules))
	for _, rule := range r.Rules {
		result := rule.Result
		switch {
		case rule.Waiver != nil:
			r.Waived++
			result = "notapplicable"
		case result == "pass" || result == "fixed":
			r.Passed++
		case result == "fail":
			r.Failed++
		default:
			r.Other++
		}
		scored = append(scored, scap.Scored{Groups: rule.groups, Weight: rule.weight, Result: result})
	}
	if r.Waived > 0 {
		r.Score = scap.Score(scored)
	}
}
