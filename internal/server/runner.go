package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"drydock/internal/maintenance"
	"drydock/internal/scap"
	"drydock/internal/secretbox"
	"drydock/internal/software"
	"drydock/internal/sshprobe"
	"drydock/internal/store"
)

// JobDatabase is what the runner needs from the persistence layer.
type JobDatabase interface {
	MatchDatabase
	RecoverJobs(ctx context.Context) (int, error)
	ClaimJob(ctx context.Context) (store.Job, error)
	FailJob(ctx context.Context, id uuid.UUID, code string, event store.AuditEvent) error
	CompleteEvaluation(ctx context.Context, jobID uuid.UUID, in store.ReportInput, event store.AuditEvent) (uuid.UUID, error)
	BaselineContent(ctx context.Context, id uuid.UUID) ([]byte, error)
	MachineAccess(ctx context.Context, id uuid.UUID) (store.MachineAccess, error)
	DueEvaluations(ctx context.Context, limit int) ([]uuid.UUID, error)
	EnqueueEvaluation(ctx context.Context, machineID uuid.UUID, ref *store.ProfileRef, event store.AuditEvent) (store.Job, error)
	RemediationPlaybook(ctx context.Context, id uuid.UUID) (string, []byte, error)
	DueSoftware(ctx context.Context, limit int) ([]uuid.UUID, error)
	ReplaceSoftware(ctx context.Context, machineID uuid.UUID, inv *software.Inventory, stacks []software.Stack, event store.AuditEvent) error
	FailSoftware(ctx context.Context, machineID uuid.UUID, code string, event store.AuditEvent) error
	SetJobSnapshot(ctx context.Context, id uuid.UUID, name string) error
	MachineWindows(ctx context.Context, machineID uuid.UUID) ([]maintenance.Window, error)
	CompleteRun(ctx context.Context, jobID uuid.UUID, code, output string, event store.AuditEvent) error
}

// ExecFunc runs a command on a machine; sshprobe.Exec unless a test replaces it.
type ExecFunc func(ctx context.Context, target sshprobe.Target, command string, stdin io.Reader, limit int64) ([]byte, error)

const (
	jobWorkers        = 4
	scheduleBatch     = 20
	evaluationTimeout = 30 * time.Minute
	changeTimeout     = 60 * time.Minute
	// What Ansible prints is bounded when read, then when stored.
	maxOutputBytes       = 8 << 20
	maxStoredOutputBytes = 1 << 20
	// Results arrive gzipped; both sizes are bounded.
	maxResultsBytes         = 64 << 20
	maxResultsUnzippedBytes = 512 << 20
)

// Runner executes the queued jobs.
type Runner struct {
	db      JobDatabase
	secrets *secretbox.Box
	exec    ExecFunc
	wake    chan struct{}
	plan    chan struct{}

	mu      sync.Mutex
	cancels map[uuid.UUID]context.CancelFunc

	// feeds is told when a machine runs a release whose advisories are not loaded.
	feeds *Feeds
	// alerter is told when findings or reports change.
	alerter *Alerter
}

// WatchAlerts makes the runner ask for an evaluation of the alerts when a
// report or a software collection may have changed what they tell.
func (r *Runner) WatchAlerts(a *Alerter) { r.alerter = a }

// WatchFeeds makes the runner ask for the advisories of a release it meets
// for the first time.
func (r *Runner) WatchFeeds(feeds *Feeds) { r.feeds = feeds }

// NewRunner returns a runner; a nil exec reaches the real machines.
func NewRunner(db JobDatabase, secrets *secretbox.Box, exec ExecFunc) *Runner {
	if exec == nil {
		exec = sshprobe.Exec
	}
	return &Runner{db: db, secrets: secrets, exec: exec, wake: make(chan struct{}, 1), plan: make(chan struct{}, 1), cancels: map[uuid.UUID]context.CancelFunc{}}
}

// Wake tells the runner that a job was queued.
func (r *Runner) Wake() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// Plan tells the runner that a schedule changed.
func (r *Runner) Plan() {
	select {
	case r.plan <- struct{}{}:
	default:
	}
}

// Cancel interrupts a job if it is running here.
func (r *Runner) Cancel(id uuid.UUID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if cancel := r.cancels[id]; cancel != nil {
		cancel()
	}
}

// Run takes back the jobs a previous process left running, then executes the
// queue until ctx is done.
func (r *Runner) Run(ctx context.Context, logger *slog.Logger) {
	if n, err := r.db.RecoverJobs(ctx); err != nil {
		logger.Warn("interrupted jobs not recovered", "error", err)
	} else if n > 0 {
		logger.Info("interrupted jobs queued again", "jobs", n)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for ctx.Err() == nil {
			if _, err := r.Schedule(ctx); err != nil && ctx.Err() == nil {
				logger.Warn("scheduled evaluations not queued", "error", err)
			}
			select {
			case <-ctx.Done():
			case <-r.plan:
			case <-ticker.C:
			}
		}
	})
	wg.Go(func() { r.collectDue(ctx, logger) })
	for range jobWorkers {
		wg.Go(func() {
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			for ctx.Err() == nil {
				worked, err := r.Step(ctx)
				if err != nil && ctx.Err() == nil {
					logger.Warn("job not processed", "error", err)
				}
				if worked {
					continue
				}
				select {
				case <-ctx.Done():
				case <-r.wake:
					// Pass the signal on: several jobs may be waiting.
					r.Wake()
				case <-ticker.C:
				}
			}
		})
	}
	wg.Wait()
}

// Schedule queues the evaluations that are due and returns how many. A
// bounded batch per call spreads a large fleet over several minutes.
func (r *Runner) Schedule(ctx context.Context) (int, error) {
	due, err := r.db.DueEvaluations(ctx, scheduleBatch)
	if err != nil {
		return 0, err
	}
	queued := 0
	for _, id := range due {
		event := store.AuditEvent{Actor: "drydock", Action: "evaluation.schedule", Outcome: store.OutcomeSuccess}
		_, err := r.db.EnqueueEvaluation(ctx, id, nil, event)
		switch {
		case errors.Is(err, store.ErrBusy), errors.Is(err, store.ErrNoBaseline), errors.Is(err, store.ErrNotFound):
		case err != nil:
			return queued, err
		default:
			queued++
		}
	}
	if queued > 0 {
		r.Wake()
	}
	return queued, nil
}

// Step runs one queued job to its end. It reports false when the queue is empty.
func (r *Runner) Step(ctx context.Context) (bool, error) {
	job, err := r.db.ClaimJob(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	timeout := evaluationTimeout
	if job.Kind != store.JobEvaluation {
		timeout = changeTimeout
	}
	jobCtx, cancel := context.WithTimeout(ctx, timeout)
	r.mu.Lock()
	r.cancels[job.ID] = cancel
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.cancels, job.ID)
		r.mu.Unlock()
		cancel()
	}()

	if job.Kind != store.JobEvaluation {
		return true, r.change(ctx, jobCtx, job)
	}
	event := store.AuditEvent{Actor: "drydock", Action: "evaluation.complete", Target: job.MachineName, Outcome: store.OutcomeSuccess}
	report, code := r.evaluate(jobCtx, job)
	if ctx.Err() != nil {
		// The server is stopping: the job stays running and is recovered at the next start.
		return true, nil
	}
	if code != "" {
		event.Action, event.Outcome = "evaluation.fail", store.OutcomeFailure
		event.Detail = map[string]string{"job": job.ID.String(), "machine": job.MachineID.String(), "error": code}
		err = r.db.FailJob(ctx, job.ID, code, event)
	} else {
		_, err = r.db.CompleteEvaluation(ctx, job.ID, report, event)
		r.alerter.Trigger()
	}
	// ErrNotFound: the job was cancelled while it ran, its outcome is dropped.
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return true, err
	}
	return true, nil
}

// target returns how to reach a machine, or an error code.
func (r *Runner) target(ctx context.Context, machineID uuid.UUID) (sshprobe.Target, string) {
	access, err := r.db.MachineAccess(ctx, machineID)
	if errors.Is(err, store.ErrNoAuthority) {
		return sshprobe.Target{}, "no_authority"
	}
	if err != nil {
		return sshprobe.Target{}, "machine_unavailable"
	}
	if access.Machine.HostKey == nil || access.Jump != nil && access.Jump.Machine.HostKey == nil {
		return sshprobe.Target{}, string(sshprobe.StatusHostKeyUnverified)
	}
	target, err := accessTarget(r.secrets, access)
	if err != nil {
		return sshprobe.Target{}, "internal"
	}
	return target, ""
}

// accessTarget turns what the store holds on a machine, and on its jump host,
// into an SSH target. A host key that is not trusted yet is left nil.
func accessTarget(secrets *secretbox.Box, access store.MachineAccess) (sshprobe.Target, error) {
	return machineTarget(secrets, access, false)
}

func machineTarget(secrets *secretbox.Box, access store.MachineAccess, jumpHost bool) (sshprobe.Target, error) {
	target := sshprobe.Target{
		Address: net.JoinHostPort(access.Machine.Address, strconv.Itoa(access.Machine.Port)),
		User:    access.Machine.Username,
	}
	privateKey, err := secrets.Open(access.SealedKey, identityContext(access.IdentityID))
	if err != nil {
		return sshprobe.Target{}, err
	}
	if target.Signer, _, err = sshprobe.ParsePrivateKey(privateKey, ""); err != nil {
		return sshprobe.Target{}, err
	}
	if access.Authority != nil {
		caKey, err := secrets.Open(access.Authority.SealedKey, authorityContext(access.Authority.ID))
		if err != nil {
			return sshprobe.Target{}, err
		}
		authority, _, err := sshprobe.ParsePrivateKey(caKey, "")
		if err != nil {
			return sshprobe.Target{}, err
		}
		// The key identifier is what sshd logs: it names the machine.
		keyID := "drydock machine=" + access.Machine.Name + " id=" + access.Machine.ID.String()
		if target.Signer, err = sshprobe.Certify(target.Signer, authority, target.User, keyID, jumpHost, time.Now()); err != nil {
			return sshprobe.Target{}, err
		}
	}
	if access.Machine.HostKey != nil {
		if target.HostKey, err = sshprobe.ParseAuthorizedKey(*access.Machine.HostKey); err != nil {
			return sshprobe.Target{}, err
		}
	}
	if access.Jump != nil {
		jump, err := machineTarget(secrets, *access.Jump, true)
		if err != nil {
			return sshprobe.Target{}, err
		}
		target.Jump = &jump
	}
	return target, nil
}

// change simulates or applies the playbook of a remediation and records
// what Ansible printed.
func (r *Runner) change(ctx, jobCtx context.Context, job store.Job) error {
	code, output := r.play(jobCtx, job)
	if ctx.Err() != nil {
		// The server is stopping: the job is failed at the next start, never replayed.
		return nil //nolint:nilerr // stopping is not a failure of the job
	}
	event := store.AuditEvent{Actor: "drydock", Action: "remediation." + job.Kind + ".complete", Target: job.MachineName, Outcome: store.OutcomeSuccess}
	if code != "" {
		event.Outcome = store.OutcomeFailure
	}
	err := r.db.CompleteRun(ctx, job.ID, code, output, event)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	switch {
	case job.Kind != store.JobApply:
	case job.BaselineID == nil:
		// An update is measured by what the machine now carries.
		event := store.AuditEvent{Actor: "drydock", Action: "software.collect", Outcome: store.OutcomeSuccess}
		if _, err := r.Collect(ctx, job.MachineID, event); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
	default:
		// The evaluation that measures the effect was queued with the result.
		r.Wake()
	}
	return nil
}

// play runs the playbook on the machine. It returns an error code, empty
// when Ansible succeeded, and the output of Ansible.
func (r *Runner) play(ctx context.Context, job store.Job) (code, output string) {
	if job.RemediationID == nil || (job.Kind != store.JobCheck && job.Kind != store.JobApply) {
		return "internal", ""
	}
	target, code := r.target(ctx, job.MachineID)
	if code != "" {
		return code, ""
	}
	playbook, want, err := r.db.RemediationPlaybook(ctx, *job.RemediationID)
	if err != nil {
		return "internal", ""
	}
	// What runs is what was shown: the fingerprint is checked here and again on the machine.
	sum := sha256.Sum256([]byte(playbook))
	if !bytes.Equal(sum[:], want) {
		return "playbook_changed", ""
	}
	var zipped bytes.Buffer
	zip := gzip.NewWriter(&zipped)
	if _, err := zip.Write([]byte(playbook)); err != nil || zip.Close() != nil {
		return "internal", ""
	}
	if job.Kind == store.JobApply {
		// A job may have waited past the end of its window: checked again.
		windows, err := r.db.MachineWindows(ctx, job.MachineID)
		if err != nil {
			return "internal", ""
		}
		if !maintenance.Allowed(windows, time.Now()) {
			return "outside_maintenance_window", ""
		}
		if code := r.snapshot(ctx, job); code != "" {
			return code, ""
		}
	}
	command := sshprobe.CmdRemediate + job.Kind + " " + hex.EncodeToString(sum[:])
	out, err := r.exec(ctx, target, command, &zipped, maxOutputBytes)
	if err != nil {
		return changeFailure(ctx, err), ""
	}
	text, status, ok := splitOutput(out)
	switch {
	case !ok:
		return "invalid_output", text
	case status != 0 && strings.Contains(text, "couldn't resolve module/action"):
		return "module_missing", text
	case status != 0:
		return "playbook_failed", text
	}
	return "", text
}

var domainRE = regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._-]{0,63}$`)

// snapshot takes a snapshot of the machine on its host before a change. A
// machine without a known host is not snapshotted; one whose snapshot fails
// is not changed.
func (r *Runner) snapshot(ctx context.Context, job store.Job) string {
	access, err := r.db.MachineAccess(ctx, job.MachineID)
	if err != nil {
		return "machine_unavailable"
	}
	host := access.Machine.Hypervisor
	if host == nil {
		return ""
	}
	if !domainRE.MatchString(host.Domain) {
		return "snapshot_failed"
	}
	target, code := r.target(ctx, host.ID)
	if code != "" {
		return "snapshot_host_unreachable"
	}
	name := "drydock-" + job.ID.String()[:8] + "-" + time.Now().UTC().Format("20060102t150405")
	if _, err := r.exec(ctx, target, sshprobe.CmdSnapshotCreate+host.Domain+" "+name, nil, 4096); err != nil {
		return snapshotFailure(err)
	}
	if err := r.db.SetJobSnapshot(ctx, job.ID, name); err != nil {
		return "internal"
	}
	return ""
}

// snapshotFailure names why the snapshot wrapper did not do its work.
func snapshotFailure(err error) string {
	var failure *sshprobe.ExecError
	if !errors.As(err, &failure) || failure.Status != sshprobe.StatusOK {
		return "snapshot_host_unreachable"
	}
	switch failure.ExitCode {
	case 77:
		return "snapshot_not_allowed"
	case 66:
		return "snapshot_no_domain"
	case 70:
		return "snapshot_failed"
	default:
		return "snapshot_wrapper_refused"
	}
}

var trailerRE = regexp.MustCompile(`\ndrydock-remediate: status (\d{1,3})\n*$`)

// splitOutput separates what Ansible printed from the status line the
// wrapper adds. The output is text from a machine: it is cleaned and bounded.
func splitOutput(out []byte) (text string, status int, ok bool) {
	raw := "\n" + string(out)
	if m := trailerRE.FindStringSubmatchIndex(raw); m != nil {
		status, _ = strconv.Atoi(raw[m[2]:m[3]])
		raw, ok = raw[:m[0]], true
	}
	text = strings.Map(func(c rune) rune {
		if (c < 0x20 && c != '\n' && c != '\t') || c == 0x7f {
			return -1
		}
		return c
	}, strings.ToValidUTF8(raw, "\uFFFD"))
	text = strings.Trim(text, "\n")
	if len(text) > maxStoredOutputBytes {
		text = "[…]\n" + strings.ToValidUTF8(text[len(text)-maxStoredOutputBytes:], "")
	}
	return text, status, ok
}

// changeFailure names why the remediation wrapper gave no output.
func changeFailure(ctx context.Context, err error) string {
	var failure *sshprobe.ExecError
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, sshprobe.ErrOutputTooLarge):
		return "output_too_large"
	case !errors.As(err, &failure):
		return "failed"
	case failure.Status != sshprobe.StatusOK:
		return string(failure.Status)
	}
	switch failure.ExitCode {
	case 69:
		return "ansible_missing"
	case 65:
		return "playbook_refused"
	default:
		return "wrapper_refused"
	}
}

// evaluate runs the evaluation on the machine and reads its results. It
// returns an error code when no report can be made.
func (r *Runner) evaluate(ctx context.Context, job store.Job) (store.ReportInput, string) {
	none := store.ReportInput{}
	// The profile becomes a command argument: checked again, whatever the database holds.
	if !scap.ValidID(job.ProfileID) {
		return none, "invalid_profile"
	}
	target, code := r.target(ctx, job.MachineID)
	if code != "" {
		return none, code
	}
	if job.BaselineID == nil {
		return none, "internal"
	}
	content, err := r.db.BaselineContent(ctx, *job.BaselineID)
	if err != nil {
		return none, "internal"
	}

	out, err := r.exec(ctx, target, sshprobe.CmdAuditEvaluate+job.ProfileID, bytes.NewReader(content), maxResultsBytes)
	if err != nil {
		return none, execFailure(ctx, err)
	}
	unzipped, err := gzip.NewReader(bytes.NewReader(out))
	if err != nil {
		return none, "invalid_results"
	}
	results, err := scap.ParseResults(io.LimitReader(unzipped, maxResultsUnzippedBytes))
	// A machine answers for the profile it was asked, or its answer is not a report.
	if err != nil || results.Profile != job.ProfileID || len(results.Rules) == 0 {
		return none, "invalid_results"
	}
	report := store.ReportInput{Score: results.Score, StartedAt: results.Started, FinishedAt: results.Finished}
	if report.StartedAt.IsZero() || report.FinishedAt.Before(report.StartedAt) {
		report.StartedAt, report.FinishedAt = *job.StartedAt, time.Now()
	}
	seen := make(map[string]bool, len(results.Rules))
	for _, rule := range results.Rules {
		if seen[rule.Rule] {
			return none, "invalid_results"
		}
		seen[rule.Rule] = true
		report.Rules = append(report.Rules, store.RuleResult{RuleID: rule.Rule, Severity: rule.Severity, Result: rule.Result})
	}
	return report, ""
}

// execFailure names why a command did not give its output. Nothing a machine
// wrote is part of the code.
func execFailure(ctx context.Context, err error) string {
	var failure *sshprobe.ExecError
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, sshprobe.ErrOutputTooLarge):
		return "results_too_large"
	case !errors.As(err, &failure):
		return "failed"
	case failure.Status != sshprobe.StatusOK:
		return string(failure.Status)
	}
	// Exit statuses of the audit wrapper.
	switch failure.ExitCode {
	case 69:
		return "oscap_missing"
	case 65:
		return "content_too_large"
	case 70:
		return "evaluation_failed"
	default:
		return "wrapper_refused"
	}
}
