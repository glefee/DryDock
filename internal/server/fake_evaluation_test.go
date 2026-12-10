package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"drydock/internal/maintenance"
	"drydock/internal/software"
	"drydock/internal/store"
)

type fakeBaseline struct {
	store.Baseline
	content []byte
	rules   []store.BaselineRule
	values  map[string]map[string]string
}

type fakeSoftware struct {
	store.Software
	packages []software.Package
	contents []software.ImageContent
}

type fakeRemediation struct {
	store.Remediation
	author uuid.UUID
}

type fakeEvaluation struct {
	baselines []*fakeBaseline
	jobs      []*store.Job
	reports   []*store.Report
	waivers   []*store.Waiver
	remedies  []*fakeRemediation
	localFix  []*store.LocalFix
	software  map[uuid.UUID]*fakeSoftware
	machines  map[uuid.UUID]store.ProfileRef
	groups    map[uuid.UUID]store.ProfileRef
}

func (f *fakeDB) baseline(id uuid.UUID) *fakeBaseline {
	for _, b := range f.eval.baselines {
		if b.ID == id {
			return b
		}
	}
	return nil
}

func (f *fakeDB) assignment(ref store.ProfileRef, group *string) *store.Assignment {
	b := f.baseline(ref.BaselineID)
	if b == nil {
		return nil
	}
	for _, p := range b.Profiles {
		if p.ID == ref.ProfileID {
			return &store.Assignment{ProfileRef: ref, BaselineName: b.Name, ProfileTitle: p.Title, Group: group}
		}
	}
	return nil
}

// effective is the assignment of a machine: its own, else that of a group.
func (f *fakeDB) effective(m *store.Machine) *store.Assignment {
	if ref, ok := f.eval.machines[m.ID]; ok {
		return f.assignment(ref, nil)
	}
	for _, g := range m.Groups {
		if ref, ok := f.eval.groups[g.ID]; ok {
			return f.assignment(ref, &g.Name)
		}
	}
	return nil
}

func (f *fakeDB) CreateBaseline(_ context.Context, in store.BaselineInput, event store.AuditEvent) (store.Baseline, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, b := range f.eval.baselines {
		if strings.EqualFold(b.Name, in.Name) || bytes.Equal(b.SHA256, in.SHA256) {
			return store.Baseline{}, store.ErrConflict
		}
	}
	b := &fakeBaseline{content: in.Content, rules: in.Rules, values: in.Values, Baseline: store.Baseline{
		ID: uuid.New(), Name: in.Name, BenchmarkID: in.BenchmarkID, Title: in.Title, Version: in.Version, SHA256: in.SHA256,
		Size: in.Size, Rules: len(in.Rules), CreatedBy: in.CreatedBy, CreatedAt: time.Now(), Profiles: in.Profiles,
	}}
	f.eval.baselines = append(f.eval.baselines, b)
	f.record(event)
	return b.Baseline, nil
}

func (f *fakeDB) ListBaselines(context.Context) ([]store.Baseline, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	list := make([]store.Baseline, 0, len(f.eval.baselines))
	for _, b := range f.eval.baselines {
		list = append(list, b.Baseline)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return list, nil
}

func (f *fakeDB) Baseline(_ context.Context, id uuid.UUID) (store.Baseline, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if b := f.baseline(id); b != nil {
		return b.Baseline, nil
	}
	return store.Baseline{}, store.ErrNotFound
}

func (f *fakeDB) BaselineContent(_ context.Context, id uuid.UUID) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if b := f.baseline(id); b != nil {
		return b.content, nil
	}
	return nil, store.ErrNotFound
}

func (f *fakeDB) BaselineRule(_ context.Context, baselineID uuid.UUID, ruleID string) (store.BaselineRule, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if b := f.baseline(baselineID); b != nil {
		for _, r := range b.rules {
			if r.ID == ruleID {
				return r, nil
			}
		}
	}
	return store.BaselineRule{}, store.ErrNotFound
}

func (f *fakeDB) DeleteBaseline(_ context.Context, id uuid.UUID, event store.AuditEvent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, ref := range f.eval.machines {
		if ref.BaselineID == id {
			return store.ErrInUse
		}
	}
	for _, j := range f.eval.jobs {
		if j.BaselineID != nil && *j.BaselineID == id {
			return store.ErrInUse
		}
	}
	for i, b := range f.eval.baselines {
		if b.ID == id {
			f.eval.baselines = append(f.eval.baselines[:i], f.eval.baselines[i+1:]...)
			f.record(event)
			return nil
		}
	}
	return store.ErrNotFound
}

func (f *fakeDB) SetMachineBaseline(_ context.Context, id uuid.UUID, ref *store.ProfileRef, event store.AuditEvent) (store.Machine, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.inv.machines[id]
	if !ok {
		return store.Machine{}, store.ErrNotFound
	}
	if f.eval.machines == nil {
		f.eval.machines = map[uuid.UUID]store.ProfileRef{}
	}
	if ref == nil {
		delete(f.eval.machines, id)
	} else {
		if f.assignment(*ref, nil) == nil {
			return store.Machine{}, store.ErrInvalidReference
		}
		f.eval.machines[id] = *ref
	}
	f.record(event)
	out := *m
	out.Baseline = f.effective(m)
	return out, nil
}

func (f *fakeDB) SetGroupBaseline(_ context.Context, id uuid.UUID, ref *store.ProfileRef, event store.AuditEvent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.inv.groups[id]; !ok {
		return store.ErrNotFound
	}
	if f.eval.groups == nil {
		f.eval.groups = map[uuid.UUID]store.ProfileRef{}
	}
	if ref == nil {
		delete(f.eval.groups, id)
	} else {
		if f.assignment(*ref, nil) == nil {
			return store.ErrInvalidReference
		}
		f.eval.groups[id] = *ref
	}
	f.record(event)
	return nil
}

func (f *fakeDB) EnqueueEvaluation(_ context.Context, machineID uuid.UUID, ref *store.ProfileRef, event store.AuditEvent) (store.Job, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.inv.machines[machineID]
	if !ok {
		return store.Job{}, store.ErrNotFound
	}
	var chosen *store.Assignment
	if ref != nil {
		if chosen = f.assignment(*ref, nil); chosen == nil {
			return store.Job{}, store.ErrInvalidReference
		}
	} else if chosen = f.effective(m); chosen == nil {
		return store.Job{}, store.ErrNoBaseline
	}
	for _, j := range f.eval.jobs {
		if j.MachineID == machineID && (j.Status == store.JobQueued || j.Status == store.JobRunning) {
			return store.Job{}, store.ErrBusy
		}
	}
	job := &store.Job{
		ID: uuid.New(), Kind: "evaluation", MachineID: m.ID, MachineName: m.Name, BaselineID: &chosen.BaselineID, BaselineName: chosen.BaselineName,
		ProfileID: chosen.ProfileID, ProfileTitle: chosen.ProfileTitle, Status: store.JobQueued, RequestedBy: event.Actor, CreatedAt: time.Now(),
	}
	f.eval.jobs = append(f.eval.jobs, job)
	f.record(event)
	return *job, nil
}

func (f *fakeDB) job(id uuid.UUID) *store.Job {
	for _, j := range f.eval.jobs {
		if j.ID == id {
			return j
		}
	}
	return nil
}

func (f *fakeDB) Job(_ context.Context, id uuid.UUID) (store.Job, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if j := f.job(id); j != nil {
		return *j, nil
	}
	return store.Job{}, store.ErrNotFound
}

func (f *fakeDB) ListJobs(_ context.Context, machineID *uuid.UUID, limit int) ([]store.Job, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	list := []store.Job{}
	for i := len(f.eval.jobs) - 1; i >= 0 && len(list) < limit; i-- {
		if j := f.eval.jobs[i]; machineID == nil || j.MachineID == *machineID {
			list = append(list, *j)
		}
	}
	return list, nil
}

func (f *fakeDB) RecoverJobs(context.Context) (int, error) { return 0, nil }

func (f *fakeDB) ClaimJob(context.Context) (store.Job, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, j := range f.eval.jobs {
		if j.Status == store.JobQueued {
			now := time.Now()
			j.Status, j.StartedAt, j.Attempts = store.JobRunning, &now, j.Attempts+1
			return *j, nil
		}
	}
	return store.Job{}, store.ErrNotFound
}

func (f *fakeDB) end(id uuid.UUID, from []string, status, code string) (*store.Job, error) {
	j := f.job(id)
	if j == nil {
		return nil, store.ErrNotFound
	}
	for _, s := range from {
		if j.Status == s {
			now := time.Now()
			j.Status, j.Error, j.FinishedAt = status, code, &now
			return j, nil
		}
	}
	return nil, store.ErrNotFound
}

func (f *fakeDB) FailJob(_ context.Context, id uuid.UUID, code string, event store.AuditEvent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, err := f.end(id, []string{store.JobRunning}, store.JobFailed, code); err != nil {
		return err
	}
	f.record(event)
	return nil
}

func (f *fakeDB) CancelJob(_ context.Context, id uuid.UUID, event store.AuditEvent) (store.Job, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	j, err := f.end(id, []string{store.JobQueued, store.JobRunning}, store.JobCancelled, "")
	if err != nil {
		return store.Job{}, err
	}
	f.record(event)
	return *j, nil
}

func (f *fakeDB) CompleteEvaluation(_ context.Context, jobID uuid.UUID, in store.ReportInput, event store.AuditEvent) (uuid.UUID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	j, err := f.end(jobID, []string{store.JobRunning}, store.JobSucceeded, "")
	if err != nil {
		return uuid.Nil, err
	}
	report := &store.Report{
		ID: uuid.New(), JobID: j.ID, MachineID: j.MachineID, MachineName: j.MachineName, BaselineID: *j.BaselineID, BaselineName: j.BaselineName,
		ProfileID: j.ProfileID, ProfileTitle: j.ProfileTitle, Score: in.Score, StartedAt: in.StartedAt, FinishedAt: in.FinishedAt, CreatedAt: time.Now(),
	}
	titles := map[string]string{}
	for _, r := range f.baseline(*j.BaselineID).rules {
		titles[r.ID] = r.Title
	}
	for _, r := range in.Rules {
		switch r.Result {
		case "pass", "fixed":
			report.Passed++
		case "fail":
			report.Failed++
		default:
			report.Other++
		}
		r.Title = titles[r.RuleID]
		report.Rules = append(report.Rules, r)
	}
	j.ReportID = &report.ID
	f.eval.reports = append(f.eval.reports, report)
	f.record(event)
	return report.ID, nil
}

func (f *fakeDB) ListReports(_ context.Context, machineID uuid.UUID, limit int) ([]store.Report, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	list := []store.Report{}
	for i := len(f.eval.reports) - 1; i >= 0 && len(list) < limit; i-- {
		if r := *f.eval.reports[i]; r.MachineID == machineID {
			r.Rules = nil
			list = append(list, r)
		}
	}
	return list, nil
}

func (f *fakeDB) Report(_ context.Context, id uuid.UUID) (store.Report, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.eval.reports {
		if r.ID != id {
			continue
		}
		out := *r
		out.Rules = append([]store.RuleResult(nil), r.Rules...)
		for i := range out.Rules {
			for _, w := range f.eval.waivers {
				if w.State == store.WaiverActive && w.RuleID == out.Rules[i].RuleID && w.MachineID != nil && *w.MachineID == r.MachineID {
					out.Rules[i].Waiver = &store.WaiverRef{ID: w.ID, Justification: w.Justification, ExpiresAt: w.ExpiresAt}
				}
			}
		}
		return out, nil
	}
	return store.Report{}, store.ErrNotFound
}

func gzipWriter(w io.Writer) *gzip.Writer { return gzip.NewWriter(w) }

func (f *fakeDB) waiver(id uuid.UUID) *store.Waiver {
	for _, w := range f.eval.waivers {
		if w.ID == id {
			return w
		}
	}
	return nil
}

func (f *fakeDB) CreateWaiver(_ context.Context, in store.WaiverInput, event store.AuditEvent) (store.Waiver, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b := f.baseline(in.BaselineID)
	if b == nil {
		return store.Waiver{}, store.ErrInvalidReference
	}
	w := &store.Waiver{
		ID: uuid.New(), BaselineID: b.ID, BaselineName: b.Name, RuleID: in.RuleID, MachineID: in.MachineID, GroupID: in.GroupID,
		Justification: in.Justification, ExpiresAt: in.ExpiresAt, RequestedBy: in.RequestedBy, RequestedLabel: in.RequestedLabel,
		CreatedAt: time.Now(), State: store.WaiverPending,
	}
	for _, r := range b.rules {
		if r.ID == in.RuleID {
			w.RuleTitle = r.Title
		}
	}
	if in.MachineID != nil {
		if m, ok := f.inv.machines[*in.MachineID]; ok {
			w.Target = m.Name
		}
	} else if g, ok := f.inv.groups[*in.GroupID]; ok {
		w.Target = g.Name
	}
	if w.RuleTitle == "" || w.Target == "" {
		return store.Waiver{}, store.ErrInvalidReference
	}
	f.eval.waivers = append(f.eval.waivers, w)
	f.record(event)
	return *w, nil
}

func (f *fakeDB) ApproveWaiver(_ context.Context, id, approver uuid.UUID, label string, event store.AuditEvent) (store.Waiver, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w := f.waiver(id)
	if w == nil || w.State != store.WaiverPending {
		return store.Waiver{}, store.ErrNotFound
	}
	if w.RequestedBy == approver {
		return store.Waiver{}, store.ErrSamePerson
	}
	now := time.Now()
	w.State, w.ApprovedLabel, w.ApprovedAt = store.WaiverActive, &label, &now
	f.record(event)
	return *w, nil
}

func (f *fakeDB) RevokeWaiver(_ context.Context, id uuid.UUID, label string, event store.AuditEvent) (store.Waiver, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w := f.waiver(id)
	if w == nil || w.RevokedAt != nil {
		return store.Waiver{}, store.ErrNotFound
	}
	now := time.Now()
	w.RevokedLabel, w.RevokedAt = &label, &now
	if w.State == store.WaiverPending {
		w.State = store.WaiverRejected
	} else {
		w.State = store.WaiverRevoked
	}
	f.record(event)
	return *w, nil
}

func (f *fakeDB) Waiver(_ context.Context, id uuid.UUID) (store.Waiver, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if w := f.waiver(id); w != nil {
		return *w, nil
	}
	return store.Waiver{}, store.ErrNotFound
}

func (f *fakeDB) ListWaivers(_ context.Context, machineID *uuid.UUID) ([]store.Waiver, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	list := []store.Waiver{}
	for i := len(f.eval.waivers) - 1; i >= 0; i-- {
		if w := f.eval.waivers[i]; machineID == nil || (w.MachineID != nil && *w.MachineID == *machineID) {
			list = append(list, *w)
		}
	}
	return list, nil
}

func (f *fakeDB) DueEvaluations(_ context.Context, limit int) ([]uuid.UUID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var due []uuid.UUID
	for id, m := range f.inv.machines {
		a := f.effective(m)
		if a == nil || a.EveryHours == nil || m.HostKey == nil || len(due) == limit {
			continue
		}
		recent := false
		for _, j := range f.eval.jobs {
			recent = recent || (j.MachineID == id && time.Since(j.CreatedAt) < time.Duration(*a.EveryHours)*time.Hour)
		}
		if !recent {
			due = append(due, id)
		}
	}
	return due, nil
}

func (f *fakeDB) Fixes(_ context.Context, baselineID uuid.UUID, profileID string, ruleIDs []string) (map[string]store.RuleFix, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]store.RuleFix{}
	b := f.baseline(baselineID)
	if b == nil {
		return out, nil
	}
	for _, r := range b.rules {
		for _, id := range ruleIDs {
			if r.ID == id {
				var fix store.RuleFix
				fix.Ansible, _ = r.Ansible.Resolve(b.values[profileID])
				fix.Bash, _ = r.Bash.Resolve(b.values[profileID])
				for _, l := range f.eval.localFix {
					if fix.Ansible == "" && l.BaselineID == baselineID && l.RuleID == id && l.State == store.LocalFixApproved {
						fix.Ansible, fix.Local = l.Code, &store.LocalFixRef{ID: l.ID, Version: l.Version, SHA256: l.SHA256, ApprovedBy: *l.ApprovedLabel}
					}
				}
				out[id] = fix
			}
		}
	}
	return out, nil
}

func (f *fakeDB) remedy(id uuid.UUID) *fakeRemediation {
	for _, x := range f.eval.remedies {
		if x.ID == id {
			return x
		}
	}
	return nil
}

// view computes what the store derives: status, sudo profile and runs.
func (f *fakeDB) view(x *fakeRemediation) store.Remediation {
	out := x.Remediation
	out.Status = store.RemediationDraft
	if m, ok := f.inv.machines[x.MachineID]; ok {
		out.SudoProfile = m.SudoProfile
	}
	out.Runs = nil
	for _, j := range f.eval.jobs {
		if j.RemediationID == nil || *j.RemediationID != x.ID {
			continue
		}
		out.Runs = append([]store.Job{*j}, out.Runs...)
		out.LastRun = &store.RunSummary{Kind: j.Kind, Status: j.Status, Error: j.Error}
		if j.Kind != store.JobApply || j.Status == store.JobCancelled {
			continue
		}
		switch j.Status {
		case store.JobSucceeded:
			out.Status = store.RemediationApplied
		case store.JobQueued, store.JobRunning:
			out.Status = store.RemediationApplying
		default:
			out.Status = store.RemediationFailed
		}
	}
	if time.Now().After(out.ExpiresAt) && out.Status != store.RemediationApplied && out.Status != store.RemediationApplying {
		out.Status = store.RemediationExpired
	}
	return out
}

func (f *fakeDB) CreateRemediation(_ context.Context, in store.RemediationInput, event store.AuditEvent) (store.Remediation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.inv.machines[in.MachineID]
	b := f.baseline(in.BaselineID)
	if !ok || b == nil {
		return store.Remediation{}, store.ErrNotFound
	}
	x := &fakeRemediation{author: in.CreatedByID, Remediation: store.Remediation{
		ID: uuid.New(), MachineID: m.ID, MachineName: m.Name, Kind: store.RemediationCompliance, ReportID: &in.ReportID, BaselineID: &b.ID, BaselineName: b.Name, ProfileID: in.ProfileID,
		SHA256: in.SHA256, CreatedBy: in.CreatedBy, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(store.RemediationLifetime),
		Playbook: in.Playbook, Rules: in.Rules, BatchID: in.BatchID,
	}}
	for i, r := range x.Rules {
		for _, known := range b.rules {
			if known.ID == r.RuleID {
				x.Rules[i].Title, x.Rules[i].Severity = known.Title, known.Severity
			}
		}
		if r.Included {
			x.Included++
		}
	}
	f.eval.remedies = append(f.eval.remedies, x)
	f.record(event)
	return f.view(x), nil
}

func (f *fakeDB) Remediation(_ context.Context, id uuid.UUID) (store.Remediation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	x := f.remedy(id)
	if x == nil {
		return store.Remediation{}, store.ErrNotFound
	}
	return f.view(x), nil
}

func (f *fakeDB) ListRemediations(_ context.Context, machineID, batchID *uuid.UUID, limit int) ([]store.Remediation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	list := []store.Remediation{}
	for i := len(f.eval.remedies) - 1; i >= 0 && len(list) < limit; i-- {
		x := f.eval.remedies[i]
		if (machineID == nil || x.MachineID == *machineID) && (batchID == nil || (x.BatchID != nil && *x.BatchID == *batchID)) {
			list = append(list, f.view(x))
		}
	}
	return list, nil
}

func (f *fakeDB) EnqueueRemediation(_ context.Context, id uuid.UUID, req store.RunRequest, event store.AuditEvent) (store.Job, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	x := f.remedy(id)
	if x == nil {
		return store.Job{}, store.ErrNotFound
	}
	view := f.view(x)
	switch {
	case !bytes.Equal(x.SHA256, req.SHA256):
		return store.Job{}, store.ErrChanged
	case view.SudoProfile != "remediation":
		return store.Job{}, store.ErrNoRemediationProfile
	case view.Status != store.RemediationDraft && view.Status != store.RemediationFailed:
		return store.Job{}, store.ErrExpired
	case req.Kind == store.JobApply && req.SecondPerson && x.author == req.ActorID:
		return store.Job{}, store.ErrSecondPerson
	}
	if req.Kind == store.JobApply {
		var windows []maintenance.Window
		if m, ok := f.inv.machines[x.MachineID]; ok {
			for _, g := range m.Groups {
				windows = append(windows, f.vulns.windows[g.ID]...)
			}
		}
		if !maintenance.Allowed(windows, time.Now()) {
			return store.Job{}, store.ErrOutsideWindow
		}
	}
	for _, j := range f.eval.jobs {
		if j.MachineID == x.MachineID && j.Kind != store.JobEvaluation && (j.Status == store.JobQueued || j.Status == store.JobRunning) {
			return store.Job{}, store.ErrBusy
		}
	}
	job := &store.Job{
		ID: uuid.New(), Kind: req.Kind, MachineID: x.MachineID, MachineName: x.MachineName, BaselineID: x.BaselineID, BaselineName: x.BaselineName,
		ProfileID: x.ProfileID, Status: store.JobQueued, RequestedBy: event.Actor, CreatedAt: time.Now(), RemediationID: &x.ID,
	}
	f.eval.jobs = append(f.eval.jobs, job)
	f.record(event)
	return *job, nil
}

func (f *fakeDB) RemediationPlaybook(_ context.Context, id uuid.UUID) (string, []byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	x := f.remedy(id)
	if x == nil {
		return "", nil, store.ErrNotFound
	}
	return x.Playbook, x.SHA256, nil
}

func (f *fakeDB) CompleteRun(_ context.Context, jobID uuid.UUID, code, output string, event store.AuditEvent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	status := store.JobSucceeded
	if code != "" {
		status = store.JobFailed
	}
	j, err := f.end(jobID, []string{store.JobRunning}, status, code)
	if err != nil {
		return err
	}
	j.Output = output
	if j.Kind == store.JobApply && j.BaselineID != nil {
		f.eval.jobs = append(f.eval.jobs, &store.Job{
			ID: uuid.New(), Kind: store.JobEvaluation, MachineID: j.MachineID, MachineName: j.MachineName, BaselineID: j.BaselineID,
			BaselineName: j.BaselineName, ProfileID: j.ProfileID, Status: store.JobQueued, RequestedBy: "drydock", CreatedAt: time.Now(),
		})
	}
	f.record(event)
	return nil
}

func (f *fakeDB) soft(id uuid.UUID) *fakeSoftware {
	if f.eval.software == nil {
		f.eval.software = map[uuid.UUID]*fakeSoftware{}
	}
	if f.eval.software[id] == nil {
		f.eval.software[id] = &fakeSoftware{}
	}
	return f.eval.software[id]
}

func (f *fakeDB) DueSoftware(context.Context, int) ([]uuid.UUID, error) { return nil, nil }

func (f *fakeDB) ReplaceSoftware(_ context.Context, machineID uuid.UUID, inv *software.Inventory, stacks []software.Stack, event store.AuditEvent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.inv.machines[machineID]
	if !ok {
		return store.ErrNotFound
	}
	now := time.Now()
	images := make([]store.Image, 0, len(inv.Images))
	for _, i := range inv.Images {
		image := store.Image{Engine: i.Engine, ID: i.ID, Repository: i.Repository, Tag: i.Tag, Digest: i.Digest, Owner: i.Owner}
		for _, c := range inv.Contents {
			if c.ImageID == i.ID && i.Owner == "" {
				image.OSID, image.Packages = c.OSID, len(c.Packages)
			}
		}
		images = append(images, image)
	}
	*f.soft(machineID) = fakeSoftware{packages: inv.Packages, contents: inv.Contents, Software: store.Software{
		CollectedAt: &now, OSID: inv.OSID, OSVersion: m.OSVersion, Packages: len(inv.Packages), Stacks: stacks,
		Services: inv.Services, Containers: inv.Containers, Images: images,
	}}
	f.record(event)
	return nil
}

func (f *fakeDB) FailSoftware(_ context.Context, machineID uuid.UUID, code string, event store.AuditEvent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.inv.machines[machineID]; !ok {
		return store.ErrNotFound
	}
	f.soft(machineID).Error = code
	f.record(event)
	return nil
}

func (f *fakeDB) Software(_ context.Context, machineID uuid.UUID) (store.Software, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.inv.machines[machineID]; !ok {
		return store.Software{}, store.ErrNotFound
	}
	return f.soft(machineID).Software, nil
}

func (f *fakeDB) Packages(_ context.Context, machineID uuid.UUID) ([]software.Package, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.soft(machineID).packages, nil
}

func (f *fakeDB) SearchSoftware(_ context.Context, query string, limit int) ([]store.SoftwareHit, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var hits []store.SoftwareHit
	for id, s := range f.eval.software {
		m := f.inv.machines[id]
		for _, k := range s.Stacks {
			if strings.Contains(strings.ToLower(k.Name), query) {
				hits = append(hits, store.SoftwareHit{MachineID: id, MachineName: m.Name, Kind: "stack", Name: k.Name, Version: k.Version, Running: k.Running})
			}
		}
		for _, p := range s.packages {
			if strings.Contains(strings.ToLower(p.Name), query) {
				hits = append(hits, store.SoftwareHit{MachineID: id, MachineName: m.Name, Kind: "package", Name: p.Name, Version: p.EVR()})
			}
		}
		for _, content := range s.contents {
			for _, p := range content.Packages {
				if strings.Contains(strings.ToLower(p.Name), query) {
					hits = append(hits, store.SoftwareHit{MachineID: id, MachineName: m.Name, Kind: "image_package", Name: p.Name, Version: p.EVR(), Image: content.ImageID})
				}
			}
		}
		for _, c := range s.Containers {
			if strings.Contains(strings.ToLower(c.Name+" "+c.Image), query) {
				hits = append(hits, store.SoftwareHit{MachineID: id, MachineName: m.Name, Kind: "container", Name: c.Name, Version: c.Image, Running: c.State == "running"})
			}
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].Kind > hits[j].Kind })
	if len(hits) > limit {
		hits = hits[:limit]
	}
	return hits, nil
}

func (f *fakeDB) CreateLocalFix(_ context.Context, in store.LocalFixInput, event store.AuditEvent) (store.LocalFix, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b := f.baseline(in.BaselineID)
	if b == nil {
		return store.LocalFix{}, store.ErrInvalidReference
	}
	fix := &store.LocalFix{
		ID: uuid.New(), BaselineID: b.ID, BaselineName: b.Name, RuleID: in.RuleID, Version: 1, Code: in.Code, SHA256: in.SHA256, Note: in.Note,
		CreatedBy: in.CreatedBy, CreatedLabel: in.CreatedLabel, CreatedAt: time.Now(), State: store.LocalFixPending,
	}
	known := false
	for _, r := range b.rules {
		if r.ID == in.RuleID {
			known, fix.RuleTitle = true, r.Title
			if r.HasAnsible {
				return store.LocalFix{}, store.ErrHasFix
			}
		}
	}
	if !known {
		return store.LocalFix{}, store.ErrInvalidReference
	}
	for _, l := range f.eval.localFix {
		if l.BaselineID == in.BaselineID && l.RuleID == in.RuleID {
			if l.State == store.LocalFixPending {
				return store.LocalFix{}, store.ErrConflict
			}
			fix.Version++
		}
	}
	f.eval.localFix = append(f.eval.localFix, fix)
	f.record(event)
	return *fix, nil
}

func (f *fakeDB) ApproveLocalFix(_ context.Context, id, approver uuid.UUID, label string, event store.AuditEvent) (store.LocalFix, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, l := range f.eval.localFix {
		if l.ID != id || l.State != store.LocalFixPending {
			continue
		}
		if l.CreatedBy == approver {
			return store.LocalFix{}, store.ErrSamePerson
		}
		now := time.Now()
		for _, old := range f.eval.localFix {
			if old.BaselineID == l.BaselineID && old.RuleID == l.RuleID && old.State == store.LocalFixApproved {
				old.State, old.RetiredAt, old.RetiredLabel = store.LocalFixRetired, &now, &label
			}
		}
		l.State, l.ApprovedAt, l.ApprovedLabel = store.LocalFixApproved, &now, &label
		f.record(event)
		return *l, nil
	}
	return store.LocalFix{}, store.ErrNotFound
}

func (f *fakeDB) RetireLocalFix(_ context.Context, id uuid.UUID, label string, event store.AuditEvent) (store.LocalFix, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, l := range f.eval.localFix {
		if l.ID != id || l.RetiredAt != nil {
			continue
		}
		now := time.Now()
		l.RetiredAt, l.RetiredLabel = &now, &label
		if l.State == store.LocalFixPending {
			l.State = store.LocalFixRejected
		} else {
			l.State = store.LocalFixRetired
		}
		f.record(event)
		return *l, nil
	}
	return store.LocalFix{}, store.ErrNotFound
}

func (f *fakeDB) ListLocalFixes(_ context.Context, baselineID *uuid.UUID, ruleID string) ([]store.LocalFix, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	list := []store.LocalFix{}
	for i := len(f.eval.localFix) - 1; i >= 0; i-- {
		if l := f.eval.localFix[i]; (baselineID == nil || l.BaselineID == *baselineID) && (ruleID == "" || l.RuleID == ruleID) {
			list = append(list, *l)
		}
	}
	return list, nil
}

// fail turns the result of a rule of a stored report into a failure.
func (f *fakeDB) fail(reportID uuid.UUID, ruleID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.eval.reports {
		if r.ID != reportID {
			continue
		}
		for i := range r.Rules {
			if r.Rules[i].RuleID == ruleID && r.Rules[i].Result != "fail" {
				r.Rules[i].Result = "fail"
				r.Failed++
				r.Passed--
			}
		}
	}
}

func (f *fakeDB) ImageContent(_ context.Context, machineID uuid.UUID, imageID string) (store.ImageContent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.soft(machineID).contents {
		if c.ImageID == imageID {
			return store.ImageContent{Name: imageID, OSID: c.OSID, OSVersion: c.OSVersion, Packages: c.Packages}, nil
		}
	}
	return store.ImageContent{}, store.ErrNotFound
}

func (f *fakeDB) SetHypervisor(_ context.Context, id uuid.UUID, hypervisorID *uuid.UUID, domain string, event store.AuditEvent) (store.Machine, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.inv.machines[id]
	if !ok {
		return store.Machine{}, store.ErrNotFound
	}
	m.Hypervisor = nil
	if hypervisorID != nil {
		host, ok := f.inv.machines[*hypervisorID]
		if !ok {
			return store.Machine{}, store.ErrInvalidReference
		}
		m.Hypervisor = &store.HypervisorRef{ID: host.ID, Name: host.Name, Domain: domain}
	}
	f.record(event)
	return *m, nil
}

func (f *fakeDB) SetJobSnapshot(_ context.Context, id uuid.UUID, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if j := f.job(id); j != nil {
		j.Snapshot = name
	}
	return nil
}
