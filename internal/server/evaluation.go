package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"drydock/internal/api"
	"drydock/internal/naming"
	"drydock/internal/scap"
	"drydock/internal/store"
)

// maxBaselineBytes is the largest SCAP data stream accepted.
const maxBaselineBytes = 128 << 20

func baselineView(b store.Baseline) api.Baseline {
	profiles := make([]api.Profile, 0, len(b.Profiles))
	for _, p := range b.Profiles {
		profiles = append(profiles, api.Profile{Id: p.ID, Title: p.Title, Description: p.Description, Rules: p.Rules, Ansible: p.Ansible, Bash: p.Bash})
	}
	return api.Baseline{
		Id: b.ID, Name: b.Name, BenchmarkId: b.BenchmarkID, Title: b.Title, Version: b.Version, Sha256: hex.EncodeToString(b.SHA256),
		Size: b.Size, Rules: b.Rules, Profiles: profiles, CreatedBy: b.CreatedBy, CreatedAt: b.CreatedAt,
	}
}

func assignmentView(a *store.Assignment) *api.Assignment {
	if a == nil {
		return nil
	}
	return &api.Assignment{BaselineId: a.BaselineID, BaselineName: a.BaselineName, ProfileId: a.ProfileID, ProfileTitle: a.ProfileTitle, EveryHours: a.EveryHours, Group: a.Group}
}

func jobView(j store.Job) api.Job {
	view := api.Job{
		Id: j.ID, Kind: api.JobKind(j.Kind), Machine: api.MachineRef{Id: j.MachineID, Name: j.MachineName},
		BaselineId: j.BaselineID, BaselineName: j.BaselineName, ProfileId: j.ProfileID, ProfileTitle: j.ProfileTitle,
		Status: api.JobStatus(j.Status), Error: j.Error, RequestedBy: j.RequestedBy,
		CreatedAt: j.CreatedAt, StartedAt: j.StartedAt, FinishedAt: j.FinishedAt, ReportId: j.ReportID, RemediationId: j.RemediationID,
	}
	if j.Kind != store.JobEvaluation {
		view.Output = &j.Output
	}
	if j.Snapshot != "" {
		view.Snapshot = &j.Snapshot
	}
	return view
}

func reportView(r store.Report) api.Report {
	view := api.Report{
		Id: r.ID, JobId: r.JobID, Machine: api.MachineRef{Id: r.MachineID, Name: r.MachineName},
		BaselineId: r.BaselineID, BaselineName: r.BaselineName, ProfileId: r.ProfileID, ProfileTitle: r.ProfileTitle,
		Score: float32(r.Score), RawScore: float32(r.RawScore), Passed: r.Passed, Failed: r.Failed, Waived: r.Waived, Other: r.Other,
		PreviousId: r.PreviousID, Regressions: r.Regressions, Fixed: r.Fixed,
		StartedAt: r.StartedAt, FinishedAt: r.FinishedAt, CreatedAt: r.CreatedAt,
	}
	if r.Rules != nil {
		rules := make([]api.RuleResult, 0, len(r.Rules))
		for _, rule := range r.Rules {
			view := api.RuleResult{RuleId: rule.RuleID, Title: rule.Title, Severity: api.Severity(rule.Severity), Result: api.RuleOutcome(rule.Result)}
			if w := rule.Waiver; w != nil {
				view.Waiver = &api.WaiverRef{Id: w.ID, Justification: w.Justification, ExpiresAt: w.ExpiresAt, ApprovedBy: w.ApprovedBy}
			}
			if rule.Previous != "" {
				previous := api.RuleOutcome(rule.Previous)
				view.Previous = &previous
			}
			rules = append(rules, view)
		}
		view.Rules = &rules
	}
	return view
}

func (h *handlers) ListBaselines(ctx context.Context, _ api.ListBaselinesRequestObject) (api.ListBaselinesResponseObject, error) {
	baselines, err := h.db.ListBaselines(ctx)
	if err != nil {
		return nil, err
	}
	views := make(api.ListBaselines200JSONResponse, 0, len(baselines))
	for _, b := range baselines {
		views = append(views, baselineView(b))
	}
	return views, nil
}

func (h *handlers) CreateBaseline(ctx context.Context, request api.CreateBaselineRequestObject) (api.CreateBaselineResponseObject, error) {
	name := strings.TrimSpace(request.Params.Name)
	if !naming.Name(name) {
		return nil, fail(http.StatusBadRequest, "invalid_name", "the name is not valid")
	}
	if request.Body == nil {
		return nil, fail(http.StatusBadRequest, "bad_request", "a request body is required")
	}
	// The content is hashed and compressed while it is parsed.
	digest := sha256.New()
	var zipped bytes.Buffer
	zip := gzip.NewWriter(&zipped)
	counter := &countingWriter{}
	benchmark, err := scap.ParseBenchmark(io.TeeReader(request.Body, io.MultiWriter(digest, zip, counter)))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return nil, fail(http.StatusBadRequest, "baseline_too_large", "the file is larger than 128 MiB")
	}
	if err == nil {
		// What follows the benchmark belongs to the file and to its fingerprint.
		_, err = io.Copy(io.Discard, io.TeeReader(request.Body, io.MultiWriter(digest, zip, counter)))
		if errors.As(err, &tooLarge) {
			return nil, fail(http.StatusBadRequest, "baseline_too_large", "the file is larger than 128 MiB")
		}
	}
	if err != nil || zip.Close() != nil {
		return nil, fail(http.StatusBadRequest, "invalid_baseline", "the file is not a SCAP data stream Drydock can read")
	}

	in := store.BaselineInput{
		Name: name, BenchmarkID: benchmark.ID, Title: benchmark.Title, Version: benchmark.Version,
		SHA256: digest.Sum(nil), Size: counter.n, Content: zipped.Bytes(), CreatedBy: caller(ctx).Label(),
		Profiles: make([]store.BaselineProfile, 0, len(benchmark.Profiles)), Rules: make([]store.BaselineRule, 0, len(benchmark.Rules)),
	}
	for _, p := range benchmark.Profiles {
		in.Profiles = append(in.Profiles, store.BaselineProfile{ID: p.ID, Title: p.Title, Description: p.Description, Rules: p.Rules, Ansible: p.Ansible, Bash: p.Bash})
	}
	for _, r := range benchmark.Rules {
		in.Rules = append(in.Rules, store.BaselineRule{
			ID: r.ID, Title: r.Title, Severity: r.Severity, Description: r.Description, Rationale: r.Rationale, HasAnsible: r.HasAnsible, HasBash: r.HasBash,
			Groups: r.Groups, Weight: r.Weight, Ansible: r.Ansible, Bash: r.Bash,
		})
	}
	in.Values = make(map[string]map[string]string, len(benchmark.Profiles))
	for _, p := range benchmark.Profiles {
		in.Values[p.ID] = benchmark.Values(p.ID)
	}
	event := h.event(ctx, "baseline.create", name)
	event.Detail = map[string]string{"sha256": hex.EncodeToString(in.SHA256), "benchmark": benchmark.ID, "version": benchmark.Version}
	created, err := h.db.CreateBaseline(ctx, in, event)
	if errors.Is(err, store.ErrConflict) {
		return nil, fail(http.StatusConflict, "baseline_exists", "this name is taken or this file is already loaded")
	}
	if err != nil {
		return nil, storeFailure(err)
	}
	return api.CreateBaseline201JSONResponse(baselineView(created)), nil
}

type countingWriter struct{ n int64 }

func (c *countingWriter) Write(p []byte) (int, error) {
	c.n += int64(len(p))
	return len(p), nil
}

func (h *handlers) GetBaseline(ctx context.Context, request api.GetBaselineRequestObject) (api.GetBaselineResponseObject, error) {
	b, err := h.db.Baseline(ctx, request.BaselineId)
	if err != nil {
		return nil, storeFailure(err)
	}
	return api.GetBaseline200JSONResponse(baselineView(b)), nil
}

func (h *handlers) DeleteBaseline(ctx context.Context, request api.DeleteBaselineRequestObject) (api.DeleteBaselineResponseObject, error) {
	if err := h.db.DeleteBaseline(ctx, request.BaselineId, h.event(ctx, "baseline.delete", "")); err != nil {
		return nil, storeFailure(err)
	}
	return api.DeleteBaseline204Response{}, nil
}

func (h *handlers) GetBaselineRule(ctx context.Context, request api.GetBaselineRuleRequestObject) (api.GetBaselineRuleResponseObject, error) {
	r, err := h.db.BaselineRule(ctx, request.BaselineId, request.RuleId)
	if err != nil {
		return nil, storeFailure(err)
	}
	view := api.GetBaselineRule200JSONResponse{
		Id: r.ID, Title: r.Title, Severity: api.Severity(r.Severity), Description: r.Description, Rationale: r.Rationale, HasAnsible: r.HasAnsible, HasBash: r.HasBash,
	}
	if profile := request.Params.Profile; profile != nil && scap.ValidID(*profile) {
		fixes, err := h.db.Fixes(ctx, request.BaselineId, *profile, []string{r.ID})
		if err != nil {
			return nil, err
		}
		if fix := fixes[r.ID]; fix.Ansible != "" {
			view.Ansible = &fix.Ansible
			if fix.Local != nil {
				view.LocalFix = &struct {
					ApprovedBy string    `json:"approvedBy"`
					Id         uuid.UUID `json:"id"` //nolint:revive // named by the generated type
					Version    int       `json:"version"`
				}{ApprovedBy: fix.Local.ApprovedBy, Id: fix.Local.ID, Version: fix.Local.Version}
			}
		}
		if fix := fixes[r.ID]; fix.Bash != "" {
			view.Bash = &fix.Bash
		}
	}
	return view, nil
}

// profileRef reads the profile of a request; an empty request names none.
func profileRef(body *api.AssignmentRequest) (*store.ProfileRef, error) {
	if body == nil || (body.BaselineId == nil && body.ProfileId == nil) {
		return nil, nil
	}
	if body.BaselineId == nil || body.ProfileId == nil || !scap.ValidID(*body.ProfileId) {
		return nil, fail(http.StatusBadRequest, "invalid_reference", "a baseline and one of its profiles are required")
	}
	if body.EveryHours != nil && (*body.EveryHours < 1 || *body.EveryHours > 8760) {
		return nil, fail(http.StatusBadRequest, "invalid_period", "the period is between 1 and 8760 hours")
	}
	return &store.ProfileRef{BaselineID: *body.BaselineId, ProfileID: *body.ProfileId, EveryHours: body.EveryHours}, nil
}

func (h *handlers) SetMachineBaseline(ctx context.Context, request api.SetMachineBaselineRequestObject) (api.SetMachineBaselineResponseObject, error) {
	ref, err := profileRef(request.Body)
	if err != nil {
		return nil, err
	}
	m, err := h.db.SetMachineBaseline(ctx, request.MachineId, ref, h.event(ctx, "machine.baseline", ""))
	if err != nil {
		return nil, storeFailure(err)
	}
	h.runner.Plan()
	return api.SetMachineBaseline200JSONResponse(machineView(m)), nil
}

func (h *handlers) SetGroupBaseline(ctx context.Context, request api.SetGroupBaselineRequestObject) (api.SetGroupBaselineResponseObject, error) {
	ref, err := profileRef(request.Body)
	if err != nil {
		return nil, err
	}
	if err := h.db.SetGroupBaseline(ctx, request.GroupId, ref, h.event(ctx, "group.baseline", "")); err != nil {
		return nil, storeFailure(err)
	}
	h.runner.Plan()
	return api.SetGroupBaseline204Response{}, nil
}

func (h *handlers) EvaluateMachine(ctx context.Context, request api.EvaluateMachineRequestObject) (api.EvaluateMachineResponseObject, error) {
	ref, err := profileRef(request.Body)
	if err != nil {
		return nil, err
	}
	job, err := h.db.EnqueueEvaluation(ctx, request.MachineId, ref, h.event(ctx, "evaluation.request", ""))
	switch {
	case errors.Is(err, store.ErrNoBaseline):
		return nil, fail(http.StatusBadRequest, "no_baseline", "no profile is assigned to the machine")
	case errors.Is(err, store.ErrBusy):
		return nil, fail(http.StatusConflict, "evaluation_pending", "an evaluation of this machine is already pending")
	case err != nil:
		return nil, storeFailure(err)
	}
	h.runner.Wake()
	return api.EvaluateMachine202JSONResponse(jobView(job)), nil
}

func (h *handlers) ListMachineReports(ctx context.Context, request api.ListMachineReportsRequestObject) (api.ListMachineReportsResponseObject, error) {
	if _, err := h.db.Machine(ctx, request.MachineId); err != nil {
		return nil, storeFailure(err)
	}
	reports, err := h.db.ListReports(ctx, request.MachineId, 100)
	if err != nil {
		return nil, err
	}
	views := make(api.ListMachineReports200JSONResponse, 0, len(reports))
	for _, r := range reports {
		views = append(views, reportView(r))
	}
	return views, nil
}

func (h *handlers) GetReport(ctx context.Context, request api.GetReportRequestObject) (api.GetReportResponseObject, error) {
	r, err := h.db.Report(ctx, request.ReportId)
	if err != nil {
		return nil, storeFailure(err)
	}
	return api.GetReport200JSONResponse(reportView(r)), nil
}

func (h *handlers) ListJobs(ctx context.Context, request api.ListJobsRequestObject) (api.ListJobsResponseObject, error) {
	limit := 50
	if request.Params.Limit != nil {
		limit = min(max(*request.Params.Limit, 1), 200)
	}
	jobs, err := h.db.ListJobs(ctx, request.Params.Machine, limit)
	if err != nil {
		return nil, err
	}
	views := make(api.ListJobs200JSONResponse, 0, len(jobs))
	for _, j := range jobs {
		views = append(views, jobView(j))
	}
	return views, nil
}

func (h *handlers) GetJob(ctx context.Context, request api.GetJobRequestObject) (api.GetJobResponseObject, error) {
	j, err := h.db.Job(ctx, request.JobId)
	if err != nil {
		return nil, storeFailure(err)
	}
	return api.GetJob200JSONResponse(jobView(j)), nil
}

func (h *handlers) CancelJob(ctx context.Context, request api.CancelJobRequestObject) (api.CancelJobResponseObject, error) {
	if _, err := h.db.Job(ctx, request.JobId); err != nil {
		return nil, storeFailure(err)
	}
	job, err := h.db.CancelJob(ctx, request.JobId, h.event(ctx, "evaluation.cancel", ""))
	if errors.Is(err, store.ErrNotFound) {
		return nil, fail(http.StatusConflict, "job_finished", "the job has already ended")
	}
	if err != nil {
		return nil, storeFailure(err)
	}
	h.runner.Cancel(job.ID)
	return api.CancelJob200JSONResponse(jobView(job)), nil
}
