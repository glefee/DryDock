package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"drydock/internal/api"
	"drydock/internal/auth"
	"drydock/internal/scap"
	"drydock/internal/store"
)

// maxPlaybookBytes is the largest playbook the remediation wrapper accepts.
const maxPlaybookBytes = 8 << 20

// ruleFix is the Ansible fix of a rule, variables resolved.
type ruleFix struct {
	RuleID string
	Code   string
	// Local is set for a local fix.
	Local *store.LocalFixRef
}

// buildPlaybook assembles the fixes into one play, run on the machine itself
// by the remediation wrapper. The fixes are copied as written: only their
// indentation changes, which also keeps every line inside the task list.
func buildPlaybook(baselineSHA []byte, profileID string, fixes []ruleFix) string {
	var b strings.Builder
	b.WriteString("---\n# Remediation assembled by Drydock from the Ansible fixes of the baseline.\n")
	fmt.Fprintf(&b, "# Baseline: sha256 %x\n# Profile: %s\n", baselineSHA, profileID)
	b.WriteString("- name: Drydock remediation\n  hosts: all\n  gather_facts: true\n  tasks:\n")
	for _, fix := range fixes {
		fmt.Fprintf(&b, "\n    # Rule: %s\n", fix.RuleID)
		if fix.Local != nil {
			fmt.Fprintf(&b, "    # Local fix: version %d, sha256 %x\n", fix.Local.Version, fix.Local.SHA256)
		}
		for line := range strings.SplitSeq(strings.Trim(fix.Code, "\n"), "\n") {
			if strings.TrimSpace(line) != "" {
				b.WriteString("    ")
				b.WriteString(strings.TrimRight(line, " \t\r"))
			}
			b.WriteByte('\n')
		}
	}
	return b.String()
}

var collectionRE = regexp.MustCompile(`(?m)^\s*(?:- )?([a-z][a-z0-9_]*\.[a-z][a-z0-9_]*)\.[a-z][a-z0-9_.]*:`)

// collectionsOf lists the collections a playbook names in its module
// names, besides the one that comes with ansible-core.
func collectionsOf(playbook string) []string {
	seen := map[string]bool{"ansible.builtin": true}
	list := []string{}
	for _, m := range collectionRE.FindAllStringSubmatch(playbook, -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			list = append(list, m[1])
		}
	}
	slices.Sort(list)
	return list
}

func remediationView(x store.Remediation, detail bool) api.Remediation {
	view := api.Remediation{
		Id: x.ID, Kind: api.RemediationKind(x.Kind), Machine: api.MachineRef{Id: x.MachineID, Name: x.MachineName}, CanRun: x.SudoProfile == "remediation",
		ReportId: x.ReportID, BaselineId: x.BaselineID, BaselineName: x.BaselineName, ProfileId: x.ProfileID, ProfileTitle: x.ProfileTitle,
		Sha256: hex.EncodeToString(x.SHA256), Status: api.RemediationStatus(x.Status), CreatedBy: x.CreatedBy, CreatedAt: x.CreatedAt,
		ExpiresAt: x.ExpiresAt, Included: x.Included, BatchId: x.BatchID,
	}
	if x.LastRun != nil {
		view.LastRun = &struct {
			Error  string                       `json:"error"`
			Kind   api.RemediationLastRunKind   `json:"kind"`
			Status api.RemediationLastRunStatus `json:"status"`
		}{Error: x.LastRun.Error, Kind: api.RemediationLastRunKind(x.LastRun.Kind), Status: api.RemediationLastRunStatus(x.LastRun.Status)}
	}
	if !detail {
		return view
	}
	view.Playbook = &x.Playbook
	collections := collectionsOf(x.Playbook)
	view.Collections = &collections
	rules := make([]api.RemediationRule, 0, len(x.Rules))
	for _, r := range x.Rules {
		rule := api.RemediationRule{RuleId: r.RuleID, Title: r.Title, Severity: api.Severity(r.Severity), Included: r.Included}
		if r.Reason != "" {
			reason := api.RemediationRuleReason(r.Reason)
			rule.Reason = &reason
		}
		if r.LocalFixID != nil {
			local := true
			rule.Local = &local
		}
		rules = append(rules, rule)
	}
	view.Rules = &rules
	runs := make([]api.Job, 0, len(x.Runs))
	for _, j := range x.Runs {
		runs = append(runs, jobView(j))
	}
	view.Runs = &runs
	packages := make([]api.UpdatePackage, 0, len(x.Packages))
	for _, p := range x.Packages {
		cves := p.CVEs
		if cves == nil {
			cves = []string{}
		}
		packages = append(packages, api.UpdatePackage{Package: p.Package, Installed: p.Installed, Fixed: p.Fixed, Cves: cves})
	}
	view.Packages = &packages
	return view
}

func (h *handlers) ListRemediations(ctx context.Context, request api.ListRemediationsRequestObject) (api.ListRemediationsResponseObject, error) {
	list, err := h.db.ListRemediations(ctx, request.Params.Machine, request.Params.Batch, 200)
	if err != nil {
		return nil, err
	}
	out := make(api.ListRemediations200JSONResponse, 0, len(list))
	for _, x := range list {
		out = append(out, remediationView(x, false))
	}
	return out, nil
}

func (h *handlers) GetRemediation(ctx context.Context, request api.GetRemediationRequestObject) (api.GetRemediationResponseObject, error) {
	x, err := h.db.Remediation(ctx, request.RemediationId)
	if err != nil {
		return nil, storeFailure(err)
	}
	return api.GetRemediation200JSONResponse(remediationView(x, true)), nil
}

func (h *handlers) CreateRemediation(ctx context.Context, request api.CreateRemediationRequestObject) (api.CreateRemediationResponseObject, error) {
	if request.Body == nil {
		return nil, fail(http.StatusBadRequest, "bad_request", "a request body is required")
	}
	report, err := h.db.Report(ctx, request.Body.ReportId)
	if err != nil {
		return nil, storeFailure(err)
	}
	// An older report no longer describes the machine.
	latest, err := h.db.ListReports(ctx, report.MachineID, 1)
	if err != nil {
		return nil, err
	}
	if len(latest) == 0 || latest[0].ID != report.ID {
		return nil, fail(http.StatusConflict, "report_outdated", "a more recent report exists for this machine")
	}
	var rules []string
	if request.Body.RuleIds != nil {
		rules = *request.Body.RuleIds
		failed := failedRules(report)
		for _, id := range rules {
			if _, ok := failed[id]; !ok {
				return nil, fail(http.StatusBadRequest, "rule_not_failed", "a rule is not a failed rule of the report")
			}
		}
	}
	created, reason, err := h.prepare(ctx, report, rules, nil)
	switch {
	case err != nil:
		return nil, err
	case reason == skipTooLarge:
		return nil, fail(http.StatusBadRequest, "playbook_too_large", "the playbook is larger than 8 MiB: remediate fewer rules at once")
	case reason != "":
		return nil, fail(http.StatusBadRequest, "nothing_to_remediate", "no rule asked has an Ansible fix that applies")
	}
	return api.CreateRemediation201JSONResponse(remediationView(created, true)), nil
}

// Reasons a machine gets no remediation.
const (
	skipNoReport  = "no_report"
	skipNotFailed = "not_failed"
	skipNoFix     = "no_fix"
	skipTooLarge  = "too_large"
)

func failedRules(report store.Report) map[string]store.RuleResult {
	failed := map[string]store.RuleResult{}
	for _, r := range report.Rules {
		if r.Result == "fail" {
			failed[r.RuleID] = r
		}
	}
	return failed
}

// prepare freezes the playbook that fixes failed rules of a report: those
// named, or all of them when rules is nil. It returns why nothing was
// prepared when no rule can be fixed.
func (h *handlers) prepare(ctx context.Context, report store.Report, rules []string, batch *uuid.UUID) (store.Remediation, string, error) {
	failed := failedRules(report)
	var order []string
	if rules == nil {
		for _, r := range report.Rules {
			if r.Result == "fail" {
				order = append(order, r.RuleID)
			}
		}
	} else {
		seen := map[string]bool{}
		for _, id := range rules {
			if _, ok := failed[id]; ok && !seen[id] {
				seen[id] = true
				order = append(order, id)
			}
		}
	}
	if len(order) == 0 {
		return store.Remediation{}, skipNotFailed, nil
	}
	fixes, err := h.db.Fixes(ctx, report.BaselineID, report.ProfileID, order)
	if err != nil {
		return store.Remediation{}, "", err
	}
	baseline, err := h.db.Baseline(ctx, report.BaselineID)
	if err != nil {
		return store.Remediation{}, "", storeFailure(err)
	}

	p := caller(ctx)
	in := store.RemediationInput{
		MachineID: report.MachineID, ReportID: report.ID, BaselineID: report.BaselineID, ProfileID: report.ProfileID,
		CreatedBy: p.Label(), CreatedByID: p.UserID, BatchID: batch,
	}
	var included []ruleFix
	for _, id := range order {
		rule := store.RemediationRule{RuleID: id}
		switch code := fixes[id].Ansible; {
		case failed[id].Waiver != nil:
			rule.Reason = store.SkippedWaived
		case code == "":
			rule.Reason = store.SkippedNoFix
		default:
			rule.Included = true
			if local := fixes[id].Local; local != nil {
				rule.LocalFixID = &local.ID
			}
			included = append(included, ruleFix{RuleID: id, Code: code, Local: fixes[id].Local})
		}
		in.Rules = append(in.Rules, rule)
	}
	if len(included) == 0 {
		return store.Remediation{}, skipNoFix, nil
	}
	in.Playbook = buildPlaybook(baseline.SHA256, report.ProfileID, included)
	if len(in.Playbook) > maxPlaybookBytes {
		return store.Remediation{}, skipTooLarge, nil
	}
	sum := sha256.Sum256([]byte(in.Playbook))
	in.SHA256 = sum[:]

	created, err := h.db.CreateRemediation(ctx, in, h.event(ctx, "remediation.prepare", ""))
	if err != nil {
		return store.Remediation{}, "", storeFailure(err)
	}
	return created, "", nil
}

func (h *handlers) CreateGroupRemediations(ctx context.Context, request api.CreateGroupRemediationsRequestObject) (api.CreateGroupRemediationsResponseObject, error) {
	var rules []string
	if request.Body != nil && request.Body.RuleIds != nil {
		rules = *request.Body.RuleIds
		for _, id := range rules {
			if !scap.ValidID(id) {
				return nil, fail(http.StatusBadRequest, "bad_request", "a rule identifier is not valid")
			}
		}
	}
	groups, err := h.db.ListMachineGroups(ctx)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(groups, func(g store.MachineGroup) bool { return g.ID == request.GroupId }) {
		return nil, fail(http.StatusNotFound, "not_found", "no such resource")
	}
	machines, err := h.db.ListMachines(ctx, store.MachineFilter{GroupID: &request.GroupId})
	if err != nil {
		return nil, err
	}
	batch := uuid.New()
	out := api.RemediationBatch{BatchId: batch, Remediations: []api.Remediation{}}
	skip := func(m store.Machine, reason string) {
		if reason == skipTooLarge {
			reason = skipNoFix
		}
		out.Skipped = append(out.Skipped, struct {
			Machine api.MachineRef                    `json:"machine"`
			Reason  api.RemediationBatchSkippedReason `json:"reason"`
		}{Machine: api.MachineRef{Id: m.ID, Name: m.Name}, Reason: api.RemediationBatchSkippedReason(reason)})
	}
	for _, m := range machines {
		latest, err := h.db.ListReports(ctx, m.ID, 1)
		if err != nil {
			return nil, err
		}
		if len(latest) == 0 {
			skip(m, skipNoReport)
			continue
		}
		report, err := h.db.Report(ctx, latest[0].ID)
		if err != nil {
			return nil, storeFailure(err)
		}
		created, reason, err := h.prepare(ctx, report, rules, &batch)
		if err != nil {
			return nil, err
		}
		if reason != "" {
			skip(m, reason)
			continue
		}
		out.Remediations = append(out.Remediations, remediationView(created, false))
	}
	if out.Skipped == nil {
		out.Skipped = out.Skipped[:0:0]
	}
	if len(out.Remediations) == 0 {
		return nil, fail(http.StatusBadRequest, "nothing_to_remediate", "no machine of the group has a failed rule with an Ansible fix that applies")
	}
	return api.CreateGroupRemediations201JSONResponse(out), nil
}

// run queues a simulation or an application.
func (h *handlers) run(ctx context.Context, id api.RemediationId, body *api.RunRequest, kind string) (store.Job, error) {
	if body == nil {
		return store.Job{}, fail(http.StatusBadRequest, "bad_request", "a request body is required")
	}
	sum, err := hex.DecodeString(body.Sha256)
	if err != nil || len(sum) != sha256.Size {
		return store.Job{}, fail(http.StatusBadRequest, "bad_request", "the fingerprint is not a SHA-256")
	}
	p := caller(ctx)
	req := store.RunRequest{Kind: kind, SHA256: sum, ActorID: p.UserID, SecondPerson: h.secondPerson}
	job, err := h.db.EnqueueRemediation(ctx, id, req, h.event(ctx, "remediation."+kind, ""))
	switch {
	case errors.Is(err, store.ErrChanged):
		return store.Job{}, fail(http.StatusConflict, "playbook_changed", "the fingerprint is not that of the playbook")
	case errors.Is(err, store.ErrExpired):
		return store.Job{}, fail(http.StatusConflict, "remediation_closed", "the remediation is applied, being applied or expired")
	case errors.Is(err, store.ErrNoRemediationProfile):
		return store.Job{}, fail(http.StatusConflict, "no_remediation_profile", "the machine does not have the remediation sudo profile")
	case errors.Is(err, store.ErrSecondPerson):
		return store.Job{}, fail(http.StatusForbidden, "second_person_required", "a remediation is applied by someone else than the person who prepared it")
	case errors.Is(err, store.ErrBusy):
		return store.Job{}, fail(http.StatusConflict, "change_pending", "a simulation or an application is already pending on this machine")
	case errors.Is(err, store.ErrOutsideWindow):
		return store.Job{}, fail(http.StatusConflict, "outside_maintenance_window", "the machine may only be changed during the maintenance windows of its groups")
	case errors.Is(err, store.ErrCanary):
		return store.Job{}, fail(http.StatusConflict, "canary_pending", "the first application of the batch must succeed before the others")
	case errors.Is(err, store.ErrBatchHalted):
		return store.Job{}, fail(http.StatusConflict, "batch_halted", "an application of the batch failed: the others wait")
	case err != nil:
		return store.Job{}, storeFailure(err)
	}
	h.runner.Wake()
	return job, nil
}

func (h *handlers) CheckRemediation(ctx context.Context, request api.CheckRemediationRequestObject) (api.CheckRemediationResponseObject, error) {
	job, err := h.run(ctx, request.RemediationId, request.Body, store.JobCheck)
	if err != nil {
		return nil, err
	}
	return api.CheckRemediation202JSONResponse(jobView(job)), nil
}

func (h *handlers) ApplyRemediation(ctx context.Context, request api.ApplyRemediationRequestObject) (api.ApplyRemediationResponseObject, error) {
	p := caller(ctx)
	// Changing a machine takes a person who has just proved who they are.
	if p.TokenID != nil || p.AuthenticatedAt == nil || !auth.Recent(*p.AuthenticatedAt, time.Now()) {
		h.audit(ctx, store.AuditEvent{
			Actor: p.Label(), ActorID: &p.UserID, Action: "remediation.apply", Target: request.RemediationId.String(),
			Outcome: store.OutcomeDenied, Detail: map[string]string{"reason": "no recent authentication"}, SourceIP: sourceIPFrom(ctx),
		})
		return nil, fail(http.StatusForbidden, "recent_login_required", "applying a remediation takes a session authenticated in the last 15 minutes")
	}
	job, err := h.run(ctx, request.RemediationId, request.Body, store.JobApply)
	if err != nil {
		return nil, err
	}
	return api.ApplyRemediation202JSONResponse(jobView(job)), nil
}

// FixIndex is what IndexFixes needs from the persistence layer.
type FixIndex interface {
	UnindexedBaselines(ctx context.Context) ([]uuid.UUID, error)
	BaselineContent(ctx context.Context, id uuid.UUID) ([]byte, error)
	IndexBaseline(ctx context.Context, id uuid.UUID, rules []store.BaselineRule, values map[string]map[string]string) error
}

// IndexFixes reads again the baselines loaded before Drydock kept the fixes,
// and stores their fixes. The content of a baseline does not change.
func IndexFixes(ctx context.Context, db FixIndex, logger *slog.Logger) error {
	ids, err := db.UnindexedBaselines(ctx)
	if err != nil {
		return err
	}
	for _, id := range ids {
		zipped, err := db.BaselineContent(ctx, id)
		if err != nil {
			return err
		}
		content, err := gzip.NewReader(bytes.NewReader(zipped))
		if err != nil {
			return fmt.Errorf("index baseline %s: %w", id, err)
		}
		benchmark, err := scap.ParseBenchmark(content)
		if err != nil {
			return fmt.Errorf("index baseline %s: %w", id, err)
		}
		rules := make([]store.BaselineRule, 0, len(benchmark.Rules))
		for _, r := range benchmark.Rules {
			rules = append(rules, store.BaselineRule{ID: r.ID, Ansible: r.Ansible, Bash: r.Bash})
		}
		values := make(map[string]map[string]string, len(benchmark.Profiles))
		for _, p := range benchmark.Profiles {
			values[p.ID] = benchmark.Values(p.ID)
		}
		if err := db.IndexBaseline(ctx, id, rules, values); err != nil {
			return err
		}
		logger.Info("fixes of a baseline indexed", "baseline", id.String(), "rules", len(rules))
	}
	return nil
}
