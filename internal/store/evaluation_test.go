package store

import (
	"errors"
	"testing"
	"time"

	"drydock/internal/scap"

	"github.com/google/uuid"
)

const (
	testProfile  = "xccdf_org.example_profile_minimal"
	otherProfile = "xccdf_org.example_profile_high"
)

func testBaseline(t *testing.T, s *Store) Baseline {
	const name = "rl9"
	t.Helper()
	b, err := s.CreateBaseline(t.Context(), BaselineInput{
		Name: name, BenchmarkID: "xccdf_org.example_benchmark_TEST", Title: "Test guide", Version: "1.0",
		SHA256: []byte(name), Size: 1234, Content: []byte("gzipped"), CreatedBy: "test",
		Profiles: []BaselineProfile{
			{ID: testProfile, Title: "Minimal", Rules: 2, Ansible: 1, Bash: 2},
			{ID: otherProfile, Title: "High", Rules: 3, Ansible: 1, Bash: 2},
		},
		Rules: []BaselineRule{
			{ID: "rule_a", Title: "Rule A", Severity: "high", Description: "d", Rationale: "r", HasAnsible: true, HasBash: true, Weight: 1},
			{ID: "rule_b", Title: "Rule B", Severity: "medium", HasBash: true, Weight: 1},
			{ID: "rule_c", Title: "Rule C", Severity: "low", Weight: 1},
		},
	}, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func testMachine(t *testing.T, s *Store, name string) Machine {
	t.Helper()
	identities, err := s.ListSSHIdentities(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var identity SSHIdentity
	if len(identities) > 0 {
		identity = identities[0]
	} else {
		identity = testIdentity(t, s)
	}
	m, err := s.CreateMachine(t.Context(), MachineInput{Name: name, Address: name + ".example.com", Port: 22, Username: "drydock", IdentityID: identity.ID}, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestBaselines(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	b := testBaseline(t, s)
	if len(b.Profiles) != 2 || b.Profiles[0].ID != testProfile || b.Profiles[1].Rules != 3 || b.Rules != 3 || b.CreatedBy != "test" {
		t.Errorf("baseline = %+v", b)
	}
	dup := BaselineInput{Name: "RL9", BenchmarkID: "b", Title: "t", SHA256: []byte("other"), Content: []byte("x")}
	if _, err := s.CreateBaseline(ctx, dup, inventoryEvent); !errors.Is(err, ErrConflict) {
		t.Errorf("duplicate name: error = %v, want ErrConflict", err)
	}
	dup.Name, dup.SHA256 = "other", []byte("rl9")
	if _, err := s.CreateBaseline(ctx, dup, inventoryEvent); !errors.Is(err, ErrConflict) {
		t.Errorf("same content twice: error = %v, want ErrConflict", err)
	}

	if content, err := s.BaselineContent(ctx, b.ID); err != nil || string(content) != "gzipped" {
		t.Errorf("content = %q, %v", content, err)
	}
	if rule, err := s.BaselineRule(ctx, b.ID, "rule_a"); err != nil || rule.Title != "Rule A" || !rule.HasAnsible || rule.Rationale != "r" {
		t.Errorf("rule = %+v, %v", rule, err)
	}
	if _, err := s.BaselineRule(ctx, b.ID, "rule_z"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown rule: error = %v", err)
	}
	if list, err := s.ListBaselines(ctx); err != nil || len(list) != 1 || len(list[0].Profiles) != 2 {
		t.Errorf("list = %+v, %v", list, err)
	}

	m := testMachine(t, s, "srv-01")
	if _, err := s.SetMachineBaseline(ctx, m.ID, &ProfileRef{BaselineID: b.ID, ProfileID: "nope"}, inventoryEvent); !errors.Is(err, ErrInvalidReference) {
		t.Errorf("unknown profile: error = %v, want ErrInvalidReference", err)
	}
	if _, err := s.SetMachineBaseline(ctx, m.ID, &ProfileRef{BaselineID: b.ID, ProfileID: testProfile}, inventoryEvent); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteBaseline(ctx, b.ID, inventoryEvent); !errors.Is(err, ErrInUse) {
		t.Errorf("delete an assigned baseline: error = %v, want ErrInUse", err)
	}
	if _, err := s.SetMachineBaseline(ctx, m.ID, nil, inventoryEvent); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteBaseline(ctx, b.ID, inventoryEvent); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Baseline(ctx, b.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted baseline: error = %v", err)
	}
}

func TestAssignmentComesFromTheMachineThenFromItsGroups(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	b := testBaseline(t, s)
	m := testMachine(t, s, "srv-01")
	if m.Baseline != nil {
		t.Fatalf("a new machine has a baseline: %+v", m.Baseline)
	}
	if _, err := s.EnqueueEvaluation(ctx, m.ID, nil, inventoryEvent); !errors.Is(err, ErrNoBaseline) {
		t.Errorf("error = %v, want ErrNoBaseline", err)
	}

	web, err := s.CreateMachineGroup(ctx, "web", "", inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetGroupBaseline(ctx, web.ID, &ProfileRef{BaselineID: b.ID, ProfileID: otherProfile}, inventoryEvent); err != nil {
		t.Fatal(err)
	}
	in := MachineInput{Name: m.Name, Address: m.Address, Port: 22, Username: "drydock", IdentityID: m.IdentityID, GroupIDs: []uuid.UUID{web.ID}}
	if m, err = s.UpdateMachine(ctx, m.ID, in, inventoryEvent); err != nil {
		t.Fatal(err)
	}
	if m.Baseline == nil || m.Baseline.ProfileID != otherProfile || m.Baseline.Group == nil || *m.Baseline.Group != "web" || m.Baseline.ProfileTitle != "High" {
		t.Errorf("inherited assignment = %+v", m.Baseline)
	}
	groups, err := s.ListMachineGroups(ctx)
	if err != nil || groups[0].Baseline == nil || groups[0].Baseline.BaselineName != "rl9" {
		t.Errorf("groups = %+v, %v", groups, err)
	}

	if m, err = s.SetMachineBaseline(ctx, m.ID, &ProfileRef{BaselineID: b.ID, ProfileID: testProfile}, inventoryEvent); err != nil {
		t.Fatal(err)
	}
	if m.Baseline == nil || m.Baseline.ProfileID != testProfile || m.Baseline.Group != nil {
		t.Errorf("own assignment = %+v", m.Baseline)
	}
	job, err := s.EnqueueEvaluation(ctx, m.ID, nil, inventoryEvent)
	if err != nil || job.ProfileID != testProfile || job.Status != JobQueued || job.MachineName != "srv-01" || job.RequestedBy != "test" {
		t.Errorf("job = %+v, %v", job, err)
	}
}

func TestEvaluationJobLifecycle(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	b := testBaseline(t, s)
	ref := &ProfileRef{BaselineID: b.ID, ProfileID: testProfile}
	first, second := testMachine(t, s, "srv-01"), testMachine(t, s, "srv-02")

	if _, err := s.ClaimJob(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty queue: error = %v", err)
	}
	queued, err := s.EnqueueEvaluation(ctx, first.ID, ref, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnqueueEvaluation(ctx, first.ID, ref, inventoryEvent); !errors.Is(err, ErrBusy) {
		t.Errorf("second evaluation of a machine: error = %v, want ErrBusy", err)
	}
	if _, err := s.EnqueueEvaluation(ctx, second.ID, ref, inventoryEvent); err != nil {
		t.Fatal(err)
	}

	job, err := s.ClaimJob(ctx)
	if err != nil || job.ID != queued.ID || job.Status != JobRunning || job.StartedAt == nil || job.Attempts != 1 {
		t.Fatalf("claimed = %+v, %v", job, err)
	}
	started := time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
	reportID, err := s.CompleteEvaluation(ctx, job.ID, ReportInput{Score: 66.67, StartedAt: started, FinishedAt: started.Add(30 * time.Second), Rules: []RuleResult{
		{RuleID: "rule_c", Severity: "low", Result: "pass"},
		{RuleID: "rule_b", Severity: "medium", Result: "fail"},
		{RuleID: "rule_a", Severity: "high", Result: "fail"},
		{RuleID: "rule_gone", Severity: "unknown", Result: "notapplicable"},
	}}, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CompleteEvaluation(ctx, job.ID, ReportInput{}, inventoryEvent); !errors.Is(err, ErrNotFound) {
		t.Errorf("a job completed twice: error = %v", err)
	}

	report, err := s.Report(ctx, reportID)
	if err != nil {
		t.Fatal(err)
	}
	if report.Score != 66.67 || report.Passed != 1 || report.Failed != 2 || report.Other != 1 || !report.StartedAt.Equal(started) || report.ProfileTitle != "Minimal" {
		t.Errorf("report = %+v", report)
	}
	order := ""
	for _, r := range report.Rules {
		order += r.RuleID + " "
	}
	if order != "rule_a rule_b rule_c rule_gone " || report.Rules[0].Title != "Rule A" || report.Rules[3].Title != "rule_gone" {
		t.Errorf("rules = %+v", report.Rules)
	}
	if done, err := s.Job(ctx, job.ID); err != nil || done.Status != JobSucceeded || done.ReportID == nil || *done.ReportID != reportID {
		t.Errorf("job after completion = %+v, %v", done, err)
	}
	if history, err := s.ListReports(ctx, first.ID, 10); err != nil || len(history) != 1 || history[0].Rules != nil {
		t.Errorf("history = %+v, %v", history, err)
	}
	if err := s.DeleteBaseline(ctx, b.ID, inventoryEvent); !errors.Is(err, ErrInUse) {
		t.Errorf("delete a baseline with reports: error = %v, want ErrInUse", err)
	}

	// A new evaluation of the first machine is accepted once the first ended.
	if _, err := s.EnqueueEvaluation(ctx, first.ID, ref, inventoryEvent); err != nil {
		t.Errorf("evaluation after completion: %v", err)
	}
	next, err := s.ClaimJob(ctx)
	if err != nil || next.MachineID != second.ID {
		t.Fatalf("next = %+v, %v", next, err)
	}
	if err := s.FailJob(ctx, next.ID, "unreachable", inventoryEvent); err != nil {
		t.Fatal(err)
	}
	if failed, err := s.Job(ctx, next.ID); err != nil || failed.Status != JobFailed || failed.Error != "unreachable" || failed.FinishedAt == nil {
		t.Errorf("failed job = %+v, %v", failed, err)
	}
	if jobs, err := s.ListJobs(ctx, &first.ID, 10); err != nil || len(jobs) != 2 {
		t.Errorf("jobs of the first machine = %+v, %v", jobs, err)
	}
}

func TestJobCancellationAndRecovery(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	b := testBaseline(t, s)
	ref := &ProfileRef{BaselineID: b.ID, ProfileID: testProfile}
	m := testMachine(t, s, "srv-01")

	queued, err := s.EnqueueEvaluation(ctx, m.ID, ref, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	if cancelled, err := s.CancelJob(ctx, queued.ID, inventoryEvent); err != nil || cancelled.Status != JobCancelled {
		t.Fatalf("cancelled = %+v, %v", cancelled, err)
	}
	if _, err := s.CancelJob(ctx, queued.ID, inventoryEvent); !errors.Is(err, ErrNotFound) {
		t.Errorf("cancel twice: error = %v", err)
	}
	if _, err := s.ClaimJob(ctx); !errors.Is(err, ErrNotFound) {
		t.Errorf("a cancelled job was claimed: %v", err)
	}

	if _, err := s.EnqueueEvaluation(ctx, m.ID, ref, inventoryEvent); err != nil {
		t.Fatal(err)
	}
	running, err := s.ClaimJob(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Cancelled while it runs: its result is dropped.
	if _, err := s.CancelJob(ctx, running.ID, inventoryEvent); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CompleteEvaluation(ctx, running.ID, ReportInput{}, inventoryEvent); !errors.Is(err, ErrNotFound) {
		t.Errorf("a cancelled job produced a report: %v", err)
	}

	if _, err := s.EnqueueEvaluation(ctx, m.ID, ref, inventoryEvent); err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		job, err := s.ClaimJob(ctx)
		if err != nil || job.Attempts != attempt {
			t.Fatalf("attempt %d: %+v, %v", attempt, job, err)
		}
		requeued, err := s.RecoverJobs(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if want := map[bool]int{true: 1, false: 0}[attempt < maxAttempts]; requeued != want {
			t.Errorf("attempt %d: %d jobs put back, want %d", attempt, requeued, want)
		}
	}
	jobs, err := s.ListJobs(ctx, nil, 1)
	if err != nil || len(jobs) != 1 || jobs[0].Status != JobFailed || jobs[0].Error != "interrupted" {
		t.Errorf("job interrupted too often = %+v, %v", jobs, err)
	}
}

func TestDueEvaluations(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	b := testBaseline(t, s)
	daily := 24
	due, unverified, manual := testMachine(t, s, "srv-01"), testMachine(t, s, "srv-02"), testMachine(t, s, "srv-03")
	trust := func(m Machine) {
		t.Helper()
		if _, err := s.pool.Exec(ctx, `UPDATE machines SET host_key = 'ssh-ed25519 AAAA' WHERE id = $1`, m.ID); err != nil {
			t.Fatal(err)
		}
	}
	trust(due)
	trust(manual)

	web, err := s.CreateMachineGroup(ctx, "web", "", inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetGroupBaseline(ctx, web.ID, &ProfileRef{BaselineID: b.ID, ProfileID: testProfile, EveryHours: &daily}, inventoryEvent); err != nil {
		t.Fatal(err)
	}
	for _, m := range []Machine{due, unverified} {
		if _, err := s.pool.Exec(ctx, `INSERT INTO machine_group_members (machine_id, group_id) VALUES ($1, $2)`, m.ID, web.ID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.SetMachineBaseline(ctx, manual.ID, &ProfileRef{BaselineID: b.ID, ProfileID: testProfile}, inventoryEvent); err != nil {
		t.Fatal(err)
	}

	ids, err := s.DueEvaluations(ctx, 10)
	if err != nil || len(ids) != 1 || ids[0] != due.ID {
		t.Fatalf("due = %v, %v, want only %s", ids, err, due.ID)
	}
	if got, err := s.Machine(ctx, due.ID); err != nil || got.Baseline == nil || got.Baseline.EveryHours == nil || *got.Baseline.EveryHours != 24 {
		t.Errorf("inherited period = %+v, %v", got.Baseline, err)
	}
	job, err := s.EnqueueEvaluation(ctx, due.ID, nil, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	if ids, err := s.DueEvaluations(ctx, 10); err != nil || len(ids) != 0 {
		t.Errorf("due with a pending job = %v, %v", ids, err)
	}
	if _, err := s.CancelJob(ctx, job.ID, inventoryEvent); err != nil {
		t.Fatal(err)
	}
	if ids, err := s.DueEvaluations(ctx, 10); err != nil || len(ids) != 0 {
		t.Errorf("due within the period = %v, %v", ids, err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE jobs SET created_at = now() - interval '25 hours'`); err != nil {
		t.Fatal(err)
	}
	if ids, err := s.DueEvaluations(ctx, 10); err != nil || len(ids) != 1 {
		t.Errorf("due after the period = %v, %v", ids, err)
	}
	if _, err := s.SetMachineBaseline(ctx, manual.ID, &ProfileRef{BaselineID: b.ID, ProfileID: testProfile, EveryHours: new(9000)}, inventoryEvent); err == nil {
		t.Error("a period over a year was stored")
	}
}

func TestRemediationLifecycle(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	in := BaselineInput{
		Name: "fixes", BenchmarkID: "b", Title: "t", SHA256: []byte("fixes"), Content: []byte("x"), CreatedBy: "test",
		Profiles: []BaselineProfile{{ID: testProfile, Title: "Minimal", Rules: 2}},
		Rules: []BaselineRule{
			{
				ID: "rule_a", Title: "Rule A", Severity: "high", HasAnsible: true, Weight: 1,
				Ansible: scap.Fix{{Text: "- name: a\n  x: "}, {Sub: "var_len"}}, Bash: scap.Fix{{Text: "echo a"}},
			},
			{ID: "rule_b", Title: "Rule B", Severity: "low", Weight: 1},
		},
		Values: map[string]map[string]string{testProfile: {"var_len": "12"}},
	}
	b, err := s.CreateBaseline(ctx, in, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	fixes, err := s.Fixes(ctx, b.ID, testProfile, []string{"rule_a", "rule_b", "nope"})
	if err != nil || len(fixes) != 1 || fixes["rule_a"].Ansible != "- name: a\n  x: 12" || fixes["rule_a"].Bash != "echo a" {
		t.Fatalf("fixes = %+v, %v", fixes, err)
	}

	// A baseline loaded before fixes were kept is indexed once.
	if _, err := s.pool.Exec(ctx, `UPDATE baselines SET fixes_indexed = false WHERE id = $1`, b.ID); err != nil {
		t.Fatal(err)
	}
	if ids, err := s.UnindexedBaselines(ctx); err != nil || len(ids) != 1 {
		t.Fatalf("unindexed = %v, %v", ids, err)
	}
	reindexed := []BaselineRule{{ID: "rule_a", Ansible: scap.Fix{{Text: "- name: again "}, {Sub: "var_len"}}}}
	if err := s.IndexBaseline(ctx, b.ID, reindexed, map[string]map[string]string{testProfile: {"var_len": "14"}}); err != nil {
		t.Fatal(err)
	}
	if fixes, err = s.Fixes(ctx, b.ID, testProfile, []string{"rule_a"}); err != nil || fixes["rule_a"].Ansible != "- name: again 14" || fixes["rule_a"].Bash != "" {
		t.Errorf("fixes after indexing = %+v, %v", fixes, err)
	}
	if ids, err := s.UnindexedBaselines(ctx); err != nil || len(ids) != 0 {
		t.Errorf("unindexed after indexing = %v, %v", ids, err)
	}

	m := testMachine(t, s, "srv-01")
	ref := &ProfileRef{BaselineID: b.ID, ProfileID: testProfile}
	if _, err := s.EnqueueEvaluation(ctx, m.ID, ref, inventoryEvent); err != nil {
		t.Fatal(err)
	}
	job, err := s.ClaimJob(ctx)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	results := ReportInput{Score: 50, StartedAt: now, FinishedAt: now, Rules: []RuleResult{{RuleID: "rule_a", Severity: "high", Result: "fail"}, {RuleID: "rule_b", Severity: "low", Result: "pass"}}}
	reportID, err := s.CompleteEvaluation(ctx, job.ID, results, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}

	author, other := uuid.New(), uuid.New()
	sum := []byte("0123456789abcdef0123456789abcdef")
	input := RemediationInput{
		MachineID: m.ID, ReportID: reportID, BaselineID: b.ID, ProfileID: testProfile, Playbook: "---\n", SHA256: sum, CreatedBy: "oscar", CreatedByID: author,
		Rules: []RemediationRule{{RuleID: "rule_a", Included: true}, {RuleID: "rule_b", Reason: SkippedNoFix}},
	}
	wrong := input
	wrong.MachineID = uuid.New()
	if _, err := s.CreateRemediation(ctx, wrong, inventoryEvent); !errors.Is(err, ErrNotFound) {
		t.Errorf("remediation of a report of another machine: error = %v", err)
	}
	x, err := s.CreateRemediation(ctx, input, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	if x.Status != RemediationDraft || x.Included != 1 || len(x.Rules) != 2 || x.Rules[0].Title != "Rule A" || x.Rules[1].Reason != SkippedNoFix || x.Playbook != "---\n" {
		t.Fatalf("remediation = %+v", x)
	}

	check := RunRequest{Kind: JobCheck, SHA256: sum, ActorID: author, SecondPerson: true}
	if _, err := s.EnqueueRemediation(ctx, x.ID, check, inventoryEvent); !errors.Is(err, ErrNoRemediationProfile) {
		t.Errorf("run without the sudo profile: error = %v", err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE machines SET sudo_profile = 'remediation' WHERE id = $1`, m.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnqueueRemediation(ctx, x.ID, RunRequest{Kind: JobCheck, SHA256: []byte("other")}, inventoryEvent); !errors.Is(err, ErrChanged) {
		t.Errorf("run of another playbook: error = %v", err)
	}
	queued, err := s.EnqueueRemediation(ctx, x.ID, check, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	apply := RunRequest{Kind: JobApply, SHA256: sum, ActorID: other, SecondPerson: true}
	if _, err := s.EnqueueRemediation(ctx, x.ID, apply, inventoryEvent); !errors.Is(err, ErrBusy) {
		t.Errorf("two runs at once: error = %v", err)
	}
	if job, err = s.ClaimJob(ctx); err != nil || job.ID != queued.ID || job.RemediationID == nil || *job.RemediationID != x.ID {
		t.Fatalf("claimed = %+v, %v", job, err)
	}
	if playbook, sha, err := s.RemediationPlaybook(ctx, x.ID); err != nil || playbook != "---\n" || string(sha) != string(sum) {
		t.Errorf("playbook = %q, %v", playbook, err)
	}
	if err := s.CompleteRun(ctx, job.ID, "", "PLAY RECAP", inventoryEvent); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Job(ctx, job.ID); err != nil || got.Status != JobSucceeded || got.Output != "PLAY RECAP" {
		t.Errorf("job = %+v, %v", got, err)
	}
	if pending, err := s.ListJobs(ctx, &m.ID, 10); err != nil || len(pending) != 2 {
		t.Errorf("a simulation queued an evaluation: %d jobs, %v", len(pending), err)
	}

	sameAuthor := apply
	sameAuthor.ActorID = author
	if _, err := s.EnqueueRemediation(ctx, x.ID, sameAuthor, inventoryEvent); !errors.Is(err, ErrSecondPerson) {
		t.Errorf("applied by its author: error = %v", err)
	}
	if _, err := s.EnqueueRemediation(ctx, x.ID, apply, inventoryEvent); err != nil {
		t.Fatal(err)
	}
	// An application interrupted by a restart is not replayed.
	if _, err := s.ClaimJob(ctx); err != nil {
		t.Fatal(err)
	}
	if n, err := s.RecoverJobs(ctx); err != nil || n != 0 {
		t.Errorf("recovered = %d, %v", n, err)
	}
	if got, err := s.Remediation(ctx, x.ID); err != nil || got.Status != RemediationFailed || len(got.Runs) != 2 || got.Runs[0].Error != "interrupted" {
		t.Fatalf("after the interruption = %+v, %v", got, err)
	}
	if _, err := s.EnqueueRemediation(ctx, x.ID, apply, inventoryEvent); err != nil {
		t.Fatal(err)
	}
	if job, err = s.ClaimJob(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteRun(ctx, job.ID, "", "ok", inventoryEvent); err != nil {
		t.Fatal(err)
	}
	next, err := s.ClaimJob(ctx)
	if err != nil || next.Kind != JobEvaluation || next.RequestedBy != "drydock" {
		t.Errorf("job after an application = %+v, %v", next, err)
	}
	if got, err := s.Remediation(ctx, x.ID); err != nil || got.Status != RemediationApplied {
		t.Errorf("status = %q, %v", got.Status, err)
	}
	if _, err := s.EnqueueRemediation(ctx, x.ID, apply, inventoryEvent); !errors.Is(err, ErrExpired) {
		t.Errorf("second application: error = %v", err)
	}

	old, err := s.CreateRemediation(ctx, input, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE remediations SET created_at = now() - interval '25 hours' WHERE id = $1`, old.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnqueueRemediation(ctx, old.ID, apply, inventoryEvent); !errors.Is(err, ErrExpired) {
		t.Errorf("application of an old remediation: error = %v", err)
	}
	if list, err := s.ListRemediations(ctx, &m.ID, nil, 10); err != nil || len(list) != 2 || list[1].Status != RemediationExpired || list[1].Playbook != "" {
		t.Errorf("list = %+v, %v", list, err)
	}
}
