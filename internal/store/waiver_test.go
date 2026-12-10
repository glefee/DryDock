package store

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

// evaluated runs an evaluation whose rules a, b and c get the given outcomes.
func evaluated(t *testing.T, s *Store, m Machine, ref *ProfileRef, a, b, c string) Report {
	t.Helper()
	ctx := t.Context()
	if _, err := s.EnqueueEvaluation(ctx, m.ID, ref, inventoryEvent); err != nil {
		t.Fatal(err)
	}
	job, err := s.ClaimJob(ctx)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	id, err := s.CompleteEvaluation(ctx, job.ID, ReportInput{Score: 12.34, StartedAt: now, FinishedAt: now, Rules: []RuleResult{
		{RuleID: "rule_a", Severity: "high", Result: a}, {RuleID: "rule_b", Severity: "medium", Result: b}, {RuleID: "rule_c", Severity: "low", Result: c},
	}}, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	report, err := s.Report(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func TestWaiverNeedsAJustificationAnExpiryAndASecondPerson(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	b := testBaseline(t, s)
	m := testMachine(t, s, "srv-01")
	author, approver := testUser(t, s, "olga"), testUser(t, s, "anna")
	in := WaiverInput{
		BaselineID: b.ID, RuleID: "rule_a", MachineID: &m.ID, Justification: "Legacy application, replaced in March.",
		ExpiresAt: time.Now().Add(30 * 24 * time.Hour), RequestedBy: author, RequestedLabel: "olga@drydock.test",
	}

	for name, change := range map[string]func(*WaiverInput){
		"no justification":    func(w *WaiverInput) { w.Justification = "   " },
		"short justification": func(w *WaiverInput) { w.Justification = "because" },
		"expiry in the past":  func(w *WaiverInput) { w.ExpiresAt = time.Now().Add(-time.Hour) },
		"no target":           func(w *WaiverInput) { w.MachineID = nil },
		"two targets":         func(w *WaiverInput) { g := uuid.New(); w.GroupID = &g },
		"unknown rule":        func(w *WaiverInput) { w.RuleID = "rule_z" },
	} {
		bad := in
		change(&bad)
		if _, err := s.CreateWaiver(ctx, bad, inventoryEvent); err == nil {
			t.Errorf("%s: the waiver was accepted", name)
		}
	}

	w, err := s.CreateWaiver(ctx, in, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	if w.State != WaiverPending || w.Target != "srv-01" || w.RuleTitle != "Rule A" || w.ApprovedAt != nil {
		t.Errorf("created waiver = %+v", w)
	}
	if _, err := s.ApproveWaiver(ctx, w.ID, author, "olga@drydock.test", inventoryEvent); !errors.Is(err, ErrSamePerson) {
		t.Errorf("approved by its author: error = %v, want ErrSamePerson", err)
	}
	approved, err := s.ApproveWaiver(ctx, w.ID, approver, "anna@drydock.test", inventoryEvent)
	if err != nil || approved.State != WaiverActive || approved.ApprovedLabel == nil || *approved.ApprovedLabel != "anna@drydock.test" {
		t.Fatalf("approved = %+v, %v", approved, err)
	}
	if _, err := s.ApproveWaiver(ctx, w.ID, approver, "anna@drydock.test", inventoryEvent); !errors.Is(err, ErrNotFound) {
		t.Errorf("approved twice: error = %v", err)
	}
	revoked, err := s.RevokeWaiver(ctx, w.ID, "anna@drydock.test", inventoryEvent)
	if err != nil || revoked.State != WaiverRevoked {
		t.Errorf("revoked = %+v, %v", revoked, err)
	}

	pending, err := s.CreateWaiver(ctx, in, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	if rejected, err := s.RevokeWaiver(ctx, pending.ID, "anna@drydock.test", inventoryEvent); err != nil || rejected.State != WaiverRejected {
		t.Errorf("rejected = %+v, %v", rejected, err)
	}
	if list, err := s.ListWaivers(ctx, &m.ID); err != nil || len(list) != 2 {
		t.Errorf("waivers of the machine = %+v, %v", list, err)
	}
}

func TestWaivedRuleLeavesTheScoreUntilItExpires(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	b := testBaseline(t, s)
	ref := &ProfileRef{BaselineID: b.ID, ProfileID: testProfile}
	m, other := testMachine(t, s, "srv-01"), testMachine(t, s, "srv-02")
	author, approver := testUser(t, s, "olga"), testUser(t, s, "anna")

	report := evaluated(t, s, m, ref, "fail", "fail", "pass")
	if report.Score != 12.34 || report.RawScore != 12.34 || report.Failed != 2 || report.Waived != 0 {
		t.Fatalf("report without waiver = %+v", report)
	}

	w, err := s.CreateWaiver(ctx, WaiverInput{
		BaselineID: b.ID, RuleID: "rule_a", MachineID: &m.ID, Justification: "Legacy application, replaced in March.",
		ExpiresAt: time.Now().Add(time.Hour), RequestedBy: author, RequestedLabel: "olga",
	}, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Report(ctx, report.ID); got.Waived != 0 || got.Failed != 2 {
		t.Errorf("a pending waiver counts: %+v", got)
	}
	if _, err := s.ApproveWaiver(ctx, w.ID, approver, "anna", inventoryEvent); err != nil {
		t.Fatal(err)
	}

	got, err := s.Report(ctx, report.ID)
	if err != nil {
		t.Fatal(err)
	}
	// One failure and one pass remain: 50, whatever OpenSCAP said.
	if got.Waived != 1 || got.Failed != 1 || got.Passed != 1 || got.Score != 50 || got.RawScore != 12.34 {
		t.Errorf("report with a waiver = %+v", got)
	}
	if first := got.Rules[0]; first.RuleID != "rule_a" || first.Waiver == nil || first.Waiver.Justification == "" || first.Waiver.ApprovedBy != "anna" || first.Result != "fail" {
		t.Errorf("waived rule = %+v", first)
	}
	if history, err := s.ListReports(ctx, m.ID, 10); err != nil || history[0].Waived != 1 || history[0].Score != 50 {
		t.Errorf("history = %+v, %v", history, err)
	}
	// The waiver of a machine does not cover another one.
	if elsewhere := evaluated(t, s, other, ref, "fail", "pass", "pass"); elsewhere.Waived != 0 {
		t.Errorf("another machine is covered: %+v", elsewhere)
	}

	if _, err := s.pool.Exec(ctx, `UPDATE waivers SET created_at = now() - interval '2 hours', expires_at = now() - interval '1 minute' WHERE id = $1`, w.ID); err != nil {
		t.Fatal(err)
	}
	expired, err := s.Report(ctx, report.ID)
	if err != nil || expired.Waived != 0 || expired.Failed != 2 || expired.Score != 12.34 {
		t.Errorf("report after expiry = %+v, %v", expired, err)
	}
	if w, err := s.Waiver(ctx, w.ID); err != nil || w.State != WaiverExpired {
		t.Errorf("waiver after expiry = %+v, %v", w, err)
	}
}

func TestGroupWaiverCoversTheMachinesOfTheGroup(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	b := testBaseline(t, s)
	ref := &ProfileRef{BaselineID: b.ID, ProfileID: testProfile}
	m := testMachine(t, s, "srv-01")
	group, err := s.CreateMachineGroup(ctx, "legacy", "", inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	in := MachineInput{Name: m.Name, Address: m.Address, Port: 22, Username: "drydock", IdentityID: m.IdentityID, GroupIDs: []uuid.UUID{group.ID}}
	if _, err := s.UpdateMachine(ctx, m.ID, in, inventoryEvent); err != nil {
		t.Fatal(err)
	}
	w, err := s.CreateWaiver(ctx, WaiverInput{
		BaselineID: b.ID, RuleID: "rule_b", GroupID: &group.ID, Justification: "Accepted for the legacy group.",
		ExpiresAt: time.Now().Add(time.Hour), RequestedBy: testUser(t, s, "olga"), RequestedLabel: "olga",
	}, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApproveWaiver(ctx, w.ID, testUser(t, s, "anna"), "anna", inventoryEvent); err != nil {
		t.Fatal(err)
	}
	if report := evaluated(t, s, m, ref, "pass", "fail", "pass"); report.Waived != 1 || report.Failed != 0 || report.Score != 100 {
		t.Errorf("report = %+v", report)
	}
	if list, err := s.ListWaivers(ctx, &m.ID); err != nil || len(list) != 1 || list[0].Target != "legacy" {
		t.Errorf("waivers of the machine = %+v, %v", list, err)
	}
}

func TestReportShowsWhatChangedSinceThePreviousOne(t *testing.T) {
	s := openTestStore(t)
	b := testBaseline(t, s)
	ref := &ProfileRef{BaselineID: b.ID, ProfileID: testProfile}
	m := testMachine(t, s, "srv-01")

	first := evaluated(t, s, m, ref, "pass", "fail", "pass")
	if first.PreviousID != nil || first.Regressions != 0 || first.Fixed != 0 {
		t.Errorf("first report = %+v", first)
	}
	second := evaluated(t, s, m, ref, "fail", "pass", "pass")
	if second.PreviousID == nil || *second.PreviousID != first.ID || second.Regressions != 1 || second.Fixed != 1 {
		t.Fatalf("second report = %+v", second)
	}
	changes := map[string]string{}
	for _, r := range second.Rules {
		changes[r.RuleID] = r.Previous
	}
	if changes["rule_a"] != "pass" || changes["rule_b"] != "fail" || changes["rule_c"] != "" {
		t.Errorf("changes = %v", changes)
	}
	// Another profile is another story.
	other := evaluated(t, s, m, &ProfileRef{BaselineID: b.ID, ProfileID: otherProfile}, "fail", "fail", "fail")
	if other.PreviousID != nil || other.Regressions != 0 {
		t.Errorf("report of another profile = %+v", other)
	}

	events, err := s.ListAudit(t.Context(), 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range events {
		if e.Detail["report"] == second.ID.String() {
			found = e.Detail["regressions"] == "1"
		}
	}
	if !found {
		t.Error("the regression is not in the audit entry of the evaluation")
	}
}
