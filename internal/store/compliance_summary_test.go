package store

import (
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
)

// scoredAt records a report of the given score, dated at.
func scoredAt(t *testing.T, s *Store, m Machine, ref *ProfileRef, score float64, at time.Time) {
	t.Helper()
	ctx := t.Context()
	if _, err := s.EnqueueEvaluation(ctx, m.ID, ref, inventoryEvent); err != nil {
		t.Fatal(err)
	}
	job, err := s.ClaimJob(ctx)
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.CompleteEvaluation(ctx, job.ID, ReportInput{Score: score, StartedAt: at, FinishedAt: at, Rules: []RuleResult{{RuleID: "rule_a", Severity: "high", Result: "pass"}}}, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE reports SET created_at = $2 WHERE id = $1`, id, at); err != nil {
		t.Fatal(err)
	}
}

func TestComplianceSummary(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	b := testBaseline(t, s)
	ref := &ProfileRef{BaselineID: b.ID, ProfileID: testProfile}
	now := time.Now()
	day := 24 * time.Hour

	web, err := s.CreateMachineGroup(ctx, "web", "", inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	empty, err := s.CreateMachineGroup(ctx, "empty", "", inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	first, second, _ := testMachine(t, s, "srv-01"), testMachine(t, s, "srv-02"), testMachine(t, s, "srv-03")
	gone := testMachine(t, s, "srv-04")
	if _, err := s.UpdateMachine(ctx, first.ID, MachineInput{Name: first.Name, Address: first.Address, Port: 22, Username: "drydock", IdentityID: first.IdentityID, GroupIDs: []uuid.UUID{web.ID}}, inventoryEvent); err != nil {
		t.Fatal(err)
	}

	scoredAt(t, s, first, ref, 60, now.Add(-40*day))
	scoredAt(t, s, first, ref, 80, now.Add(-10*day))
	scoredAt(t, s, second, ref, 90, now.Add(-2*day))
	scoredAt(t, s, gone, ref, 10, now.Add(-day))
	if err := s.ArchiveMachine(ctx, gone.ID, inventoryEvent); err != nil {
		t.Fatal(err)
	}

	author, approver := testUser(t, s, "olga"), testUser(t, s, "anna")
	for _, in := range []struct {
		expires time.Time
		approve bool
	}{{now.Add(10 * day), true}, {now.Add(60 * day), true}, {now.Add(5 * day), false}} {
		w, err := s.CreateWaiver(ctx, WaiverInput{
			BaselineID: b.ID, RuleID: "rule_a", MachineID: &second.ID, Justification: "Legacy application, replaced in March.",
			ExpiresAt: in.expires, RequestedBy: author, RequestedLabel: "olga",
		}, inventoryEvent)
		if err != nil {
			t.Fatal(err)
		}
		if in.approve {
			if _, err := s.ApproveWaiver(ctx, w.ID, approver, "anna", inventoryEvent); err != nil {
				t.Fatal(err)
			}
		}
	}

	p, err := s.ComplianceSummary(ctx, nil, 7, 30*day, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.MachineIDs) != 3 || p.Evaluated != 2 {
		t.Errorf("scope = %d machines, %d evaluated", len(p.MachineIDs), p.Evaluated)
	}
	if p.Score == nil || *p.Score != 85 || p.Before == nil || *p.Before != 60 {
		t.Errorf("score = %v, before = %v", p.Score, p.Before)
	}
	if len(p.History) != 7 || p.History[0].Score != 80 || p.History[6].Score != 85 {
		t.Errorf("history = %+v", p.History)
	}
	if len(p.Groups) != 2 || p.Groups[0].Name != "empty" || p.Groups[0].Score != nil || p.Groups[0].Machines != 0 {
		t.Errorf("groups = %+v", p.Groups)
	}
	if g := p.Groups[1]; g.Machines != 1 || g.Score == nil || *g.Score != 80 || g.Before == nil || *g.Before != 60 {
		t.Errorf("web group = %+v", g)
	}
	if p.WaiversActive != 2 || p.WaiversExpiring != 1 || p.NextWaiverExpiry == nil || p.NextWaiverExpiry.Sub(now.Add(10*day)).Abs() > time.Second || p.ExploitedCVEs != 0 {
		t.Errorf("summary = %+v", p)
	}

	p, err = s.ComplianceSummary(ctx, &web.ID, 7, 30*day, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.MachineIDs) != 1 || p.Score == nil || *p.Score != 80 || len(p.Groups) != 1 || p.WaiversActive != 0 {
		t.Errorf("web summary = %+v", p)
	}
	p, err = s.ComplianceSummary(ctx, &empty.ID, 7, 30*day, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.MachineIDs) != 0 || p.Score != nil || len(p.History) != 0 || len(p.Groups) != 1 {
		t.Errorf("empty summary = %+v", p)
	}
}

func TestComplianceSummaryWaivedScore(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	b := testBaseline(t, s)
	ref := &ProfileRef{BaselineID: b.ID, ProfileID: testProfile}
	now := time.Now()
	day := 24 * time.Hour

	group, err := s.CreateMachineGroup(ctx, "legacy", "", inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	m := testMachine(t, s, "srv-01")
	if _, err := s.UpdateMachine(ctx, m.ID, MachineInput{Name: m.Name, Address: m.Address, Port: 22, Username: "drydock", IdentityID: m.IdentityID, GroupIDs: []uuid.UUID{group.ID}}, inventoryEvent); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnqueueEvaluation(ctx, m.ID, ref, inventoryEvent); err != nil {
		t.Fatal(err)
	}
	job, err := s.ClaimJob(ctx)
	if err != nil {
		t.Fatal(err)
	}
	at := now.Add(-6 * day)
	id, err := s.CompleteEvaluation(ctx, job.ID, ReportInput{Score: 50, StartedAt: at, FinishedAt: at, Rules: []RuleResult{
		{RuleID: "rule_a", Severity: "high", Result: "fail"},
		{RuleID: "rule_b", Severity: "medium", Result: "pass"},
	}}, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE reports SET created_at = $2 WHERE id = $1`, id, at); err != nil {
		t.Fatal(err)
	}

	author, approver := testUser(t, s, "olga"), testUser(t, s, "anna")
	w, err := s.CreateWaiver(ctx, WaiverInput{
		BaselineID: b.ID, RuleID: "rule_a", GroupID: &group.ID, Justification: "Legacy application, replaced in March.",
		ExpiresAt: now.Add(60 * day), RequestedBy: author, RequestedLabel: "olga",
	}, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApproveWaiver(ctx, w.ID, approver, "anna", inventoryEvent); err != nil {
		t.Fatal(err)
	}
	// Approved two days ago, revoked yesterday.
	if _, err := s.pool.Exec(ctx, `UPDATE waivers SET created_at = $2, approved_at = $2, revoked_at = $3, revoked_label = 'anna' WHERE id = $1`,
		w.ID, now.Add(-2*day), now.Add(-day)); err != nil {
		t.Fatal(err)
	}

	p, err := s.ComplianceSummary(ctx, nil, 7, 30*day, now)
	if err != nil {
		t.Fatal(err)
	}
	if p.Score == nil || *p.Score != 50 || p.Waived == nil || *p.Waived != 50 {
		t.Errorf("score = %v, waived = %v: a revoked waiver no longer counts", p.Score, p.Waived)
	}
	var waived []float64
	for _, d := range p.History {
		if d.Score != 50 {
			t.Errorf("raw score of %s = %v", d.Day, d.Score)
		}
		waived = append(waived, d.Waived)
	}
	if want := []float64{50, 50, 50, 50, 100, 50, 50}; !slices.Equal(waived, want) {
		t.Errorf("waived history = %v, want %v", waived, want)
	}

	if _, err := s.pool.Exec(ctx, `UPDATE waivers SET revoked_at = NULL, revoked_label = NULL WHERE id = $1`, w.ID); err != nil {
		t.Fatal(err)
	}
	p, err = s.ComplianceSummary(ctx, &group.ID, 7, 30*day, now)
	if err != nil {
		t.Fatal(err)
	}
	if p.Waived == nil || *p.Waived != 100 || len(p.Groups) != 1 || p.Groups[0].Waived == nil || *p.Groups[0].Waived != 100 || *p.Groups[0].Score != 50 {
		t.Errorf("group summary = %+v, %+v", p, p.Groups)
	}
}
