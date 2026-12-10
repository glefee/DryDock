package store

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"drydock/internal/auth"
	"drydock/internal/vulnfeed"
)

func TestFindingsKeepTheirHistory(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	m := testMachine(t, s, "srv-01")
	if err := s.ReplaceAdvisories(ctx, "Rocky Linux", []string{"Rocky Linux:9"}, []vulnfeed.Advisory{
		{ID: "RLSA-1", CVEs: []string{"CVE-2026-1", "CVE-2026-2"}, Severity: "high", Score: 7.5},
		{ID: "RLSA-2", CVEs: []string{"CVE-2026-2"}, Severity: "critical", Score: 9.8},
	}); err != nil {
		t.Fatal(err)
	}
	both := []Finding{{AdvisoryID: "RLSA-1", Package: "openssl", Installed: "1", Fixed: "2"}, {AdvisoryID: "RLSA-2", Package: "openssl", Installed: "1", Fixed: "2"}}
	if err := s.ReplaceFindings(ctx, m.ID, both); err != nil {
		t.Fatal(err)
	}
	// Recomputing the same findings keeps when they were first seen.
	if err := s.ReplaceFindings(ctx, m.ID, both); err != nil {
		t.Fatal(err)
	}
	facts, _, err := s.VulnFacts(ctx, time.Now().AddDate(0, 0, -30))
	if err != nil {
		t.Fatal(err)
	}
	if len(facts) != 2 {
		t.Fatalf("facts = %+v", facts)
	}
	for _, f := range facts {
		if f.CVE == "CVE-2026-2" && f.Severity != "critical" || f.ResolvedAt != nil || f.Package != "openssl" || !f.Fixable {
			t.Errorf("fact = %+v", f)
		}
	}

	if err := s.ReplaceFindings(ctx, m.ID, both[:1]); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceFindings(ctx, m.ID, nil); err != nil {
		t.Fatal(err)
	}
	facts, _, err = s.VulnFacts(ctx, time.Now().AddDate(0, 0, -30))
	if err != nil {
		t.Fatal(err)
	}
	// CVE-2026-2 stays with RLSA-1, then both go.
	for _, f := range facts {
		if f.ResolvedAt == nil {
			t.Errorf("still open: %+v", f)
		}
	}
	if len(facts) != 2 {
		t.Errorf("facts = %+v", facts)
	}
	// Found again, it opens a new period.
	if err := s.ReplaceFindings(ctx, m.ID, both[1:]); err != nil {
		t.Fatal(err)
	}
	if facts, _, _ = s.VulnFacts(ctx, time.Now().AddDate(0, 0, -30)); len(facts) != 3 {
		t.Errorf("facts = %+v", facts)
	}
}

func TestDashboardOwnership(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	owner, _ := signIn(t, s, "owner", auth.RoleViewer)
	other, _ := signIn(t, s, "other", auth.RoleViewer)
	cards := []byte(`[]`)

	private, err := s.CreateDashboard(ctx, Dashboard{ID: uuid.New(), Name: "Mine", OwnerID: owner, OwnerLabel: "owner", Cards: cards}, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := s.CreateDashboard(ctx, Dashboard{ID: uuid.New(), Name: "Team", OwnerID: owner, OwnerLabel: "owner", Shared: true, Cards: cards}, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	if list, _ := s.ListDashboards(ctx, other); len(list) != 1 || list[0].ID != shared.ID {
		t.Errorf("other sees %+v", list)
	}
	if _, err := s.GetDashboard(ctx, private.ID, other); !errors.Is(err, ErrNotFound) {
		t.Errorf("private read by another: %v", err)
	}
	shared.Name = "Taken"
	if _, err := s.UpdateDashboard(ctx, shared, other, false, inventoryEvent); !errors.Is(err, ErrNotOwner) {
		t.Errorf("shared changed by another: %v", err)
	}
	if err := s.DeleteDashboard(ctx, private.ID, other, true, inventoryEvent); !errors.Is(err, ErrNotFound) {
		t.Errorf("private deleted by an administrator: %v", err)
	}
	updated, err := s.UpdateDashboard(ctx, shared, other, true, inventoryEvent)
	if err != nil || updated.Name != "Taken" || updated.OwnerID != owner {
		t.Errorf("administrator update = %+v, %v", updated, err)
	}
	if err := s.DeleteDashboard(ctx, private.ID, owner, false, inventoryEvent); err != nil {
		t.Errorf("owner delete: %v", err)
	}
}

func TestFactsOfAnEmptyFleet(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	m := testMachine(t, s, "srv-01")
	machines, err := s.MachineFacts(ctx)
	if err != nil || len(machines) != 1 || machines[0].ID != m.ID || machines[0].EvaluatedAt != nil {
		t.Errorf("machines = %+v, %v", machines, err)
	}
	if _, err := s.SupportEnds(ctx); err != nil {
		t.Error(err)
	}
	if list, err := s.ExceptionFacts(ctx); err != nil || len(list) != 0 {
		t.Errorf("exceptions = %+v, %v", list, err)
	}
	if list, err := s.JobFacts(ctx, time.Now().AddDate(0, 0, -30)); err != nil || len(list) != 0 {
		t.Errorf("jobs = %+v, %v", list, err)
	}
	if _, _, err := s.GroupFacts(ctx); err != nil {
		t.Error(err)
	}
	if list, err := s.TopPackages(ctx, []uuid.UUID{m.ID}, 10); err != nil || len(list) != 0 {
		t.Errorf("packages = %+v, %v", list, err)
	}
}
