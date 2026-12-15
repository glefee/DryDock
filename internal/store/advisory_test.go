package store

import (
	"testing"
	"time"

	"drydock/internal/vulnfeed"
)

func TestRereadingAFeedKeepsTheFindings(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	m := testMachine(t, s, "srv-01")
	feed := []vulnfeed.Advisory{
		{ID: "RLSA-1", CVEs: []string{"CVE-2026-1"}, Severity: "high", Score: 7.5},
		{ID: "RLSA-2", CVEs: []string{"CVE-2026-2"}, Severity: "medium", Score: 5},
	}
	if err := s.ReplaceAdvisories(ctx, "Rocky Linux", []string{"Rocky Linux:9"}, feed); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceFindings(ctx, m.ID, []Finding{
		{AdvisoryID: "RLSA-1", Package: "openssl", Installed: "1", Fixed: "2"},
		{AdvisoryID: "RLSA-2", Package: "curl", Installed: "1", Fixed: "2"},
	}); err != nil {
		t.Fatal(err)
	}
	count := func() (n int) {
		t.Helper()
		if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM findings WHERE machine_id = $1`, m.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Read again, the same feed changes nothing of what was found.
	feed[0].Severity = "critical"
	if err := s.ReplaceAdvisories(ctx, "Rocky Linux", []string{"Rocky Linux:9"}, feed); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 2 {
		t.Fatalf("findings after a new read = %d, want 2", n)
	}
	var severity string
	if err := s.pool.QueryRow(ctx, `SELECT severity FROM advisories WHERE id = 'RLSA-1'`).Scan(&severity); err != nil || severity != "critical" {
		t.Errorf("severity = %q, %v", severity, err)
	}
	facts, _, err := s.VulnFacts(ctx, time.Now().AddDate(0, 0, -30))
	if err != nil || len(facts) != 2 {
		t.Errorf("facts = %+v, %v", facts, err)
	}

	// An advisory withdrawn from the feed takes its findings away.
	if err := s.ReplaceAdvisories(ctx, "Rocky Linux", []string{"Rocky Linux:9"}, feed[:1]); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 1 {
		t.Errorf("findings after a withdrawal = %d, want 1", n)
	}

	// An identifier another feed already holds is refused.
	if err := s.ReplaceAdvisories(ctx, "AlmaLinux", []string{"AlmaLinux:9"}, feed[:1]); err == nil {
		t.Error("an advisory of another feed was taken over")
	}
}
