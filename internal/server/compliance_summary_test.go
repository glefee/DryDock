package server

import (
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"drydock/internal/api"
	"drydock/internal/store"
)

func TestComplianceSummaryAPI(t *testing.T) {
	a := newApp(t, secureURL)
	viewer := a.login("victor")
	if rec := a.get(nil, "/api/v1/compliance-summary"); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous summary: %d", rec.Code)
	}
	p := decode[api.ComplianceSummary](t, a.get(viewer, "/api/v1/compliance-summary"))
	if p.Target != store.DefaultComplianceTarget || p.CompareDays != summaryCompare || p.Score != nil || p.History == nil || p.Support.Releases == nil {
		t.Errorf("empty summary = %+v", p)
	}
	if rec := a.get(viewer, "/api/v1/compliance-summary?group="+uuid.NewString()); rec.Code != http.StatusNotFound {
		t.Errorf("unknown group: %d", rec.Code)
	}
	for _, days := range []string{"3", "400", "x"} {
		if rec := a.get(viewer, "/api/v1/compliance-summary?days="+days); rec.Code != http.StatusBadRequest {
			t.Errorf("days=%s: %d", days, rec.Code)
		}
	}
}

func TestSummarySupportAndReboots(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	date := func(y int, m time.Month, d int) *time.Time {
		v := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
		return &v
	}
	yes := true
	in, ending, ended, far, out := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	list := []store.Lifecycle{
		{MachineID: in, OSName: "Debian GNU/Linux", OSVersion: "12", Support: &store.Support{Known: true, EOL: date(2027, 3, 1)}, Reboot: &yes},
		{MachineID: ending, OSName: "Debian GNU/Linux", OSVersion: "12", Support: &store.Support{Known: true, EOL: date(2027, 3, 1)}, RunningKernel: "6.1.0-1", NewestKernel: "6.1.0-2"},
		{MachineID: ended, OSID: "centos", OSVersion: "7", Support: &store.Support{Known: true, EOL: date(2024, 6, 30)}},
		{MachineID: far, OSName: "Rocky Linux", OSVersion: "9", Support: &store.Support{Known: true, EOL: date(2032, 5, 31)}},
		{MachineID: out, OSName: "Ubuntu", OSVersion: "20.04", Support: &store.Support{Known: true, EOL: date(2025, 5, 31)}, Reboot: &yes},
		{MachineID: uuid.New(), OSName: "Unknown", Support: &store.Support{Known: false}},
	}
	scope := []uuid.UUID{in, ending, ended, far}

	s := summarySupport(list, scope, now)
	if s.Ending != 2 || s.Ended != 1 || len(s.Releases) != 2 {
		t.Fatalf("support = %+v", s)
	}
	if r := s.Releases[0]; r.Name != "centos 7" || r.Machines != 1 {
		t.Errorf("first release = %+v", r)
	}
	if r := s.Releases[1]; r.Name != "Debian GNU/Linux 12" || r.Machines != 2 {
		t.Errorf("second release = %+v", r)
	}
	if r := summaryReboots(list, scope); r.Machines != 2 || r.Kernel != 1 {
		t.Errorf("reboots = %+v", r)
	}
}

func TestComplianceTargetSetting(t *testing.T) {
	a := newApp(t, secureURL)
	admin, operator, viewer := a.login("alice"), a.login("oscar"), a.login("victor")
	if s := decode[api.Settings](t, a.get(admin, "/api/v1/settings")); s.ComplianceTarget != store.DefaultComplianceTarget {
		t.Errorf("default target = %d", s.ComplianceTarget)
	}
	for _, target := range []int{49, 101} {
		if rec := a.send(admin, http.MethodPut, "/api/v1/settings", map[string]any{"webhookPrivateNetworks": false, "complianceTarget": target}); rec.Code != http.StatusBadRequest {
			t.Errorf("target %d: %d", target, rec.Code)
		}
	}
	if rec := a.send(operator, http.MethodPut, "/api/v1/settings", map[string]any{"webhookPrivateNetworks": false, "complianceTarget": 80}); rec.Code != http.StatusForbidden {
		t.Errorf("an operator set the target: %d", rec.Code)
	}
	if s := decode[api.Settings](t, a.send(admin, http.MethodPut, "/api/v1/settings", map[string]any{"webhookPrivateNetworks": false, "complianceTarget": 80})); s.ComplianceTarget != 80 {
		t.Errorf("target = %d, want 80", s.ComplianceTarget)
	}
	if events := a.db.events("settings.update"); len(events) != 1 || events[0].Detail["compliance_target"] != "80" {
		t.Errorf("events = %+v", events)
	}
	if s := decode[api.Settings](t, a.send(admin, http.MethodPut, "/api/v1/settings", map[string]any{"webhookPrivateNetworks": true})); s.ComplianceTarget != 80 || !s.WebhookPrivateNetworks {
		t.Errorf("an absent target changed it: %+v", s)
	}
	if p := decode[api.ComplianceSummary](t, a.get(viewer, "/api/v1/compliance-summary")); p.Target != 80 {
		t.Errorf("summary target = %d, want 80", p.Target)
	}
}
