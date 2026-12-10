package server

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"drydock/internal/api"
)

func TestMaintenanceWindowsGuardTheApplications(t *testing.T) {
	a := newApp(t, secureURL)
	machine, report := remediable(t, a, "remediation")
	admin, operator, viewer := a.login("alice"), a.login("oscar"), a.login("victor")
	group := decode[api.Group](t, a.send(operator, http.MethodPost, "/api/v1/groups", map[string]string{"name": "prod"}))
	body := map[string]any{"name": machine.Name, "address": machine.Address, "port": machine.Port, "username": machine.Username, "identityId": machine.IdentityId, "groupIds": []string{group.Id.String()}}
	if rec := a.send(operator, http.MethodPut, "/api/v1/machines/"+machine.Id.String(), body); rec.Code != http.StatusOK {
		t.Fatalf("add to the group: %d", rec.Code)
	}
	path := "/api/v1/groups/" + group.Id.String() + "/maintenance-windows"
	// A window that is not open now: the day after tomorrow, one hour.
	closed := map[string]any{"days": []int{isoWeekday(time.Now().UTC().AddDate(0, 0, 2))}, "start": 120, "duration": 60, "timeZone": "UTC"}

	if rec := a.send(operator, http.MethodPut, path, []any{closed}); rec.Code != http.StatusForbidden {
		t.Errorf("an operator set the windows: %d", rec.Code)
	}
	for name, window := range map[string]map[string]any{
		"no day":    {"days": []int{}, "start": 0, "duration": 60, "timeZone": "UTC"},
		"bad day":   {"days": []int{9}, "start": 0, "duration": 60, "timeZone": "UTC"},
		"too short": {"days": []int{1}, "start": 0, "duration": 5, "timeZone": "UTC"},
		"bad zone":  {"days": []int{1}, "start": 0, "duration": 60, "timeZone": "Mars/Olympus"},
		"local":     {"days": []int{1}, "start": 0, "duration": 60, "timeZone": "Local"},
	} {
		if rec := a.send(admin, http.MethodPut, path, []any{window}); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
	got := decode[[]api.MaintenanceWindow](t, a.send(admin, http.MethodPut, path, []any{closed}))
	if len(got) != 1 || got[0].Open == nil || *got[0].Open {
		t.Fatalf("windows = %+v", got)
	}
	if listed := decode[[]api.MaintenanceWindow](t, a.get(viewer, path)); len(listed) != 1 {
		t.Errorf("listed = %+v", listed)
	}

	x := prepare(t, a, operator, report)
	run := map[string]string{"sha256": x.Sha256}
	base := "/api/v1/remediations/" + x.Id.String()
	// A simulation changes nothing: it may run at any time.
	if rec := a.send(operator, http.MethodPost, base+"/check", run); rec.Code != http.StatusAccepted {
		t.Fatalf("check outside the window: %d %s", rec.Code, rec.Body.String())
	}
	step(t, a)
	if rec := a.send(a.loginFresh("oscar"), http.MethodPost, base+"/apply", run); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "outside_maintenance_window") {
		t.Errorf("apply outside the window: %d %s", rec.Code, rec.Body.String())
	}

	// Open all week: the application is accepted.
	always := map[string]any{"days": []int{1, 2, 3, 4, 5, 6, 7}, "start": 0, "duration": 1440, "timeZone": "Europe/Paris"}
	a.send(admin, http.MethodPut, path, []any{always})
	rec := a.send(a.loginFresh("oscar"), http.MethodPost, base+"/apply", run)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("apply inside the window: %d %s", rec.Code, rec.Body.String())
	}
	// The window closes while the job waits: it fails without running.
	a.send(admin, http.MethodPut, path, []any{closed})
	step(t, a)
	job := decode[api.Job](t, a.get(operator, "/api/v1/jobs/"+decode[api.Job](t, rec).Id.String()))
	if job.Status != "failed" || job.Error != "outside_maintenance_window" {
		t.Errorf("job = %s %s", job.Status, job.Error)
	}
	if len(a.db.events("group.maintenance")) != 3 {
		t.Errorf("each change of windows must be audited: %d", len(a.db.events("group.maintenance")))
	}
}

func isoWeekday(t time.Time) int {
	if d := int(t.Weekday()); d != 0 {
		return d
	}
	return 7
}
