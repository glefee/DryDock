package server

import (
	"net/http"
	"strings"
	"testing"

	"drydock/internal/api"
)

func dashboardBody(name string, shared bool) map[string]any {
	return map[string]any{
		"name": name, "shared": shared,
		"cards": []map[string]any{{
			"id": "kev", "title": "Exploited", "width": 3, "visual": "indicator",
			"query": map[string]any{"dataset": "vulnerabilities", "measure": "cves", "filters": map[string]any{"exploited": true}},
		}},
	}
}

func TestDefaultDashboards(t *testing.T) {
	a := newApp(t, secureURL)
	viewer := a.login("victor")
	list := decode[[]api.Dashboard](t, a.send(viewer, http.MethodGet, "/api/v1/dashboards", nil))
	if len(list) != 2 || list[0].Id != "direction" || list[1].Id != "technical" || !list[0].Builtin || list[0].Editable {
		t.Fatalf("defaults = %+v", list)
	}
	if rec := a.send(viewer, http.MethodGet, "/api/v1/dashboards/technical", nil); rec.Code != http.StatusOK {
		t.Errorf("read a default: %d", rec.Code)
	}
	if rec := a.send(a.login("alice"), http.MethodPut, "/api/v1/dashboards/direction", dashboardBody("Mine", false)); rec.Code != http.StatusForbidden {
		t.Errorf("an administrator changed a default dashboard: %d", rec.Code)
	}
	catalogue := decode[api.DashboardCatalogue](t, a.send(viewer, http.MethodGet, "/api/v1/dashboard-catalogue", nil))
	if len(catalogue.Datasets) != 6 || len(catalogue.Visuals) != 8 {
		t.Errorf("catalogue = %+v", catalogue)
	}
}

func TestDashboardsArePrivateOrShared(t *testing.T) {
	a := newApp(t, secureURL)
	admin, operator, viewer := a.login("alice"), a.login("oscar"), a.login("victor")

	private := decode[api.Dashboard](t, a.send(viewer, http.MethodPost, "/api/v1/dashboards", dashboardBody("Mon suivi", false)))
	shared := decode[api.Dashboard](t, a.send(viewer, http.MethodPost, "/api/v1/dashboards", dashboardBody("Équipe", true)))
	if !private.Editable || *private.Owner == "" {
		t.Fatalf("created = %+v", private)
	}

	// Others see the shared one, not the private one, and change neither.
	others := decode[[]api.Dashboard](t, a.send(operator, http.MethodGet, "/api/v1/dashboards", nil))
	if len(others) != 3 || others[2].Name != "Équipe" || others[2].Editable {
		t.Errorf("operator sees %+v", others)
	}
	if rec := a.send(operator, http.MethodGet, "/api/v1/dashboards/"+private.Id, nil); rec.Code != http.StatusNotFound {
		t.Errorf("a private dashboard was read by another: %d", rec.Code)
	}
	if rec := a.send(operator, http.MethodPut, "/api/v1/dashboards/"+shared.Id, dashboardBody("Pris", true)); rec.Code != http.StatusForbidden {
		t.Errorf("a shared dashboard was changed by another: %d", rec.Code)
	}
	if rec := a.send(admin, http.MethodDelete, "/api/v1/dashboards/"+private.Id, nil); rec.Code != http.StatusNotFound {
		t.Errorf("an administrator deleted a private dashboard: %d", rec.Code)
	}

	// An administrator tidies up what is shared.
	if rec := a.send(admin, http.MethodPut, "/api/v1/dashboards/"+shared.Id, dashboardBody("Équipe exploitation", true)); rec.Code != http.StatusOK {
		t.Errorf("admin update: %d %s", rec.Code, rec.Body.String())
	}
	if rec := a.send(viewer, http.MethodDelete, "/api/v1/dashboards/"+private.Id, nil); rec.Code != http.StatusNoContent {
		t.Errorf("owner delete: %d", rec.Code)
	}
	if len(a.db.events("dashboard.create")) != 2 || len(a.db.events("dashboard.update")) != 1 || len(a.db.events("dashboard.delete")) != 1 {
		t.Error("changes are not in the audit log")
	}
}

func TestDashboardRefusesWhatTheCatalogueDoesNotOffer(t *testing.T) {
	a := newApp(t, secureURL)
	viewer := a.login("victor")
	body := dashboardBody("Mine", false)
	body["cards"].([]map[string]any)[0]["query"] = map[string]any{"dataset": "users", "measure": "password", "filters": map[string]any{}}
	rec := a.send(viewer, http.MethodPost, "/api/v1/dashboards", body)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_card") {
		t.Errorf("unknown dataset: %d %s", rec.Code, rec.Body.String())
	}
	if rec := a.send(viewer, http.MethodPost, "/api/v1/dashboards", dashboardBody("a\x00b", false)); rec.Code != http.StatusBadRequest {
		t.Errorf("control character in the name: %d", rec.Code)
	}

	results := decode[[]api.CardResult](t, a.send(viewer, http.MethodPost, "/api/v1/dashboard-queries", map[string]any{
		"days": 30,
		"queries": []map[string]any{
			{"dataset": "machines", "measure": "machines", "filters": map[string]any{}},
			{"dataset": "machines", "measure": "machines", "dimension": "password", "filters": map[string]any{}},
		},
	}))
	if len(results) != 2 || results[0].Error != nil || results[0].Value == nil || results[1].Error == nil {
		t.Errorf("results = %+v", results)
	}
	if rec := a.send(viewer, http.MethodPost, "/api/v1/dashboard-queries", map[string]any{"days": 900, "queries": []any{}}); rec.Code != http.StatusBadRequest {
		t.Errorf("900 days: %d", rec.Code)
	}
}
