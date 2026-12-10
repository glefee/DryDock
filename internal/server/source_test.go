package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"drydock/internal/api"
)

// fakeNetBox serves one virtual machine per name to callers holding token.
func fakeNetBox(t *testing.T, token string, names ...string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Token "+token {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var results []map[string]any
		for i, name := range names {
			results = append(results, map[string]any{
				"id": i + 1, "name": name, "primary_ip": map[string]any{"address": fmt.Sprintf("192.0.2.%d/24", i+1)},
				"tags": []map[string]any{{"slug": "prod"}},
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func sourceBody(identity api.Identity, overrides map[string]any) map[string]any {
	body := map[string]any{"name": "netbox", "kind": "netbox", "identityId": identity.Id, "username": "drydock"}
	for k, v := range overrides {
		body[k] = v
	}
	return body
}

func TestSourceNeverReturnsItsSecret(t *testing.T) {
	a := newApp(t, "https://drydock.example.com")
	admin := a.login("alice")
	identity := newIdentity(t, a, admin, "prod")
	netbox := fakeNetBox(t, "t0ken-value", "web-01")

	rec := a.send(admin, http.MethodPost, "/api/v1/sources", sourceBody(identity, map[string]any{"url": netbox.URL, "secret": "t0ken-value"}))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	created := decode[api.Source](t, rec)
	if !created.HasSecret || created.LastStatus != "never" {
		t.Errorf("created source: %+v", created)
	}
	for _, target := range []string{"/api/v1/sources", "/api/v1/sources/" + created.Id.String(), "/api/v1/audit"} {
		if body := a.get(admin, target).Body.String(); strings.Contains(body, "t0ken-value") {
			t.Errorf("%s returns the secret", target)
		}
	}
	a.db.mu.Lock()
	sealed := string(a.db.inv.sources[created.Id].sealed)
	a.db.mu.Unlock()
	if sealed == "" || strings.Contains(sealed, "t0ken-value") {
		t.Error("the secret must be stored encrypted")
	}
}

func TestSourceSynchronisation(t *testing.T) {
	a := newApp(t, "https://drydock.example.com")
	admin, operator, viewer := a.login("alice"), a.login("oscar"), a.login("victor")
	identity := newIdentity(t, a, admin, "prod")
	netbox := fakeNetBox(t, "t0ken", "web-01", "<script>alert(1)</script>")
	created := decode[api.Source](t, a.send(admin, http.MethodPost, "/api/v1/sources", sourceBody(identity, map[string]any{"url": netbox.URL, "secret": "t0ken"})))
	syncURL := "/api/v1/sources/" + created.Id.String() + "/sync"

	if rec := a.send(viewer, http.MethodPost, syncURL, nil); rec.Code != http.StatusForbidden {
		t.Errorf("viewer: status = %d, want 403", rec.Code)
	}
	rec := a.send(operator, http.MethodPost, syncURL, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("sync: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	synced := decode[api.Source](t, rec)
	if synced.LastStatus != "ok" || synced.Summary.Created != 1 || len(synced.Summary.Rejected) != 1 || synced.Summary.Rejected[0].Reason != "invalid_name" {
		t.Errorf("synced source: %+v", synced)
	}

	machines := decode[[]api.Machine](t, a.get(viewer, "/api/v1/machines"))
	if len(machines) != 1 || machines[0].Name != "web-01" || machines[0].Address != "192.0.2.1" || machines[0].Source == nil ||
		machines[0].Username != "drydock" || len(machines[0].SourceTags) != 1 {
		t.Fatalf("machines = %+v", machines)
	}
	change := machineBody(identity, map[string]any{"name": "renamed", "address": "192.0.2.1"})
	if rec := a.send(operator, http.MethodPut, "/api/v1/machines/"+machines[0].Id.String(), change); rec.Code != http.StatusConflict || decode[api.Error](t, rec).Code != "managed_by_source" {
		t.Errorf("renaming a sourced machine: status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// A source that refuses the token is reported, and changes nothing.
	rec = a.send(admin, http.MethodPut, "/api/v1/sources/"+created.Id.String(), sourceBody(identity, map[string]any{"url": netbox.URL, "secret": "wrong"}))
	if rec.Code != http.StatusOK {
		t.Fatalf("update: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	failed := decode[api.Source](t, a.send(operator, http.MethodPost, syncURL, nil))
	if failed.LastStatus != "failed" || failed.LastError != "unauthorized" {
		t.Errorf("failed source: %+v", failed)
	}
	if machines := decode[[]api.Machine](t, a.get(viewer, "/api/v1/machines")); len(machines) != 1 {
		t.Errorf("a failed synchronisation changed the machines: %+v", machines)
	}
}

func TestSourceSecretIsNotSentToANewAddress(t *testing.T) {
	a := newApp(t, "https://drydock.example.com")
	admin := a.login("alice")
	identity := newIdentity(t, a, admin, "prod")
	created := decode[api.Source](t, a.send(admin, http.MethodPost, "/api/v1/sources", sourceBody(identity, map[string]any{"url": "https://netbox.example.com", "secret": "t0ken"})))
	target := "/api/v1/sources/" + created.Id.String()

	rec := a.send(admin, http.MethodPut, target, sourceBody(identity, map[string]any{"url": "https://attacker.example.net"}))
	if rec.Code != http.StatusBadRequest || decode[api.Error](t, rec).Code != "secret_required" {
		t.Errorf("new address, kept secret: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if rec := a.send(admin, http.MethodPut, target, sourceBody(identity, map[string]any{"url": "https://netbox.example.com", "name": "cmdb"})); rec.Code != http.StatusOK {
		t.Errorf("same address, kept secret: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if rec := a.send(admin, http.MethodPut, target, sourceBody(identity, map[string]any{"url": "https://netbox.example.com", "kind": "freeipa"})); rec.Code != http.StatusBadRequest {
		t.Errorf("changing the kind: status = %d, want 400", rec.Code)
	}
}

func TestSourceValidationAndRights(t *testing.T) {
	a := newApp(t, "https://drydock.example.com")
	admin, operator := a.login("alice"), a.login("oscar")
	identity := newIdentity(t, a, admin, "prod")

	if rec := a.send(operator, http.MethodPost, "/api/v1/sources", sourceBody(identity, map[string]any{"url": "https://netbox.example.com", "secret": "x"})); rec.Code != http.StatusForbidden {
		t.Errorf("operator creating a source: status = %d, want 403", rec.Code)
	}
	for name, tt := range map[string]struct {
		overrides map[string]any
		code      string
	}{
		"plain http":     {map[string]any{"url": "http://netbox.example.com", "secret": "x"}, "invalid_config"},
		"no token":       {map[string]any{"url": "https://netbox.example.com"}, "invalid_config"},
		"root account":   {map[string]any{"url": "https://netbox.example.com", "secret": "x", "username": "root"}, "invalid_username"},
		"bad name":       {map[string]any{"url": "https://netbox.example.com", "secret": "x", "name": "<b>"}, "invalid_name"},
		"bad interval":   {map[string]any{"url": "https://netbox.example.com", "secret": "x", "intervalMinutes": 999999}, "invalid_schedule"},
		"bad inventory":  {map[string]any{"kind": "ansible", "inventory": "[web]\n"}, "invalid_inventory"},
		"empty ansible":  {map[string]any{"kind": "ansible"}, "invalid_config"},
		"unknown key id": {map[string]any{"url": "https://netbox.example.com", "secret": "x", "identityId": "7b1f3a52-7f0e-4a3e-9d0e-2f6e3c1f1a11"}, "invalid_reference"},
	} {
		rec := a.send(admin, http.MethodPost, "/api/v1/sources", sourceBody(identity, tt.overrides))
		if rec.Code != http.StatusBadRequest || decode[api.Error](t, rec).Code != tt.code {
			t.Errorf("%s: status = %d, body = %s, want 400 %s", name, rec.Code, rec.Body.String(), tt.code)
		}
	}
}

func TestUploadedAnsibleInventory(t *testing.T) {
	a := newApp(t, "https://drydock.example.com")
	admin := a.login("alice")
	identity := newIdentity(t, a, admin, "prod")
	inventory := "[web]\nweb-01 ansible_host=192.0.2.1 ansible_password=hunter2\nweb-02\n"

	rec := a.send(admin, http.MethodPost, "/api/v1/sources", sourceBody(identity, map[string]any{"name": "ansible", "kind": "ansible", "inventory": inventory}))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	created := decode[api.Source](t, rec)
	if created.UploadedHosts != 2 || created.HasSecret {
		t.Errorf("created source: %+v", created)
	}
	a.db.mu.Lock()
	stored := string(a.db.inv.sources[created.Id].Config)
	a.db.mu.Unlock()
	if strings.Contains(stored, "hunter2") {
		t.Error("a password of the inventory was stored")
	}
	synced := decode[api.Source](t, a.send(admin, http.MethodPost, "/api/v1/sources/"+created.Id.String()+"/sync", nil))
	if synced.Summary.Created != 2 {
		t.Errorf("synced source: %+v", synced)
	}
	// An update that sends no inventory keeps the uploaded one.
	kept := decode[api.Source](t, a.send(admin, http.MethodPut, "/api/v1/sources/"+created.Id.String(), sourceBody(identity, map[string]any{"name": "ansible", "kind": "ansible"})))
	if kept.UploadedHosts != 2 {
		t.Errorf("updated source: %+v", kept)
	}
	if rec := a.send(admin, http.MethodDelete, "/api/v1/sources/"+created.Id.String(), nil); rec.Code != http.StatusNoContent {
		t.Errorf("delete: status = %d", rec.Code)
	}
}
