package server

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"drydock/internal/api"
)

func TestWaiverRules(t *testing.T) {
	a := newApp(t, secureURL)
	admin, operator, viewer := a.login("alice"), a.login("oscar"), a.login("victor")
	identity := newIdentity(t, a, admin, "prod")
	b := newBaseline(t, a, admin)
	machine := decode[api.Machine](t, a.send(operator, http.MethodPost, "/api/v1/machines", machineBody(identity, nil)))
	body := func(overrides map[string]any) map[string]any {
		request := map[string]any{
			"baselineId": b.Id, "ruleId": "xccdf_org.example_rule_sshd_no_root", "machineId": machine.Id,
			"justification": "Bastion host: root login is needed until March.", "expiresAt": time.Now().Add(30 * 24 * time.Hour),
		}
		for k, v := range overrides {
			if v == nil {
				delete(request, k)
			} else {
				request[k] = v
			}
		}
		return request
	}

	for name, c := range map[string]struct {
		overrides map[string]any
		code      string
	}{
		"no justification":    {map[string]any{"justification": nil}, "justification_required"},
		"blank justification": {map[string]any{"justification": "            "}, "justification_required"},
		"short justification": {map[string]any{"justification": "legacy"}, "justification_required"},
		"no expiry":           {map[string]any{"expiresAt": nil}, "invalid_expiry"},
		"expiry in the past":  {map[string]any{"expiresAt": time.Now().Add(-time.Hour)}, "invalid_expiry"},
		"expiry too far":      {map[string]any{"expiresAt": time.Now().Add(400 * 24 * time.Hour)}, "invalid_expiry"},
		"no target":           {map[string]any{"machineId": nil}, "invalid_reference"},
		"two targets":         {map[string]any{"groupId": machine.Id}, "invalid_reference"},
		"unknown rule":        {map[string]any{"ruleId": "xccdf_org.example_rule_none"}, "invalid_reference"},
		"hostile rule":        {map[string]any{"ruleId": "x' OR 1=1"}, "invalid_reference"},
	} {
		rec := a.send(operator, http.MethodPost, "/api/v1/waivers", body(c.overrides))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), c.code) {
			t.Errorf("%s: status = %d, body = %s, want %s", name, rec.Code, rec.Body.String(), c.code)
		}
	}
	if rec := a.send(viewer, http.MethodPost, "/api/v1/waivers", body(nil)); rec.Code != http.StatusForbidden {
		t.Errorf("a viewer asked for a waiver: %d", rec.Code)
	}

	rec := a.send(operator, http.MethodPost, "/api/v1/waivers", body(nil))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	w := decode[api.Waiver](t, rec)
	if w.State != "pending" || w.Target != machine.Name || w.RuleTitle != "Disable SSH root login" || w.RequestedBy == "" || w.ApprovedBy != nil {
		t.Errorf("waiver = %+v", w)
	}
	path := "/api/v1/waivers/" + w.Id.String()

	if rec := a.send(operator, http.MethodPost, path+"/approve", nil); rec.Code != http.StatusForbidden {
		t.Errorf("an operator approved a waiver: %d", rec.Code)
	}
	approved := a.send(admin, http.MethodPost, path+"/approve", nil)
	if approved.Code != http.StatusOK || decode[api.Waiver](t, approved).State != "active" {
		t.Fatalf("approve: %d %s", approved.Code, approved.Body.String())
	}
	if rec := a.send(admin, http.MethodPost, path+"/approve", nil); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "waiver_not_pending") {
		t.Errorf("approve twice: %d %s", rec.Code, rec.Body.String())
	}

	// An administrator does not approve what they asked for themselves.
	own := decode[api.Waiver](t, a.send(admin, http.MethodPost, "/api/v1/waivers", body(nil)))
	if rec := a.send(admin, http.MethodPost, "/api/v1/waivers/"+own.Id.String()+"/approve", nil); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "same_person") {
		t.Errorf("self-approval: %d %s", rec.Code, rec.Body.String())
	}
	// The author withdraws a request; another operator does not.
	if rec := a.send(operator, http.MethodPost, "/api/v1/waivers/"+own.Id.String()+"/revoke", nil); rec.Code != http.StatusForbidden {
		t.Errorf("an operator ended the waiver of someone else: %d", rec.Code)
	}
	if rec := a.send(operator, http.MethodPost, path+"/revoke", nil); rec.Code != http.StatusOK || decode[api.Waiver](t, rec).State != "revoked" {
		t.Errorf("the author could not end their waiver: %d %s", rec.Code, rec.Body.String())
	}
	if rec := a.send(admin, http.MethodPost, path+"/revoke", nil); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "waiver_ended") {
		t.Errorf("revoke twice: %d %s", rec.Code, rec.Body.String())
	}

	if list := decode[[]api.Waiver](t, a.get(viewer, "/api/v1/waivers?machine="+machine.Id.String())); len(list) != 2 {
		t.Errorf("waivers = %+v", list)
	}
	for _, action := range []string{"waiver.request", "waiver.approve", "waiver.revoke"} {
		if len(a.db.events(action)) == 0 {
			t.Errorf("%s is not audited", action)
		}
	}
}
