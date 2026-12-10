package server

import (
	"net/http"
	"strings"
	"testing"

	"drydock/internal/api"
)

const aideRule = "xccdf_org.example_rule_aide_installed"

func TestLocalFixNeedsAReviewByASecondAdministrator(t *testing.T) {
	a := newApp(t, secureURL)
	admin, operator := a.login("alice"), a.login("oscar")
	b := newBaseline(t, a, admin)
	code := "- name: Install AIDE\n  ansible.builtin.package:\n    name: aide\n    state: present"
	body := func(overrides map[string]any) map[string]any {
		request := map[string]any{"baselineId": b.Id, "ruleId": aideRule, "code": code, "note": "Installs the aide package from the distribution."}
		for k, v := range overrides {
			request[k] = v
		}
		return request
	}

	if rec := a.send(operator, http.MethodPost, "/api/v1/local-fixes", body(nil)); rec.Code != http.StatusForbidden {
		t.Errorf("an operator proposed a local fix: %d", rec.Code)
	}
	for name, c := range map[string]struct {
		overrides map[string]any
		status    int
		code      string
	}{
		"not a task list":   {map[string]any{"code": "hosts: all\ntasks: []"}, http.StatusBadRequest, "invalid_fix"},
		"a tab":             {map[string]any{"code": "- name: x\n\tping:"}, http.StatusBadRequest, "invalid_fix"},
		"a control char":    {map[string]any{"code": "- name: x\x1b[2J"}, http.StatusBadRequest, "invalid_fix"},
		"too large":         {map[string]any{"code": "- " + strings.Repeat("a", 70000)}, http.StatusBadRequest, "invalid_fix"},
		"no note":           {map[string]any{"note": "ok"}, http.StatusBadRequest, "justification_required"},
		"unknown rule":      {map[string]any{"ruleId": "xccdf_org.example_rule_none"}, http.StatusBadRequest, "invalid_reference"},
		"rule with a fix":   {map[string]any{"ruleId": rootLoginRule}, http.StatusConflict, "rule_has_fix"},
		"hostile rule name": {map[string]any{"ruleId": "x; reboot"}, http.StatusBadRequest, "invalid_reference"},
	} {
		rec := a.send(admin, http.MethodPost, "/api/v1/local-fixes", body(c.overrides))
		if rec.Code != c.status || !strings.Contains(rec.Body.String(), c.code) {
			t.Errorf("%s: %d %s, want %d %s", name, rec.Code, rec.Body.String(), c.status, c.code)
		}
	}

	rec := a.send(admin, http.MethodPost, "/api/v1/local-fixes", body(map[string]any{"code": "\r\n" + strings.ReplaceAll(code, "\n", "\r\n") + "\n\n"}))
	if rec.Code != http.StatusCreated {
		t.Fatalf("propose: %d %s", rec.Code, rec.Body.String())
	}
	fix := decode[api.LocalFix](t, rec)
	if fix.State != "pending" || fix.Version != 1 || fix.Code != code || fix.RuleTitle != "Install AIDE" || len(fix.Sha256) != 64 {
		t.Fatalf("fix = %+v", fix)
	}
	if rec := a.send(admin, http.MethodPost, "/api/v1/local-fixes", body(nil)); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "fix_pending") {
		t.Errorf("second proposal while one is pending: %d %s", rec.Code, rec.Body.String())
	}
	rulePath := "/api/v1/baselines/" + b.Id.String() + "/rules/" + aideRule + "?profile=" + highProfile
	if rule := decode[api.Rule](t, a.get(operator, rulePath)); rule.Ansible != nil {
		t.Error("a pending local fix is already offered")
	}

	approve := "/api/v1/local-fixes/" + fix.Id.String() + "/approve"
	if rec := a.send(admin, http.MethodPost, approve, nil); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "same_person") {
		t.Errorf("the author approved: %d %s", rec.Code, rec.Body.String())
	}
	if rec := a.send(operator, http.MethodPost, approve, nil); rec.Code != http.StatusForbidden {
		t.Errorf("an operator approved: %d", rec.Code)
	}
	second := a.login("zoe")
	if rec := a.send(second, http.MethodPost, approve, nil); rec.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body.String())
	}
	if rec := a.send(second, http.MethodPost, approve, nil); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "fix_not_pending") {
		t.Errorf("second approval: %d %s", rec.Code, rec.Body.String())
	}
	rule := decode[api.Rule](t, a.get(operator, rulePath))
	if rule.Ansible == nil || *rule.Ansible != code || rule.LocalFix == nil || rule.LocalFix.Version != 1 || rule.LocalFix.ApprovedBy == "" {
		t.Fatalf("rule = %+v", rule)
	}

	list := decode[[]api.LocalFix](t, a.get(operator, "/api/v1/local-fixes?baseline="+b.Id.String()+"&rule="+aideRule))
	if len(list) != 1 || list[0].State != "approved" || list[0].ApprovedBy == nil {
		t.Errorf("list = %+v", list)
	}
	if rec := a.send(admin, http.MethodPost, "/api/v1/local-fixes/"+fix.Id.String()+"/retire", nil); rec.Code != http.StatusOK {
		t.Fatalf("retire: %d %s", rec.Code, rec.Body.String())
	}
	if rule := decode[api.Rule](t, a.get(operator, rulePath)); rule.Ansible != nil {
		t.Error("a retired local fix is still offered")
	}
	for _, action := range []string{"localfix.create", "localfix.approve", "localfix.retire"} {
		if len(a.db.events(action)) != 1 {
			t.Errorf("%s must be audited once", action)
		}
	}
}

func TestPlaybookSaysWhichFixIsLocal(t *testing.T) {
	a := newApp(t, secureURL)
	machine, report := remediable(t, a, "remediation")
	admin, operator := a.login("alice"), a.login("oscar")
	body := map[string]any{"baselineId": report.BaselineId, "ruleId": aideRule, "code": "- name: Install AIDE\n  package: {name: aide}", "note": "Installs the aide package."}
	fix := decode[api.LocalFix](t, a.send(admin, http.MethodPost, "/api/v1/local-fixes", body))
	if rec := a.send(a.login("zoe"), http.MethodPost, "/api/v1/local-fixes/"+fix.Id.String()+"/approve", nil); rec.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body.String())
	}
	// The fake machine fails one rule only: the report is made to fail the AIDE rule too.
	a.db.fail(report.Id, aideRule)
	x := prepare(t, a, operator, latestReport(t, a, operator, machine))
	want := "\n    # Rule: " + aideRule + "\n    # Local fix: version 1, sha256 " + fix.Sha256 + "\n    - name: Install AIDE\n"
	if !strings.Contains(*x.Playbook, want) {
		t.Errorf("the playbook does not name the local fix:\n%s", *x.Playbook)
	}
	var marked int
	for _, r := range *x.Rules {
		if r.Local != nil && *r.Local {
			marked++
			if r.RuleId != aideRule {
				t.Errorf("rule %s is marked local", r.RuleId)
			}
		}
	}
	if marked != 1 || x.Included != 2 {
		t.Errorf("rules = %+v", *x.Rules)
	}
}
