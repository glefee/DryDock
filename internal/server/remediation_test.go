package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"drydock/internal/api"
	"drydock/internal/scap"
	"drydock/internal/sshprobe"
)

const rootLoginRule = "xccdf_org.example_rule_sshd_no_root"

// remediable registers a fake machine with a sudo profile, trusts its host
// key and evaluates it: one rule fails, the one about root logins.
func remediable(t *testing.T, a *app, sudo string) (api.Machine, api.Report) {
	t.Helper()
	admin, operator := a.login("alice"), a.login("oscar")
	identity := newIdentity(t, a, admin, "prod-"+sudo)
	var b api.Baseline
	if list := decode[[]api.Baseline](t, a.get(admin, "/api/v1/baselines")); len(list) > 0 {
		b = list[0]
	} else {
		b = newBaseline(t, a, admin)
	}
	machine := register(t, a, operator, identity, sudo)
	base := "/api/v1/machines/" + machine.Id.String()
	// Each machine of a test gets its own name.
	renamed := map[string]any{"name": "srv-" + sudo, "address": machine.Address, "port": machine.Port, "username": machine.Username, "identityId": machine.IdentityId}
	if rec := a.send(operator, http.MethodPut, base, renamed); rec.Code != http.StatusOK {
		t.Fatalf("rename: %d %s", rec.Code, rec.Body.String())
	}
	probed := decode[api.Machine](t, a.send(operator, http.MethodPost, base+"/probe", nil))
	a.send(operator, http.MethodPut, base+"/host-key", map[string]string{"fingerprint": *probed.PresentedHostKey})
	machine = decode[api.Machine](t, a.send(operator, http.MethodPost, base+"/probe", nil))
	if string(machine.SudoProfile) != sudo {
		t.Fatalf("sudo profile = %q, want %q", machine.SudoProfile, sudo)
	}
	a.send(operator, http.MethodPut, base+"/baseline", map[string]any{"baselineId": b.Id, "profileId": highProfile})
	return machine, evaluated(t, a, operator, machine)
}

func evaluated(t *testing.T, a *app, operator *http.Cookie, machine api.Machine) api.Report {
	t.Helper()
	base := "/api/v1/machines/" + machine.Id.String()
	if rec := a.send(operator, http.MethodPost, base+"/evaluations", map[string]any{}); rec.Code != http.StatusAccepted {
		t.Fatalf("evaluate: %d %s", rec.Code, rec.Body.String())
	}
	step(t, a)
	return latestReport(t, a, operator, machine)
}

func latestReport(t *testing.T, a *app, session *http.Cookie, machine api.Machine) api.Report {
	t.Helper()
	history := decode[[]api.Report](t, a.get(session, "/api/v1/machines/"+machine.Id.String()+"/reports"))
	if len(history) == 0 {
		t.Fatal("no report")
	}
	return decode[api.Report](t, a.get(session, "/api/v1/reports/"+history[0].Id.String()))
}

func step(t *testing.T, a *app) {
	t.Helper()
	if worked, err := a.runner.Step(t.Context()); !worked || err != nil {
		t.Fatalf("step: %v, %v", worked, err)
	}
}

func prepare(t *testing.T, a *app, operator *http.Cookie, report api.Report) api.Remediation {
	t.Helper()
	rec := a.send(operator, http.MethodPost, "/api/v1/remediations", map[string]any{"reportId": report.Id})
	if rec.Code != http.StatusCreated {
		t.Fatalf("prepare: %d %s", rec.Code, rec.Body.String())
	}
	return decode[api.Remediation](t, rec)
}

func TestRemediationRunsThePlaybookThatWasShown(t *testing.T) {
	a := newApp(t, secureURL)
	machine, report := remediable(t, a, "remediation")
	operator, viewer := a.login("oscar"), a.login("victor")
	if report.Failed != 1 {
		t.Fatalf("report = %+v", report)
	}

	rule := decode[api.Rule](t, a.get(viewer, "/api/v1/baselines/"+report.BaselineId.String()+"/rules/"+rootLoginRule+"?profile="+highProfile))
	if rule.Ansible == nil || !strings.HasPrefix(*rule.Ansible, "- name: Disable root login") || rule.Bash == nil {
		t.Fatalf("fixes of the rule = %+v", rule)
	}
	minlen := decode[api.Rule](t, a.get(viewer, "/api/v1/baselines/"+report.BaselineId.String()+"/rules/xccdf_org.example_rule_password_minlen?profile="+highProfile))
	if minlen.Ansible == nil || !strings.Contains(*minlen.Ansible, "minlen: !!str 15\n") {
		t.Errorf("the variable is not set as the profile sets it: %+v", minlen.Ansible)
	}

	if rec := a.send(viewer, http.MethodPost, "/api/v1/remediations", map[string]any{"reportId": report.Id}); rec.Code != http.StatusForbidden {
		t.Errorf("a viewer prepared a remediation: %d", rec.Code)
	}
	for _, id := range []string{"xccdf_org.example_rule_aide_installed", "x; reboot"} {
		rec := a.send(operator, http.MethodPost, "/api/v1/remediations", map[string]any{"reportId": report.Id, "ruleIds": []string{id}})
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "rule_not_failed") {
			t.Errorf("rule %q: %d %s", id, rec.Code, rec.Body.String())
		}
	}

	x := prepare(t, a, operator, report)
	sum := sha256.Sum256([]byte(*x.Playbook))
	if x.Status != "draft" || !x.CanRun || x.Included != 1 || x.Sha256 != hex.EncodeToString(sum[:]) || len(*x.Rules) != 1 {
		t.Fatalf("remediation = %+v", x)
	}
	for _, want := range []string{"\n    # Rule: " + rootLoginRule + "\n    - name: Disable root login\n      lineinfile:", "# Profile: " + highProfile, "hosts: all"} {
		if !strings.Contains(*x.Playbook, want) {
			t.Errorf("the playbook lacks %q:\n%s", want, *x.Playbook)
		}
	}
	base := "/api/v1/remediations/" + x.Id.String()
	run := map[string]string{"sha256": x.Sha256}

	if rec := a.send(operator, http.MethodPost, base+"/check", map[string]string{"sha256": strings.Repeat("0", 64)}); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "playbook_changed") {
		t.Errorf("a run for another fingerprint: %d %s", rec.Code, rec.Body.String())
	}
	if rec := a.send(viewer, http.MethodPost, base+"/check", run); rec.Code != http.StatusForbidden {
		t.Errorf("a viewer simulated: %d", rec.Code)
	}
	if rec := a.send(operator, http.MethodPost, base+"/check", run); rec.Code != http.StatusAccepted {
		t.Fatalf("check: %d %s", rec.Code, rec.Body.String())
	}
	if rec := a.send(operator, http.MethodPost, base+"/check", run); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "change_pending") {
		t.Errorf("second run while one is pending: %d %s", rec.Code, rec.Body.String())
	}
	step(t, a)
	x = decode[api.Remediation](t, a.get(viewer, base))
	if runs := *x.Runs; len(runs) != 1 || runs[0].Kind != "check" || runs[0].Status != "succeeded" || !strings.Contains(*runs[0].Output, "PLAY RECAP") || x.Status != "draft" {
		t.Fatalf("after the simulation: %+v", x)
	}
	if after := evaluated(t, a, operator, machine); after.Failed != 1 {
		t.Errorf("a simulation changed the machine: %+v", after)
	}

	// The evaluation above made a newer report: the playbook still applies, it is frozen.
	if rec := a.send(operator, http.MethodPost, base+"/apply", run); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "recent_login_required") {
		t.Fatalf("apply without a recent authentication: %d %s", rec.Code, rec.Body.String())
	}
	if denied := a.db.events("remediation.apply"); len(denied) != 1 || denied[0].Outcome != "denied" {
		t.Errorf("the refusal must be audited: %+v", denied)
	}
	token := decode[api.CreatedToken](t, createToken(t, a, operator, `{"name":"ci","role":"operator","expiresInDays":1}`, nil))
	byToken, err := json.Marshal(run)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, base+"/apply", strings.NewReader(string(byToken)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token.Secret)
	if rec := a.do(req); rec.Code != http.StatusForbidden {
		t.Fatalf("an API token applied a remediation: %d %s", rec.Code, rec.Body.String())
	}
	fresh := a.loginFresh("oscar")
	rec := a.send(fresh, http.MethodPost, base+"/apply", run)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body.String())
	}
	if job := decode[api.Job](t, rec); job.Kind != "apply" || job.RemediationId == nil {
		t.Errorf("job = %+v", job)
	}
	step(t, a)
	// A successful application queues the evaluation that measures it.
	step(t, a)
	if after := latestReport(t, a, viewer, machine); after.Failed != 0 {
		t.Errorf("the rule still fails after the remediation: %+v", after)
	}
	x = decode[api.Remediation](t, a.get(viewer, base))
	if x.Status != "applied" || len(*x.Runs) != 2 {
		t.Errorf("after the application: %+v", x)
	}
	if rec := a.send(fresh, http.MethodPost, base+"/apply", run); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "remediation_closed") {
		t.Errorf("second application: %d %s", rec.Code, rec.Body.String())
	}
	if list := decode[[]api.Remediation](t, a.get(viewer, "/api/v1/remediations?machine="+machine.Id.String())); len(list) != 1 || list[0].Playbook != nil {
		t.Errorf("list = %+v", list)
	}
	for _, action := range []string{"remediation.prepare", "remediation.check", "remediation.check.complete", "remediation.apply.complete"} {
		if len(a.db.events(action)) == 0 {
			t.Errorf("%s must be audited", action)
		}
	}
}

func TestRemediationNeedsTheSudoProfile(t *testing.T) {
	a := newApp(t, secureURL)
	_, report := remediable(t, a, "audit")
	x := prepare(t, a, a.login("oscar"), report)
	if x.CanRun {
		t.Error("a machine without the remediation profile can run")
	}
	rec := a.send(a.loginFresh("oscar"), http.MethodPost, "/api/v1/remediations/"+x.Id.String()+"/apply", map[string]string{"sha256": x.Sha256})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "no_remediation_profile") {
		t.Errorf("apply: %d %s", rec.Code, rec.Body.String())
	}
}

func TestRemediationBySecondPerson(t *testing.T) {
	a := newApp(t, secureURL, func(o *Options) { o.SecondPerson = true })
	_, report := remediable(t, a, "remediation")
	x := prepare(t, a, a.login("oscar"), report)
	base, run := "/api/v1/remediations/"+x.Id.String(), map[string]string{"sha256": x.Sha256}
	if rec := a.send(a.loginFresh("oscar"), http.MethodPost, base+"/apply", run); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "second_person_required") {
		t.Errorf("the author applied: %d %s", rec.Code, rec.Body.String())
	}
	if rec := a.send(a.loginFresh("oscar"), http.MethodPost, base+"/check", run); rec.Code != http.StatusAccepted {
		t.Errorf("the author may simulate: %d %s", rec.Code, rec.Body.String())
	}
	step(t, a)
	if rec := a.send(a.loginFresh("alice"), http.MethodPost, base+"/apply", run); rec.Code != http.StatusAccepted {
		t.Errorf("someone else applied: %d %s", rec.Code, rec.Body.String())
	}
}

func TestRemediationLeavesWaivedRulesAndOldReports(t *testing.T) {
	a := newApp(t, secureURL)
	machine, old := remediable(t, a, "remediation")
	admin, operator := a.login("alice"), a.login("oscar")
	report := evaluated(t, a, operator, machine)
	if rec := a.send(operator, http.MethodPost, "/api/v1/remediations", map[string]any{"reportId": old.Id}); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "report_outdated") {
		t.Errorf("remediation from an old report: %d %s", rec.Code, rec.Body.String())
	}

	waiver := decode[api.Waiver](t, a.send(operator, http.MethodPost, "/api/v1/waivers", map[string]any{
		"baselineId": report.BaselineId, "ruleId": rootLoginRule, "machineId": machine.Id,
		"justification": "Bastion host: root login is needed until March.", "expiresAt": time.Now().Add(24 * time.Hour),
	}))
	if rec := a.send(admin, http.MethodPost, "/api/v1/waivers/"+waiver.Id.String()+"/approve", nil); rec.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body.String())
	}
	rec := a.send(operator, http.MethodPost, "/api/v1/remediations", map[string]any{"reportId": report.Id})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "nothing_to_remediate") {
		t.Errorf("remediation of a waived rule: %d %s", rec.Code, rec.Body.String())
	}
}

func TestRemediationDistrustsWhatTheMachinePrints(t *testing.T) {
	a := newApp(t, secureURL)
	_, report := remediable(t, a, "remediation")
	operator := a.login("oscar")
	x := prepare(t, a, operator, report)
	base, run := "/api/v1/remediations/"+x.Id.String(), map[string]string{"sha256": x.Sha256}

	for name, c := range map[string]struct {
		out    string
		err    error
		code   string
		output string
	}{
		"failed task":      {out: "fatal: \x1b[31mFAILED\x1b[0m\x00\ndrydock-remediate: status 2\n", code: "playbook_failed", output: "fatal: [31mFAILED[0m"},
		"missing module":   {out: "ERROR! couldn't resolve module/action 'community.general.ini_file'.\ndrydock-remediate: status 4\n", code: "module_missing", output: "ERROR! couldn't resolve module/action 'community.general.ini_file'."},
		"no status line":   {out: "anything", code: "invalid_output", output: "anything"},
		"forged status":    {out: "drydock-remediate: status 0\nfatal\ndrydock-remediate: status 2\n", code: "playbook_failed", output: "drydock-remediate: status 0\nfatal"},
		"ansible missing":  {err: &sshprobe.ExecError{Status: sshprobe.StatusOK, ExitCode: 69}, code: "ansible_missing"},
		"refused playbook": {err: &sshprobe.ExecError{Status: sshprobe.StatusOK, ExitCode: 65}, code: "playbook_refused"},
		"too much output":  {err: sshprobe.ErrOutputTooLarge, code: "output_too_large"},
	} {
		var sent string
		a.runner.exec = func(_ context.Context, _ sshprobe.Target, command string, stdin io.Reader, _ int64) ([]byte, error) {
			sent = command
			_, _ = io.Copy(io.Discard, stdin)
			return []byte(c.out), c.err
		}
		rec := a.send(operator, http.MethodPost, base+"/check", run)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("%s: check: %d %s", name, rec.Code, rec.Body.String())
		}
		step(t, a)
		job := decode[api.Job](t, a.get(operator, "/api/v1/jobs/"+decode[api.Job](t, rec).Id.String()))
		if job.Status != "failed" || job.Error != c.code || *job.Output != c.output {
			t.Errorf("%s: job = %s %q %q", name, job.Status, job.Error, *job.Output)
		}
		if want := "sudo -n /usr/libexec/drydock/remediate check " + x.Sha256; sent != want {
			t.Errorf("%s: command = %q, want %q", name, sent, want)
		}
	}
}

func TestPlaybookKeepsTheFixesAsWritten(t *testing.T) {
	fix := "- name: one\n  copy:\n    content: |\n      line\n\n      other\n    dest: /etc/x\n\n- name: two\n  command: 'true'\n"
	got := buildPlaybook([]byte{0xab}, "p", []ruleFix{{RuleID: "r1", Code: fix}, {RuleID: "r2", Code: "- name: three\n  ping:"}})
	want := "---\n# Remediation assembled by Drydock from the Ansible fixes of the baseline.\n# Baseline: sha256 ab\n# Profile: p\n" +
		"- name: Drydock remediation\n  hosts: all\n  gather_facts: true\n  tasks:\n" +
		"\n    # Rule: r1\n    - name: one\n      copy:\n        content: |\n          line\n\n          other\n        dest: /etc/x\n\n    - name: two\n      command: 'true'\n" +
		"\n    # Rule: r2\n    - name: three\n      ping:\n"
	if got != want {
		t.Errorf("playbook =\n%s\nwant\n%s", got, want)
	}
	uses := "    - name: a\n      community.general.ini_file:\n        path: /x\n    - ansible.posix.sysctl:\n        name: a.b.c\n    - ansible.builtin.copy:\n        dest: /etc/a.b.c: d\n"
	if got := collectionsOf(uses); len(got) != 2 || got[0] != "ansible.posix" || got[1] != "community.general" {
		t.Errorf("collections = %v", got)
	}
	if !scap.ValidID("r1") {
		t.Fatal("test identifiers must be valid")
	}
}

func TestGroupRemediationPreparesOnePlaybookPerMachine(t *testing.T) {
	a := newApp(t, secureURL)
	first, report := remediable(t, a, "remediation")
	second, _ := remediable(t, a, "audit")
	admin, operator, viewer := a.login("alice"), a.login("oscar"), a.login("victor")
	never := decode[api.Machine](t, a.send(operator, http.MethodPost, "/api/v1/machines", machineBody(newIdentity(t, a, admin, "idle"), nil)))
	first.Name, second.Name = "srv-remediation", "srv-audit"
	group := decode[api.Group](t, a.send(operator, http.MethodPost, "/api/v1/groups", map[string]string{"name": "web"}))
	for _, m := range []api.Machine{first, second, never} {
		body := map[string]any{"name": m.Name, "address": m.Address, "port": m.Port, "username": m.Username, "identityId": m.IdentityId, "groupIds": []string{group.Id.String()}}
		if rec := a.send(operator, http.MethodPut, "/api/v1/machines/"+m.Id.String(), body); rec.Code != http.StatusOK {
			t.Fatalf("add %s to the group: %d %s", m.Name, rec.Code, rec.Body.String())
		}
	}
	target := "/api/v1/groups/" + group.Id.String() + "/remediations"

	if rec := a.send(viewer, http.MethodPost, target, map[string]any{}); rec.Code != http.StatusForbidden {
		t.Errorf("a viewer prepared for a group: %d", rec.Code)
	}
	if rec := a.send(operator, http.MethodPost, "/api/v1/groups/"+first.Id.String()+"/remediations", map[string]any{}); rec.Code != http.StatusNotFound {
		t.Errorf("unknown group: %d", rec.Code)
	}
	rec := a.send(operator, http.MethodPost, target, map[string]any{"ruleIds": []string{"xccdf_org.example_rule_aide_installed"}})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "nothing_to_remediate") {
		t.Errorf("a rule that fails nowhere: %d %s", rec.Code, rec.Body.String())
	}

	rec = a.send(operator, http.MethodPost, target, map[string]any{"ruleIds": []string{rootLoginRule}})
	if rec.Code != http.StatusCreated {
		t.Fatalf("prepare for the group: %d %s", rec.Code, rec.Body.String())
	}
	batch := decode[api.RemediationBatch](t, rec)
	if len(batch.Remediations) != 2 || len(batch.Skipped) != 1 || batch.Skipped[0].Machine.Id != never.Id || batch.Skipped[0].Reason != "no_report" {
		t.Fatalf("batch = %+v", batch)
	}
	// Same baseline, same profile, same rule: the machines get the same playbook.
	if batch.Remediations[0].Sha256 != batch.Remediations[1].Sha256 || batch.Remediations[0].BatchId == nil || *batch.Remediations[0].BatchId != batch.BatchId {
		t.Errorf("remediations = %+v", batch.Remediations)
	}
	listed := decode[[]api.Remediation](t, a.get(viewer, "/api/v1/remediations?batch="+batch.BatchId.String()))
	if len(listed) != 2 {
		t.Errorf("remediations of the batch = %+v", listed)
	}
	if other := decode[[]api.Remediation](t, a.get(viewer, "/api/v1/remediations?batch="+report.Id.String())); len(other) != 0 {
		t.Errorf("remediations of another batch = %+v", other)
	}
	// Each remediation keeps its own safeguards: one machine cannot run it.
	runnable := 0
	for _, x := range batch.Remediations {
		if x.CanRun {
			runnable++
		}
	}
	if runnable != 1 || len(a.db.events("remediation.prepare")) != 2 {
		t.Errorf("runnable = %d, prepared = %d", runnable, len(a.db.events("remediation.prepare")))
	}
}
