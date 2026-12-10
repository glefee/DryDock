package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"drydock/internal/api"
	"drydock/internal/store"
)

func TestBuildUpdate(t *testing.T) {
	packages := []store.UpdatePackage{
		{Package: "openssl-libs", Installed: "1:3.2.2-6.el9_5", Fixed: "1:3.2.2-6.el9_5.1", CVEs: []string{"CVE-2026-0002"}},
		{Package: "nginx", Installed: "1:1.20.1-14.el9_2.1", Fixed: "1:1.20.1-22.el9_6", CVEs: []string{"CVE-2026-0001"}},
	}
	rpm, ok := buildUpdate("rpm", packages)
	if !ok || !strings.Contains(rpm, "ansible.builtin.dnf:\n        name: [\"openssl-libs\",\"nginx\"]\n        state: latest\n        update_only: true\n") ||
		!strings.Contains(rpm, "# nginx 1:1.20.1-14.el9_2.1 -> 1:1.20.1-22.el9_6: CVE-2026-0001\n") {
		t.Errorf("rpm playbook =\n%s", rpm)
	}
	deb, ok := buildUpdate("deb", packages[:1])
	if !ok || !strings.Contains(deb, "ansible.builtin.apt:\n        name: [\"openssl-libs\"]\n        state: latest\n        only_upgrade: true\n") {
		t.Errorf("deb playbook =\n%s", deb)
	}
	if _, ok := buildUpdate("apk", packages); ok {
		t.Error("an apk machine got a playbook")
	}
	for _, name := range []string{"bash; reboot", "{{ lookup('pipe', 'id') }}", "-y", "a\nb", ""} {
		if _, ok := buildUpdate("rpm", []store.UpdatePackage{{Package: name}}); ok {
			t.Errorf("a hostile package name %q entered a playbook", name)
		}
	}
}

func TestUpdateRunsLikeARemediationAndCollectsAfterwards(t *testing.T) {
	a := newApp(t, secureURL)
	machine, _ := remediable(t, a, "remediation")
	admin, operator, viewer := a.login("alice"), a.login("oscar"), a.login("victor")
	other := decode[api.Machine](t, a.send(operator, http.MethodPost, "/api/v1/machines", machineBody(newIdentity(t, a, admin, "other"), nil)))
	a.db.vulns.pending = map[uuid.UUID]fakePending{
		machine.Id: {manager: "rpm", packages: []store.UpdatePackage{
			{Package: "nginx", Installed: "1:1.20.1-14.el9_2.1", Fixed: "1:1.20.1-22.el9_6", CVEs: []string{"CVE-2026-0001"}},
			{Package: "bash", Installed: "5.1.8-9.el9", Fixed: "5.1.8-12.el9", CVEs: []string{"CVE-2026-0003"}},
		}},
		other.Id: {manager: "apk", packages: []store.UpdatePackage{{Package: "musl", Installed: "1.2.4-r0", Fixed: "1.2.5-r0", CVEs: []string{"CVE-2026-0001"}}}},
	}
	base := "/api/v1/machines/" + machine.Id.String() + "/updates"

	if rec := a.send(viewer, http.MethodPost, base, map[string]any{}); rec.Code != http.StatusForbidden {
		t.Errorf("a viewer prepared an update: %d", rec.Code)
	}
	if rec := a.send(operator, http.MethodPost, base, map[string]any{"vulnerabilities": []string{"x; reboot"}}); rec.Code != http.StatusBadRequest {
		t.Errorf("a hostile identifier: %d", rec.Code)
	}
	if rec := a.send(operator, http.MethodPost, base, map[string]any{"vulnerabilities": []string{"CVE-2099-0001"}}); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "nothing_to_update") {
		t.Errorf("an update with nothing to do: %d %s", rec.Code, rec.Body.String())
	}
	rec := a.send(operator, http.MethodPost, base, map[string]any{"vulnerabilities": []string{"CVE-2026-0001"}})
	if rec.Code != http.StatusCreated {
		t.Fatalf("prepare: %d %s", rec.Code, rec.Body.String())
	}
	x := decode[api.Remediation](t, rec)
	if x.Kind != "update" || x.ReportId != nil || x.Included != 1 || len(*x.Packages) != 1 || (*x.Packages)[0].Package != "nginx" || !strings.Contains(*x.Playbook, `name: ["nginx"]`) {
		t.Fatalf("update = %+v", x)
	}
	run := map[string]string{"sha256": x.Sha256}
	if rec := a.send(operator, http.MethodPost, "/api/v1/remediations/"+x.Id.String()+"/check", run); rec.Code != http.StatusAccepted {
		t.Fatalf("check: %d %s", rec.Code, rec.Body.String())
	}
	step(t, a)
	before := len(a.db.events("software.collect"))
	if rec := a.send(a.loginFresh("oscar"), http.MethodPost, "/api/v1/remediations/"+x.Id.String()+"/apply", run); rec.Code != http.StatusAccepted {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body.String())
	}
	step(t, a)
	// No evaluation follows an update: the software is collected again.
	if worked, _ := a.runner.Step(t.Context()); worked {
		t.Error("an evaluation was queued after an update")
	}
	if len(a.db.events("software.collect")) != before+1 {
		t.Error("the software was not collected after the update")
	}
	if got := decode[api.Remediation](t, a.get(viewer, "/api/v1/remediations/"+x.Id.String())); got.Status != "applied" {
		t.Errorf("status = %s", got.Status)
	}

	// Every machine a vulnerability affects; the one Drydock cannot update is listed.
	batch := decode[api.RemediationBatch](t, a.send(operator, http.MethodPost, "/api/v1/vulnerabilities/CVE-2026-0001/updates", nil))
	if len(batch.Remediations) != 1 || len(batch.Skipped) != 1 || batch.Skipped[0].Reason != "unsupported" || batch.Skipped[0].Machine.Id != other.Id {
		t.Errorf("batch = %+v", batch)
	}
	if len(a.db.events("update.prepare")) != 2 {
		t.Error("each update prepared must be audited")
	}
}
