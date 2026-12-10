package server

import (
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"drydock/internal/api"
	"drydock/internal/sshtest"
)

// hypervisor registers a fake host that lets Drydock snapshot some domains.
func hypervisor(t *testing.T, a *app, domains ...string) (api.Machine, *sshtest.Server) {
	t.Helper()
	admin, operator := a.login("alice"), a.login("oscar")
	identity := newIdentity(t, a, admin, "hosts")
	fake := sshtest.Rocky("drydock", identity.PublicKey, "audit")
	fake.Domains = domains
	server, err := sshtest.Start("127.0.0.1:0", fake)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	host, port, _ := net.SplitHostPort(server.Addr())
	portNumber, _ := strconv.Atoi(port)
	rec := a.send(operator, http.MethodPost, "/api/v1/machines", machineBody(identity, map[string]any{"name": "hv-01", "address": host, "port": portNumber}))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create the host: %d %s", rec.Code, rec.Body.String())
	}
	machine := decode[api.Machine](t, rec)
	base := "/api/v1/machines/" + machine.Id.String()
	probed := decode[api.Machine](t, a.send(operator, http.MethodPost, base+"/probe", nil))
	a.send(operator, http.MethodPut, base+"/host-key", map[string]string{"fingerprint": *probed.PresentedHostKey})
	return machine, server
}

func TestSnapshotIsTakenBeforeARemediationIsApplied(t *testing.T) {
	a := newApp(t, secureURL)
	machine, report := remediable(t, a, "remediation")
	host, server := hypervisor(t, a, "vm-web-01")
	admin, operator := a.login("alice"), a.login("oscar")
	link := "/api/v1/machines/" + machine.Id.String() + "/hypervisor"

	if rec := a.send(operator, http.MethodPut, link, map[string]any{"machineId": host.Id, "domain": "vm-web-01"}); rec.Code != http.StatusForbidden {
		t.Errorf("an operator linked a host: %d", rec.Code)
	}
	for name, c := range map[string]struct {
		body map[string]any
		code string
	}{
		"unlisted domain": {map[string]any{"machineId": host.Id, "domain": "win11"}, "snapshot_not_allowed"},
		"hostile domain":  {map[string]any{"machineId": host.Id, "domain": "vm; reboot"}, "invalid_hypervisor"},
		"option as name":  {map[string]any{"machineId": host.Id, "domain": "--all"}, "invalid_hypervisor"},
		"itself":          {map[string]any{"machineId": machine.Id, "domain": "vm-web-01"}, "invalid_hypervisor"},
		"no domain":       {map[string]any{"machineId": host.Id}, "invalid_hypervisor"},
	} {
		rec := a.send(admin, http.MethodPut, link, c.body)
		if rec.Code < 400 || !strings.Contains(rec.Body.String(), c.code) {
			t.Errorf("%s: %d %s, want %s", name, rec.Code, rec.Body.String(), c.code)
		}
	}
	linked := decode[api.Machine](t, a.send(admin, http.MethodPut, link, map[string]any{"machineId": host.Id, "domain": "vm-web-01"}))
	if linked.Hypervisor == nil || linked.Hypervisor.Name != "hv-01" || linked.Hypervisor.Domain != "vm-web-01" {
		t.Fatalf("hypervisor = %+v", linked.Hypervisor)
	}

	x := prepare(t, a, operator, report)
	base, run := "/api/v1/remediations/"+x.Id.String(), map[string]string{"sha256": x.Sha256}
	// A simulation changes nothing: no snapshot.
	a.send(operator, http.MethodPost, base+"/check", run)
	step(t, a)
	if taken := server.Snapshots(); len(taken) != 0 {
		t.Fatalf("a simulation took a snapshot: %v", taken)
	}
	if rec := a.send(a.loginFresh("oscar"), http.MethodPost, base+"/apply", run); rec.Code != http.StatusAccepted {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body.String())
	}
	step(t, a)
	taken := server.Snapshots()
	if len(taken) != 1 || !strings.HasPrefix(taken[0], "vm-web-01 drydock-") {
		t.Fatalf("snapshots = %v", taken)
	}
	got := decode[api.Remediation](t, a.get(operator, base))
	if run := (*got.Runs)[0]; got.Status != "applied" || run.Snapshot == nil || "vm-web-01 "+*run.Snapshot != taken[0] {
		t.Errorf("remediation = %s, run = %+v", got.Status, (*got.Runs)[0])
	}

	if cleared := decode[api.Machine](t, a.send(admin, http.MethodPut, link, map[string]any{})); cleared.Hypervisor != nil {
		t.Errorf("the link was not forgotten: %+v", cleared.Hypervisor)
	}
	if len(a.db.events("machine.hypervisor")) != 2 {
		t.Error("linking and unlinking a host must be audited")
	}
}

func TestNoSnapshotNoChange(t *testing.T) {
	a := newApp(t, secureURL)
	machine, report := remediable(t, a, "remediation")
	host, server := hypervisor(t, a, "vm-web-01")
	admin, operator := a.login("alice"), a.login("oscar")
	a.send(admin, http.MethodPut, "/api/v1/machines/"+machine.Id.String()+"/hypervisor", map[string]any{"machineId": host.Id, "domain": "vm-web-01"})
	x := prepare(t, a, operator, report)
	base, run := "/api/v1/remediations/"+x.Id.String(), map[string]string{"sha256": x.Sha256}

	// The host stops answering between the link and the application.
	server.Close()
	rec := a.send(a.loginFresh("oscar"), http.MethodPost, base+"/apply", run)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body.String())
	}
	step(t, a)
	job := decode[api.Job](t, a.get(operator, "/api/v1/jobs/"+decode[api.Job](t, rec).Id.String()))
	if job.Status != "failed" || job.Error != "snapshot_host_unreachable" || job.Snapshot != nil {
		t.Fatalf("job = %+v", job)
	}
	// The machine was not changed: the rule still fails.
	step(t, a)
	if after := latestReport(t, a, operator, machine); after.Failed != 1 {
		t.Errorf("the machine changed without a snapshot: %+v", after)
	}
}
