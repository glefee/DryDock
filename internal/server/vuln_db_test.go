package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"drydock/internal/software"
	"drydock/internal/sshtest"
	"drydock/internal/store"
	"drydock/internal/storetest"
	"drydock/internal/vulnfeed"
	"drydock/internal/vulnfeed/feedtest"
)

var vulnEvent = store.AuditEvent{Actor: "test", Action: "test", Outcome: store.OutcomeSuccess}

// vulnMachine registers a machine that carries the software of the fake Rocky machine.
func vulnMachine(t *testing.T, db *store.Store, identity store.SSHIdentity, name string) store.Machine {
	t.Helper()
	ctx := t.Context()
	m, err := db.CreateMachine(ctx, store.MachineInput{Name: name, Address: "10.0.0." + name[len(name)-1:], Port: 22, Username: "drydock", IdentityID: identity.ID}, vulnEvent)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := software.Parse(strings.NewReader(sshtest.RockySoftware))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ReplaceSoftware(ctx, m.ID, inv, software.Stacks(inv), vulnEvent); err != nil {
		t.Fatal(err)
	}
	return m
}

func feedsFor(t *testing.T, db *store.Store, handler http.Handler) *Feeds {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return NewFeeds(db, FeedURLs{OSV: server.URL, KEV: server.URL + "/kev.json", EPSS: server.URL + "/epss.csv.gz", EOL: server.URL + "/eol", CVE: server.URL + "/api/cve"}, server.Client())
}

func TestVulnerabilitiesAreMatchedRankedAndAccepted(t *testing.T) {
	db := storetest.Open(t)
	ctx := t.Context()
	identity, err := db.CreateSSHIdentity(ctx, store.SSHIdentity{Name: "prod", PublicKey: "ssh-ed25519 AAAA test", Fingerprint: "SHA256:test"}, []byte("sealed"), vulnEvent)
	if err != nil {
		t.Fatal(err)
	}
	first, second := vulnMachine(t, db, identity, "srv-01"), vulnMachine(t, db, identity, "srv-02")
	feeds := feedsFor(t, db, feedtest.Handler())

	if list, err := db.ListVulnerabilities(ctx, store.VulnFilter{}, 100); err != nil || len(list) != 0 {
		t.Fatalf("vulnerabilities before any feed = %+v, %v", list, err)
	}
	if feeds.Covers(ctx, "rocky", "9.8") {
		t.Error("a release is covered before its feed was read")
	}
	if err := feeds.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if !feeds.Covers(ctx, "rocky", "9.8") || !feeds.Covers(ctx, "alpine", "3.20.3") || feeds.Covers(ctx, "debian", "12") || !feeds.Covers(ctx, "rhel", "9.4") {
		t.Error("coverage after the synchronisation is wrong")
	}
	status, err := db.Feeds(ctx)
	if err != nil || len(status) != 6 {
		t.Fatalf("feeds = %+v, %v", status, err)
	}
	for _, f := range status {
		if f.Error != "" || f.FetchedAt == nil || f.Entries == 0 {
			t.Errorf("feed %s = %+v", f.Name, f)
		}
	}

	list, err := db.ListVulnerabilities(ctx, store.VulnFilter{}, 100)
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, len(list))
	for _, v := range list {
		ids = append(ids, v.ID)
	}
	// nginx: known exploited, first. Then the image's openssl (EPSS 0.31), then bash's two CVEs.
	// openssl-libs 3.2.2-6.el9_5.1 already holds the backported fix: CVE-2025-0002 is absent.
	// musl 1.2.5-r0 is the fixed version: CVE-2025-0006 is absent.
	if got, want := strings.Join(ids, " "), "CVE-2026-0001 CVE-2026-0004 CVE-2026-0003 CVE-2026-0005"; got != want {
		t.Fatalf("vulnerabilities = %s, want %s", got, want)
	}
	nginx := list[0]
	if !nginx.Exploited || !nginx.Ransomware || nginx.Severity != "critical" || nginx.Score != 9.8 || nginx.Machines != 2 || nginx.Accepted != 0 ||
		nginx.EPSS == nil || *nginx.EPSS < 0.94 || !nginx.Fixable || len(nginx.Packages) != 1 || nginx.Packages[0] != "nginx" {
		t.Errorf("nginx vulnerability = %+v", nginx)
	}
	if list[3].EPSS != nil || list[3].Severity != "low" {
		t.Errorf("a CVE EPSS does not know = %+v", list[3])
	}

	detail, err := db.Vulnerability(ctx, "CVE-2026-0004")
	if err != nil || len(detail.Affected) != 2 || detail.Affected[0].Package != "libcrypto3" || detail.Affected[0].Installed != "3.3.2-r0" ||
		detail.Affected[0].Fixed != "3.3.3-r0" || detail.Affected[0].Image != "docker.io/grafana/grafana:11.3.0" || len(detail.Advisories) != 1 || detail.Severity != "high" {
		t.Fatalf("image vulnerability = %+v, %v", detail, err)
	}
	if detail, err = db.Vulnerability(ctx, "CVE-2026-0001"); err != nil || detail.ExploitedName != "nginx Remote Code Execution Vulnerability" || detail.ExploitedSince == nil ||
		detail.Advisories[0].URL != "https://errata.rockylinux.org/RLSA-2026:0101" || detail.Affected[0].Fixed != "1:1.20.1-22.el9_6" {
		t.Errorf("nginx detail = %+v, %v", detail, err)
	}
	if _, err := db.Vulnerability(ctx, "CVE-2025-0002"); err == nil {
		t.Error("a CVE fixed by a backport is reported")
	}

	// The CVE List describes what it knows; a hostile reference is dropped.
	if nginx.Title != "nginx: heap overflow in the HTTP/2 module" || !strings.HasPrefix(nginx.Summary, "A fictional heap-based") || list[3].Title != "" {
		t.Errorf("titles = %q %q, %q", nginx.Title, nginx.Summary, list[3].Title)
	}
	record, err := db.CVERecord(ctx, "CVE-2026-0001")
	if err != nil || record.State != "PUBLISHED" || record.Assigner != "drydock-test" || len(record.Weaknesses) != 2 || record.Weaknesses[1].ID != "CWE-787" ||
		len(record.References) != 2 || record.Published == nil {
		t.Errorf("record = %+v, %v", record, err)
	}
	if missing, err := db.CVERecord(ctx, "CVE-2026-0005"); err != nil || missing.State != "MISSING" {
		t.Errorf("a CVE unknown to the list = %+v, %v", missing, err)
	}
	if again, err := db.CVEsToDescribe(ctx, time.Hour, 10); err != nil || len(again) != 0 {
		t.Errorf("fresh records are read again: %v, %v", again, err)
	}

	// Stacks: the system, nginx, the image.
	stacks, err := db.VulnStacks(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]store.VulnStack{}
	for _, st := range stacks {
		keys[st.Key] = st
	}
	if app := keys["app:nginx"]; len(stacks) != 3 || app.Total != 1 || app.Exploited != 1 || app.Machines != 2 || app.BySeverity["critical"] != 1 ||
		keys["image:docker.io/grafana/grafana:11.3.0"].Total != 1 || keys["os:rocky 9.8"].Total != 2 {
		t.Errorf("stacks = %+v", stacks)
	}
	if got, err := db.ListVulnerabilities(ctx, store.VulnFilter{Stack: "os:rocky 9.8"}, 100); err != nil || len(got) != 2 || got[0].ID != "CVE-2026-0003" {
		t.Errorf("by stack = %+v, %v", got, err)
	}

	// Filters.
	for name, c := range map[string]struct {
		filter store.VulnFilter
		want   int
	}{
		"exploited":   {store.VulnFilter{Exploited: true}, 1},
		"severity":    {store.VulnFilter{Severity: "low"}, 2},
		"by package":  {store.VulnFilter{Query: "bash"}, 2},
		"by cve":      {store.VulnFilter{Query: "cve-2026-0004"}, 1},
		"one machine": {store.VulnFilter{MachineID: &first.ID}, 4},
		"no group":    {store.VulnFilter{GroupID: &first.ID}, 0},
	} {
		if got, err := db.ListVulnerabilities(ctx, c.filter, 100); err != nil || len(got) != c.want {
			t.Errorf("%s: %d vulnerabilities, %v, want %d", name, len(got), err, c.want)
		}
	}

	// An accepted risk leaves the count and stays visible; it takes two persons.
	author, approver := uuid.New(), uuid.New()
	risk, err := db.CreateRiskAcceptance(ctx, store.RiskInput{
		CVE: "CVE-2026-0001", MachineID: &second.ID, Justification: "Not exposed: behind the bastion.", ExpiresAt: time.Now().Add(24 * time.Hour),
		RequestedBy: author, RequestedLabel: "oscar",
	}, vulnEvent)
	if err != nil || risk.State != store.RiskPending || risk.Target != "srv-02" {
		t.Fatalf("risk = %+v, %v", risk, err)
	}
	if got, _ := db.ListVulnerabilities(ctx, store.VulnFilter{Exploited: true}, 10); got[0].Machines != 2 {
		t.Errorf("a pending acceptance already counts: %+v", got[0])
	}
	if _, err := db.ApproveRiskAcceptance(ctx, risk.ID, author, "oscar", vulnEvent); err == nil {
		t.Error("a risk acceptance was approved by its author")
	}
	if _, err := db.ApproveRiskAcceptance(ctx, risk.ID, approver, "alice", vulnEvent); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.ListVulnerabilities(ctx, store.VulnFilter{Exploited: true}, 10); got[0].Machines != 1 || got[0].Accepted != 1 {
		t.Errorf("after the acceptance: %+v", got[0])
	}
	if detail, _ := db.Vulnerability(ctx, "CVE-2026-0001"); detail.Machines != 1 || detail.Accepted != 1 || !detail.Affected[1].Accepted || detail.Affected[1].MachineName != "srv-02" {
		t.Errorf("detail after the acceptance = %+v", detail.Affected)
	}
	if _, err := db.RevokeRiskAcceptance(ctx, risk.ID, "alice", vulnEvent); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.ListVulnerabilities(ctx, store.VulnFilter{Exploited: true}, 10); got[0].Machines != 2 {
		t.Errorf("after the acceptance ended: %+v", got[0])
	}

	// An update on the machine makes the finding go at the next collection.
	inv, _ := software.Parse(strings.NewReader(strings.Replace(sshtest.RockySoftware, "nginx\t1\t1.20.1\t14.el9_2.1", "nginx\t1\t1.20.1\t22.el9_6", 1)))
	if err := db.ReplaceSoftware(ctx, first.ID, inv, software.Stacks(inv), vulnEvent); err != nil {
		t.Fatal(err)
	}
	if err := Match(ctx, db, first.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.ListVulnerabilities(ctx, store.VulnFilter{Exploited: true}, 10); got[0].Machines != 1 {
		t.Errorf("after the update of one machine: %+v", got[0])
	}
	if got, _ := db.ListVulnerabilities(ctx, store.VulnFilter{MachineID: &first.ID}, 10); len(got) != 3 {
		t.Errorf("vulnerabilities of the updated machine = %d, want 3", len(got))
	}
}

func TestFeedFailureKeepsWhatWasKnown(t *testing.T) {
	db := storetest.Open(t)
	ctx := t.Context()
	identity, err := db.CreateSSHIdentity(ctx, store.SSHIdentity{Name: "prod", PublicKey: "ssh-ed25519 AAAA test", Fingerprint: "SHA256:test"}, []byte("sealed"), vulnEvent)
	if err != nil {
		t.Fatal(err)
	}
	vulnMachine(t, db, identity, "srv-01")
	if err := feedsFor(t, db, feedtest.Handler()).Sync(ctx); err != nil {
		t.Fatal(err)
	}

	broken := http.NewServeMux()
	broken.HandleFunc("GET /Alpine/all.zip", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>maintenance</html>")) })
	broken.HandleFunc("GET /kev.json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"vulnerabilities": []}`)) })
	if err := feedsFor(t, db, broken).Sync(ctx); err != nil {
		t.Fatal(err)
	}
	status, _ := db.Feeds(ctx)
	codes := map[string]string{}
	for _, f := range status {
		codes[f.Name] = f.Error
		if f.FetchedAt == nil || f.Entries == 0 {
			t.Errorf("feed %s lost what it had: %+v", f.Name, f)
		}
	}
	if codes["Alpine"] != "invalid" || codes["Rocky Linux"] != "http_404" || codes["kev"] != "invalid" || codes["epss"] != "http_404" || codes["endoflife"] != "http_404" {
		t.Errorf("error codes = %v", codes)
	}
	// The findings rest on what was read before.
	if list, err := db.ListVulnerabilities(ctx, store.VulnFilter{}, 100); err != nil || len(list) != 4 || !list[0].Exploited {
		t.Errorf("vulnerabilities after a failed synchronisation = %+v, %v", list, err)
	}
}

func TestLifecycleTellsSupportRebootAndRestarts(t *testing.T) {
	db := storetest.Open(t)
	ctx := t.Context()
	identity, err := db.CreateSSHIdentity(ctx, store.SSHIdentity{Name: "prod", PublicKey: "ssh-ed25519 AAAA test", Fingerprint: "SHA256:test"}, []byte("sealed"), vulnEvent)
	if err != nil {
		t.Fatal(err)
	}
	m := vulnMachine(t, db, identity, "srv-01")
	if err := feedsFor(t, db, feedtest.Handler()).Sync(ctx); err != nil {
		t.Fatal(err)
	}
	list, err := db.Lifecycles(ctx, &m.ID)
	if err != nil || len(list) != 1 {
		t.Fatalf("lifecycles = %+v, %v", list, err)
	}
	l := list[0]
	if l.Support == nil || !l.Support.Known || l.Support.Cycle != "9" || l.Support.EOL.Format("2006-01-02") != "2032-05-31" || l.Support.Latest != "9.9" {
		t.Errorf("support = %+v", l.Support)
	}
	// The fake machine runs an older kernel than the newest it has installed.
	if l.RunningKernel != "5.14.0-427.13.1.el9_4.x86_64" || l.NewestKernel != "5.14.0-503.11.1.el9_5.x86_64" || !l.KernelPending() || !l.RebootNeeded() {
		t.Errorf("kernels = %q, %q", l.RunningKernel, l.NewestKernel)
	}
	if l.Reboot == nil || !*l.Reboot || strings.Join(l.RebootPackages, ",") != "kernel-core" || strings.Join(l.RestartServices, ",") != "nginx,sshd" {
		t.Errorf("reboot = %v %v, services = %v", l.Reboot, l.RebootPackages, l.RestartServices)
	}
	if l.Updates == 0 {
		t.Error("the fixes waiting are not counted")
	}
	// Alpine 3.20 reached its end of life in the frozen dates.
	if len(l.Images) != 1 || l.Images[0].Support == nil || l.Images[0].Support.Cycle != "3.20" || !l.Images[0].Support.EOL.Before(time.Now()) {
		t.Errorf("images = %+v", l.Images)
	}
}

func TestPendingUpdatesAndUpdateRuns(t *testing.T) {
	db := storetest.Open(t)
	ctx := t.Context()
	identity, err := db.CreateSSHIdentity(ctx, store.SSHIdentity{Name: "prod", PublicKey: "ssh-ed25519 AAAA test", Fingerprint: "SHA256:test"}, []byte("sealed"), vulnEvent)
	if err != nil {
		t.Fatal(err)
	}
	m := vulnMachine(t, db, identity, "srv-01")
	if err := feedsFor(t, db, feedtest.Handler()).Sync(ctx); err != nil {
		t.Fatal(err)
	}
	pending, manager, err := db.PendingUpdates(ctx, m.ID, nil)
	if err != nil || manager != "rpm" || len(pending) != 2 {
		t.Fatalf("pending = %+v, %q, %v", pending, manager, err)
	}
	// Packages inside images are not updated with the machine.
	if pending[0].Package != "bash" || strings.Join(pending[0].CVEs, " ") != "CVE-2026-0003 CVE-2026-0005" || pending[1].Package != "nginx" || pending[1].Fixed != "1:1.20.1-22.el9_6" {
		t.Errorf("pending = %+v", pending)
	}
	if only, _, _ := db.PendingUpdates(ctx, m.ID, []string{"CVE-2026-0001"}); len(only) != 1 || only[0].Package != "nginx" {
		t.Errorf("pending for one CVE = %+v", only)
	}
	if affected, err := db.MachinesAffected(ctx, "CVE-2026-0001"); err != nil || len(affected) != 1 || affected[0] != m.ID {
		t.Errorf("affected = %v, %v", affected, err)
	}

	x, err := db.CreateUpdate(ctx, store.UpdateInput{MachineID: m.ID, Playbook: "---\n", SHA256: []byte("sum"), CreatedBy: "oscar", CreatedByID: uuid.New(), Packages: pending}, vulnEvent)
	if err != nil || x.Kind != store.RemediationUpdate || x.ReportID != nil || x.BaselineID != nil || x.Included != 2 || len(x.Packages) != 2 || x.Packages[0].CVEs[1] != "CVE-2026-0005" {
		t.Fatalf("update = %+v, %v", x, err)
	}
	if _, err := db.SetHypervisor(ctx, m.ID, nil, "", vulnEvent); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RecordProbe(ctx, m.ID, store.ProbeRecord{Status: "ok", SudoProfile: "remediation"}, vulnEvent); err != nil {
		t.Fatal(err)
	}
	job, err := db.EnqueueRemediation(ctx, x.ID, store.RunRequest{Kind: store.JobApply, SHA256: []byte("sum"), ActorID: uuid.New()}, vulnEvent)
	if err != nil || job.BaselineID != nil || job.RemediationID == nil {
		t.Fatalf("job = %+v, %v", job, err)
	}
	if _, err := db.ClaimJob(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.CompleteRun(ctx, job.ID, "", "ok", vulnEvent); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ClaimJob(ctx); err == nil {
		t.Error("an evaluation was queued after an update")
	}
	if list, err := db.ListRemediations(ctx, &m.ID, nil, 10); err != nil || len(list) != 1 || list[0].Status != store.RemediationApplied || list[0].BaselineName != "" {
		t.Errorf("list = %+v, %v", list, err)
	}
}

func TestAFixInstalledButNotRunningWaitsForAReboot(t *testing.T) {
	db := storetest.Open(t)
	ctx := t.Context()
	identity, err := db.CreateSSHIdentity(ctx, store.SSHIdentity{Name: "prod", PublicKey: "ssh-ed25519 AAAA test", Fingerprint: "SHA256:test"}, []byte("sealed"), vulnEvent)
	if err != nil {
		t.Fatal(err)
	}
	// The fake machine runs kernel 427 and has 503 installed beside it.
	m := vulnMachine(t, db, identity, "srv-01")
	advisories := []vulnfeed.Advisory{
		{ID: "RLSA-K", CVEs: []string{"CVE-2026-0100"}, Severity: "high", Affected: []vulnfeed.Affected{{Ecosystem: "Rocky Linux:9", Package: "kernel-core", Introduced: "0", Fixed: "0:5.14.0-500.1.1.el9_5"}}},
		{ID: "RLSA-N", CVEs: []string{"CVE-2026-0001"}, Severity: "critical", Affected: []vulnfeed.Affected{{Ecosystem: "Rocky Linux:9", Package: "nginx", Introduced: "0", Fixed: "1:1.20.1-22.el9_6"}}},
	}
	if err := db.ReplaceAdvisories(ctx, "Rocky Linux", []string{"Rocky Linux:9"}, advisories); err != nil {
		t.Fatal(err)
	}
	if err := Match(ctx, db, m.ID); err != nil {
		t.Fatal(err)
	}
	// The running kernel is vulnerable...
	if detail, err := db.Vulnerability(ctx, "CVE-2026-0100"); err != nil || detail.Affected[0].Installed != "5.14.0-427.13.1.el9_4" {
		t.Fatalf("kernel finding = %+v, %v", detail.Affected, err)
	}
	// ...but its fix is installed: a reboot fixes it, an update would not.
	pending, _, err := db.PendingUpdates(ctx, m.ID, nil)
	if err != nil || len(pending) != 1 || pending[0].Package != "nginx" {
		t.Errorf("pending = %+v, %v", pending, err)
	}
	list, err := db.Lifecycles(ctx, &m.ID)
	if err != nil || list[0].Updates != 1 || !list[0].RebootNeeded() {
		t.Errorf("lifecycle = %+v, %v", list, err)
	}
}

func TestMetricsQuery(t *testing.T) {
	db := storetest.Open(t)
	ctx := t.Context()
	identity, err := db.CreateSSHIdentity(ctx, store.SSHIdentity{Name: "prod", PublicKey: "ssh-ed25519 AAAA test", Fingerprint: "SHA256:test"}, []byte("sealed"), vulnEvent)
	if err != nil {
		t.Fatal(err)
	}
	vulnMachine(t, db, identity, "srv-01")
	if err := feedsFor(t, db, feedtest.Handler()).Sync(ctx); err != nil {
		t.Fatal(err)
	}
	m, err := db.Metrics(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if m.Machines != 1 || m.RebootRequired != 1 || m.Exploited != 1 || m.Vulnerabilities["critical"] != 1 || m.Vulnerabilities["high"] != 1 || m.Vulnerabilities["low"] != 2 {
		t.Errorf("metrics = %+v", m)
	}
	if _, ok := m.FeedAge["kev"]; !ok || len(m.FeedAge) != 6 {
		t.Errorf("feed ages = %v", m.FeedAge)
	}
}
