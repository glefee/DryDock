package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"drydock/internal/api"
	"drydock/internal/sshprobe"
)

const (
	minimalProfile = "xccdf_org.example_profile_minimal"
	highProfile    = "xccdf_org.example_profile_high"
)

func (a *app) upload(session *http.Cookie, name string, content []byte) *httptest.ResponseRecorder {
	a.t.Helper()
	req := httptest.NewRequestWithContext(a.t.Context(), http.MethodPost, "/api/v1/baselines?name="+name, bytes.NewReader(content))
	req.Header.Set("Content-Type", "application/xml")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.AddCookie(session)
	return a.do(req)
}

func testContent(t *testing.T) []byte {
	t.Helper()
	content, err := os.ReadFile("../scap/testdata/benchmark.xml")
	if err != nil {
		t.Fatal(err)
	}
	return content
}

func newBaseline(t *testing.T, a *app, admin *http.Cookie) api.Baseline {
	t.Helper()
	rec := a.upload(admin, "test-guide", testContent(t))
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	return decode[api.Baseline](t, rec)
}

// trusted registers a fake machine and approves its host key.
func trusted(t *testing.T, a *app, operator *http.Cookie, identity api.Identity) api.Machine {
	t.Helper()
	machine := register(t, a, operator, identity, "audit")
	base := "/api/v1/machines/" + machine.Id.String()
	probed := decode[api.Machine](t, a.send(operator, http.MethodPost, base+"/probe", nil))
	rec := a.send(operator, http.MethodPut, base+"/host-key", map[string]string{"fingerprint": *probed.PresentedHostKey})
	if rec.Code != http.StatusOK {
		t.Fatalf("trust: status = %d", rec.Code)
	}
	return machine
}

func TestBaselineLoading(t *testing.T) {
	a := newApp(t, secureURL)
	admin := a.login("alice")
	b := newBaseline(t, a, admin)
	if b.BenchmarkId != "xccdf_org.example_benchmark_TEST" || b.Version != "1.2.3" || b.Rules != 4 || len(b.Profiles) != 2 || len(b.Sha256) != 64 {
		t.Errorf("baseline = %+v", b)
	}
	if p := b.Profiles[0]; p.Id != minimalProfile || p.Rules != 3 || p.Ansible != 2 || p.Bash != 2 {
		t.Errorf("profile = %+v", p)
	}
	if b.Size != int64(len(testContent(t))) || b.CreatedBy == "" {
		t.Errorf("size = %d, created by %q", b.Size, b.CreatedBy)
	}

	for name, c := range map[string]struct {
		baseline string
		content  []byte
		status   int
		code     string
	}{
		"same file":   {"other", testContent(t), http.StatusConflict, "baseline_exists"},
		"same name":   {"Test-Guide", append(testContent(t), '\n'), http.StatusConflict, "baseline_exists"},
		"not scap":    {"other", []byte("<html/>"), http.StatusBadRequest, "invalid_baseline"},
		"binary":      {"other", []byte("PK\x03\x04"), http.StatusBadRequest, "invalid_baseline"},
		"bad name":    {"..%2Fetc", testContent(t), http.StatusBadRequest, "invalid_name"},
		"trailing":    {"other", append(testContent(t), []byte("<junk")...), http.StatusCreated, ""},
		"viewer-role": {"other2", testContent(t), http.StatusForbidden, "forbidden"},
	} {
		session := admin
		if name == "viewer-role" {
			session = a.login("oscar")
		}
		rec := a.upload(session, c.baseline, c.content)
		if rec.Code != c.status || !strings.Contains(rec.Body.String(), c.code) {
			t.Errorf("%s: status = %d, body = %s", name, rec.Code, rec.Body.String())
		}
	}

	rule := decode[api.Rule](t, a.get(a.login("victor"), "/api/v1/baselines/"+b.Id.String()+"/rules/xccdf_org.example_rule_sshd_no_root"))
	if rule.Title != "Disable SSH root login" || rule.Severity != "high" || !rule.HasAnsible || rule.Rationale == "" {
		t.Errorf("rule = %+v", rule)
	}
	loads := a.db.events("baseline.create")
	if len(loads) != 2 {
		t.Errorf("baseline loads must be audited: %+v", loads)
	}
	if sum := sha256.Sum256(testContent(t)); len(loads) == 0 || loads[0].Detail["sha256"] != hex.EncodeToString(sum[:]) {
		t.Errorf("the audit entry must keep the digest of the file: %+v", loads)
	}
}

func TestEvaluationProducesAReport(t *testing.T) {
	a := newApp(t, secureURL)
	admin, operator, viewer := a.login("alice"), a.login("oscar"), a.login("victor")
	identity := newIdentity(t, a, admin, "prod")
	b := newBaseline(t, a, admin)
	machine := trusted(t, a, operator, identity)
	base := "/api/v1/machines/" + machine.Id.String()

	if rec := a.send(operator, http.MethodPost, base+"/evaluations", map[string]any{}); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "no_baseline") {
		t.Fatalf("evaluation without a profile: %d %s", rec.Code, rec.Body.String())
	}
	if rec := a.send(viewer, http.MethodPut, base+"/baseline", map[string]any{"baselineId": b.Id, "profileId": highProfile}); rec.Code != http.StatusForbidden {
		t.Errorf("a viewer assigned a baseline: %d", rec.Code)
	}
	if rec := a.send(operator, http.MethodPut, base+"/baseline", map[string]any{"baselineId": b.Id, "profileId": "x; reboot"}); rec.Code != http.StatusBadRequest {
		t.Errorf("a hostile profile was accepted: %d", rec.Code)
	}
	assigned := decode[api.Machine](t, a.send(operator, http.MethodPut, base+"/baseline", map[string]any{"baselineId": b.Id, "profileId": highProfile}))
	if assigned.Baseline == nil || assigned.Baseline.ProfileTitle != "High level" || assigned.Baseline.Group != nil {
		t.Fatalf("assignment = %+v", assigned.Baseline)
	}

	if rec := a.send(viewer, http.MethodPost, base+"/evaluations", map[string]any{}); rec.Code != http.StatusForbidden {
		t.Errorf("a viewer started an evaluation: %d", rec.Code)
	}
	rec := a.send(operator, http.MethodPost, base+"/evaluations", map[string]any{})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("evaluate: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	job := decode[api.Job](t, rec)
	if job.Status != "queued" || job.ProfileId != highProfile || job.Machine.Name != machine.Name || job.RequestedBy == "" {
		t.Errorf("job = %+v", job)
	}
	if rec := a.send(operator, http.MethodPost, base+"/evaluations", map[string]any{}); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "evaluation_pending") {
		t.Errorf("second evaluation: %d %s", rec.Code, rec.Body.String())
	}

	if worked, err := a.runner.Step(t.Context()); !worked || err != nil {
		t.Fatalf("step: %v, %v", worked, err)
	}
	done := decode[api.Job](t, a.get(viewer, "/api/v1/jobs/"+job.Id.String()))
	if done.Status != "succeeded" || done.ReportId == nil || done.Error != "" {
		t.Fatalf("job after the run = %+v", done)
	}
	report := decode[api.Report](t, a.get(viewer, "/api/v1/reports/"+done.ReportId.String()))
	// The fake machine fails one selected rule in three: the first of the three.
	if report.Failed != 1 || report.Passed != 2 || report.Rules == nil || len(*report.Rules) != 3 || report.ProfileId != highProfile {
		t.Fatalf("report = %+v", report)
	}
	if first := (*report.Rules)[0]; first.Result != "fail" || first.Title != "Disable SSH root login" || first.Severity != "high" {
		t.Errorf("first rule = %+v", first)
	}
	pdf := a.get(viewer, "/api/v1/reports/"+done.ReportId.String()+"/pdf?lang=fr&tz=Europe/Paris")
	if pdf.Code != http.StatusOK || pdf.Header().Get("Content-Type") != "application/pdf" || !strings.HasPrefix(pdf.Body.String(), "%PDF-") {
		t.Fatalf("pdf: %d %s", pdf.Code, pdf.Header())
	}
	if got := pdf.Header().Get("Content-Disposition"); !strings.HasPrefix(got, "attachment; filename=drydock-"+machine.Name+"-") {
		t.Errorf("Content-Disposition = %q", got)
	}
	if exports := a.db.events("report.export"); len(exports) != 1 || exports[0].Detail["report"] != done.ReportId.String() {
		t.Errorf("exports = %+v", exports)
	}
	for _, tz := range []string{"Mars/Olympus", "../../etc/passwd", "/etc/localtime"} {
		if rec := a.get(viewer, "/api/v1/reports/"+done.ReportId.String()+"/pdf?tz="+tz); rec.Code != http.StatusBadRequest {
			t.Errorf("tz %q: %d", tz, rec.Code)
		}
	}
	if rec := a.get(nil, "/api/v1/reports/"+done.ReportId.String()+"/pdf"); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous pdf: %d", rec.Code)
	}
	history := decode[[]api.Report](t, a.get(viewer, base+"/reports"))
	if len(history) != 1 || history[0].Rules != nil || history[0].Id != report.Id {
		t.Errorf("history = %+v", history)
	}
	if jobs := decode[[]api.Job](t, a.get(viewer, "/api/v1/jobs?machine="+machine.Id.String())); len(jobs) != 1 {
		t.Errorf("jobs = %+v", jobs)
	}
	if len(a.db.events("evaluation.request")) != 1 || len(a.db.events("evaluation.complete")) != 1 {
		t.Error("the request and the completion must be audited")
	}
	if rec := a.send(admin, http.MethodDelete, "/api/v1/baselines/"+b.Id.String(), nil); rec.Code != http.StatusConflict {
		t.Errorf("a baseline in use was deleted: %d", rec.Code)
	}
	if rec := a.send(operator, http.MethodPost, "/api/v1/jobs/"+job.Id.String()+"/cancel", nil); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "job_finished") {
		t.Errorf("cancel a finished job: %d %s", rec.Code, rec.Body.String())
	}
}

func TestEvaluationNeedsATrustedHostKey(t *testing.T) {
	a := newApp(t, secureURL)
	admin, operator := a.login("alice"), a.login("oscar")
	identity := newIdentity(t, a, admin, "prod")
	b := newBaseline(t, a, admin)
	machine := register(t, a, operator, identity, "audit")

	rec := a.send(operator, http.MethodPost, "/api/v1/machines/"+machine.Id.String()+"/evaluations", map[string]any{"baselineId": b.Id, "profileId": minimalProfile})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("evaluate: %d %s", rec.Code, rec.Body.String())
	}
	if _, err := a.runner.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	job := decode[api.Job](t, a.get(operator, "/api/v1/jobs/"+decode[api.Job](t, rec).Id.String()))
	if job.Status != "failed" || job.Error != "host_key_unverified" || job.ReportId != nil {
		t.Errorf("job = %+v", job)
	}
	if events := a.db.events("evaluation.fail"); len(events) != 1 || events[0].Detail["error"] != "host_key_unverified" {
		t.Errorf("events = %+v", events)
	}
}

// runWith builds an app whose machines answer an evaluation with exec.
func runWith(t *testing.T, exec ExecFunc) (*app, api.Job) {
	t.Helper()
	a := newApp(t, secureURL)
	admin, operator := a.login("alice"), a.login("oscar")
	identity := newIdentity(t, a, admin, "prod")
	b := newBaseline(t, a, admin)
	machine := trusted(t, a, operator, identity)
	a.runner.exec = exec
	rec := a.send(operator, http.MethodPost, "/api/v1/machines/"+machine.Id.String()+"/evaluations", map[string]any{"baselineId": b.Id, "profileId": minimalProfile})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("evaluate: %d %s", rec.Code, rec.Body.String())
	}
	return a, decode[api.Job](t, rec)
}

func TestEvaluationDistrustsWhatTheMachineAnswers(t *testing.T) {
	gz := func(doc string) []byte {
		var out bytes.Buffer
		zip := gzipWriter(&out)
		_, _ = zip.Write([]byte(doc))
		_ = zip.Close()
		return out.Bytes()
	}
	result := func(profile, rules string) string {
		return `<TestResult xmlns="http://checklists.nist.gov/xccdf/1.2"><profile idref="` + profile + `"/>` + rules + `</TestResult>`
	}
	ok := `<rule-result idref="r1"><result>pass</result></rule-result>`
	cases := map[string]struct {
		out  []byte
		err  error
		code string
	}{
		"not gzip":        {[]byte("plain"), nil, "invalid_results"},
		"not xml":         {gz("hello"), nil, "invalid_results"},
		"another profile": {gz(result(highProfile, ok)), nil, "invalid_results"},
		"no rule":         {gz(result(minimalProfile, "")), nil, "invalid_results"},
		"rule twice":      {gz(result(minimalProfile, ok+ok)), nil, "invalid_results"},
		"too large":       {nil, sshprobe.ErrOutputTooLarge, "results_too_large"},
		"no oscap":        {nil, &sshprobe.ExecError{Status: sshprobe.StatusOK, ExitCode: 69, Stderr: "<script>"}, "oscap_missing"},
		"sudo refused":    {nil, &sshprobe.ExecError{Status: sshprobe.StatusOK, ExitCode: 1}, "wrapper_refused"},
		"key changed":     {nil, &sshprobe.ExecError{Status: sshprobe.StatusHostKeyMismatch, ExitCode: -1}, "host_key_mismatch"},
	}
	for name, c := range cases {
		a, job := runWith(t, func(_ context.Context, _ sshprobe.Target, command string, _ io.Reader, _ int64) ([]byte, error) {
			if command != "sudo -n /usr/libexec/drydock/audit evaluate "+minimalProfile {
				t.Errorf("command = %q", command)
			}
			return c.out, c.err
		})
		if _, err := a.runner.Step(t.Context()); err != nil {
			t.Fatal(err)
		}
		got := decode[api.Job](t, a.get(a.login("victor"), "/api/v1/jobs/"+job.Id.String()))
		if got.Status != "failed" || got.Error != c.code {
			t.Errorf("%s: job = %s %q, want failed %q", name, got.Status, got.Error, c.code)
		}
		if strings.Contains(a.get(a.login("alice"), "/api/v1/audit").Body.String(), "<script>") {
			t.Errorf("%s: what the machine wrote reached the audit log", name)
		}
	}
}

func TestCancelStopsARunningEvaluation(t *testing.T) {
	started := make(chan struct{})
	a, job := runWith(t, func(ctx context.Context, _ sshprobe.Target, _ string, _ io.Reader, _ int64) ([]byte, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	stepped := make(chan error)
	go func() {
		_, err := a.runner.Step(t.Context())
		stepped <- err
	}()
	<-started
	if rec := a.send(a.login("victor"), http.MethodPost, "/api/v1/jobs/"+job.Id.String()+"/cancel", nil); rec.Code != http.StatusForbidden {
		t.Errorf("a viewer cancelled a job: %d", rec.Code)
	}
	rec := a.send(a.login("oscar"), http.MethodPost, "/api/v1/jobs/"+job.Id.String()+"/cancel", nil)
	if rec.Code != http.StatusOK || decode[api.Job](t, rec).Status != "cancelled" {
		t.Fatalf("cancel: %d %s", rec.Code, rec.Body.String())
	}
	if err := <-stepped; err != nil {
		t.Fatal(err)
	}
	got := decode[api.Job](t, a.get(a.login("victor"), "/api/v1/jobs/"+job.Id.String()))
	if got.Status != "cancelled" || got.ReportId != nil {
		t.Errorf("job = %+v", got)
	}
	if len(a.db.events("evaluation.cancel")) != 1 || len(a.db.events("evaluation.fail")) != 0 {
		t.Error("a cancellation is audited once, and is not a failure")
	}
}

func TestGroupBaselineIsInherited(t *testing.T) {
	a := newApp(t, secureURL)
	admin, operator := a.login("alice"), a.login("oscar")
	identity := newIdentity(t, a, admin, "prod")
	b := newBaseline(t, a, admin)
	group := decode[api.Group](t, a.send(operator, http.MethodPost, "/api/v1/groups", map[string]string{"name": "web"}))
	if rec := a.send(operator, http.MethodPut, "/api/v1/groups/"+group.Id.String()+"/baseline", map[string]any{"baselineId": b.Id, "profileId": minimalProfile}); rec.Code != http.StatusNoContent {
		t.Fatalf("assign to the group: %d %s", rec.Code, rec.Body.String())
	}
	rec := a.send(operator, http.MethodPost, "/api/v1/machines", machineBody(identity, map[string]any{"groupIds": []string{group.Id.String()}}))
	machine := decode[api.Machine](t, rec)
	got := decode[api.Machine](t, a.get(operator, "/api/v1/machines/"+machine.Id.String()))
	if got.Baseline == nil || got.Baseline.Group == nil || *got.Baseline.Group != "web" || got.Baseline.ProfileId != minimalProfile {
		t.Errorf("inherited baseline = %+v", got.Baseline)
	}
}

func TestScheduledEvaluationsAreQueuedOncePerPeriod(t *testing.T) {
	a := newApp(t, secureURL)
	admin, operator := a.login("alice"), a.login("oscar")
	identity := newIdentity(t, a, admin, "prod")
	b := newBaseline(t, a, admin)
	machine := trusted(t, a, operator, identity)
	base := "/api/v1/machines/" + machine.Id.String()

	for _, hours := range []int{0, 8761} {
		body := map[string]any{"baselineId": b.Id, "profileId": minimalProfile, "everyHours": hours}
		if rec := a.send(operator, http.MethodPut, base+"/baseline", body); rec.Code != http.StatusBadRequest {
			t.Errorf("a period of %d hours was accepted: %d", hours, rec.Code)
		}
	}
	a.send(operator, http.MethodPut, base+"/baseline", map[string]any{"baselineId": b.Id, "profileId": minimalProfile})
	if n, err := a.runner.Schedule(t.Context()); n != 0 || err != nil {
		t.Fatalf("an assignment without a period was scheduled: %d, %v", n, err)
	}
	assigned := decode[api.Machine](t, a.send(operator, http.MethodPut, base+"/baseline", map[string]any{"baselineId": b.Id, "profileId": minimalProfile, "everyHours": 24}))
	if assigned.Baseline == nil || assigned.Baseline.EveryHours == nil || *assigned.Baseline.EveryHours != 24 {
		t.Fatalf("assignment = %+v", assigned.Baseline)
	}

	if n, err := a.runner.Schedule(t.Context()); n != 1 || err != nil {
		t.Fatalf("schedule: %d, %v", n, err)
	}
	if n, err := a.runner.Schedule(t.Context()); n != 0 || err != nil {
		t.Fatalf("second schedule in the same period: %d, %v", n, err)
	}
	jobs := decode[[]api.Job](t, a.get(operator, "/api/v1/jobs?machine="+machine.Id.String()))
	if len(jobs) != 1 || jobs[0].RequestedBy != "drydock" || jobs[0].ProfileId != minimalProfile {
		t.Errorf("jobs = %+v", jobs)
	}
	if len(a.db.events("evaluation.schedule")) != 1 {
		t.Error("a scheduled evaluation must be audited")
	}
}
