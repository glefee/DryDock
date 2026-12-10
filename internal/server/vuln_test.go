package server

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"drydock/internal/api"
	"drydock/internal/store"
	"drydock/internal/vulnfeed"
)

func TestVulnerabilityAPIChecksRolesAndRequests(t *testing.T) {
	a := newApp(t, secureURL)
	admin, operator, viewer := a.login("alice"), a.login("oscar"), a.login("victor")
	machine := decode[api.Machine](t, a.send(operator, http.MethodPost, "/api/v1/machines", machineBody(newIdentity(t, a, admin, "prod"), nil)))
	epss := 0.9
	a.db.vulns.list = []store.Vulnerability{
		{ID: "CVE-2026-0001", Severity: "critical", Score: 9.8, EPSS: &epss, Exploited: true, Machines: 1, Packages: []string{"nginx"}, Fixable: true},
		{ID: "CVE-2026-0003", Severity: "low", Score: 2.5, Machines: 1},
	}

	list := decode[[]api.Vulnerability](t, a.get(viewer, "/api/v1/vulnerabilities"))
	if len(list) != 2 || list[0].Id != "CVE-2026-0001" || list[0].Epss == nil || !list[0].Exploited || list[1].Epss != nil || list[1].Packages == nil {
		t.Fatalf("list = %+v", list)
	}
	if got := decode[[]api.Vulnerability](t, a.get(viewer, "/api/v1/vulnerabilities?exploited=true&severity=critical")); len(got) != 1 {
		t.Errorf("filtered list = %+v", got)
	}
	if rec := a.get(viewer, "/api/v1/vulnerabilities?severity=bogus"); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown severity: %d", rec.Code)
	}
	if rec := a.get(nil, "/api/v1/vulnerabilities"); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous list: %d", rec.Code)
	}
	if rec := a.get(viewer, "/api/v1/vulnerabilities/CVE-2026-0001"); rec.Code != http.StatusOK {
		t.Errorf("detail: %d %s", rec.Code, rec.Body.String())
	}
	for _, id := range []string{"CVE-1999-0000", "..%2f..%2fetc", "x"} {
		if rec := a.get(viewer, "/api/v1/vulnerabilities/"+id); rec.Code != http.StatusNotFound {
			t.Errorf("detail of %q: %d", id, rec.Code)
		}
	}

	// This server reads no feed: a synchronisation cannot be asked for.
	if status := decode[api.FeedStatus](t, a.get(viewer, "/api/v1/vulnerability-feeds")); status.Enabled || len(status.Feeds) != 1 {
		t.Errorf("feeds = %+v", status)
	}
	if rec := a.send(operator, http.MethodPost, "/api/v1/vulnerability-feeds/sync", nil); rec.Code != http.StatusForbidden {
		t.Errorf("an operator asked for a synchronisation: %d", rec.Code)
	}
	if rec := a.send(admin, http.MethodPost, "/api/v1/vulnerability-feeds/sync", nil); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "feeds_disabled") {
		t.Errorf("synchronisation without feeds: %d %s", rec.Code, rec.Body.String())
	}

	body := func(overrides map[string]any) map[string]any {
		request := map[string]any{"cve": "CVE-2026-0001", "machineId": machine.Id, "justification": "Not exposed: behind the bastion.", "expiresAt": time.Now().Add(30 * 24 * time.Hour)}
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
		"no justification": {map[string]any{"justification": "short"}, "justification_required"},
		"past expiry":      {map[string]any{"expiresAt": time.Now().Add(-time.Hour)}, "invalid_expiry"},
		"far expiry":       {map[string]any{"expiresAt": time.Now().Add(400 * 24 * time.Hour)}, "invalid_expiry"},
		"no target":        {map[string]any{"machineId": nil}, "invalid_reference"},
		"two targets":      {map[string]any{"groupId": machine.Id}, "invalid_reference"},
		"hostile cve":      {map[string]any{"cve": "CVE'; DROP TABLE--"}, "invalid_reference"},
	} {
		rec := a.send(operator, http.MethodPost, "/api/v1/risk-acceptances", body(c.overrides))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), c.code) {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
	if rec := a.send(viewer, http.MethodPost, "/api/v1/risk-acceptances", body(nil)); rec.Code != http.StatusForbidden {
		t.Errorf("a viewer accepted a risk: %d", rec.Code)
	}
	// An administrator asks; she cannot approve her own request.
	risk := decode[api.RiskAcceptance](t, a.send(admin, http.MethodPost, "/api/v1/risk-acceptances", body(nil)))
	if risk.State != "pending" || risk.Target != machine.Name {
		t.Fatalf("risk = %+v", risk)
	}
	base := "/api/v1/risk-acceptances/" + risk.Id.String()
	if rec := a.send(admin, http.MethodPost, base+"/approve", nil); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "same_person") {
		t.Errorf("the author approved: %d %s", rec.Code, rec.Body.String())
	}
	if rec := a.send(operator, http.MethodPost, base+"/approve", nil); rec.Code != http.StatusForbidden {
		t.Errorf("an operator approved: %d", rec.Code)
	}
	if rec := a.send(operator, http.MethodPost, base+"/revoke", nil); rec.Code != http.StatusForbidden {
		t.Errorf("an operator ended someone else's acceptance: %d", rec.Code)
	}
	if got := decode[api.RiskAcceptance](t, a.send(a.login("zoe"), http.MethodPost, base+"/approve", nil)); got.State != "active" || got.ApprovedBy == nil {
		t.Errorf("approved = %+v", got)
	}
	if listed := decode[[]api.RiskAcceptance](t, a.get(viewer, "/api/v1/risk-acceptances?cve=CVE-2026-0001")); len(listed) != 1 {
		t.Errorf("listed = %+v", listed)
	}
	if got := decode[api.RiskAcceptance](t, a.send(admin, http.MethodPost, base+"/revoke", nil)); got.State != "revoked" {
		t.Errorf("revoked = %+v", got)
	}
	for _, action := range []string{"risk.request", "risk.approve", "risk.revoke"} {
		if len(a.db.events(action)) != 1 {
			t.Errorf("%s must be audited once", action)
		}
	}
}

func TestSupportStatus(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	day := func(d int) *time.Time { t := now.AddDate(0, 0, d); return &t }
	for name, c := range map[string]struct {
		support *store.Support
		want    api.SupportStatus
	}{
		"supported":     {&store.Support{Known: true, EOL: day(2000), ActiveSupport: day(400)}, api.SupportStatusSupported},
		"security only": {&store.Support{Known: true, EOL: day(2000), ActiveSupport: day(-1)}, api.SupportStatusSecurityOnly},
		"ending":        {&store.Support{Known: true, EOL: day(90), ActiveSupport: day(-400)}, api.SupportStatusEnding},
		"ended":         {&store.Support{Known: true, EOL: day(0)}, api.SupportStatusEnded},
		"no date":       {&store.Support{Known: true}, api.SupportStatusSupported},
		"unknown":       {&store.Support{Known: false}, api.SupportStatusUnknown},
	} {
		if got := supportView(c.support, now); got.Status != c.want {
			t.Errorf("%s: status = %s, want %s", name, got.Status, c.want)
		}
	}
	if supportView(nil, now) != nil {
		t.Error("no dates make a status")
	}
	a := newApp(t, secureURL)
	viewer := a.login("victor")
	if rec := a.get(viewer, "/api/v1/lifecycle"); rec.Code != http.StatusOK {
		t.Errorf("lifecycle: %d", rec.Code)
	}
}

func TestVulnerabilityStacksAndRecords(t *testing.T) {
	a := newApp(t, secureURL)
	viewer := a.login("victor")
	published := time.Date(2026, 1, 12, 9, 0, 0, 0, time.UTC)
	a.db.vulns.list = []store.Vulnerability{{ID: "CVE-2026-0001", Severity: "critical", Machines: 1, Title: "Heap overflow", Summary: "A heap overflow."}, {ID: "CVE-2026-0002", Severity: "low", Machines: 1}}
	a.db.vulns.stacks = []store.VulnStack{
		{Key: "os:debian 12", Kind: "os", Name: "debian 12", Machines: 2, BySeverity: map[string]int{"critical": 1}, Total: 1},
		{Key: "app:httpd", Kind: "app", Name: "httpd", Machines: 1, BySeverity: map[string]int{"high": 2}, Total: 2, Exploited: 1},
	}
	a.db.vulns.records = map[string]store.CVERecord{
		"CVE-2026-0001": {CVERecord: vulnfeed.CVERecord{
			CVE: "CVE-2026-0001", State: "PUBLISHED", Assigner: "mitre", Title: "Heap overflow", Description: "A heap overflow.", Published: &published,
			Weaknesses: []vulnfeed.Weakness{{ID: "CWE-122", Name: "Heap-based Buffer Overflow"}},
			References: []vulnfeed.Reference{{URL: "https://example.org/advisory", Tags: []string{"vendor-advisory"}}},
		}},
		"CVE-2026-0002": {CVERecord: vulnfeed.CVERecord{CVE: "CVE-2026-0002", State: "MISSING"}},
	}

	stacks := decode[[]api.VulnStack](t, a.get(viewer, "/api/v1/vulnerabilities/stacks"))
	if len(stacks) != 2 || stacks[0].BySeverity.Critical != 1 || stacks[1].Name != "Apache HTTP Server" || stacks[1].Exploited != 1 {
		t.Errorf("stacks = %+v", stacks)
	}
	if rec := a.get(nil, "/api/v1/vulnerabilities/stacks"); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous stacks: %d", rec.Code)
	}
	if list := decode[[]api.Vulnerability](t, a.get(viewer, "/api/v1/vulnerabilities")); list[0].Summary == nil || list[1].Title != nil {
		t.Errorf("list = %+v", list)
	}
	detail := decode[api.VulnerabilityDetail](t, a.get(viewer, "/api/v1/vulnerabilities/CVE-2026-0001"))
	r := detail.Record
	if r == nil || r.Description != "A heap overflow." || len(r.Weaknesses) != 1 || len(r.References) != 1 || r.References[0].Name != nil ||
		r.Url != "https://www.cve.org/CVERecord?id=CVE-2026-0001" {
		t.Fatalf("record = %+v", r)
	}
	if detail := decode[api.VulnerabilityDetail](t, a.get(viewer, "/api/v1/vulnerabilities/CVE-2026-0002")); detail.Record != nil {
		t.Errorf("a CVE unknown to the list has a record: %+v", detail.Record)
	}
}

func TestFeedsFollowRedirectionsToHTTPSOnly(t *testing.T) {
	check := NewFeeds(nil, FeedURLs{}, nil).client.CheckRedirect
	req := func(address string) *http.Request {
		r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if err := check(req("https://mirror.example/all.zip"), nil); err != nil {
		t.Errorf("an https redirection was refused: %v", err)
	}
	if err := check(req("http://mirror.example/all.zip"), nil); err == nil {
		t.Error("an http redirection was followed")
	}
	if err := check(req("https://mirror.example/all.zip"), make([]*http.Request, 3)); err == nil {
		t.Error("a fourth redirection was followed")
	}
}
