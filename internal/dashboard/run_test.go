package dashboard

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"drydock/internal/store"
)

var now = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

type source struct {
	vulns      []store.VulnFact
	spans      []store.AcceptanceSpan
	machines   []store.MachineFact
	ends       map[[2]string]*time.Time
	exceptions []store.ExceptionFact
	jobs       []store.JobFact
	names      map[uuid.UUID]string
	members    map[uuid.UUID][]uuid.UUID
	summary    store.ComplianceSummary
	reads      map[string]int
}

func (s *source) read(what string) {
	if s.reads == nil {
		s.reads = map[string]int{}
	}
	s.reads[what]++
}

func (s *source) VulnFacts(context.Context, time.Time) ([]store.VulnFact, []store.AcceptanceSpan, error) {
	s.read("vulns")
	return s.vulns, s.spans, nil
}

func (s *source) MachineFacts(context.Context) ([]store.MachineFact, error) {
	s.read("machines")
	return s.machines, nil
}

func (s *source) SupportEnds(context.Context) (map[[2]string]*time.Time, error) { return s.ends, nil }

func (s *source) ExceptionFacts(context.Context) ([]store.ExceptionFact, error) {
	return s.exceptions, nil
}

func (s *source) JobFacts(context.Context, time.Time) ([]store.JobFact, error) { return s.jobs, nil }

func (s *source) GroupFacts(context.Context) (map[uuid.UUID]string, map[uuid.UUID][]uuid.UUID, error) {
	return s.names, s.members, nil
}

func (s *source) TopPackages(_ context.Context, ids []uuid.UUID, limit int) ([]store.PackageCount, error) {
	if ids != nil && len(ids) == 0 {
		return nil, nil
	}
	return []store.PackageCount{{Name: "bash", Machines: 3}, {Name: "nginx", Machines: 1}}[:min(limit, 2)], nil
}

func (s *source) ComplianceSummary(context.Context, *uuid.UUID, int, time.Duration, time.Time) (store.ComplianceSummary, error) {
	return s.summary, nil
}

func ago(days int) time.Time { return now.AddDate(0, 0, -days) }

func at(t time.Time) *time.Time { return &t }

func f64(v float64) *float64 { return &v }

var (
	web, db       = uuid.New(), uuid.New()
	prod          = uuid.New()
	fleetMachines = []store.MachineFact{
		{ID: web, Name: "srv-web", OS: "Rocky Linux 9.6", OSID: "rocky", OSVersion: "9.6", Status: "ok", EvaluatedAt: at(ago(2)), Reboot: new(true), Score: f64(80)},
		{ID: db, Name: "srv-db", OS: "Debian 11", OSID: "debian", OSVersion: "11", Status: "unreachable", EvaluatedAt: at(ago(30)), Score: f64(60)},
	}
)

func fleet() *source {
	return &source{
		vulns: []store.VulnFact{
			// Open on both machines, exploited.
			{MachineID: web, Machine: "srv-web", OS: "Rocky Linux 9.6", CVE: "CVE-1", Severity: "critical", FirstSeen: ago(20), KEV: true, EPSS: f64(0.9), Package: "openssl", Score: 9.8, Fixable: true},
			{MachineID: db, Machine: "srv-db", OS: "Debian 11", CVE: "CVE-1", Severity: "critical", FirstSeen: ago(3), KEV: true, EPSS: f64(0.9), Package: "openssl", Score: 9.8},
			// Fixed four days ago after six days.
			{MachineID: web, Machine: "srv-web", OS: "Rocky Linux 9.6", CVE: "CVE-2", Severity: "high", FirstSeen: ago(10), ResolvedAt: at(ago(4))},
			// Open, but its risk is accepted on the group of srv-db.
			{MachineID: db, Machine: "srv-db", OS: "Debian 11", CVE: "CVE-3", Severity: "medium", FirstSeen: ago(40), EPSS: f64(0.1), Package: "zlib", Score: 5},
			// Open, high, the most probable after the exploited one.
			{MachineID: db, Machine: "srv-db", OS: "Debian 11", CVE: "CVE-4", Severity: "high", FirstSeen: ago(1), EPSS: f64(0.5), Package: "nginx", Score: 7.5, Fixable: true},
		},
		spans:    []store.AcceptanceSpan{{CVE: "CVE-3", GroupID: &prod, From: ago(5), To: now.AddDate(0, 1, 0)}},
		machines: fleetMachines,
		ends: map[[2]string]*time.Time{
			{"rocky", "9.6"}: at(time.Date(2032, 5, 31, 0, 0, 0, 0, time.UTC)),
			{"debian", "11"}: at(time.Date(2026, 8, 31, 0, 0, 0, 0, time.UTC)),
		},
		names:   map[uuid.UUID]string{prod: "Production"},
		members: map[uuid.UUID][]uuid.UUID{db: {prod}},
		exceptions: []store.ExceptionFact{
			{ID: uuid.New(), Kind: "waiver", Approved: true, Subject: "rule_a", MachineID: &web, Target: "srv-web", Expires: now.AddDate(0, 0, 10)},
			{ID: uuid.New(), Kind: "risk", Approved: false, Subject: "CVE-9", GroupID: &prod, Target: "Production", Expires: now.AddDate(0, 0, 3)},
			{ID: uuid.New(), Kind: "risk", Approved: true, Subject: "CVE-8", MachineID: &db, Target: "srv-db", Expires: now.AddDate(0, 3, 0)},
		},
		jobs: []store.JobFact{
			{MachineID: web, Machine: "srv-web", Kind: "evaluation", Status: "succeeded", CreatedAt: ago(1)},
			{MachineID: db, Machine: "srv-db", Kind: "evaluation", Status: "failed", CreatedAt: ago(1)},
			{MachineID: db, Machine: "srv-db", Kind: "apply", Status: "queued", CreatedAt: now},
		},
		summary: store.ComplianceSummary{
			Score: f64(70), Before: f64(65), Waived: f64(75), History: []store.DayScore{{Day: ago(1), Score: 65, Waived: 70}, {Day: now, Score: 70, Waived: 75}},
			Groups: []store.GroupScore{{ID: prod, Name: "Production", Score: f64(60), Waived: f64(70)}},
		},
	}
}

func run(t *testing.T, src Source, scope Scope, queries ...Query) []Result {
	t.Helper()
	if scope.Days == 0 {
		scope.Days = 30
	}
	scope.Now = now
	results, err := Run(context.Background(), src, scope, queries)
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range results {
		if r.Error != "" {
			t.Fatalf("query %d: %s", i, r.Error)
		}
	}
	return results
}

func values(rows []Row) map[string]float64 {
	out := map[string]float64{}
	for _, r := range rows {
		key := r.Key
		if r.Split != "" {
			key += "/" + r.Split
		}
		out[key] = r.Value
	}
	return out
}

func TestVulnerabilityIndicators(t *testing.T) {
	src := fleet()
	got := run(t, src, Scope{},
		Query{Dataset: "vulnerabilities", Measure: "cves"},
		Query{Dataset: "vulnerabilities", Measure: "cves", Filters: Filters{Exploited: new(true)}},
		Query{Dataset: "vulnerabilities", Measure: "machines"},
		Query{Dataset: "vulnerabilities", Measure: "medianFixDays"},
		Query{Dataset: "vulnerabilities", Measure: "cves", Filters: Filters{SeverityMin: "high", MinAgeDays: new(15)}},
		Query{Dataset: "vulnerabilities", Measure: "maxEpss"},
	)
	// CVE-3 is accepted, CVE-2 is fixed: CVE-1 and CVE-4 stay.
	want := []float64{2, 1, 2, 6, 1, 90}
	for i, w := range want {
		if got[i].Value == nil || *got[i].Value != w {
			t.Errorf("query %d = %v, want %v", i, got[i].Value, w)
		}
	}
	// Thirty days ago only CVE-3 was found, not yet accepted.
	if got[0].Previous == nil || *got[0].Previous != 1 {
		t.Errorf("previous = %v, want 1", got[0].Previous)
	}
	if src.reads["vulns"] != 1 {
		t.Errorf("facts read %d times, want once", src.reads["vulns"])
	}
}

func TestVulnerabilitiesDayByDay(t *testing.T) {
	got := run(t, fleet(), Scope{Days: 12}, Query{Dataset: "vulnerabilities", Measure: "cves", Dimension: "day"})[0].Rows
	if len(got) != 12 {
		t.Fatalf("%d days", len(got))
	}
	// Eleven days ago: CVE-1 and CVE-3; six days ago CVE-2 too, then CVE-3 is accepted. Today: CVE-1 and CVE-4.
	for i, want := range map[int]float64{0: 2, 5: 3, 6: 2, 11: 2} {
		if got[i].Value != want {
			t.Errorf("day %s = %v, want %v", got[i].Key, got[i].Value, want)
		}
	}
	split := run(t, fleet(), Scope{Days: 2}, Query{Dataset: "vulnerabilities", Measure: "cves", Dimension: "day", Split: "severity"})[0].Rows
	if v := values(split); v[now.Format(time.DateOnly)+"/critical"] != 1 || v[now.Format(time.DateOnly)+"/high"] != 1 {
		t.Errorf("split = %v", v)
	}
}

func TestVulnerabilitiesByMachineAndCVE(t *testing.T) {
	results := run(t, fleet(), Scope{},
		Query{Dataset: "vulnerabilities", Measure: "cves", Dimension: "machine", Split: "severity"},
		Query{Dataset: "vulnerabilities", Measure: "machines", Dimension: "cve"},
		Query{Dataset: "vulnerabilities", Measure: "cves", Dimension: "age"},
	)
	byMachine := results[0].Rows
	if byMachine[0].Label != "srv-db" || values(byMachine)[db.String()+"/high"] != 1 {
		t.Errorf("by machine = %+v", byMachine)
	}
	cves := results[1].Rows
	if len(cves) != 2 || cves[0].Key != "CVE-1" || cves[0].Attributes["kev"] != "true" || cves[0].Attributes["machines"] != "2" {
		t.Errorf("by cve = %+v", cves)
	}
	if ages := values(results[2].Rows); ages["16-30"] != 1 || ages["0-7"] != 2 {
		t.Errorf("ages = %v", ages)
	}
}

func TestScopeKeepsTheMachinesOfTheGroup(t *testing.T) {
	results := run(t, fleet(), Scope{Group: &prod},
		Query{Dataset: "vulnerabilities", Measure: "machines"},
		Query{Dataset: "machines", Measure: "machines"},
		Query{Dataset: "exceptions", Measure: "exceptions"},
		Query{Dataset: "operations", Measure: "jobs"},
		Query{Dataset: "software", Measure: "machines", Dimension: "package"},
	)
	for i, want := range []float64{1, 1, 2, 2} {
		if *results[i].Value != want {
			t.Errorf("query %d = %v, want %v", i, *results[i].Value, want)
		}
	}
	other := uuid.New()
	if rows := run(t, fleet(), Scope{Group: &other}, Query{Dataset: "software", Measure: "machines", Dimension: "package"})[0].Rows; len(rows) != 0 {
		t.Errorf("an empty group lists packages: %v", rows)
	}
}

func TestMachines(t *testing.T) {
	results := run(t, fleet(), Scope{},
		Query{Dataset: "machines", Measure: "machines", Filters: Filters{Support: "ended"}},
		Query{Dataset: "machines", Measure: "share", Filters: Filters{Evaluation: "recent"}},
		Query{Dataset: "machines", Measure: "machines", Filters: Filters{Status: "failing"}},
		Query{Dataset: "machines", Measure: "machines", Dimension: "eol"},
		Query{Dataset: "machines", Measure: "machines", Dimension: "machine", Filters: Filters{Reboot: new(true)}},
	)
	if *results[0].Value != 1 || *results[1].Value != 50 || *results[2].Value != 1 {
		t.Errorf("indicators = %v %v %v", *results[0].Value, *results[1].Value, *results[2].Value)
	}
	if eol := results[3].Rows; len(eol) != 2 || eol[0].Key != "ended" || eol[1].Key != "2032-Q2" {
		t.Errorf("eol = %+v", eol)
	}
	if rows := results[4].Rows; len(rows) != 1 || rows[0].Attributes["support"] != "supported" || rows[0].Attributes["reboot"] != "yes" {
		t.Errorf("table = %+v", rows)
	}
}

func TestExceptionsAndOperations(t *testing.T) {
	results := run(t, fleet(), Scope{},
		Query{Dataset: "exceptions", Measure: "exceptions", Dimension: "item", Filters: Filters{ExpiresDays: new(30)}},
		Query{Dataset: "exceptions", Measure: "exceptions", Filters: Filters{State: "pending"}},
		Query{Dataset: "operations", Measure: "jobs", Dimension: "day", Split: "status"},
		Query{Dataset: "operations", Measure: "jobs", Filters: Filters{Status: "running"}},
	)
	items := results[0].Rows
	if len(items) != 2 || items[0].Label != "CVE-9" || items[0].Attributes["state"] != "pending" {
		t.Errorf("expiring = %+v", items)
	}
	if *results[1].Value != 1 || *results[3].Value != 1 {
		t.Errorf("pending %v, running %v", *results[1].Value, *results[3].Value)
	}
	days := map[string]bool{}
	for _, r := range results[2].Rows {
		days[r.Key] = true
	}
	if len(days) != 30 {
		t.Errorf("%d days in the job series, want every day", len(days))
	}
}

func TestCompliance(t *testing.T) {
	results := run(t, fleet(), Scope{},
		Query{Dataset: "compliance", Measure: "score"},
		Query{Dataset: "compliance", Measure: "waivedScore", Dimension: "day"},
		Query{Dataset: "compliance", Measure: "score", Dimension: "machine"},
	)
	if *results[0].Value != 70 || *results[0].Previous != 65 {
		t.Errorf("score = %v, before %v", *results[0].Value, *results[0].Previous)
	}
	if rows := results[1].Rows; len(rows) != 2 || rows[1].Value != 75 {
		t.Errorf("waived = %+v", rows)
	}
	if rows := results[2].Rows; rows[0].Label != "srv-db" {
		t.Errorf("the least compliant machine comes first: %+v", rows)
	}
}

func TestRefusesWhatTheCatalogueDoesNotOffer(t *testing.T) {
	for name, q := range map[string]Query{
		"dataset":   {Dataset: "users", Measure: "count"},
		"measure":   {Dataset: "machines", Measure: "password"},
		"dimension": {Dataset: "machines", Measure: "machines", Dimension: "address"},
		"split":     {Dataset: "machines", Measure: "machines", Dimension: "os", Split: "os"},
		"filter":    {Dataset: "compliance", Measure: "score", Filters: Filters{Exploited: new(true)}},
		"severity":  {Dataset: "vulnerabilities", Measure: "cves", Filters: Filters{SeverityMin: "'; DROP TABLE"}},
		"status":    {Dataset: "machines", Measure: "machines", Filters: Filters{Status: "deleted"}},
		"limit":     {Dataset: "machines", Measure: "machines", Dimension: "os", Limit: 500},
	} {
		results, err := Run(context.Background(), fleet(), Scope{Days: 30, Now: now}, []Query{q})
		if err != nil || !strings.Contains(results[0].Error, "invalid card query") {
			t.Errorf("%s: %v %+v", name, err, results)
		}
	}
	if _, err := Run(context.Background(), fleet(), Scope{Days: 400, Now: now}, nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("400 days: %v", err)
	}
}

func TestCards(t *testing.T) {
	for _, d := range Defaults {
		if err := ValidateCards(d.Cards); err != nil {
			t.Errorf("default %s: %v", d.ID, err)
		}
		var queries []Query
		for _, c := range d.Cards {
			queries = append(queries, c.Queries()...)
		}
		run(t, fleet(), Scope{}, queries...)
	}
	good := Card{ID: "a", Title: "CVE", Width: 6, Visual: "bars", Query: Query{Dataset: "vulnerabilities", Measure: "cves", Dimension: "machine"}}
	for name, change := range map[string]func(*Card){
		"visual":    func(c *Card) { c.Visual = "pie3d" },
		"fit":       func(c *Card) { c.Visual = "line" },
		"indicator": func(c *Card) { c.Visual = "indicator" },
		"width":     func(c *Card) { c.Width = 5 },
		"id":        func(c *Card) { c.ID = "<script>" },
		"title":     func(c *Card) { c.Title = strings.Repeat("x", 81) },
		"untitled":  func(c *Card) { c.Title = "" },
		"key":       func(c *Card) { c.TitleKey = "error.unexpected" },
		"control":   func(c *Card) { c.Title = "a\x00b" },
		"measures":  func(c *Card) { c.ExtraMeasures = []string{"machines", "findings", "cves"} },
		"extra":     func(c *Card) { c.ExtraMeasures = []string{"medianFixDays"} },
	} {
		c := good
		change(&c)
		if err := ValidateCards([]Card{c}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s accepted", name)
		}
	}
	if err := ValidateCards([]Card{good, good}); err == nil {
		t.Error("two cards share an identifier")
	}
}
