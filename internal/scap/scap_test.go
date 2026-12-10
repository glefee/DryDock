package scap

import (
	"errors"
	"math"
	"os"
	"strings"
	"testing"
)

func open(t *testing.T, name string) *os.File {
	t.Helper()
	f, err := os.Open("testdata/" + name) //nolint:gosec // fixed test files
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func TestParseBenchmark(t *testing.T) {
	b, err := ParseBenchmark(open(t, "benchmark.xml"))
	if err != nil {
		t.Fatal(err)
	}
	if b.ID != "xccdf_org.example_benchmark_TEST" || b.Title != "Test hardening guide" || b.Version != "1.2.3" {
		t.Errorf("benchmark = %q %q %q", b.ID, b.Title, b.Version)
	}
	if len(b.Rules) != 4 || len(b.Profiles) != 2 {
		t.Fatalf("%d rules, %d profiles", len(b.Rules), len(b.Profiles))
	}

	minimal, high := b.Profiles[0], b.Profiles[1]
	if minimal.Title != "Minimal level" || minimal.Description != "First line wrapped.\n\nSecond paragraph." {
		t.Errorf("minimal = %+v", minimal)
	}
	// The banner rule is selected by default; "high" turns it off.
	if minimal.Rules != 3 || minimal.Ansible != 2 || minimal.Bash != 2 {
		t.Errorf("minimal counts = %d rules, %d ansible, %d bash", minimal.Rules, minimal.Ansible, minimal.Bash)
	}
	if high.Rules != 3 || high.Ansible != 2 || high.Bash != 2 {
		t.Errorf("high counts = %d rules, %d ansible, %d bash", high.Rules, high.Ansible, high.Bash)
	}

	root := b.Rules[0]
	if root.ID != "xccdf_org.example_rule_sshd_no_root" || root.Severity != "high" || !root.HasAnsible || !root.HasBash {
		t.Errorf("rule = %+v", root)
	}
	if root.Description != "Set PermitRootLogin no in\n\n/etc/ssh/sshd_config" || root.Rationale != "Root must not log in & be anonymous." {
		t.Errorf("rule text = %q / %q", root.Description, root.Rationale)
	}
	if banner := b.Rules[3]; banner.Severity != "unknown" || banner.HasAnsible || banner.HasBash {
		t.Errorf("banner = %+v", banner)
	}
}

func TestParseBenchmarkRefusesWhatItCannotUse(t *testing.T) {
	rule := `<Rule id="r1" severity="low"><title>t</title></Rule>`
	profile := `<Profile id="p1"><title>t</title></Profile>`
	wrap := func(ns, id, body string) string {
		return `<?xml version="1.0"?><Benchmark xmlns="` + ns + `" id="` + id + `">` + body + `</Benchmark>`
	}
	const ns = "http://checklists.nist.gov/xccdf/1.2"
	cases := map[string]string{
		"not xml":            "PK\x03\x04",
		"empty":              "",
		"truncated":          wrap(ns, "b", rule+profile)[:120],
		"another vocabulary": wrap("http://checklists.nist.gov/xccdf/1.1", "b", rule+profile),
		"no rule":            wrap(ns, "b", profile),
		"no profile":         wrap(ns, "b", rule),
		"duplicate rule":     wrap(ns, "b", rule+rule+profile),
		"duplicate profile":  wrap(ns, "b", rule+profile+profile),
		"hostile identifier": wrap(ns, "b", `<Rule id="r1; reboot"><title>t</title></Rule>`+profile),
		"hostile profile":    wrap(ns, "b", rule+`<Profile id="--fetch-remote-resources"><title>t</title></Profile>`),
		"entity":             `<?xml version="1.0"?><!DOCTYPE b [<!ENTITY x SYSTEM "file:///etc/passwd">]>` + wrap(ns, "b", `<Rule id="r1"><title>&x;</title></Rule>`+profile)[21:],
		"other charset":      `<?xml version="1.0" encoding="utf-16"?>` + wrap(ns, "b", rule+profile)[21:],
	}
	for name, doc := range cases {
		if _, err := ParseBenchmark(strings.NewReader(doc)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: error = %v, want ErrInvalid", name, err)
		}
	}
	if _, err := ParseBenchmark(strings.NewReader(wrap(ns, "b", rule+profile))); err != nil {
		t.Errorf("the minimal document is refused: %v", err)
	}
}

func TestTextIsBounded(t *testing.T) {
	doc := `<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="b"><Rule id="r1"><title>` + strings.Repeat("é", 5000) +
		`</title><description>` + strings.Repeat("word ", 5000) + `</description></Rule><Profile id="p1"/></Benchmark>`
	b, err := ParseBenchmark(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	if got := b.Rules[0]; len(got.Title) > maxTitle || len(got.Description) > maxText || !strings.HasSuffix(got.Title, "é") {
		t.Errorf("title %d bytes, description %d bytes", len(got.Title), len(got.Description))
	}
}

func TestParseResults(t *testing.T) {
	res, err := ParseResults(open(t, "results.xml"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Profile != "xccdf_org.example_profile_high" || res.Score != 50 || res.Finished.Sub(res.Started).Seconds() != 90 {
		t.Errorf("results = %+v", res)
	}
	if len(res.Rules) != 3 {
		t.Fatalf("%d rule results, want 3 without the unselected one", len(res.Rules))
	}
	if first := res.Rules[0]; first.Rule != "xccdf_org.example_rule_sshd_no_root" || first.Result != "fail" || first.Severity != "high" {
		t.Errorf("first = %+v", first)
	}
}

func TestParseResultsRefusesUnknownOutcomes(t *testing.T) {
	doc := `<TestResult xmlns="http://checklists.nist.gov/xccdf/1.2"><rule-result idref="r1"><result>owned</result></rule-result></TestResult>`
	if _, err := ParseResults(strings.NewReader(doc)); !errors.Is(err, ErrInvalid) {
		t.Errorf("error = %v, want ErrInvalid", err)
	}
	if _, err := ParseResults(strings.NewReader(`<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="b"/>`)); !errors.Is(err, ErrInvalid) {
		t.Errorf("a document without results: error = %v", err)
	}
}

// TestRealContent reads a real data stream when DRYDOCK_TEST_DATASTREAM names one.
func TestRealContent(t *testing.T) {
	path := os.Getenv("DRYDOCK_TEST_DATASTREAM")
	if path == "" {
		t.Skip("DRYDOCK_TEST_DATASTREAM is not set")
	}
	f, err := os.Open(path) //nolint:gosec // path chosen by the developer
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	b, err := ParseBenchmark(f)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s %q version %s: %d rules, %d profiles", b.ID, b.Title, b.Version, len(b.Rules), len(b.Profiles))
	for _, p := range b.Profiles {
		t.Logf("  %-70s %4d rules, %4d ansible, %4d bash  %q", p.ID, p.Rules, p.Ansible, p.Bash, p.Title)
		values := b.Values(p.ID)
		rules, _ := b.Selected(p.ID)
		for _, r := range rules {
			if r.HasAnsible {
				if _, ok := r.Ansible.Resolve(values); !ok {
					t.Errorf("%s: the Ansible fix of %s is not resolved", p.ID, r.ID)
				}
			}
		}
	}
}

func TestRulesKnowTheirGroups(t *testing.T) {
	b, err := ParseBenchmark(open(t, "benchmark.xml"))
	if err != nil {
		t.Fatal(err)
	}
	if got := b.Rules[0].Groups; len(got) != 2 || got[0] != "xccdf_org.example_group_services" || got[1] != "xccdf_org.example_group_ssh" {
		t.Errorf("groups of the nested rule = %v", got)
	}
	if got := b.Rules[1].Groups; len(got) != 1 || got[0] != "xccdf_org.example_group_services" {
		t.Errorf("groups of the rule that follows a nested group = %v", got)
	}
	if got := b.Rules[2]; len(got.Groups) != 0 || got.Weight != 1 {
		t.Errorf("top-level rule = %+v", got)
	}
}

func TestScore(t *testing.T) {
	rule := func(result string, groups ...string) Scored { return Scored{Groups: groups, Weight: 1, Result: result} }
	cases := []struct {
		name  string
		rules []Scored
		want  float64
	}{
		{"nothing", nil, 0},
		{"flat", []Scored{rule("pass"), rule("fail"), rule("pass"), rule("fail")}, 50},
		{"fixed counts as passed", []Scored{rule("fixed"), rule("fail")}, 50},
		{"errors count as failed", []Scored{rule("pass"), rule("error"), rule("unknown")}, 100.0 / 3},
		{"left out", []Scored{rule("pass"), rule("notapplicable"), rule("notchecked"), rule("informational")}, 100},
		{"only left out", []Scored{rule("notapplicable")}, 0},
		// A group weighs as much as a rule beside it, whatever it holds.
		{"groups", []Scored{rule("fail"), rule("pass", "g"), rule("pass", "g"), rule("pass", "g")}, 50},
		{"nested", []Scored{rule("pass", "a", "b"), rule("fail", "a", "b"), rule("pass", "a"), rule("fail", "c")}, 37.5},
		{"empty group ignored", []Scored{rule("pass"), rule("notapplicable", "g")}, 100},
		{"weights", []Scored{{Weight: 3, Result: "pass"}, {Weight: 1, Result: "fail"}}, 75},
		{"zero weight", []Scored{{Weight: 0, Result: "fail"}}, 0},
	}
	for _, c := range cases {
		if got := Score(c.rules); math.Abs(got-c.want) > 1e-9 {
			t.Errorf("%s: score = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestFixesAreKeptWithTheirVariables(t *testing.T) {
	b, err := ParseBenchmark(open(t, "benchmark.xml"))
	if err != nil {
		t.Fatal(err)
	}
	var minlen Rule
	for _, r := range b.Rules {
		if r.ID == "xccdf_org.example_rule_password_minlen" {
			minlen = r
		}
	}
	if len(minlen.Ansible) != 3 || minlen.Ansible[1].Sub != "xccdf_org.example_value_minlen" {
		t.Fatalf("ansible fix = %+v", minlen.Ansible)
	}
	for profile, want := range map[string]string{"xccdf_org.example_profile_minimal": "12", "xccdf_org.example_profile_high": "15"} {
		code, ok := minlen.Ansible.Resolve(b.Values(profile))
		if !ok || !strings.Contains(code, "    minlen: !!str "+want+"\n") || !strings.HasSuffix(code, "line: minlen = {{ minlen }}") {
			t.Errorf("%s: resolved = %q, %v", profile, code, ok)
		}
	}
	if code, ok := b.Rules[0].Bash.Resolve(nil); !ok || !strings.HasPrefix(code, "sed -i") {
		t.Errorf("bash fix = %q, %v", code, ok)
	}
	if _, ok := minlen.Ansible.Resolve(nil); ok {
		t.Error("a fix was resolved without the value of its variable")
	}
	hostile := map[string]string{"xccdf_org.example_value_minlen": "1\n- name: injected"}
	if _, ok := minlen.Ansible.Resolve(hostile); ok {
		t.Error("a value holding a line break was put in the code")
	}
}
