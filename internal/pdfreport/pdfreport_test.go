package pdfreport

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"testing"
	"time"

	"github.com/google/uuid"

	"drydock/internal/store"
)

func sample(rules int) Input {
	previous := uuid.New()
	r := store.Report{
		ID: uuid.MustParse("6f1c1d0e-7c55-4d5e-9b37-1f0a7f2b9a10"), MachineName: "srv-web-01", BaselineName: "ANSSI BP-028 (Rocky Linux 9)",
		ProfileID: "xccdf_org.ssgproject.content_profile_anssi_bp28_high", ProfileTitle: "ANSSI-BP-028 (high)",
		Score: 81.25, RawScore: 76.5, Passed: 52, Failed: 9, Waived: 2, Other: 4, PreviousID: &previous, Regressions: 1, Fixed: 3,
		FinishedAt: time.Date(2026, 12, 8, 16, 37, 0, 0, time.UTC),
	}
	severities := []string{"high", "medium", "low", "unknown", "info"}
	results := []string{"pass", "pass", "fail", "pass", "notapplicable", "pass", "notchecked", "pass"}
	for i := range rules {
		rr := store.RuleResult{
			RuleID:   fmt.Sprintf("xccdf_org.ssgproject.content_rule_sysctl_kernel_param_%03d", i),
			Title:    fmt.Sprintf("Règle n° %d : vérifier que le paramètre du noyau est réglé « comme il faut » (%s)", i, "é à ç œ ß ü"),
			Severity: severities[i%len(severities)],
			Result:   results[i%len(results)],
		}
		if i == 2 {
			rr.Previous = "pass"
		}
		if i == 10 {
			rr.Waiver = &store.WaiverRef{Justification: "Le service d'impression exige ce réglage jusqu'à sa migration, prévue au premier trimestre.", ExpiresAt: time.Date(2027, 3, 31, 0, 0, 0, 0, time.UTC), ApprovedBy: "Zoé Garnier"}
		}
		r.Rules = append(r.Rules, rr)
	}
	// A title from a hostile baseline: controls, a PDF operator, an emoji.
	if rules > 0 {
		r.Rules[0].Title = "Bad\x00title ) Tj (injected) Tj \u202e\U0001F600 end"
	}
	paris, _ := time.LoadLocation("Europe/Paris")
	return Input{
		Report: r, Language: "fr", Location: paris, GeneratedAt: time.Date(2026, 12, 8, 17, 0, 0, 0, time.UTC), GeneratedBy: "Alice Martin", Version: "test",
		Machine: store.Machine{Address: "10.0.0.5", Port: 22, OSName: "Rocky Linux", OSVersion: "9.6", Kernel: "5.14.0-570.el9.x86_64", Groups: []store.GroupRef{{Name: "web"}}},
	}
}

func TestRender(t *testing.T) {
	for _, lang := range []string{"fr", "en", "de"} {
		in := sample(120)
		in.Language = lang
		var b bytes.Buffer
		if err := Render(&b, in); err != nil {
			t.Fatalf("%s: %v", lang, err)
		}
		if !bytes.HasPrefix(b.Bytes(), []byte("%PDF-")) {
			t.Fatalf("%s: not a PDF", lang)
		}
		pages := len(regexp.MustCompile(`/Type /Page\b[^s]`).FindAll(b.Bytes(), -1))
		if pages < 3 {
			t.Errorf("%s: %d pages for 120 rules, want several", lang, pages)
		}
		if bytes.Contains(b.Bytes(), []byte("(injected)")) {
			t.Errorf("%s: text written as a PDF string", lang)
		}
		if path := os.Getenv("PDFREPORT_OUT"); path != "" {
			_ = os.WriteFile(fmt.Sprintf("%s-%s.pdf", path, lang), b.Bytes(), 0o600) //nolint:gosec // a path the developer sets to look at the output
		}
	}
}

func TestRenderEmpty(t *testing.T) {
	in := sample(0)
	in.Location = nil
	var b bytes.Buffer
	if err := Render(&b, in); err != nil {
		t.Fatal(err)
	}
}

func TestCleanDropsControlCharacters(t *testing.T) {
	got := clean("srv\x00-01\x1b[31m\u202e\u200b\nnext\tline")
	if want := "srv-01[31m next line"; got != want {
		t.Errorf("clean = %q, want %q", got, want)
	}
}
