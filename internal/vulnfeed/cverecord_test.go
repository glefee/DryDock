package vulnfeed

import (
	"os"
	"strings"
	"testing"
)

func TestReadCVERecord(t *testing.T) {
	file, err := os.Open("testdata/CVE-2025-39964.json")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	r, err := ReadCVERecord(file, "CVE-2025-39964")
	if err != nil {
		t.Fatal(err)
	}
	if r.State != "PUBLISHED" || r.Assigner != "Linux" || r.Title != "crypto: af_alg - Disallow concurrent writes in af_alg_sendmsg" {
		t.Errorf("record = %+v", r)
	}
	if !strings.HasPrefix(r.Description, "In the Linux kernel, the following vulnerability has been resolved:\n\ncrypto: af_alg") {
		t.Errorf("description = %q", r.Description)
	}
	if r.Published == nil || r.Published.Format("2006-01-02") != "2025-10-13" || len(r.References) != 7 {
		t.Errorf("published = %v, references = %d", r.Published, len(r.References))
	}
}

func TestReadCVERecordRefuses(t *testing.T) {
	for name, c := range map[string]struct{ cve, body string }{
		"other cve":  {"CVE-2025-0001", `{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2025-0002","state":"PUBLISHED"}}`},
		"not record": {"CVE-2025-0001", `{"dataType":"CVE_LIST","cveMetadata":{"cveId":"CVE-2025-0001","state":"PUBLISHED"}}`},
		"bad state":  {"CVE-2025-0001", `{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2025-0001","state":"RESERVED"}}`},
		"bad id":     {"CVE-25-1", `{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-25-1","state":"PUBLISHED"}}`},
		"not json":   {"CVE-2025-0001", `<html>`},
		"too large":  {"CVE-2025-0001", `{"x":"` + strings.Repeat("a", MaxRecordBytes) + `"}`},
	} {
		if _, err := ReadCVERecord(strings.NewReader(c.body), c.cve); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestReadCVERecordCleans(t *testing.T) {
	//nolint:gosec // G101: a URL with a password, which the reader must drop
	body := `{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2025-0001","state":"PUBLISHED","assignerShortName":"acme"},
	"containers":{"cna":{"title":"Title\u202e with   spaces\n","descriptions":[{"lang":"fr","value":"Texte"},{"lang":"en","value":"Line\u0000 one\u200b\n\n\n\nline two"}],
	"problemTypes":[{"descriptions":[{"cweId":"CWE-79","description":"CWE-79 Improper Neutralization"},{"cweId":"79; drop","description":"x"}]}],
	"references":[{"url":"javascript:alert(1)"},{"url":"https://user:pw@example.org/"},{"url":"https://example.org/a","tags":["patch"]},{"url":"https://example.org/a"}]},
	"adp":[{"problemTypes":[{"descriptions":[{"cweId":"CWE-79","description":"dup"},{"cweId":"CWE-416","description":"CWE-416 Use After Free"}]}]}]}}`
	r, err := ReadCVERecord(strings.NewReader(body), "CVE-2025-0001")
	if err != nil {
		t.Fatal(err)
	}
	if r.Title != "Title with spaces" || r.Description != "Line one\n\nline two" {
		t.Errorf("title = %q, description = %q", r.Title, r.Description)
	}
	if len(r.Weaknesses) != 2 || r.Weaknesses[0] != (Weakness{ID: "CWE-79", Name: "Improper Neutralization"}) || r.Weaknesses[1].ID != "CWE-416" {
		t.Errorf("weaknesses = %+v", r.Weaknesses)
	}
	if len(r.References) != 1 || r.References[0].URL != "https://example.org/a" || r.References[0].Tags[0] != "patch" {
		t.Errorf("references = %+v", r.References)
	}
}

func TestReadCVERecordRejected(t *testing.T) {
	body := `{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2025-0003","state":"REJECTED"},
	"containers":{"cna":{"rejectedReasons":[{"lang":"en","value":"This candidate was withdrawn as a duplicate."}]}}}`
	r, err := ReadCVERecord(strings.NewReader(body), "CVE-2025-0003")
	if err != nil || r.State != "REJECTED" || r.Description != "This candidate was withdrawn as a duplicate." {
		t.Errorf("record = %+v, %v", r, err)
	}
}
