package vulnfeed

import (
	"os"
	"strings"
	"testing"
)

// FuzzFeeds feeds the readers of the public feeds whatever a hostile mirror could serve.
func FuzzFeeds(f *testing.F) {
	f.Add(`{"vulnerabilities": [{"cveID": "CVE-2026-0001", "dateAdded": "2026-01-02"}]}`)
	f.Add("#model_version:v2025\ncve,epss,percentile\nCVE-2026-0001,0.5,0.9\n")
	f.Add(`[{"cycle": "9", "eol": "2032-05-31"}]`)
	if seed, err := os.ReadFile("testdata/CVE-2025-39964.json"); err == nil {
		f.Add(string(seed))
	}
	f.Fuzz(func(t *testing.T, text string) {
		_, _ = ReadKEV(strings.NewReader(text))
		_ = ReadEPSS(strings.NewReader(text), func(string) bool { return true }, func(Score) {})
		_, _ = ReadEOL(strings.NewReader(text))
		_, _ = ReadCVERecord(strings.NewReader(text), "CVE-2025-39964")
	})
}
