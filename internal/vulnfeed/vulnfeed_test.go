package vulnfeed_test

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"drydock/internal/vulnfeed"
	"drydock/internal/vulnfeed/feedtest"
)

func all(string) bool { return true }

func advisories(t *testing.T, feed string, keep func(string) bool) map[string]vulnfeed.Advisory {
	t.Helper()
	archive, err := feedtest.Archive(feed)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]vulnfeed.Advisory{}
	err = vulnfeed.ReadOSV(bytes.NewReader(archive), int64(len(archive)), keep, func(a vulnfeed.Advisory) error {
		out[a.ID] = a
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestReadOSV(t *testing.T) {
	rocky := advisories(t, "Rocky Linux", all)
	if len(rocky) != 3 {
		t.Fatalf("advisories = %d, want 3: the withdrawn one is left out", len(rocky))
	}
	nginx := rocky["RLSA-2026:0101"]
	if nginx.Severity != "critical" || nginx.Score != 9.8 || len(nginx.CVEs) != 1 || nginx.CVEs[0] != "CVE-2026-0001" || len(nginx.Affected) != 4 ||
		nginx.URL != "https://errata.rockylinux.org/RLSA-2026:0101" || nginx.Summary != "Critical: nginx security update" || nginx.Published.IsZero() {
		t.Errorf("nginx advisory = %+v", nginx)
	}
	if a := nginx.Affected[0]; a != (vulnfeed.Affected{Ecosystem: "Rocky Linux:9", Package: "nginx", Introduced: "0", Fixed: "1:1.20.1-22.el9_6"}) {
		t.Errorf("affected = %+v", a)
	}
	if bash := rocky["RLSA-2026:0102"]; bash.Severity != "low" || len(bash.CVEs) != 2 {
		t.Errorf("bash advisory = %+v", bash)
	}

	only9 := advisories(t, "Rocky Linux", func(e string) bool { return e == "Rocky Linux:9" })
	if got := only9["RLSA-2026:0101"].Affected; len(got) != 2 {
		t.Errorf("affected kept for one release = %+v", got)
	}
	debian := advisories(t, "Debian", all)
	unfixed := debian["DEBIAN-CVE-2026-0007"]
	// The entry Debian rates "unimportant" is left out.
	if len(unfixed.Affected) != 2 {
		t.Fatalf("affected = %+v", unfixed.Affected)
	}
	if len(unfixed.CVEs) != 1 || unfixed.Affected[0].Fixed != "" || unfixed.Affected[1].Fixed != "1:1.3.dfsg-4" || unfixed.Severity != "unknown" {
		t.Errorf("unfixed advisory = %+v", unfixed)
	}
}

func TestReadOSVRefusesWhatIsNotAFeed(t *testing.T) {
	visit := func(vulnfeed.Advisory) error { return nil }
	for name, raw := range map[string][]byte{"empty": nil, "html": []byte("<html>not found</html>")} {
		if err := vulnfeed.ReadOSV(bytes.NewReader(raw), int64(len(raw)), all, visit); !errors.Is(err, vulnfeed.ErrInvalid) {
			t.Errorf("%s: error = %v, want ErrInvalid", name, err)
		}
	}
	var out bytes.Buffer
	archive := zip.NewWriter(&out)
	for name, body := range map[string]string{
		"junk.json":    "{not json",
		"hostile.json": `{"id": "X-1 <script>", "affected": [{"package": {"name": "a", "ecosystem": "E:1"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}`,
		"shell.json":   `{"id": "X-2", "affected": [{"package": {"name": "a; reboot", "ecosystem": "E:1"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0 && id"}]}]}]}`,
		"readme.txt":   "not an advisory",
	} {
		file, _ := archive.Create(name)
		_, _ = file.Write([]byte(body))
	}
	_ = archive.Close()
	if err := vulnfeed.ReadOSV(bytes.NewReader(out.Bytes()), int64(out.Len()), all, visit); !errors.Is(err, vulnfeed.ErrInvalid) {
		t.Errorf("an archive without one usable advisory: error = %v", err)
	}
}

func TestReadKEVAndEPSS(t *testing.T) {
	server := httptest.NewServer(feedtest.Handler())
	defer server.Close()
	resp, err := server.Client().Get(server.URL + "/kev.json")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	kev, err := vulnfeed.ReadKEV(resp.Body)
	if err != nil || len(kev) != 2 || kev[0].CVE != "CVE-2026-0001" || !kev[0].Ransomware || kev[1].Ransomware || kev[0].Added.IsZero() {
		t.Fatalf("kev = %+v, %v", kev, err)
	}
	if _, err := vulnfeed.ReadKEV(strings.NewReader(`{"vulnerabilities": [{"cveID": "not-a-cve"}]}`)); !errors.Is(err, vulnfeed.ErrInvalid) {
		t.Errorf("a catalogue without a CVE: error = %v", err)
	}

	scores, err := server.Client().Get(server.URL + "/epss.csv.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = scores.Body.Close() }()
	got := map[string]vulnfeed.Score{}
	err = vulnfeed.ReadEPSS(scores.Body, func(cve string) bool { return cve != "CVE-2019-9999" }, func(s vulnfeed.Score) { got[s.CVE] = s })
	if err != nil || len(got) != 4 || got["CVE-2026-0001"].EPSS != 0.9421 || got["CVE-2026-0001"].Percentile != 0.9987 {
		t.Fatalf("scores = %+v, %v", got, err)
	}
	var junk bytes.Buffer
	zipped := gzip.NewWriter(&junk)
	_, _ = zipped.Write([]byte("cve,epss,percentile\nCVE-2026-0001,7,0.5\nnope,0.1,0.1\n"))
	_ = zipped.Close()
	if err := vulnfeed.ReadEPSS(&junk, all, func(vulnfeed.Score) {}); !errors.Is(err, vulnfeed.ErrInvalid) {
		t.Errorf("scores out of range: error = %v", err)
	}
	if err := vulnfeed.ReadEPSS(strings.NewReader("plain text"), all, func(vulnfeed.Score) {}); !errors.Is(err, vulnfeed.ErrInvalid) {
		t.Errorf("not gzip: error = %v", err)
	}
}

func TestRelease(t *testing.T) {
	for in, want := range map[[2]string][2]string{
		{"rocky", "9.8"}:      {"Rocky Linux", "Rocky Linux:9"},
		{"almalinux", "10.1"}: {"AlmaLinux", "AlmaLinux:10"},
		{"debian", "12"}:      {"Debian", "Debian:12"},
		{"alpine", "3.20.3"}:  {"Alpine", "Alpine:v3.20"},
	} {
		feed, ecosystem, ok := vulnfeed.Release(in[0], in[1])
		if !ok || feed != want[0] || ecosystem != want[1] {
			t.Errorf("Release(%v) = %q, %q, %v", in, feed, ecosystem, ok)
		}
	}
	for _, in := range [][2]string{{"rhel", "9.4"}, {"rocky", ""}, {"alpine", "3"}, {"debian", "sid"}, {"", "1"}} {
		if _, _, ok := vulnfeed.Release(in[0], in[1]); ok {
			t.Errorf("Release(%v) is supported", in)
		}
	}
	if vulnfeed.MatchName("rpm", "openssl-libs", "openssl") != "openssl-libs" || vulnfeed.MatchName("deb", "libssl3", "openssl") != "openssl" || vulnfeed.MatchName("apk", "musl", "") != "musl" {
		t.Error("the name advisories use is wrong")
	}
}

// TestRealFeeds reads feeds downloaded by the developer.
func TestRealFeeds(t *testing.T) {
	dir := os.Getenv("DRYDOCK_TEST_FEEDS")
	if dir == "" {
		t.Skip("DRYDOCK_TEST_FEEDS is not set")
	}
	for _, name := range []string{"RockyLinux", "AlmaLinux", "Debian", "Alpine"} {
		f, err := os.Open(dir + "/" + name + ".zip") //nolint:gosec // path chosen by the developer
		if err != nil {
			t.Fatal(err)
		}
		info, _ := f.Stat()
		count, rows, unfixed, cves := 0, 0, 0, 0
		severities := map[string]int{}
		err = vulnfeed.ReadOSV(f, info.Size(), all, func(a vulnfeed.Advisory) error {
			count++
			rows += len(a.Affected)
			cves += len(a.CVEs)
			severities[a.Severity]++
			for _, x := range a.Affected {
				if x.Fixed == "" {
					unfixed++
				}
			}
			return nil
		})
		_ = f.Close()
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		t.Logf("%s: %d advisories, %d affected rows (%d unfixed), %d CVE links, severities %v", name, count, rows, unfixed, cves, severities)
	}
}

func TestReadEOL(t *testing.T) {
	server := httptest.NewServer(feedtest.Handler())
	defer server.Close()
	resp, err := server.Client().Get(server.URL + "/eol/rocky-linux/")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	cycles, err := vulnfeed.ReadEOL(resp.Body)
	if err != nil || len(cycles) != 3 || cycles[1].Name != "9" || cycles[1].EOL.Format("2006-01-02") != "2032-05-31" || cycles[1].Latest != "9.9" || cycles[1].ActiveSupport.IsZero() {
		t.Fatalf("cycles = %+v, %v", cycles, err)
	}
	for name, body := range map[string]string{"empty": "", "no release": `{"result": {"releases": []}}`, "html": "<html>"} {
		if _, err := vulnfeed.ReadEOL(strings.NewReader(body)); !errors.Is(err, vulnfeed.ErrInvalid) {
			t.Errorf("%s: error = %v", name, err)
		}
	}
	for in, want := range map[[2]string][2]string{
		{"rocky", "9.8"}:     {"rocky-linux", "9"},
		{"alpine", "3.20.3"}: {"alpine-linux", "3.20"},
		{"ubuntu", "24.04"}:  {"ubuntu", "24.04"},
		{"debian", "12"}:     {"debian", "12"},
	} {
		product, cycle, ok := vulnfeed.Product(in[0], in[1])
		if !ok || product != want[0] || cycle != want[1] {
			t.Errorf("Product(%v) = %q, %q, %v", in, product, cycle, ok)
		}
	}
	for _, in := range [][2]string{{"plan9", "4"}, {"rocky", ""}, {"alpine", "3"}} {
		if _, _, ok := vulnfeed.Product(in[0], in[1]); ok {
			t.Errorf("Product(%v) is known", in)
		}
	}
}
