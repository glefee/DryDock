// Package vulnfeed reads the public vulnerability feeds Drydock relies on:
// the advisories of distributions in OSV format, the EPSS scores and the
// CISA catalogue of known exploited vulnerabilities. A feed comes from the
// network: every size is bounded and every text is cleaned.
package vulnfeed

import (
	"archive/zip"
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"drydock/internal/cvss"
)

// Limits on a feed.
const (
	maxEntries      = 600000
	maxEntryBytes   = 8 << 20
	maxUnzipped     = 4 << 30
	maxAffected     = 20000
	maxText         = 2000
	maxSummary      = 300
	maxCatalogBytes = 64 << 20
	maxScores       = 2000000
)

// ErrInvalid reports a feed that is not what its name says.
var ErrInvalid = errors.New("not a usable vulnerability feed")

var (
	cveRE     = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,9}$`)
	cveInID   = regexp.MustCompile(`CVE-[0-9]{4}-[0-9]{4,9}$`)
	idRE      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:._-]{2,79}$`)
	packageRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._:@-]{0,199}$`)
	bugfixRE  = regexp.MustCompile(`^(AL|RL|RH)[BE]A-`)
	versionRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._:~^-]{0,199}$`)
)

// Severities, from the least to the most serious.
const (
	SeverityUnknown  = "unknown"
	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"
)

// Affected says which versions of a package of a distribution release an
// advisory covers.
type Affected struct {
	// Ecosystem is the release, "Rocky Linux:9" or "Debian:12".
	Ecosystem string
	Package   string
	// Introduced is the first affected version, "0" for all.
	Introduced string
	// Fixed is the first version that is not affected; empty when the
	// distribution has published no fix.
	Fixed string
}

// Advisory is a security advisory of a distribution.
type Advisory struct {
	ID        string
	Summary   string
	Details   string
	URL       string
	Published time.Time
	Modified  time.Time
	// CVEs are the vulnerabilities the advisory fixes or describes.
	CVEs []string
	// Score is the CVSS 3 base score, 0 when the feed gives no vector.
	Score    float64
	Severity string
	Affected []Affected
}

type osvEntry struct {
	ID        string   `json:"id"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
	Published string   `json:"published"`
	Modified  string   `json:"modified"`
	Withdrawn string   `json:"withdrawn"`
	Aliases   []string `json:"aliases"`
	Upstream  []string `json:"upstream"`
	Related   []string `json:"related"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	References []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"references"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		EcosystemSpecific struct {
			Urgency string `json:"urgency"`
		} `json:"ecosystem_specific"`
		Ranges []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced string `json:"introduced"`
				Fixed      string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

// ReadOSV reads an "all.zip" of OSV and calls visit for each advisory that
// is not withdrawn and covers a release keep accepts. Entries it cannot
// read are skipped: one malformed advisory does not hide the others.
func ReadOSV(r io.ReaderAt, size int64, keep func(ecosystem string) bool, visit func(Advisory) error) error {
	archive, err := zip.NewReader(r, size)
	if err != nil || len(archive.File) == 0 || len(archive.File) > maxEntries {
		return ErrInvalid
	}
	var total uint64
	read := 0
	for _, file := range archive.File {
		if !strings.HasSuffix(file.Name, ".json") || file.UncompressedSize64 > maxEntryBytes {
			continue
		}
		if total += file.UncompressedSize64; total > maxUnzipped {
			return ErrInvalid
		}
		advisory, ok := readEntry(file, keep)
		if !ok {
			continue
		}
		read++
		if err := visit(advisory); err != nil {
			return err
		}
	}
	if read == 0 {
		return ErrInvalid
	}
	return nil
}

func readEntry(file *zip.File, keep func(string) bool) (Advisory, bool) {
	body, err := file.Open()
	if err != nil {
		return Advisory{}, false
	}
	defer func() { _ = body.Close() }()
	var entry osvEntry
	// The size in the archive header is a claim: the read is bounded too.
	if err := json.NewDecoder(io.LimitReader(body, maxEntryBytes)).Decode(&entry); err != nil {
		return Advisory{}, false
	}
	if entry.Withdrawn != "" || !idRE.MatchString(entry.ID) || len(entry.Affected) > maxAffected {
		return Advisory{}, false
	}
	out := Advisory{ID: entry.ID, Summary: clean(entry.Summary, maxSummary), Details: clean(entry.Details, maxText), Severity: SeverityUnknown}
	out.Published, _ = time.Parse(time.RFC3339, entry.Published)
	out.Modified, _ = time.Parse(time.RFC3339, entry.Modified)

	seen := map[string]bool{}
	add := func(id string) {
		if cveRE.MatchString(id) && !seen[id] {
			seen[id] = true
			out.CVEs = append(out.CVEs, id)
		}
	}
	// "DEBIAN-CVE-2024-1234" and "ALPINE-CVE-2024-1234" name their CVE.
	add(cveInID.FindString(entry.ID))
	for _, list := range [][]string{entry.Upstream, entry.Aliases, entry.Related} {
		for _, id := range list {
			add(id)
		}
	}
	// Bug fix and enhancement advisories of the RHEL family name no CVE:
	// they are not vulnerabilities.
	if len(out.CVEs) == 0 && bugfixRE.MatchString(entry.ID) {
		return Advisory{}, false
	}
	for _, s := range entry.Severity {
		if score, ok := cvss.Base(s.Score); ok && s.Type == "CVSS_V3" && score >= out.Score {
			out.Score, out.Severity = score, cvss.Rating(score)
		}
	}
	if out.Severity == SeverityUnknown || out.Severity == cvss.None {
		out.Severity = vendorSeverity(entry.Summary)
	}
	for _, ref := range entry.References {
		if ref.Type == "ADVISORY" && strings.HasPrefix(ref.URL, "https://") && len(ref.URL) <= 300 && !strings.ContainsAny(ref.URL, " \"<>\n") {
			out.URL = ref.URL
			break
		}
	}
	for _, a := range entry.Affected {
		if !keep(a.Package.Ecosystem) || !packageRE.MatchString(a.Package.Name) {
			continue
		}
		// Debian rates "unimportant" what it does not hold for a security
		// problem in its package: a disputed report, or code it does not build.
		if a.EcosystemSpecific.Urgency == "unimportant" {
			continue
		}
		for _, r := range a.Ranges {
			if r.Type != "ECOSYSTEM" {
				continue
			}
			affected := Affected{Ecosystem: a.Package.Ecosystem, Package: a.Package.Name, Introduced: "0"}
			valid := true
			for _, e := range r.Events {
				switch {
				case e.Introduced != "" && e.Introduced != "0":
					affected.Introduced = e.Introduced
					valid = valid && versionRE.MatchString(e.Introduced)
				case e.Fixed != "":
					affected.Fixed = e.Fixed
					valid = valid && versionRE.MatchString(e.Fixed)
				}
			}
			if valid {
				out.Affected = append(out.Affected, affected)
			}
		}
	}
	return out, len(out.Affected) > 0
}

// vendorSeverity reads the rating a Red Hat style summary starts with:
// "Important: openssl security update".
func vendorSeverity(summary string) string {
	rating, _, found := strings.Cut(summary, ":")
	if !found {
		return SeverityUnknown
	}
	switch strings.ToLower(strings.TrimSpace(rating)) {
	case "critical":
		return SeverityCritical
	case "important":
		return SeverityHigh
	case "moderate":
		return SeverityMedium
	case "low":
		return SeverityLow
	}
	return SeverityUnknown
}

// clean keeps printable text, on one line for a summary, bounded.
func clean(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if (r < 0x20 && r != '\n') || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.TrimSpace(s)
	if limit == maxSummary {
		s = strings.Join(strings.Fields(s), " ")
	}
	if len(s) > limit {
		s = strings.ToValidUTF8(s[:limit], "")
	}
	return s
}

// Exploited is an entry of the CISA known exploited vulnerabilities catalogue.
type Exploited struct {
	CVE   string
	Name  string
	Added time.Time
	// Ransomware reports a known use in ransomware campaigns.
	Ransomware bool
}

// ReadKEV reads the CISA catalogue.
func ReadKEV(r io.Reader) ([]Exploited, error) {
	var doc struct {
		Vulnerabilities []struct {
			CVE        string `json:"cveID"`
			Name       string `json:"vulnerabilityName"`
			Added      string `json:"dateAdded"`
			Ransomware string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(io.LimitReader(r, maxCatalogBytes)).Decode(&doc); err != nil || len(doc.Vulnerabilities) == 0 {
		return nil, ErrInvalid
	}
	out := make([]Exploited, 0, len(doc.Vulnerabilities))
	for _, v := range doc.Vulnerabilities {
		if !cveRE.MatchString(v.CVE) {
			continue
		}
		added, _ := time.Parse("2006-01-02", v.Added)
		out = append(out, Exploited{CVE: v.CVE, Name: clean(v.Name, maxSummary), Added: added, Ransomware: strings.EqualFold(v.Ransomware, "Known")})
	}
	if len(out) == 0 {
		return nil, ErrInvalid
	}
	return out, nil
}

// Score is the EPSS estimate for a CVE: the probability of exploitation in
// the next 30 days, and where it stands among all CVEs.
type Score struct {
	CVE        string
	EPSS       float64
	Percentile float64
}

// ReadEPSS reads the gzipped CSV of EPSS and calls visit for each CVE keep accepts.
func ReadEPSS(r io.Reader, keep func(cve string) bool, visit func(Score)) error {
	unzipped, err := gzip.NewReader(r)
	if err != nil {
		return ErrInvalid
	}
	scanner := bufio.NewScanner(io.LimitReader(unzipped, maxCatalogBytes))
	lines, kept := 0, 0
	for scanner.Scan() {
		if lines++; lines > maxScores {
			return ErrInvalid
		}
		fields := strings.Split(scanner.Text(), ",")
		if len(fields) != 3 || !cveRE.MatchString(fields[0]) {
			continue
		}
		epss, err1 := strconv.ParseFloat(fields[1], 64)
		percentile, err2 := strconv.ParseFloat(fields[2], 64)
		if err1 != nil || err2 != nil || epss < 0 || epss > 1 || percentile < 0 || percentile > 1 {
			continue
		}
		kept++
		if keep(fields[0]) {
			visit(Score{CVE: fields[0], EPSS: epss, Percentile: percentile})
		}
	}
	if scanner.Err() != nil || kept == 0 {
		return ErrInvalid
	}
	return nil
}

// Release names the OSV feed and the ecosystem of a distribution release:
// "Rocky Linux" and "Rocky Linux:9" for rocky 9.8. It reports false for a
// distribution Drydock has no advisories for.
func Release(osID, osVersion string) (feed, ecosystem string, ok bool) {
	major, rest, _ := strings.Cut(osVersion, ".")
	if _, err := strconv.Atoi(major); err != nil {
		return "", "", false
	}
	switch osID {
	case "rocky":
		return "Rocky Linux", "Rocky Linux:" + major, true
	case "almalinux":
		return "AlmaLinux", "AlmaLinux:" + major, true
	case "debian":
		return "Debian", "Debian:" + major, true
	case "alpine":
		minor, _, _ := strings.Cut(rest, ".")
		if _, err := strconv.Atoi(minor); err != nil {
			return "", "", false
		}
		return "Alpine", fmt.Sprintf("Alpine:v%s.%s", major, minor), true
	}
	return "", "", false
}

// MatchName returns the name advisories of a package manager use for a
// package: the binary name for rpm, the source package for deb and apk.
func MatchName(manager, name, source string) string {
	if manager != "rpm" && source != "" {
		return source
	}
	return name
}
