package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"drydock/internal/software"
	"drydock/internal/vercmp"
	"drydock/internal/vulnfeed"
)

// Feed is the state of a vulnerability feed.
type Feed struct {
	Name      string
	FetchedAt *time.Time
	TriedAt   *time.Time
	// Error is the code of the last failed fetch, empty after a success.
	Error      string
	Entries    int
	Ecosystems []string
}

// Feeds returns the feeds, by name.
func (s *Store) Feeds(ctx context.Context) ([]Feed, error) {
	rows, _ := s.pool.Query(ctx, `SELECT name, fetched_at, tried_at, error, entries, ecosystems FROM vuln_feeds ORDER BY name`)
	feeds, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Feed])
	if err != nil {
		return nil, fmt.Errorf("list feeds: %w", err)
	}
	return feeds, nil
}

// FailFeed records a fetch that failed; what was known is kept.
func (s *Store) FailFeed(ctx context.Context, name, code string) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO vuln_feeds (name, tried_at, error) VALUES ($1, now(), $2)
		ON CONFLICT (name) DO UPDATE SET tried_at = now(), error = EXCLUDED.error`, name, code)
	if err != nil {
		return fmt.Errorf("record feed failure: %w", err)
	}
	return nil
}

// RecordFeed notes a successful reading of a feed that keeps its own data.
func (s *Store) RecordFeed(ctx context.Context, name string, entries int) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO vuln_feeds (name, fetched_at, tried_at, error, entries) VALUES ($1, now(), now(), '', $2)
		ON CONFLICT (name) DO UPDATE SET fetched_at = now(), tried_at = now(), error = '', entries = EXCLUDED.entries`, name, entries)
	if err != nil {
		return fmt.Errorf("record feed: %w", err)
	}
	return nil
}

// Release is a distribution release present in the fleet.
type Release struct {
	OSID      string
	OSVersion string
}

// ReleasesInUse returns the releases of the machines that are not archived
// and of the images they hold.
func (s *Store) ReleasesInUse(ctx context.Context) ([]Release, error) {
	rows, _ := s.pool.Query(ctx, `
		SELECT os_id, os_version FROM machines WHERE archived_at IS NULL AND os_id <> ''
		UNION
		SELECT c.os_id, c.os_version FROM machine_image_contents c JOIN machines m ON m.id = c.machine_id
		 WHERE m.archived_at IS NULL AND c.os_id <> ''`)
	releases, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Release])
	if err != nil {
		return nil, fmt.Errorf("list releases: %w", err)
	}
	return releases, nil
}

// ReplaceAdvisories stores the advisories of a feed in place of those it
// had. The findings that rested on them go with them: they are recomputed.
func (s *Store) ReplaceAdvisories(ctx context.Context, feed string, ecosystems []string, advisories []vulnfeed.Advisory) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("replace advisories: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows := make([][]any, 0, len(advisories))
	var packages [][]any
	for _, a := range advisories {
		var published *time.Time
		if !a.Published.IsZero() {
			published = &a.Published
		}
		cves := a.CVEs
		if cves == nil {
			cves = []string{}
		}
		rows = append(rows, []any{a.ID, feed, a.Summary, a.Details, a.URL, a.Severity, a.Score, published, cves})
		for _, p := range a.Affected {
			packages = append(packages, []any{a.ID, p.Ecosystem, p.Package, p.Introduced, p.Fixed})
		}
	}
	// The advisories still listed are updated in place, so that their findings
	// stay until the next match; only those withdrawn take their findings away.
	if _, err := tx.Exec(ctx, `CREATE TEMPORARY TABLE incoming (LIKE advisories) ON COMMIT DROP`); err != nil {
		return fmt.Errorf("replace advisories: %w", err)
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"incoming"},
		[]string{"id", "feed", "summary", "details", "url", "severity", "score", "published", "cves"}, pgx.CopyFromRows(rows)); err != nil {
		return fmt.Errorf("replace advisories: %w", mapConstraint(err))
	}
	if _, err := tx.Exec(ctx, `DELETE FROM advisories a WHERE a.feed = $1 AND NOT EXISTS (SELECT 1 FROM incoming i WHERE i.id = a.id)`, feed); err != nil {
		return fmt.Errorf("replace advisories: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM advisory_packages p USING advisories a WHERE a.id = p.advisory_id AND a.feed = $1`, feed); err != nil {
		return fmt.Errorf("replace advisories: %w", err)
	}
	tag, err := tx.Exec(ctx, `
		INSERT INTO advisories SELECT * FROM incoming
		ON CONFLICT (id) DO UPDATE SET summary = EXCLUDED.summary, details = EXCLUDED.details, url = EXCLUDED.url,
		       severity = EXCLUDED.severity, score = EXCLUDED.score, published = EXCLUDED.published, cves = EXCLUDED.cves
		WHERE advisories.feed = EXCLUDED.feed`)
	if err != nil {
		return fmt.Errorf("replace advisories: %w", mapConstraint(err))
	}
	if tag.RowsAffected() != int64(len(rows)) {
		return fmt.Errorf("replace advisories: %w", ErrConflict)
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"advisory_packages"},
		[]string{"advisory_id", "ecosystem", "package", "introduced", "fixed"}, pgx.CopyFromRows(packages)); err != nil {
		return fmt.Errorf("replace advisories: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO vuln_feeds (name, fetched_at, tried_at, error, entries, ecosystems) VALUES ($1, now(), now(), '', $2, $3)
		ON CONFLICT (name) DO UPDATE SET fetched_at = now(), tried_at = now(), error = '', entries = EXCLUDED.entries, ecosystems = EXCLUDED.ecosystems`,
		feed, len(advisories), ecosystems); err != nil {
		return fmt.Errorf("replace advisories: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("replace advisories: %w", err)
	}
	return nil
}

// KnownCVEs returns the CVEs the stored advisories name.
func (s *Store) KnownCVEs(ctx context.Context) (map[string]bool, error) {
	rows, _ := s.pool.Query(ctx, `SELECT DISTINCT unnest(cves) FROM advisories`)
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("list cves: %w", err)
	}
	known := make(map[string]bool, len(list))
	for _, cve := range list {
		known[cve] = true
	}
	return known, nil
}

// ReplaceScores stores the EPSS scores of the CVEs given.
func (s *Store) ReplaceScores(ctx context.Context, scores []vulnfeed.Score) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("replace scores: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `CREATE TEMP TABLE incoming_scores (cve text PRIMARY KEY, epss real, percentile real) ON COMMIT DROP`); err != nil {
		return fmt.Errorf("replace scores: %w", err)
	}
	rows := make([][]any, 0, len(scores))
	for _, sc := range scores {
		rows = append(rows, []any{sc.CVE, sc.EPSS, sc.Percentile})
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"incoming_scores"}, []string{"cve", "epss", "percentile"}, pgx.CopyFromRows(rows)); err != nil {
		return fmt.Errorf("replace scores: %w", err)
	}
	batch := &pgx.Batch{}
	batch.Queue(`UPDATE cve_scores SET epss = NULL, percentile = NULL`)
	batch.Queue(`
		INSERT INTO cve_scores (cve, epss, percentile) SELECT cve, epss, percentile FROM incoming_scores
		ON CONFLICT (cve) DO UPDATE SET epss = EXCLUDED.epss, percentile = EXCLUDED.percentile`)
	batch.Queue(`
		INSERT INTO vuln_feeds (name, fetched_at, tried_at, error, entries) VALUES ('epss', now(), now(), '', $1)
		ON CONFLICT (name) DO UPDATE SET fetched_at = now(), tried_at = now(), error = '', entries = EXCLUDED.entries`, len(scores))
	if err := tx.SendBatch(ctx, batch).Close(); err != nil {
		return fmt.Errorf("replace scores: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("replace scores: %w", err)
	}
	return nil
}

// ReplaceExploited stores the catalogue of known exploited vulnerabilities.
func (s *Store) ReplaceExploited(ctx context.Context, list []vulnfeed.Exploited) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("replace exploited: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	batch := &pgx.Batch{}
	batch.Queue(`UPDATE cve_scores SET kev = false, kev_added = NULL, kev_name = '', ransomware = false`)
	for _, e := range list {
		var added *time.Time
		if !e.Added.IsZero() {
			added = &e.Added
		}
		batch.Queue(`
			INSERT INTO cve_scores (cve, kev, kev_added, kev_name, ransomware) VALUES ($1, true, $2, $3, $4)
			ON CONFLICT (cve) DO UPDATE SET kev = true, kev_added = EXCLUDED.kev_added, kev_name = EXCLUDED.kev_name, ransomware = EXCLUDED.ransomware`,
			e.CVE, added, e.Name, e.Ransomware)
	}
	batch.Queue(`
		INSERT INTO vuln_feeds (name, fetched_at, tried_at, error, entries) VALUES ('kev', now(), now(), '', $1)
		ON CONFLICT (name) DO UPDATE SET fetched_at = now(), tried_at = now(), error = '', entries = EXCLUDED.entries`, len(list))
	if err := tx.SendBatch(ctx, batch).Close(); err != nil {
		return fmt.Errorf("replace exploited: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("replace exploited: %w", err)
	}
	return nil
}

// Installed is what a machine carries, as the matching needs it.
type Installed struct {
	OSID      string
	OSVersion string
	// Kernel is the release of the running kernel, as "uname -r" prints it.
	Kernel   string
	Packages []software.Package
	Images   []InstalledImage
}

// InstalledImage is the content of an image of a machine.
type InstalledImage struct {
	ID        string
	Name      string
	OSID      string
	OSVersion string
	Packages  []software.Package
}

// InstalledSoftware returns the packages of a machine and of its images.
func (s *Store) InstalledSoftware(ctx context.Context, machineID uuid.UUID) (Installed, error) {
	var out Installed
	err := s.pool.QueryRow(ctx, `SELECT os_id, os_version, kernel FROM machines WHERE id = $1`, machineID).Scan(&out.OSID, &out.OSVersion, &out.Kernel)
	if errors.Is(err, pgx.ErrNoRows) {
		return Installed{}, ErrNotFound
	}
	if err != nil {
		return Installed{}, fmt.Errorf("read machine release: %w", err)
	}
	if out.Packages, err = s.Packages(ctx, machineID); err != nil {
		return Installed{}, err
	}
	rows, _ := s.pool.Query(ctx, `SELECT image_id FROM machine_image_contents WHERE machine_id = $1 ORDER BY image_id`, machineID)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return Installed{}, fmt.Errorf("list image contents: %w", err)
	}
	for _, id := range ids {
		content, err := s.ImageContent(ctx, machineID, id)
		if err != nil {
			return Installed{}, err
		}
		out.Images = append(out.Images, InstalledImage{ID: id, Name: content.Name, OSID: content.OSID, OSVersion: content.OSVersion, Packages: content.Packages})
	}
	return out, nil
}

// Candidate is an advisory that names a package of a release.
type Candidate struct {
	AdvisoryID string
	Package    string
	Introduced string
	Fixed      string
}

// Candidates returns the advisories of a release that name one of the packages.
func (s *Store) Candidates(ctx context.Context, ecosystem string, packages []string) ([]Candidate, error) {
	rows, _ := s.pool.Query(ctx, `
		SELECT advisory_id, package, introduced, fixed FROM advisory_packages WHERE ecosystem = $1 AND package = ANY($2)`, ecosystem, packages)
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Candidate])
	if err != nil {
		return nil, fmt.Errorf("list candidates: %w", err)
	}
	return list, nil
}

// Finding is an advisory that applies to a package of a machine.
type Finding struct {
	AdvisoryID string
	Package    string
	Installed  string
	// Fixed is the first fixed version, empty when there is none yet.
	Fixed string
	// ImageID and Image are set when the package is inside an image.
	ImageID string
	Image   string
	// Stack is "os", "app:<stack>" or "image".
	Stack string
}

// ReplaceFindings stores the findings of a machine in place of those it had.
func (s *Store) ReplaceFindings(ctx context.Context, machineID uuid.UUID, findings []Finding) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("replace findings: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `DELETE FROM findings WHERE machine_id = $1`, machineID); err != nil {
		return fmt.Errorf("replace findings: %w", err)
	}
	rows := make([][]any, 0, len(findings))
	for _, f := range findings {
		stack := f.Stack
		if stack == "" {
			stack = "os"
		}
		rows = append(rows, []any{machineID, f.AdvisoryID, f.Package, f.Installed, f.Fixed, f.ImageID, f.Image, stack})
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"findings"},
		[]string{"machine_id", "advisory_id", "package", "installed", "fixed", "image_id", "image", "stack"}, pgx.CopyFromRows(rows)); err != nil {
		return fmt.Errorf("replace findings: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE machines SET vulns_at = now() WHERE id = $1`, machineID); err != nil {
		return fmt.Errorf("replace findings: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		WITH found AS (
			SELECT c.cve, (array_agg(a.severity ORDER BY `+fmt.Sprintf(severityRank, "a.severity")+` DESC))[1] AS severity
			FROM findings fd JOIN advisories a ON a.id = fd.advisory_id
			CROSS JOIN LATERAL unnest(CASE WHEN cardinality(a.cves) = 0 THEN ARRAY[a.id] ELSE a.cves END) AS c(cve)
			WHERE fd.machine_id = $1 GROUP BY c.cve
		), closed AS (
			UPDATE vuln_history h SET resolved_at = now()
			WHERE h.machine_id = $1 AND h.resolved_at IS NULL AND NOT EXISTS (SELECT 1 FROM found WHERE found.cve = h.cve)
		)
		INSERT INTO vuln_history (machine_id, cve, severity, first_seen)
		SELECT $1, found.cve, found.severity, now() FROM found
		ON CONFLICT (machine_id, cve) WHERE resolved_at IS NULL DO NOTHING`, machineID); err != nil {
		return fmt.Errorf("replace findings: history: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("replace findings: %w", err)
	}
	return nil
}

// MachinesWithSoftware returns the machines whose software was collected.
func (s *Store) MachinesWithSoftware(ctx context.Context) ([]uuid.UUID, error) {
	rows, _ := s.pool.Query(ctx, `SELECT id FROM machines WHERE archived_at IS NULL AND software_at IS NOT NULL ORDER BY id`)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, fmt.Errorf("list machines with software: %w", err)
	}
	return ids, nil
}

// acceptedSQL tells whether a risk acceptance in force covers the CVE c.cve
// on the machine fd.machine_id, directly or through one of its groups.
const acceptedSQL = `EXISTS (
	SELECT 1 FROM risk_acceptances ra
	WHERE ra.cve = c.cve AND ra.approved_at IS NOT NULL AND ra.revoked_at IS NULL AND ra.expires_at > now()
	  AND (ra.machine_id = fd.machine_id OR ra.group_id IN (SELECT gm.group_id FROM machine_group_members gm WHERE gm.machine_id = fd.machine_id)))`

// findingRows lists the findings of the machines that are not archived,
// one row per CVE. An advisory that names no CVE stands under its own name.
const findingRows = `
	SELECT fd.machine_id, m.name AS machine, fd.advisory_id, fd.package, fd.installed, fd.fixed, fd.image, a.severity, a.score::float8 AS score, c.cve,
	       ` + acceptedSQL + ` AS accepted,
	       CASE fd.stack WHEN 'os' THEN 'os:' || trim(coalesce(nullif(m.os_name, ''), m.os_id) || ' ' || m.os_version) WHEN 'image' THEN 'image:' || fd.image ELSE fd.stack END AS stack
	FROM findings fd
	JOIN advisories a ON a.id = fd.advisory_id
	JOIN machines m ON m.id = fd.machine_id AND m.archived_at IS NULL
	CROSS JOIN LATERAL unnest(CASE WHEN cardinality(a.cves) = 0 THEN ARRAY[a.id] ELSE a.cves END) AS c(cve)`

const severityRank = `CASE %s WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END`

// Vulnerability is a CVE found in the fleet.
type Vulnerability struct {
	ID       string
	Severity string
	Score    float64
	// EPSS and Percentile are nil when EPSS does not know the CVE.
	EPSS       *float64
	Percentile *float64
	// Exploited reports the CVE in the catalogue of known exploited vulnerabilities.
	Exploited  bool
	Ransomware bool
	// Machines counts the machines affected, without those where the risk
	// is accepted; Accepted counts these.
	Machines int
	Accepted int
	Packages []string
	// Fixable reports that a fixed version exists for every affected package.
	Fixable bool
	// Title and Summary come from the CVE List, when its record was read;
	// Summary is the start of the description.
	Title   string
	Summary string
}

// VulnFilter narrows a list of vulnerabilities.
type VulnFilter struct {
	MachineID *uuid.UUID
	GroupID   *uuid.UUID
	// Query is matched against the CVE and the package names, lower case.
	Query     string
	Severity  string
	Exploited bool
	// Stack is a key as VulnStacks gives it: "os:Rocky Linux 9.6",
	// "app:nginx" or "image:<name>".
	Stack string
}

// ListVulnerabilities returns the CVEs found, the most urgent first: known
// exploited, then by probability of exploitation, then by severity.
func (s *Store) ListVulnerabilities(ctx context.Context, filter VulnFilter, limit int) ([]Vulnerability, error) {
	rank := fmt.Sprintf(severityRank, "f.severity")
	rows, _ := s.pool.Query(ctx, `
		WITH f AS (`+findingRows+`
			WHERE ($1::uuid IS NULL OR fd.machine_id = $1)
			  AND ($2::uuid IS NULL OR EXISTS (SELECT 1 FROM machine_group_members gm WHERE gm.machine_id = fd.machine_id AND gm.group_id = $2))
		)
		SELECT f.cve, (array_agg(f.severity ORDER BY `+rank+` DESC))[1], max(f.score), sc.epss::float8, sc.percentile::float8,
		       coalesce(sc.kev, false), coalesce(sc.ransomware, false),
		       count(DISTINCT f.machine_id) FILTER (WHERE NOT f.accepted), count(DISTINCT f.machine_id) FILTER (WHERE f.accepted),
		       (array_agg(DISTINCT f.package))[1:8], bool_and(f.fixed <> ''),
		       coalesce(r.title, ''), left(coalesce(r.description, ''), 400)
		FROM f LEFT JOIN cve_scores sc ON sc.cve = f.cve LEFT JOIN cve_records r ON r.cve = f.cve AND r.state <> 'MISSING'
		WHERE ($7 = '' OR f.stack = $7)
		GROUP BY f.cve, sc.epss, sc.percentile, sc.kev, sc.ransomware, r.title, r.description
		HAVING ($3 = '' OR strpos(lower(f.cve), $3) > 0 OR bool_or(strpos(lower(f.package), $3) > 0))
		   AND ($4 = '' OR (array_agg(f.severity ORDER BY `+rank+` DESC))[1] = $4)
		   AND (NOT $5 OR coalesce(sc.kev, false))
		ORDER BY (count(DISTINCT f.machine_id) FILTER (WHERE NOT f.accepted) = 0), coalesce(sc.kev, false) DESC, sc.epss DESC NULLS LAST,
		         max(`+rank+`) DESC, max(f.score) DESC, f.cve DESC
		LIMIT $6`, filter.MachineID, filter.GroupID, filter.Query, filter.Severity, filter.Exploited, limit, filter.Stack)
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Vulnerability])
	if err != nil {
		return nil, fmt.Errorf("list vulnerabilities: %w", err)
	}
	return list, nil
}

// VulnStack is a stack of the fleet and what it carries: the operating
// system of a release, an application, or a container image.
type VulnStack struct {
	Key string
	// Kind is "os", "app" or "image".
	Kind     string
	Name     string
	Machines int
	// BySeverity counts the CVEs by their highest severity, without
	// accepted risks; Exploited counts those known to be exploited.
	BySeverity map[string]int
	Total      int
	Exploited  int
}

// VulnStacks returns the stacks that carry vulnerabilities, the most
// exposed first.
func (s *Store) VulnStacks(ctx context.Context, groupID *uuid.UUID) ([]VulnStack, error) {
	rank := fmt.Sprintf(severityRank, "f.severity")
	rows, _ := s.pool.Query(ctx, `
		WITH f AS (`+findingRows+`
			WHERE ($1::uuid IS NULL OR EXISTS (SELECT 1 FROM machine_group_members gm WHERE gm.machine_id = fd.machine_id AND gm.group_id = $1))
		), v AS (
			SELECT f.stack, f.cve, (array_agg(f.severity ORDER BY `+rank+` DESC))[1] AS severity, coalesce(bool_or(sc.kev), false) AS kev
			FROM f LEFT JOIN cve_scores sc ON sc.cve = f.cve
			WHERE NOT f.accepted GROUP BY f.stack, f.cve
		)
		SELECT v.stack, (SELECT count(DISTINCT machine_id) FROM f WHERE f.stack = v.stack AND NOT f.accepted),
		       count(*), count(*) FILTER (WHERE v.kev),
		       count(*) FILTER (WHERE v.severity = 'critical'), count(*) FILTER (WHERE v.severity = 'high'),
		       count(*) FILTER (WHERE v.severity = 'medium'), count(*) FILTER (WHERE v.severity = 'low'),
		       count(*) FILTER (WHERE v.severity NOT IN ('critical', 'high', 'medium', 'low'))
		FROM v GROUP BY v.stack
		ORDER BY count(*) FILTER (WHERE v.kev) DESC, count(*) FILTER (WHERE v.severity = 'critical') DESC,
		         count(*) FILTER (WHERE v.severity = 'high') DESC, count(*) DESC, v.stack`, groupID)
	var out []VulnStack
	var st VulnStack
	var critical, high, medium, low, unknown int
	_, err := pgx.ForEachRow(rows, []any{&st.Key, &st.Machines, &st.Total, &st.Exploited, &critical, &high, &medium, &low, &unknown}, func() error {
		item := st
		item.BySeverity = map[string]int{"critical": critical, "high": high, "medium": medium, "low": low, "unknown": unknown}
		item.Kind, item.Name, _ = strings.Cut(item.Key, ":")
		out = append(out, item)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list vulnerable stacks: %w", err)
	}
	return out, nil
}

// AdvisoryRef is an advisory as a vulnerability shows it.
type AdvisoryRef struct {
	ID        string
	Summary   string
	Details   string
	URL       string
	Severity  string
	Score     float64
	Published *time.Time
}

// Affected is a place where a vulnerability was found.
type Affected struct {
	MachineID   uuid.UUID
	MachineName string
	AdvisoryID  string
	Package     string
	Installed   string
	Fixed       string
	Image       string
	Accepted    bool
}

// VulnerabilityDetail is a CVE with its advisories and where it was found.
type VulnerabilityDetail struct {
	Vulnerability
	ExploitedName  string
	ExploitedSince *time.Time
	Advisories     []AdvisoryRef
	Affected       []Affected
}

// Vulnerability returns a CVE found in the fleet, or ErrNotFound.
func (s *Store) Vulnerability(ctx context.Context, id string) (VulnerabilityDetail, error) {
	var out VulnerabilityDetail
	rows, _ := s.pool.Query(ctx, `
		SELECT f.machine_id, f.machine, f.advisory_id, f.package, f.installed, f.fixed, f.image, f.accepted
		FROM (`+findingRows+`) f WHERE f.cve = $1 ORDER BY f.accepted, lower(f.machine), f.image, f.package LIMIT 2000`, id)
	var err error
	if out.Affected, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Affected]); err != nil {
		return VulnerabilityDetail{}, fmt.Errorf("read vulnerability: %w", err)
	}
	if len(out.Affected) == 0 {
		return VulnerabilityDetail{}, ErrNotFound
	}
	rows, _ = s.pool.Query(ctx, `
		SELECT a.id, a.summary, a.details, a.url, a.severity, a.score::float8, a.published FROM advisories a
		WHERE (a.cves @> ARRAY[$1] OR a.id = $1) AND a.id IN (SELECT advisory_id FROM findings)
		ORDER BY a.score DESC, a.id`, id)
	if out.Advisories, err = pgx.CollectRows(rows, pgx.RowToStructByPos[AdvisoryRef]); err != nil {
		return VulnerabilityDetail{}, fmt.Errorf("read advisories: %w", err)
	}
	out.ID, out.Severity, out.Fixable = id, vulnfeed.SeverityUnknown, true
	best := -1
	for _, a := range out.Advisories {
		if r := severityOrder[a.Severity]; r > best {
			best, out.Severity = r, a.Severity
		}
		out.Score = max(out.Score, a.Score)
	}
	machines, accepted, packages := map[uuid.UUID]bool{}, map[uuid.UUID]bool{}, map[string]bool{}
	for _, a := range out.Affected {
		if a.Accepted {
			accepted[a.MachineID] = true
		} else {
			machines[a.MachineID] = true
		}
		if !packages[a.Package] {
			packages[a.Package] = true
			out.Packages = append(out.Packages, a.Package)
		}
		out.Fixable = out.Fixable && a.Fixed != ""
	}
	out.Machines, out.Accepted = len(machines), len(accepted)
	err = s.pool.QueryRow(ctx, `SELECT epss::float8, percentile::float8, kev, ransomware, kev_name, kev_added FROM cve_scores WHERE cve = $1`, id).
		Scan(&out.EPSS, &out.Percentile, &out.Exploited, &out.Ransomware, &out.ExploitedName, &out.ExploitedSince)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return VulnerabilityDetail{}, fmt.Errorf("read scores: %w", err)
	}
	return out, nil
}

var severityOrder = map[string]int{"unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// Risk acceptance states.
const (
	RiskPending  = "pending"
	RiskActive   = "active"
	RiskExpired  = "expired"
	RiskRevoked  = "revoked"
	RiskRejected = "rejected"
)

// RiskAcceptance is a CVE one accepts not to fix, for a machine or a group.
type RiskAcceptance struct {
	ID             uuid.UUID
	CVE            string
	MachineID      *uuid.UUID
	GroupID        *uuid.UUID
	Target         string
	Justification  string
	ExpiresAt      time.Time
	RequestedBy    uuid.UUID
	RequestedLabel string
	ApprovedLabel  *string
	ApprovedAt     *time.Time
	RevokedLabel   *string
	RevokedAt      *time.Time
	CreatedAt      time.Time
	State          string
}

// RiskInput is a risk acceptance someone asks for.
type RiskInput struct {
	CVE            string
	MachineID      *uuid.UUID
	GroupID        *uuid.UUID
	Justification  string
	ExpiresAt      time.Time
	RequestedBy    uuid.UUID
	RequestedLabel string
}

const riskColumns = `r.id, r.cve, r.machine_id, r.group_id, coalesce(m.name, g.name, ''), r.justification, r.expires_at, r.requested_by, r.requested_label,
	r.approved_label, r.approved_at, r.revoked_label, r.revoked_at, r.created_at,
	CASE WHEN r.revoked_at IS NOT NULL AND r.approved_at IS NULL THEN 'rejected'
	     WHEN r.revoked_at IS NOT NULL THEN 'revoked'
	     WHEN r.expires_at <= now() THEN 'expired'
	     WHEN r.approved_at IS NULL THEN 'pending'
	     ELSE 'active' END`

const riskJoins = ` FROM risk_acceptances r LEFT JOIN machines m ON m.id = r.machine_id LEFT JOIN machine_groups g ON g.id = r.group_id `

// CreateRiskAcceptance records a risk acceptance that waits for its approval.
func (s *Store) CreateRiskAcceptance(ctx context.Context, in RiskInput, event AuditEvent) (RiskAcceptance, error) {
	var id uuid.UUID
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			INSERT INTO risk_acceptances (cve, machine_id, group_id, justification, expires_at, requested_by, requested_label)
			VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`,
			in.CVE, in.MachineID, in.GroupID, in.Justification, in.ExpiresAt, in.RequestedBy, in.RequestedLabel).Scan(&id)
		if err != nil {
			return mapConstraint(err)
		}
		event.Target = in.CVE
		event.Detail = map[string]string{"risk": id.String(), "expires": in.ExpiresAt.UTC().Format(time.RFC3339)}
		return nil
	})
	if err != nil {
		return RiskAcceptance{}, passthrough("create risk acceptance", err)
	}
	return s.RiskAcceptance(ctx, id)
}

// ApproveRiskAcceptance makes a pending acceptance count. The approver is not its author.
func (s *Store) ApproveRiskAcceptance(ctx context.Context, id, approver uuid.UUID, label string, event AuditEvent) (RiskAcceptance, error) {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		var author uuid.UUID
		err := tx.QueryRow(ctx, `
			SELECT requested_by, cve FROM risk_acceptances
			WHERE id = $1 AND approved_at IS NULL AND revoked_at IS NULL AND expires_at > now() FOR UPDATE`, id).Scan(&author, &event.Target)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if author == approver {
			return ErrSamePerson
		}
		event.Detail = map[string]string{"risk": id.String()}
		_, err = tx.Exec(ctx, `UPDATE risk_acceptances SET approved_by = $2, approved_label = $3, approved_at = now() WHERE id = $1`, id, approver, label)
		return err
	})
	if err != nil {
		return RiskAcceptance{}, passthrough("approve risk acceptance", err)
	}
	return s.RiskAcceptance(ctx, id)
}

// RevokeRiskAcceptance ends an acceptance, or rejects it while it is pending.
func (s *Store) RevokeRiskAcceptance(ctx context.Context, id uuid.UUID, label string, event AuditEvent) (RiskAcceptance, error) {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `UPDATE risk_acceptances SET revoked_at = now(), revoked_label = $2 WHERE id = $1 AND revoked_at IS NULL RETURNING cve`, id, label).Scan(&event.Target)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		event.Detail = map[string]string{"risk": id.String()}
		return err
	})
	if err != nil {
		return RiskAcceptance{}, passthrough("revoke risk acceptance", err)
	}
	return s.RiskAcceptance(ctx, id)
}

// RiskAcceptance returns one risk acceptance.
func (s *Store) RiskAcceptance(ctx context.Context, id uuid.UUID) (RiskAcceptance, error) {
	rows, _ := s.pool.Query(ctx, `SELECT `+riskColumns+riskJoins+`WHERE r.id = $1`, id)
	r, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[RiskAcceptance])
	if errors.Is(err, pgx.ErrNoRows) {
		return RiskAcceptance{}, ErrNotFound
	}
	if err != nil {
		return RiskAcceptance{}, fmt.Errorf("read risk acceptance: %w", err)
	}
	return r, nil
}

// ListRiskAcceptances returns the risk acceptances, newest first; those of
// one CVE when cve is set.
func (s *Store) ListRiskAcceptances(ctx context.Context, cve string) ([]RiskAcceptance, error) {
	rows, _ := s.pool.Query(ctx, `SELECT `+riskColumns+riskJoins+`WHERE $1 = '' OR r.cve = $1 ORDER BY r.created_at DESC, r.id LIMIT 500`, cve)
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[RiskAcceptance])
	if err != nil {
		return nil, fmt.Errorf("list risk acceptances: %w", err)
	}
	return list, nil
}

// PendingUpdates returns, for the packages of a machine itself, those a
// vulnerability with a fix affects, without the vulnerabilities whose risk
// is accepted; only those of the listed CVEs when cves is not empty. The
// second result is the package manager of the machine.
func (s *Store) PendingUpdates(ctx context.Context, machineID uuid.UUID, cves []string) ([]UpdatePackage, string, error) {
	var manager string
	err := s.pool.QueryRow(ctx, `SELECT coalesce((SELECT manager FROM machine_packages WHERE machine_id = $1 LIMIT 1), '')`, machineID).Scan(&manager)
	if err != nil {
		return nil, "", fmt.Errorf("read package manager: %w", err)
	}
	rows, _ := s.pool.Query(ctx, `
		SELECT f.package, f.installed, f.fixed, f.cve FROM (`+findingRows+`) f
		WHERE f.machine_id = $1 AND f.image = '' AND f.fixed <> '' AND NOT f.accepted AND (coalesce(cardinality($2::text[]), 0) = 0 OR f.cve = ANY($2))
		ORDER BY f.package, f.cve`, machineID, cves)
	type row struct{ Package, Installed, Fixed, CVE string }
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[row])
	if err != nil {
		return nil, "", fmt.Errorf("list pending updates: %w", err)
	}
	installed, err := s.Packages(ctx, machineID)
	if err != nil {
		return nil, "", err
	}
	var out []UpdatePackage
	index := map[string]int{}
	for _, r := range found {
		i, seen := index[r.Package]
		if !seen {
			index[r.Package] = len(out)
			out = append(out, UpdatePackage{Package: r.Package, Installed: r.Installed, Fixed: r.Fixed})
			i = len(out) - 1
		}
		p := &out[i]
		// The update must reach the highest of the fixed versions.
		if c, _ := vercmp.Compare(manager, r.Fixed, p.Fixed); c > 0 {
			p.Fixed = r.Fixed
		}
		if len(p.CVEs) == 0 || p.CVEs[len(p.CVEs)-1] != r.CVE {
			p.CVEs = append(p.CVEs, r.CVE)
		}
	}
	// A fixed version already installed beside the running one, a kernel
	// for instance, waits for a reboot: an update would change nothing.
	kept := out[:0]
	for _, p := range out {
		if !fixedInstalled(manager, installed, p) {
			kept = append(kept, p)
		}
	}
	return kept, manager, nil
}

func fixedInstalled(manager string, installed []software.Package, p UpdatePackage) bool {
	for _, i := range installed {
		if i.Name == p.Package {
			if c, ok := vercmp.Compare(manager, i.EVR(), p.Fixed); ok && c >= 0 {
				return true
			}
		}
	}
	return false
}

// MachinesAffected returns the machines a vulnerability affects, where its
// risk is not accepted.
func (s *Store) MachinesAffected(ctx context.Context, cve string) ([]uuid.UUID, error) {
	rows, _ := s.pool.Query(ctx, `SELECT DISTINCT f.machine_id FROM (`+findingRows+`) f WHERE f.cve = $1 AND NOT f.accepted ORDER BY 1`, cve)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, fmt.Errorf("list affected machines: %w", err)
	}
	return ids, nil
}
