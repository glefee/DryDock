package store

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// VulnFact is a CVE found on a machine, open or resolved.
type VulnFact struct {
	MachineID  uuid.UUID
	Machine    string
	OS         string
	CVE        string
	Severity   string
	FirstSeen  time.Time
	ResolvedAt *time.Time
	KEV        bool
	EPSS       *float64
	// Package, Score and Fixable are known while the CVE is open.
	Package string
	Score   float64
	Fixable bool
}

// AcceptanceSpan is when an approved risk acceptance covered a CVE.
type AcceptanceSpan struct {
	CVE       string
	MachineID *uuid.UUID
	GroupID   *uuid.UUID
	From      time.Time
	To        time.Time
}

// VulnFacts returns the CVEs of the machines in service still open, or
// resolved since the given time, and the risk acceptances of that period.
func (s *Store) VulnFacts(ctx context.Context, since time.Time) ([]VulnFact, []AcceptanceSpan, error) {
	var facts []VulnFact
	var spans []AcceptanceSpan
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		rows, _ := tx.Query(ctx, `
			WITH cur AS (
				SELECT fd.machine_id, c.cve, min(fd.package) AS package, max(a.score)::float8 AS score, bool_and(fd.fixed <> '') AS fixable
				FROM findings fd JOIN advisories a ON a.id = fd.advisory_id
				CROSS JOIN LATERAL unnest(CASE WHEN cardinality(a.cves) = 0 THEN ARRAY[a.id] ELSE a.cves END) AS c(cve)
				GROUP BY fd.machine_id, c.cve
			)
			SELECT h.machine_id, m.name, trim(coalesce(nullif(m.os_name, ''), m.os_id) || ' ' || m.os_version), h.cve, h.severity,
			       h.first_seen, h.resolved_at, coalesce(sc.kev, false), sc.epss::float8,
			       coalesce(cur.package, ''), coalesce(cur.score, 0), coalesce(cur.fixable, false)
			FROM vuln_history h
			JOIN machines m ON m.id = h.machine_id AND m.archived_at IS NULL
			LEFT JOIN cve_scores sc ON sc.cve = h.cve
			LEFT JOIN cur ON h.resolved_at IS NULL AND cur.machine_id = h.machine_id AND cur.cve = h.cve
			WHERE h.resolved_at IS NULL OR h.resolved_at >= $1`, since)
		var err error
		if facts, err = pgx.CollectRows(rows, pgx.RowToStructByPos[VulnFact]); err != nil {
			return err
		}
		rows, _ = tx.Query(ctx, `
			SELECT cve, machine_id, group_id, approved_at, least(coalesce(revoked_at, 'infinity'), expires_at)
			FROM risk_acceptances
			WHERE approved_at IS NOT NULL AND least(coalesce(revoked_at, 'infinity'), expires_at) >= $1`, since)
		spans, err = pgx.CollectRows(rows, pgx.RowToStructByPos[AcceptanceSpan])
		return err
	})
	if err != nil {
		return nil, nil, fmt.Errorf("vulnerability facts: %w", err)
	}
	return facts, spans, nil
}

// MachineFact is a machine in service as the dashboards count it.
type MachineFact struct {
	ID          uuid.UUID
	Name        string
	OS          string
	OSID        string
	OSVersion   string
	Status      string
	Reboot      *bool
	EvaluatedAt *time.Time
	// Score is that of its latest report.
	Score *float64
}

// MachineFacts returns the machines in service.
func (s *Store) MachineFacts(ctx context.Context) ([]MachineFact, error) {
	rows, _ := s.pool.Query(ctx, `
		SELECT m.id, m.name, trim(coalesce(nullif(m.os_name, ''), m.os_id) || ' ' || m.os_version), m.os_id, m.os_version, m.status,
		       m.reboot_required, last.created_at, last.score::float8
		FROM machines m
		LEFT JOIN LATERAL (SELECT r.created_at, r.score FROM reports r WHERE r.machine_id = m.id ORDER BY r.created_at DESC LIMIT 1) last ON true
		WHERE m.archived_at IS NULL
		ORDER BY lower(m.name)`)
	facts, err := pgx.CollectRows(rows, pgx.RowToStructByPos[MachineFact])
	if err != nil {
		return nil, fmt.Errorf("machine facts: %w", err)
	}
	return facts, nil
}

// SupportEnds returns when security support ends for each release in
// service, keyed by os_id and os_version; a release without a known date is absent.
func (s *Store) SupportEnds(ctx context.Context) (map[[2]string]*time.Time, error) {
	supports, err := s.supports(ctx)
	if err != nil {
		return nil, err
	}
	rows, _ := s.pool.Query(ctx, `SELECT DISTINCT os_id, os_version FROM machines WHERE archived_at IS NULL`)
	releases, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) ([2]string, error) {
		var r [2]string
		return r, row.Scan(&r[0], &r[1])
	})
	if err != nil {
		return nil, fmt.Errorf("support ends: %w", err)
	}
	out := map[[2]string]*time.Time{}
	for _, r := range releases {
		if support := supports(r[0], r[1]); support != nil && support.Known {
			out[r] = support.EOL
		}
	}
	return out, nil
}

// ExceptionFact is a waiver or a risk acceptance pending or in force.
type ExceptionFact struct {
	ID        uuid.UUID
	Kind      string
	Approved  bool
	Subject   string
	MachineID *uuid.UUID
	GroupID   *uuid.UUID
	Target    string
	Expires   time.Time
}

// ExceptionFacts returns the waivers and risk acceptances that are pending
// or in force.
func (s *Store) ExceptionFacts(ctx context.Context) ([]ExceptionFact, error) {
	rows, _ := s.pool.Query(ctx, `
		SELECT w.id, 'waiver', w.approved_at IS NOT NULL, w.rule_id, w.machine_id, w.group_id, coalesce(m.name, g.name, ''), w.expires_at
		FROM waivers w LEFT JOIN machines m ON m.id = w.machine_id LEFT JOIN machine_groups g ON g.id = w.group_id
		WHERE w.revoked_at IS NULL AND w.expires_at > now() AND (m.id IS NULL OR m.archived_at IS NULL)
		UNION ALL
		SELECT r.id, 'risk', r.approved_at IS NOT NULL, r.cve, r.machine_id, r.group_id, coalesce(m.name, g.name, ''), r.expires_at
		FROM risk_acceptances r LEFT JOIN machines m ON m.id = r.machine_id LEFT JOIN machine_groups g ON g.id = r.group_id
		WHERE r.revoked_at IS NULL AND r.expires_at > now() AND (m.id IS NULL OR m.archived_at IS NULL)
		ORDER BY 8`)
	facts, err := pgx.CollectRows(rows, pgx.RowToStructByPos[ExceptionFact])
	if err != nil {
		return nil, fmt.Errorf("exception facts: %w", err)
	}
	return facts, nil
}

// JobFact is a job run on a machine in service.
type JobFact struct {
	MachineID uuid.UUID
	Machine   string
	Kind      string
	Status    string
	CreatedAt time.Time
}

// JobFacts returns the jobs created since the given time.
func (s *Store) JobFacts(ctx context.Context, since time.Time) ([]JobFact, error) {
	rows, _ := s.pool.Query(ctx, `
		SELECT j.machine_id, m.name, j.kind, j.status, j.created_at
		FROM jobs j JOIN machines m ON m.id = j.machine_id AND m.archived_at IS NULL
		WHERE j.created_at >= $1`, since)
	facts, err := pgx.CollectRows(rows, pgx.RowToStructByPos[JobFact])
	if err != nil {
		return nil, fmt.Errorf("job facts: %w", err)
	}
	return facts, nil
}

// GroupFacts returns the names of the groups and the groups of each machine.
func (s *Store) GroupFacts(ctx context.Context) (map[uuid.UUID]string, map[uuid.UUID][]uuid.UUID, error) {
	names := map[uuid.UUID]string{}
	members := map[uuid.UUID][]uuid.UUID{}
	rows, _ := s.pool.Query(ctx, `SELECT id, name FROM machine_groups`)
	var id uuid.UUID
	var name string
	if _, err := pgx.ForEachRow(rows, []any{&id, &name}, func() error { names[id] = name; return nil }); err != nil {
		return nil, nil, fmt.Errorf("group facts: %w", err)
	}
	rows, _ = s.pool.Query(ctx, `SELECT machine_id, group_id FROM machine_group_members`)
	var machine, group uuid.UUID
	if _, err := pgx.ForEachRow(rows, []any{&machine, &group}, func() error {
		members[machine] = append(members[machine], group)
		return nil
	}); err != nil {
		return nil, nil, fmt.Errorf("group facts: %w", err)
	}
	return names, members, nil
}

// PackageCount is a package and how many machines carry it.
type PackageCount struct {
	Name     string
	Machines int
}

// TopPackages returns the packages found on the most machines of the
// given ones, or of every machine in service when ids is nil.
func (s *Store) TopPackages(ctx context.Context, ids []uuid.UUID, limit int) ([]PackageCount, error) {
	rows, _ := s.pool.Query(ctx, `
		SELECT p.name, count(DISTINCT p.machine_id)::int
		FROM machine_packages p JOIN machines m ON m.id = p.machine_id AND m.archived_at IS NULL
		WHERE $1::uuid[] IS NULL OR p.machine_id = ANY($1)
		GROUP BY p.name ORDER BY 2 DESC, p.name LIMIT $2`, ids, limit)
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[PackageCount])
	if err != nil {
		return nil, fmt.Errorf("top packages: %w", err)
	}
	return list, nil
}
