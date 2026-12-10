package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Metrics are the figures Drydock exposes to Prometheus.
type Metrics struct {
	Machines       int
	Unreachable    int
	RebootRequired int
	// Vulnerabilities counts CVEs by severity, without accepted risks;
	// Exploited those of the known exploited catalogue.
	Vulnerabilities map[string]int
	Exploited       int
	// Scores is the latest compliance score of each machine and profile.
	Scores []MachineScore
	// Jobs counts the jobs by kind and status that are queued or running.
	Jobs []JobCount
	// FeedAge is how old the last successful reading of each feed is.
	FeedAge map[string]time.Duration
	// PendingWaivers and PendingRisks wait for an approval.
	PendingWaivers int
	PendingRisks   int
}

// MachineScore is a compliance score.
type MachineScore struct {
	Machine string
	Profile string
	Score   float64
}

// JobCount is a number of jobs of a kind in a status.
type JobCount struct {
	Kind   string
	Status string
	Count  int
}

// Metrics reads the figures Drydock exposes.
func (s *Store) Metrics(ctx context.Context) (Metrics, error) {
	out := Metrics{Vulnerabilities: map[string]int{}, FeedAge: map[string]time.Duration{}}
	err := s.pool.QueryRow(ctx, `
		SELECT count(*), count(*) FILTER (WHERE status = 'unreachable'), count(*) FILTER (WHERE reboot_required)
		FROM machines WHERE archived_at IS NULL`).Scan(&out.Machines, &out.Unreachable, &out.RebootRequired)
	if err != nil {
		return Metrics{}, fmt.Errorf("read metrics: %w", err)
	}
	rows, _ := s.pool.Query(ctx, `
		SELECT v.severity, count(*), count(*) FILTER (WHERE v.kev) FROM (
			SELECT f.cve, (array_agg(f.severity ORDER BY `+fmt.Sprintf(severityRank, "f.severity")+` DESC))[1] AS severity, coalesce(bool_or(sc.kev), false) AS kev
			FROM (`+findingRows+`) f LEFT JOIN cve_scores sc ON sc.cve = f.cve
			WHERE NOT f.accepted GROUP BY f.cve) v
		GROUP BY v.severity`)
	var severity string
	var count, exploited int
	if _, err := pgx.ForEachRow(rows, []any{&severity, &count, &exploited}, func() error {
		out.Vulnerabilities[severity] = count
		out.Exploited += exploited
		return nil
	}); err != nil {
		return Metrics{}, fmt.Errorf("read vulnerability metrics: %w", err)
	}
	rows, _ = s.pool.Query(ctx, `
		SELECT DISTINCT ON (r.machine_id, r.profile_id) m.name, r.profile_id, r.score::float8
		FROM reports r JOIN machines m ON m.id = r.machine_id AND m.archived_at IS NULL
		ORDER BY r.machine_id, r.profile_id, r.created_at DESC`)
	if out.Scores, err = pgx.CollectRows(rows, pgx.RowToStructByPos[MachineScore]); err != nil {
		return Metrics{}, fmt.Errorf("read score metrics: %w", err)
	}
	rows, _ = s.pool.Query(ctx, `SELECT kind, status, count(*)::int FROM jobs WHERE status IN ('queued', 'running') GROUP BY kind, status ORDER BY kind, status`)
	if out.Jobs, err = pgx.CollectRows(rows, pgx.RowToStructByPos[JobCount]); err != nil {
		return Metrics{}, fmt.Errorf("read job metrics: %w", err)
	}
	rows, _ = s.pool.Query(ctx, `SELECT name, extract(epoch FROM now() - fetched_at)::float8 FROM vuln_feeds WHERE fetched_at IS NOT NULL`)
	var name string
	var seconds float64
	if _, err := pgx.ForEachRow(rows, []any{&name, &seconds}, func() error {
		out.FeedAge[name] = time.Duration(seconds * float64(time.Second))
		return nil
	}); err != nil {
		return Metrics{}, fmt.Errorf("read feed metrics: %w", err)
	}
	err = s.pool.QueryRow(ctx, `
		SELECT (SELECT count(*) FROM waivers WHERE approved_at IS NULL AND revoked_at IS NULL AND expires_at > now()),
		       (SELECT count(*) FROM risk_acceptances WHERE approved_at IS NULL AND revoked_at IS NULL AND expires_at > now())`).
		Scan(&out.PendingWaivers, &out.PendingRisks)
	if err != nil {
		return Metrics{}, fmt.Errorf("read approval metrics: %w", err)
	}
	return out, nil
}
