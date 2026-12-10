package store

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"drydock/internal/scap"
)

// DayScore is the mean compliance score of a scope on a day.
type DayScore struct {
	Day   time.Time
	Score float64
	// Waived leaves out the failures covered by a waiver in force that day.
	Waived float64
	end    time.Time
}

// GroupScore is the mean compliance score of a group, now and some time ago.
type GroupScore struct {
	ID       uuid.UUID
	Name     string
	Machines int
	Score    *float64
	Before   *float64
	Waived   *float64
}

// ComplianceSummary sums up a scope of the fleet: every machine, or those of a group.
type ComplianceSummary struct {
	MachineIDs []uuid.UUID
	// Evaluated counts the machines with at least one report.
	Evaluated int
	// Score is the mean of the latest score of each evaluated machine;
	// Before is the same mean as it stood at the start of the comparison.
	Score, Before *float64
	// Waived is Score without the failures covered by a waiver in force.
	Waived            *float64
	History           []DayScore
	Groups            []GroupScore
	ExploitedCVEs     int
	ExploitedMachines int
	WaiversActive     int
	WaiversExpiring   int
	NextWaiverExpiry  *time.Time
}

// scoreAt is the mean of the latest score of each machine of scope as it
// stood at $2; $1 lists the machines.
const scoreAt = `
	SELECT avg(last.score)::float8 FROM unnest($1::uuid[]) AS s(id)
	CROSS JOIN LATERAL (SELECT r.score FROM reports r WHERE r.machine_id = s.id AND r.created_at <= $2
	                    ORDER BY r.created_at DESC LIMIT 1) last`

// ComplianceSummary sums up the machines of groupID, or the whole fleet when it is
// nil, over the days before now; compare is how far back Before looks.
func (s *Store) ComplianceSummary(ctx context.Context, groupID *uuid.UUID, days int, compare time.Duration, now time.Time) (ComplianceSummary, error) {
	var p ComplianceSummary
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		rows, _ := tx.Query(ctx, `
			SELECT m.id FROM machines m
			WHERE m.archived_at IS NULL
			  AND ($1::uuid IS NULL OR EXISTS (SELECT 1 FROM machine_group_members g WHERE g.machine_id = m.id AND g.group_id = $1))`, groupID)
		ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		if err != nil {
			return err
		}
		p.MachineIDs = ids
		if err := tx.QueryRow(ctx, `SELECT count(DISTINCT r.machine_id) FROM reports r WHERE r.machine_id = ANY($1)`, ids).Scan(&p.Evaluated); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, scoreAt, ids, now).Scan(&p.Score); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, scoreAt, ids, now.Add(-compare)).Scan(&p.Before); err != nil {
			return err
		}

		// One point a day, at the end of the day, while a machine had a report.
		rows, _ = tx.Query(ctx, `
			SELECT d::date, avg(last.score)::float8, (d + interval '1 day')::timestamptz
			FROM generate_series(($2::timestamptz - make_interval(days => $3 - 1))::date, $2::date, interval '1 day') AS d
			CROSS JOIN unnest($1::uuid[]) AS s(id)
			CROSS JOIN LATERAL (SELECT r.score FROM reports r WHERE r.machine_id = s.id AND r.created_at < d + interval '1 day'
			                    ORDER BY r.created_at DESC LIMIT 1) last
			GROUP BY d ORDER BY d`, ids, now, days)
		if p.History, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (DayScore, error) {
			var d DayScore
			return d, row.Scan(&d.Day, &d.Score, &d.end)
		}); err != nil {
			return err
		}

		rows, _ = tx.Query(ctx, `
			SELECT g.id, g.name, count(m.id)::int,
			       (SELECT avg(last.score)::float8 FROM machine_group_members gm JOIN machines mm ON mm.id = gm.machine_id AND mm.archived_at IS NULL
			        CROSS JOIN LATERAL (SELECT r.score FROM reports r WHERE r.machine_id = gm.machine_id ORDER BY r.created_at DESC LIMIT 1) last
			        WHERE gm.group_id = g.id),
			       (SELECT avg(last.score)::float8 FROM machine_group_members gm JOIN machines mm ON mm.id = gm.machine_id AND mm.archived_at IS NULL
			        CROSS JOIN LATERAL (SELECT r.score FROM reports r WHERE r.machine_id = gm.machine_id AND r.created_at <= $1
			                            ORDER BY r.created_at DESC LIMIT 1) last
			        WHERE gm.group_id = g.id)
			FROM machine_groups g
			LEFT JOIN machine_group_members gm ON gm.group_id = g.id
			LEFT JOIN machines m ON m.id = gm.machine_id AND m.archived_at IS NULL
			WHERE $2::uuid IS NULL OR g.id = $2
			GROUP BY g.id, g.name ORDER BY lower(g.name)`, now.Add(-compare), groupID)
		if p.Groups, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (GroupScore, error) {
			var g GroupScore
			return g, row.Scan(&g.ID, &g.Name, &g.Machines, &g.Score, &g.Before)
		}); err != nil {
			return err
		}

		// Exploited CVEs not covered by an active acceptance on the machine.
		if err := tx.QueryRow(ctx, `
			SELECT count(DISTINCT c.cve), count(DISTINCT f.machine_id)
			FROM findings f JOIN advisories a ON a.id = f.advisory_id
			CROSS JOIN LATERAL unnest(a.cves) AS c(cve)
			JOIN cve_scores sc ON sc.cve = c.cve AND sc.kev
			WHERE f.machine_id = ANY($1)
			  AND NOT EXISTS (SELECT 1 FROM risk_acceptances ra
			                  WHERE ra.cve = c.cve AND ra.approved_at IS NOT NULL AND ra.revoked_at IS NULL AND ra.expires_at > now()
			                    AND (ra.machine_id = f.machine_id
			                         OR ra.group_id IN (SELECT gm.group_id FROM machine_group_members gm WHERE gm.machine_id = f.machine_id)))`, ids).
			Scan(&p.ExploitedCVEs, &p.ExploitedMachines); err != nil {
			return fmt.Errorf("exploited: %w", err)
		}

		if err := applyWaivers(ctx, tx, &p, now, now.AddDate(0, 0, -days-2)); err != nil {
			return fmt.Errorf("waived scores: %w", err)
		}

		return tx.QueryRow(ctx, `
			SELECT count(*), count(*) FILTER (WHERE w.expires_at <= $2::timestamptz + interval '30 days'), min(w.expires_at)
			FROM waivers w
			WHERE w.approved_at IS NOT NULL AND w.revoked_at IS NULL AND w.expires_at > $2
			  AND (w.machine_id = ANY($1)
			       OR w.group_id IN (SELECT gm.group_id FROM machine_group_members gm WHERE gm.machine_id = ANY($1)))`, ids, now).
			Scan(&p.WaiversActive, &p.WaiversExpiring, &p.NextWaiverExpiry)
	})
	if err != nil {
		return ComplianceSummary{}, fmt.Errorf("compliance summary: %w", err)
	}
	return p, nil
}

// pastReport is a report as the waived scores need it.
type pastReport struct {
	id    uuid.UUID
	at    time.Time
	score float64
	// spans are the waivers that covered one of its failed rules at some time.
	spans []waiverSpan
	rules []scap.Scored
	ids   []string
}

// waiverSpan is a waiver on a failed rule, in force from approval to its end.
type waiverSpan struct {
	rule        string
	from, until time.Time
}

// scoreAt is the score of the report with the waivers in force at t.
func (r *pastReport) scoreAt(t time.Time, memo map[string]float64) float64 {
	waived := map[string]bool{}
	for _, w := range r.spans {
		if !w.from.After(t) && t.Before(w.until) {
			waived[w.rule] = true
		}
	}
	if len(waived) == 0 {
		return r.score
	}
	keys := make([]string, 0, len(waived))
	for rule := range waived {
		keys = append(keys, rule)
	}
	slices.Sort(keys)
	key := r.id.String() + "\x00" + strings.Join(keys, "\x00")
	if score, ok := memo[key]; ok {
		return score
	}
	rules := slices.Clone(r.rules)
	for i, id := range r.ids {
		if waived[id] {
			rules[i].Result = "notapplicable"
		}
	}
	memo[key] = scap.Score(rules)
	return memo[key]
}

// applyWaivers fills the waived scores of p: today, for each group and for
// each day of the history. Reports older than since only count as the
// latest report of their machine at that time.
func applyWaivers(ctx context.Context, tx pgx.Tx, p *ComplianceSummary, now, since time.Time) error {
	rows, _ := tx.Query(ctx, `
		SELECT r.id, r.machine_id, r.created_at, r.score::float8 FROM reports r
		WHERE r.machine_id = ANY($1)
		  AND (r.created_at >= $2 OR r.id = (SELECT o.id FROM reports o WHERE o.machine_id = r.machine_id AND o.created_at < $2
		                                     ORDER BY o.created_at DESC LIMIT 1))
		ORDER BY r.machine_id, r.created_at`, p.MachineIDs, since)
	byMachine := map[uuid.UUID][]*pastReport{}
	byID := map[uuid.UUID]*pastReport{}
	var reportIDs []uuid.UUID
	var machine uuid.UUID
	r := &pastReport{}
	if _, err := pgx.ForEachRow(rows, []any{&r.id, &machine, &r.at, &r.score}, func() error {
		report := *r
		byMachine[machine] = append(byMachine[machine], &report)
		byID[report.id] = &report
		reportIDs = append(reportIDs, report.id)
		return nil
	}); err != nil {
		return err
	}

	rows, _ = tx.Query(ctx, `
		SELECT rr.report_id, rr.rule_id, w.approved_at, least(w.revoked_at, w.expires_at)
		FROM report_rules rr JOIN reports r ON r.id = rr.report_id
		JOIN waivers w ON w.baseline_id = r.baseline_id AND w.rule_id = rr.rule_id AND w.approved_at IS NOT NULL
		 AND (w.machine_id = r.machine_id
		      OR w.group_id IN (SELECT gm.group_id FROM machine_group_members gm WHERE gm.machine_id = r.machine_id))
		WHERE rr.report_id = ANY($1) AND rr.result = 'fail'`, reportIDs)
	var id uuid.UUID
	var span waiverSpan
	var waivedIDs []uuid.UUID
	if _, err := pgx.ForEachRow(rows, []any{&id, &span.rule, &span.from, &span.until}, func() error {
		if len(byID[id].spans) == 0 {
			waivedIDs = append(waivedIDs, id)
		}
		byID[id].spans = append(byID[id].spans, span)
		return nil
	}); err != nil {
		return err
	}

	rows, _ = tx.Query(ctx, `
		SELECT rr.report_id, rr.rule_id, rr.result, coalesce(br.groups, '{}'), coalesce(br.weight, 1)
		FROM report_rules rr JOIN reports r ON r.id = rr.report_id
		LEFT JOIN baseline_rules br ON br.baseline_id = r.baseline_id AND br.rule_id = rr.rule_id
		WHERE rr.report_id = ANY($1)`, waivedIDs)
	var rule string
	var scored scap.Scored
	if _, err := pgx.ForEachRow(rows, []any{&id, &rule, &scored.Result, &scored.Groups, &scored.Weight}, func() error {
		byID[id].ids = append(byID[id].ids, rule)
		byID[id].rules = append(byID[id].rules, scored)
		return nil
	}); err != nil {
		return err
	}

	memo := map[string]float64{}
	// mean is the mean waived score at t of the machines with a report by
	// then; before excludes a report dated exactly t.
	mean := func(machines []uuid.UUID, t time.Time, before bool) *float64 {
		sum, n := 0.0, 0
		for _, m := range machines {
			var last *pastReport
			for _, report := range byMachine[m] {
				if report.at.After(t) || before && report.at.Equal(t) {
					break
				}
				last = report
			}
			if last != nil {
				sum += last.scoreAt(t, memo)
				n++
			}
		}
		if n == 0 {
			return nil
		}
		return new(sum / float64(n))
	}

	p.Waived = mean(p.MachineIDs, now, false)
	for i := range p.History {
		if waived := mean(p.MachineIDs, p.History[i].end, true); waived != nil {
			p.History[i].Waived = *waived
		}
	}
	rows, _ = tx.Query(ctx, `SELECT group_id, machine_id FROM machine_group_members WHERE machine_id = ANY($1)`, p.MachineIDs)
	members := map[uuid.UUID][]uuid.UUID{}
	var group uuid.UUID
	if _, err := pgx.ForEachRow(rows, []any{&group, &machine}, func() error {
		members[group] = append(members[group], machine)
		return nil
	}); err != nil {
		return err
	}
	for i := range p.Groups {
		p.Groups[i].Waived = mean(members[p.Groups[i].ID], now, false)
	}
	return nil
}
