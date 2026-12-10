package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"drydock/internal/vulnfeed"
)

// CVERecord is a record of the CVE List as Drydock keeps it.
type CVERecord struct {
	vulnfeed.CVERecord
	FetchedAt time.Time
}

// CVEsToDescribe returns CVEs of the fleet whose record was never read, or
// not for a while, the most urgent first.
func (s *Store) CVEsToDescribe(ctx context.Context, staleAfter time.Duration, limit int) ([]string, error) {
	rows, _ := s.pool.Query(ctx, `
		SELECT f.cve FROM (SELECT DISTINCT c.cve FROM findings fd JOIN advisories a ON a.id = fd.advisory_id
		                   CROSS JOIN LATERAL unnest(a.cves) AS c(cve)) f
		LEFT JOIN cve_records r ON r.cve = f.cve
		LEFT JOIN cve_scores sc ON sc.cve = f.cve
		WHERE r.cve IS NULL OR r.fetched_at < now() - make_interval(secs => $1)
		ORDER BY r.cve IS NOT NULL, coalesce(sc.kev, false) DESC, sc.epss DESC NULLS LAST, f.cve DESC
		LIMIT $2`, staleAfter.Seconds(), limit)
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("list cves to describe: %w", err)
	}
	return list, nil
}

// CVERecordCount returns the number of records kept.
func (s *Store) CVERecordCount(ctx context.Context) (int, error) {
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM cve_records WHERE state <> 'MISSING'`).Scan(&n); err != nil {
		return 0, fmt.Errorf("count cve records: %w", err)
	}
	return n, nil
}

// PutCVERecord keeps a record; a nil record marks the CVE as unknown to the list.
func (s *Store) PutCVERecord(ctx context.Context, cve string, r *vulnfeed.CVERecord) error {
	var err error
	if r == nil {
		_, err = s.pool.Exec(ctx, `
			INSERT INTO cve_records (cve, state) VALUES ($1, 'MISSING')
			ON CONFLICT (cve) DO UPDATE SET fetched_at = now()`, cve)
	} else {
		weaknesses, _ := json.Marshal(nonNil(r.Weaknesses))
		refs, _ := json.Marshal(nonNil(r.References))
		_, err = s.pool.Exec(ctx, `
			INSERT INTO cve_records (cve, state, assigner, title, description, weaknesses, refs, published, updated)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			ON CONFLICT (cve) DO UPDATE SET state = EXCLUDED.state, assigner = EXCLUDED.assigner, title = EXCLUDED.title,
				description = EXCLUDED.description, weaknesses = EXCLUDED.weaknesses, refs = EXCLUDED.refs,
				published = EXCLUDED.published, updated = EXCLUDED.updated, fetched_at = now()`,
			cve, r.State, r.Assigner, r.Title, r.Description, weaknesses, refs, r.Published, r.Updated)
	}
	if err != nil {
		return fmt.Errorf("put cve record: %w", err)
	}
	return nil
}

// CVERecord returns the record kept for a CVE, or ErrNotFound when none is;
// a CVE the list does not know comes back with the state MISSING.
func (s *Store) CVERecord(ctx context.Context, cve string) (CVERecord, error) {
	var (
		out              CVERecord
		weaknesses, refs []byte
	)
	err := s.pool.QueryRow(ctx, `
		SELECT state, assigner, title, description, weaknesses, refs, published, updated, fetched_at
		FROM cve_records WHERE cve = $1`, cve).
		Scan(&out.State, &out.Assigner, &out.Title, &out.Description, &weaknesses, &refs, &out.Published, &out.Updated, &out.FetchedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return CVERecord{}, ErrNotFound
	}
	if err != nil {
		return CVERecord{}, fmt.Errorf("read cve record: %w", err)
	}
	out.CVE = cve
	if err := json.Unmarshal(weaknesses, &out.Weaknesses); err != nil {
		return CVERecord{}, fmt.Errorf("read cve record: %w", err)
	}
	if err := json.Unmarshal(refs, &out.References); err != nil {
		return CVERecord{}, fmt.Errorf("read cve record: %w", err)
	}
	return out, nil
}
