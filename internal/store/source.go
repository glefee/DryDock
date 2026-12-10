package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Statuses of the last synchronisation of a source.
const (
	SyncNever  = "never"
	SyncOK     = "ok"
	SyncFailed = "failed"
)

// Source is an external register machines are read from.
type Source struct {
	ID               uuid.UUID
	Name             string
	Kind             string
	Config           json.RawMessage
	HasSecret        bool
	IdentityID       uuid.UUID
	Username         string
	Port             int
	IntervalMinutes  int
	ArchiveAfterDays int
	LastSyncAt       *time.Time
	LastStatus       string
	LastError        string
	Summary          SyncSummary
	Machines         int
	CreatedAt        time.Time
}

// SourceInput is what an administrator sets on a source. A nil Secret keeps
// the stored one on update.
type SourceInput struct {
	ID               uuid.UUID
	Name             string
	Kind             string
	Config           json.RawMessage
	Secret           []byte
	IdentityID       uuid.UUID
	Username         string
	Port             int
	IntervalMinutes  int
	ArchiveAfterDays int
}

// SourceHost is a machine as a source describes it, already validated.
type SourceHost struct {
	Ref     string
	Name    string
	Address string
	Port    int
	Tags    []string
	Groups  []string
}

// SyncConflict is a host that was not imported because a machine Drydock
// already knows has its name or its address.
type SyncConflict struct {
	Name      string     `json:"name"`
	Address   string     `json:"address"`
	Reason    string     `json:"reason"`
	MachineID *uuid.UUID `json:"machineId,omitempty"`
}

// SyncRejection is a host that broke a naming rule.
type SyncRejection struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// SyncSummary is the outcome of a synchronisation.
type SyncSummary struct {
	Created   int `json:"created"`
	Updated   int `json:"updated"`
	Unchanged int `json:"unchanged"`
	// Missing counts the machines the source no longer lists.
	Missing  int `json:"missing"`
	Archived int `json:"archived"`
	Restored int `json:"restored"`
	// Excluded counts the hosts whose machine a user archived.
	Excluded  int             `json:"excluded"`
	Conflicts []SyncConflict  `json:"conflicts"`
	Rejected  []SyncRejection `json:"rejected"`
}

// maxSummaryItems bounds the conflicts and rejections kept with a source.
const maxSummaryItems = 200

const sourceColumns = `s.id, s.name, s.kind, s.config, s.secret IS NOT NULL, s.identity_id, s.username, s.port,
	s.interval_minutes, s.archive_after_days, s.last_sync_at, s.last_status, s.last_error, s.last_summary, s.created_at,
	(SELECT count(*) FROM machines m WHERE m.source_id = s.id AND m.archived_at IS NULL)`

func scanSource(row pgx.CollectableRow) (Source, error) {
	var s Source
	err := row.Scan(&s.ID, &s.Name, &s.Kind, &s.Config, &s.HasSecret, &s.IdentityID, &s.Username, &s.Port,
		&s.IntervalMinutes, &s.ArchiveAfterDays, &s.LastSyncAt, &s.LastStatus, &s.LastError, &s.Summary, &s.CreatedAt, &s.Machines)
	return s, err
}

// CreateSource adds a source.
func (s *Store) CreateSource(ctx context.Context, in SourceInput, event AuditEvent) (Source, error) {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO inventory_sources (id, name, kind, config, secret, identity_id, username, port, interval_minutes, archive_after_days)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			in.ID, in.Name, in.Kind, in.Config, in.Secret, in.IdentityID, in.Username, in.Port, in.IntervalMinutes, in.ArchiveAfterDays)
		return mapConstraint(err)
	})
	if err != nil {
		return Source{}, passthrough("create source", err)
	}
	return s.Source(ctx, in.ID)
}

// UpdateSource changes a source. Its kind cannot change.
func (s *Store) UpdateSource(ctx context.Context, in SourceInput, event AuditEvent) (Source, error) {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE inventory_sources SET name = $2, config = $3, secret = coalesce($4, secret), identity_id = $5,
			       username = $6, port = $7, interval_minutes = $8, archive_after_days = $9
			WHERE id = $1 AND kind = $10`,
			in.ID, in.Name, in.Config, in.Secret, in.IdentityID, in.Username, in.Port, in.IntervalMinutes, in.ArchiveAfterDays, in.Kind)
		if err != nil {
			return mapConstraint(err)
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
	if err != nil {
		return Source{}, passthrough("update source", err)
	}
	return s.Source(ctx, in.ID)
}

// DeleteSource removes a source. Its machines are kept and become machines
// registered by hand.
func (s *Store) DeleteSource(ctx context.Context, id uuid.UUID, event AuditEvent) error {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE machine_group_members SET from_source = false
			WHERE from_source AND machine_id IN (SELECT id FROM machines WHERE source_id = $1)`, id)
		if err != nil {
			return err
		}
		detached, err := tx.Exec(ctx, `
			UPDATE machines SET source_id = NULL, source_ref = NULL, missing_since = NULL,
			       tags = (SELECT coalesce(array_agg(DISTINCT t ORDER BY t), '{}') FROM unnest(tags || source_tags) AS t),
			       source_tags = '{}'
			WHERE source_id = $1`, id)
		if err != nil {
			return err
		}
		var name string
		err = tx.QueryRow(ctx, `DELETE FROM inventory_sources WHERE id = $1 RETURNING name`, id).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		event.Target = name
		event.Detail = map[string]string{"machines": strconv.FormatInt(detached.RowsAffected(), 10)}
		return err
	})
	if err != nil {
		return passthrough("delete source", err)
	}
	return nil
}

// Source returns a source.
func (s *Store) Source(ctx context.Context, id uuid.UUID) (Source, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+sourceColumns+` FROM inventory_sources s WHERE s.id = $1`, id)
	if err != nil {
		return Source{}, fmt.Errorf("read source: %w", err)
	}
	src, err := pgx.CollectExactlyOneRow(rows, scanSource)
	if errors.Is(err, pgx.ErrNoRows) {
		return Source{}, ErrNotFound
	}
	if err != nil {
		return Source{}, fmt.Errorf("read source: %w", err)
	}
	return src, nil
}

// ListSources returns the sources, by name.
func (s *Store) ListSources(ctx context.Context) ([]Source, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+sourceColumns+` FROM inventory_sources s ORDER BY lower(s.name)`)
	if err != nil {
		return nil, fmt.Errorf("list sources: %w", err)
	}
	sources, err := pgx.CollectRows(rows, scanSource)
	if err != nil {
		return nil, fmt.Errorf("list sources: %w", err)
	}
	return sources, nil
}

// SourceSecret returns a source with its sealed secret, nil if it has none.
func (s *Store) SourceSecret(ctx context.Context, id uuid.UUID) (Source, []byte, error) {
	src, err := s.Source(ctx, id)
	if err != nil {
		return Source{}, nil, err
	}
	var sealed []byte
	if err := s.pool.QueryRow(ctx, `SELECT secret FROM inventory_sources WHERE id = $1`, id).Scan(&sealed); err != nil {
		return Source{}, nil, fmt.Errorf("read source secret: %w", err)
	}
	return src, sealed, nil
}

// DueSources returns the sources whose scheduled synchronisation is due.
func (s *Store) DueSources(ctx context.Context) ([]uuid.UUID, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id FROM inventory_sources
		WHERE interval_minutes > 0
		  AND (last_sync_at IS NULL OR last_sync_at <= now() - make_interval(mins => interval_minutes))
		ORDER BY last_sync_at NULLS FIRST`)
	if err != nil {
		return nil, fmt.Errorf("list due sources: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, fmt.Errorf("list due sources: %w", err)
	}
	return ids, nil
}

// FailSync records a synchronisation that could not read its source. The
// machines are left as the last successful synchronisation set them.
func (s *Store) FailSync(ctx context.Context, id uuid.UUID, code string, event AuditEvent) (Source, error) {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		var name string
		err := tx.QueryRow(ctx, `
			UPDATE inventory_sources SET last_sync_at = now(), last_status = $2, last_error = $3
			WHERE id = $1 RETURNING name`, id, SyncFailed, code).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		event.Target = name
		return err
	})
	if err != nil {
		return Source{}, passthrough("record failed synchronisation", err)
	}
	return s.Source(ctx, id)
}

type sourcedMachine struct {
	id       uuid.UUID
	ref      string
	name     string
	address  string
	tags     []string
	groups   []string
	archived bool
	missing  *time.Time
}

// ApplySync brings the machines of a source in line with the hosts it lists.
// Nothing is deleted: a machine the source no longer lists is flagged, then
// archived once the delay of the source has passed.
func (s *Store) ApplySync(ctx context.Context, id uuid.UUID, hosts []SourceHost, rejected []SyncRejection, event AuditEvent) (Source, error) {
	summary := SyncSummary{Conflicts: []SyncConflict{}, Rejected: rejected}
	if summary.Rejected == nil {
		summary.Rejected = []SyncRejection{}
	}
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		var (
			src          SourceInput
			archiveAfter int
		)
		err := tx.QueryRow(ctx, `
			SELECT name, identity_id, username, port, archive_after_days FROM inventory_sources WHERE id = $1 FOR UPDATE`, id,
		).Scan(&src.Name, &src.IdentityID, &src.Username, &src.Port, &archiveAfter)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}

		mine, byName, byAddress, err := loadForSync(ctx, tx, id)
		if err != nil {
			return err
		}
		conflict := func(h SourceHost, reason string, other uuid.UUID) {
			summary.Conflicts = append(summary.Conflicts, SyncConflict{Name: h.Name, Address: h.Address, Reason: reason, MachineID: &other})
		}

		seen := map[string]bool{}
		for _, h := range hosts {
			seen[h.Ref] = true
			if h.Tags == nil {
				h.Tags = []string{}
			}
			slices.Sort(h.Groups)
			port := h.Port
			if port == 0 {
				port = src.Port
			}
			nameKey, addressKey := strings.ToLower(h.Name), h.Address+":"+strconv.Itoa(port)
			existing, known := mine[h.Ref]

			if known && existing.archived && existing.missing == nil {
				summary.Excluded++
				continue
			}
			if other, taken := byName[nameKey]; taken && (!known || other != existing.id) {
				conflict(h, "name_taken", other)
				continue
			}
			if !known {
				if other, taken := byAddress[addressKey]; taken {
					conflict(h, "address_taken", other)
					continue
				}
				var machineID uuid.UUID
				err := tx.QueryRow(ctx, `
					INSERT INTO machines (name, address, port, username, identity_id, source_id, source_ref, source_tags)
					VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id`,
					h.Name, h.Address, port, src.Username, src.IdentityID, id, h.Ref, h.Tags).Scan(&machineID)
				if err != nil {
					return err
				}
				if err := setSourceGroups(ctx, tx, machineID, h.Groups); err != nil {
					return err
				}
				byName[nameKey], byAddress[addressKey] = machineID, machineID
				summary.Created++
				continue
			}

			changed := existing.name != h.Name || existing.address != h.Address || !slices.Equal(existing.tags, h.Tags)
			if changed || existing.archived || existing.missing != nil {
				_, err := tx.Exec(ctx, `
					UPDATE machines SET name = $2, address = $3, source_tags = $4, missing_since = NULL, archived_at = NULL
					WHERE id = $1`, existing.id, h.Name, h.Address, h.Tags)
				if err != nil {
					return err
				}
				delete(byName, strings.ToLower(existing.name))
				byName[nameKey] = existing.id
			}
			if !slices.Equal(existing.groups, h.Groups) {
				changed = true
				if err := setSourceGroups(ctx, tx, existing.id, h.Groups); err != nil {
					return err
				}
			}
			switch {
			case existing.archived:
				summary.Restored++
			case changed || existing.missing != nil:
				summary.Updated++
			default:
				summary.Unchanged++
			}
		}

		var archived []string
		for _, m := range mine {
			if seen[m.ref] || m.archived {
				continue
			}
			switch {
			case m.missing == nil:
				if _, err := tx.Exec(ctx, `UPDATE machines SET missing_since = now() WHERE id = $1`, m.id); err != nil {
					return err
				}
				summary.Missing++
			case archiveAfter > 0 && time.Since(*m.missing) >= time.Duration(archiveAfter)*24*time.Hour:
				if _, err := tx.Exec(ctx, `UPDATE machines SET archived_at = now() WHERE id = $1`, m.id); err != nil {
					return err
				}
				archived = append(archived, m.name)
				summary.Archived++
			default:
				summary.Missing++
			}
		}

		if len(summary.Conflicts) > maxSummaryItems {
			summary.Conflicts = summary.Conflicts[:maxSummaryItems]
		}
		if len(summary.Rejected) > maxSummaryItems {
			summary.Rejected = summary.Rejected[:maxSummaryItems]
		}
		_, err = tx.Exec(ctx, `
			UPDATE inventory_sources SET last_sync_at = now(), last_status = $2, last_error = '', last_summary = $3
			WHERE id = $1`, id, SyncOK, summary)
		if err != nil {
			return err
		}
		event.Target = src.Name
		event.Detail = map[string]string{
			"source": id.String(), "created": strconv.Itoa(summary.Created), "updated": strconv.Itoa(summary.Updated),
			"missing": strconv.Itoa(summary.Missing), "archived": strconv.Itoa(summary.Archived),
			"restored": strconv.Itoa(summary.Restored), "conflicts": strconv.Itoa(len(summary.Conflicts)),
			"rejected": strconv.Itoa(len(summary.Rejected)),
		}
		if len(archived) > 0 {
			slices.Sort(archived)
			event.Detail["archived_machines"] = strings.Join(archived[:min(len(archived), 50)], ", ")
		}
		return nil
	})
	if err != nil {
		return Source{}, passthrough("apply synchronisation", err)
	}
	return s.Source(ctx, id)
}

// loadForSync returns the machines of the source by reference, and the names
// and addresses the machines in service hold.
func loadForSync(ctx context.Context, tx pgx.Tx, sourceID uuid.UUID) (mine map[string]*sourcedMachine, byName, byAddress map[string]uuid.UUID, err error) {
	rows, err := tx.Query(ctx, `
		SELECT m.id, m.name, m.address, m.port, m.archived_at IS NOT NULL, m.missing_since,
		       m.source_id IS NOT DISTINCT FROM $1, coalesce(m.source_ref, ''), m.source_tags,
		       array(SELECT g.name FROM machine_group_members gm JOIN machine_groups g ON g.id = gm.group_id
		              WHERE gm.machine_id = m.id AND gm.from_source ORDER BY g.name)
		FROM machines m WHERE m.archived_at IS NULL OR m.source_id = $1`, sourceID)
	if err != nil {
		return nil, nil, nil, err
	}
	defer rows.Close()
	mine, byName, byAddress = map[string]*sourcedMachine{}, map[string]uuid.UUID{}, map[string]uuid.UUID{}
	for rows.Next() {
		var (
			m     sourcedMachine
			port  int
			owned bool
		)
		if err := rows.Scan(&m.id, &m.name, &m.address, &port, &m.archived, &m.missing, &owned, &m.ref, &m.tags, &m.groups); err != nil {
			return nil, nil, nil, err
		}
		if owned {
			slices.Sort(m.groups)
			mine[m.ref] = &m
		}
		if !m.archived {
			byName[strings.ToLower(m.name)] = m.id
			byAddress[m.address+":"+strconv.Itoa(port)] = m.id
		}
	}
	return mine, byName, byAddress, rows.Err()
}

// setSourceGroups replaces the groups a source put a machine in, creating the
// groups that do not exist yet.
func setSourceGroups(ctx context.Context, tx pgx.Tx, machineID uuid.UUID, groups []string) error {
	if _, err := tx.Exec(ctx, `DELETE FROM machine_group_members WHERE machine_id = $1 AND from_source`, machineID); err != nil {
		return err
	}
	for _, name := range groups {
		if _, err := tx.Exec(ctx, `INSERT INTO machine_groups (name) VALUES ($1) ON CONFLICT (name) DO NOTHING`, name); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO machine_group_members (machine_id, group_id, from_source)
			SELECT $1, id, true FROM machine_groups WHERE name = $2
			ON CONFLICT (machine_id, group_id) DO UPDATE SET from_source = true`, machineID, name)
		if err != nil {
			return err
		}
	}
	return nil
}
