package store

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"drydock/internal/maintenance"
)

// ErrOutsideWindow reports a change asked for outside the maintenance
// windows of the machine.
var ErrOutsideWindow = errors.New("outside the maintenance windows")

// ErrCanary reports an application in a batch while the first one runs.
var ErrCanary = errors.New("the first application of the batch is not over")

// ErrBatchHalted reports an application in a batch where one failed.
var ErrBatchHalted = errors.New("an application of the batch failed")

// GroupWindows returns the maintenance windows of a group.
func (s *Store) GroupWindows(ctx context.Context, groupID uuid.UUID) ([]maintenance.Window, error) {
	return s.windows(ctx, s.pool, `SELECT days, start, duration, time_zone FROM maintenance_windows WHERE group_id = $1 ORDER BY created_at, id`, groupID)
}

// MachineWindows returns the maintenance windows of the groups of a machine.
func (s *Store) MachineWindows(ctx context.Context, machineID uuid.UUID) ([]maintenance.Window, error) {
	return s.windows(ctx, s.pool, machineWindowsSQL, machineID)
}

const machineWindowsSQL = `SELECT w.days, w.start, w.duration, w.time_zone FROM maintenance_windows w
	JOIN machine_group_members gm ON gm.group_id = w.group_id WHERE gm.machine_id = $1 ORDER BY w.created_at, w.id`

type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func (s *Store) windows(ctx context.Context, q querier, sql string, id uuid.UUID) ([]maintenance.Window, error) {
	rows, _ := q.Query(ctx, sql, id)
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[maintenance.Window])
	if err != nil {
		return nil, fmt.Errorf("read maintenance windows: %w", err)
	}
	return list, nil
}

// SetGroupWindows replaces the maintenance windows of a group.
func (s *Store) SetGroupWindows(ctx context.Context, groupID uuid.UUID, windows []maintenance.Window, event AuditEvent) error {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT name FROM machine_groups WHERE id = $1 FOR UPDATE`, groupID).Scan(&event.Target)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM maintenance_windows WHERE group_id = $1`, groupID); err != nil {
			return err
		}
		for _, w := range windows {
			if _, err := tx.Exec(ctx, `INSERT INTO maintenance_windows (group_id, days, start, duration, time_zone) VALUES ($1, $2, $3, $4, $5)`,
				groupID, w.Days, w.Start, w.Duration, w.TimeZone); err != nil {
				return err
			}
		}
		event.Detail = map[string]string{"group": groupID.String(), "windows": strconv.Itoa(len(windows))}
		return nil
	})
	return passthrough("set maintenance windows", err)
}
