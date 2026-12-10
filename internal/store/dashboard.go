package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrNotOwner is returned when someone changes a dashboard that is not theirs.
var ErrNotOwner = errors.New("not the owner")

// Dashboard is a dashboard a user built. Cards is the JSON of its cards.
type Dashboard struct {
	ID          uuid.UUID
	Name        string
	Description string
	OwnerID     uuid.UUID
	OwnerLabel  string
	Shared      bool
	Cards       []byte
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

const dashboardColumns = `id, name, description, owner_id, owner_label, shared, cards, created_at, updated_at`

// ListDashboards returns the dashboards of a user and those shared by others.
func (s *Store) ListDashboards(ctx context.Context, userID uuid.UUID) ([]Dashboard, error) {
	rows, _ := s.pool.Query(ctx, `SELECT `+dashboardColumns+` FROM dashboards WHERE owner_id = $1 OR shared ORDER BY lower(name), id`, userID)
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Dashboard])
	if err != nil {
		return nil, fmt.Errorf("list dashboards: %w", err)
	}
	return list, nil
}

// GetDashboard returns a dashboard its owner or anyone, once shared, can read.
func (s *Store) GetDashboard(ctx context.Context, id, userID uuid.UUID) (Dashboard, error) {
	rows, _ := s.pool.Query(ctx, `SELECT `+dashboardColumns+` FROM dashboards WHERE id = $1 AND (owner_id = $2 OR shared)`, id, userID)
	d, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[Dashboard])
	if errors.Is(err, pgx.ErrNoRows) {
		return Dashboard{}, ErrNotFound
	}
	if err != nil {
		return Dashboard{}, fmt.Errorf("get dashboard: %w", err)
	}
	return d, nil
}

// CreateDashboard stores a new dashboard.
func (s *Store) CreateDashboard(ctx context.Context, d Dashboard, event AuditEvent) (Dashboard, error) {
	event.Target = d.Name
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO dashboards (id, name, description, owner_id, owner_label, shared, cards)
			VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING created_at, updated_at`,
			d.ID, d.Name, d.Description, d.OwnerID, d.OwnerLabel, d.Shared, d.Cards).Scan(&d.CreatedAt, &d.UpdatedAt)
	})
	if err != nil {
		return Dashboard{}, fmt.Errorf("create dashboard: %w", err)
	}
	return d, nil
}

// UpdateDashboard changes a dashboard; only its owner, or an administrator, may.
func (s *Store) UpdateDashboard(ctx context.Context, d Dashboard, actor uuid.UUID, admin bool, event AuditEvent) (Dashboard, error) {
	event.Target = d.Name
	var out Dashboard
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		if err := ownership(ctx, tx, d.ID, actor, admin); err != nil {
			return err
		}
		rows, _ := tx.Query(ctx, `
			UPDATE dashboards SET name = $2, description = $3, shared = $4, cards = $5, updated_at = now()
			WHERE id = $1 RETURNING `+dashboardColumns, d.ID, d.Name, d.Description, d.Shared, d.Cards)
		var err error
		out, err = pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[Dashboard])
		return err
	})
	if err != nil {
		return Dashboard{}, passthrough("update dashboard", err)
	}
	return out, nil
}

// DeleteDashboard removes a dashboard; only its owner, or an administrator, may.
func (s *Store) DeleteDashboard(ctx context.Context, id, actor uuid.UUID, admin bool, event AuditEvent) error {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		if err := ownership(ctx, tx, id, actor, admin); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `DELETE FROM dashboards WHERE id = $1 RETURNING name`, id).Scan(&event.Target)
	})
	if err != nil {
		return passthrough("delete dashboard", err)
	}
	return nil
}

// ownership locks a dashboard and checks who changes it. Someone who cannot
// read it learns nothing of it.
func ownership(ctx context.Context, tx pgx.Tx, id, actor uuid.UUID, admin bool) error {
	var owner uuid.UUID
	var shared bool
	err := tx.QueryRow(ctx, `SELECT owner_id, shared FROM dashboards WHERE id = $1 FOR UPDATE`, id).Scan(&owner, &shared)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return ErrNotFound
	case err != nil:
		return err
	case owner == actor || admin && shared:
		return nil
	case !shared:
		return ErrNotFound
	}
	return ErrNotOwner
}
