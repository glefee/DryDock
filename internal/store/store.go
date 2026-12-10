// Package store is the PostgreSQL persistence layer of Drydock.
package store

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Store gives access to the Drydock database.
type Store struct {
	pool *pgxpool.Pool
}

// Open connects to the database at url and verifies the connection.
func Open(ctx context.Context, url string) (*Store, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connect to database: %w", err)
	}
	return &Store{pool: pool}, nil
}

// Close releases every connection held by the store.
func (s *Store) Close() {
	s.pool.Close()
}

// Ping reports whether the database answers.
func (s *Store) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

// Instance describes this installation as recorded in the database.
type Instance struct {
	ID            uuid.UUID
	SchemaVersion int
}

// Instance returns the installation identifier and the schema version.
func (s *Store) Instance(ctx context.Context) (Instance, error) {
	var inst Instance
	err := s.pool.QueryRow(ctx,
		`SELECT i.instance_id, (SELECT max(version) FROM schema_migrations) FROM instance i`,
	).Scan(&inst.ID, &inst.SchemaVersion)
	if err != nil {
		return Instance{}, fmt.Errorf("read instance: %w", err)
	}
	return inst, nil
}
