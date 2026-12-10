package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"

	"drydock/internal/secretbox"
	"drydock/internal/source"
	"drydock/internal/store"
)

// SourceDatabase is what a synchronisation needs from the persistence layer.
type SourceDatabase interface {
	SourceSecret(ctx context.Context, id uuid.UUID) (store.Source, []byte, error)
	DueSources(ctx context.Context) ([]uuid.UUID, error)
	FailSync(ctx context.Context, id uuid.UUID, code string, event store.AuditEvent) (store.Source, error)
	ApplySync(ctx context.Context, id uuid.UUID, hosts []store.SourceHost, rejected []store.SyncRejection, event store.AuditEvent) (store.Source, error)
}

// FetchFunc reads the hosts of a source; source.Fetch unless a test replaces it.
type FetchFunc func(ctx context.Context, kind string, cfg source.Config, secret string) ([]source.Host, error)

var errSyncRunning = errors.New("a synchronisation of this source is already running")

// syncTimeout bounds a synchronisation, below the write timeout of the server.
const syncTimeout = 50 * time.Second

// Synchroniser brings the inventory in line with its sources.
type Synchroniser struct {
	db      SourceDatabase
	secrets *secretbox.Box
	fetch   FetchFunc
	running sync.Map
}

// NewSynchroniser returns a synchroniser; a nil fetch reads the real sources.
func NewSynchroniser(db SourceDatabase, secrets *secretbox.Box, fetch FetchFunc) *Synchroniser {
	if fetch == nil {
		fetch = source.Fetch
	}
	return &Synchroniser{db: db, secrets: secrets, fetch: fetch}
}

// sourceContext binds a sealed secret to its source.
func sourceContext(id uuid.UUID) string { return "source:" + id.String() }

// Sync reads a source and applies what it lists. A source that cannot be read
// is recorded as failed and changes no machine.
func (s *Synchroniser) Sync(ctx context.Context, id uuid.UUID, event store.AuditEvent) (store.Source, error) {
	if _, busy := s.running.LoadOrStore(id, true); busy {
		return store.Source{}, errSyncRunning
	}
	defer s.running.Delete(id)

	src, sealed, err := s.db.SourceSecret(ctx, id)
	if err != nil {
		return store.Source{}, err
	}
	var cfg source.Config
	if err := json.Unmarshal(src.Config, &cfg); err != nil {
		return store.Source{}, err
	}
	var secret string
	if sealed != nil {
		opened, err := s.secrets.Open(sealed, sourceContext(id))
		if err != nil {
			return store.Source{}, err
		}
		secret = string(opened)
	}

	fetchCtx, cancel := context.WithTimeout(ctx, syncTimeout)
	defer cancel()
	hosts, err := s.fetch(fetchCtx, src.Kind, cfg, secret)
	if err != nil {
		code := "failed"
		var failure *source.Error
		if errors.As(err, &failure) {
			code = failure.Code
		}
		event.Outcome = store.OutcomeFailure
		event.Detail = map[string]string{"source": id.String(), "error": code}
		return s.db.FailSync(ctx, id, code, event)
	}

	kept, refused := source.Clean(hosts)
	list := make([]store.SourceHost, 0, len(kept))
	for _, h := range kept {
		list = append(list, store.SourceHost{Ref: h.Ref, Name: h.Name, Address: h.Address, Port: h.Port, Tags: h.Tags, Groups: h.Groups})
	}
	rejected := make([]store.SyncRejection, 0, len(refused))
	for _, r := range refused {
		rejected = append(rejected, store.SyncRejection{Name: r.Name, Reason: r.Reason})
	}
	return s.db.ApplySync(ctx, id, list, rejected, event)
}

// Run synchronises the sources whose schedule is due, until ctx is done.
func (s *Synchroniser) Run(ctx context.Context, logger *slog.Logger) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		ids, err := s.db.DueSources(ctx)
		if err != nil && ctx.Err() == nil {
			logger.Warn("due sources not listed", "error", err)
		}
		for _, id := range ids {
			event := store.AuditEvent{Actor: "drydock", Action: "source.sync", Outcome: store.OutcomeSuccess}
			if _, err := s.Sync(ctx, id, event); err != nil && !errors.Is(err, errSyncRunning) && ctx.Err() == nil {
				logger.Warn("source not synchronised", "source", id.String(), "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
