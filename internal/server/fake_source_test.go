package server

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"drydock/internal/store"
)

type fakeSource struct {
	store.Source
	sealed []byte
}

func (f *fakeDB) CreateSource(_ context.Context, in store.SourceInput, event store.AuditEvent) (store.Source, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, existing := range f.inv.sources {
		if existing.Name == in.Name {
			return store.Source{}, store.ErrConflict
		}
	}
	if _, ok := f.inv.identities[in.IdentityID]; !ok {
		return store.Source{}, store.ErrInvalidReference
	}
	src := &fakeSource{sealed: in.Secret, Source: store.Source{
		ID: in.ID, Name: in.Name, Kind: in.Kind, Config: in.Config, HasSecret: in.Secret != nil, IdentityID: in.IdentityID,
		Username: in.Username, Port: in.Port, IntervalMinutes: in.IntervalMinutes, ArchiveAfterDays: in.ArchiveAfterDays,
		LastStatus: store.SyncNever, CreatedAt: time.Now(),
	}}
	f.inv.sources[in.ID] = src
	f.record(event)
	return src.Source, nil
}

func (f *fakeDB) UpdateSource(_ context.Context, in store.SourceInput, event store.AuditEvent) (store.Source, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	src, ok := f.inv.sources[in.ID]
	if !ok || src.Kind != in.Kind {
		return store.Source{}, store.ErrNotFound
	}
	src.Name, src.Config, src.IdentityID, src.Username, src.Port = in.Name, in.Config, in.IdentityID, in.Username, in.Port
	src.IntervalMinutes, src.ArchiveAfterDays = in.IntervalMinutes, in.ArchiveAfterDays
	if in.Secret != nil {
		src.sealed, src.HasSecret = in.Secret, true
	}
	f.record(event)
	return src.Source, nil
}

func (f *fakeDB) DeleteSource(_ context.Context, id uuid.UUID, event store.AuditEvent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.inv.sources[id]; !ok {
		return store.ErrNotFound
	}
	delete(f.inv.sources, id)
	f.record(event)
	return nil
}

func (f *fakeDB) Source(_ context.Context, id uuid.UUID) (store.Source, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	src, ok := f.inv.sources[id]
	if !ok {
		return store.Source{}, store.ErrNotFound
	}
	return src.Source, nil
}

func (f *fakeDB) ListSources(context.Context) ([]store.Source, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var list []store.Source
	for _, src := range f.inv.sources {
		list = append(list, src.Source)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return list, nil
}

func (f *fakeDB) SourceSecret(_ context.Context, id uuid.UUID) (store.Source, []byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	src, ok := f.inv.sources[id]
	if !ok {
		return store.Source{}, nil, store.ErrNotFound
	}
	return src.Source, src.sealed, nil
}

func (f *fakeDB) DueSources(context.Context) ([]uuid.UUID, error) { return nil, nil }

func (f *fakeDB) FailSync(_ context.Context, id uuid.UUID, code string, event store.AuditEvent) (store.Source, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	src, ok := f.inv.sources[id]
	if !ok {
		return store.Source{}, store.ErrNotFound
	}
	now := time.Now()
	src.LastSyncAt, src.LastStatus, src.LastError = &now, store.SyncFailed, code
	f.record(event)
	return src.Source, nil
}

// ApplySync creates the machines that are new; the reconciliation itself is
// tested with the store.
func (f *fakeDB) ApplySync(_ context.Context, id uuid.UUID, hosts []store.SourceHost, rejected []store.SyncRejection, event store.AuditEvent) (store.Source, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	src, ok := f.inv.sources[id]
	if !ok {
		return store.Source{}, store.ErrNotFound
	}
	summary := store.SyncSummary{Rejected: rejected}
next:
	for _, h := range hosts {
		for _, m := range f.inv.machines {
			if strings.EqualFold(m.Name, h.Name) {
				summary.Unchanged++
				continue next
			}
		}
		machineID := uuid.New()
		f.inv.machines[machineID] = &store.Machine{
			ID: machineID, Name: h.Name, Address: h.Address, Port: src.Port, Username: src.Username, IdentityID: src.IdentityID,
			Status: "unknown", SudoProfile: "none", SourceID: &src.ID, SourceName: &src.Name, SourceTags: h.Tags, CreatedAt: time.Now(),
		}
		summary.Created++
	}
	now := time.Now()
	src.LastSyncAt, src.LastStatus, src.LastError, src.Summary = &now, store.SyncOK, "", summary
	src.Machines = summary.Created + summary.Unchanged
	f.record(event)
	return src.Source, nil
}
