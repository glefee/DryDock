package server

import (
	"context"
	"slices"
	"time"

	"github.com/google/uuid"

	"drydock/internal/store"
)

func (f *fakeDB) VulnFacts(context.Context, time.Time) ([]store.VulnFact, []store.AcceptanceSpan, error) {
	return nil, nil, f.err
}

func (f *fakeDB) MachineFacts(context.Context) ([]store.MachineFact, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []store.MachineFact
	for _, m := range f.inv.machines {
		out = append(out, store.MachineFact{ID: m.ID, Name: m.Name, OS: m.OSName + " " + m.OSVersion, Status: m.Status})
	}
	return out, f.err
}

func (f *fakeDB) SupportEnds(context.Context) (map[[2]string]*time.Time, error) {
	return map[[2]string]*time.Time{}, f.err
}

func (f *fakeDB) ExceptionFacts(context.Context) ([]store.ExceptionFact, error) { return nil, f.err }

func (f *fakeDB) JobFacts(context.Context, time.Time) ([]store.JobFact, error) { return nil, f.err }

func (f *fakeDB) GroupFacts(context.Context) (map[uuid.UUID]string, map[uuid.UUID][]uuid.UUID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	names := map[uuid.UUID]string{}
	members := map[uuid.UUID][]uuid.UUID{}
	for id, g := range f.inv.groups {
		names[id] = g.Name
	}
	for id, m := range f.inv.machines {
		for _, g := range m.Groups {
			members[id] = append(members[id], g.ID)
		}
	}
	return names, members, f.err
}

func (f *fakeDB) TopPackages(context.Context, []uuid.UUID, int) ([]store.PackageCount, error) {
	return nil, f.err
}

func (f *fakeDB) ListDashboards(_ context.Context, userID uuid.UUID) ([]store.Dashboard, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []store.Dashboard
	for _, d := range f.dashboards {
		if d.OwnerID == userID || d.Shared {
			out = append(out, d)
		}
	}
	slices.SortFunc(out, func(a, b store.Dashboard) int { return a.CreatedAt.Compare(b.CreatedAt) })
	return out, f.err
}

func (f *fakeDB) GetDashboard(_ context.Context, id, userID uuid.UUID) (store.Dashboard, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.dashboards[id]
	if !ok || d.OwnerID != userID && !d.Shared {
		return store.Dashboard{}, store.ErrNotFound
	}
	return d, nil
}

func (f *fakeDB) CreateDashboard(_ context.Context, d store.Dashboard, event store.AuditEvent) (store.Dashboard, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.dashboards == nil {
		f.dashboards = map[uuid.UUID]store.Dashboard{}
	}
	d.CreatedAt, d.UpdatedAt = time.Now(), time.Now()
	f.dashboards[d.ID] = d
	f.record(event)
	return d, nil
}

func (f *fakeDB) fakeOwnership(id, actor uuid.UUID, admin bool) (store.Dashboard, error) {
	d, ok := f.dashboards[id]
	switch {
	case !ok:
		return d, store.ErrNotFound
	case d.OwnerID == actor || admin && d.Shared:
		return d, nil
	case !d.Shared:
		return d, store.ErrNotFound
	}
	return d, store.ErrNotOwner
}

func (f *fakeDB) UpdateDashboard(_ context.Context, d store.Dashboard, actor uuid.UUID, admin bool, event store.AuditEvent) (store.Dashboard, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	old, err := f.fakeOwnership(d.ID, actor, admin)
	if err != nil {
		return store.Dashboard{}, err
	}
	d.OwnerID, d.OwnerLabel, d.CreatedAt, d.UpdatedAt = old.OwnerID, old.OwnerLabel, old.CreatedAt, time.Now()
	f.dashboards[d.ID] = d
	f.record(event)
	return d, nil
}

func (f *fakeDB) DeleteDashboard(_ context.Context, id, actor uuid.UUID, admin bool, event store.AuditEvent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, err := f.fakeOwnership(id, actor, admin); err != nil {
		return err
	}
	delete(f.dashboards, id)
	f.record(event)
	return nil
}
