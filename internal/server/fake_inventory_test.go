package server

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"drydock/internal/store"
)

type fakeInventory struct {
	identities map[uuid.UUID]store.SSHIdentity
	sealed     map[uuid.UUID][]byte
	groups     map[uuid.UUID]store.MachineGroup
	machines   map[uuid.UUID]*store.Machine
	sources    map[uuid.UUID]*fakeSource
	authority  *store.SSHAuthority
	caSealed   []byte
}

func newFakeInventory() fakeInventory {
	return fakeInventory{
		identities: map[uuid.UUID]store.SSHIdentity{}, sealed: map[uuid.UUID][]byte{},
		groups: map[uuid.UUID]store.MachineGroup{}, machines: map[uuid.UUID]*store.Machine{}, sources: map[uuid.UUID]*fakeSource{},
	}
}

func (f *fakeDB) record(event store.AuditEvent) { f.audit = append(f.audit, event) }

func (f *fakeDB) CreateSSHIdentity(_ context.Context, id store.SSHIdentity, sealedKey []byte, event store.AuditEvent) (store.SSHIdentity, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, existing := range f.inv.identities {
		if existing.Name == id.Name {
			return store.SSHIdentity{}, store.ErrConflict
		}
	}
	id.CreatedAt = time.Now()
	f.inv.identities[id.ID] = id
	f.inv.sealed[id.ID] = sealedKey
	f.record(event)
	return id, nil
}

func (f *fakeDB) ListSSHIdentities(context.Context) ([]store.SSHIdentity, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var list []store.SSHIdentity
	for _, id := range f.inv.identities {
		for _, m := range f.inv.machines {
			if m.IdentityID == id.ID {
				id.Machines++
			}
		}
		list = append(list, id)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return list, nil
}

func (f *fakeDB) DeleteSSHIdentity(_ context.Context, id uuid.UUID, event store.AuditEvent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.inv.identities[id]; !ok {
		return store.ErrNotFound
	}
	for _, m := range f.inv.machines {
		if m.IdentityID == id {
			return store.ErrInUse
		}
	}
	delete(f.inv.identities, id)
	delete(f.inv.sealed, id)
	f.record(event)
	return nil
}

func (f *fakeDB) CreateMachineGroup(_ context.Context, name, description string, event store.AuditEvent) (store.MachineGroup, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, g := range f.inv.groups {
		if g.Name == name {
			return store.MachineGroup{}, store.ErrConflict
		}
	}
	g := store.MachineGroup{ID: uuid.New(), Name: name, Description: description}
	f.inv.groups[g.ID] = g
	f.record(event)
	return g, nil
}

func (f *fakeDB) ListMachineGroups(context.Context) ([]store.MachineGroup, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var list []store.MachineGroup
	for _, g := range f.inv.groups {
		list = append(list, g)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return list, nil
}

func (f *fakeDB) DeleteMachineGroup(_ context.Context, id uuid.UUID, event store.AuditEvent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.inv.groups[id]; !ok {
		return store.ErrNotFound
	}
	delete(f.inv.groups, id)
	f.record(event)
	return nil
}

func (f *fakeDB) apply(m *store.Machine, in store.MachineInput) error {
	if _, ok := f.inv.identities[in.IdentityID]; !ok {
		return store.ErrInvalidReference
	}
	for _, other := range f.inv.machines {
		if other != m && strings.EqualFold(other.Name, in.Name) {
			return store.ErrConflict
		}
	}
	var groups []store.GroupRef
	for _, id := range in.GroupIDs {
		g, ok := f.inv.groups[id]
		if !ok {
			return store.ErrInvalidReference
		}
		groups = append(groups, store.GroupRef{ID: g.ID, Name: g.Name})
	}
	m.Name, m.Address, m.Port, m.Username = in.Name, in.Address, in.Port, in.Username
	m.IdentityID, m.Description, m.Tags, m.Groups = in.IdentityID, in.Description, in.Tags, groups
	return nil
}

func (f *fakeDB) CreateMachine(_ context.Context, in store.MachineInput, event store.AuditEvent) (store.Machine, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := &store.Machine{ID: uuid.New(), Status: "unknown", SudoProfile: "none", CreatedAt: time.Now()}
	if err := f.apply(m, in); err != nil {
		return store.Machine{}, err
	}
	f.inv.machines[m.ID] = m
	f.record(event)
	return *m, nil
}

func (f *fakeDB) UpdateMachine(_ context.Context, id uuid.UUID, in store.MachineInput, event store.AuditEvent) (store.Machine, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.inv.machines[id]
	if !ok {
		return store.Machine{}, store.ErrNotFound
	}
	if m.SourceID != nil && (m.Name != in.Name || m.Address != in.Address) {
		return store.Machine{}, store.ErrManaged
	}
	if err := f.apply(m, in); err != nil {
		return store.Machine{}, err
	}
	f.record(event)
	return *m, nil
}

func (f *fakeDB) ArchiveMachine(_ context.Context, id uuid.UUID, event store.AuditEvent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.inv.machines[id]; !ok {
		return store.ErrNotFound
	}
	delete(f.inv.machines, id)
	f.record(event)
	return nil
}

func (f *fakeDB) Machine(_ context.Context, id uuid.UUID) (store.Machine, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.inv.machines[id]
	if !ok {
		return store.Machine{}, store.ErrNotFound
	}
	out := *m
	out.Baseline = f.effective(m)
	return out, nil
}

func (f *fakeDB) ListMachines(_ context.Context, filter store.MachineFilter) ([]store.Machine, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var list []store.Machine
	for _, m := range f.inv.machines {
		if filter.Query != "" && !strings.Contains(strings.ToLower(m.Name+" "+m.Address), strings.ToLower(filter.Query)) {
			continue
		}
		if filter.Tag != "" && !contains(m.Tags, filter.Tag) {
			continue
		}
		list = append(list, *m)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return list, nil
}

func contains(list []string, item string) bool {
	for _, v := range list {
		if v == item {
			return true
		}
	}
	return false
}

func (f *fakeDB) MachineAccess(_ context.Context, id uuid.UUID) (store.MachineAccess, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.inv.machines[id]
	if !ok {
		return store.MachineAccess{}, store.ErrNotFound
	}
	access := store.MachineAccess{Machine: *m, SealedKey: f.inv.sealed[m.IdentityID], IdentityID: m.IdentityID}
	if f.inv.identities[m.IdentityID].Certified {
		access.Authority = &store.SealedAuthority{ID: f.inv.authority.ID, SealedKey: f.inv.caSealed}
	}
	return access, nil
}

func (f *fakeDB) SSHAuthority(context.Context) (store.SSHAuthority, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.inv.authority == nil {
		return store.SSHAuthority{}, store.ErrNotFound
	}
	return *f.inv.authority, nil
}

func (f *fakeDB) CreateSSHAuthority(_ context.Context, a store.SSHAuthority, sealedKey []byte, event store.AuditEvent) (store.SSHAuthority, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.inv.authority != nil {
		return store.SSHAuthority{}, store.ErrConflict
	}
	a.CreatedAt = time.Now()
	f.inv.authority, f.inv.caSealed = &a, sealedKey
	f.record(event)
	return a, nil
}

func (f *fakeDB) SetIdentityCertified(_ context.Context, id uuid.UUID, certified bool, event store.AuditEvent) (store.SSHIdentity, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	identity, ok := f.inv.identities[id]
	if !ok {
		return store.SSHIdentity{}, store.ErrNotFound
	}
	if certified && f.inv.authority == nil {
		return store.SSHIdentity{}, store.ErrNoAuthority
	}
	identity.Certified = certified
	f.inv.identities[id] = identity
	f.record(event)
	return identity, nil
}

func (f *fakeDB) RecordProbe(_ context.Context, id uuid.UUID, rec store.ProbeRecord, event store.AuditEvent) (store.Machine, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.inv.machines[id]
	if !ok {
		return store.Machine{}, store.ErrNotFound
	}
	now := time.Now()
	m.Status, m.CheckedAt = rec.Status, &now
	if rec.PresentedHostKey != "" {
		m.PresentedHostKey = &rec.PresentedHostKey
	}
	if rec.Status == "ok" {
		m.SudoProfile, m.OSName, m.OSVersion, m.Kernel, m.Arch = rec.SudoProfile, rec.OSName, rec.OSVersion, rec.Kernel, rec.Arch
	}
	f.record(event)
	return *m, nil
}

func (f *fakeDB) TrustHostKey(_ context.Context, id uuid.UUID, hostKey string, event store.AuditEvent) (store.Machine, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.inv.machines[id]
	if !ok || m.PresentedHostKey == nil || *m.PresentedHostKey != hostKey {
		return store.Machine{}, store.ErrNotFound
	}
	m.HostKey, m.Status = &hostKey, "unknown"
	f.record(event)
	return *m, nil
}
