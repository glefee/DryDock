package store

import (
	"errors"
	"testing"

	"github.com/google/uuid"
)

func testSource(t *testing.T, s *Store, identity SSHIdentity) Source {
	t.Helper()
	src, err := s.CreateSource(t.Context(), SourceInput{
		ID: uuid.New(), Name: "netbox", Kind: "netbox", Config: []byte(`{"url":"https://netbox.example.com"}`), Secret: []byte("sealed"),
		IdentityID: identity.ID, Username: "drydock", Port: 22, ArchiveAfterDays: 30,
	}, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	return src
}

func sync(t *testing.T, s *Store, src Source, hosts ...SourceHost) SyncSummary {
	t.Helper()
	got, err := s.ApplySync(t.Context(), src.ID, hosts, nil, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	if got.LastStatus != SyncOK || got.LastSyncAt == nil {
		t.Fatalf("source after synchronisation: %+v", got)
	}
	return got.Summary
}

func machineNamed(t *testing.T, s *Store, name string) Machine {
	t.Helper()
	list, err := s.ListMachines(t.Context(), MachineFilter{Query: name})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range list {
		if m.Name == name {
			return m
		}
	}
	t.Fatalf("no machine named %s in %+v", name, list)
	return Machine{}
}

func TestSourceCRUD(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	identity := testIdentity(t, s)
	src := testSource(t, s, identity)
	if !src.HasSecret || src.LastStatus != SyncNever || src.Kind != "netbox" {
		t.Errorf("created source: %+v", src)
	}
	if _, err := s.CreateSource(ctx, SourceInput{ID: uuid.New(), Name: "netbox", Kind: "netbox", Config: []byte(`{}`), IdentityID: identity.ID, Username: "drydock", Port: 22}, inventoryEvent); !errors.Is(err, ErrConflict) {
		t.Errorf("duplicate name: error = %v, want ErrConflict", err)
	}

	in := SourceInput{ID: src.ID, Name: "cmdb", Kind: "netbox", Config: []byte(`{"url":"https://cmdb.example.com"}`), IdentityID: identity.ID, Username: "audit", Port: 2222, IntervalMinutes: 60}
	updated, err := s.UpdateSource(ctx, in, inventoryEvent)
	if err != nil || updated.Name != "cmdb" || updated.Port != 2222 || updated.IntervalMinutes != 60 {
		t.Fatalf("UpdateSource = %+v, %v", updated, err)
	}
	if _, sealed, err := s.SourceSecret(ctx, src.ID); err != nil || string(sealed) != "sealed" {
		t.Errorf("an update without a secret must keep it: %q, %v", sealed, err)
	}
	in.Kind = "freeipa"
	if _, err := s.UpdateSource(ctx, in, inventoryEvent); !errors.Is(err, ErrNotFound) {
		t.Errorf("changing the kind: error = %v, want ErrNotFound", err)
	}

	due, err := s.DueSources(ctx)
	if err != nil || len(due) != 1 || due[0] != src.ID {
		t.Errorf("DueSources = %v, %v", due, err)
	}
	if _, err := s.FailSync(ctx, src.ID, "unreachable", inventoryEvent); err != nil {
		t.Fatal(err)
	}
	failed, _ := s.Source(ctx, src.ID)
	if failed.LastStatus != SyncFailed || failed.LastError != "unreachable" {
		t.Errorf("failed source: %+v", failed)
	}
	if due, _ := s.DueSources(ctx); len(due) != 0 {
		t.Errorf("a source just synchronised is not due: %v", due)
	}
}

func TestSyncCreatesUpdatesAndIsIdempotent(t *testing.T) {
	s := openTestStore(t)
	identity := testIdentity(t, s)
	src := testSource(t, s, identity)
	web := SourceHost{Ref: "vm:1", Name: "web-01", Address: "192.0.2.1", Tags: []string{"prod"}, Groups: []string{"Rennes", "Web"}}
	db := SourceHost{Ref: "vm:2", Name: "db-01", Address: "192.0.2.2", Port: 2222}

	if got := sync(t, s, src, web, db); got.Created != 2 {
		t.Fatalf("first synchronisation: %+v", got)
	}
	m := machineNamed(t, s, "web-01")
	if m.SourceID == nil || *m.SourceID != src.ID || *m.SourceName != "netbox" || m.Username != "drydock" || m.IdentityID != identity.ID ||
		m.Port != 22 || len(m.SourceTags) != 1 || len(m.Groups) != 2 || !m.Groups[0].FromSource {
		t.Errorf("imported machine: %+v", m)
	}
	if machineNamed(t, s, "db-01").Port != 2222 {
		t.Error("the port given by the source must be used")
	}

	if got := sync(t, s, src, web, db); got.Created != 0 || got.Updated != 0 || got.Unchanged != 2 {
		t.Errorf("second synchronisation: %+v", got)
	}

	web.Name, web.Address, web.Groups = "web-001", "192.0.2.10", []string{"Web"}
	if got := sync(t, s, src, web, db); got.Updated != 1 || got.Unchanged != 1 || got.Created != 0 {
		t.Errorf("after a rename: %+v", got)
	}
	renamed := machineNamed(t, s, "web-001")
	if renamed.ID != m.ID || renamed.Address != "192.0.2.10" || len(renamed.Groups) != 1 {
		t.Errorf("the machine must be kept and updated: %+v", renamed)
	}
	groups, _ := s.ListMachineGroups(t.Context())
	if len(groups) != 2 {
		t.Errorf("groups are created once and kept: %+v", groups)
	}
}

func TestSyncKeepsWhatUsersSet(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	identity := testIdentity(t, s)
	src := testSource(t, s, identity)
	host := SourceHost{Ref: "vm:1", Name: "web-01", Address: "192.0.2.1", Tags: []string{"prod"}, Groups: []string{"Web"}}
	sync(t, s, src, host)
	m := machineNamed(t, s, "web-01")
	team, err := s.CreateMachineGroup(ctx, "Team A", "", inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}

	in := MachineInput{Name: "web-01", Address: "192.0.2.1", Port: 2200, Username: "audit", IdentityID: identity.ID, Tags: []string{"critical"}, GroupIDs: []uuid.UUID{team.ID}}
	if _, err := s.UpdateMachine(ctx, m.ID, in, inventoryEvent); err != nil {
		t.Fatal(err)
	}
	renamed := in
	renamed.Name = "other"
	if _, err := s.UpdateMachine(ctx, m.ID, renamed, inventoryEvent); !errors.Is(err, ErrManaged) {
		t.Errorf("renaming a sourced machine: error = %v, want ErrManaged", err)
	}

	if got := sync(t, s, src, host); got.Unchanged != 1 {
		t.Errorf("synchronisation after a user change: %+v", got)
	}
	m = machineNamed(t, s, "web-01")
	if m.Port != 2200 || m.Username != "audit" || len(m.Tags) != 1 || m.Tags[0] != "critical" || len(m.Groups) != 2 {
		t.Errorf("user settings were lost: %+v", m)
	}
}

func TestSyncFlagsConflicts(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	identity := testIdentity(t, s)
	src := testSource(t, s, identity)
	manual, err := s.CreateMachine(ctx, MachineInput{Name: "Web-01", Address: "192.0.2.1", Port: 22, Username: "drydock", IdentityID: identity.ID}, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}

	got := sync(t, s, src,
		SourceHost{Ref: "vm:1", Name: "web-01", Address: "192.0.2.50"},
		SourceHost{Ref: "vm:2", Name: "other", Address: "192.0.2.1"},
		SourceHost{Ref: "vm:3", Name: "fine", Address: "192.0.2.3"})
	if got.Created != 1 || len(got.Conflicts) != 2 {
		t.Fatalf("summary: %+v", got)
	}
	reasons := map[string]string{}
	for _, c := range got.Conflicts {
		reasons[c.Name] = c.Reason
		if c.MachineID == nil || *c.MachineID != manual.ID {
			t.Errorf("conflict must name the machine in the way: %+v", c)
		}
	}
	if reasons["web-01"] != "name_taken" || reasons["other"] != "address_taken" {
		t.Errorf("reasons = %v", reasons)
	}
	if m, _ := s.Machine(ctx, manual.ID); m.SourceID != nil || m.Address != "192.0.2.1" {
		t.Errorf("the machine registered by hand was changed: %+v", m)
	}
}

func TestSyncFlagsThenArchivesMissingMachines(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	identity := testIdentity(t, s)
	src := testSource(t, s, identity)
	a := SourceHost{Ref: "vm:1", Name: "a", Address: "192.0.2.1"}
	b := SourceHost{Ref: "vm:2", Name: "b", Address: "192.0.2.2"}
	sync(t, s, src, a, b)

	if got := sync(t, s, src, a); got.Missing != 1 || got.Archived != 0 {
		t.Fatalf("first absence: %+v", got)
	}
	missing := machineNamed(t, s, "b")
	if missing.MissingSince == nil {
		t.Fatal("a missing machine must be flagged, not removed")
	}
	if got := sync(t, s, src, a); got.Missing != 1 || got.Archived != 0 {
		t.Errorf("still missing, before the delay: %+v", got)
	}

	if got := sync(t, s, src, a, b); got.Updated != 1 {
		t.Errorf("back in the source: %+v", got)
	}
	if machineNamed(t, s, "b").MissingSince != nil {
		t.Error("the flag must be cleared when the machine is back")
	}

	sync(t, s, src, a)
	if _, err := s.pool.Exec(ctx, `UPDATE machines SET missing_since = now() - interval '31 days' WHERE id = $1`, missing.ID); err != nil {
		t.Fatal(err)
	}
	if got := sync(t, s, src, a); got.Archived != 1 || got.Missing != 0 {
		t.Fatalf("after the delay: %+v", got)
	}
	if _, err := s.Machine(ctx, missing.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("the machine must be archived: %v", err)
	}
	var kept int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM machines WHERE id = $1`, missing.ID).Scan(&kept); err != nil || kept != 1 {
		t.Errorf("an archived machine keeps its record: %d, %v", kept, err)
	}

	if got := sync(t, s, src, a, b); got.Restored != 1 || got.Created != 0 {
		t.Errorf("back after archiving: %+v", got)
	}
	if restored := machineNamed(t, s, "b"); restored.ID != missing.ID {
		t.Error("the same machine must come back, with its history")
	}
}

func TestSyncLeavesMachinesArchivedByAUserAlone(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	identity := testIdentity(t, s)
	src := testSource(t, s, identity)
	a := SourceHost{Ref: "vm:1", Name: "a", Address: "192.0.2.1"}
	sync(t, s, src, a)
	if err := s.ArchiveMachine(ctx, machineNamed(t, s, "a").ID, inventoryEvent); err != nil {
		t.Fatal(err)
	}
	if got := sync(t, s, src, a); got.Excluded != 1 || got.Created != 0 || got.Restored != 0 {
		t.Errorf("summary: %+v", got)
	}
}

func TestDeleteSourceKeepsItsMachines(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	identity := testIdentity(t, s)
	src := testSource(t, s, identity)
	sync(t, s, src, SourceHost{Ref: "vm:1", Name: "a", Address: "192.0.2.1", Tags: []string{"prod"}, Groups: []string{"Web"}})

	if err := s.DeleteSource(ctx, src.ID, inventoryEvent); err != nil {
		t.Fatal(err)
	}
	m := machineNamed(t, s, "a")
	if m.SourceID != nil || len(m.Tags) != 1 || m.Tags[0] != "prod" || len(m.Groups) != 1 || m.Groups[0].FromSource {
		t.Errorf("detached machine: %+v", m)
	}
	if err := s.DeleteSource(ctx, src.ID, inventoryEvent); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting twice: error = %v, want ErrNotFound", err)
	}
}
