package store

import (
	"errors"
	"testing"

	"github.com/google/uuid"
)

var inventoryEvent = AuditEvent{Actor: "test", Action: "inventory", Outcome: OutcomeSuccess}

func testIdentity(t *testing.T, s *Store) SSHIdentity {
	t.Helper()
	id, err := s.CreateSSHIdentity(t.Context(), SSHIdentity{ID: uuid.New(), Name: "prod", PublicKey: "ssh-ed25519 AAAA", Fingerprint: "SHA256:x"}, []byte("sealed"), inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestSSHIdentities(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	prod := testIdentity(t, s)

	if _, err := s.CreateSSHIdentity(ctx, SSHIdentity{ID: uuid.New(), Name: "prod"}, []byte("sealed"), inventoryEvent); !errors.Is(err, ErrConflict) {
		t.Errorf("duplicate name: error = %v, want ErrConflict", err)
	}
	m, err := s.CreateMachine(ctx, MachineInput{Name: "srv-01", Address: "10.0.0.5", Port: 22, Username: "drydock", IdentityID: prod.ID}, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	list, err := s.ListSSHIdentities(ctx)
	if err != nil || len(list) != 1 || list[0].Machines != 1 {
		t.Fatalf("ListSSHIdentities = %+v, %v", list, err)
	}
	if err := s.DeleteSSHIdentity(ctx, prod.ID, inventoryEvent); !errors.Is(err, ErrInUse) {
		t.Errorf("delete in use: error = %v, want ErrInUse", err)
	}
	access, err := s.MachineAccess(ctx, m.ID)
	if err != nil || string(access.SealedKey) != "sealed" || access.IdentityID != prod.ID {
		t.Errorf("MachineAccess = %+v, %v", access, err)
	}
	if err := s.DeleteSSHIdentity(ctx, uuid.New(), inventoryEvent); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown identity: error = %v, want ErrNotFound", err)
	}
}

func TestMachinesLifecycle(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	identity := testIdentity(t, s)
	web, err := s.CreateMachineGroup(ctx, "Web", "", inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	in := MachineInput{Name: "srv-01", Address: "10.0.0.5", Port: 22, Username: "drydock", IdentityID: identity.ID, Tags: []string{"prod"}, GroupIDs: []uuid.UUID{web.ID}}

	m, err := s.CreateMachine(ctx, in, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	if m.Status != "unknown" || m.SudoProfile != "none" || len(m.Groups) != 1 || m.Groups[0].Name != "Web" {
		t.Errorf("unexpected machine: %+v", m)
	}

	dup := in
	dup.Name = "SRV-01"
	if _, err := s.CreateMachine(ctx, dup, inventoryEvent); !errors.Is(err, ErrConflict) {
		t.Errorf("duplicate name: error = %v, want ErrConflict", err)
	}
	bad := in
	bad.Name, bad.IdentityID = "srv-02", uuid.New()
	if _, err := s.CreateMachine(ctx, bad, inventoryEvent); !errors.Is(err, ErrInvalidReference) {
		t.Errorf("unknown identity: error = %v, want ErrInvalidReference", err)
	}
	bad = in
	bad.Name, bad.GroupIDs = "srv-03", []uuid.UUID{uuid.New()}
	if _, err := s.CreateMachine(ctx, bad, inventoryEvent); !errors.Is(err, ErrInvalidReference) {
		t.Errorf("unknown group: error = %v, want ErrInvalidReference", err)
	}
	if all, _ := s.ListMachines(ctx, MachineFilter{}); len(all) != 1 {
		t.Errorf("%d machines after refused creations, want 1", len(all))
	}

	in.Description, in.GroupIDs = "front end", nil
	updated, err := s.UpdateMachine(ctx, m.ID, in, inventoryEvent)
	if err != nil || updated.Description != "front end" || len(updated.Groups) != 0 {
		t.Errorf("UpdateMachine = %+v, %v", updated, err)
	}

	if err := s.ArchiveMachine(ctx, m.ID, inventoryEvent); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Machine(ctx, m.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("archived machine: error = %v, want ErrNotFound", err)
	}
	// The name of an archived machine can be used again.
	if _, err := s.CreateMachine(ctx, in, inventoryEvent); err != nil {
		t.Errorf("reusing the name of an archived machine: %v", err)
	}
}

func TestListMachinesFilters(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	identity := testIdentity(t, s)
	web, _ := s.CreateMachineGroup(ctx, "Web", "", inventoryEvent)
	for _, in := range []MachineInput{
		{Name: "web-01", Address: "10.0.0.1", Tags: []string{"prod", "web"}, GroupIDs: []uuid.UUID{web.ID}},
		{Name: "web_02", Address: "10.0.0.2", Tags: []string{"staging"}},
		{Name: "db-01", Address: "db.example.org", Description: "100% critical", Tags: []string{"prod"}},
	} {
		in.Port, in.Username, in.IdentityID = 22, "drydock", identity.ID
		if _, err := s.CreateMachine(ctx, in, inventoryEvent); err != nil {
			t.Fatal(err)
		}
	}
	tests := []struct {
		name   string
		filter MachineFilter
		want   []string
	}{
		{"all, by name", MachineFilter{}, []string{"db-01", "web-01", "web_02"}},
		{"text in the name", MachineFilter{Query: "WEB"}, []string{"web-01", "web_02"}},
		{"text in the address", MachineFilter{Query: "example.org"}, []string{"db-01"}},
		{"underscore is literal", MachineFilter{Query: "web_"}, []string{"web_02"}},
		{"percent is literal", MachineFilter{Query: "100%"}, []string{"db-01"}},
		{"tag", MachineFilter{Tag: "prod"}, []string{"db-01", "web-01"}},
		{"group", MachineFilter{GroupID: &web.ID}, []string{"web-01"}},
		{"tag and text", MachineFilter{Tag: "prod", Query: "db"}, []string{"db-01"}},
		{"nothing", MachineFilter{Query: "zzz"}, nil},
	}
	for _, tt := range tests {
		got, err := s.ListMachines(ctx, tt.filter)
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		var names []string
		for _, m := range got {
			names = append(names, m.Name)
		}
		if len(names) != len(tt.want) {
			t.Errorf("%s: got %v, want %v", tt.name, names, tt.want)
			continue
		}
		for i := range names {
			if names[i] != tt.want[i] {
				t.Errorf("%s: got %v, want %v", tt.name, names, tt.want)
			}
		}
	}
}

func TestProbeRecordAndHostKey(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	identity := testIdentity(t, s)
	m, err := s.CreateMachine(ctx, MachineInput{Name: "srv-01", Address: "10.0.0.5", Port: 22, Username: "drydock", IdentityID: identity.ID}, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}

	m, err = s.RecordProbe(ctx, m.ID, ProbeRecord{Status: "host_key_unverified", PresentedHostKey: "ssh-ed25519 KEY1", SudoProfile: "none"}, inventoryEvent)
	if err != nil || m.HostKey != nil || m.PresentedHostKey == nil || m.CheckedAt == nil {
		t.Fatalf("RecordProbe = %+v, %v", m, err)
	}
	if _, err := s.TrustHostKey(ctx, m.ID, "ssh-ed25519 OTHER", inventoryEvent); !errors.Is(err, ErrNotFound) {
		t.Errorf("trusting a key that was not presented: error = %v, want ErrNotFound", err)
	}
	m, err = s.TrustHostKey(ctx, m.ID, "ssh-ed25519 KEY1", inventoryEvent)
	if err != nil || m.HostKey == nil || *m.HostKey != "ssh-ed25519 KEY1" {
		t.Fatalf("TrustHostKey = %+v, %v", m, err)
	}

	m, _ = s.RecordProbe(ctx, m.ID, ProbeRecord{Status: "ok", PresentedHostKey: "ssh-ed25519 KEY1", SudoProfile: "audit", OSName: "Rocky Linux", OSVersion: "9.8", Kernel: "5.14", Arch: "x86_64"}, inventoryEvent)
	if m.Status != "ok" || m.SudoProfile != "audit" || m.OSName != "Rocky Linux" {
		t.Errorf("successful probe: %+v", m)
	}
	// A failed probe keeps the last known facts and the trusted key.
	m, _ = s.RecordProbe(ctx, m.ID, ProbeRecord{Status: "host_key_mismatch", PresentedHostKey: "ssh-ed25519 KEY2", SudoProfile: "none"}, inventoryEvent)
	if m.Status != "host_key_mismatch" || m.SudoProfile != "audit" || m.OSName != "Rocky Linux" {
		t.Errorf("failed probe erased the facts: %+v", m)
	}
	if *m.HostKey != "ssh-ed25519 KEY1" || *m.PresentedHostKey != "ssh-ed25519 KEY2" {
		t.Errorf("host keys after a mismatch: trusted %q, presented %q", *m.HostKey, *m.PresentedHostKey)
	}
	m, _ = s.RecordProbe(ctx, m.ID, ProbeRecord{Status: "unreachable"}, inventoryEvent)
	if *m.PresentedHostKey != "ssh-ed25519 KEY2" {
		t.Errorf("an unreachable probe erased the presented key")
	}
}

func TestHypervisorLink(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	vm, host := testMachine(t, s, "vm-01"), testMachine(t, s, "hv-01")
	if _, err := s.SetHypervisor(ctx, vm.ID, &vm.ID, "vm-01", inventoryEvent); err == nil {
		t.Error("a machine was recorded as its own host")
	}
	got, err := s.SetHypervisor(ctx, vm.ID, &host.ID, "vm-01", inventoryEvent)
	if err != nil || got.Hypervisor == nil || got.Hypervisor.Name != "hv-01" || got.Hypervisor.Domain != "vm-01" {
		t.Fatalf("hypervisor = %+v, %v", got.Hypervisor, err)
	}
	if access, err := s.MachineAccess(ctx, vm.ID); err != nil || access.Machine.Hypervisor == nil || access.Machine.Hypervisor.ID != host.ID {
		t.Errorf("access = %+v, %v", access.Machine.Hypervisor, err)
	}
	if got, err = s.SetHypervisor(ctx, vm.ID, nil, "", inventoryEvent); err != nil || got.Hypervisor != nil {
		t.Errorf("after forgetting = %+v, %v", got.Hypervisor, err)
	}
}

func TestJumpHost(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	bastion, behind, other := testMachine(t, s, "bastion"), testMachine(t, s, "srv-dmz-01"), testMachine(t, s, "srv-dmz-02")
	through := func(m Machine, jump *uuid.UUID) (Machine, error) {
		return s.UpdateMachine(ctx, m.ID, MachineInput{Name: m.Name, Address: m.Address, Port: 22, Username: "drydock", IdentityID: m.IdentityID, JumpHostID: jump}, inventoryEvent)
	}

	m, err := through(behind, &bastion.ID)
	if err != nil || m.JumpHost == nil || m.JumpHost.Name != "bastion" {
		t.Fatalf("jump host = %+v, %v", m.JumpHost, err)
	}
	if b, _ := s.Machine(ctx, bastion.ID); b.JumpFor != 1 {
		t.Errorf("bastion relays %d machines", b.JumpFor)
	}
	access, err := s.MachineAccess(ctx, behind.ID)
	if err != nil || access.Jump == nil || access.Jump.Machine.ID != bastion.ID || len(access.Jump.SealedKey) == 0 {
		t.Fatalf("access = %+v, %v", access.Jump, err)
	}

	if _, err := through(other, &other.ID); !errors.Is(err, ErrJumpChain) {
		t.Errorf("through itself: err = %v", err)
	}
	if _, err := through(other, &behind.ID); !errors.Is(err, ErrJumpChain) {
		t.Errorf("through a machine that has a jump host: err = %v", err)
	}
	// A machine others go through cannot get a jump host itself.
	if _, err := through(bastion, &other.ID); !errors.Is(err, ErrJumpChain) {
		t.Errorf("bastion behind a jump host: err = %v", err)
	}
	unknown := uuid.New()
	if _, err := through(other, &unknown); !errors.Is(err, ErrInvalidReference) {
		t.Errorf("unknown jump host: err = %v", err)
	}

	if err := s.ArchiveMachine(ctx, bastion.ID, inventoryEvent); !errors.Is(err, ErrInUse) {
		t.Errorf("archive a jump host in use: err = %v", err)
	}
	if m, err := through(behind, nil); err != nil || m.JumpHost != nil {
		t.Fatalf("no jump host = %+v, %v", m.JumpHost, err)
	}
	if err := s.ArchiveMachine(ctx, bastion.ID, inventoryEvent); err != nil {
		t.Errorf("archive a jump host no longer used: %v", err)
	}
}
