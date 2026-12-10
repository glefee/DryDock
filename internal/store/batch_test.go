package store

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"drydock/internal/maintenance"
)

func TestBatchIsAppliedProgressivelyAndWindowsHold(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	batch := uuid.New()
	var updates []Remediation
	for _, name := range []string{"srv-01", "srv-02", "srv-03"} {
		m := testMachine(t, s, name)
		if _, err := s.pool.Exec(ctx, `UPDATE machines SET sudo_profile = 'remediation' WHERE id = $1`, m.ID); err != nil {
			t.Fatal(err)
		}
		x, err := s.CreateUpdate(ctx, UpdateInput{
			MachineID: m.ID, Playbook: "---\n", SHA256: []byte("sum"), CreatedBy: "oscar", CreatedByID: uuid.New(), BatchID: &batch,
			Packages: []UpdatePackage{{Package: "bash", Installed: "1", Fixed: "2", CVEs: []string{"CVE-2026-0003"}}},
		}, inventoryEvent)
		if err != nil {
			t.Fatal(err)
		}
		updates = append(updates, x)
	}
	apply := RunRequest{Kind: JobApply, SHA256: []byte("sum"), ActorID: uuid.New()}
	run := func(x Remediation, code string) {
		t.Helper()
		job, err := s.EnqueueRemediation(ctx, x.ID, apply, inventoryEvent)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.ClaimJob(ctx); err != nil {
			t.Fatal(err)
		}
		if err := s.CompleteRun(ctx, job.ID, code, "", inventoryEvent); err != nil {
			t.Fatal(err)
		}
	}

	// The first application runs alone.
	first, err := s.EnqueueRemediation(ctx, updates[0].ID, apply, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnqueueRemediation(ctx, updates[1].ID, apply, inventoryEvent); !errors.Is(err, ErrCanary) {
		t.Errorf("second application while the first runs: error = %v", err)
	}
	if _, err := s.EnqueueRemediation(ctx, updates[1].ID, RunRequest{Kind: JobCheck, SHA256: []byte("sum")}, inventoryEvent); err != nil {
		t.Errorf("a simulation is not held back: %v", err)
	}
	if _, err := s.CancelJob(ctx, first.ID, inventoryEvent); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE jobs SET status = 'cancelled' WHERE status IN ('queued', 'running')`); err != nil {
		t.Fatal(err)
	}
	run(updates[0], "")

	// Once one succeeded, the others may go; once one failed, the rest waits.
	run(updates[1], "playbook_failed")
	if _, err := s.EnqueueRemediation(ctx, updates[2].ID, apply, inventoryEvent); !errors.Is(err, ErrBatchHalted) {
		t.Errorf("application after a failure in the batch: error = %v", err)
	}
	if _, err := s.EnqueueRemediation(ctx, updates[1].ID, apply, inventoryEvent); err != nil {
		t.Errorf("the failed one may be applied again: %v", err)
	}

	// Windows: a machine of a group with a closed window is not changed.
	group, err := s.CreateMachineGroup(ctx, "prod", "", inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `INSERT INTO machine_group_members (machine_id, group_id) VALUES ($1, $2)`, updates[0].MachineID, group.ID); err != nil {
		t.Fatal(err)
	}
	tomorrow := int(time.Now().UTC().AddDate(0, 0, 2).Weekday())
	if tomorrow == 0 {
		tomorrow = 7
	}
	closed := []maintenance.Window{{Days: []int{tomorrow}, Start: 60, Duration: 60, TimeZone: "UTC"}}
	if err := s.SetGroupWindows(ctx, group.ID, closed, inventoryEvent); err != nil {
		t.Fatal(err)
	}
	if got, err := s.MachineWindows(ctx, updates[0].MachineID); err != nil || len(got) != 1 || got[0].TimeZone != "UTC" {
		t.Fatalf("windows = %+v, %v", got, err)
	}
	other := testMachine(t, s, "srv-04")
	if _, err := s.pool.Exec(ctx, `UPDATE machines SET sudo_profile = 'remediation' WHERE id = $1`, other.ID); err != nil {
		t.Fatal(err)
	}
	x, err := s.CreateUpdate(ctx, UpdateInput{
		MachineID: updates[0].MachineID, Playbook: "---\n", SHA256: []byte("sum"), CreatedBy: "oscar", CreatedByID: uuid.New(),
		Packages: []UpdatePackage{{Package: "bash", Installed: "1", Fixed: "2"}},
	}, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnqueueRemediation(ctx, x.ID, apply, inventoryEvent); !errors.Is(err, ErrOutsideWindow) {
		t.Errorf("application outside the window: error = %v", err)
	}
	if err := s.SetGroupWindows(ctx, group.ID, nil, inventoryEvent); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnqueueRemediation(ctx, x.ID, apply, inventoryEvent); err != nil {
		t.Errorf("application without a window: %v", err)
	}
}
