package store

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"drydock/internal/software"
	"drydock/internal/sshtest"
)

func TestSoftwareIsReplacedAndSearched(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	first, second, hidden := testMachine(t, s, "srv-01"), testMachine(t, s, "srv-02"), testMachine(t, s, "srv-03")
	inv, err := software.Parse(strings.NewReader(sshtest.RockySoftware))
	if err != nil {
		t.Fatal(err)
	}

	if got, err := s.Software(ctx, first.ID); err != nil || got.CollectedAt != nil || got.Packages != 0 {
		t.Fatalf("software before any collection = %+v, %v", got, err)
	}
	for _, m := range []Machine{first, second, hidden} {
		if err := s.ReplaceSoftware(ctx, m.ID, inv, software.Stacks(inv), inventoryEvent); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.ReplaceSoftware(ctx, uuid.New(), inv, nil, inventoryEvent); !errors.Is(err, ErrNotFound) {
		t.Errorf("software of an unknown machine: error = %v", err)
	}
	got, err := s.Software(ctx, first.ID)
	if err != nil || got.CollectedAt == nil || got.OSID != "rocky" || got.Packages != 8 || len(got.Stacks) != 4 || len(got.Services) != 4 || len(got.Containers) != 3 || len(got.Images) != 3 {
		t.Fatalf("software = %+v, %v", got, err)
	}
	if got.Containers[0].Name != "grafana" || got.Stacks[0].Name != "nginx" || !got.Stacks[0].Running {
		t.Errorf("containers = %+v, stacks = %+v", got.Containers, got.Stacks)
	}
	if got.Containers[2].Owner != "appli" || got.Images[0].Packages != 3 || got.Images[0].OSID != "alpine" || got.Images[1].Packages != 0 || got.Images[2].Owner != "appli" {
		t.Errorf("rootless and image contents = %+v / %+v", got.Containers, got.Images)
	}
	content, err := s.ImageContent(ctx, first.ID, got.Images[0].ID)
	if err != nil || content.Name != "docker.io/grafana/grafana:11.3.0" || content.OSVersion != "3.20.3" || len(content.Packages) != 3 || content.Packages[1].Manager != "apk" {
		t.Errorf("image content = %+v, %v", content, err)
	}
	if _, err := s.ImageContent(ctx, first.ID, got.Images[1].ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("content of an image that was not read: error = %v", err)
	}
	if hits, err := s.SearchSoftware(ctx, "libcrypto", 100); err != nil || len(hits) != 3 || hits[0].Kind != "image_package" || hits[0].Image != "docker.io/grafana/grafana:11.3.0" {
		t.Errorf("hits inside images = %+v, %v", hits, err)
	}
	if packages, err := s.Packages(ctx, first.ID); err != nil || len(packages) != 8 || packages[3].EVR() != "1:1.20.1-14.el9_2.1" {
		t.Errorf("packages = %+v, %v", packages, err)
	}

	// A second collection replaces the first: a removed package is gone.
	smaller := *inv
	smaller.Packages, smaller.Containers = inv.Packages[:2], nil
	if err := s.ReplaceSoftware(ctx, second.ID, &smaller, software.Stacks(&smaller), inventoryEvent); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Software(ctx, second.ID); err != nil || got.Packages != 2 || len(got.Containers) != 0 {
		t.Errorf("after a second collection = %+v, %v", got, err)
	}
	if err := s.FailSoftware(ctx, first.ID, "unreachable", inventoryEvent); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Software(ctx, first.ID); err != nil || got.Error != "unreachable" || got.Packages != 8 {
		t.Errorf("a failed collection lost what was known: %+v, %v", got, err)
	}

	if err := s.ArchiveMachine(ctx, hidden.ID, inventoryEvent); err != nil {
		t.Fatal(err)
	}
	hits, err := s.SearchSoftware(ctx, "nginx", 100)
	if err != nil || len(hits) != 4 || hits[0].Kind != "stack" || hits[0].MachineName != "srv-01" || !hits[0].Running || hits[2].Kind != "package" || hits[2].Version != "1:1.20.1-14.el9_2.1" {
		t.Fatalf("hits = %+v, %v", hits, err)
	}
	if hits, err := s.SearchSoftware(ctx, "grafana", 100); err != nil || len(hits) != 3 || hits[0].Kind != "container" || !hits[0].Running || hits[0].MachineName != "srv-01" {
		t.Errorf("container hits = %+v, %v", hits, err)
	}
	if hits, err := s.SearchSoftware(ctx, "%", 100); err != nil || len(hits) != 0 {
		t.Errorf("a wildcard matched: %+v, %v", hits, err)
	}
	if hits, err := s.SearchSoftware(ctx, "e", 3); err != nil || len(hits) != 3 {
		t.Errorf("limit not applied: %d hits, %v", len(hits), err)
	}

	// Due: a trusted host key, the audit wrapper, and no attempt for a day.
	if ids, err := s.DueSoftware(ctx, 10); err != nil || len(ids) != 0 {
		t.Errorf("due right after a collection = %v, %v", ids, err)
	}
	fresh := testMachine(t, s, "srv-04")
	if ids, err := s.DueSoftware(ctx, 10); err != nil || len(ids) != 0 {
		t.Errorf("a machine without a trusted key is due: %v, %v", ids, err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE machines SET host_key = 'ssh-ed25519 AAAA', sudo_profile = 'audit' WHERE id = ANY($1)`, []uuid.UUID{fresh.ID, second.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE machines SET software_tried_at = now() - interval '25 hours' WHERE id = $1`, second.ID); err != nil {
		t.Fatal(err)
	}
	if ids, err := s.DueSoftware(ctx, 10); err != nil || len(ids) != 2 || ids[0] != fresh.ID || ids[1] != second.ID {
		t.Errorf("due = %v, %v", ids, err)
	}
}
