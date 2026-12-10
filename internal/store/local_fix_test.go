package store

import (
	"errors"
	"testing"

	"github.com/google/uuid"

	"drydock/internal/scap"
)

func TestLocalFixVersionsAndReview(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	b, err := s.CreateBaseline(ctx, BaselineInput{
		Name: "local", BenchmarkID: "b", Title: "t", SHA256: []byte("local"), Content: []byte("x"), CreatedBy: "test",
		Profiles: []BaselineProfile{{ID: testProfile, Title: "Minimal", Rules: 2}},
		Rules: []BaselineRule{
			{ID: "rule_fixed", Title: "Fixed", Severity: "low", HasAnsible: true, Weight: 1, Ansible: scap.Fix{{Text: "- name: baseline"}}},
			{ID: "rule_bare", Title: "Bare", Severity: "low", Weight: 1},
		},
	}, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	author, reviewer := uuid.New(), uuid.New()
	in := LocalFixInput{BaselineID: b.ID, RuleID: "rule_bare", Code: "- name: v1", SHA256: []byte("one"), Note: "first", CreatedBy: author, CreatedLabel: "alice"}

	withFix := in
	withFix.RuleID = "rule_fixed"
	if _, err := s.CreateLocalFix(ctx, withFix, inventoryEvent); !errors.Is(err, ErrHasFix) {
		t.Errorf("local fix for a rule the baseline fixes: error = %v", err)
	}
	unknown := in
	unknown.RuleID = "rule_none"
	if _, err := s.CreateLocalFix(ctx, unknown, inventoryEvent); !errors.Is(err, ErrInvalidReference) {
		t.Errorf("local fix for an unknown rule: error = %v", err)
	}

	v1, err := s.CreateLocalFix(ctx, in, inventoryEvent)
	if err != nil || v1.Version != 1 || v1.State != LocalFixPending || v1.RuleTitle != "Bare" {
		t.Fatalf("v1 = %+v, %v", v1, err)
	}
	if _, err := s.CreateLocalFix(ctx, in, inventoryEvent); !errors.Is(err, ErrConflict) {
		t.Errorf("two pending versions: error = %v", err)
	}
	if fixes, err := s.Fixes(ctx, b.ID, testProfile, []string{"rule_bare"}); err != nil || fixes["rule_bare"].Ansible != "" {
		t.Errorf("a pending fix is offered: %+v, %v", fixes, err)
	}
	if _, err := s.ApproveLocalFix(ctx, v1.ID, author, "alice", inventoryEvent); !errors.Is(err, ErrSamePerson) {
		t.Errorf("approved by its author: error = %v", err)
	}
	if got, err := s.ApproveLocalFix(ctx, v1.ID, reviewer, "zoe", inventoryEvent); err != nil || got.State != LocalFixApproved || *got.ApprovedLabel != "zoe" {
		t.Fatalf("approved = %+v, %v", got, err)
	}
	fixes, err := s.Fixes(ctx, b.ID, testProfile, []string{"rule_bare", "rule_fixed"})
	if err != nil || fixes["rule_bare"].Ansible != "- name: v1" || fixes["rule_bare"].Local == nil || fixes["rule_bare"].Local.Version != 1 || fixes["rule_fixed"].Local != nil {
		t.Fatalf("fixes = %+v, %v", fixes, err)
	}

	// A second version replaces the first when it is approved, not before.
	in.Code, in.SHA256 = "- name: v2", []byte("two")
	v2, err := s.CreateLocalFix(ctx, in, inventoryEvent)
	if err != nil || v2.Version != 2 {
		t.Fatalf("v2 = %+v, %v", v2, err)
	}
	if fixes, _ := s.Fixes(ctx, b.ID, testProfile, []string{"rule_bare"}); fixes["rule_bare"].Ansible != "- name: v1" {
		t.Errorf("fix while v2 is pending = %+v", fixes)
	}
	if _, err := s.ApproveLocalFix(ctx, v2.ID, reviewer, "zoe", inventoryEvent); err != nil {
		t.Fatal(err)
	}
	if fixes, _ := s.Fixes(ctx, b.ID, testProfile, []string{"rule_bare"}); fixes["rule_bare"].Ansible != "- name: v2" || fixes["rule_bare"].Local.Version != 2 {
		t.Errorf("fix after v2 = %+v", fixes)
	}
	list, err := s.ListLocalFixes(ctx, &b.ID, "rule_bare")
	if err != nil || len(list) != 2 || list[0].State != LocalFixApproved || list[1].State != LocalFixRetired {
		t.Fatalf("list = %+v, %v", list, err)
	}
	if _, err := s.RetireLocalFix(ctx, v2.ID, "alice", inventoryEvent); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RetireLocalFix(ctx, v2.ID, "alice", inventoryEvent); !errors.Is(err, ErrNotFound) {
		t.Errorf("retired twice: error = %v", err)
	}
	if fixes, _ := s.Fixes(ctx, b.ID, testProfile, []string{"rule_bare"}); fixes["rule_bare"].Ansible != "" {
		t.Errorf("a retired fix is offered: %+v", fixes)
	}
	in.Code, in.SHA256 = "- name: v3", []byte("three")
	v3, err := s.CreateLocalFix(ctx, in, inventoryEvent)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.RetireLocalFix(ctx, v3.ID, "zoe", inventoryEvent); err != nil || got.State != LocalFixRejected {
		t.Errorf("rejected = %+v, %v", got, err)
	}
}
