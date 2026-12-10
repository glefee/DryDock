package store

import (
	"bytes"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestAuditHashIsDeterministic(t *testing.T) {
	actor := uuid.MustParse("7b0c2f0e-52f1-4f0a-9d0f-6d1f3a2b4c5d")
	at := time.Date(2026, 11, 27, 10, 0, 0, 123456000, time.UTC)
	prev := make([]byte, sha256.Size)

	build := func(detail map[string]string, when time.Time) *AuditEntry {
		return &AuditEntry{Seq: 1, OccurredAt: when, AuditEvent: AuditEvent{
			Actor: "alice@example.org", ActorID: &actor, Action: "session.login",
			Outcome: OutcomeSuccess, Detail: detail,
		}}
	}

	a, err := auditHash(prev, build(map[string]string{"role": "admin", "idp": "x"}, at))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := auditHash(prev, build(map[string]string{"idp": "x", "role": "admin"}, at.In(time.FixedZone("CET", 3600))))
	if !bytes.Equal(a, b) {
		t.Error("the hash depends on map order or on the time zone")
	}
	c, _ := auditHash(prev, build(nil, at))
	d, _ := auditHash(prev, build(map[string]string{}, at))
	if !bytes.Equal(c, d) {
		t.Error("a nil and an empty detail hash differently")
	}
}

func TestAuditHashCoversEveryField(t *testing.T) {
	actor := uuid.MustParse("7b0c2f0e-52f1-4f0a-9d0f-6d1f3a2b4c5d")
	other := uuid.MustParse("11111111-52f1-4f0a-9d0f-6d1f3a2b4c5d")
	at := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	prev := make([]byte, sha256.Size)
	base := func() *AuditEntry {
		return &AuditEntry{Seq: 7, OccurredAt: at, AuditEvent: AuditEvent{
			Actor: "alice", ActorID: &actor, Action: "token.create", Target: "ci",
			Outcome: OutcomeSuccess, Detail: map[string]string{"role": "viewer"}, SourceIP: "10.0.0.1",
		}}
	}
	reference, _ := auditHash(prev, base())

	mutations := map[string]func(*AuditEntry){
		"seq":       func(e *AuditEntry) { e.Seq = 8 },
		"time":      func(e *AuditEntry) { e.OccurredAt = at.Add(time.Microsecond) },
		"actor":     func(e *AuditEntry) { e.Actor = "mallory" },
		"actor id":  func(e *AuditEntry) { e.ActorID = &other },
		"no actor":  func(e *AuditEntry) { e.ActorID = nil },
		"action":    func(e *AuditEntry) { e.Action = "token.revoke" },
		"target":    func(e *AuditEntry) { e.Target = "other" },
		"outcome":   func(e *AuditEntry) { e.Outcome = OutcomeDenied },
		"detail":    func(e *AuditEntry) { e.Detail["role"] = "admin" },
		"new field": func(e *AuditEntry) { e.Detail["x"] = "y" },
		"source ip": func(e *AuditEntry) { e.SourceIP = "10.0.0.2" },
	}
	for name, mutate := range mutations {
		entry := base()
		mutate(entry)
		got, err := auditHash(prev, entry)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(got, reference) {
			t.Errorf("changing the %s does not change the hash", name)
		}
	}

	otherPrev := bytes.Repeat([]byte{1}, sha256.Size)
	if got, _ := auditHash(otherPrev, base()); bytes.Equal(got, reference) {
		t.Error("the hash does not depend on the previous entry")
	}
}

func TestAuditHashSeparatesFields(t *testing.T) {
	prev := make([]byte, sha256.Size)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	a, _ := auditHash(prev, &AuditEntry{Seq: 1, OccurredAt: at, AuditEvent: AuditEvent{Actor: "ab", Action: "c"}})
	b, _ := auditHash(prev, &AuditEntry{Seq: 1, OccurredAt: at, AuditEvent: AuditEvent{Actor: "a", Action: "bc"}})
	if bytes.Equal(a, b) {
		t.Error("field boundaries are ambiguous")
	}
}

func TestSecrets(t *testing.T) {
	a, b := newSecret(TokenPrefix), newSecret(TokenPrefix)
	if a == b {
		t.Fatal("two secrets are identical")
	}
	if len(a) != len(TokenPrefix)+43 {
		t.Errorf("secret length = %d, want the prefix and 43 characters", len(a))
	}
	if bytes.Equal(hashSecret(a), hashSecret(b)) || len(hashSecret(a)) != sha256.Size {
		t.Error("unexpected secret hash")
	}
}
