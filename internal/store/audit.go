package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// auditLockKey is the advisory lock that serialises audit writers.
const auditLockKey = 0x44524155 // "DRAU"

// Outcomes recorded in the audit log.
const (
	OutcomeSuccess = "success"
	OutcomeDenied  = "denied"
	OutcomeFailure = "failure"
)

// AuditEvent is an event to record.
type AuditEvent struct {
	Actor    string
	ActorID  *uuid.UUID
	Action   string
	Target   string
	Outcome  string
	Detail   map[string]string
	SourceIP string
}

// AuditEntry is a stored event.
type AuditEntry struct {
	Seq        int64
	OccurredAt time.Time
	AuditEvent
	PrevHash []byte
	Hash     []byte
}

// auditHash returns the hash linking e to the previous entry.
func auditHash(prev []byte, e *AuditEntry) ([]byte, error) {
	detail := e.Detail
	if detail == nil {
		detail = map[string]string{}
	}
	actorID := ""
	if e.ActorID != nil {
		actorID = e.ActorID.String()
	}
	record, err := json.Marshal([]any{
		e.Seq, e.OccurredAt.UTC().Format(time.RFC3339Nano), e.Actor, actorID,
		e.Action, e.Target, e.Outcome, detail, e.SourceIP,
	})
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write(prev)
	h.Write(record)
	return h.Sum(nil), nil
}

// AppendAudit appends an event to the audit log.
func (s *Store) AppendAudit(ctx context.Context, event AuditEvent) error {
	return s.audited(ctx, &event, func(pgx.Tx) error { return nil })
}

// audited runs fn and appends event in one transaction: the change and its
// trace are committed together or not at all. fn may complete the event.
func (s *Store) audited(ctx context.Context, event *AuditEvent, fn func(tx pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := fn(tx); err != nil {
			return err
		}
		if err := appendAudit(ctx, tx, *event); err != nil {
			return fmt.Errorf("append audit event: %w", err)
		}
		return nil
	})
}

func appendAudit(ctx context.Context, tx pgx.Tx, event AuditEvent) error {
	if event.Detail == nil {
		event.Detail = map[string]string{}
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, auditLockKey); err != nil {
		return err
	}
	entry := AuditEntry{AuditEvent: event}
	prev := make([]byte, sha256.Size)
	err := tx.QueryRow(ctx, `SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&entry.Seq, &prev)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	entry.Seq++
	// PostgreSQL keeps microseconds: hash what will be read back.
	entry.OccurredAt = time.Now().UTC().Truncate(time.Microsecond)
	hash, err := auditHash(prev, &entry)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO audit_log (seq, occurred_at, actor, actor_id, action, target, outcome, detail, source_ip, prev_hash, hash)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		entry.Seq, entry.OccurredAt, entry.Actor, entry.ActorID, entry.Action, entry.Target,
		entry.Outcome, entry.Detail, entry.SourceIP, prev, hash)
	return err
}

const auditColumns = `seq, occurred_at, actor, actor_id, action, target, outcome, detail, source_ip, prev_hash, hash`

func scanAuditEntry(row pgx.CollectableRow) (AuditEntry, error) {
	var e AuditEntry
	err := row.Scan(&e.Seq, &e.OccurredAt, &e.Actor, &e.ActorID, &e.Action, &e.Target,
		&e.Outcome, &e.Detail, &e.SourceIP, &e.PrevHash, &e.Hash)
	return e, err
}

// ListAudit returns up to limit entries older than before, newest first.
func (s *Store) ListAudit(ctx context.Context, before int64, limit int) ([]AuditEntry, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+auditColumns+` FROM audit_log
		WHERE $1 = 0 OR seq < $1 ORDER BY seq DESC LIMIT $2`, before, limit)
	if err != nil {
		return nil, fmt.Errorf("list audit log: %w", err)
	}
	entries, err := pgx.CollectRows(rows, scanAuditEntry)
	if err != nil {
		return nil, fmt.Errorf("list audit log: %w", err)
	}
	return entries, nil
}

// AuditVerification is the result of checking the whole chain.
type AuditVerification struct {
	Entries  int64
	BrokenAt int64
}

// VerifyAudit recomputes the hash chain of the audit log.
func (s *Store) VerifyAudit(ctx context.Context) (AuditVerification, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+auditColumns+` FROM audit_log ORDER BY seq`)
	if err != nil {
		return AuditVerification{}, fmt.Errorf("verify audit log: %w", err)
	}
	defer rows.Close()

	var result AuditVerification
	prev := make([]byte, sha256.Size)
	for rows.Next() {
		entry, err := scanAuditEntry(rows)
		if err != nil {
			return AuditVerification{}, fmt.Errorf("verify audit log: %w", err)
		}
		result.Entries++
		if result.BrokenAt != 0 {
			continue
		}
		want, err := auditHash(prev, &entry)
		if err != nil {
			return AuditVerification{}, fmt.Errorf("verify audit log: %w", err)
		}
		if entry.Seq != result.Entries || !bytes.Equal(entry.PrevHash, prev) || !bytes.Equal(entry.Hash, want) {
			result.BrokenAt = entry.Seq
		}
		prev = entry.Hash
	}
	if err := rows.Err(); err != nil {
		return AuditVerification{}, fmt.Errorf("verify audit log: %w", err)
	}
	return result, nil
}
