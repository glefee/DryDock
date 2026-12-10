package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Alert events.
const (
	EventVulnerability = "vulnerability"
	EventRegression    = "regression"
	EventDigest        = "digest"
)

// Channel is where alerts go.
type Channel struct {
	ID         uuid.UUID
	Name       string
	Kind       string
	Recipients []string
	URL        string
	Language   string
	CreatedBy  string
	CreatedAt  time.Time
}

// ChannelInput is a channel to create; Secret is the sealed webhook secret,
// sealed for the ID chosen by the caller.
type ChannelInput struct {
	ID         uuid.UUID
	Name       string
	Kind       string
	Recipients []string
	URL        string
	Secret     []byte
	Language   string
	CreatedBy  string
}

// CreateChannel records a channel.
func (s *Store) CreateChannel(ctx context.Context, in ChannelInput, event AuditEvent) (Channel, error) {
	var id uuid.UUID
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			INSERT INTO alert_channels (id, name, kind, recipients, url, secret, language, created_by) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id`,
			in.ID, in.Name, in.Kind, nonNil(in.Recipients), in.URL, in.Secret, in.Language, in.CreatedBy).Scan(&id)
		if err != nil {
			return mapConstraint(err)
		}
		event.Target = in.Name
		event.Detail = map[string]string{"channel": id.String(), "kind": in.Kind}
		return nil
	})
	if err != nil {
		return Channel{}, passthrough("create channel", err)
	}
	return s.Channel(ctx, id)
}

const channelColumns = `id, name, kind, recipients, url, language, created_by, created_at`

// Channel returns one channel, without its secret.
func (s *Store) Channel(ctx context.Context, id uuid.UUID) (Channel, error) {
	rows, _ := s.pool.Query(ctx, `SELECT `+channelColumns+` FROM alert_channels WHERE id = $1`, id)
	c, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[Channel])
	if errors.Is(err, pgx.ErrNoRows) {
		return Channel{}, ErrNotFound
	}
	if err != nil {
		return Channel{}, fmt.Errorf("read channel: %w", err)
	}
	return c, nil
}

// ChannelSecret returns the sealed secret of a webhook channel.
func (s *Store) ChannelSecret(ctx context.Context, id uuid.UUID) ([]byte, error) {
	var secret []byte
	err := s.pool.QueryRow(ctx, `SELECT secret FROM alert_channels WHERE id = $1`, id).Scan(&secret)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("read channel secret: %w", err)
	}
	return secret, nil
}

// ListChannels returns the channels, by name.
func (s *Store) ListChannels(ctx context.Context) ([]Channel, error) {
	rows, _ := s.pool.Query(ctx, `SELECT `+channelColumns+` FROM alert_channels ORDER BY lower(name)`)
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Channel])
	if err != nil {
		return nil, fmt.Errorf("list channels: %w", err)
	}
	return list, nil
}

// DeleteChannel removes a channel no rule uses.
func (s *Store) DeleteChannel(ctx context.Context, id uuid.UUID, event AuditEvent) error {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `DELETE FROM alert_channels WHERE id = $1 RETURNING name`, id).Scan(&event.Target)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		event.Detail = map[string]string{"channel": id.String()}
		return mapConstraint(err)
	})
	return passthrough("delete channel", err)
}

// Rule says what to tell a channel, about which machines, from which level.
type Rule struct {
	ID          uuid.UUID
	Name        string
	ChannelID   uuid.UUID
	ChannelName string
	GroupID     *uuid.UUID
	GroupName   *string
	Level       string
	Events      []string
	DigestAt    *time.Time
	CreatedBy   string
	CreatedAt   time.Time
	// The digest goes out on DigestDay (1 is Monday) at DigestStart minutes
	// past midnight in DigestZone.
	DigestDay   int
	DigestStart int
	DigestZone  string
}

// RuleInput is a rule to create.
type RuleInput struct {
	Name      string
	ChannelID uuid.UUID
	GroupID   *uuid.UUID
	Level     string
	Events    []string
	CreatedBy string
	// DigestDay, DigestStart and DigestZone are checked by the caller;
	// without a zone, the digest goes out on Monday at 08:00 UTC.
	DigestDay   int
	DigestStart int
	DigestZone  string
}

const ruleColumns = `r.id, r.name, r.channel_id, c.name, r.group_id, g.name, r.level, r.events, r.digest_at, r.created_by, r.created_at, r.digest_day, r.digest_start, r.digest_zone`

const ruleJoins = ` FROM alert_rules r JOIN alert_channels c ON c.id = r.channel_id LEFT JOIN machine_groups g ON g.id = r.group_id `

// CreateRule records a rule. What the rule would report today counts as
// told: a new rule alerts on what happens after it, not on the backlog.
func (s *Store) CreateRule(ctx context.Context, in RuleInput, event AuditEvent) (Rule, error) {
	if in.DigestZone == "" {
		in.DigestDay, in.DigestStart, in.DigestZone = 1, 8*60, "UTC"
	}
	var id uuid.UUID
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			INSERT INTO alert_rules (name, channel_id, group_id, level, events, created_by, digest_day, digest_start, digest_zone)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id`,
			in.Name, in.ChannelID, in.GroupID, in.Level, in.Events, in.CreatedBy, in.DigestDay, in.DigestStart, in.DigestZone).Scan(&id)
		if err != nil {
			return mapConstraint(err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO alert_seen (rule_id, key) SELECT $1, 'vuln:' || v.cve FROM (`+ruleVulnerabilities+`) v`, id); err != nil {
			return err
		}
		event.Target = in.Name
		event.Detail = map[string]string{"rule": id.String(), "channel": in.ChannelID.String(), "level": in.Level, "events": strings.Join(in.Events, ",")}
		return nil
	})
	if err != nil {
		return Rule{}, passthrough("create rule", err)
	}
	return s.Rule(ctx, id)
}

// Rule returns one rule.
func (s *Store) Rule(ctx context.Context, id uuid.UUID) (Rule, error) {
	rows, _ := s.pool.Query(ctx, `SELECT `+ruleColumns+ruleJoins+`WHERE r.id = $1`, id)
	r, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[Rule])
	if errors.Is(err, pgx.ErrNoRows) {
		return Rule{}, ErrNotFound
	}
	if err != nil {
		return Rule{}, fmt.Errorf("read rule: %w", err)
	}
	return r, nil
}

// ListRules returns the rules, by name.
func (s *Store) ListRules(ctx context.Context) ([]Rule, error) {
	rows, _ := s.pool.Query(ctx, `SELECT `+ruleColumns+ruleJoins+`ORDER BY lower(r.name), r.id`)
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Rule])
	if err != nil {
		return nil, fmt.Errorf("list rules: %w", err)
	}
	return list, nil
}

// DeleteRule removes a rule.
func (s *Store) DeleteRule(ctx context.Context, id uuid.UUID, event AuditEvent) error {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `DELETE FROM alert_rules WHERE id = $1 RETURNING name`, id).Scan(&event.Target)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		event.Detail = map[string]string{"rule": id.String()}
		return err
	})
	return passthrough("delete rule", err)
}

// ruleVulnerabilities lists the vulnerabilities a rule ($1) covers today:
// on the machines of its group, at its level, without accepted risks.
const ruleVulnerabilities = `
	SELECT f.cve, (array_agg(f.severity ORDER BY ` + `CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END` + ` DESC))[1] AS severity,
	       coalesce(bool_or(sc.kev), false) AS kev, max(sc.epss)::float8 AS epss,
	       array_agg(DISTINCT f.machine ORDER BY f.machine) AS machines, array_agg(DISTINCT f.package ORDER BY f.package) AS packages
	FROM (` + findingRows + `) f
	JOIN alert_rules r ON r.id = $1
	LEFT JOIN cve_scores sc ON sc.cve = f.cve
	WHERE NOT f.accepted
	  AND (r.group_id IS NULL OR EXISTS (SELECT 1 FROM machine_group_members gm WHERE gm.machine_id = f.machine_id AND gm.group_id = r.group_id))
	GROUP BY f.cve, r.level
	HAVING CASE r.level
	         WHEN 'exploited' THEN coalesce(bool_or(sc.kev), false)
	         WHEN 'critical' THEN coalesce(bool_or(sc.kev), false) OR bool_or(f.severity = 'critical')
	         WHEN 'high' THEN coalesce(bool_or(sc.kev), false) OR bool_or(f.severity IN ('critical', 'high'))
	         WHEN 'medium' THEN coalesce(bool_or(sc.kev), false) OR bool_or(f.severity IN ('critical', 'high', 'medium'))
	         ELSE true END`

// AlertVulnerability is a vulnerability to tell.
type AlertVulnerability struct {
	CVE       string   `json:"cve"`
	Severity  string   `json:"severity"`
	Exploited bool     `json:"exploited"`
	EPSS      *float64 `json:"epss,omitempty"`
	Machines  []string `json:"machines"`
	Packages  []string `json:"packages"`
}

// NewVulnerabilities returns what a rule covers and has not told yet.
func (s *Store) NewVulnerabilities(ctx context.Context, ruleID uuid.UUID) ([]AlertVulnerability, error) {
	rows, _ := s.pool.Query(ctx, `
		SELECT v.cve, v.severity, v.kev, v.epss, v.machines, v.packages FROM (`+ruleVulnerabilities+`) v
		WHERE NOT EXISTS (SELECT 1 FROM alert_seen s WHERE s.rule_id = $1 AND s.key = 'vuln:' || v.cve)
		ORDER BY v.kev DESC, v.epss DESC NULLS LAST, v.cve LIMIT 200`, ruleID)
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[AlertVulnerability])
	if err != nil {
		return nil, fmt.Errorf("list new vulnerabilities: %w", err)
	}
	return list, nil
}

// AlertRegression is a report where compliant rules failed.
type AlertRegression struct {
	ReportID    uuid.UUID `json:"report"`
	Machine     string    `json:"machine"`
	Profile     string    `json:"profile"`
	Regressions int       `json:"regressions"`
	Score       float64   `json:"score"`
}

// NewRegressions returns the reports of the rule's machines, made after the
// rule, that regress against the previous one and that it has not told.
func (s *Store) NewRegressions(ctx context.Context, ruleID uuid.UUID) ([]AlertRegression, error) {
	rows, _ := s.pool.Query(ctx, `
		SELECT n.id, m.name, p.title, (
			SELECT count(*) FROM report_rules nr JOIN report_rules pr ON pr.rule_id = nr.rule_id
			WHERE nr.report_id = n.id AND nr.result = 'fail' AND pr.result IN ('pass', 'fixed') AND pr.report_id = (
				SELECT o.id FROM reports o WHERE o.machine_id = n.machine_id AND o.baseline_id = n.baseline_id AND o.profile_id = n.profile_id
				AND (o.created_at, o.id) < (n.created_at, n.id) ORDER BY o.created_at DESC, o.id DESC LIMIT 1))::int,
			n.score::float8
		FROM reports n
		JOIN alert_rules r ON r.id = $1
		JOIN machines m ON m.id = n.machine_id AND m.archived_at IS NULL
		JOIN baseline_profiles p ON p.baseline_id = n.baseline_id AND p.profile_id = n.profile_id
		WHERE n.created_at > r.created_at
		  AND (r.group_id IS NULL OR EXISTS (SELECT 1 FROM machine_group_members gm WHERE gm.machine_id = n.machine_id AND gm.group_id = r.group_id))
		  AND NOT EXISTS (SELECT 1 FROM alert_seen s WHERE s.rule_id = r.id AND s.key = 'report:' || n.id)
		ORDER BY n.created_at LIMIT 200`, ruleID)
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[AlertRegression])
	if err != nil {
		return nil, fmt.Errorf("list new regressions: %w", err)
	}
	return list, nil
}

// Digest sums up what a rule covers.
type Digest struct {
	Machines        int            `json:"machines"`
	Vulnerabilities map[string]int `json:"vulnerabilities"`
	Exploited       int            `json:"exploited"`
	RebootRequired  int            `json:"rebootRequired"`
	Score           *float64       `json:"averageScore,omitempty"`
}

// RuleDigest sums up the state of the machines of a rule.
func (s *Store) RuleDigest(ctx context.Context, ruleID uuid.UUID) (Digest, error) {
	out := Digest{Vulnerabilities: map[string]int{}}
	var group *uuid.UUID
	if err := s.pool.QueryRow(ctx, `SELECT group_id FROM alert_rules WHERE id = $1`, ruleID).Scan(&group); err != nil {
		return Digest{}, fmt.Errorf("read digest: %w", err)
	}
	scope := `m.archived_at IS NULL AND ($1::uuid IS NULL OR EXISTS (SELECT 1 FROM machine_group_members gm WHERE gm.machine_id = m.id AND gm.group_id = $1))`
	err := s.pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE m.reboot_required) FROM machines m WHERE `+scope, group).
		Scan(&out.Machines, &out.RebootRequired)
	if err != nil {
		return Digest{}, fmt.Errorf("read digest: %w", err)
	}
	err = s.pool.QueryRow(ctx, `
		SELECT avg(x.score)::float8 FROM (
			SELECT DISTINCT ON (rp.machine_id, rp.profile_id) rp.score FROM reports rp JOIN machines m ON m.id = rp.machine_id
			WHERE `+scope+` ORDER BY rp.machine_id, rp.profile_id, rp.created_at DESC) x`, group).Scan(&out.Score)
	if err != nil {
		return Digest{}, fmt.Errorf("read digest: %w", err)
	}
	rows, _ := s.pool.Query(ctx, `SELECT v.severity, count(*)::int, count(*) FILTER (WHERE v.kev)::int FROM (`+ruleVulnerabilities+`) v GROUP BY v.severity`, ruleID)
	var severity string
	var count, exploited int
	if _, err := pgx.ForEachRow(rows, []any{&severity, &count, &exploited}, func() error {
		out.Vulnerabilities[severity] = count
		out.Exploited += exploited
		return nil
	}); err != nil {
		return Digest{}, fmt.Errorf("read digest: %w", err)
	}
	return out, nil
}

// DueDigests returns the rules whose weekly digest is due: its last
// scheduled time has passed since the previous digest, or since the rule
// was created.
func (s *Store) DueDigests(ctx context.Context) ([]uuid.UUID, error) {
	rows, _ := s.pool.Query(ctx, `
		SELECT id, digest_day, digest_start, digest_zone, coalesce(digest_at, created_at), now()
		FROM alert_rules WHERE 'digest' = ANY(events) ORDER BY id`)
	var due []uuid.UUID
	for rows.Next() {
		var (
			id         uuid.UUID
			day, start int16
			zone       string
			since, now time.Time
		)
		if err := rows.Scan(&id, &day, &start, &zone, &since, &now); err != nil {
			return nil, fmt.Errorf("list due digests: %w", err)
		}
		loc, err := time.LoadLocation(zone)
		if err != nil {
			loc = time.UTC
		}
		if since.Before(LastSlot(now, int(day), int(start), loc)) {
			due = append(due, id)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list due digests: %w", err)
	}
	return due, nil
}

// LastSlot returns the latest time, not after now, that falls on the ISO
// day (1 is Monday) at start minutes past midnight in loc.
func LastSlot(now time.Time, day, start int, loc *time.Location) time.Time {
	local := now.In(loc)
	back := (int(local.Weekday()) - day%7 + 7) % 7
	slot := time.Date(local.Year(), local.Month(), local.Day()-back, start/60, start%60, 0, 0, loc)
	if slot.After(now) {
		slot = time.Date(local.Year(), local.Month(), local.Day()-back-7, start/60, start%60, 0, 0, loc)
	}
	return slot
}

// MarkSeen records keys a rule has read without anything to tell.
func (s *Store) MarkSeen(ctx context.Context, ruleID uuid.UUID, keys []string) error {
	if _, err := s.pool.Exec(ctx, `INSERT INTO alert_seen (rule_id, key) SELECT $1, unnest($2::text[]) ON CONFLICT DO NOTHING`, ruleID, keys); err != nil {
		return fmt.Errorf("mark seen: %w", err)
	}
	return nil
}

// Notification is a message to a channel.
type Notification struct {
	ID          uuid.UUID
	ChannelID   uuid.UUID
	ChannelName string
	ChannelKind string
	RuleID      *uuid.UUID
	RuleName    *string
	Event       string
	Subject     string
	Body        string
	Payload     json.RawMessage
	Status      string
	Attempts    int
	Error       string
	CreatedAt   time.Time
	SentAt      *time.Time
}

// NotificationInput is a message to queue, with the keys it tells.
type NotificationInput struct {
	ChannelID uuid.UUID
	RuleID    *uuid.UUID
	Event     string
	Subject   string
	Body      string
	Payload   json.RawMessage
	// Seen are recorded for the rule in the same transaction: the message
	// is queued once.
	Seen []string
	// Digest marks the rule's digest as sent.
	Digest bool
}

// QueueNotification queues a message, once for the keys it tells.
func (s *Store) QueueNotification(ctx context.Context, in NotificationInput) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("queue notification: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if in.RuleID != nil && len(in.Seen) > 0 {
		tag, err := tx.Exec(ctx, `INSERT INTO alert_seen (rule_id, key) SELECT $1, unnest($2::text[]) ON CONFLICT DO NOTHING`, *in.RuleID, in.Seen)
		if err != nil {
			return fmt.Errorf("queue notification: %w", err)
		}
		// Another process told the same thing meanwhile.
		if tag.RowsAffected() == 0 {
			return nil
		}
	}
	if in.Digest && in.RuleID != nil {
		if _, err := tx.Exec(ctx, `UPDATE alert_rules SET digest_at = now() WHERE id = $1`, *in.RuleID); err != nil {
			return fmt.Errorf("queue notification: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO notifications (channel_id, rule_id, event, subject, body, payload) VALUES ($1, $2, $3, $4, $5, $6)`,
		in.ChannelID, in.RuleID, in.Event, in.Subject, in.Body, in.Payload); err != nil {
		return fmt.Errorf("queue notification: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("queue notification: %w", err)
	}
	return nil
}

const notificationColumns = `n.id, n.channel_id, c.name, c.kind, n.rule_id, r.name, n.event, n.subject, n.body, n.payload, n.status, n.attempts, n.error, n.created_at, n.sent_at`

const notificationJoins = ` FROM notifications n JOIN alert_channels c ON c.id = n.channel_id LEFT JOIN alert_rules r ON r.id = n.rule_id `

// ClaimNotification takes the oldest message due and marks it sending; it
// returns ErrNotFound when none is due.
func (s *Store) ClaimNotification(ctx context.Context) (Notification, error) {
	var id uuid.UUID
	err := s.pool.QueryRow(ctx, `
		UPDATE notifications SET status = 'sending', attempts = attempts + 1
		WHERE id = (SELECT id FROM notifications WHERE status = 'queued' AND next_at <= now() ORDER BY next_at, id FOR UPDATE SKIP LOCKED LIMIT 1)
		RETURNING id`).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return Notification{}, ErrNotFound
	}
	if err != nil {
		return Notification{}, fmt.Errorf("claim notification: %w", err)
	}
	rows, _ := s.pool.Query(ctx, `SELECT `+notificationColumns+notificationJoins+`WHERE n.id = $1`, id)
	n, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[Notification])
	if err != nil {
		return Notification{}, fmt.Errorf("claim notification: %w", err)
	}
	return n, nil
}

// MaxAttempts bounds how often a message is tried.
const MaxAttempts = 5

// FinishNotification records the outcome of a sending: empty code for a
// success; otherwise the message is tried again later, up to MaxAttempts.
func (s *Store) FinishNotification(ctx context.Context, id uuid.UUID, code string) error {
	var err error
	if code == "" {
		_, err = s.pool.Exec(ctx, `UPDATE notifications SET status = 'sent', error = '', sent_at = now() WHERE id = $1`, id)
	} else {
		_, err = s.pool.Exec(ctx, `
			UPDATE notifications SET error = $2,
			       status = CASE WHEN attempts >= $3 THEN 'failed' ELSE 'queued' END,
			       next_at = now() + make_interval(mins => power(2, attempts)::int)
			WHERE id = $1`, id, code, MaxAttempts)
	}
	if err != nil {
		return fmt.Errorf("finish notification: %w", err)
	}
	return nil
}

// RecoverNotifications puts back the messages a stopped server was sending.
func (s *Store) RecoverNotifications(ctx context.Context) error {
	if _, err := s.pool.Exec(ctx, `UPDATE notifications SET status = 'queued' WHERE status = 'sending'`); err != nil {
		return fmt.Errorf("recover notifications: %w", err)
	}
	return nil
}

// ListNotifications returns the latest messages.
func (s *Store) ListNotifications(ctx context.Context, limit int) ([]Notification, error) {
	rows, _ := s.pool.Query(ctx, `SELECT `+notificationColumns+notificationJoins+`ORDER BY n.created_at DESC, n.id LIMIT $1`, limit)
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Notification])
	if err != nil {
		return nil, fmt.Errorf("list notifications: %w", err)
	}
	return list, nil
}

// BackdateRule moves the creation of a rule a week and a day back, for tests
// of the weekly digest.
func (s *Store) BackdateRule(ctx context.Context, id uuid.UUID) error {
	_, err := s.pool.Exec(ctx, `UPDATE alert_rules SET created_at = now() - interval '8 days', digest_at = NULL WHERE id = $1`, id)
	return err
}
