package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// DefaultComplianceTarget is the target score until an administrator sets one.
const DefaultComplianceTarget = 90

// Settings are what an administrator changes from the console.
type Settings struct {
	// WebhookPrivateNetworks lets webhooks reach private and loopback
	// addresses. Off by default.
	WebhookPrivateNetworks bool
	// ComplianceTarget is the mean score, in percent, the fleet aims at.
	ComplianceTarget int
	UpdatedBy        *string
	UpdatedAt        *time.Time
}

// Settings reads the settings, with their defaults.
func (s *Store) Settings(ctx context.Context) (Settings, error) {
	out := Settings{ComplianceTarget: DefaultComplianceTarget}
	rows, _ := s.pool.Query(ctx, `SELECT key, value, updated_by, updated_at FROM settings ORDER BY updated_at`)
	defer rows.Close()
	for rows.Next() {
		var (
			key, by string
			value   []byte
			at      time.Time
			target  any
		)
		if err := rows.Scan(&key, &value, &by, &at); err != nil {
			return Settings{}, fmt.Errorf("read settings: %w", err)
		}
		switch key {
		case "webhook_private_networks":
			target = &out.WebhookPrivateNetworks
		case "compliance_target":
			target = &out.ComplianceTarget
		default:
			continue
		}
		if err := json.Unmarshal(value, target); err != nil {
			return Settings{}, fmt.Errorf("read setting %s: %w", key, err)
		}
		out.UpdatedBy, out.UpdatedAt = &by, &at
	}
	if err := rows.Err(); err != nil {
		return Settings{}, fmt.Errorf("read settings: %w", err)
	}
	return out, nil
}

// SetSettings records the settings; only those that change are rewritten.
func (s *Store) SetSettings(ctx context.Context, in Settings, by string, event AuditEvent) (Settings, error) {
	current, err := s.Settings(ctx)
	if err != nil {
		return Settings{}, err
	}
	changes := map[string]any{}
	if in.WebhookPrivateNetworks != current.WebhookPrivateNetworks || current.UpdatedAt == nil {
		changes["webhook_private_networks"] = in.WebhookPrivateNetworks
	}
	if in.ComplianceTarget != current.ComplianceTarget {
		changes["compliance_target"] = in.ComplianceTarget
	}
	err = s.audited(ctx, &event, func(tx pgx.Tx) error {
		for key, v := range changes {
			value, _ := json.Marshal(v)
			if _, err := tx.Exec(ctx, `
				INSERT INTO settings (key, value, updated_by) VALUES ($1, $2, $3)
				ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_by = EXCLUDED.updated_by, updated_at = now()`, key, value, by); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return Settings{}, passthrough("set settings", err)
	}
	return s.Settings(ctx)
}
