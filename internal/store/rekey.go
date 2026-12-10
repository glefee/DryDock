package store

import (
	"context"
	"fmt"
	"strconv"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Sealed kinds, as Rekey names them.
const (
	SealedIdentity     = "ssh-identity"
	SealedSource       = "source"
	SealedChannel      = "alert-channel"
	SealedSSHAuthority = "ssh-authority"
	SealedTOTP         = "totp"
	SealedSetting      = "setting-secret"
)

// sealedColumns lists the sealed secrets; key identifies a row and owner is
// the identifier the secret is sealed for.
var sealedColumns = []struct{ kind, table, column, key, owner string }{
	{SealedIdentity, "ssh_identities", "private_key", "id", "id"},
	{SealedSource, "inventory_sources", "secret", "id", "id"},
	{SealedChannel, "alert_channels", "secret", "id", "id"},
	{SealedSSHAuthority, "ssh_authorities", "private_key", "id", "id"},
	{SealedTOTP, "users", "totp_secret", "id", "id"},
	{SealedTOTP, "credential_links", "totp_secret", "id_hash", "user_id"},
	{SealedSetting, "mail_server", "password", "id", "id"},
	{SealedSetting, "ldap_directory", "bind_password", "id", "id"},
	{SealedSetting, "auth_changes", "sealed", "id", "id"},
}

// ResealFunc returns a secret sealed again, and whether it changed.
type ResealFunc func(kind string, id uuid.UUID, sealed []byte) ([]byte, bool, error)

// Rekey passes every sealed secret to reseal and keeps what it returns, all
// or nothing; with dryRun nothing is written. It returns how many secrets
// were read and how many changed.
func (s *Store) Rekey(ctx context.Context, reseal ResealFunc, dryRun bool, event AuditEvent) (total, changed int, err error) {
	work := func(tx pgx.Tx) error {
		for _, c := range sealedColumns {
			//nolint:gosec // G201: the table and column come from the list above
			rows, _ := tx.Query(ctx, fmt.Sprintf(`SELECT %s::text, %s, %s FROM %s WHERE %s IS NOT NULL ORDER BY 1 FOR UPDATE`,
				c.key, c.owner, c.column, c.table, c.column))
			type item struct {
				key    string
				id     uuid.UUID
				sealed []byte
			}
			items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (item, error) {
				var it item
				return it, row.Scan(&it.key, &it.id, &it.sealed)
			})
			if err != nil {
				return fmt.Errorf("read %s secrets: %w", c.kind, err)
			}
			for _, it := range items {
				total++
				out, moved, err := reseal(c.kind, it.id, it.sealed)
				if err != nil {
					return fmt.Errorf("%s %s: %w", c.kind, it.id, err)
				}
				if !moved {
					continue
				}
				changed++
				if dryRun {
					continue
				}
				//nolint:gosec // G201: the table and column come from the list above
				if _, err := tx.Exec(ctx, fmt.Sprintf(`UPDATE %s SET %s = $2 WHERE %s::text = $1`, c.table, c.column, c.key), it.key, out); err != nil {
					return fmt.Errorf("write %s secret: %w", c.kind, err)
				}
			}
		}
		return nil
	}
	if dryRun {
		err = pgx.BeginFunc(ctx, s.pool, work)
	} else {
		err = s.audited(ctx, &event, func(tx pgx.Tx) error {
			if err := work(tx); err != nil {
				return err
			}
			event.Detail = map[string]string{"secrets": strconv.Itoa(total), "resealed": strconv.Itoa(changed)}
			return nil
		})
	}
	if err != nil {
		return 0, 0, err
	}
	return total, changed, nil
}
