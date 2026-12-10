package server

import (
	"context"
	"fmt"

	"github.com/google/uuid"

	"drydock/internal/secretbox"
	"drydock/internal/store"
)

// Rekey seals every secret kept in the database with the current key of
// box; a secret that no key of box opens stops it and changes nothing.
func Rekey(ctx context.Context, db *store.Store, box *secretbox.Box, dryRun bool) (total, changed int, err error) {
	reseal := func(kind string, id uuid.UUID, sealed []byte) ([]byte, bool, error) {
		var context string
		switch kind {
		case store.SealedIdentity:
			context = identityContext(id)
		case store.SealedSource:
			context = sourceContext(id)
		case store.SealedChannel:
			context = channelContext(id)
		case store.SealedSSHAuthority:
			context = authorityContext(id)
		case store.SealedTOTP:
			context = totpContext(id)
		case store.SealedSetting:
			context = settingContext()
		default:
			return nil, false, fmt.Errorf("unknown kind of secret %q", kind)
		}
		return box.Reseal(sealed, context)
	}
	event := store.AuditEvent{Actor: "drydock", Action: "secrets.rekey", Outcome: store.OutcomeSuccess}
	return db.Rekey(ctx, reseal, dryRun, event)
}
