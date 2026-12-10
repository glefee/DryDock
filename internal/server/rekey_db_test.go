package server

import (
	"crypto/rand"
	"encoding/base64"
	"testing"

	"github.com/google/uuid"

	"drydock/internal/secretbox"
	"drydock/internal/store"
	"drydock/internal/storetest"
)

func randomKey(t *testing.T) string {
	t.Helper()
	key := make([]byte, secretbox.KeySize)
	_, _ = rand.Read(key)
	return base64.StdEncoding.EncodeToString(key)
}

func TestRekeySealsEverySecretWithTheNewKey(t *testing.T) {
	db := storetest.Open(t)
	ctx := t.Context()
	oldKey, newKey, strayKey := randomKey(t), randomKey(t), randomKey(t)
	old, _ := secretbox.New(oldKey)

	identityID := uuid.New()
	identity, err := db.CreateSSHIdentity(ctx, store.SSHIdentity{ID: identityID, Name: "prod", PublicKey: "ssh-ed25519 AAAA test", Fingerprint: "SHA256:test"},
		old.Seal([]byte("private key"), identityContext(identityID)), vulnEvent)
	if err != nil {
		t.Fatal(err)
	}
	sourceID := uuid.New()
	if _, err := db.CreateSource(ctx, store.SourceInput{
		ID: sourceID, Name: "netbox", Kind: "netbox", Config: []byte(`{}`), Secret: old.Seal([]byte("netbox token"), sourceContext(sourceID)),
		IdentityID: identity.ID, Username: "drydock", Port: 22, ArchiveAfterDays: 30,
	}, vulnEvent); err != nil {
		t.Fatal(err)
	}
	channelID := uuid.New()
	if _, err := db.CreateChannel(ctx, store.ChannelInput{
		ID: channelID, Name: "soc", Kind: "webhook", URL: "https://hooks.example.org/x", Secret: old.Seal([]byte("hook secret"), channelContext(channelID)),
		Language: "en", CreatedBy: "alice",
	}, vulnEvent); err != nil {
		t.Fatal(err)
	}

	// A key that opens nothing stops the rotation before any change.
	stray, _ := secretbox.New(newKey, strayKey)
	if _, _, err := Rekey(ctx, db, stray, false); err == nil {
		t.Fatal("secrets the keys cannot open were accepted")
	}

	box, _ := secretbox.New(newKey, oldKey)
	if total, changed, err := Rekey(ctx, db, box, true); err != nil || total != 3 || changed != 3 {
		t.Fatalf("check = %d, %d, %v", total, changed, err)
	}
	if total, changed, err := Rekey(ctx, db, box, false); err != nil || total != 3 || changed != 3 {
		t.Fatalf("rekey = %d, %d, %v", total, changed, err)
	}
	if _, changed, _ := Rekey(ctx, db, box, true); changed != 0 {
		t.Errorf("%d secrets still need the old key", changed)
	}

	// The new key alone opens everything; the old one nothing.
	current, _ := secretbox.New(newKey)
	access, err := db.MachineAccess(ctx, vulnMachine(t, db, identity, "srv-1").ID)
	if err != nil {
		t.Fatal(err)
	}
	_, sourceSecret, _ := db.SourceSecret(ctx, sourceID)
	channelSecret, _ := db.ChannelSecret(ctx, channelID)
	for name, c := range map[string]struct {
		sealed  []byte
		context string
		want    string
	}{
		"identity": {access.SealedKey, identityContext(identityID), "private key"},
		"source":   {sourceSecret, sourceContext(sourceID), "netbox token"},
		"channel":  {channelSecret, channelContext(channelID), "hook secret"},
	} {
		if got, err := current.Open(c.sealed, c.context); err != nil || string(got) != c.want {
			t.Errorf("%s with the new key = %q, %v", name, got, err)
		}
		if _, err := old.Open(c.sealed, c.context); err == nil {
			t.Errorf("%s still opens with the old key", name)
		}
	}

	entries, err := db.ListAudit(ctx, 0, 20)
	if err != nil {
		t.Fatal(err)
	}
	rekeys := 0
	for _, e := range entries {
		if e.Action == "secrets.rekey" {
			rekeys++
			if e.Detail["resealed"] != "3" || e.Detail["secrets"] != "3" {
				t.Errorf("rekey entry = %+v", e.Detail)
			}
		}
	}
	if rekeys != 1 {
		t.Errorf("%d rekey entries, want one: the check and the refused rotation write none", rekeys)
	}
	if v, err := db.VerifyAudit(ctx); err != nil || v.BrokenAt != 0 {
		t.Errorf("audit chain = %+v, %v", v, err)
	}
}
