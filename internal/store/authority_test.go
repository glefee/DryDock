package store

import (
	"errors"
	"testing"

	"github.com/google/uuid"
)

func TestSSHAuthority(t *testing.T) {
	s := openTestStore(t)
	ctx := t.Context()
	m := testMachine(t, s, "srv-01")

	if _, err := s.SSHAuthority(ctx); !errors.Is(err, ErrNotFound) {
		t.Errorf("no authority yet: err = %v", err)
	}
	if _, err := s.SetIdentityCertified(ctx, m.IdentityID, true, inventoryEvent); !errors.Is(err, ErrNoAuthority) {
		t.Errorf("certified without an authority: err = %v", err)
	}

	a, err := s.CreateSSHAuthority(ctx, SSHAuthority{ID: uuid.New(), PublicKey: "ssh-ed25519 AAAA", Fingerprint: "SHA256:ca", CreatedBy: "alice"}, []byte("sealed-ca"), inventoryEvent)
	if err != nil || a.CreatedAt.IsZero() {
		t.Fatalf("create = %+v, %v", a, err)
	}
	if _, err := s.CreateSSHAuthority(ctx, SSHAuthority{ID: uuid.New(), PublicKey: "ssh-ed25519 BBBB", Fingerprint: "SHA256:other", CreatedBy: "alice"}, []byte("x"), inventoryEvent); !errors.Is(err, ErrConflict) {
		t.Errorf("second authority: err = %v", err)
	}

	access, err := s.MachineAccess(ctx, m.ID)
	if err != nil || access.Authority != nil {
		t.Fatalf("plain identity: authority = %+v, %v", access.Authority, err)
	}
	identity, err := s.SetIdentityCertified(ctx, m.IdentityID, true, inventoryEvent)
	if err != nil || !identity.Certified {
		t.Fatalf("certify = %+v, %v", identity, err)
	}
	access, err = s.MachineAccess(ctx, m.ID)
	if err != nil || access.Authority == nil || access.Authority.ID != a.ID || string(access.Authority.SealedKey) != "sealed-ca" {
		t.Fatalf("certified identity: authority = %+v, %v", access.Authority, err)
	}

	kinds := map[string]int{}
	if _, _, err := s.Rekey(ctx, func(kind string, _ uuid.UUID, sealed []byte) ([]byte, bool, error) {
		kinds[kind]++
		return sealed, false, nil
	}, true, inventoryEvent); err != nil {
		t.Fatal(err)
	}
	if kinds[SealedSSHAuthority] != 1 {
		t.Errorf("rekey does not reseal the authority: %v", kinds)
	}
}
