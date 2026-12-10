package secretbox

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"
)

func newKey(t *testing.T) string {
	t.Helper()
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(key)
}

func TestRoundTrip(t *testing.T) {
	box, err := New(newKey(t))
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("-----BEGIN OPENSSH PRIVATE KEY-----")
	sealed := box.Seal(secret, "identity:1")
	if bytes.Contains(sealed, secret) {
		t.Fatal("the plaintext is visible in the sealed value")
	}
	got, err := box.Open(sealed, "identity:1")
	if err != nil || !bytes.Equal(got, secret) {
		t.Errorf("Open = %q, %v", got, err)
	}
	if again := box.Seal(secret, "identity:1"); bytes.Equal(again, sealed) {
		t.Error("sealing twice gives the same bytes: the nonce is not random")
	}
}

func TestOpenRejects(t *testing.T) {
	box, _ := New(newKey(t))
	other, _ := New(newKey(t))
	sealed := box.Seal([]byte("secret"), "identity:1")

	flipped := bytes.Clone(sealed)
	flipped[len(flipped)-1] ^= 1
	wrongVersion := bytes.Clone(sealed)
	wrongVersion[0] = 9

	tests := map[string]func() ([]byte, error){
		"another context": func() ([]byte, error) { return box.Open(sealed, "identity:2") },
		"another key":     func() ([]byte, error) { return other.Open(sealed, "identity:1") },
		"tampered":        func() ([]byte, error) { return box.Open(flipped, "identity:1") },
		"unknown version": func() ([]byte, error) { return box.Open(wrongVersion, "identity:1") },
		"truncated":       func() ([]byte, error) { return box.Open(sealed[:5], "identity:1") },
		"empty":           func() ([]byte, error) { return box.Open(nil, "identity:1") },
	}
	for name, open := range tests {
		if _, err := open(); !errors.Is(err, ErrDecrypt) {
			t.Errorf("%s: error = %v, want ErrDecrypt", name, err)
		}
	}
}

func TestNewRejectsBadKeys(t *testing.T) {
	for _, key := range []string{"", "not base64!", base64.StdEncoding.EncodeToString(make([]byte, 16)), base64.StdEncoding.EncodeToString(make([]byte, 33))} {
		if _, err := New(key); err == nil {
			t.Errorf("New(%q) succeeded", key)
		}
	}
}

func TestKeyRotation(t *testing.T) {
	oldKey, fresh := newKey(t), newKey(t)
	old, _ := New(oldKey)
	sealed := old.Seal([]byte("secret"), "source:1")

	if _, err := New(fresh, oldKey, "short"); err == nil {
		t.Error("a malformed previous key is accepted")
	}
	if _, err := New(oldKey, oldKey); err == nil {
		t.Error("the current key is accepted as a previous one")
	}
	if plain, _ := New(fresh); plain != nil {
		if _, err := plain.Open(sealed, "source:1"); !errors.Is(err, ErrDecrypt) {
			t.Error("a new key alone opens what the old one sealed")
		}
	}
	box, err := New(fresh, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := box.Open(sealed, "source:1"); err != nil || string(got) != "secret" {
		t.Fatalf("open with the previous key = %q, %v", got, err)
	}
	if _, _, err := box.Reseal(sealed, "source:2"); !errors.Is(err, ErrDecrypt) {
		t.Error("a value bound to another record was resealed")
	}
	resealed, changed, err := box.Reseal(sealed, "source:1")
	if err != nil || !changed {
		t.Fatalf("reseal = %v, %v", changed, err)
	}
	if again, changed, _ := box.Reseal(resealed, "source:1"); changed || !bytes.Equal(again, resealed) {
		t.Error("a value sealed with the current key was sealed again")
	}
	current, _ := New(fresh)
	if got, err := current.Open(resealed, "source:1"); err != nil || string(got) != "secret" {
		t.Errorf("the new key alone cannot open the resealed value: %q, %v", got, err)
	}
	if _, err := old.Open(resealed, "source:1"); err == nil {
		t.Error("the old key still opens the resealed value")
	}
}
