// Package secretbox encrypts secrets at rest with AES-256-GCM.
package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
)

// KeySize is the size of the master key in bytes.
const KeySize = 32

const version = 1

// ErrDecrypt reports a ciphertext that is corrupt, was sealed with another
// key, or is bound to other associated data.
var ErrDecrypt = errors.New("secretbox: decryption failed")

// Box seals secrets with the current master key and opens them with it or
// with a previous one, while a key is being replaced.
type Box struct {
	aead     cipher.AEAD
	previous []cipher.AEAD
}

// New returns a Box for a base64-encoded 32-byte key and, optionally, the
// keys it replaces.
func New(encodedKey string, previous ...string) (*Box, error) {
	aead, err := newAEAD(encodedKey)
	if err != nil {
		return nil, err
	}
	b := &Box{aead: aead}
	for _, encoded := range previous {
		if encoded == encodedKey {
			return nil, errors.New("secretbox: a previous key is the current key")
		}
		old, err := newAEAD(encoded)
		if err != nil {
			return nil, err
		}
		b.previous = append(b.previous, old)
	}
	return b, nil
}

func newAEAD(encodedKey string) (cipher.AEAD, error) {
	key, err := base64.StdEncoding.DecodeString(encodedKey)
	if err != nil || len(key) != KeySize {
		return nil, fmt.Errorf("secretbox: the key must be %d bytes, base64-encoded", KeySize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Seal encrypts plaintext. The result can only be opened with the same
// context, which ties a ciphertext to the record it belongs to.
func (b *Box) Seal(plaintext []byte, context string) []byte {
	nonce := make([]byte, b.aead.NonceSize())
	_, _ = rand.Read(nonce)
	out := append([]byte{version}, nonce...)
	return b.aead.Seal(out, nonce, plaintext, []byte(context))
}

// Open decrypts a value produced by Seal with the same context, with the
// current key or a previous one.
func (b *Box) Open(sealed []byte, context string) ([]byte, error) {
	plaintext, _, err := b.open(sealed, context)
	return plaintext, err
}

// Reseal opens a value and, when a previous key sealed it, seals it again
// with the current key; changed tells whether it did.
func (b *Box) Reseal(sealed []byte, context string) (out []byte, changed bool, err error) {
	plaintext, current, err := b.open(sealed, context)
	if err != nil {
		return nil, false, err
	}
	if current {
		return sealed, false, nil
	}
	return b.Seal(plaintext, context), true, nil
}

func (b *Box) open(sealed []byte, context string) (plaintext []byte, current bool, err error) {
	n := b.aead.NonceSize()
	if len(sealed) < 1+n || sealed[0] != version {
		return nil, false, ErrDecrypt
	}
	nonce, body := sealed[1:1+n], sealed[1+n:]
	if plaintext, err := b.aead.Open(nil, nonce, body, []byte(context)); err == nil {
		return plaintext, true, nil
	}
	for _, old := range b.previous {
		if plaintext, err := old.Open(nil, nonce, body, []byte(context)); err == nil {
			return plaintext, false, nil
		}
	}
	return nil, false, ErrDecrypt
}
