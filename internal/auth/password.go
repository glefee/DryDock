package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"

	"drydock/internal/auth/breached"
)

// Password length bounds, in characters.
const (
	MinPasswordLength = 14
	MaxPasswordLength = 128
)

// Argon2id parameters: above the OWASP floor of 19 MiB and two passes.
const (
	argonMemory  = 64 * 1024
	argonTime    = 2
	argonThreads = 1
	argonKeyLen  = 32
	argonSaltLen = 16
)

// Hashing takes 64 MiB: a handful at a time keeps a burst of logins from
// exhausting the memory of the server.
var hashing = make(chan struct{}, 4)

// Reasons a password is refused, as error codes of the API.
var (
	ErrPasswordTooShort    = errors.New("password_too_short")
	ErrPasswordTooLong     = errors.New("password_too_long")
	ErrPasswordCompromised = errors.New("password_compromised")
	ErrPasswordPersonal    = errors.New("password_personal")
)

// CheckPassword applies the password rules: length, no known compromised
// password, and not built on the account's own name.
func CheckPassword(password, username, name string) error {
	n := utf8.RuneCountInString(password)
	switch {
	case n < MinPasswordLength:
		return ErrPasswordTooShort
	case n > MaxPasswordLength:
		return ErrPasswordTooLong
	case breached.Contains(password):
		return ErrPasswordCompromised
	}
	lower := strings.ToLower(password)
	for _, word := range append([]string{username}, strings.Fields(name)...) {
		if len(word) >= 4 && strings.Contains(lower, strings.ToLower(word)) {
			return ErrPasswordPersonal
		}
	}
	return nil
}

func derive(password string, salt []byte, memory uint32, passes uint32, threads uint8, keyLen uint32) []byte {
	hashing <- struct{}{}
	defer func() { <-hashing }()
	return argon2.IDKey([]byte(password), salt, passes, memory, threads, keyLen)
}

// HashPassword returns the Argon2id hash of password in the PHC format.
func HashPassword(password string) string {
	salt := make([]byte, argonSaltLen)
	_, _ = rand.Read(salt)
	key := derive(password, salt, argonMemory, argonTime, argonThreads, argonKeyLen)
	enc := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads, enc.EncodeToString(salt), enc.EncodeToString(key))
}

// dummyHash is checked when the account does not exist, so that the answer
// takes as long as for a real one.
var dummyHash = sync.OnceValue(func() string { return HashPassword("drydock: no such account, but the same work") })

// VerifyPassword reports whether password matches hash. An empty hash, for
// an account without a password, never matches but costs the same time.
func VerifyPassword(password, hash string) bool {
	if hash == "" {
		_ = VerifyPassword(password, dummyHash())
		return false
	}
	var (
		version, memory, passes uint32
		threads                 uint8
		salt64, key64           string
	)
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &passes, &threads); err != nil {
		return false
	}
	salt64, key64 = parts[4], parts[5]
	salt, err1 := base64.RawStdEncoding.DecodeString(salt64)
	key, err2 := base64.RawStdEncoding.DecodeString(key64)
	if err1 != nil || err2 != nil || len(key) == 0 || memory > 1<<20 || passes > 10 || threads == 0 {
		return false
	}
	got := derive(password, salt, memory, passes, threads, uint32(len(key))) //nolint:gosec // len(key) is a decoded hash, a few dozen bytes
	return subtle.ConstantTimeCompare(got, key) == 1
}
