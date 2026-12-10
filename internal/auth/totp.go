package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 names HMAC-SHA1, the only algorithm every authenticator app reads
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"time"
)

// TOTP parameters of RFC 6238, as authenticator apps expect them.
const (
	totpPeriod = 30
	totpDigits = 6
	// totpSkew accepts the code of the step before and after, for clocks a little apart.
	totpSkew = 1
)

// NewTOTPSecret returns 20 random bytes, the size RFC 4226 recommends.
func NewTOTPSecret() []byte {
	secret := make([]byte, 20)
	_, _ = rand.Read(secret)
	return secret
}

// TOTPText is the secret as people type it into an app.
func TOTPText(secret []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
}

// TOTPURI is the otpauth address an app reads from a QR code.
func TOTPURI(issuer, account string, secret []byte) string {
	q := url.Values{}
	q.Set("secret", TOTPText(secret))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(totpDigits))
	q.Set("period", fmt.Sprint(totpPeriod))
	return "otpauth://totp/" + url.PathEscape(issuer+":"+account) + "?" + q.Encode()
}

// TOTPCode is the code of secret at t, as an authenticator application shows it.
func TOTPCode(secret []byte, t time.Time) string { return totpCode(secret, TOTPStep(t)) }

func totpCode(secret []byte, step int64) string {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step)) //nolint:gosec // steps since 1970 are positive
	mac := hmac.New(sha1.New, secret)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", value%1_000_000)
}

// TOTPStep is the time step of t.
func TOTPStep(t time.Time) int64 {
	return t.Unix() / totpPeriod
}

// VerifyTOTP checks code at now. A code is accepted once: its step must come
// after lastStep, the step of the code last accepted. It returns the step of
// the code.
func VerifyTOTP(secret []byte, code string, now time.Time, lastStep int64) (int64, bool) {
	if len(code) != totpDigits {
		return 0, false
	}
	current := TOTPStep(now)
	var found int64
	for step := current - totpSkew; step <= current+totpSkew; step++ {
		if subtle.ConstantTimeCompare([]byte(totpCode(secret, step)), []byte(code)) == 1 && step > lastStep && found == 0 {
			found = step
		}
	}
	return found, found != 0
}
