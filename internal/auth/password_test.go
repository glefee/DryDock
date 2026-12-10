package auth

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPasswordHashRoundTrip(t *testing.T) {
	hash := HashPassword("correct horse battery staple")
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=65536,t=2,p=1$") {
		t.Fatalf("hash = %q", hash)
	}
	if !VerifyPassword("correct horse battery staple", hash) {
		t.Error("the right password is refused")
	}
	for _, wrong := range []string{"correct horse battery stapl", "", "Correct horse battery staple"} {
		if VerifyPassword(wrong, hash) {
			t.Errorf("%q is accepted", wrong)
		}
	}
	if HashPassword("correct horse battery staple") == hash {
		t.Error("two hashes of a password are equal: the salt is not random")
	}
}

func TestVerifyPasswordRefusesWhatItCannotRead(t *testing.T) {
	for _, hash := range []string{"", "plain", "$argon2i$v=19$m=65536,t=2,p=1$c2FsdA$a2V5", "$argon2id$v=19$m=999999999,t=2,p=1$c2FsdA$a2V5", "$argon2id$v=19$m=65536,t=2,p=0$c2FsdA$a2V5"} {
		if VerifyPassword("anything at all here", hash) {
			t.Errorf("hash %q matches", hash)
		}
	}
}

func TestCheckPassword(t *testing.T) {
	for _, tc := range []struct {
		password string
		want     error
	}{
		{"short pass", ErrPasswordTooShort},
		{strings.Repeat("a", MaxPasswordLength+1), ErrPasswordTooLong},
		{"PasswordPassword", ErrPasswordCompromised},
		{"o.petit-says-hello-2026", ErrPasswordPersonal},
		{"Petit est mon nom de famille", ErrPasswordPersonal},
		{"quatre chevaux bleus dansent", nil},
		{"éàùçéàùçéàùçéà", nil},
	} {
		if err := CheckPassword(tc.password, "o.petit", "Oscar Petit"); !errors.Is(err, tc.want) {
			t.Errorf("CheckPassword(%q) = %v, want %v", tc.password, err, tc.want)
		}
	}
}

func TestTOTPMatchesRFC6238(t *testing.T) {
	// Test vectors of RFC 6238, appendix B, SHA-1, last six digits.
	secret := []byte("12345678901234567890")
	for unix, want := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 2000000000: "279037"} {
		if got := totpCode(secret, unix/totpPeriod); got != want {
			t.Errorf("code at %d = %s, want %s", unix, got, want)
		}
	}
}

func TestTOTPIsAcceptedOnce(t *testing.T) {
	secret := NewTOTPSecret()
	now := time.Unix(1_800_000_000, 0)
	code := totpCode(secret, TOTPStep(now))
	step, ok := VerifyTOTP(secret, code, now, 0)
	if !ok || step != TOTPStep(now) {
		t.Fatalf("a fresh code is refused")
	}
	if _, ok := VerifyTOTP(secret, code, now, step); ok {
		t.Error("a code is accepted twice")
	}
	if _, ok := VerifyTOTP(secret, totpCode(secret, TOTPStep(now)-1), now, 0); !ok {
		t.Error("the code of the step before is refused")
	}
	if _, ok := VerifyTOTP(secret, totpCode(secret, TOTPStep(now)-3), now, 0); ok {
		t.Error("an old code is accepted")
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef"} {
		if _, ok := VerifyTOTP(secret, bad, now, 0); ok {
			t.Errorf("%q is accepted", bad)
		}
	}
	if uri := TOTPURI("Drydock", "o.petit", secret); !strings.HasPrefix(uri, "otpauth://totp/Drydock:o.petit?") || !strings.Contains(uri, "secret="+TOTPText(secret)) {
		t.Errorf("uri = %s", uri)
	}
}
