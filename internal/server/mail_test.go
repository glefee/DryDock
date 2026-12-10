package server

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"drydock/internal/api"
	"drydock/internal/store"
)

func TestMailRequestRefusesWhatCannotBeUsed(t *testing.T) {
	ok := api.MailRequest{Host: "smtp.example.org", Port: 587, Security: "starttls", Sender: "Drydock <drydock@example.org>"}
	if _, _, err := mailRequest(ok); err != nil {
		t.Fatalf("valid settings refused: %v", err)
	}
	text := func(s string) *string { return &s }
	cases := map[string]func(r *api.MailRequest){
		"host":     func(r *api.MailRequest) { r.Host = "smtp.example.org/x" },
		"port":     func(r *api.MailRequest) { r.Port = 0 },
		"security": func(r *api.MailRequest) { r.Security = "none" },
		"sender":   func(r *api.MailRequest) { r.Sender = "not an address" },
		"notify":   func(r *api.MailRequest) { r.Notify = text("Ops <ops@example.org>") },
		"ca":       func(r *api.MailRequest) { r.Ca = text("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----") },
		"password": func(r *api.MailRequest) { r.Password = text("secret\r\nRCPT TO:<x@example.org>") },
	}
	for name, change := range cases {
		r := ok
		change(&r)
		if _, _, err := mailRequest(r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAMailTestProvesOneSaveOfTheSameSettings(t *testing.T) {
	var p mailProofs
	user, now := uuid.New(), time.Now()
	m := store.MailPayload{Host: "smtp.example.org", Port: 587, Security: "starttls", Sender: "drydock@example.org"}
	p.record(p.key(user, m, "secret", nil), now)
	other := m
	other.Host = "smtp.example.net"
	switch {
	case p.take(p.key(user, other, "secret", nil), now):
		t.Error("other settings passed")
	case p.take(p.key(user, m, "other secret", nil), now):
		t.Error("other password passed")
	case p.take(p.key(uuid.New(), m, "secret", nil), now):
		t.Error("other administrator passed")
	case p.take(p.key(user, m, "secret", nil), now.Add(mailTestValidity+time.Second)):
		t.Error("stale test passed")
	}
	p.record(p.key(user, m, "secret", nil), now)
	if !p.take(p.key(user, m, "secret", nil), now) || p.take(p.key(user, m, "secret", nil), now) {
		t.Error("a test proves exactly one save")
	}
}
