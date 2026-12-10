package server

import (
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"drydock/internal/api"
	"drydock/internal/notify/mailtest"
	"drydock/internal/secretbox"
	"drydock/internal/store"
)

func TestMailServerIsTestedThenSavedAndAnnouncesChanges(t *testing.T) {
	a := newLocalApp(t)
	ctx := t.Context()
	secrets, _ := secretbox.New("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	u, _ := url.Parse("https://drydock.example.org")
	a.handler = Handler(Options{Version: "test", DB: a.db, UI: testUI, Docs: testDocs, PublicURL: u, Secrets: secrets, Alerter: NewAlerter(a.db, nil, secrets, u.String())})

	smtp, err := mailtest.Start("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer smtp.Close()
	_, portText, _ := net.SplitHostPort(smtp.Addr())
	port, _ := strconv.Atoi(portText)

	const password = "correct horse battery staple"
	link, err := a.db.RecoverAdministrator(ctx, "alice", "Alice Martin", store.AuditEvent{Actor: "test", Action: "authentication.recover", Outcome: store.OutcomeSuccess})
	if err != nil {
		t.Fatal(err)
	}
	secret := a.enroll("x#"+link, password)
	alice := []*http.Cookie{a.signIn("alice", password, secret, time.Now().Add(30*time.Second))}

	settings := map[string]any{"host": "127.0.0.1", "port": port, "security": "starttls", "username": "", "password": "relay-secret", "sender": "Drydock <drydock@example.org>", "notify": "security@example.org"}
	if rec := a.send(alice, http.MethodPut, "/api/v1/mail", settings); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "mail_test_required") {
		t.Fatalf("saved without a test: %d %s", rec.Code, rec.Body)
	}

	closed := map[string]any{"host": "127.0.0.1", "port": 1, "security": "starttls", "username": "", "sender": "drydock@example.org"}
	var result api.MailTestResult
	rec := a.send(alice, http.MethodPost, "/api/v1/mail/test", map[string]any{"settings": closed, "recipient": "ops@example.org"})
	_ = json.Unmarshal(rec.Body.Bytes(), &result)
	if rec.Code != http.StatusOK || result.Ok || result.Failed == nil || *result.Failed != api.MailTestResultFailedReach || len(result.Stages) != 0 {
		t.Fatalf("test of a closed port: %d %s", rec.Code, rec.Body)
	}

	rec = a.send(alice, http.MethodPost, "/api/v1/mail/test", map[string]any{"settings": settings, "recipient": "ops@example.org"})
	result = api.MailTestResult{}
	_ = json.Unmarshal(rec.Body.Bytes(), &result)
	if rec.Code != http.StatusOK || !result.Ok || result.Failed != nil {
		t.Fatalf("test: %d %s", rec.Code, rec.Body)
	}
	if rec := a.send(alice, http.MethodPut, "/api/v1/mail", settings); rec.Code != http.StatusOK {
		t.Fatalf("save: %d %s", rec.Code, rec.Body)
	}
	// A test proves one save only.
	if rec := a.send(alice, http.MethodPut, "/api/v1/mail", settings); rec.Code != http.StatusConflict {
		t.Errorf("second save on one test: %d", rec.Code)
	}

	rec = a.send(alice, http.MethodGet, "/api/v1/mail", nil)
	var view api.MailSettings
	_ = json.Unmarshal(rec.Body.Bytes(), &view)
	if view.Source != api.MailSettingsSourceConsole || view.PasswordSet == nil || !*view.PasswordSet || strings.Contains(rec.Body.String(), "relay-secret") {
		t.Fatalf("mail settings: %s", rec.Body)
	}
	stored, err := a.db.MailServer(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if opened, err := secrets.Open(stored.Password, settingContext()); err != nil || string(opened) != "relay-secret" {
		t.Errorf("stored password = %q, %v", opened, err)
	}

	// Without a password, the test and the save keep the stored one.
	delete(settings, "password")
	settings["sender"] = "alerts@example.org"
	if rec := a.send(alice, http.MethodPost, "/api/v1/mail/test", map[string]any{"settings": settings, "recipient": "ops@example.org"}); !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("test with the stored password: %s", rec.Body)
	}
	if rec := a.send(alice, http.MethodPut, "/api/v1/mail", settings); rec.Code != http.StatusOK {
		t.Fatalf("save keeping the password: %d %s", rec.Code, rec.Body)
	}
	if again, _ := a.db.MailServer(ctx); string(again.Password) != string(stored.Password) || again.Sender != "alerts@example.org" {
		t.Errorf("after keeping the password: %+v", again)
	}

	deadline := time.Now().Add(5 * time.Second)
	for notices(smtp) < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := notices(smtp); n != 2 {
		t.Errorf("security notices = %d, want 2", n)
	}

	if rec := a.send(alice, http.MethodDelete, "/api/v1/mail", nil); rec.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	if rec := a.send(alice, http.MethodGet, "/api/v1/mail", nil); !strings.Contains(rec.Body.String(), `"source":"none"`) {
		t.Errorf("after delete: %s", rec.Body)
	}
}

func notices(s *mailtest.Server) int {
	n := 0
	for _, m := range s.Messages() {
		if len(m.To) == 1 && m.To[0] == "security@example.org" && strings.Contains(m.Subject, "authentication change applied") {
			n++
		}
	}
	return n
}
