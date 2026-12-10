package notify_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"drydock/internal/notify"
	"drydock/internal/notify/mailtest"
)

func TestMail(t *testing.T) {
	server, err := mailtest.Start("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	m, err := notify.NewMailer("smtp://"+server.Addr(), "Drydock <drydock@example.org>", "", "")
	if err != nil {
		t.Fatal(err)
	}
	subject := "Nouvelle vulnérabilité\r\nBcc: victim@example.org"
	if err := m.Send(t.Context(), []string{"secops@example.org", "dsi@example.org"}, subject, "CVE-2026-0001 sur srv-01.\nPremière ligne é."); err != nil {
		t.Fatal(err)
	}
	got := server.Messages()
	if len(got) != 1 || len(got[0].To) != 2 || got[0].From != "drydock@example.org" {
		t.Fatalf("messages = %+v", got)
	}
	// A new line in the subject cannot add a header.
	if got[0].Subject != "Nouvelle vulnérabilité Bcc: victim@example.org" || !strings.Contains(got[0].Body, "Première ligne é.") {
		t.Errorf("message = %+v", got[0])
	}
	if err := m.Send(t.Context(), []string{"a@b.c\r\nRCPT TO:<x@y.z>"}, "s", "b"); err == nil {
		t.Error("a hostile recipient was accepted")
	}
}

func TestMailRefusesCleartextAcrossANetwork(t *testing.T) {
	server, err := mailtest.Start("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	m, err := notify.NewMailer("smtp://mail.example.org:25", "drydock@example.org", "", "")
	if err != nil {
		t.Fatal(err)
	}
	// The server named mail.example.org is in fact the test one, which offers no STARTTLS.
	m.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Addr())
	}
	if err := m.Send(t.Context(), []string{"a@example.org"}, "s", "b"); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Errorf("a message went in clear to a remote server: %v", err)
	}
	if len(server.Messages()) != 0 {
		t.Error("the message was delivered")
	}
	for _, bad := range []string{"", "http://mail", "smtp://user:pw@mail", "smtp://mail/path", "ftp://mail"} {
		if _, err := notify.NewMailer(bad, "a@b.c", "", ""); err == nil {
			t.Errorf("server %q accepted", bad)
		}
	}
}

func TestWebhook(t *testing.T) {
	var signature, event string
	var body []byte
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		signature, event = r.Header.Get("X-Drydock-Signature"), r.Header.Get("X-Drydock-Event")
		body = make([]byte, r.ContentLength)
		_, _ = r.Body.Read(body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer receiver.Close()
	secret := []byte("s3cret")
	payload := []byte(`{"event":"vulnerability"}`)
	if err := notify.Post(t.Context(), notify.WebhookClient(true), true, receiver.URL, "vulnerability", secret, payload); err != nil {
		t.Fatal(err)
	}
	if event != "vulnerability" || signature != notify.Sign(secret, payload) || string(body) != string(payload) {
		t.Errorf("received %q %q %s", event, signature, body)
	}
	for _, address := range []string{"http://example.org/hook", "https://user:pw@example.org", "ftp://example.org", "https://example.org/#x"} {
		if err := notify.CheckURL(address, true); err == nil {
			t.Errorf("address %q accepted", address)
		}
	}
	// Cloud metadata is out of reach whatever the name resolves to.
	if err := notify.Post(t.Context(), notify.WebhookClient(true), true, "https://169.254.169.254/latest", "x", secret, payload); !errors.Is(err, notify.ErrAddress) {
		t.Errorf("a link-local address was reached: %v", err)
	}
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer failing.Close()
	if err := notify.Post(t.Context(), notify.WebhookClient(true), true, failing.URL, "x", secret, payload); err == nil {
		t.Error("a 502 counted as delivered")
	}
}

func TestWebhookPrivateNetworks(t *testing.T) {
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer receiver.Close()
	_, port, _ := net.SplitHostPort(receiver.Listener.Addr().String())
	// Unless allowed, private addresses are refused as written, and once a
	// name resolves to one.
	for _, address := range []string{"https://10.1.2.3/hook", "https://192.168.1.10/hook", "https://[fd00::1]/hook", "https://100.64.0.1/hook", "https://127.0.0.1/hook", "http://127.0.0.1/hook"} {
		if err := notify.CheckURL(address, false); err == nil {
			t.Errorf("address %q accepted without the setting", address)
		}
	}
	err := notify.Post(t.Context(), notify.WebhookClient(false), false, "https://localhost:"+port+"/hook", "x", []byte("k"), []byte("{}"))
	if !errors.Is(err, notify.ErrAddress) {
		t.Errorf("a name resolving to the loopback interface was reached: %v", err)
	}
	for _, address := range []string{"https://10.1.2.3/hook", "https://chat.example.org/hook", "http://127.0.0.1:8080/hook"} {
		if err := notify.CheckURL(address, true); err != nil {
			t.Errorf("address %q refused with the setting: %v", address, err)
		}
	}
	for _, address := range []string{"https://169.254.169.254/latest", "https://[fe80::1]/", "https://224.0.0.1/", "https://0.0.0.0/"} {
		if err := notify.CheckURL(address, true); err == nil {
			t.Errorf("address %q accepted with the setting", address)
		}
	}
}

func TestSignIsHMACSHA256(t *testing.T) {
	// RFC 4231, test case 2.
	got := notify.Sign([]byte("Jefe"), []byte("what do ya want for nothing?"))
	if want := "sha256=5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"; got != want {
		t.Errorf("Sign = %s, want %s", got, want)
	}
}

func TestWebhookNeverFollowsARedirect(t *testing.T) {
	followed := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		followed = true
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	receiver := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusTemporaryRedirect))
	defer receiver.Close()
	err := notify.Post(t.Context(), notify.WebhookClient(true), true, receiver.URL, "vulnerability", []byte("s3cret"), []byte(`{}`))
	if err == nil || followed {
		t.Errorf("a redirection was followed: %v, followed %v", err, followed)
	}
}
