package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"drydock/internal/notify"
	"drydock/internal/notify/mailtest"
	"drydock/internal/secretbox"
	"drydock/internal/store"
	"drydock/internal/storetest"
	"drydock/internal/vulnfeed"
	"drydock/internal/vulnfeed/feedtest"

	"github.com/google/uuid"
)

func TestANewVulnerabilityIsMailedOnceToTheRightPeople(t *testing.T) {
	db := storetest.Open(t)
	ctx := t.Context()
	identity, err := db.CreateSSHIdentity(ctx, store.SSHIdentity{Name: "prod", PublicKey: "ssh-ed25519 AAAA test", Fingerprint: "SHA256:test"}, []byte("sealed"), vulnEvent)
	if err != nil {
		t.Fatal(err)
	}
	web, other := vulnMachine(t, db, identity, "srv-01"), vulnMachine(t, db, identity, "srv-02")
	webGroup, err := db.CreateMachineGroup(ctx, "web", "", vulnEvent)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetHypervisor(ctx, web.ID, nil, "", vulnEvent); err != nil {
		t.Fatal(err)
	}
	if err := setGroups(t, db, web.ID, webGroup.ID); err != nil {
		t.Fatal(err)
	}
	feeds := feedsFor(t, db, feedtest.Handler())
	if err := feeds.Sync(ctx); err != nil {
		t.Fatal(err)
	}

	server, err := mailtest.Start("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	mailer, err := notify.NewMailer("smtp://"+server.Addr(), "drydock@example.org", "", "")
	if err != nil {
		t.Fatal(err)
	}
	secrets, _ := secretbox.New("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	alerter := NewAlerter(db, mailer, secrets, "https://drydock.example.org")
	channel := func(name string, to ...string) store.Channel {
		c, err := db.CreateChannel(ctx, store.ChannelInput{ID: uuid.New(), Name: name, Kind: "email", Recipients: to, Language: "fr", CreatedBy: "alice"}, vulnEvent)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	webTeam, everyone := channel("web", "web@example.org"), channel("rssi", "rssi@example.org")
	if _, err := db.CreateRule(ctx, store.RuleInput{Name: "Web", ChannelID: webTeam.ID, GroupID: &webGroup.ID, Level: "critical", Events: []string{"vulnerability"}, CreatedBy: "alice"}, vulnEvent); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateRule(ctx, store.RuleInput{Name: "Exploited", ChannelID: everyone.ID, Level: "exploited", Events: []string{"vulnerability"}, CreatedBy: "alice"}, vulnEvent); err != nil {
		t.Fatal(err)
	}
	deliver := func() {
		t.Helper()
		for {
			sent, err := alerter.Deliver(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if !sent {
				return
			}
		}
	}

	// What existed when the rules were created is not told.
	if err := alerter.Evaluate(ctx); err != nil {
		t.Fatal(err)
	}
	deliver()
	if got := server.Messages(); len(got) != 0 {
		t.Fatalf("the backlog was mailed: %+v", got)
	}

	// A critical CVE is published on bash, which both machines carry.
	extra := vulnfeed.Advisory{
		ID: "RLSA-2026:0999", CVEs: []string{"CVE-2026-0999"}, Summary: "Critical: bash security update", Severity: "critical", Score: 9.1,
		Affected: []vulnfeed.Affected{{Ecosystem: "Rocky Linux:9", Package: "bash", Introduced: "0", Fixed: "5.1.8-20.el9"}},
	}
	if err := db.ReplaceAdvisories(ctx, "Rocky Linux", []string{"Rocky Linux:9"}, append(rockyAdvisories(t), extra)); err != nil {
		t.Fatal(err)
	}
	for _, m := range []store.Machine{web, other} {
		if err := Match(ctx, db, m.ID); err != nil {
			t.Fatal(err)
		}
	}
	for range 3 {
		if err := alerter.Evaluate(ctx); err != nil {
			t.Fatal(err)
		}
		deliver()
	}
	got := server.Messages()
	if len(got) != 1 {
		t.Fatalf("messages = %d, want exactly one: %+v", len(got), got)
	}
	m := got[0]
	if len(m.To) != 1 || m.To[0] != "web@example.org" || !strings.Contains(m.Subject, "1 nouvelle(s) vulnérabilité(s) — Web") {
		t.Errorf("message = %+v", m)
	}
	// It names the machine of the group only, and links to the vulnerability.
	if !strings.Contains(m.Body, "CVE-2026-0999 (critique)") || !strings.Contains(m.Body, "Machines : srv-01\n") ||
		!strings.Contains(m.Body, "https://drydock.example.org/vulnerabilities/CVE-2026-0999") {
		t.Errorf("body =\n%s", m.Body)
	}
	log, err := db.ListNotifications(ctx, 10)
	if err != nil || len(log) != 1 || log[0].Status != "sent" || log[0].Attempts != 1 {
		t.Errorf("log = %+v, %v", log, err)
	}
}

// rockyAdvisories reads the frozen Rocky Linux advisories.
func rockyAdvisories(t *testing.T) []vulnfeed.Advisory {
	t.Helper()
	archive, err := feedtest.Archive("Rocky Linux")
	if err != nil {
		t.Fatal(err)
	}
	var out []vulnfeed.Advisory
	err = vulnfeed.ReadOSV(strings.NewReader(string(archive)), int64(len(archive)), func(e string) bool { return e == "Rocky Linux:9" }, func(a vulnfeed.Advisory) error {
		out = append(out, a)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func setGroups(t *testing.T, db *store.Store, machineID, groupID uuid.UUID) error {
	t.Helper()
	m, err := db.Machine(t.Context(), machineID)
	if err != nil {
		return err
	}
	_, err = db.UpdateMachine(t.Context(), machineID, store.MachineInput{
		Name: m.Name, Address: m.Address, Port: m.Port, Username: m.Username, IdentityID: m.IdentityID, GroupIDs: []uuid.UUID{groupID},
	}, vulnEvent)
	return err
}

func TestAMailThatFailsIsTriedAgainThenGivenUp(t *testing.T) {
	db := storetest.Open(t)
	ctx := t.Context()
	c, err := db.CreateChannel(ctx, store.ChannelInput{ID: uuid.New(), Name: "secops", Kind: "email", Recipients: []string{"a@example.org"}, Language: "en", CreatedBy: "alice"}, vulnEvent)
	if err != nil {
		t.Fatal(err)
	}
	// No mail server: the message stays queued, tried again later.
	alerter := NewAlerter(db, nil, nil, "https://drydock.example.org")
	if err := db.QueueNotification(ctx, store.NotificationInput{ChannelID: c.ID, Event: "test", Subject: "s", Body: "b", Payload: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if sent, err := alerter.Deliver(ctx); !sent || err != nil {
		t.Fatalf("deliver: %v, %v", sent, err)
	}
	if sent, _ := alerter.Deliver(ctx); sent {
		t.Error("a failed message was tried again at once")
	}
	log, _ := db.ListNotifications(ctx, 10)
	if log[0].Status != "queued" || log[0].Error != "mail_not_configured" || log[0].Attempts != 1 {
		t.Errorf("after one failure = %+v", log[0])
	}
}

func TestWeeklyDigestGoesToAWebhook(t *testing.T) {
	db := storetest.Open(t)
	ctx := t.Context()
	identity, err := db.CreateSSHIdentity(ctx, store.SSHIdentity{Name: "prod", PublicKey: "ssh-ed25519 AAAA test", Fingerprint: "SHA256:test"}, []byte("sealed"), vulnEvent)
	if err != nil {
		t.Fatal(err)
	}
	vulnMachine(t, db, identity, "srv-01")
	if err := feedsFor(t, db, feedtest.Handler()).Sync(ctx); err != nil {
		t.Fatal(err)
	}
	var received []http.Header
	var bodies []string
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		received, bodies = append(received, r.Header.Clone()), append(bodies, string(body))
	}))
	defer receiver.Close()
	secrets, _ := secretbox.New("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	id := uuid.New()
	c, err := db.CreateChannel(ctx, store.ChannelInput{
		ID: id, Name: "chat", Kind: "webhook", URL: strings.Replace(receiver.URL, "127.0.0.1", "localhost", 1),
		Secret: secrets.Seal([]byte("s3cret"), channelContext(id)), Language: "en", CreatedBy: "alice",
	}, vulnEvent)
	if err != nil {
		t.Fatal(err)
	}
	rule, err := db.CreateRule(ctx, store.RuleInput{Name: "Fleet", ChannelID: c.ID, Level: "low", Events: []string{"digest"}, CreatedBy: "alice"}, vulnEvent)
	if err != nil {
		t.Fatal(err)
	}
	// The receiver listens on the loopback interface: an administrator allows it.
	if _, err := db.SetSettings(ctx, store.Settings{WebhookPrivateNetworks: true, ComplianceTarget: store.DefaultComplianceTarget}, "alice", vulnEvent); err != nil {
		t.Fatal(err)
	}
	alerter := NewAlerter(db, nil, secrets, "https://drydock.example.org")
	run := func() {
		t.Helper()
		if err := alerter.Evaluate(ctx); err != nil {
			t.Fatal(err)
		}
		for {
			sent, err := alerter.Deliver(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if !sent {
				return
			}
		}
	}
	run()
	if len(bodies) != 0 {
		t.Fatal("a digest went out before a week")
	}
	backdate(t, db, rule.ID)
	run()
	run()
	if len(bodies) != 1 {
		t.Fatalf("digests = %d, want one", len(bodies))
	}
	if received[0].Get("X-Drydock-Event") != "digest" || received[0].Get("X-Drydock-Signature") != notify.Sign([]byte("s3cret"), []byte(bodies[0])) {
		t.Errorf("headers = %v", received[0])
	}
	if !strings.Contains(bodies[0], `"machines": 1`) || !strings.Contains(bodies[0], `"exploited": 1`) || !strings.Contains(bodies[0], `"rule": "Fleet"`) {
		t.Errorf("digest = %s", bodies[0])
	}

	// Once the setting is off again, the loopback receiver is out of reach.
	if _, err := db.SetSettings(ctx, store.Settings{WebhookPrivateNetworks: false, ComplianceTarget: store.DefaultComplianceTarget}, "alice", vulnEvent); err != nil {
		t.Fatal(err)
	}
	if err := db.QueueNotification(ctx, store.NotificationInput{ChannelID: c.ID, Event: "test", Subject: "test", Body: "test", Payload: []byte(`{"event":"test"}`)}); err != nil {
		t.Fatal(err)
	}
	run()
	if len(bodies) != 1 {
		t.Error("a webhook reached the loopback interface without the setting")
	}
	sent, err := db.ListNotifications(ctx, 10)
	if err != nil || len(sent) == 0 || sent[0].Event != "test" || sent[0].Error != "webhook_refused" {
		t.Errorf("notifications = %+v, %v", sent, err)
	}
}

func backdate(t *testing.T, db *store.Store, id uuid.UUID) {
	t.Helper()
	if err := db.BackdateRule(t.Context(), id); err != nil {
		t.Fatal(err)
	}
}
