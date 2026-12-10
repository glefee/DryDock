package server

import (
	"net/http"
	"strings"
	"testing"

	"drydock/internal/api"
)

func TestAlertChannelsAndRules(t *testing.T) {
	a := newApp(t, secureURL)
	admin, operator, viewer := a.login("alice"), a.login("oscar"), a.login("victor")

	if rec := a.get(operator, "/api/v1/alert-channels"); rec.Code != http.StatusForbidden {
		t.Errorf("an operator listed the channels: %d", rec.Code)
	}
	for name, c := range map[string]struct {
		body map[string]any
		code string
	}{
		"no address":       {map[string]any{"name": "secops", "kind": "email", "language": "fr"}, "invalid_recipients"},
		"bad address":      {map[string]any{"name": "secops", "kind": "email", "language": "fr", "recipients": []string{"secops@example.org\r\nBcc: x@y.z"}}, "invalid_recipients"},
		"named address":    {map[string]any{"name": "secops", "kind": "email", "language": "fr", "recipients": []string{"SecOps <secops@example.org>"}}, "invalid_recipients"},
		"http webhook":     {map[string]any{"name": "chat", "kind": "webhook", "language": "fr", "url": "http://chat.example.org/hook"}, "invalid_webhook"},
		"no webhook url":   {map[string]any{"name": "chat", "kind": "webhook", "language": "fr"}, "invalid_webhook"},
		"credentials url":  {map[string]any{"name": "chat", "kind": "webhook", "language": "fr", "url": "https://u:p@chat.example.org/hook"}, "invalid_webhook"}, //nolint:gosec // a refused URL, not a credential
		"unknown language": {map[string]any{"name": "secops", "kind": "email", "language": "de", "recipients": []string{"a@example.org"}}, ""},
	} {
		rec := a.send(admin, http.MethodPost, "/api/v1/alert-channels", c.body)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), c.code) {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
	if rec := a.send(operator, http.MethodPost, "/api/v1/alert-channels", map[string]any{"name": "x", "kind": "email", "language": "fr", "recipients": []string{"a@example.org"}}); rec.Code != http.StatusForbidden {
		t.Errorf("an operator created a channel: %d", rec.Code)
	}
	mail := decode[api.CreatedChannel](t, a.send(admin, http.MethodPost, "/api/v1/alert-channels",
		map[string]any{"name": "secops", "kind": "email", "language": "fr", "recipients": []string{"secops@example.org", "secops@example.org", "dsi@example.org"}}))
	if mail.Secret != nil || len(mail.Recipients) != 2 {
		t.Errorf("mail channel = %+v", mail)
	}
	hook := decode[api.CreatedChannel](t, a.send(admin, http.MethodPost, "/api/v1/alert-channels",
		map[string]any{"name": "chat", "kind": "webhook", "language": "en", "url": "https://chat.example.org/hooks/abc"}))
	if hook.Secret == nil || len(*hook.Secret) < 40 {
		t.Fatalf("webhook channel = %+v", hook)
	}
	// The secret is shown once and kept sealed.
	if sealed := a.db.alerts.secrets[hook.Id]; len(sealed) == 0 || strings.Contains(string(sealed), *hook.Secret) {
		t.Error("the webhook secret is not sealed")
	}
	list := decode[api.ChannelList](t, a.get(admin, "/api/v1/alert-channels"))
	if len(list.Channels) != 2 || list.MailConfigured || strings.Contains(a.get(admin, "/api/v1/alert-channels").Body.String(), *hook.Secret) {
		t.Errorf("channels = %+v", list)
	}

	if rec := a.send(admin, http.MethodPost, "/api/v1/alert-rules", map[string]any{"name": "r", "channelId": mail.Id, "level": "urgent", "events": []string{"vulnerability"}}); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown level: %d", rec.Code)
	}
	if rec := a.send(admin, http.MethodPost, "/api/v1/alert-rules", map[string]any{"name": "r", "channelId": mail.Id, "level": "high", "events": []string{}}); rec.Code != http.StatusBadRequest {
		t.Errorf("no event: %d", rec.Code)
	}
	rule := decode[api.AlertRule](t, a.send(admin, http.MethodPost, "/api/v1/alert-rules",
		map[string]any{"name": "Production", "channelId": mail.Id, "level": "high", "events": []string{"vulnerability", "digest", "vulnerability"}}))
	if len(rule.Events) != 2 || rule.Channel.Name != "secops" || rule.Digest != (api.DigestSchedule{Day: 1, Start: 480, TimeZone: "UTC"}) {
		t.Errorf("rule = %+v", rule)
	}
	for _, digest := range []map[string]any{{"day": 0, "start": 480, "timeZone": "UTC"}, {"day": 2, "start": 1440, "timeZone": "UTC"}, {"day": 2, "start": 60, "timeZone": "Mars/Olympus"}} {
		rec := a.send(admin, http.MethodPost, "/api/v1/alert-rules", map[string]any{"name": "Weekly", "channelId": mail.Id, "level": "high", "events": []string{"digest"}, "digest": digest})
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_digest") {
			t.Errorf("digest %v: %d %s", digest, rec.Code, rec.Body.String())
		}
	}
	friday := decode[api.AlertRule](t, a.send(admin, http.MethodPost, "/api/v1/alert-rules",
		map[string]any{"name": "Friday", "channelId": mail.Id, "level": "critical", "events": []string{"digest"}, "digest": map[string]any{"day": 5, "start": 17*60 + 30, "timeZone": "Europe/Paris"}}))
	if friday.Digest != (api.DigestSchedule{Day: 5, Start: 1050, TimeZone: "Europe/Paris"}) {
		t.Errorf("friday digest = %+v", friday.Digest)
	}
	if rec := a.send(admin, http.MethodDelete, "/api/v1/alert-rules/"+friday.Id.String(), nil); rec.Code != http.StatusNoContent {
		t.Errorf("delete: %d", rec.Code)
	}
	if rules := decode[[]api.AlertRule](t, a.get(viewer, "/api/v1/alert-rules")); len(rules) != 1 {
		t.Errorf("rules seen by a viewer = %+v", rules)
	}
	if rec := a.send(admin, http.MethodDelete, "/api/v1/alert-channels/"+mail.Id.String(), nil); rec.Code != http.StatusConflict {
		t.Errorf("a channel in use was removed: %d", rec.Code)
	}
	if rec := a.send(admin, http.MethodPost, "/api/v1/alert-channels/"+mail.Id.String()+"/test", nil); rec.Code != http.StatusAccepted {
		t.Errorf("test message: %d", rec.Code)
	}
	if sent := decode[[]api.Notification](t, a.get(viewer, "/api/v1/notifications")); len(sent) != 1 || sent[0].Event != "test" {
		t.Errorf("notifications = %+v", sent)
	}
	for _, action := range []string{"channel.create", "alertrule.create", "channel.test"} {
		if len(a.db.events(action)) == 0 {
			t.Errorf("%s must be audited", action)
		}
	}
}

func TestWebhookPrivateNetworksSetting(t *testing.T) {
	a := newApp(t, secureURL)
	admin, operator := a.login("alice"), a.login("oscar")
	internal := map[string]any{"name": "mattermost", "kind": "webhook", "language": "fr", "url": "https://10.20.0.5/hooks/drydock"}

	if s := decode[api.Settings](t, a.get(admin, "/api/v1/settings")); s.WebhookPrivateNetworks || s.UpdatedBy != nil {
		t.Errorf("default settings = %+v", s)
	}
	if rec := a.send(admin, http.MethodPost, "/api/v1/alert-channels", internal); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_webhook") {
		t.Errorf("a private webhook was accepted by default: %d %s", rec.Code, rec.Body.String())
	}
	if rec := a.get(operator, "/api/v1/settings"); rec.Code != http.StatusForbidden {
		t.Errorf("an operator read the settings: %d", rec.Code)
	}
	if rec := a.send(operator, http.MethodPut, "/api/v1/settings", map[string]any{"webhookPrivateNetworks": true}); rec.Code != http.StatusForbidden {
		t.Errorf("an operator changed the settings: %d", rec.Code)
	}
	s := decode[api.Settings](t, a.send(admin, http.MethodPut, "/api/v1/settings", map[string]any{"webhookPrivateNetworks": true}))
	if !s.WebhookPrivateNetworks || s.UpdatedBy == nil {
		t.Errorf("settings = %+v", s)
	}
	if events := a.db.events("settings.update"); len(events) != 1 || events[0].Detail["webhook_private_networks"] != "true" {
		t.Errorf("events = %+v", events)
	}
	if rec := a.send(admin, http.MethodPost, "/api/v1/alert-channels", internal); rec.Code != http.StatusCreated {
		t.Errorf("a private webhook was refused once allowed: %d %s", rec.Code, rec.Body.String())
	}
	internal["name"], internal["url"] = "metadata", "https://169.254.169.254/latest"
	if rec := a.send(admin, http.MethodPost, "/api/v1/alert-channels", internal); rec.Code != http.StatusBadRequest {
		t.Errorf("a link-local webhook was accepted: %d", rec.Code)
	}
}
