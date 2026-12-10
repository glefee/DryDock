package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"drydock/internal/api"
	"drydock/internal/naming"
	"drydock/internal/notify"
	"drydock/internal/store"
)

func channelView(c store.Channel) api.Channel {
	recipients := c.Recipients
	if recipients == nil {
		recipients = []string{}
	}
	return api.Channel{Id: c.ID, Name: c.Name, Kind: api.ChannelKind(c.Kind), Recipients: recipients, Url: c.URL, Language: api.ChannelLanguage(c.Language), CreatedBy: c.CreatedBy, CreatedAt: c.CreatedAt}
}

func (h *handlers) ListAlertChannels(ctx context.Context, _ api.ListAlertChannelsRequestObject) (api.ListAlertChannelsResponseObject, error) {
	list, err := h.db.ListChannels(ctx)
	if err != nil {
		return nil, err
	}
	out := api.ListAlertChannels200JSONResponse{MailConfigured: h.mailConfigured(ctx), Channels: make([]api.Channel, 0, len(list))}
	for _, c := range list {
		out.Channels = append(out.Channels, channelView(c))
	}
	return out, nil
}

func (h *handlers) CreateAlertChannel(ctx context.Context, request api.CreateAlertChannelRequestObject) (api.CreateAlertChannelResponseObject, error) {
	body := request.Body
	if body == nil {
		return nil, fail(http.StatusBadRequest, "bad_request", "a request body is required")
	}
	name := strings.TrimSpace(body.Name)
	if !naming.Group(name) || (body.Language != api.ChannelRequestLanguageFr && body.Language != api.ChannelRequestLanguageEn) {
		return nil, fail(http.StatusBadRequest, "invalid_name", "the name is not valid")
	}
	in := store.ChannelInput{ID: uuid.New(), Name: name, Kind: string(body.Kind), Language: string(body.Language), CreatedBy: caller(ctx).Label()}
	var secret string
	switch body.Kind {
	case api.ChannelRequestKindEmail:
		if body.Recipients == nil || len(*body.Recipients) == 0 || body.Url != nil && *body.Url != "" {
			return nil, fail(http.StatusBadRequest, "invalid_recipients", "a mail channel needs at least one address")
		}
		for _, r := range *body.Recipients {
			address, err := notify.Address(strings.TrimSpace(r))
			if err != nil {
				return nil, fail(http.StatusBadRequest, "invalid_recipients", "an address is not a mail address")
			}
			if !slices.Contains(in.Recipients, address) {
				in.Recipients = append(in.Recipients, address)
			}
		}
	case api.ChannelRequestKindWebhook:
		settings, err := h.db.Settings(ctx)
		if err != nil {
			return nil, err
		}
		if body.Url == nil || notify.CheckURL(*body.Url, settings.WebhookPrivateNetworks) != nil || body.Recipients != nil && len(*body.Recipients) > 0 {
			return nil, fail(http.StatusBadRequest, "invalid_webhook", "a webhook needs an https address, not a private one unless the settings allow it")
		}
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return nil, err
		}
		secret = base64.RawURLEncoding.EncodeToString(raw)
		in.URL, in.Secret = *body.Url, h.secrets.Seal([]byte(secret), channelContext(in.ID))
	default:
		return nil, fail(http.StatusBadRequest, "bad_request", "unknown kind of channel")
	}
	created, err := h.db.CreateChannel(ctx, in, h.event(ctx, "channel.create", name))
	if errors.Is(err, store.ErrConflict) {
		return nil, fail(http.StatusConflict, "conflict", "the name is already taken")
	}
	if err != nil {
		return nil, storeFailure(err)
	}
	view := channelView(created)
	out := api.CreateAlertChannel201JSONResponse{
		Id: view.Id, Name: view.Name, Kind: api.CreatedChannelKind(view.Kind), Recipients: view.Recipients, Url: view.Url,
		Language: api.CreatedChannelLanguage(view.Language), CreatedBy: view.CreatedBy, CreatedAt: view.CreatedAt,
	}
	if secret != "" {
		out.Secret = &secret
	}
	return out, nil
}

func (h *handlers) DeleteAlertChannel(ctx context.Context, request api.DeleteAlertChannelRequestObject) (api.DeleteAlertChannelResponseObject, error) {
	if err := h.db.DeleteChannel(ctx, request.ChannelId, h.event(ctx, "channel.delete", "")); err != nil {
		return nil, storeFailure(err)
	}
	return api.DeleteAlertChannel204Response{}, nil
}

func (h *handlers) TestAlertChannel(ctx context.Context, request api.TestAlertChannelRequestObject) (api.TestAlertChannelResponseObject, error) {
	c, err := h.db.Channel(ctx, request.ChannelId)
	if err != nil {
		return nil, storeFailure(err)
	}
	text := messages[c.Language]
	in := store.NotificationInput{ChannelID: c.ID, Event: "test", Subject: text.testSubject, Body: text.testBody + text.footer, Payload: []byte(`{"event":"test"}`)}
	if err := h.db.QueueNotification(ctx, in); err != nil {
		return nil, err
	}
	h.audit(ctx, h.event(ctx, "channel.test", c.Name))
	h.alerter.Trigger()
	return api.TestAlertChannel202Response{}, nil
}

func ruleView(r store.Rule) api.AlertRule {
	view := api.AlertRule{
		Id: r.ID, Name: r.Name, Level: api.AlertRuleLevel(r.Level), DigestAt: r.DigestAt, CreatedBy: r.CreatedBy, CreatedAt: r.CreatedAt,
		Digest: api.DigestSchedule{Day: r.DigestDay, Start: r.DigestStart, TimeZone: r.DigestZone},
	}
	view.Channel.Id, view.Channel.Name = r.ChannelID, r.ChannelName
	if r.GroupID != nil && r.GroupName != nil {
		view.Group = &api.GroupRef{Id: *r.GroupID, Name: *r.GroupName}
	}
	for _, e := range r.Events {
		view.Events = append(view.Events, api.AlertRuleEvents(e))
	}
	return view
}

func (h *handlers) ListAlertRules(ctx context.Context, _ api.ListAlertRulesRequestObject) (api.ListAlertRulesResponseObject, error) {
	list, err := h.db.ListRules(ctx)
	if err != nil {
		return nil, err
	}
	out := make(api.ListAlertRules200JSONResponse, 0, len(list))
	for _, r := range list {
		out = append(out, ruleView(r))
	}
	return out, nil
}

func (h *handlers) CreateAlertRule(ctx context.Context, request api.CreateAlertRuleRequestObject) (api.CreateAlertRuleResponseObject, error) {
	body := request.Body
	if body == nil {
		return nil, fail(http.StatusBadRequest, "bad_request", "a request body is required")
	}
	name := strings.TrimSpace(body.Name)
	if !naming.Group(name) {
		return nil, fail(http.StatusBadRequest, "invalid_name", "the name is not valid")
	}
	if !body.Level.Valid() || len(body.Events) == 0 {
		return nil, fail(http.StatusBadRequest, "bad_request", "a level and at least one event are required")
	}
	in := store.RuleInput{Name: name, ChannelID: body.ChannelId, GroupID: body.GroupId, Level: string(body.Level), CreatedBy: caller(ctx).Label(), DigestDay: 1, DigestStart: 8 * 60, DigestZone: "UTC"}
	if d := body.Digest; d != nil {
		if d.Day < 1 || d.Day > 7 || d.Start < 0 || d.Start > 1439 || !zoneName(d.TimeZone) {
			return nil, fail(http.StatusBadRequest, "invalid_digest", "the digest needs a day from 1 to 7, a time and a known time zone")
		}
		in.DigestDay, in.DigestStart, in.DigestZone = d.Day, d.Start, d.TimeZone
	}
	for _, e := range body.Events {
		if !e.Valid() {
			return nil, fail(http.StatusBadRequest, "bad_request", "unknown event")
		}
		if !slices.Contains(in.Events, string(e)) {
			in.Events = append(in.Events, string(e))
		}
	}
	created, err := h.db.CreateRule(ctx, in, h.event(ctx, "alertrule.create", name))
	switch {
	case errors.Is(err, store.ErrInvalidReference):
		return nil, fail(http.StatusBadRequest, "invalid_reference", "the channel or the group does not exist")
	case err != nil:
		return nil, storeFailure(err)
	}
	h.alerter.Trigger()
	return api.CreateAlertRule201JSONResponse(ruleView(created)), nil
}

func (h *handlers) DeleteAlertRule(ctx context.Context, request api.DeleteAlertRuleRequestObject) (api.DeleteAlertRuleResponseObject, error) {
	if err := h.db.DeleteRule(ctx, request.RuleId, h.event(ctx, "alertrule.delete", "")); err != nil {
		return nil, storeFailure(err)
	}
	return api.DeleteAlertRule204Response{}, nil
}

func (h *handlers) ListNotifications(ctx context.Context, _ api.ListNotificationsRequestObject) (api.ListNotificationsResponseObject, error) {
	list, err := h.db.ListNotifications(ctx, 200)
	if err != nil {
		return nil, err
	}
	out := make(api.ListNotifications200JSONResponse, 0, len(list))
	for _, n := range list {
		out = append(out, api.Notification{
			Id: n.ID, Channel: n.ChannelName, Rule: n.RuleName, Event: n.Event, Subject: n.Subject, Status: api.NotificationStatus(n.Status),
			Attempts: n.Attempts, Error: n.Error, CreatedAt: n.CreatedAt, SentAt: n.SentAt,
		})
	}
	return out, nil
}

// zoneName accepts an IANA time zone name.
func zoneName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	_, err := time.LoadLocation(name)
	return err == nil
}
