package server

import (
	"context"
	"strings"
	"time"

	"github.com/google/uuid"

	"drydock/internal/store"
)

type fakeAlerts struct {
	channels      []store.Channel
	secrets       map[uuid.UUID][]byte
	rules         []store.Rule
	notifications []store.Notification
	settings      store.Settings
}

func (f *fakeDB) CreateChannel(_ context.Context, in store.ChannelInput, event store.AuditEvent) (store.Channel, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.alerts.channels {
		if strings.EqualFold(c.Name, in.Name) {
			return store.Channel{}, store.ErrConflict
		}
	}
	c := store.Channel{ID: in.ID, Name: in.Name, Kind: in.Kind, Recipients: in.Recipients, URL: in.URL, Language: in.Language, CreatedBy: in.CreatedBy, CreatedAt: time.Now()}
	f.alerts.channels = append(f.alerts.channels, c)
	if f.alerts.secrets == nil {
		f.alerts.secrets = map[uuid.UUID][]byte{}
	}
	f.alerts.secrets[c.ID] = in.Secret
	f.record(event)
	return c, nil
}

func (f *fakeDB) ListChannels(context.Context) ([]store.Channel, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]store.Channel(nil), f.alerts.channels...), nil
}

func (f *fakeDB) Channel(_ context.Context, id uuid.UUID) (store.Channel, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.alerts.channels {
		if c.ID == id {
			return c, nil
		}
	}
	return store.Channel{}, store.ErrNotFound
}

func (f *fakeDB) DeleteChannel(_ context.Context, id uuid.UUID, event store.AuditEvent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.alerts.rules {
		if r.ChannelID == id {
			return store.ErrInUse
		}
	}
	for i, c := range f.alerts.channels {
		if c.ID == id {
			f.alerts.channels = append(f.alerts.channels[:i], f.alerts.channels[i+1:]...)
			f.record(event)
			return nil
		}
	}
	return store.ErrNotFound
}

func (f *fakeDB) CreateRule(_ context.Context, in store.RuleInput, event store.AuditEvent) (store.Rule, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var channel *store.Channel
	for i := range f.alerts.channels {
		if f.alerts.channels[i].ID == in.ChannelID {
			channel = &f.alerts.channels[i]
		}
	}
	if channel == nil {
		return store.Rule{}, store.ErrInvalidReference
	}
	r := store.Rule{ID: uuid.New(), Name: in.Name, ChannelID: in.ChannelID, ChannelName: channel.Name, GroupID: in.GroupID, Level: in.Level, Events: in.Events, CreatedBy: in.CreatedBy, CreatedAt: time.Now(), DigestDay: in.DigestDay, DigestStart: in.DigestStart, DigestZone: in.DigestZone}
	f.alerts.rules = append(f.alerts.rules, r)
	f.record(event)
	return r, nil
}

func (f *fakeDB) ListRules(context.Context) ([]store.Rule, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]store.Rule(nil), f.alerts.rules...), nil
}

func (f *fakeDB) DeleteRule(_ context.Context, id uuid.UUID, event store.AuditEvent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, r := range f.alerts.rules {
		if r.ID == id {
			f.alerts.rules = append(f.alerts.rules[:i], f.alerts.rules[i+1:]...)
			f.record(event)
			return nil
		}
	}
	return store.ErrNotFound
}

func (f *fakeDB) QueueNotification(_ context.Context, in store.NotificationInput) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.alerts.notifications = append(f.alerts.notifications, store.Notification{
		ID: uuid.New(), ChannelID: in.ChannelID, Event: in.Event, Subject: in.Subject, Body: in.Body, Payload: in.Payload, Status: "queued", CreatedAt: time.Now(),
	})
	return nil
}

func (f *fakeDB) ListNotifications(context.Context, int) ([]store.Notification, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]store.Notification(nil), f.alerts.notifications...), nil
}

func (f *fakeDB) Settings(context.Context) (store.Settings, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.alerts.settings
	if s.ComplianceTarget == 0 {
		s.ComplianceTarget = store.DefaultComplianceTarget
	}
	return s, nil
}

func (f *fakeDB) SetSettings(_ context.Context, in store.Settings, by string, event store.AuditEvent) (store.Settings, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	in.UpdatedBy, in.UpdatedAt = &by, &now
	f.alerts.settings = in
	f.record(event)
	return in, nil
}
