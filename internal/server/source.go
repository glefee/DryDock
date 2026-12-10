package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"drydock/internal/api"
	"drydock/internal/naming"
	"drydock/internal/source"
	"drydock/internal/store"
)

const (
	maxSyncInterval = 7 * 24 * 60
	maxArchiveAfter = 3650
)

func sourceView(s store.Source) (api.Source, error) {
	var cfg source.Config
	if err := json.Unmarshal(s.Config, &cfg); err != nil {
		return api.Source{}, err
	}
	summary := api.SyncSummary{
		Created: s.Summary.Created, Updated: s.Summary.Updated, Unchanged: s.Summary.Unchanged, Missing: s.Summary.Missing,
		Archived: s.Summary.Archived, Restored: s.Summary.Restored, Excluded: s.Summary.Excluded,
		Conflicts: make([]api.SyncConflict, 0, len(s.Summary.Conflicts)), Rejected: make([]api.SyncRejection, 0, len(s.Summary.Rejected)),
	}
	for _, c := range s.Summary.Conflicts {
		summary.Conflicts = append(summary.Conflicts, api.SyncConflict{Name: c.Name, Address: c.Address, Reason: api.SyncConflictReason(c.Reason), MachineId: c.MachineID})
	}
	for _, r := range s.Summary.Rejected {
		summary.Rejected = append(summary.Rejected, api.SyncRejection{Name: r.Name, Reason: api.SyncRejectionReason(r.Reason)})
	}
	return api.Source{
		Id: s.ID, Name: s.Name, Kind: api.SourceKind(s.Kind), Url: cfg.URL, Account: cfg.Account, Filter: cfg.Filter, Devices: cfg.Devices,
		HasSecret: s.HasSecret, HasCaCertificate: cfg.CACertificate != "", UploadedHosts: len(cfg.Hosts),
		IdentityId: s.IdentityID, Username: s.Username, Port: s.Port, IntervalMinutes: s.IntervalMinutes, ArchiveAfterDays: s.ArchiveAfterDays,
		LastSyncAt: s.LastSyncAt, LastStatus: api.SourceLastStatus(s.LastStatus), LastError: s.LastError,
		Summary: summary, Machines: s.Machines, CreatedAt: s.CreatedAt,
	}, nil
}

func text(p *string) string {
	if p == nil {
		return ""
	}
	return strings.TrimSpace(*p)
}

// sourceInput validates what an administrator sets on a source. existing is
// nil for a new source.
func (h *handlers) sourceInput(id uuid.UUID, body *api.SourceRequest, existing *store.Source) (store.SourceInput, error) {
	invalid := func(code, message string) (store.SourceInput, error) {
		return store.SourceInput{}, fail(http.StatusBadRequest, code, message)
	}
	if body == nil {
		return invalid("bad_request", "a request body is required")
	}
	in := store.SourceInput{
		ID: id, Name: strings.TrimSpace(body.Name), Kind: string(body.Kind), IdentityID: body.IdentityId,
		Username: strings.TrimSpace(body.Username), Port: 22, ArchiveAfterDays: 30,
	}
	if body.Port != nil {
		in.Port = *body.Port
	}
	if body.IntervalMinutes != nil {
		in.IntervalMinutes = *body.IntervalMinutes
	}
	if body.ArchiveAfterDays != nil {
		in.ArchiveAfterDays = *body.ArchiveAfterDays
	}
	switch {
	case !naming.Name(in.Name):
		return invalid("invalid_name", "the name is not valid")
	case !naming.Username(in.Username):
		return invalid("invalid_username", "the account must be a dedicated one, never root")
	case !naming.Port(in.Port):
		return invalid("invalid_address", "the port must be between 1 and 65535")
	case in.IntervalMinutes < 0 || in.IntervalMinutes > maxSyncInterval || in.ArchiveAfterDays < 0 || in.ArchiveAfterDays > maxArchiveAfter:
		return invalid("invalid_schedule", "the interval or the delay is out of range")
	}

	var previous source.Config
	hasSecret := false
	if existing != nil {
		if err := json.Unmarshal(existing.Config, &previous); err != nil {
			return store.SourceInput{}, err
		}
		hasSecret = existing.HasSecret
	}
	cfg := source.Config{URL: text(body.Url), Account: text(body.Account), Filter: text(body.Filter), CACertificate: previous.CACertificate}
	if body.Devices != nil {
		cfg.Devices = *body.Devices
	}
	if body.CaCertificate != nil {
		cfg.CACertificate = strings.TrimSpace(*body.CaCertificate)
	}
	if in.Kind == source.KindAnsible && cfg.URL == "" {
		cfg.Hosts = previous.Hosts
		if inventory := text(body.Inventory); inventory != "" {
			hosts, err := source.ParseAnsible([]byte(inventory))
			if err != nil {
				return invalid("invalid_inventory", "the inventory cannot be read")
			}
			cfg.Hosts = hosts
		}
	}

	if secret := text(body.Secret); secret != "" {
		in.Secret = h.secrets.Seal([]byte(secret), sourceContext(id))
		hasSecret = true
	} else if hasSecret && cfg.URL != previous.URL {
		// A stored secret is never sent to an address it was not entered for.
		return invalid("secret_required", "the secret must be entered again when the address changes")
	}
	if err := cfg.Validate(in.Kind, hasSecret); err != nil {
		return invalid("invalid_config", "the settings of the source are not valid")
	}
	var err error
	if in.Config, err = json.Marshal(cfg); err != nil {
		return store.SourceInput{}, err
	}
	return in, nil
}

func (h *handlers) ListSources(ctx context.Context, _ api.ListSourcesRequestObject) (api.ListSourcesResponseObject, error) {
	sources, err := h.db.ListSources(ctx)
	if err != nil {
		return nil, err
	}
	views := make(api.ListSources200JSONResponse, 0, len(sources))
	for _, s := range sources {
		view, err := sourceView(s)
		if err != nil {
			return nil, err
		}
		views = append(views, view)
	}
	return views, nil
}

func (h *handlers) CreateSource(ctx context.Context, request api.CreateSourceRequestObject) (api.CreateSourceResponseObject, error) {
	in, err := h.sourceInput(uuid.New(), request.Body, nil)
	if err != nil {
		return nil, err
	}
	event := h.event(ctx, "source.create", in.Name)
	event.Detail = map[string]string{"source": in.ID.String(), "kind": in.Kind}
	created, err := h.db.CreateSource(ctx, in, event)
	if err != nil {
		return nil, storeFailure(err)
	}
	view, err := sourceView(created)
	if err != nil {
		return nil, err
	}
	return api.CreateSource201JSONResponse(view), nil
}

func (h *handlers) GetSource(ctx context.Context, request api.GetSourceRequestObject) (api.GetSourceResponseObject, error) {
	s, err := h.db.Source(ctx, request.SourceId)
	if err != nil {
		return nil, storeFailure(err)
	}
	view, err := sourceView(s)
	if err != nil {
		return nil, err
	}
	return api.GetSource200JSONResponse(view), nil
}

func (h *handlers) UpdateSource(ctx context.Context, request api.UpdateSourceRequestObject) (api.UpdateSourceResponseObject, error) {
	existing, err := h.db.Source(ctx, request.SourceId)
	if err != nil {
		return nil, storeFailure(err)
	}
	if request.Body != nil && string(request.Body.Kind) != existing.Kind {
		return nil, fail(http.StatusBadRequest, "invalid_config", "the kind of a source cannot change")
	}
	in, err := h.sourceInput(existing.ID, request.Body, &existing)
	if err != nil {
		return nil, err
	}
	event := h.event(ctx, "source.update", in.Name)
	event.Detail = map[string]string{"source": in.ID.String(), "secret_changed": map[bool]string{true: "yes", false: "no"}[in.Secret != nil]}
	updated, err := h.db.UpdateSource(ctx, in, event)
	if err != nil {
		return nil, storeFailure(err)
	}
	view, err := sourceView(updated)
	if err != nil {
		return nil, err
	}
	return api.UpdateSource200JSONResponse(view), nil
}

func (h *handlers) DeleteSource(ctx context.Context, request api.DeleteSourceRequestObject) (api.DeleteSourceResponseObject, error) {
	if err := h.db.DeleteSource(ctx, request.SourceId, h.event(ctx, "source.delete", "")); err != nil {
		return nil, storeFailure(err)
	}
	return api.DeleteSource204Response{}, nil
}

func (h *handlers) SyncSource(ctx context.Context, request api.SyncSourceRequestObject) (api.SyncSourceResponseObject, error) {
	s, err := h.sources.Sync(ctx, request.SourceId, h.event(ctx, "source.sync", ""))
	if errors.Is(err, errSyncRunning) {
		return nil, fail(http.StatusConflict, "sync_running", "a synchronisation of this source is already running")
	}
	if err != nil {
		return nil, storeFailure(err)
	}
	view, err := sourceView(s)
	if err != nil {
		return nil, err
	}
	return api.SyncSource200JSONResponse(view), nil
}
