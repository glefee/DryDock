package server

import (
	"context"
	"net/http"
	"strconv"

	"drydock/internal/api"
	"drydock/internal/store"
)

func settingsView(s store.Settings) api.Settings {
	return api.Settings{WebhookPrivateNetworks: s.WebhookPrivateNetworks, ComplianceTarget: s.ComplianceTarget, UpdatedBy: s.UpdatedBy, UpdatedAt: s.UpdatedAt}
}

func (h *handlers) GetSettings(ctx context.Context, _ api.GetSettingsRequestObject) (api.GetSettingsResponseObject, error) {
	s, err := h.db.Settings(ctx)
	if err != nil {
		return nil, err
	}
	return api.GetSettings200JSONResponse(settingsView(s)), nil
}

func (h *handlers) SetSettings(ctx context.Context, request api.SetSettingsRequestObject) (api.SetSettingsResponseObject, error) {
	if request.Body == nil {
		return nil, fail(http.StatusBadRequest, "bad_request", "a request body is required")
	}
	current, err := h.db.Settings(ctx)
	if err != nil {
		return nil, err
	}
	in := store.Settings{WebhookPrivateNetworks: request.Body.WebhookPrivateNetworks, ComplianceTarget: current.ComplianceTarget}
	if t := request.Body.ComplianceTarget; t != nil {
		if *t < 50 || *t > 100 {
			return nil, fail(http.StatusBadRequest, "bad_request", "the compliance target must be between 50 and 100")
		}
		in.ComplianceTarget = *t
	}
	event := h.event(ctx, "settings.update", "settings")
	event.Detail = map[string]string{
		"webhook_private_networks": strconv.FormatBool(in.WebhookPrivateNetworks),
		"compliance_target":        strconv.Itoa(in.ComplianceTarget),
	}
	s, err := h.db.SetSettings(ctx, in, caller(ctx).Label(), event)
	if err != nil {
		return nil, err
	}
	return api.SetSettings200JSONResponse(settingsView(s)), nil
}
