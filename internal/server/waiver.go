package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"drydock/internal/api"
	"drydock/internal/auth"
	"drydock/internal/scap"
	"drydock/internal/store"
)

const (
	minJustification = 10
	maxJustification = 2000
	// maxWaiverDuration forces a waiver to be looked at again every year.
	maxWaiverDuration = 366 * 24 * time.Hour
)

func waiverView(w store.Waiver) api.Waiver {
	return api.Waiver{
		Id: w.ID, BaselineId: w.BaselineID, BaselineName: w.BaselineName, RuleId: w.RuleID, RuleTitle: w.RuleTitle,
		MachineId: w.MachineID, GroupId: w.GroupID, Target: w.Target, Justification: w.Justification, ExpiresAt: w.ExpiresAt,
		RequestedBy: w.RequestedLabel, ApprovedBy: w.ApprovedLabel, ApprovedAt: w.ApprovedAt, RevokedBy: w.RevokedLabel, RevokedAt: w.RevokedAt,
		State: api.WaiverState(w.State), CreatedAt: w.CreatedAt,
	}
}

func (h *handlers) ListWaivers(ctx context.Context, request api.ListWaiversRequestObject) (api.ListWaiversResponseObject, error) {
	waivers, err := h.db.ListWaivers(ctx, request.Params.Machine)
	if err != nil {
		return nil, err
	}
	views := make(api.ListWaivers200JSONResponse, 0, len(waivers))
	for _, w := range waivers {
		views = append(views, waiverView(w))
	}
	return views, nil
}

func (h *handlers) CreateWaiver(ctx context.Context, request api.CreateWaiverRequestObject) (api.CreateWaiverResponseObject, error) {
	invalid := func(code, message string) (api.CreateWaiverResponseObject, error) {
		return nil, fail(http.StatusBadRequest, code, message)
	}
	body := request.Body
	if body == nil {
		return invalid("bad_request", "a request body is required")
	}
	justification := strings.TrimSpace(body.Justification)
	switch {
	case utf8.RuneCountInString(justification) < minJustification || len(justification) > maxJustification:
		return invalid("justification_required", "a justification of at least 10 characters is required")
	case !body.ExpiresAt.After(time.Now()) || body.ExpiresAt.After(time.Now().Add(maxWaiverDuration)):
		return invalid("invalid_expiry", "the expiry date must be in the future, one year away at most")
	case (body.MachineId == nil) == (body.GroupId == nil):
		return invalid("invalid_reference", "a waiver covers either a machine or a group")
	case !scap.ValidID(body.RuleId):
		return invalid("invalid_reference", "the rule does not exist")
	}
	p := caller(ctx)
	event := h.event(ctx, "waiver.request", body.RuleId)
	created, err := h.db.CreateWaiver(ctx, store.WaiverInput{
		BaselineID: body.BaselineId, RuleID: body.RuleId, MachineID: body.MachineId, GroupID: body.GroupId,
		Justification: justification, ExpiresAt: body.ExpiresAt, RequestedBy: p.UserID, RequestedLabel: p.Label(),
	}, event)
	if err != nil {
		return nil, storeFailure(err)
	}
	return api.CreateWaiver201JSONResponse(waiverView(created)), nil
}

func (h *handlers) ApproveWaiver(ctx context.Context, request api.ApproveWaiverRequestObject) (api.ApproveWaiverResponseObject, error) {
	p := caller(ctx)
	w, err := h.db.ApproveWaiver(ctx, request.WaiverId, p.UserID, p.Label(), h.event(ctx, "waiver.approve", ""))
	switch {
	case errors.Is(err, store.ErrSamePerson):
		return nil, fail(http.StatusConflict, "same_person", "a waiver is approved by someone else than its author")
	case errors.Is(err, store.ErrNotFound):
		if _, missing := h.db.Waiver(ctx, request.WaiverId); missing != nil {
			return nil, storeFailure(missing)
		}
		return nil, fail(http.StatusConflict, "waiver_not_pending", "the waiver is no longer pending")
	case err != nil:
		return nil, storeFailure(err)
	}
	return api.ApproveWaiver200JSONResponse(waiverView(w)), nil
}

func (h *handlers) RevokeWaiver(ctx context.Context, request api.RevokeWaiverRequestObject) (api.RevokeWaiverResponseObject, error) {
	p := caller(ctx)
	existing, err := h.db.Waiver(ctx, request.WaiverId)
	if err != nil {
		return nil, storeFailure(err)
	}
	if p.Role != auth.RoleAdmin && existing.RequestedBy != p.UserID {
		return nil, fail(http.StatusForbidden, "forbidden", "only an administrator or the author ends a waiver")
	}
	w, err := h.db.RevokeWaiver(ctx, request.WaiverId, p.Label(), h.event(ctx, "waiver.revoke", existing.RuleID))
	if errors.Is(err, store.ErrNotFound) {
		return nil, fail(http.StatusConflict, "waiver_ended", "the waiver has already ended")
	}
	if err != nil {
		return nil, storeFailure(err)
	}
	return api.RevokeWaiver200JSONResponse(waiverView(w)), nil
}
