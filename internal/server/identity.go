package server

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"drydock/internal/api"
	"drydock/internal/auth"
	"drydock/internal/store"
)

// caller returns the principal set by the authorisation middleware.
func caller(ctx context.Context) auth.Principal {
	p, _ := principalFrom(ctx)
	return p
}

func (h *handlers) GetSession(ctx context.Context, _ api.GetSessionRequestObject) (api.GetSessionResponseObject, error) {
	p := caller(ctx)
	via := api.SessionViaSession
	if p.TokenID != nil {
		via = api.SessionViaToken
	}
	return api.GetSession200JSONResponse{UserId: p.UserID, Name: p.Name, Email: p.Email, Role: api.Role(p.Role), Via: via}, nil
}

func tokenView(t store.APIToken) api.Token {
	return api.Token{Id: t.ID, Name: t.Name, Role: api.Role(t.Role), CreatedAt: t.CreatedAt, ExpiresAt: t.ExpiresAt, LastUsedAt: t.LastUsedAt}
}

func (h *handlers) ListTokens(ctx context.Context, _ api.ListTokensRequestObject) (api.ListTokensResponseObject, error) {
	tokens, err := h.db.ListAPITokens(ctx, caller(ctx).UserID)
	if err != nil {
		return nil, err
	}
	views := make(api.ListTokens200JSONResponse, 0, len(tokens))
	for _, t := range tokens {
		views = append(views, tokenView(t))
	}
	return views, nil
}

// Limits of a token request.
const (
	maxTokenNameLength = 80
	maxTokenDays       = 365
)

func (h *handlers) CreateToken(ctx context.Context, request api.CreateTokenRequestObject) (api.CreateTokenResponseObject, error) {
	p := caller(ctx)
	invalid := func(message string) (api.CreateTokenResponseObject, error) {
		return api.CreateToken400JSONResponse{BadRequestJSONResponse: api.BadRequestJSONResponse{Code: "bad_request", Message: message}}, nil
	}
	if request.Body == nil {
		return invalid("a request body is required")
	}
	name := strings.TrimSpace(request.Body.Name)
	if name == "" || len(name) > maxTokenNameLength {
		return invalid("the name must have between 1 and 80 characters")
	}
	if request.Body.ExpiresInDays < 1 || request.Body.ExpiresInDays > maxTokenDays {
		return invalid("the lifetime must be between 1 and 365 days")
	}
	role, err := auth.ParseRole(string(request.Body.Role))
	if err != nil {
		return invalid("unknown role")
	}
	if !p.Role.Allows(role) {
		h.audit(ctx, store.AuditEvent{
			Actor: p.Label(), ActorID: &p.UserID, Action: "token.create", Target: name, Outcome: store.OutcomeDenied,
			Detail: map[string]string{"reason": "requested role " + string(role) + " exceeds " + string(p.Role)}, SourceIP: sourceIPFrom(ctx),
		})
		return api.CreateToken403JSONResponse{ForbiddenJSONResponse: api.ForbiddenJSONResponse{Code: "forbidden", Message: "a token cannot have a higher role than yours"}}, nil
	}

	expiresAt := time.Now().AddDate(0, 0, request.Body.ExpiresInDays)
	event := store.AuditEvent{Actor: p.Label(), ActorID: &p.UserID, Action: "token.create", Target: name, Outcome: store.OutcomeSuccess, SourceIP: sourceIPFrom(ctx)}
	token, secret, err := h.db.CreateAPIToken(ctx, p.UserID, name, role, expiresAt, event)
	if err != nil {
		return nil, err
	}
	view := tokenView(token)
	return api.CreateToken201JSONResponse{
		Id: view.Id, Name: view.Name, Role: view.Role, CreatedAt: view.CreatedAt, ExpiresAt: view.ExpiresAt, Secret: secret,
	}, nil
}

func (h *handlers) RevokeToken(ctx context.Context, request api.RevokeTokenRequestObject) (api.RevokeTokenResponseObject, error) {
	p := caller(ctx)
	event := store.AuditEvent{Actor: p.Label(), ActorID: &p.UserID, Action: "token.revoke", Outcome: store.OutcomeSuccess, SourceIP: sourceIPFrom(ctx)}
	err := h.db.RevokeAPIToken(ctx, p.UserID, request.TokenId, event)
	if errors.Is(err, store.ErrNotFound) {
		return api.RevokeToken404JSONResponse{NotFoundJSONResponse: api.NotFoundJSONResponse{Code: "not_found", Message: "no such token"}}, nil
	}
	if err != nil {
		return nil, err
	}
	return api.RevokeToken204Response{}, nil
}

func (h *handlers) ListUsers(ctx context.Context, _ api.ListUsersRequestObject) (api.ListUsersResponseObject, error) {
	users, err := h.db.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	views := make(api.ListUsers200JSONResponse, 0, len(users))
	for _, u := range users {
		views = append(views, api.User{
			Id: u.ID, Email: u.Email, Name: u.Name, LastLoginAt: u.LastLoginAt,
			Blocked: u.Blocked, Sessions: u.Sessions, Tokens: u.Tokens,
		})
	}
	return views, nil
}

func (h *handlers) RevokeUserAccess(ctx context.Context, request api.RevokeUserAccessRequestObject) (api.RevokeUserAccessResponseObject, error) {
	p := caller(ctx)
	block := request.Params.Block != nil && *request.Params.Block
	if block && request.UserId == p.UserID {
		return api.RevokeUserAccess400JSONResponse{BadRequestJSONResponse: api.BadRequestJSONResponse{Code: "cannot_block_self", Message: "you cannot block your own account"}}, nil
	}
	action := "user.revoke"
	if block {
		action = "user.block"
	}
	event := store.AuditEvent{Actor: p.Label(), ActorID: &p.UserID, Action: action, Outcome: store.OutcomeSuccess, SourceIP: sourceIPFrom(ctx)}
	err := h.db.RevokeUserAccess(ctx, request.UserId, block, event)
	if errors.Is(err, store.ErrNotFound) {
		return api.RevokeUserAccess404JSONResponse{NotFoundJSONResponse: api.NotFoundJSONResponse{Code: "not_found", Message: "no such user"}}, nil
	}
	if err != nil {
		return nil, err
	}
	return api.RevokeUserAccess204Response{}, nil
}

func (h *handlers) UnblockUser(ctx context.Context, request api.UnblockUserRequestObject) (api.UnblockUserResponseObject, error) {
	p := caller(ctx)
	event := store.AuditEvent{Actor: p.Label(), ActorID: &p.UserID, Action: "user.unblock", Outcome: store.OutcomeSuccess, SourceIP: sourceIPFrom(ctx)}
	err := h.db.UnblockUser(ctx, request.UserId, event)
	if errors.Is(err, store.ErrNotFound) {
		return api.UnblockUser404JSONResponse{NotFoundJSONResponse: api.NotFoundJSONResponse{Code: "not_found", Message: "no such user"}}, nil
	}
	if err != nil {
		return nil, err
	}
	return api.UnblockUser204Response{}, nil
}

// Bounds of an audit log page.
const (
	defaultAuditPage = 50
	maxAuditPage     = 200
)

func (h *handlers) ListAudit(ctx context.Context, request api.ListAuditRequestObject) (api.ListAuditResponseObject, error) {
	limit := defaultAuditPage
	if request.Params.Limit != nil {
		limit = *request.Params.Limit
	}
	var before int64
	if request.Params.Before != nil {
		before = *request.Params.Before
	}
	if limit < 1 || limit > maxAuditPage || before < 0 {
		return api.ListAudit400JSONResponse{BadRequestJSONResponse: api.BadRequestJSONResponse{Code: "bad_request", Message: "limit must be between 1 and 200, before must be positive"}}, nil
	}
	entries, err := h.db.ListAudit(ctx, before, limit)
	if err != nil {
		return nil, err
	}
	views := make(api.ListAudit200JSONResponse, 0, len(entries))
	for _, e := range entries {
		detail := e.Detail
		if detail == nil {
			detail = map[string]string{}
		}
		views = append(views, api.AuditEntry{
			Seq: e.Seq, OccurredAt: e.OccurredAt, Actor: e.Actor, Action: e.Action, Target: e.Target,
			Outcome: api.AuditEntryOutcome(e.Outcome), Detail: detail, SourceIp: e.SourceIP, Hash: hex.EncodeToString(e.Hash),
		})
	}
	return views, nil
}

func (h *handlers) VerifyAudit(ctx context.Context, _ api.VerifyAuditRequestObject) (api.VerifyAuditResponseObject, error) {
	result, err := h.db.VerifyAudit(ctx)
	if err != nil {
		return nil, err
	}
	p := caller(ctx)
	response := api.VerifyAudit200JSONResponse{Entries: result.Entries, Intact: result.BrokenAt == 0}
	outcome := store.OutcomeSuccess
	detail := map[string]string{"result": "intact"}
	if result.BrokenAt != 0 {
		response.BrokenAt = &result.BrokenAt
		outcome = store.OutcomeFailure
		detail = map[string]string{"result": "broken"}
	}
	h.audit(ctx, store.AuditEvent{Actor: p.Label(), ActorID: &p.UserID, Action: "audit.verify", Outcome: outcome, Detail: detail, SourceIP: sourceIPFrom(ctx)})
	return response, nil
}
