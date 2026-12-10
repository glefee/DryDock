package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"drydock/internal/api"
	"drydock/internal/auth"
	"drydock/internal/store"
)

// authChangesShown is how many changes the authentication page lists.
const authChangesShown = 30

func localUserView(a store.LocalAccount, now time.Time) api.LocalUser {
	state := api.LocalUserStateActive
	switch {
	case a.Blocked:
		state = api.LocalUserStateBlocked
	case !a.Enrolled:
		state = api.LocalUserStateInvited
	case a.Locked(now):
		state = api.LocalUserStateLocked
	}
	v := api.LocalUser{
		Id: a.ID, Username: a.Username, Name: a.Name, Email: a.Email, Role: api.Role(a.Role), State: state,
		FailedLogins: a.FailedLogins, LockedUntil: a.LockedUntil, LinkExpiresAt: a.LinkExpiresAt,
		LastLoginAt: a.LastLoginAt, Blocked: a.Blocked, Directory: a.Directory, Keys: a.Keys,
	}
	if a.Directory && a.NoRole {
		v.NoRole = &a.NoRole
	}
	return v
}

func authChangeView(c store.AuthChange, caller uuid.UUID) api.AuthChange {
	v := api.AuthChange{
		Id: c.ID, Action: api.AuthChangeAction(c.Action), Target: c.TargetLabel, TargetId: c.TargetID, Enabled: c.Payload.Enabled,
		Proposer: c.Proposer, ProposedAt: c.ProposedAt, ExpiresAt: c.ExpiresAt, DecidedAt: c.DecidedAt,
		Outcome: api.AuthChangeOutcome(c.Outcome), Mine: c.ProposedBy == caller,
	}
	if c.Action == store.ChangeCreateUser {
		v.Target = c.Payload.Username
		v.Name = &c.Payload.Name
	}
	if p := c.Payload.Sessions; p != nil {
		v.Sessions = &api.SessionPolicy{LifetimeHours: int(p.Lifetime / time.Hour), IdleMinutes: int(p.Idle / time.Minute)}
	}
	if l := c.Payload.LDAP; l != nil {
		v.Ldap = &api.AuthChangeLDAP{
			Urls: l.URLs, BindDN: l.BindDN, UserBase: l.UserBase, UserAttr: l.UserAttr, UserFilter: &l.UserFilter,
			GroupMode: api.AuthChangeLDAPGroupMode(l.GroupMode), GroupBase: &l.GroupBase, AdminGroup: &l.AdminGroup,
			OperatorGroup: &l.OperatorGroup, ViewerGroup: &l.ViewerGroup, CaSet: l.CA != "", PasswordChanged: !l.KeepPassword,
		}
	}
	if m := c.Payload.Mail; m != nil {
		v.Mail = &api.AuthChangeMail{
			Host: m.Host, Port: m.Port, Security: api.AuthChangeMailSecurity(m.Security), Username: m.Username,
			Sender: m.Sender, Notify: m.Notify, CaSet: m.CA != "", PasswordChanged: !m.KeepPassword,
		}
	}
	if c.Payload.Role != "" {
		role := api.Role(c.Payload.Role)
		v.Role = &role
	}
	if c.Decider != "" {
		v.Decider = &c.Decider
	}
	return v
}

func (h *handlers) GetAuthentication(ctx context.Context, _ api.GetAuthenticationRequestObject) (api.GetAuthenticationResponseObject, error) {
	enabled, err := h.db.LocalAccountsEnabled(ctx)
	if err != nil {
		return nil, err
	}
	admins, err := h.db.ActiveAdministrators(ctx)
	if err != nil {
		return nil, err
	}
	accounts, err := h.db.ListLocalAccounts(ctx)
	if err != nil {
		return nil, err
	}
	changes, err := h.db.ListAuthChanges(ctx, authChangesShown)
	if err != nil {
		return nil, err
	}
	policy, err := h.db.SessionPolicy(ctx)
	if err != nil {
		return nil, err
	}
	p, now := caller(ctx), time.Now()
	out := api.GetAuthentication200JSONResponse{
		Sessions:       api.SessionPolicy{LifetimeHours: int(policy.Lifetime / time.Hour), IdleMinutes: int(policy.Idle / time.Minute)},
		Administrators: admins, FourEyes: admins >= 2,
		Users: make([]api.LocalUser, 0, len(accounts)), Changes: make([]api.AuthChange, 0, len(changes)),
	}
	out.Oidc.Configured = h.oidc
	out.Local.Enabled = enabled
	if d, err := h.db.LDAPDirectory(ctx); err == nil {
		out.Ldap.Configured, out.Ldap.Urls = true, &d.URLs
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	for _, a := range accounts {
		out.Users = append(out.Users, localUserView(a, now))
	}
	for _, c := range changes {
		out.Changes = append(out.Changes, authChangeView(c, p.UserID))
	}
	return out, nil
}

// authChangeFailure maps the refusals of an authentication change.
func authChangeFailure(err error) error {
	switch {
	case errors.Is(err, store.ErrLastAdmin):
		return fail(http.StatusConflict, "last_administrator", "the change would leave no administrator able to sign in")
	case errors.Is(err, store.ErrOwnChange):
		return fail(http.StatusConflict, "own_change", "a change is approved by another administrator than its author")
	case errors.Is(err, store.ErrExpired):
		return fail(http.StatusConflict, "change_decided", "the change is already decided or has expired")
	case errors.Is(err, store.ErrConflict):
		return fail(http.StatusConflict, "conflict", "the user name is already taken")
	}
	return storeFailure(err)
}

// changeAuthentication applies a change at once when the caller is the only
// administrator, and records it for another administrator otherwise. Either
// way it takes a person who has just proved who they are.
func (h *handlers) changeAuthentication(ctx context.Context, c store.AuthChange) (api.AuthChangeResult, bool, error) {
	p := caller(ctx)
	event := h.event(ctx, "authentication.change", c.TargetLabel)
	if p.TokenID != nil || p.AuthenticatedAt == nil || !auth.Recent(*p.AuthenticatedAt, time.Now()) {
		event.Outcome, event.Detail = store.OutcomeDenied, map[string]string{"reason": "no recent authentication", "action": c.Action}
		h.audit(ctx, event)
		return api.AuthChangeResult{}, false, fail(http.StatusForbidden, "recent_login_required", "changing the authentication takes a session authenticated in the last 15 minutes")
	}
	c.ProposedBy, c.Proposer = p.UserID, p.Label()

	admins, err := h.db.ActiveAdministrators(ctx)
	if err != nil {
		return api.AuthChangeResult{}, false, err
	}
	before := h.noticeAddresses(ctx)
	if admins >= 2 {
		proposed, err := h.db.ProposeAuthChange(ctx, c, event)
		if err != nil {
			return api.AuthChangeResult{}, false, authChangeFailure(err)
		}
		h.securityNotice(ctx, before, proposed)
		return api.AuthChangeResult{Change: authChangeView(proposed, p.UserID)}, true, nil
	}
	applied, result, err := h.db.ApplyAuthChange(ctx, c, event)
	if err != nil {
		return api.AuthChangeResult{}, false, authChangeFailure(err)
	}
	h.securityNotice(ctx, before, applied)
	return h.authChangeResult(applied, result, p.UserID), false, nil
}

func (h *handlers) authChangeResult(c store.AuthChange, result store.AuthChangeResult, caller uuid.UUID) api.AuthChangeResult {
	out := api.AuthChangeResult{Change: authChangeView(c, caller)}
	if result.Link != "" {
		link := h.publicURL + "/enroll#" + result.Link
		out.Link = &link
	}
	return out
}

func (h *handlers) SetLocalAccounts(ctx context.Context, request api.SetLocalAccountsRequestObject) (api.SetLocalAccountsResponseObject, error) {
	enabled := request.Body.Enabled
	_, ldapOn, err := h.db.SignInMethods(ctx)
	if err != nil {
		return nil, err
	}
	if !enabled && !h.oidc && !ldapOn {
		return nil, fail(http.StatusConflict, "last_administrator", "without an identity provider, local accounts are the only way to sign in")
	}
	out, pending, err := h.changeAuthentication(ctx, store.AuthChange{Action: store.ChangeLocalAccounts, Payload: store.AuthChangePayload{Enabled: &enabled}})
	if err != nil {
		return nil, err
	}
	if pending {
		return api.SetLocalAccounts202JSONResponse{AuthChangePendingJSONResponse: api.AuthChangePendingJSONResponse(out)}, nil
	}
	return api.SetLocalAccounts200JSONResponse{AuthChangeAppliedJSONResponse: api.AuthChangeAppliedJSONResponse(out)}, nil
}

func (h *handlers) SetSessionPolicy(ctx context.Context, request api.SetSessionPolicyRequestObject) (api.SetSessionPolicyResponseObject, error) {
	p := store.SessionPolicy{Lifetime: time.Duration(request.Body.LifetimeHours) * time.Hour, Idle: time.Duration(request.Body.IdleMinutes) * time.Minute}
	if !p.Valid() {
		return nil, fail(http.StatusBadRequest, "bad_request", "a session lasts 1 to 12 hours, and closes after 5 to 120 idle minutes")
	}
	out, pending, err := h.changeAuthentication(ctx, store.AuthChange{Action: store.ChangeSessionPolicy, TargetLabel: fmt.Sprintf("%d h / %d min", request.Body.LifetimeHours, request.Body.IdleMinutes), Payload: store.AuthChangePayload{Sessions: &p}})
	if err != nil {
		return nil, err
	}
	if pending {
		return api.SetSessionPolicy202JSONResponse{AuthChangePendingJSONResponse: api.AuthChangePendingJSONResponse(out)}, nil
	}
	return api.SetSessionPolicy200JSONResponse{AuthChangeAppliedJSONResponse: api.AuthChangeAppliedJSONResponse(out)}, nil
}

func (h *handlers) CreateLocalUser(ctx context.Context, request api.CreateLocalUserRequestObject) (api.CreateLocalUserResponseObject, error) {
	body := request.Body
	username, name := normaliseUsername(body.Username), strings.TrimSpace(body.Name)
	email := ""
	if body.Email != nil {
		email = strings.TrimSpace(*body.Email)
	}
	role, err := auth.ParseRole(string(body.Role))
	fromDirectory := body.Directory != nil && *body.Directory
	valid := usernamePattern.MatchString(username)
	if fromDirectory {
		valid = directoryUsernamePattern.MatchString(username)
	}
	if !valid || name == "" || len(name) > 200 || len(email) > 320 || err != nil {
		return nil, fail(http.StatusBadRequest, "bad_request", "the user name, the name or the role is invalid")
	}
	out, pending, err := h.changeAuthentication(ctx, store.AuthChange{
		Action: store.ChangeCreateUser, TargetLabel: username,
		Payload: store.AuthChangePayload{Username: username, Name: name, Email: email, Role: role, Directory: fromDirectory},
	})
	if err != nil {
		return nil, err
	}
	if pending {
		return api.CreateLocalUser202JSONResponse{AuthChangePendingJSONResponse: api.AuthChangePendingJSONResponse(out)}, nil
	}
	return api.CreateLocalUser200JSONResponse{AuthChangeAppliedJSONResponse: api.AuthChangeAppliedJSONResponse(out)}, nil
}

// localTarget returns the user name of a local account, or a 404.
func (h *handlers) localTarget(ctx context.Context, id uuid.UUID) (string, error) {
	accounts, err := h.db.ListLocalAccounts(ctx)
	if err != nil {
		return "", err
	}
	for _, a := range accounts {
		if a.ID == id {
			return a.Username, nil
		}
	}
	return "", fail(http.StatusNotFound, "not_found", "no such local account")
}

func (h *handlers) targetChange(ctx context.Context, action string, id uuid.UUID, payload store.AuthChangePayload) (api.AuthChangeResult, bool, error) {
	username, err := h.localTarget(ctx, id)
	if err != nil {
		return api.AuthChangeResult{}, false, err
	}
	return h.changeAuthentication(ctx, store.AuthChange{Action: action, TargetID: &id, TargetLabel: username, Payload: payload})
}

func (h *handlers) DeleteLocalUser(ctx context.Context, request api.DeleteLocalUserRequestObject) (api.DeleteLocalUserResponseObject, error) {
	out, pending, err := h.targetChange(ctx, store.ChangeDeleteUser, request.UserId, store.AuthChangePayload{})
	if err != nil {
		return nil, err
	}
	if pending {
		return api.DeleteLocalUser202JSONResponse{AuthChangePendingJSONResponse: api.AuthChangePendingJSONResponse(out)}, nil
	}
	return api.DeleteLocalUser200JSONResponse{AuthChangeAppliedJSONResponse: api.AuthChangeAppliedJSONResponse(out)}, nil
}

func (h *handlers) SetLocalUserRole(ctx context.Context, request api.SetLocalUserRoleRequestObject) (api.SetLocalUserRoleResponseObject, error) {
	role, err := auth.ParseRole(string(request.Body.Role))
	if err != nil {
		return nil, fail(http.StatusBadRequest, "bad_request", "the role is invalid")
	}
	out, pending, err := h.targetChange(ctx, store.ChangeUserRole, request.UserId, store.AuthChangePayload{Role: role})
	if err != nil {
		return nil, err
	}
	if pending {
		return api.SetLocalUserRole202JSONResponse{AuthChangePendingJSONResponse: api.AuthChangePendingJSONResponse(out)}, nil
	}
	return api.SetLocalUserRole200JSONResponse{AuthChangeAppliedJSONResponse: api.AuthChangeAppliedJSONResponse(out)}, nil
}

func (h *handlers) ResetLocalUser(ctx context.Context, request api.ResetLocalUserRequestObject) (api.ResetLocalUserResponseObject, error) {
	out, pending, err := h.targetChange(ctx, store.ChangeResetUser, request.UserId, store.AuthChangePayload{})
	if err != nil {
		return nil, err
	}
	if pending {
		return api.ResetLocalUser202JSONResponse{AuthChangePendingJSONResponse: api.AuthChangePendingJSONResponse(out)}, nil
	}
	return api.ResetLocalUser200JSONResponse{AuthChangeAppliedJSONResponse: api.AuthChangeAppliedJSONResponse(out)}, nil
}

func (h *handlers) UnlockLocalUser(ctx context.Context, request api.UnlockLocalUserRequestObject) (api.UnlockLocalUserResponseObject, error) {
	if err := h.db.UnlockLocalAccount(ctx, request.UserId, h.event(ctx, "account.unlock", "")); err != nil {
		return nil, storeFailure(err)
	}
	return api.UnlockLocalUser204Response{}, nil
}

func (h *handlers) decide(ctx context.Context, id uuid.UUID, approve bool) (api.AuthChangeResult, error) {
	p := caller(ctx)
	event := h.event(ctx, "authentication.reject", "")
	if approve {
		event.Action = "authentication.approve"
		if p.TokenID != nil || p.AuthenticatedAt == nil || !auth.Recent(*p.AuthenticatedAt, time.Now()) {
			event.Outcome, event.Detail = store.OutcomeDenied, map[string]string{"reason": "no recent authentication", "change": id.String()}
			h.audit(ctx, event)
			return api.AuthChangeResult{}, fail(http.StatusForbidden, "recent_login_required", "approving a change takes a session authenticated in the last 15 minutes")
		}
	}
	before := h.noticeAddresses(ctx)
	c, result, err := h.db.DecideAuthChange(ctx, id, approve, p.UserID, p.Label(), event)
	if err != nil {
		return api.AuthChangeResult{}, authChangeFailure(err)
	}
	h.securityNotice(ctx, before, c)
	return h.authChangeResult(c, result, p.UserID), nil
}

func (h *handlers) ApproveAuthChange(ctx context.Context, request api.ApproveAuthChangeRequestObject) (api.ApproveAuthChangeResponseObject, error) {
	out, err := h.decide(ctx, request.ChangeId, true)
	if err != nil {
		return nil, err
	}
	return api.ApproveAuthChange200JSONResponse{AuthChangeAppliedJSONResponse: api.AuthChangeAppliedJSONResponse(out)}, nil
}

func (h *handlers) RejectAuthChange(ctx context.Context, request api.RejectAuthChangeRequestObject) (api.RejectAuthChangeResponseObject, error) {
	out, err := h.decide(ctx, request.ChangeId, false)
	if err != nil {
		return nil, err
	}
	return api.RejectAuthChange200JSONResponse{AuthChangeAppliedJSONResponse: api.AuthChangeAppliedJSONResponse(out)}, nil
}
