package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"drydock/internal/api"
	"drydock/internal/directory"
	"drydock/internal/secretbox"
	"drydock/internal/store"
)

// ldapStore is what reading the directory settings needs.
type ldapStore interface {
	LDAPDirectory(ctx context.Context) (store.LDAPDirectory, error)
}

// directoryConfig returns the directory set from the console, or nil.
func directoryConfig(ctx context.Context, db ldapStore, box *secretbox.Box) (*directory.Config, error) {
	d, err := db.LDAPDirectory(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if box == nil {
		return nil, errors.New("no key to open the directory password")
	}
	password, err := box.Open(d.BindPassword, settingContext())
	if err != nil {
		return nil, err
	}
	c := configOf(d.LDAPPayload, string(password))
	return &c, nil
}

func configOf(p store.LDAPPayload, password string) directory.Config {
	return directory.Config{
		URLs: p.URLs, CA: p.CA, BindDN: p.BindDN, BindPassword: password, UserBase: p.UserBase, UserAttr: p.UserAttr,
		UserFilter: p.UserFilter, GroupMode: p.GroupMode, GroupBase: p.GroupBase,
		AdminGroup: p.AdminGroup, OperatorGroup: p.OperatorGroup, ViewerGroup: p.ViewerGroup,
	}
}

// ldapRequest checks the settings of a request; password is nil when the
// stored one is kept.
func ldapRequest(r api.LDAPRequest) (store.LDAPPayload, *string, error) {
	p := store.LDAPPayload{
		BindDN: strings.TrimSpace(r.BindDN), UserBase: strings.TrimSpace(r.UserBase), UserAttr: strings.TrimSpace(r.UserAttr),
		UserFilter: text(r.UserFilter), GroupMode: string(r.GroupMode), GroupBase: text(r.GroupBase), CA: text(r.Ca),
		AdminGroup: text(r.AdminGroup), OperatorGroup: text(r.OperatorGroup), ViewerGroup: text(r.ViewerGroup),
	}
	for _, u := range r.Urls {
		if u = strings.TrimSpace(u); u != "" {
			p.URLs = append(p.URLs, u)
		}
	}
	if p.GroupMode == directory.GroupsMemberOf {
		p.GroupBase = ""
	}
	if p.CA != "" {
		p.CA += "\n"
	}
	// The stored password stands in for an absent one.
	if err := configOf(p, "checked later").Check(); err != nil {
		return p, nil, fail(http.StatusBadRequest, "invalid_ldap_settings", strings.TrimPrefix(err.Error(), directory.ErrConfig.Error()+": "))
	}
	if r.Password != nil && *r.Password == "" {
		return p, nil, fail(http.StatusBadRequest, "invalid_ldap_settings", "the service account needs a password")
	}
	return p, r.Password, nil
}

func (h *handlers) GetLDAP(ctx context.Context, _ api.GetLDAPRequestObject) (api.GetLDAPResponseObject, error) {
	changes, err := h.db.ListAuthChanges(ctx, authChangesShown)
	if err != nil {
		return nil, err
	}
	p := caller(ctx)
	out := api.GetLDAP200JSONResponse{Source: api.LDAPSettingsSourceNone, Changes: []api.AuthChange{}}
	for _, c := range changes {
		if c.Outcome == store.ChangePending && (c.Action == store.ChangeLDAPServer || c.Action == store.ChangeLDAPRemove) {
			out.Changes = append(out.Changes, authChangeView(c, p.UserID))
		}
	}
	d, err := h.db.LDAPDirectory(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	mode, set := api.LDAPSettingsGroupMode(d.GroupMode), len(d.BindPassword) > 0
	out.Source, out.Urls, out.Ca, out.BindDN, out.PasswordSet = api.LDAPSettingsSourceConsole, &d.URLs, &d.CA, &d.BindDN, &set
	out.UserBase, out.UserAttr, out.UserFilter, out.GroupMode, out.GroupBase = &d.UserBase, &d.UserAttr, &d.UserFilter, &mode, &d.GroupBase
	out.AdminGroup, out.OperatorGroup, out.ViewerGroup = &d.AdminGroup, &d.OperatorGroup, &d.ViewerGroup
	out.UpdatedBy, out.UpdatedAt = &d.UpdatedBy, &d.UpdatedAt
	return out, nil
}

// storedBindPassword returns the stored service password, sealed and opened.
func (h *handlers) storedBindPassword(ctx context.Context) ([]byte, string, error) {
	d, err := h.db.LDAPDirectory(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	if h.secrets == nil {
		return nil, "", errors.New("no key to open the directory password")
	}
	password, err := h.secrets.Open(d.BindPassword, settingContext())
	if err != nil {
		return nil, "", err
	}
	return d.BindPassword, string(password), nil
}

var ldapStages = []string{directory.StageReach, directory.StageTLS, directory.StageBind, directory.StageSearch, directory.StagePassword, directory.StageGroups}

func (h *handlers) TestLDAP(ctx context.Context, request api.TestLDAPRequestObject) (api.TestLDAPResponseObject, error) {
	p, password, err := ldapRequest(request.Body.Settings)
	if err != nil {
		return nil, err
	}
	stored, plain, err := h.storedBindPassword(ctx)
	if err != nil {
		return nil, err
	}
	if password != nil {
		stored, plain = nil, *password
	}
	if plain == "" {
		return nil, fail(http.StatusBadRequest, "invalid_ldap_settings", "the service account needs a password")
	}
	username := normaliseUsername(request.Body.Username)
	person, err := configOf(p, plain).Authenticate(username, request.Body.Password)

	caller := caller(ctx)
	event := h.event(ctx, "ldap.test", p.URLs[0])
	event.Detail = map[string]string{"username": username}
	out := api.TestLDAP200JSONResponse{Stages: []api.LDAPTestResultStages{}}
	var failed *directory.StageError
	switch {
	case err == nil:
		out.Ok = true
		h.ldapTests.record(h.ldapTests.key(caller.UserID, p, plain, stored), time.Now())
	case errors.As(err, &failed):
		stage := api.LDAPTestResultFailed(failed.Stage)
		out.Failed = &stage
		event.Outcome, event.Detail["stage"] = store.OutcomeFailure, failed.Stage
	default:
		return nil, err
	}
	if person.DN != "" {
		view := struct {
			Dn     string    `json:"dn"`
			Email  *string   `json:"email,omitempty"`
			Groups []string  `json:"groups"`
			Name   string    `json:"name"`
			Role   *api.Role `json:"role,omitempty"`
		}{Dn: person.DN, Name: person.Name, Groups: person.Groups}
		if view.Groups == nil {
			view.Groups = []string{}
		}
		if person.Email != "" {
			view.Email = &person.Email
		}
		if person.Role != "" {
			role := api.Role(person.Role)
			view.Role = &role
		}
		out.Person = &view
	}
	for _, s := range ldapStages {
		if out.Failed != nil && s == string(*out.Failed) {
			break
		}
		out.Stages = append(out.Stages, api.LDAPTestResultStages(s))
	}
	h.audit(ctx, event)
	return out, nil
}

func (h *handlers) SetLDAP(ctx context.Context, request api.SetLDAPRequestObject) (api.SetLDAPResponseObject, error) {
	p, password, err := ldapRequest(*request.Body)
	if err != nil {
		return nil, err
	}
	stored, plain, err := h.storedBindPassword(ctx)
	if err != nil {
		return nil, err
	}
	if password != nil {
		stored, plain = nil, *password
	}
	if !h.ldapTests.take(h.ldapTests.key(caller(ctx).UserID, p, plain, stored), time.Now()) {
		return nil, fail(http.StatusConflict, "ldap_test_required", "sign a person in with these settings first")
	}
	c := store.AuthChange{Action: store.ChangeLDAPServer, TargetLabel: p.URLs[0]}
	if password != nil {
		if h.secrets == nil {
			return nil, fail(http.StatusConflict, "no_secret_key", "Drydock has no key to seal the password")
		}
		c.Sealed = h.secrets.Seal([]byte(plain), settingContext())
	} else {
		p.KeepPassword = true
	}
	c.Payload.LDAP = &p
	out, pending, err := h.changeAuthentication(ctx, c)
	if err != nil {
		return nil, err
	}
	if pending {
		return api.SetLDAP202JSONResponse{AuthChangePendingJSONResponse: api.AuthChangePendingJSONResponse(out)}, nil
	}
	return api.SetLDAP200JSONResponse{AuthChangeAppliedJSONResponse: api.AuthChangeAppliedJSONResponse(out)}, nil
}

func (h *handlers) DeleteLDAP(ctx context.Context, _ api.DeleteLDAPRequestObject) (api.DeleteLDAPResponseObject, error) {
	d, err := h.db.LDAPDirectory(ctx)
	if err != nil {
		return nil, storeFailure(err)
	}
	out, pending, err := h.changeAuthentication(ctx, store.AuthChange{Action: store.ChangeLDAPRemove, TargetLabel: d.URLs[0]})
	if err != nil {
		return nil, err
	}
	if pending {
		return api.DeleteLDAP202JSONResponse{AuthChangePendingJSONResponse: api.AuthChangePendingJSONResponse(out)}, nil
	}
	return api.DeleteLDAP200JSONResponse{AuthChangeAppliedJSONResponse: api.AuthChangeAppliedJSONResponse(out)}, nil
}
