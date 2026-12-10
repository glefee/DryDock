package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"

	"drydock/internal/api"
	"drydock/internal/auth"
	"drydock/internal/store"
)

// newRelyingParty returns the WebAuthn relying party of the public address,
// or nil when that address is an IP: browsers refuse one as relying party.
func newRelyingParty(publicURL *url.URL) (*webauthn.WebAuthn, error) {
	host := publicURL.Hostname()
	if host == "" || net.ParseIP(host) != nil {
		return nil, nil
	}
	return webauthn.New(&webauthn.Config{
		RPID:          host,
		RPDisplayName: "Drydock",
		RPOrigins:     []string{publicURL.Scheme + "://" + publicURL.Host},
	})
}

// keyUser presents a local or directory account to the WebAuthn library.
type keyUser struct {
	account     store.LocalAccount
	credentials []webauthn.Credential
	ids         [][]byte
	keyIDs      []uuid.UUID
}

func (u *keyUser) WebAuthnID() []byte                         { return u.account.ID[:] }
func (u *keyUser) WebAuthnName() string                       { return u.account.Username }
func (u *keyUser) WebAuthnDisplayName() string                { return u.account.Name }
func (u *keyUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

// keyOf returns the recorded key a credential belongs to.
func (u *keyUser) keyOf(credentialID []byte) (uuid.UUID, bool) {
	for i, id := range u.ids {
		if string(id) == string(credentialID) {
			return u.keyIDs[i], true
		}
	}
	return uuid.UUID{}, false
}

type keyStore interface {
	SecurityKeys(ctx context.Context, userID uuid.UUID) ([]store.SecurityKey, error)
}

func loadKeyUser(ctx context.Context, db keyStore, account store.LocalAccount) (*keyUser, error) {
	keys, err := db.SecurityKeys(ctx, account.ID)
	if err != nil {
		return nil, err
	}
	u := &keyUser{account: account}
	for _, k := range keys {
		var c webauthn.Credential
		if err := json.Unmarshal(k.Credential, &c); err != nil {
			return nil, err
		}
		u.credentials = append(u.credentials, c)
		u.ids = append(u.ids, k.CredentialID)
		u.keyIDs = append(u.keyIDs, k.ID)
	}
	return u, nil
}

// secondFactorOnly asks a touch of the key, not its PIN: the password came first.
var secondFactorOnly = protocol.AuthenticatorSelection{
	ResidentKey:      protocol.ResidentKeyRequirementDiscouraged,
	UserVerification: protocol.VerificationDiscouraged,
}

func keyView(k store.SecurityKey) api.SecurityKey {
	return api.SecurityKey{Id: k.ID, Name: k.Name, CreatedAt: k.CreatedAt, LastUsedAt: k.LastUsedAt}
}

// keyAccount returns the account of the caller, refusing an API token and an
// account of the identity provider.
func (h *handlers) keyAccount(ctx context.Context, recent bool) (store.LocalAccount, error) {
	p := caller(ctx)
	if p.TokenID != nil {
		return store.LocalAccount{}, fail(http.StatusForbidden, "forbidden", "security keys are managed from a browser session")
	}
	account, err := h.db.LocalAccountByID(ctx, p.UserID)
	if errors.Is(err, store.ErrNotFound) {
		return store.LocalAccount{}, fail(http.StatusConflict, "identity_provider", "the identity provider holds the second factors of this account")
	}
	if err != nil {
		return store.LocalAccount{}, err
	}
	if h.keys == nil {
		return store.LocalAccount{}, fail(http.StatusConflict, "no_domain", "security keys need Drydock to be reached by a domain name, not an IP address")
	}
	if recent && (p.AuthenticatedAt == nil || !auth.Recent(*p.AuthenticatedAt, time.Now())) {
		return store.LocalAccount{}, fail(http.StatusForbidden, "recent_login_required", "managing security keys takes a session authenticated in the last 15 minutes")
	}
	return account, nil
}

func (h *handlers) GetAccountFactors(ctx context.Context, _ api.GetAccountFactorsRequestObject) (api.GetAccountFactorsResponseObject, error) {
	out := api.GetAccountFactors200JSONResponse{Keys: []api.SecurityKey{}}
	account, err := h.db.LocalAccountByID(ctx, caller(ctx).UserID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		reason := api.IdentityProvider
		out.Reason = &reason
		return out, nil
	case err != nil:
		return nil, err
	}
	out.Totp = len(account.TOTPSecret) > 0
	if h.keys == nil {
		reason := api.NoDomain
		out.Reason = &reason
	} else {
		out.Available = true
	}
	keys, err := h.db.SecurityKeys(ctx, account.ID)
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		out.Keys = append(out.Keys, keyView(k))
	}
	return out, nil
}

func (h *handlers) BeginSecurityKey(ctx context.Context, _ api.BeginSecurityKeyRequestObject) (api.BeginSecurityKeyResponseObject, error) {
	account, err := h.keyAccount(ctx, true)
	if err != nil {
		return nil, err
	}
	user, err := loadKeyUser(ctx, h.db, account)
	if err != nil {
		return nil, err
	}
	exclude := make([]protocol.CredentialDescriptor, 0, len(user.credentials))
	for _, c := range user.credentials {
		exclude = append(exclude, c.Descriptor())
	}
	creation, session, err := h.keys.BeginRegistration(user,
		webauthn.WithAuthenticatorSelection(secondFactorOnly),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
		webauthn.WithExclusions(exclude))
	if err != nil {
		return nil, err
	}
	options, err := ceremonyOptions(ctx, h.db, account.ID, store.CeremonyRegister, creation.Response, session)
	if err != nil {
		return nil, err
	}
	return api.BeginSecurityKey200JSONResponse{PublicKey: options}, nil
}

type ceremonyStore interface {
	SaveCeremony(ctx context.Context, userID uuid.UUID, purpose string, session []byte) error
}

// ceremonyOptions keeps the state of a ceremony and returns its options as JSON.
func ceremonyOptions(ctx context.Context, db ceremonyStore, userID uuid.UUID, purpose string, options any, session *webauthn.SessionData) (map[string]any, error) {
	state, err := json.Marshal(session)
	if err != nil {
		return nil, err
	}
	if err := db.SaveCeremony(ctx, userID, purpose, state); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(options)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, json.Unmarshal(raw, &out)
}

func (h *handlers) AddSecurityKey(ctx context.Context, request api.AddSecurityKeyRequestObject) (api.AddSecurityKeyResponseObject, error) {
	name := strings.TrimSpace(request.Body.Name)
	if name == "" || len([]rune(name)) > 64 {
		return nil, fail(http.StatusBadRequest, "bad_request", "a key takes a name of 1 to 64 characters")
	}
	account, err := h.keyAccount(ctx, true)
	if err != nil {
		return nil, err
	}
	state, err := h.db.TakeCeremony(ctx, account.ID, store.CeremonyRegister)
	if errors.Is(err, store.ErrNotFound) {
		return nil, fail(http.StatusConflict, "ceremony_expired", "start again: the options have expired")
	}
	if err != nil {
		return nil, err
	}
	var session webauthn.SessionData
	if err := json.Unmarshal(state, &session); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(request.Body.Credential)
	if err != nil {
		return nil, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(raw)
	if err != nil {
		return nil, fail(http.StatusBadRequest, "key_refused", "the answer of the key is not valid")
	}
	user, err := loadKeyUser(ctx, h.db, account)
	if err != nil {
		return nil, err
	}
	credential, err := h.keys.CreateCredential(user, session, parsed)
	if err != nil {
		h.logger.Warn("security key refused", "user", account.Username, "error", err)
		return nil, fail(http.StatusBadRequest, "key_refused", "the answer of the key is not valid")
	}
	record, err := json.Marshal(credential)
	if err != nil {
		return nil, err
	}
	event := h.event(ctx, "account.key.add", name)
	key, err := h.db.AddSecurityKey(ctx, store.SecurityKey{UserID: account.ID, Name: name, CredentialID: credential.ID, Credential: record}, event)
	switch {
	case errors.Is(err, store.ErrConflict):
		return nil, fail(http.StatusConflict, "key_known", "this key is already recorded")
	case errors.Is(err, store.ErrTooManyKeys):
		return nil, fail(http.StatusConflict, "too_many_keys", "an account holds 10 security keys at most")
	case err != nil:
		return nil, err
	}
	h.personalNotice(ctx, account, "key.add", name)
	return api.AddSecurityKey201JSONResponse(keyView(key)), nil
}

func (h *handlers) DeleteSecurityKey(ctx context.Context, request api.DeleteSecurityKeyRequestObject) (api.DeleteSecurityKeyResponseObject, error) {
	account, err := h.keyAccount(ctx, true)
	if err != nil {
		return nil, err
	}
	event := h.event(ctx, "account.key.remove", "")
	if err := h.db.DeleteSecurityKey(ctx, account.ID, request.KeyId, event); err != nil {
		return nil, storeFailure(err)
	}
	h.personalNotice(ctx, account, "key.remove", event.Target)
	return api.DeleteSecurityKey204Response{}, nil
}

// keyOptions starts a sign-in by security key, after the password.
func (a *authn) keyOptions(w http.ResponseWriter, r *http.Request) {
	if !a.guard(w, r) {
		return
	}
	if _, _, ok := a.signInOpen(w, r); !ok {
		return
	}
	account, ok := a.challengeAccount(w, r)
	if !ok {
		return
	}
	if a.keys == nil {
		writeError(w, http.StatusConflict, "no_domain", "security keys need a domain name")
		return
	}
	ctx := r.Context()
	user, err := loadKeyUser(ctx, a.db, account)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_unavailable", "the database is unavailable")
		return
	}
	if len(user.credentials) == 0 {
		writeError(w, http.StatusConflict, "no_key", "this account has no security key")
		return
	}
	assertion, session, err := a.keys.BeginLogin(user, webauthn.WithUserVerification(protocol.VerificationDiscouraged))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	options, err := ceremonyOptions(ctx, a.db, account.ID, store.CeremonyLogin, assertion.Response, session)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_unavailable", "the database is unavailable")
		return
	}
	writeJSON(w, map[string]any{"publicKey": options})
}

// keySignIn checks the answer of the security key and opens the session.
func (a *authn) keySignIn(w http.ResponseWriter, r *http.Request) {
	if !a.guard(w, r) {
		return
	}
	if _, _, ok := a.signInOpen(w, r); !ok {
		return
	}
	var in struct {
		Credential json.RawMessage `json:"credential"`
		Return     string          `json:"return"`
	}
	if !readSmallJSON(w, r, &in) {
		return
	}
	account, ok := a.challengeAccount(w, r)
	if !ok || a.keys == nil {
		if ok {
			writeError(w, http.StatusConflict, "no_domain", "security keys need a domain name")
		}
		return
	}
	ctx := r.Context()
	refuse := func(reason string) {
		event := a.loginEvent(r, account.Username, store.OutcomeDenied, reason)
		if _, err := a.db.RecordFailedLogin(ctx, account.ID, event); err != nil {
			a.audit(ctx, event)
		}
		writeError(w, http.StatusUnauthorized, "invalid_key", "the security key was not accepted")
	}
	if account.Locked(time.Now()) || account.Blocked {
		refuse("the account is locked or blocked")
		return
	}
	state, err := a.db.TakeCeremony(ctx, account.ID, store.CeremonyLogin)
	if err != nil {
		refuse("no security key ceremony under way")
		return
	}
	var session webauthn.SessionData
	if err := json.Unmarshal(state, &session); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(in.Credential)
	if err != nil {
		refuse("malformed answer of the security key")
		return
	}
	user, err := loadKeyUser(ctx, a.db, account)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_unavailable", "the database is unavailable")
		return
	}
	credential, err := a.keys.ValidateLogin(user, session, parsed)
	if err != nil {
		refuse("security key refused")
		return
	}
	if credential.Authenticator.CloneWarning {
		refuse("the signature counter of the security key went back: it may be cloned")
		return
	}
	keyID, found := user.keyOf(credential.ID)
	if !found {
		refuse("unknown security key")
		return
	}
	record, err := json.Marshal(credential)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	cookie, _ := r.Cookie(a.cookieName("drydock_challenge"))
	sessionSecret, err := a.db.CompleteLocalLogin(ctx, cookie.Value, 0, &store.KeyUse{ID: keyID, Credential: record},
		a.loginEvent(r, account.Username, store.OutcomeSuccess, ""))
	if errors.Is(err, store.ErrNotFound) {
		a.setCookie(w, "drydock_challenge", "", http.SameSiteStrictMode, 0)
		writeError(w, http.StatusUnauthorized, "challenge_expired", "sign in again")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_unavailable", "the database is unavailable")
		return
	}
	a.setCookie(w, "drydock_challenge", "", http.SameSiteStrictMode, 0)
	a.setCookie(w, "drydock_session", sessionSecret, http.SameSiteStrictMode, store.MaxSessionLifetime)
	writeJSON(w, map[string]string{"return": localPath(in.Return)})
}

// challengeAccount returns the account of the live sign-in challenge.
func (a *authn) challengeAccount(w http.ResponseWriter, r *http.Request) (store.LocalAccount, bool) {
	cookie, err := r.Cookie(a.cookieName("drydock_challenge"))
	if err != nil {
		writeError(w, http.StatusUnauthorized, "challenge_expired", "sign in again")
		return store.LocalAccount{}, false
	}
	account, err := a.db.ChallengeAccount(r.Context(), cookie.Value)
	if errors.Is(err, store.ErrNotFound) {
		a.setCookie(w, "drydock_challenge", "", http.SameSiteStrictMode, 0)
		writeError(w, http.StatusUnauthorized, "challenge_expired", "sign in again")
		return store.LocalAccount{}, false
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_unavailable", "the database is unavailable")
		return store.LocalAccount{}, false
	}
	return account, true
}

// personalNotice tells a person, by mail, of a change of their own factors.
func (h *handlers) personalNotice(ctx context.Context, account store.LocalAccount, kind, name string) {
	if h.alerter == nil || account.Email == "" {
		return
	}
	mailer, _, err := h.alerter.Mailer(ctx)
	if err != nil || mailer == nil {
		return
	}
	what := map[string][2]string{
		"key.add":    {"clé de sécurité ajoutée", "security key added"},
		"key.remove": {"clé de sécurité retirée", "security key removed"},
	}[kind]
	subject := "Drydock — " + what[0] + " / " + what[1]
	body := what[0] + " : " + name + "\n" + what[1] + ": " + name + "\n\n" +
		"Compte / account: " + account.Username + "\n" +
		"Si ce n'est pas vous, prévenez un administrateur. / If it was not you, tell an administrator.\n\n" +
		h.publicURL + "/account/factors\n"
	logger := h.logger
	go func() {
		send, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		if err := mailer.Send(send, []string{account.Email}, subject, body); err != nil {
			logger.Warn("key notice not sent", "user", account.Username, "error", err)
		}
	}()
}
