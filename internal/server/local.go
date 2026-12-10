package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"rsc.io/qr"

	"drydock/internal/auth"
	"drydock/internal/directory"
	"drydock/internal/store"
)

// totpIssuer names Drydock in authenticator applications.
const totpIssuer = "Drydock"

// usernamePattern is what a local user name may hold.
var usernamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,63}$`)

// ValidUsername reports whether s can name a local account.
func ValidUsername(s string) bool { return usernamePattern.MatchString(s) }

// directoryUsernamePattern is what a directory user name may hold, an
// address included.
var directoryUsernamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._@-]{1,127}$`)

// normaliseUsername returns a user name as it is stored.
func normaliseUsername(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func totpContext(userID uuid.UUID) string { return "totp:" + userID.String() }

// attempts limits the sign-in attempts from one address.
type attempts struct {
	mu     sync.Mutex
	window time.Time
	counts map[string]int
}

// attemptsPerMinute is how many sign-in requests one address may send a minute.
const attemptsPerMinute = 20

func (l *attempts) allow(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.window) >= time.Minute || l.counts == nil {
		l.window, l.counts = now, map[string]int{}
	}
	l.counts[ip]++
	return l.counts[ip] <= attemptsPerMinute
}

// readSmallJSON decodes a sign-in request body of at most 8 KiB.
func readSmallJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		writeError(w, http.StatusBadRequest, "bad_request", "the request is malformed")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(v)
}

// guard refuses a sign-in request that comes from another site or from an
// address that sends too many.
func (a *authn) guard(w http.ResponseWriter, r *http.Request) bool {
	if !a.sameOrigin(r) {
		writeError(w, http.StatusForbidden, "cross_site_request", "the request does not come from the Drydock interface")
		return false
	}
	if !a.limiter.allow(clientIP(r, a.proxies), time.Now()) {
		writeError(w, http.StatusTooManyRequests, "too_many_attempts", "too many attempts; wait a minute")
		return false
	}
	return true
}

// signInOpen answers 404 when neither local accounts nor the directory are on.
func (a *authn) signInOpen(w http.ResponseWriter, r *http.Request) (local, ldap, ok bool) {
	local, ldap, err := a.db.SignInMethods(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_unavailable", "the database is unavailable")
		return false, false, false
	}
	if !local && !ldap {
		writeError(w, http.StatusNotFound, "local_accounts_off", "local accounts are turned off")
		return false, false, false
	}
	return local, ldap, true
}

// checkDirectory checks a person against the directory set from the console.
func (a *authn) checkDirectory(ctx context.Context, username, password string) (directory.Person, error) {
	config, err := directoryConfig(ctx, a.db, a.secrets)
	if err != nil {
		return directory.Person{}, err
	}
	if config == nil {
		return directory.Person{}, &directory.StageError{Stage: directory.StageSearch, Err: directory.ErrUnknownPerson}
	}
	return config.Authenticate(username, password)
}

// methods tells the sign-in page which ways to sign in are open.
func (a *authn) methods(w http.ResponseWriter, r *http.Request) {
	local, ldap, err := a.db.SignInMethods(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_unavailable", "the database is unavailable")
		return
	}
	writeJSON(w, map[string]bool{"oidc": a.flow != nil, "local": local || ldap, "ldap": ldap})
}

// login starts a sign-in: at the identity provider when it is the only way,
// on the sign-in page of Drydock otherwise.
func (a *authn) login(w http.ResponseWriter, r *http.Request) {
	local, ldap, err := a.db.SignInMethods(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_unavailable", "the database is unavailable")
		return
	}
	if a.flow != nil && !local && !ldap {
		a.oidcLogin(w, r)
		return
	}
	q := url.Values{"return": {localPath(r.URL.Query().Get("return"))}}
	if r.URL.Query().Get("fresh") == "1" {
		q.Set("fresh", "1")
	}
	http.Redirect(w, r, "/login?"+q.Encode(), http.StatusFound)
}

func (a *authn) loginEvent(r *http.Request, actor, outcome, reason string) store.AuditEvent {
	event := store.AuditEvent{
		Actor: actor, Action: "session.login", Outcome: outcome, SourceIP: clientIP(r, a.proxies),
		Detail: map[string]string{"method": "local"},
	}
	if reason != "" {
		event.Detail["reason"] = reason
	}
	return event
}

// password checks a user name and password, and opens the second step.
// Every refusal looks the same, so that it tells nothing about the account.
func (a *authn) password(w http.ResponseWriter, r *http.Request) {
	if !a.guard(w, r) {
		return
	}
	local, ldap, ok := a.signInOpen(w, r)
	if !ok {
		return
	}
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !readSmallJSON(w, r, &in) {
		return
	}
	ctx := r.Context()
	username := normaliseUsername(in.Username)
	account, err := a.db.LocalAccount(ctx, username)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusServiceUnavailable, "database_unavailable", "the database is unavailable")
		return
	}
	found := err == nil && ((account.Directory && ldap) || (!account.Directory && local))
	fromDirectory := ldap && (errors.Is(err, store.ErrNotFound) || account.Directory)

	var valid, skipped bool
	reason := ""
	switch {
	case fromDirectory && found && (account.Blocked || account.Locked(time.Now())):
		// The directory is left alone: its own lockout must not follow ours.
		skipped = true
	case fromDirectory:
		person, err := a.checkDirectory(ctx, username, in.Password)
		var failed *directory.StageError
		switch {
		case err == nil, errors.Is(err, directory.ErrNoRole):
			account, err = a.db.SyncDirectoryAccount(ctx, store.DirectoryPerson{Username: username, Name: person.Name, Email: person.Email, Role: person.Role})
			if errors.Is(err, store.ErrConflict) {
				reason = "a local account has this user name"
				break
			}
			if err != nil {
				writeError(w, http.StatusServiceUnavailable, "database_unavailable", "the database is unavailable")
				return
			}
			found, valid = true, true
			if account.NoRole {
				reason = "no group of the directory gives a role"
			}
		case errors.As(err, &failed) && (failed.Stage == directory.StageSearch || failed.Stage == directory.StagePassword):
		default:
			a.logger.Warn("directory unavailable", "error", err)
			a.audit(ctx, a.loginEvent(r, username, store.OutcomeFailure, "directory unavailable"))
			writeError(w, http.StatusServiceUnavailable, "directory_unavailable", "the directory does not answer; try again later")
			return
		}
	default:
		valid = auth.VerifyPassword(in.Password, account.PasswordHash)
	}

	switch {
	case reason != "":
	case !found:
		reason = "unknown user"
	case account.Blocked:
		reason = "the user is blocked"
	case account.Locked(time.Now()):
		reason = "the account is locked after failed logins"
	case !valid:
		reason = "wrong password"
	case !account.Enrolled:
		reason = "the account has no credentials"
	}
	if reason != "" {
		event := a.loginEvent(r, username, store.OutcomeDenied, reason)
		if found && !valid && !skipped {
			if _, err := a.db.RecordFailedLogin(ctx, account.ID, event); err != nil {
				a.audit(ctx, event)
			}
		} else {
			a.audit(ctx, event)
		}
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "the user name or the password is wrong, or the account is locked")
		return
	}

	challenge, err := a.db.CreateLoginChallenge(ctx, account.ID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_unavailable", "the database is unavailable")
		return
	}
	a.setCookie(w, "drydock_challenge", challenge, http.SameSiteStrictMode, store.ChallengeLifetime)
	hasKey := false
	if a.keys != nil {
		keys, err := a.db.SecurityKeys(ctx, account.ID)
		hasKey = err == nil && len(keys) > 0
	}
	writeJSON(w, map[string]any{"next": "second_factor", "key": hasKey})
}

// secondFactor checks the code of the authenticator application and opens
// the session.
func (a *authn) secondFactor(w http.ResponseWriter, r *http.Request) {
	if !a.guard(w, r) {
		return
	}
	if _, _, ok := a.signInOpen(w, r); !ok {
		return
	}
	var in struct {
		Code   string `json:"code"`
		Return string `json:"return"`
	}
	if !readSmallJSON(w, r, &in) {
		return
	}
	ctx := r.Context()
	cookie, err := r.Cookie(a.cookieName("drydock_challenge"))
	if err != nil {
		writeError(w, http.StatusUnauthorized, "challenge_expired", "sign in again")
		return
	}
	account, err := a.db.ChallengeAccount(ctx, cookie.Value)
	if errors.Is(err, store.ErrNotFound) {
		a.setCookie(w, "drydock_challenge", "", http.SameSiteStrictMode, 0)
		writeError(w, http.StatusUnauthorized, "challenge_expired", "sign in again")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_unavailable", "the database is unavailable")
		return
	}
	now := time.Now()
	secret, err := a.secrets.Open(account.TOTPSecret, totpContext(account.ID))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	step, valid := auth.VerifyTOTP(secret, strings.TrimSpace(in.Code), now, account.TOTPStep)
	if !valid || account.Locked(now) || account.Blocked {
		event := a.loginEvent(r, account.Username, store.OutcomeDenied, "wrong or reused code")
		if _, err := a.db.RecordFailedLogin(ctx, account.ID, event); err != nil {
			a.audit(ctx, event)
		}
		writeError(w, http.StatusUnauthorized, "invalid_code", "the code is wrong or was already used")
		return
	}

	session, err := a.db.CompleteLocalLogin(ctx, cookie.Value, step, nil, a.loginEvent(r, account.Username, store.OutcomeSuccess, ""))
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
	a.setCookie(w, "drydock_session", session, http.SameSiteStrictMode, store.MaxSessionLifetime)
	writeJSON(w, map[string]string{"return": localPath(in.Return)})
}

type enrollment struct {
	Username  string    `json:"username"`
	Name      string    `json:"name"`
	Purpose   string    `json:"purpose"`
	ExpiresAt time.Time `json:"expiresAt"`
	Secret    string    `json:"secret"`
	Directory bool      `json:"directory"`
	URI       string    `json:"uri"`
	QR        string    `json:"qr"`
}

func (a *authn) enrollLink(w http.ResponseWriter, r *http.Request, token string) (store.CredentialLink, bool) {
	link, err := a.db.CredentialLink(r.Context(), token)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "link_invalid", "the link is unknown, used or expired")
		return link, false
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_unavailable", "the database is unavailable")
		return link, false
	}
	return link, true
}

// enrollStart shows the second factor a link offers, creating it once.
func (a *authn) enrollStart(w http.ResponseWriter, r *http.Request) {
	if !a.guard(w, r) {
		return
	}
	if _, _, ok := a.signInOpen(w, r); !ok {
		return
	}
	var in struct {
		Token string `json:"token"`
	}
	if !readSmallJSON(w, r, &in) {
		return
	}
	link, ok := a.enrollLink(w, r, in.Token)
	if !ok {
		return
	}
	sealed := link.TOTPSecret
	if len(sealed) == 0 {
		var err error
		sealed, err = a.db.OfferTOTP(r.Context(), in.Token, a.secrets.Seal(auth.NewTOTPSecret(), totpContext(link.UserID)))
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "database_unavailable", "the database is unavailable")
			return
		}
	}
	secret, err := a.secrets.Open(sealed, totpContext(link.UserID))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	uri := auth.TOTPURI(totpIssuer, link.Username, secret)
	svg, err := qrSVG(uri)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	writeJSON(w, enrollment{
		Username: link.Username, Name: link.Name, Purpose: link.Purpose, ExpiresAt: link.ExpiresAt,
		Secret: auth.TOTPText(secret), URI: uri, QR: svg, Directory: link.Directory,
	})
}

// enrollFinish sets the password and the second factor of a link.
func (a *authn) enrollFinish(w http.ResponseWriter, r *http.Request) {
	if !a.guard(w, r) {
		return
	}
	if _, _, ok := a.signInOpen(w, r); !ok {
		return
	}
	var in struct {
		Token    string `json:"token"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if !readSmallJSON(w, r, &in) {
		return
	}
	link, ok := a.enrollLink(w, r, in.Token)
	if !ok {
		return
	}
	if len(link.TOTPSecret) == 0 {
		writeError(w, http.StatusConflict, "link_not_started", "open the link again")
		return
	}
	hash := ""
	if link.Directory {
		// The directory proves the password; Drydock keeps none.
		person, err := a.checkDirectory(r.Context(), link.Username, in.Password)
		if err != nil && !errors.Is(err, directory.ErrNoRole) {
			var failed *directory.StageError
			if errors.As(err, &failed) && (failed.Stage == directory.StageSearch || failed.Stage == directory.StagePassword) {
				writeError(w, http.StatusBadRequest, "directory_password", "the directory refuses this password")
				return
			}
			a.logger.Warn("directory unavailable", "error", err)
			writeError(w, http.StatusServiceUnavailable, "directory_unavailable", "the directory does not answer; try again later")
			return
		}
		if _, err := a.db.SyncDirectoryAccount(r.Context(), store.DirectoryPerson{Username: link.Username, Name: person.Name, Email: person.Email, Role: person.Role}); err != nil {
			writeError(w, http.StatusServiceUnavailable, "database_unavailable", "the database is unavailable")
			return
		}
	} else {
		if err := auth.CheckPassword(in.Password, link.Username, link.Name); err != nil {
			writeError(w, http.StatusBadRequest, err.Error(), "the password is refused")
			return
		}
		hash = auth.HashPassword(in.Password)
	}
	secret, err := a.secrets.Open(link.TOTPSecret, totpContext(link.UserID))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	step, valid := auth.VerifyTOTP(secret, strings.TrimSpace(in.Code), time.Now(), 0)
	if !valid {
		writeError(w, http.StatusBadRequest, "invalid_code", "the code does not match the application")
		return
	}
	event := store.AuditEvent{Actor: link.Username, Action: "account.enroll", Outcome: store.OutcomeSuccess, SourceIP: clientIP(r, a.proxies)}
	err = a.db.FinishEnrollment(r.Context(), in.Token, hash, step, event)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "link_invalid", "the link is unknown, used or expired")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_unavailable", "the database is unavailable")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// qrSVG draws text as a QR code in SVG, with its quiet zone.
func qrSVG(text string) (string, error) {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return "", err
	}
	const quiet = 4
	size := code.Size + 2*quiet
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges"><rect width="%d" height="%d" fill="#fff"/><path fill="#000" d="`, size, size, size, size)
	for y := range code.Size {
		for x := range code.Size {
			if code.Black(x, y) {
				fmt.Fprintf(&b, "M%d %dh1v1h-1z", x+quiet, y+quiet)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String(), nil
}
