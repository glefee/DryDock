package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"drydock/internal/auth"
	"drydock/internal/secretbox"
	"drydock/internal/store"
)

// LoginFlow is the OpenID Connect exchange the server relies on.
type LoginFlow interface {
	Begin(returnTo string, fresh bool) (auth.LoginState, string)
	Complete(ctx context.Context, state auth.LoginState, callbackState, code string) (auth.Claims, error)
}

// loginLifetime is how long a login may take.
const loginLifetime = 10 * time.Minute

type contextKey int

const (
	principalKey contextKey = iota
	sourceIPKey
)

func principalFrom(ctx context.Context) (auth.Principal, bool) {
	p, ok := ctx.Value(principalKey).(auth.Principal)
	return p, ok
}

func sourceIPFrom(ctx context.Context) string {
	ip, _ := ctx.Value(sourceIPKey).(string)
	return ip
}

// authn implements authentication and authorisation.
type authn struct {
	keys   *webauthn.WebAuthn
	db     Database
	flow   LoginFlow
	roles  auth.RoleMapping
	origin string
	secure bool
	// proxies are the reverse proxies whose X-Forwarded-For is believed.
	proxies []netip.Prefix
	audit   func(ctx context.Context, event store.AuditEvent)
	secrets *secretbox.Box
	limiter attempts
	logger  *slog.Logger
}

// cookieName adds the __Host- prefix when the transport is secure.
func (a *authn) cookieName(base string) string {
	if a.secure {
		return "__Host-" + base
	}
	return base
}

func (a *authn) setCookie(w http.ResponseWriter, base, value string, sameSite http.SameSite, lifetime time.Duration) {
	//nolint:gosec // Secure is dropped only over plain HTTP, which the configuration accepts on the loopback interface alone
	cookie := &http.Cookie{
		Name:     a.cookieName(base),
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   a.secure,
		SameSite: sameSite,
		MaxAge:   int(lifetime.Seconds()),
	}
	if lifetime <= 0 {
		cookie.MaxAge = -1
	}
	http.SetCookie(w, cookie)
}

// authenticate attaches the caller, if any, to the request context.
func (a *authn) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), sourceIPKey, clientIP(r, a.proxies))

		var (
			principal auth.Principal
			err       = store.ErrNotFound
		)
		if header := r.Header.Get("Authorization"); header != "" {
			// A presented token is never overridden by the cookie.
			if secret, ok := strings.CutPrefix(header, "Bearer "); ok && strings.HasPrefix(secret, store.TokenPrefix) {
				principal, err = a.db.TokenPrincipal(ctx, secret)
			}
		} else if cookie, cookieErr := r.Cookie(a.cookieName("drydock_session")); cookieErr == nil {
			principal, err = a.db.SessionPrincipal(ctx, cookie.Value)
		}
		switch {
		case err == nil:
			ctx = context.WithValue(ctx, principalKey, principal)
		case !errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusServiceUnavailable, "database_unavailable", "the database is unavailable")
			return
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// requireSession sends anonymous visitors of a page to the login.
func (a *authn) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := principalFrom(r.Context()); !ok {
			http.Redirect(w, r, "/auth/login?return="+url.QueryEscape(localPath(r.URL.RequestURI())), http.StatusFound)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// sameOrigin reports whether a request comes from a page of Drydock.
func (a *authn) sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
		return site == "same-origin"
	}
	return r.Header.Get("Origin") == a.origin
}

// oidcLogin sends the browser to the identity provider.
func (a *authn) oidcLogin(w http.ResponseWriter, r *http.Request) {
	if a.flow == nil {
		writeError(w, http.StatusNotFound, "not_found", "no identity provider is configured")
		return
	}
	state, target := a.flow.Begin(localPath(r.URL.Query().Get("return")), r.URL.Query().Get("fresh") == "1")
	raw, err := json.Marshal(state)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	// Lax: the cookie must survive the return from the identity provider.
	a.setCookie(w, "drydock_login", base64.RawURLEncoding.EncodeToString(raw), http.SameSiteLaxMode, loginLifetime)
	http.Redirect(w, r, target, http.StatusFound) //nolint:gosec // target is the provider's authorisation endpoint, taken from its discovery document
}

func (a *authn) callback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	fail := func(reason string, event store.AuditEvent) {
		event.Action, event.SourceIP = "session.login", clientIP(r, a.proxies)
		a.audit(ctx, event)
		a.setCookie(w, "drydock_login", "", http.SameSiteLaxMode, 0)
		http.Redirect(w, r, "/?login="+reason, http.StatusFound)
	}

	var state auth.LoginState
	if cookie, err := r.Cookie(a.cookieName("drydock_login")); err == nil {
		if raw, err := base64.RawURLEncoding.DecodeString(cookie.Value); err == nil {
			_ = json.Unmarshal(raw, &state)
		}
	}
	query := r.URL.Query()
	claims, err := a.flow.Complete(ctx, state, query.Get("state"), query.Get("code"))
	if err != nil {
		fail("failed", store.AuditEvent{Actor: "anonymous", Outcome: store.OutcomeFailure, Detail: map[string]string{"reason": "the identity provider's answer was rejected"}})
		return
	}

	actor := claims.Email
	if actor == "" {
		actor = claims.Subject
	}
	role, ok := a.roles.RoleFor(claims.Groups)
	if !ok {
		fail("denied", store.AuditEvent{Actor: actor, Outcome: store.OutcomeDenied, Detail: map[string]string{"reason": "no group grants a role"}})
		return
	}

	secret, err := a.db.Login(ctx,
		store.Identity{Issuer: claims.Issuer, Subject: claims.Subject, Email: claims.Email, Name: claims.Name, AuthenticatedAt: claims.AuthTime}, role,
		store.AuditEvent{Actor: actor, Action: "session.login", Outcome: store.OutcomeSuccess, Detail: map[string]string{"role": string(role)}, SourceIP: clientIP(r, a.proxies)})
	if errors.Is(err, store.ErrBlocked) {
		fail("denied", store.AuditEvent{Actor: actor, Outcome: store.OutcomeDenied, Detail: map[string]string{"reason": "the user is blocked"}})
		return
	}
	if err != nil {
		fail("failed", store.AuditEvent{Actor: actor, Outcome: store.OutcomeFailure, Detail: map[string]string{"reason": "the session could not be created"}})
		return
	}

	a.setCookie(w, "drydock_login", "", http.SameSiteLaxMode, 0)
	a.setCookie(w, "drydock_session", secret, http.SameSiteStrictMode, store.MaxSessionLifetime)

	target := html.EscapeString(localPath(state.ReturnTo))
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", uiCSP)
	// Not a redirect: SameSite=Strict cookies are withheld after a cross-site redirect chain.
	_, _ = fmt.Fprintf(w, `<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=%s"><title>Drydock</title><a href="%s">Drydock</a>`, target, target)
}

func (a *authn) logout(w http.ResponseWriter, r *http.Request) {
	if !a.sameOrigin(r) {
		writeError(w, http.StatusForbidden, "cross_site_request", "the request does not come from the Drydock interface")
		return
	}
	ctx := r.Context()
	if cookie, err := r.Cookie(a.cookieName("drydock_session")); err == nil {
		if principal, err := a.db.SessionPrincipal(ctx, cookie.Value); err == nil {
			event := store.AuditEvent{Actor: principal.Label(), ActorID: &principal.UserID, Action: "session.logout", Outcome: store.OutcomeSuccess, SourceIP: clientIP(r, a.proxies)}
			if err := a.db.Logout(ctx, cookie.Value, event); err != nil {
				writeError(w, http.StatusServiceUnavailable, "database_unavailable", "the database is unavailable")
				return
			}
		}
	}
	a.setCookie(w, "drydock_session", "", http.SameSiteStrictMode, 0)
	w.WriteHeader(http.StatusNoContent)
}

// localPath returns target if it is a path of this site, "/" otherwise.
func localPath(target string) string {
	if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") || strings.HasPrefix(target, "/\\") {
		return "/"
	}
	if u, err := url.Parse(target); err != nil || u.Host != "" || u.Scheme != "" {
		return "/"
	}
	return target
}

// remoteIP returns the address of the direct peer.
func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// clientIP returns the address of the client: the peer, or, when the peer is
// a trusted proxy, the last address of X-Forwarded-For that is not one.
// Addresses written by the client itself come first and are never reached.
func clientIP(r *http.Request, proxies []netip.Prefix) string {
	peer := remoteIP(r)
	trusted := func(s string) bool {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return false
		}
		addr = addr.Unmap()
		for _, p := range proxies {
			if p.Contains(addr) {
				return true
			}
		}
		return false
	}
	if len(proxies) == 0 || !trusted(peer) {
		return peer
	}
	var hops []string
	for _, header := range r.Header.Values("X-Forwarded-For") {
		for hop := range strings.SplitSeq(header, ",") {
			hops = append(hops, strings.TrimSpace(hop))
		}
	}
	for i := len(hops) - 1; i >= 0; i-- {
		addr, err := netip.ParseAddr(hops[i])
		if err != nil {
			return peer
		}
		if !trusted(hops[i]) {
			return addr.Unmap().String()
		}
	}
	return peer
}
