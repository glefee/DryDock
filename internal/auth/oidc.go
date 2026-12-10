package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// OIDCConfig describes the identity provider Drydock delegates logins to.
type OIDCConfig struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	GroupsClaim  string
	// Scopes requested in addition to "openid".
	Scopes []string
}

// LoginState is kept in a cookie for the duration of a login.
type LoginState struct {
	State    string `json:"state"`
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"`
	ReturnTo string `json:"returnTo"`
	// Fresh asks the provider to authenticate the person again.
	Fresh bool `json:"fresh,omitempty"`
}

// Claims is what Drydock keeps from a verified ID token.
type Claims struct {
	Issuer  string
	Subject string
	Email   string
	Name    string
	Groups  []string
	// AuthTime is when the person proved who they are to the provider; zero
	// when the provider does not say.
	AuthTime time.Time
}

// ErrLoginRejected reports a callback that failed verification.
var ErrLoginRejected = errors.New("login rejected")

// Authenticator runs the authorisation code flow with PKCE.
type Authenticator struct {
	oauth       oauth2.Config
	verifier    *oidc.IDTokenVerifier
	groupsClaim string
}

// NewAuthenticator discovers the provider's endpoints and signing keys.
func NewAuthenticator(ctx context.Context, cfg OIDCConfig) (*Authenticator, error) {
	provider, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("discover identity provider: %w", err)
	}
	return &Authenticator{
		oauth: oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			RedirectURL:  cfg.RedirectURL,
			Endpoint:     provider.Endpoint(),
			Scopes:       append([]string{oidc.ScopeOpenID}, cfg.Scopes...),
		},
		verifier:    provider.Verifier(&oidc.Config{ClientID: cfg.ClientID}),
		groupsClaim: cfg.GroupsClaim,
	}, nil
}

// FreshWindow is how long an authentication counts as recent.
const FreshWindow = 15 * time.Minute

// Recent reports whether an authentication made at "at" is recent at "now".
// A minute of clock difference with the provider is tolerated.
func Recent(at, now time.Time) bool {
	return !at.IsZero() && at.After(now.Add(-FreshWindow)) && at.Before(now.Add(time.Minute))
}

// Begin starts a login and returns its state and the provider URL.
func (a *Authenticator) Begin(returnTo string, fresh bool) (LoginState, string) {
	state := LoginState{
		State:    randomString(),
		Nonce:    randomString(),
		Verifier: oauth2.GenerateVerifier(),
		ReturnTo: returnTo,
		Fresh:    fresh,
	}
	options := []oauth2.AuthCodeOption{oidc.Nonce(state.Nonce), oauth2.S256ChallengeOption(state.Verifier)}
	if fresh {
		// max_age=0 makes the provider ask for the credentials again.
		options = append(options, oauth2.SetAuthURLParam("max_age", "0"))
	}
	return state, a.oauth.AuthCodeURL(state.State, options...)
}

// Complete verifies a callback and returns the claims of the ID token.
func (a *Authenticator) Complete(ctx context.Context, state LoginState, callbackState, code string) (Claims, error) {
	if state.State == "" || subtle.ConstantTimeCompare([]byte(state.State), []byte(callbackState)) != 1 {
		return Claims{}, fmt.Errorf("%w: state mismatch", ErrLoginRejected)
	}
	if code == "" {
		return Claims{}, fmt.Errorf("%w: no authorisation code", ErrLoginRejected)
	}
	token, err := a.oauth.Exchange(ctx, code, oauth2.VerifierOption(state.Verifier))
	if err != nil {
		return Claims{}, fmt.Errorf("%w: code exchange: %w", ErrLoginRejected, err)
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok {
		return Claims{}, fmt.Errorf("%w: no ID token in the response", ErrLoginRejected)
	}
	idToken, err := a.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return Claims{}, fmt.Errorf("%w: ID token: %w", ErrLoginRejected, err)
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(state.Nonce)) != 1 {
		return Claims{}, fmt.Errorf("%w: nonce mismatch", ErrLoginRejected)
	}

	var raw map[string]any
	if err := idToken.Claims(&raw); err != nil {
		return Claims{}, fmt.Errorf("%w: claims: %w", ErrLoginRejected, err)
	}
	claims := Claims{Issuer: idToken.Issuer, Subject: idToken.Subject}
	claims.Email, _ = raw["email"].(string)
	claims.Name, _ = raw["name"].(string)
	claims.Groups = stringList(raw[a.groupsClaim])
	if at, ok := raw["auth_time"].(float64); ok && at > 0 {
		claims.AuthTime = time.Unix(int64(at), 0)
	}
	if state.Fresh && !Recent(claims.AuthTime, time.Now()) {
		return Claims{}, fmt.Errorf("%w: the provider did not authenticate the person again", ErrLoginRejected)
	}
	return claims, nil
}

// stringList returns the strings of a claim, or nil if it is not a list.
func stringList(value any) []string {
	items, ok := value.([]any)
	if !ok {
		return nil
	}
	list := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok && s != "" {
			list = append(list, s)
		}
	}
	return list
}

func randomString() string {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	return base64.RawURLEncoding.EncodeToString(raw)
}
