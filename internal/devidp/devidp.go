// Package devidp is a minimal OpenID Connect identity provider for development and tests.
package devidp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// User is a person the provider can assert.
type User struct {
	Subject string
	Email   string
	Name    string
	Groups  []string
	Note    string
}

// DefaultUsers has one user per role, and one without a role.
var DefaultUsers = []User{
	{Subject: "alice", Email: "alice@drydock.test", Name: "Alice Martin", Groups: []string{"drydock-admins"}, Note: "administrator"},
	{Subject: "zoe", Email: "zoe@drydock.test", Name: "Zoé Garnier", Groups: []string{"drydock-admins"}, Note: "second administrator, to review what the first one wrote"},
	{Subject: "oscar", Email: "oscar@drydock.test", Name: "Oscar Petit", Groups: []string{"drydock-operators"}, Note: "operator"},
	{Subject: "victor", Email: "victor@drydock.test", Name: "Victor Roux", Groups: []string{"drydock-viewers"}, Note: "viewer"},
	{Subject: "nora", Email: "nora@drydock.test", Name: "Nora Blanc", Groups: []string{"accounting"}, Note: "no Drydock role: access is refused"},
}

// Config describes the single client the provider serves.
type Config struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	Users        []User
}

type grant struct {
	user      User
	nonce     string
	challenge string
	expires   time.Time
}

// Provider implements the authorisation code flow with PKCE.
type Provider struct {
	cfg Config
	key *ecdsa.PrivateKey

	mu    sync.Mutex
	codes map[string]grant
}

// New creates a provider with a fresh signing key.
func New(cfg Config) (*Provider, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	if cfg.Users == nil {
		cfg.Users = DefaultUsers
	}
	return &Provider{cfg: cfg, key: key, codes: map[string]grant{}}, nil
}

const keyID = "devidp"

// Handler returns the provider's HTTP endpoints.
func (p *Provider) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("GET /keys", p.keys)
	mux.HandleFunc("GET /authorize", p.authorize)
	mux.HandleFunc("GET /approve", p.approve)
	mux.HandleFunc("POST /token", p.token)
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (p *Provider) discovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                p.cfg.Issuer,
		"authorization_endpoint":                p.cfg.Issuer + "/authorize",
		"token_endpoint":                        p.cfg.Issuer + "/token",
		"jwks_uri":                              p.cfg.Issuer + "/keys",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"ES256"},
		"code_challenge_methods_supported":      []string{"S256"},
	})
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (p *Provider) keys(w http.ResponseWriter, _ *http.Request) {
	point, err := p.key.PublicKey.Bytes()
	if err != nil || len(point) != 65 {
		http.Error(w, "key unavailable", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": []map[string]string{{
		"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": keyID,
		"x": b64(point[1:33]), "y": b64(point[33:]),
	}}})
}

// validRequest checks the mandatory parts of an authorisation request.
func (p *Provider) validRequest(q url.Values) bool {
	return q.Get("client_id") == p.cfg.ClientID &&
		q.Get("redirect_uri") == p.cfg.RedirectURL &&
		q.Get("response_type") == "code" &&
		q.Get("code_challenge_method") == "S256" &&
		q.Get("code_challenge") != "" &&
		q.Get("state") != ""
}

var page = template.Must(template.New("authorize").Parse(`<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Development identity provider</title>
<h1>Development identity provider</h1>
<p><strong>No password is asked.</strong> This provider exists for development and tests only.</p>
<p>Sign in to Drydock as:</p>
<ul>
{{range .Users}}<li><a href="/approve?user={{.Subject}}&amp;{{$.Query}}">{{.Name}}</a> ({{.Note}})</li>
{{end}}</ul>
</html>
`))

func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if !p.validRequest(q) {
		http.Error(w, "invalid authorisation request", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = page.Execute(w, struct {
		Users []User
		Query template.URL
	}{p.cfg.Users, template.URL(q.Encode())}) //nolint:gosec // q.Encode() percent-encodes every value
}

func (p *Provider) approve(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if !p.validRequest(q) {
		http.Error(w, "invalid authorisation request", http.StatusBadRequest)
		return
	}
	var user *User
	for i := range p.cfg.Users {
		if p.cfg.Users[i].Subject == q.Get("user") {
			user = &p.cfg.Users[i]
		}
	}
	if user == nil {
		http.Error(w, "unknown user", http.StatusBadRequest)
		return
	}

	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	code := b64(raw)
	p.mu.Lock()
	p.codes[code] = grant{user: *user, nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), expires: time.Now().Add(time.Minute)}
	p.mu.Unlock()

	target := p.cfg.RedirectURL + "?" + url.Values{"code": {code}, "state": {q.Get("state")}}.Encode()
	http.Redirect(w, r, target, http.StatusFound) //nolint:gosec // the redirect address is the configured one, checked by validRequest
}

func oauthError(w http.ResponseWriter, code string) {
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": code})
}

func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		oauthError(w, "invalid_request")
		return
	}
	clientID, clientSecret, ok := r.BasicAuth()
	if !ok {
		clientID, clientSecret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if clientID != p.cfg.ClientID || subtle.ConstantTimeCompare([]byte(clientSecret), []byte(p.cfg.ClientSecret)) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	if r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("redirect_uri") != p.cfg.RedirectURL {
		oauthError(w, "invalid_request")
		return
	}

	p.mu.Lock()
	g, found := p.codes[r.PostForm.Get("code")]
	delete(p.codes, r.PostForm.Get("code"))
	p.mu.Unlock()

	challenge := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !found || time.Now().After(g.expires) || subtle.ConstantTimeCompare([]byte(b64(challenge[:])), []byte(g.challenge)) != 1 {
		oauthError(w, "invalid_grant")
		return
	}

	now := time.Now()
	idToken, err := p.sign(map[string]any{
		"iss": p.cfg.Issuer, "sub": g.user.Subject, "aud": p.cfg.ClientID,
		"iat": now.Unix(), "auth_time": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "nonce": g.nonce,
		"email": g.user.Email, "name": g.user.Name, "groups": g.user.Groups,
	})
	if err != nil {
		http.Error(w, "signing failed", http.StatusInternalServerError)
		return
	}
	//nolint:gosec // the access token is a placeholder: Drydock only uses the ID token
	writeJSON(w, http.StatusOK, map[string]any{"access_token": "devidp-unused", "token_type": "Bearer", "expires_in": 300, "id_token": idToken})
}

// sign produces a compact ES256 JSON Web Token.
func (p *Provider) sign(claims map[string]any) (string, error) {
	header, err := json.Marshal(map[string]string{"alg": "ES256", "typ": "JWT", "kid": keyID})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := b64(header) + "." + b64(payload)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, p.key, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign ID token: %w", err)
	}
	signature := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	return signingInput + "." + b64(signature), nil
}
