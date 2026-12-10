package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"drydock/internal/api"
)

var testUI = fstest.MapFS{
	"index.html":          {Data: []byte("<!doctype html><title>Drydock</title>")},
	"assets/app-1a2b.js":  {Data: []byte("console.log(1)")},
	"assets/app-1a2b.css": {Data: []byte("body{}")},
}

func newRequest(t *testing.T, method, target string) *http.Request {
	t.Helper()
	return httptest.NewRequestWithContext(t.Context(), method, target, http.NoBody)
}

func serve(opts Options, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	Handler(opts).ServeHTTP(rec, req)
	return rec
}

func do(t *testing.T, opts Options, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	if opts.Version == "" {
		opts.Version = "test"
	}
	return serve(opts, newRequest(t, method, target))
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	return v
}

func TestHealth(t *testing.T) {
	rec := do(t, Options{DB: brokenDB(errDown)}, http.MethodGet, "/healthz")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := decode[api.Health](t, rec); got.Status != api.HealthStatusOk {
		t.Errorf("status = %q, want ok", got.Status)
	}
}

func TestReadiness(t *testing.T) {
	if rec := do(t, Options{DB: newFakeDB()}, http.MethodGet, "/readyz"); rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}

	rec := do(t, Options{DB: brokenDB(errDown)}, http.MethodGet, "/readyz")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if got := decode[api.Error](t, rec); got.Code != "database_unavailable" {
		t.Errorf("code = %q, want database_unavailable", got.Code)
	}
	if strings.Contains(rec.Body.String(), "10.0.0.5") {
		t.Errorf("response leaks the internal error: %s", rec.Body.String())
	}
}

func TestAPIRejectsUnknownPathsAndMethods(t *testing.T) {
	tests := []struct {
		method, target string
		want           int
	}{
		{http.MethodGet, "/api/v1/nope", http.StatusNotFound},
		{http.MethodGet, "/api/", http.StatusNotFound},
		{http.MethodPost, "/healthz", http.StatusMethodNotAllowed},
	}
	for _, tt := range tests {
		rec := do(t, Options{DB: newFakeDB(), UI: testUI}, tt.method, tt.target)
		if rec.Code != tt.want {
			t.Errorf("%s %s: status = %d, want %d", tt.method, tt.target, rec.Code, tt.want)
		}
		if strings.Contains(rec.Body.String(), "<!doctype") {
			t.Errorf("%s %s: answered with the interface", tt.method, tt.target)
		}
	}
}

func TestSecurityHeaders(t *testing.T) {
	rec := do(t, Options{DB: newFakeDB()}, http.MethodGet, "/healthz")
	want := map[string]string{
		"X-Content-Type-Options":       "nosniff",
		"X-Frame-Options":              "DENY",
		"Referrer-Policy":              "no-referrer",
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Cross-Origin-Resource-Policy": "same-origin",
		"Content-Security-Policy":      apiCSP,
		"Cache-Control":                "no-store",
	}
	for name, value := range want {
		if got := rec.Header().Get(name); got != value {
			t.Errorf("%s = %q, want %q", name, got, value)
		}
	}
}

func TestUI(t *testing.T) {
	tests := []struct {
		name, target string
		wantStatus   int
		wantBody     string
		wantCache    string
	}{
		{"index", "/", http.StatusOK, "<!doctype html>", "no-cache"},
		{"client route falls back to index", "/inventory/srv-01", http.StatusOK, "<!doctype html>", "no-cache"},
		{"asset", "/assets/app-1a2b.js", http.StatusOK, "console.log(1)", "public, max-age=31536000, immutable"},
		{"missing asset is not the index", "/assets/gone.js", http.StatusNotFound, "not_found", "no-store"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := do(t, Options{DB: newFakeDB(), UI: testUI}, http.MethodGet, tt.target)
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if !strings.Contains(rec.Body.String(), tt.wantBody) {
				t.Errorf("body = %q, want it to contain %q", rec.Body.String(), tt.wantBody)
			}
			if got := rec.Header().Get("Cache-Control"); got != tt.wantCache {
				t.Errorf("Cache-Control = %q, want %q", got, tt.wantCache)
			}
		})
	}
}

func TestUIPathTraversalIsNeutralised(t *testing.T) {
	rec := do(t, Options{DB: newFakeDB(), UI: testUI}, http.MethodGet, "/../../etc/passwd")
	if rec.Code != http.StatusTemporaryRedirect {
		t.Fatalf("status = %d, want 307", rec.Code)
	}
	if got := rec.Header().Get("Location"); got != "/etc/passwd" {
		t.Errorf("Location = %q, want /etc/passwd", got)
	}
}

func TestUIContentSecurityPolicy(t *testing.T) {
	rec := do(t, Options{DB: newFakeDB(), UI: testUI}, http.MethodGet, "/")
	csp := rec.Header().Get("Content-Security-Policy")
	for _, directive := range []string{"default-src 'none'", "script-src 'self'", "style-src 'self'", "frame-ancestors 'none'", "require-trusted-types-for 'script'"} {
		if !strings.Contains(csp, directive) {
			t.Errorf("CSP %q lacks %q", csp, directive)
		}
	}
	for _, forbidden := range []string{"unsafe-inline", "unsafe-eval", "http:", "https:", "*"} {
		if strings.Contains(csp, forbidden) {
			t.Errorf("CSP %q must not contain %q", csp, forbidden)
		}
	}
}

func TestUINotBuilt(t *testing.T) {
	rec := do(t, Options{DB: newFakeDB(), UI: fstest.MapFS{}}, http.MethodGet, "/")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if got := decode[api.Error](t, rec); got.Code != "ui_not_built" {
		t.Errorf("code = %q, want ui_not_built", got.Code)
	}
}

func TestUIRejectsWrites(t *testing.T) {
	rec := do(t, Options{DB: newFakeDB(), UI: testUI}, http.MethodPost, "/")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", rec.Code)
	}
}
