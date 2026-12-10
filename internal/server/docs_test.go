package server

import (
	"net/http"
	"strings"
	"testing"
	"testing/fstest"

	"drydock/internal/api"
)

var testDocs = fstest.MapFS{
	"fr/404.html":                     {Data: []byte("<!doctype html><title>Page introuvable</title>")},
	"fr/drydock/index.html":           {Data: []byte("<!doctype html><title>Présentation</title>")},
	"fr/drydock/dev/plan.html":        {Data: []byte("<!doctype html><title>Plan</title>")},
	"fr/_/css/docs.css":               {Data: []byte("body{}")},
	"en/404.html":                     {Data: []byte("<!doctype html><title>Page not found</title>")},
	"en/drydock/index.html":           {Data: []byte("<!doctype html><title>Overview</title>")},
	"en/drydock/dev/plan.html":        {Data: []byte("<!doctype html><title>Plan</title>")},
	"en/drydock/security/secret.html": {Data: []byte("<!doctype html>")},
}

func TestDocsServesPages(t *testing.T) {
	a := newApp(t, secureURL)
	session := a.login("victor")
	tests := []struct {
		target, want string
	}{
		{"/docs/fr/drydock/", "Présentation"},
		{"/docs/fr/drydock/dev/plan.html", "Plan"},
		{"/docs/en/drydock/", "Overview"},
		{"/docs/fr/_/css/docs.css", "body{}"},
	}
	for _, tt := range tests {
		rec := a.get(session, tt.target)
		if rec.Code != http.StatusOK {
			t.Errorf("%s: status = %d, want 200", tt.target, rec.Code)
			continue
		}
		if !strings.Contains(rec.Body.String(), tt.want) {
			t.Errorf("%s: body = %q, want it to contain %q", tt.target, rec.Body.String(), tt.want)
		}
		if got := rec.Header().Get("Content-Security-Policy"); got != uiCSP {
			t.Errorf("%s: CSP = %q, want the interface policy", tt.target, got)
		}
	}
}

func TestDocsCanonicalisesIndexPages(t *testing.T) {
	a := newApp(t, secureURL)
	rec := a.get(a.login("victor"), "/docs/fr/drydock/index.html")
	if rec.Code != http.StatusMovedPermanently {
		t.Fatalf("status = %d, want 301", rec.Code)
	}
	if got := rec.Header().Get("Location"); got != "./" {
		t.Errorf("Location = %q, want ./", got)
	}
}

func TestDocsRedirects(t *testing.T) {
	tests := []struct {
		target, acceptLanguage, want string
	}{
		{"/docs", "fr-FR,fr;q=0.9,en;q=0.8", "/docs/fr/drydock/"},
		{"/docs/", "en-US,en;q=0.9", "/docs/en/drydock/"},
		{"/docs/", "de-DE,de;q=0.9", "/docs/en/drydock/"},
		{"/docs/", "", "/docs/en/drydock/"},
		{"/docs/", "de, fr;q=0.5", "/docs/fr/drydock/"},
		{"/docs/fr", "en", "/docs/fr/drydock/"},
		{"/docs/fr/", "en", "/docs/fr/drydock/"},
		{"/docs/zz/drydock/", "fr", "/docs/fr/drydock/"},
	}
	a := newApp(t, secureURL)
	session := a.login("victor")
	for _, tt := range tests {
		req := newRequest(t, http.MethodGet, tt.target)
		req.Header.Set("Accept-Language", tt.acceptLanguage)
		req.AddCookie(session)
		rec := a.do(req)
		if rec.Code != http.StatusFound {
			t.Errorf("%s (%q): status = %d, want 302", tt.target, tt.acceptLanguage, rec.Code)
			continue
		}
		if got := rec.Header().Get("Location"); got != tt.want {
			t.Errorf("%s (%q): Location = %q, want %q", tt.target, tt.acceptLanguage, got, tt.want)
		}
	}
}

func TestDocsNotFoundUsesTheLocalisedPage(t *testing.T) {
	a := newApp(t, secureURL)
	rec := a.get(a.login("victor"), "/docs/fr/drydock/nope.html")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Page introuvable") {
		t.Errorf("body = %q, want the French not-found page", rec.Body.String())
	}
}

func TestDocsNotBuilt(t *testing.T) {
	a := newApp(t, secureURL)
	session := a.login("victor")
	a.handler = Handler(Options{Version: "test", DB: a.db, Docs: fstest.MapFS{}, Login: testLogin, Roles: testRoles})
	rec := a.get(session, "/docs/fr/drydock/")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if got := decode[api.Error](t, rec); got.Code != "docs_not_built" {
		t.Errorf("code = %q, want docs_not_built", got.Code)
	}
}

func TestDocsNeedASession(t *testing.T) {
	a := newApp(t, secureURL)
	for target, want := range map[string]string{
		"/docs":                          "/auth/login?return=%2Fdocs",
		"/docs/fr/drydock/dev/plan.html": "/auth/login?return=%2Fdocs%2Ffr%2Fdrydock%2Fdev%2Fplan.html",
		"/docs/fr/_/css/docs.css":        "/auth/login?return=%2Fdocs%2Ffr%2F_%2Fcss%2Fdocs.css",
	} {
		rec := a.get(nil, target)
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != want {
			t.Errorf("%s: status = %d, location = %q; want a redirect to %q", target, rec.Code, rec.Header().Get("Location"), want)
		}
		if strings.Contains(rec.Body.String(), "<!doctype") {
			t.Errorf("%s: the page was served without a session", target)
		}
	}
}

func TestDocsRejectsWrites(t *testing.T) {
	a := newApp(t, secureURL)
	req := newRequest(t, http.MethodPost, "/docs/fr/drydock/")
	req.AddCookie(a.login("victor"))
	rec := a.do(req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", rec.Code)
	}
}

func TestPreferredDocsLanguage(t *testing.T) {
	tests := []struct {
		header, want string
	}{
		{"", "en"},
		{"fr", "fr"},
		{"FR-ca", "fr"},
		{"en-GB,fr;q=0.9", "en"},
		{"es,pt;q=0.9", "en"},
		{" de ; q=1 , fr ", "fr"},
		{"*", "en"},
		{"fr;q=0,en", "fr"},
		{strings.Repeat(",", 5000), "en"},
	}
	for _, tt := range tests {
		if got := preferredDocsLanguage(tt.header); got != tt.want {
			t.Errorf("preferredDocsLanguage(%.20q) = %q, want %q", tt.header, got, tt.want)
		}
	}
}
