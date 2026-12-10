package server

import (
	"net/http"
	"strings"
	"testing"

	"drydock/internal/api"
)

func TestMetricsForPrometheus(t *testing.T) {
	a := newApp(t, secureURL)
	session := a.login("oscar")
	created := decode[api.CreatedToken](t, createToken(t, a, session, `{"name":"prometheus","role":"viewer","expiresInDays":30}`, nil))

	if rec := a.do(newRequest(t, http.MethodGet, "/api/v1/metrics")); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous metrics: %d", rec.Code)
	}
	req := newRequest(t, http.MethodGet, "/api/v1/metrics")
	req.Header.Set("Authorization", "Bearer "+created.Secret)
	rec := a.do(req)
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain; version=0.0.4") {
		t.Fatalf("metrics: %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	body := rec.Body.String()
	for _, want := range []string{
		"# TYPE drydock_machines gauge\ndrydock_machines 3\n",
		`drydock_vulnerabilities{severity="critical"} 1`,
		`drydock_vulnerabilities{severity="low"} 0`,
		"drydock_vulnerabilities_exploited 1\n",
		// A machine name cannot break out of its label.
		`drydock_compliance_score{machine="web\"01",profile="p"} 66.7`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics lack %q:\n%s", want, body)
		}
	}
}
