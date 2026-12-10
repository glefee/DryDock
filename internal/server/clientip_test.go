package server

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestClientIPBelievesOnlyTrustedProxies(t *testing.T) {
	proxies := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("::1/128")}
	for name, c := range map[string]struct {
		peer      string
		forwarded []string
		proxies   []netip.Prefix
		want      string
	}{
		"no proxy configured":           {"192.0.2.7:5000", []string{"203.0.113.9"}, nil, "192.0.2.7"},
		"peer is not a proxy":           {"192.0.2.7:5000", []string{"203.0.113.9"}, proxies, "192.0.2.7"},
		"through the proxy":             {"10.0.0.2:5000", []string{"203.0.113.9"}, proxies, "203.0.113.9"},
		"client writes its own header":  {"10.0.0.2:5000", []string{"198.51.100.1, 203.0.113.9"}, proxies, "203.0.113.9"},
		"two proxies":                   {"10.0.0.2:5000", []string{"203.0.113.9, 10.0.0.3"}, proxies, "203.0.113.9"},
		"several header lines":          {"10.0.0.2:5000", []string{"198.51.100.1", "203.0.113.9"}, proxies, "203.0.113.9"},
		"proxy sent no header":          {"10.0.0.2:5000", nil, proxies, "10.0.0.2"},
		"garbage in the header":         {"10.0.0.2:5000", []string{"203.0.113.9, not-an-ip"}, proxies, "10.0.0.2"},
		"only proxies in the header":    {"10.0.0.2:5000", []string{"10.0.0.4"}, proxies, "10.0.0.2"},
		"IPv6 proxy":                    {"[::1]:5000", []string{"2001:db8::5"}, proxies, "2001:db8::5"},
		"mapped IPv4 address in header": {"10.0.0.2:5000", []string{"::ffff:203.0.113.9"}, proxies, "203.0.113.9"},
	} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		r.RemoteAddr = c.peer
		for _, v := range c.forwarded {
			r.Header.Add("X-Forwarded-For", v)
		}
		if got := clientIP(r, c.proxies); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}
