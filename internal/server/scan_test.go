package server

import (
	"context"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"drydock/internal/api"
	"drydock/internal/netscan"
)

func TestScanProposesUnknownMachinesOnly(t *testing.T) {
	a := newApp(t, "https://drydock.example.com")
	admin := a.login("alice")
	identity := newIdentity(t, a, admin, "prod")
	for name, address := range map[string]string{"srv-01": "10.0.0.5", "srv-02": "db.example.com"} {
		if rec := a.send(admin, http.MethodPost, "/api/v1/machines", machineBody(identity, map[string]any{"name": name, "address": address})); rec.Code != http.StatusCreated {
			t.Fatalf("create machine: status = %d, body = %s", rec.Code, rec.Body.String())
		}
	}

	var tried []netip.Addr
	a.scan = func(_ context.Context, addresses []netip.Addr, port int) []netscan.Host {
		tried = addresses
		if port != 2222 {
			t.Errorf("port = %d, want 2222", port)
		}
		return []netscan.Host{
			{Address: "10.0.0.5", Banner: "SSH-2.0-OpenSSH_9.9"},
			{Address: "10.0.0.6", Banner: "SSH-2.0-OpenSSH_9.9", Name: "DB.example.com"},
			{Address: "10.0.0.7", Banner: "SSH-2.0-OpenSSH_8.7", Name: "web-07.example.com"},
			{Address: "10.0.0.8", Banner: "SSH-2.0-dropbear", Name: "<script>alert(1)</script>"},
		}
	}

	rec := a.send(admin, http.MethodPost, "/api/v1/scans", map[string]any{"range": " 10.0.0.0/29 ", "port": 2222})
	if rec.Code != http.StatusOK {
		t.Fatalf("scan: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	result := decode[api.ScanResult](t, rec)
	if result.Scanned != 6 || len(tried) != 6 || result.Range != "10.0.0.0/29" || len(result.Hosts) != 4 {
		t.Fatalf("result = %+v", result)
	}
	if h := result.Hosts[0]; h.Machine == nil || h.Machine.Name != "srv-01" {
		t.Errorf("a machine known by its address is not recognised: %+v", h)
	}
	if h := result.Hosts[1]; h.Machine == nil || h.Machine.Name != "srv-02" {
		t.Errorf("a machine known by its host name is not recognised: %+v", h)
	}
	if h := result.Hosts[2]; h.Machine != nil || h.Name == nil || *h.Name != "web-07.example.com" {
		t.Errorf("unknown host: %+v", h)
	}
	if h := result.Hosts[3]; h.Machine != nil || h.Name != nil {
		t.Errorf("an invalid reverse name was kept: %+v", h)
	}

	if machines := decode[[]api.Machine](t, a.get(admin, "/api/v1/machines")); len(machines) != 2 {
		t.Errorf("a scan registered machines: %d", len(machines))
	}
	events := a.db.events("inventory.scan")
	if len(events) != 1 || events[0].Target != "10.0.0.0/29" || events[0].Detail["addresses"] != "6" || events[0].Detail["port"] != "2222" {
		t.Errorf("audit events = %+v", events)
	}
}

func TestScanRefusesWhatItMayNotReach(t *testing.T) {
	a := newApp(t, "https://drydock.example.com")
	admin := a.login("alice")
	a.scan = func(context.Context, []netip.Addr, int) []netscan.Host {
		t.Error("a refused range was scanned")
		return nil
	}
	cases := []struct {
		body map[string]any
		code string
	}{
		{map[string]any{"range": "8.8.8.0/24"}, "range_not_allowed"},
		{map[string]any{"range": "127.0.0.1"}, "range_not_allowed"},
		{map[string]any{"range": "169.254.169.254"}, "range_not_allowed"},
		{map[string]any{"range": "10.0.0.0/16"}, "range_too_large"},
		{map[string]any{"range": "internal.example.com"}, "invalid_range"},
		{map[string]any{"range": "10.0.0.0/24", "port": 0}, "invalid_address"},
	}
	for _, c := range cases {
		rec := a.send(admin, http.MethodPost, "/api/v1/scans", c.body)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), c.code) {
			t.Errorf("%v: status = %d, body = %s, want %s", c.body, rec.Code, rec.Body.String(), c.code)
		}
	}
	if events := a.db.events("inventory.scan"); len(events) != 0 {
		t.Errorf("refused scans were recorded as run: %+v", events)
	}
}

func TestScanIsForAdministrators(t *testing.T) {
	a := newApp(t, "https://drydock.example.com")
	a.scan = func(context.Context, []netip.Addr, int) []netscan.Host {
		t.Error("a scan ran without the right to")
		return nil
	}
	for _, user := range []string{"oscar", "victor"} {
		rec := a.send(a.login(user), http.MethodPost, "/api/v1/scans", map[string]any{"range": "10.0.0.0/24"})
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s: status = %d, want 403", user, rec.Code)
		}
	}
}

func TestOneScanAtATime(t *testing.T) {
	a := newApp(t, "https://drydock.example.com")
	admin := a.login("alice")
	started, release := make(chan struct{}), make(chan struct{})
	a.scan = func(context.Context, []netip.Addr, int) []netscan.Host {
		close(started)
		<-release
		return nil
	}
	done := make(chan int)
	go func() {
		done <- a.send(admin, http.MethodPost, "/api/v1/scans", map[string]any{"range": "10.0.0.0/24"}).Code
	}()
	<-started
	rec := a.send(admin, http.MethodPost, "/api/v1/scans", map[string]any{"range": "10.0.1.0/24"})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "scan_running") {
		t.Errorf("second scan: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	close(release)
	if code := <-done; code != http.StatusOK {
		t.Errorf("first scan: status = %d", code)
	}
}
