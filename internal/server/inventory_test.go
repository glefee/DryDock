package server

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"drydock/internal/api"
	"drydock/internal/sshprobe"
	"drydock/internal/sshtest"
)

func (a *app) send(session *http.Cookie, method, target string, body any) *httptest.ResponseRecorder {
	a.t.Helper()
	var reader *strings.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			a.t.Fatal(err)
		}
		reader = strings.NewReader(string(raw))
	} else {
		reader = strings.NewReader("")
	}
	req := httptest.NewRequestWithContext(a.t.Context(), method, target, reader)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if session != nil {
		req.AddCookie(session)
	}
	return a.do(req)
}

func newIdentity(t *testing.T, a *app, admin *http.Cookie, name string) api.Identity {
	t.Helper()
	rec := a.send(admin, http.MethodPost, "/api/v1/identities", map[string]string{"name": name})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create identity: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	return decode[api.Identity](t, rec)
}

func TestIdentityKeepsItsPrivateKeySecret(t *testing.T) {
	a := newApp(t, secureURL)
	admin := a.login("alice")
	rec := a.send(admin, http.MethodPost, "/api/v1/identities", map[string]string{"name": "prod"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	identity := decode[api.Identity](t, rec)
	if !strings.HasPrefix(identity.PublicKey, "ssh-ed25519 ") || !strings.HasPrefix(identity.Fingerprint, "SHA256:") {
		t.Errorf("unexpected identity: %+v", identity)
	}
	list := a.get(admin, "/api/v1/identities")
	for _, body := range []string{rec.Body.String(), list.Body.String()} {
		if strings.Contains(body, "PRIVATE KEY") {
			t.Error("a response contains the private key")
		}
	}
	sealed := a.db.inv.sealed[identity.Id]
	if len(sealed) == 0 || strings.Contains(string(sealed), "PRIVATE KEY") {
		t.Error("the private key is stored in clear")
	}
	if events := a.db.events("identity.create"); len(events) != 1 || strings.Contains(events[0].Detail["fingerprint"], "PRIVATE") {
		t.Errorf("unexpected audit events: %+v", events)
	}
}

func TestIdentityImportAndValidation(t *testing.T) {
	a := newApp(t, secureURL)
	admin := a.login("alice")
	tests := []struct {
		name string
		body map[string]string
		want int
	}{
		{"not a key", map[string]string{"name": "x", "privateKey": "hello"}, http.StatusBadRequest},
		{"empty name", map[string]string{"name": "  "}, http.StatusBadRequest},
		{"name with markup", map[string]string{"name": "<script>"}, http.StatusBadRequest},
		{"generated", map[string]string{"name": "prod"}, http.StatusCreated},
		{"duplicate name", map[string]string{"name": "prod"}, http.StatusConflict},
	}
	for _, tt := range tests {
		if rec := a.send(admin, http.MethodPost, "/api/v1/identities", tt.body); rec.Code != tt.want {
			t.Errorf("%s: status = %d, want %d (%s)", tt.name, rec.Code, tt.want, rec.Body.String())
		}
	}
}

func TestIdentityAdministrationIsForAdministrators(t *testing.T) {
	a := newApp(t, secureURL)
	identity := newIdentity(t, a, a.login("alice"), "prod")
	operator, viewer := a.login("oscar"), a.login("victor")

	if rec := a.send(operator, http.MethodPost, "/api/v1/identities", map[string]string{"name": "x"}); rec.Code != http.StatusForbidden {
		t.Errorf("operator created an identity: %d", rec.Code)
	}
	if rec := a.send(operator, http.MethodDelete, "/api/v1/identities/"+identity.Id.String(), nil); rec.Code != http.StatusForbidden {
		t.Errorf("operator deleted an identity: %d", rec.Code)
	}
	if rec := a.get(operator, "/api/v1/identities"); rec.Code != http.StatusOK {
		t.Errorf("operator cannot list identities: %d", rec.Code)
	}
	if rec := a.get(viewer, "/api/v1/identities"); rec.Code != http.StatusForbidden {
		t.Errorf("viewer listed identities: %d", rec.Code)
	}
}

func machineBody(identity api.Identity, overrides map[string]any) map[string]any {
	body := map[string]any{"name": "srv-01", "address": "10.0.0.5", "username": "drydock", "identityId": identity.Id}
	for k, v := range overrides {
		body[k] = v
	}
	return body
}

func TestMachineValidation(t *testing.T) {
	a := newApp(t, secureURL)
	identity := newIdentity(t, a, a.login("alice"), "prod")
	operator := a.login("oscar")
	tests := []struct {
		name      string
		overrides map[string]any
		want      int
		code      string
	}{
		{"root account", map[string]any{"username": "root"}, 400, "invalid_username"},
		{"account with a shell character", map[string]any{"username": "a;id"}, 400, "invalid_username"},
		{"address with a command", map[string]any{"address": "10.0.0.5; rm -rf /"}, 400, "invalid_address"},
		{"address with an option", map[string]any{"address": "-oProxyCommand=id"}, 400, "invalid_address"},
		{"empty address", map[string]any{"address": ""}, 400, "invalid_address"},
		{"port zero", map[string]any{"port": 0}, 400, "invalid_address"},
		{"port too high", map[string]any{"port": 70000}, 400, "invalid_address"},
		{"name with markup", map[string]any{"name": "<img src=x>"}, 400, "invalid_name"},
		{"tag with a space", map[string]any{"tags": []string{"prod web"}}, 400, "invalid_tag"},
		{"unknown identity", map[string]any{"identityId": "7b0c2f0e-52f1-4f0a-9d0f-6d1f3a2b4c5d"}, 400, "invalid_reference"},
		{"unknown group", map[string]any{"groupIds": []string{"7b0c2f0e-52f1-4f0a-9d0f-6d1f3a2b4c5d"}}, 400, "invalid_reference"},
		{"host name", map[string]any{"name": "a", "address": "srv-01.example.org"}, 201, ""},
		{"ipv6", map[string]any{"name": "b", "address": "2001:db8::1", "tags": []string{"Prod", "prod", "web"}}, 201, ""},
		{"duplicate name", map[string]any{"name": "A"}, 409, "conflict"},
	}
	for _, tt := range tests {
		rec := a.send(operator, http.MethodPost, "/api/v1/machines", machineBody(identity, tt.overrides))
		if rec.Code != tt.want {
			t.Errorf("%s: status = %d, want %d (%s)", tt.name, rec.Code, tt.want, rec.Body.String())
			continue
		}
		if tt.code != "" && decode[api.Error](t, rec).Code != tt.code {
			t.Errorf("%s: code = %q, want %q", tt.name, decode[api.Error](t, rec).Code, tt.code)
		}
	}
	machines := decode[[]api.Machine](t, a.get(operator, "/api/v1/machines?tag=prod"))
	if len(machines) != 1 || len(machines[0].Tags) != 2 {
		t.Errorf("tags are not normalised and deduplicated: %+v", machines)
	}
}

func TestMachineRights(t *testing.T) {
	a := newApp(t, secureURL)
	identity := newIdentity(t, a, a.login("alice"), "prod")
	viewer, operator := a.login("victor"), a.login("oscar")

	if rec := a.send(viewer, http.MethodPost, "/api/v1/machines", machineBody(identity, nil)); rec.Code != http.StatusForbidden {
		t.Errorf("viewer created a machine: %d", rec.Code)
	}
	created := a.send(operator, http.MethodPost, "/api/v1/machines", machineBody(identity, nil))
	if created.Code != http.StatusCreated {
		t.Fatalf("status = %d", created.Code)
	}
	id := decode[api.Machine](t, created).Id.String()
	if rec := a.get(viewer, "/api/v1/machines/"+id); rec.Code != http.StatusOK {
		t.Errorf("viewer cannot read a machine: %d", rec.Code)
	}
	for _, target := range []string{"/api/v1/machines/" + id + "/probe"} {
		if rec := a.send(viewer, http.MethodPost, target, nil); rec.Code != http.StatusForbidden {
			t.Errorf("viewer called %s: %d", target, rec.Code)
		}
	}
	if rec := a.send(viewer, http.MethodDelete, "/api/v1/machines/"+id, nil); rec.Code != http.StatusForbidden {
		t.Errorf("viewer archived a machine: %d", rec.Code)
	}
	if rec := a.send(a.login("alice"), http.MethodDelete, "/api/v1/identities/"+identity.Id.String(), nil); rec.Code != http.StatusConflict {
		t.Errorf("an identity in use was deleted: %d", rec.Code)
	}
	if rec := a.send(operator, http.MethodDelete, "/api/v1/machines/"+id, nil); rec.Code != http.StatusNoContent {
		t.Errorf("archive: status = %d", rec.Code)
	}
	if rec := a.get(viewer, "/api/v1/machines/"+id); rec.Code != http.StatusNotFound {
		t.Errorf("an archived machine is still served: %d", rec.Code)
	}
}

// register adds a machine pointing at an SSH test server that accepts the
// identity's key.
func register(t *testing.T, a *app, operator *http.Cookie, identity api.Identity, sudo string) api.Machine {
	t.Helper()
	server, err := sshtest.Start("127.0.0.1:0", sshtest.Rocky("drydock", identity.PublicKey, sudo))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	host, port, _ := net.SplitHostPort(server.Addr())
	portNumber, _ := strconv.Atoi(port)
	rec := a.send(operator, http.MethodPost, "/api/v1/machines", machineBody(identity, map[string]any{"address": host, "port": portNumber}))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create machine: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	return decode[api.Machine](t, rec)
}

func TestProbeRequiresATrustedHostKeyFirst(t *testing.T) {
	a := newApp(t, secureURL)
	identity := newIdentity(t, a, a.login("alice"), "prod")
	operator := a.login("oscar")
	machine := register(t, a, operator, identity, "audit")
	base := "/api/v1/machines/" + machine.Id.String()

	first := decode[api.Machine](t, a.send(operator, http.MethodPost, base+"/probe", nil))
	if first.Status != "host_key_unverified" || first.PresentedHostKey == nil || first.TrustedHostKey != nil {
		t.Fatalf("first probe: %+v", first)
	}
	if first.Facts.OsName != "" || first.SudoProfile != "none" {
		t.Errorf("facts were collected before the host key was trusted: %+v", first)
	}

	if rec := a.send(operator, http.MethodPut, base+"/host-key", map[string]string{"fingerprint": "SHA256:forged"}); rec.Code != http.StatusConflict {
		t.Errorf("a fingerprint that was not presented was trusted: %d", rec.Code)
	}
	if rec := a.send(a.login("victor"), http.MethodPut, base+"/host-key", map[string]string{"fingerprint": *first.PresentedHostKey}); rec.Code != http.StatusForbidden {
		t.Errorf("a viewer trusted a host key: %d", rec.Code)
	}
	trusted := a.send(operator, http.MethodPut, base+"/host-key", map[string]string{"fingerprint": *first.PresentedHostKey})
	if trusted.Code != http.StatusOK || decode[api.Machine](t, trusted).TrustedHostKey == nil {
		t.Fatalf("trust: status = %d, body = %s", trusted.Code, trusted.Body.String())
	}

	second := decode[api.Machine](t, a.send(operator, http.MethodPost, base+"/probe", nil))
	if second.Status != "ok" || second.SudoProfile != "audit" {
		t.Fatalf("second probe: %+v", second)
	}
	if second.Facts.OsName != "Rocky Linux" || second.Facts.OsVersion != "9.8" || second.Facts.Arch != "x86_64" {
		t.Errorf("facts = %+v", second.Facts)
	}
	if len(a.db.events("machine.probe")) != 2 || len(a.db.events("machine.trust_host_key")) != 1 {
		t.Error("probes and the trust decision must be audited")
	}
}

func TestProbeDetectsAChangedHostKey(t *testing.T) {
	a := newApp(t, secureURL)
	identity := newIdentity(t, a, a.login("alice"), "prod")
	operator := a.login("oscar")
	machine := register(t, a, operator, identity, "remediation")
	base := "/api/v1/machines/" + machine.Id.String()

	first := decode[api.Machine](t, a.send(operator, http.MethodPost, base+"/probe", nil))
	a.send(operator, http.MethodPut, base+"/host-key", map[string]string{"fingerprint": *first.PresentedHostKey})
	ok := decode[api.Machine](t, a.send(operator, http.MethodPost, base+"/probe", nil))
	if ok.Status != "ok" || ok.SudoProfile != "remediation" {
		t.Fatalf("probe: %+v", ok)
	}

	// Another server answers at the machine's address, with another host key.
	impostor, err := sshtest.Start("127.0.0.1:0", sshtest.Rocky("drydock", identity.PublicKey, "remediation"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(impostor.Close)
	host, port, _ := net.SplitHostPort(impostor.Addr())
	portNumber, _ := strconv.Atoi(port)
	a.send(operator, http.MethodPut, base, machineBody(identity, map[string]any{"name": "srv-01", "address": host, "port": portNumber}))

	changed := decode[api.Machine](t, a.send(operator, http.MethodPost, base+"/probe", nil))
	if changed.Status != "host_key_mismatch" {
		t.Fatalf("status = %s, want host_key_mismatch", changed.Status)
	}
	if *changed.TrustedHostKey != *ok.TrustedHostKey || *changed.PresentedHostKey == *changed.TrustedHostKey {
		t.Errorf("the trusted key changed, or the new key was not reported: %+v", changed)
	}
	if changed.Facts.OsName != "Rocky Linux" || changed.SudoProfile != "remediation" {
		t.Errorf("the last known facts were lost: %+v", changed)
	}
}

func TestProbeReportsAuthenticationFailure(t *testing.T) {
	a := newApp(t, secureURL)
	admin := a.login("alice")
	identity, other := newIdentity(t, a, admin, "prod"), newIdentity(t, a, admin, "other")
	machine := register(t, a, admin, identity, "audit")
	base := "/api/v1/machines/" + machine.Id.String()
	first := decode[api.Machine](t, a.send(admin, http.MethodPost, base+"/probe", nil))
	a.send(admin, http.MethodPut, base+"/host-key", map[string]string{"fingerprint": *first.PresentedHostKey})

	a.send(admin, http.MethodPut, base, machineBody(other, map[string]any{"name": "srv-01", "address": machine.Address, "port": machine.Port}))
	if got := decode[api.Machine](t, a.send(admin, http.MethodPost, base+"/probe", nil)); got.Status != "auth_failed" {
		t.Errorf("status = %s, want auth_failed", got.Status)
	}
}

func TestGroups(t *testing.T) {
	a := newApp(t, secureURL)
	identity := newIdentity(t, a, a.login("alice"), "prod")
	operator := a.login("oscar")

	rec := a.send(operator, http.MethodPost, "/api/v1/groups", map[string]string{"name": "Production web", "description": "Front ends"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	group := decode[api.Group](t, rec)
	for name, want := range map[string]int{"Bases de données": 201, "Réseau d’accès": 201, "<b>x</b>": 400, "a/b": 400, "": 400} {
		if rec := a.send(operator, http.MethodPost, "/api/v1/groups", map[string]string{"name": name}); rec.Code != want {
			t.Errorf("group name %q: status = %d, want %d", name, rec.Code, want)
		}
	}
	if rec := a.send(operator, http.MethodPost, "/api/v1/groups", map[string]string{"name": "Production web"}); rec.Code != http.StatusConflict {
		t.Errorf("duplicate group: %d", rec.Code)
	}
	if rec := a.send(a.login("victor"), http.MethodPost, "/api/v1/groups", map[string]string{"name": "x"}); rec.Code != http.StatusForbidden {
		t.Errorf("viewer created a group: %d", rec.Code)
	}

	created := a.send(operator, http.MethodPost, "/api/v1/machines", machineBody(identity, map[string]any{"groupIds": []string{group.Id.String()}}))
	machine := decode[api.Machine](t, created)
	if len(machine.Groups) != 1 || machine.Groups[0].Name != "Production web" {
		t.Errorf("groups = %+v", machine.Groups)
	}
	if rec := a.send(operator, http.MethodDelete, "/api/v1/groups/"+group.Id.String(), nil); rec.Code != http.StatusNoContent {
		t.Errorf("delete group: %d", rec.Code)
	}
}

func TestCertifiedIdentityReachesMachinesThatTrustTheAuthority(t *testing.T) {
	a := newApp(t, secureURL)
	admin, operator := a.login("alice"), a.login("oscar")
	identity := newIdentity(t, a, admin, "prod")
	certificate := "/api/v1/identities/" + identity.Id.String() + "/certificate"

	if rec := a.send(admin, http.MethodPut, certificate, map[string]bool{"certified": true}); rec.Code != http.StatusConflict {
		t.Errorf("certified without an authority: %d", rec.Code)
	}
	if rec := a.send(operator, http.MethodGet, "/api/v1/ssh-authority", nil); rec.Code != http.StatusNoContent {
		t.Errorf("no authority: %d", rec.Code)
	}
	if rec := a.send(operator, http.MethodPost, "/api/v1/ssh-authority", nil); rec.Code != http.StatusForbidden {
		t.Errorf("an operator created the authority: %d", rec.Code)
	}
	rec := a.send(admin, http.MethodPost, "/api/v1/ssh-authority", nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create authority: %d %s", rec.Code, rec.Body.String())
	}
	authority := decode[api.SSHAuthority](t, rec)
	if strings.Contains(rec.Body.String(), "PRIVATE") || !strings.HasPrefix(authority.PublicKey, "ssh-ed25519 ") {
		t.Fatalf("authority = %s", rec.Body.String())
	}
	if rec := a.send(admin, http.MethodPost, "/api/v1/ssh-authority", nil); rec.Code != http.StatusConflict {
		t.Errorf("second authority: %d", rec.Code)
	}
	if got := decode[api.SSHAuthority](t, a.send(operator, http.MethodGet, "/api/v1/ssh-authority", nil)); got.Fingerprint != authority.Fingerprint {
		t.Errorf("read authority = %+v", got)
	}

	// The machine trusts the authority and has no authorized key for Drydock.
	_, other, _ := sshprobe.GenerateKey("someone-else")
	machineSpec := sshtest.Rocky("drydock", other, "audit")
	machineSpec.UserCA = authority.PublicKey
	server, err := sshtest.Start("127.0.0.1:0", machineSpec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	host, port, _ := net.SplitHostPort(server.Addr())
	portNumber, _ := strconv.Atoi(port)
	machine := decode[api.Machine](t, a.send(operator, http.MethodPost, "/api/v1/machines", machineBody(identity, map[string]any{"address": host, "port": portNumber})))
	base := "/api/v1/machines/" + machine.Id.String()
	first := decode[api.Machine](t, a.send(operator, http.MethodPost, base+"/probe", nil))
	a.send(operator, http.MethodPut, base+"/host-key", map[string]string{"fingerprint": *first.PresentedHostKey})
	if got := decode[api.Machine](t, a.send(operator, http.MethodPost, base+"/probe", nil)); got.Status != "auth_failed" {
		t.Fatalf("plain key: %s", got.Status)
	}

	if rec := a.send(operator, http.MethodPut, certificate, map[string]bool{"certified": true}); rec.Code != http.StatusForbidden {
		t.Errorf("an operator certified an identity: %d", rec.Code)
	}
	if got := decode[api.Identity](t, a.send(admin, http.MethodPut, certificate, map[string]bool{"certified": true})); !got.Certified {
		t.Fatalf("identity = %+v", got)
	}
	if got := decode[api.Machine](t, a.send(operator, http.MethodPost, base+"/probe", nil)); got.Status != "ok" || got.SudoProfile != "audit" {
		t.Errorf("certificate: %+v", got)
	}
	if len(a.db.events("ssh_authority.create")) != 1 || len(a.db.events("identity.certificate")) != 1 {
		t.Error("the authority and the certification must be audited")
	}
}
