package source

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func byName(hosts []Host) map[string]Host {
	m := map[string]Host{}
	for _, h := range hosts {
		m[h.Name] = h
	}
	return m
}

func codeOf(err error) string {
	var failure *Error
	if errors.As(err, &failure) {
		return failure.Code
	}
	return ""
}

const iniInventory = `
# production
bastion ansible_host=192.0.2.1 ansible_user=root ansible_password=hunter2
old.example.com:2222

[web]
web[01:02].example.com ansible_port=2200

[db]
db-a ansible_host=192.0.2.20

[db:vars]
ansible_port=2022
ansible_user=postgres

[prod:children]
web
db
`

func TestParseAnsibleINI(t *testing.T) {
	hosts, err := ParseAnsible([]byte(iniInventory))
	if err != nil {
		t.Fatal(err)
	}
	got := byName(hosts)
	if len(got) != 5 {
		t.Fatalf("hosts = %d, want 5: %v", len(got), hosts)
	}
	want := map[string]Host{
		"bastion":           {Ref: "bastion", Name: "bastion", Address: "192.0.2.1"},
		"old.example.com":   {Ref: "old.example.com", Name: "old.example.com", Address: "old.example.com", Port: 2222},
		"web01.example.com": {Ref: "web01.example.com", Name: "web01.example.com", Address: "web01.example.com", Port: 2200, Groups: []string{"web", "prod"}},
		"web02.example.com": {Ref: "web02.example.com", Name: "web02.example.com", Address: "web02.example.com", Port: 2200, Groups: []string{"web", "prod"}},
		"db-a":              {Ref: "db-a", Name: "db-a", Address: "192.0.2.20", Port: 2022, Groups: []string{"db", "prod"}},
	}
	for name, w := range want {
		if !reflect.DeepEqual(got[name], w) {
			t.Errorf("%s = %+v, want %+v", name, got[name], w)
		}
	}
}

const yamlInventory = `
all:
  vars:
    ansible_port: 22
    ansible_password: hunter2
  hosts:
    lonely:
  children:
    prod:
      children:
        web:
          hosts:
            web[1:2]:
            templated:
              ansible_host: "{{ lookup('env', 'HOST') }}"
        db:
          vars:
            ansible_port: "5022"
          hosts:
            db1:
              ansible_host: 192.0.2.30
`

func TestParseAnsibleYAML(t *testing.T) {
	hosts, err := ParseAnsible([]byte(yamlInventory))
	if err != nil {
		t.Fatal(err)
	}
	got := byName(hosts)
	if len(got) != 5 {
		t.Fatalf("hosts = %d, want 5: %v", len(got), hosts)
	}
	if h := got["db1"]; h.Address != "192.0.2.30" || h.Port != 5022 || !reflect.DeepEqual(h.Groups, []string{"db", "prod"}) {
		t.Errorf("db1 = %+v", h)
	}
	if h := got["web2"]; h.Port != 22 || !reflect.DeepEqual(h.Groups, []string{"web", "prod"}) {
		t.Errorf("web2 = %+v", h)
	}
	if h := got["templated"]; h.Address != "templated" {
		t.Errorf("a templated address must be ignored: %+v", h)
	}
	if h := got["lonely"]; h.Groups != nil || h.Port != 22 {
		t.Errorf("lonely = %+v", h)
	}
}

func TestParseAnsibleKeepsNoSecret(t *testing.T) {
	for _, inventory := range []string{iniInventory, yamlInventory} {
		hosts, err := ParseAnsible([]byte(inventory))
		if err != nil {
			t.Fatal(err)
		}
		stored, _ := json.Marshal(hosts)
		if strings.Contains(string(stored), "hunter2") || strings.Contains(string(stored), "root") || strings.Contains(string(stored), "postgres") {
			t.Errorf("an account or a password was kept: %s", stored)
		}
	}
}

func TestParseAnsibleRejects(t *testing.T) {
	for name, inventory := range map[string]string{
		"empty":         "",
		"no host":       "[web]\n",
		"huge range":    "n[1:99999]\n",
		"open range":    "n[1:3\n",
		"bad section":   "[web:nope]\nhost\n",
		"nested ranges": "n[1:100]-[1:100]\n",
	} {
		if _, err := ParseAnsible([]byte(inventory)); codeOf(err) != CodeInvalidInventory {
			t.Errorf("%s: err = %v, want %s", name, err, CodeInvalidInventory)
		}
	}
}

func TestClean(t *testing.T) {
	hosts, rejected := Clean([]Host{
		{Ref: "1", Name: "web-01", Address: "192.0.2.1", Tags: []string{"Linux", "Rocky 9", "linux", "!!"}, Groups: []string{"Bases de données", "<script>"}},
		{Ref: "2", Name: "<img src=x>", Address: "192.0.2.2"},
		{Ref: "3", Name: "bad-address", Address: "192.0.2.3; id"},
		{Ref: "4", Name: "bad-port", Address: "192.0.2.4", Port: 70000},
		{Ref: "5", Name: "WEB-01", Address: "192.0.2.5"},
		{Ref: "1", Name: "same-ref", Address: "192.0.2.6"},
	})
	if len(hosts) != 1 {
		t.Fatalf("kept = %+v", hosts)
	}
	if !reflect.DeepEqual(hosts[0].Tags, []string{"linux", "rocky-9"}) || !reflect.DeepEqual(hosts[0].Groups, []string{"Bases de données"}) {
		t.Errorf("tags = %v, groups = %v", hosts[0].Tags, hosts[0].Groups)
	}
	reasons := map[string]string{}
	for _, r := range rejected {
		reasons[r.Name] = r.Reason
	}
	want := map[string]string{
		"<img src=x>": "invalid_name", "bad-address": "invalid_address", "bad-port": "invalid_port",
		"WEB-01": "duplicate", "same-ref": "duplicate",
	}
	if !reflect.DeepEqual(reasons, want) {
		t.Errorf("rejected = %v, want %v", reasons, want)
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name   string
		kind   string
		cfg    Config
		secret bool
		ok     bool
	}{
		{"ansible by url", KindAnsible, Config{URL: "https://git.example.com/raw/hosts.yml"}, false, true},
		{"ansible uploaded", KindAnsible, Config{Hosts: []Host{{Ref: "a", Name: "a", Address: "a"}}}, false, true},
		{"ansible with nothing", KindAnsible, Config{}, false, false},
		{"plain http", KindNetBox, Config{URL: "http://netbox.example.com"}, true, false},
		{"http on loopback", KindNetBox, Config{URL: "http://127.0.0.1:8000"}, true, true},
		{"credentials in the address", KindNetBox, Config{URL: "https://user@netbox.example.com"}, true, false},
		{"file scheme", KindAnsible, Config{URL: "file:///etc/passwd"}, false, false},
		{"netbox without token", KindNetBox, Config{URL: "https://netbox.example.com"}, false, false},
		{"netbox bad filter", KindNetBox, Config{URL: "https://netbox.example.com", Filter: "a=%zz"}, true, false},
		{"opennebula without account", KindOpenNebula, Config{URL: "https://one.example.com/RPC2"}, true, false},
		{"freeipa", KindFreeIPA, Config{URL: "https://ipa.example.com", Account: "drydock"}, true, true},
		{"bad certificate authority", KindFreeIPA, Config{URL: "https://ipa.example.com", Account: "drydock", CACertificate: "nope"}, true, false},
		{"unknown kind", "ldap", Config{URL: "https://example.com"}, true, false},
	}
	for _, tt := range tests {
		err := tt.cfg.Validate(tt.kind, tt.secret)
		if (err == nil) != tt.ok {
			t.Errorf("%s: err = %v, want ok = %v", tt.name, err, tt.ok)
		}
	}
}

func TestFetchAnsibleByURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer s3cret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = fmt.Fprint(w, "[web]\nweb1 ansible_host=192.0.2.9\n")
	}))
	defer srv.Close()

	hosts, err := Fetch(context.Background(), KindAnsible, Config{URL: srv.URL + "/hosts.ini"}, "s3cret")
	if err != nil || len(hosts) != 1 || hosts[0].Address != "192.0.2.9" {
		t.Fatalf("hosts = %v, err = %v", hosts, err)
	}
	if _, err := Fetch(context.Background(), KindAnsible, Config{URL: srv.URL}, "wrong"); codeOf(err) != CodeUnauthorized {
		t.Errorf("err = %v, want %s", err, CodeUnauthorized)
	}
}

func TestFetchNeverFollowsARedirect(t *testing.T) {
	var leaked bool
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaked = true }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	defer srv.Close()

	_, err := Fetch(context.Background(), KindNetBox, Config{URL: srv.URL}, "token")
	if codeOf(err) != CodeUnexpectedResponse || leaked {
		t.Errorf("err = %v, redirect followed = %v", err, leaked)
	}
}

func TestFetchErrorsCarryNothingFromTheSource(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = fmt.Fprint(w, "internal detail")
	}))
	defer srv.Close()
	_, err := Fetch(context.Background(), KindNetBox, Config{URL: srv.URL}, "token")
	if err == nil || strings.Contains(err.Error(), "internal detail") || strings.Contains(err.Error(), "token") {
		t.Errorf("err = %v", err)
	}
}

func TestFetchNetBox(t *testing.T) {
	var queries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Token abc" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		queries = append(queries, r.URL.Path+"?"+r.URL.RawQuery)
		q := r.URL.Query()
		var results []map[string]any
		switch {
		case r.URL.Path == "/api/virtualization/virtual-machines/" && q.Get("offset") == "0":
			for i := range netboxPage {
				results = append(results, map[string]any{"id": i + 1, "name": fmt.Sprintf("vm-%03d", i+1)})
			}
		case r.URL.Path == "/api/virtualization/virtual-machines/":
			results = append(results, map[string]any{
				"id": 900, "name": "app-01", "primary_ip": map[string]any{"address": "192.0.2.50/24"},
				"site": map[string]any{"name": "Rennes", "slug": "rennes"}, "role": map[string]any{"name": "Application"},
				"platform": map[string]any{"slug": "rocky-9"}, "tags": []map[string]any{{"slug": "prod"}},
			}, map[string]any{"id": 901, "name": nil})
		case r.URL.Path == "/api/dcim/devices/":
			results = append(results, map[string]any{"id": 7, "name": "hv-01"})
		}
		// A hostile "next" link must not be followed.
		_ = json.NewEncoder(w).Encode(map[string]any{"next": "https://attacker.invalid/", "results": results})
	}))
	defer srv.Close()

	hosts, err := Fetch(context.Background(), KindNetBox, Config{URL: srv.URL, Filter: "status=active&limit=1", Devices: true}, "abc")
	if err != nil {
		t.Fatal(err)
	}
	got := byName(hosts)
	if len(hosts) != netboxPage+2 {
		t.Fatalf("hosts = %d, want %d", len(hosts), netboxPage+2)
	}
	want := Host{Ref: "vm:900", Name: "app-01", Address: "192.0.2.50", Groups: []string{"Rennes", "Application"}, Tags: []string{"rocky-9", "prod"}}
	if !reflect.DeepEqual(got["app-01"], want) {
		t.Errorf("app-01 = %+v, want %+v", got["app-01"], want)
	}
	if got["hv-01"].Ref != "device:7" {
		t.Errorf("hv-01 = %+v", got["hv-01"])
	}
	if len(queries) != 3 || !strings.Contains(queries[0], "limit=200") || !strings.Contains(queries[1], "offset=200") || !strings.Contains(queries[0], "status=active") {
		t.Errorf("queries = %v", queries)
	}
}

func TestFetchOpenNebula(t *testing.T) {
	pool := `<VM_POOL>
	  <VM><ID>12</ID><NAME>one-web</NAME><GNAME>infra</GNAME>
	    <TEMPLATE><NIC><IP>192.0.2.70</IP></NIC><NIC><IP>192.0.2.71</IP></NIC></TEMPLATE>
	    <USER_TEMPLATE><LABELS>Prod,Web</LABELS></USER_TEMPLATE></VM>
	  <VM><ID>13</ID><NAME>one-noip</NAME><TEMPLATE/><USER_TEMPLATE/></VM>
	</VM_POOL>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ok, payload := 1, pool
		if !strings.Contains(string(body), "<string>drydock:p&amp;ss</string>") || !strings.Contains(string(body), "one.vmpool.infoextended") {
			ok, payload = 0, "[one.vmpool.infoextended] User couldn't be authenticated, aborting call."
		}
		var escaped bytes.Buffer
		_ = xml.EscapeText(&escaped, []byte(payload))
		_, _ = fmt.Fprintf(w, `<?xml version="1.0"?><methodResponse><params><param><value><array><data>
			<value><boolean>%d</boolean></value><value><string>%s</string></value><value><i4>0</i4></value>
			</data></array></value></param></params></methodResponse>`, ok, escaped.String())
	}))
	defer srv.Close()

	cfg := Config{URL: srv.URL + "/RPC2", Account: "drydock"}
	hosts, err := Fetch(context.Background(), KindOpenNebula, cfg, "p&ss")
	if err != nil {
		t.Fatal(err)
	}
	want := []Host{
		{Ref: "vm:12", Name: "one-web", Address: "192.0.2.70", Groups: []string{"infra"}, Tags: []string{"Prod", "Web"}},
		{Ref: "vm:13", Name: "one-noip", Address: "one-noip"},
	}
	if !reflect.DeepEqual(hosts, want) {
		t.Errorf("hosts = %+v, want %+v", hosts, want)
	}
	if _, err := Fetch(context.Background(), KindOpenNebula, cfg, "wrong"); codeOf(err) != CodeUnauthorized {
		t.Errorf("err = %v, want %s", err, CodeUnauthorized)
	}
}

func TestFetchFreeIPA(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.Header.Get("Referer"), "/ipa") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/ipa/session/login_password":
			if r.FormValue("user") != "drydock" || r.FormValue("password") != "pw" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "ipa_session", Value: "MagBearerToken", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		case "/ipa/session/json":
			if cookie, err := r.Cookie("ipa_session"); err != nil || cookie.Value != "MagBearerToken" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = fmt.Fprint(w, `{"error":null,"id":0,"result":{"count":1,"result":[
				{"fqdn":["ipa-client.example.com"],"memberof_hostgroup":["webservers"]},{"description":["no name"]}]}}`)
		}
	}))
	defer srv.Close()

	cfg := Config{URL: srv.URL, Account: "drydock"}
	hosts, err := Fetch(context.Background(), KindFreeIPA, cfg, "pw")
	want := []Host{{Ref: "ipa-client.example.com", Name: "ipa-client.example.com", Address: "ipa-client.example.com", Groups: []string{"webservers"}}}
	if err != nil || !reflect.DeepEqual(hosts, want) {
		t.Errorf("hosts = %+v, err = %v", hosts, err)
	}
	if _, err := Fetch(context.Background(), KindFreeIPA, cfg, "wrong"); codeOf(err) != CodeUnauthorized {
		t.Errorf("err = %v, want %s", err, CodeUnauthorized)
	}
}
