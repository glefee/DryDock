package config

import (
	"strings"
	"testing"
)

func env(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func valid() map[string]string {
	//nolint:gosec // test values
	return map[string]string{
		"DRYDOCK_DATABASE_URL":       "postgres://db/drydock",
		"DRYDOCK_PUBLIC_URL":         "https://drydock.example.org/",
		"DRYDOCK_OIDC_ISSUER":        "https://idp.example.org/realms/main",
		"DRYDOCK_OIDC_CLIENT_ID":     "drydock",
		"DRYDOCK_OIDC_CLIENT_SECRET": "client-secret",
		"DRYDOCK_ADMIN_GROUPS":       "drydock-admins, platform",
		"DRYDOCK_SECRET_KEY":         "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
	}
}

func TestLoad(t *testing.T) {
	cfg, err := Load(env(valid()))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != "127.0.0.1:8443" {
		t.Errorf("Listen = %q, want the loopback default", cfg.Listen)
	}
	if got := cfg.OIDC.RedirectURL; got != "https://drydock.example.org/auth/callback" {
		t.Errorf("RedirectURL = %q", got)
	}
	if cfg.OIDC.GroupsClaim != "groups" {
		t.Errorf("GroupsClaim = %q, want the default", cfg.OIDC.GroupsClaim)
	}
	if len(cfg.Roles.Admin) != 2 || cfg.Roles.Admin[1] != "platform" {
		t.Errorf("Admin groups = %v", cfg.Roles.Admin)
	}
	if !cfg.SecureTransport() {
		t.Error("an https public URL must be a secure transport")
	}
}

func TestLoadAcceptsPlainHTTPOnLoopbackOnly(t *testing.T) {
	for _, loopback := range []string{"http://127.0.0.1:8443", "http://localhost:8443", "http://[::1]:8443"} {
		values := valid()
		values["DRYDOCK_PUBLIC_URL"] = loopback
		cfg, err := Load(env(values))
		if err != nil {
			t.Errorf("%s: %v", loopback, err)
			continue
		}
		if cfg.SecureTransport() {
			t.Errorf("%s: reported as a secure transport", loopback)
		}
	}
	for _, exposed := range []string{"http://drydock.example.org", "http://10.0.0.5:8443", "http://0.0.0.0:8443", "ftp://127.0.0.1"} {
		values := valid()
		values["DRYDOCK_PUBLIC_URL"] = exposed
		if _, err := Load(env(values)); err == nil {
			t.Errorf("%s: accepted, want an error", exposed)
		}
	}
}

func TestLoadAcceptsNoIdentityProvider(t *testing.T) {
	values := valid()
	for _, key := range []string{"DRYDOCK_OIDC_ISSUER", "DRYDOCK_OIDC_CLIENT_ID", "DRYDOCK_OIDC_CLIENT_SECRET", "DRYDOCK_ADMIN_GROUPS"} {
		delete(values, key)
	}
	cfg, err := Load(env(values))
	if err != nil || cfg.OIDCEnabled() {
		t.Fatalf("OIDCEnabled = %v, error = %v", cfg.OIDCEnabled(), err)
	}
}

func TestLoadRejectsIncompleteConfiguration(t *testing.T) {
	for _, key := range []string{
		"DRYDOCK_DATABASE_URL", "DRYDOCK_PUBLIC_URL", "DRYDOCK_OIDC_ISSUER",
		"DRYDOCK_OIDC_CLIENT_ID", "DRYDOCK_OIDC_CLIENT_SECRET", "DRYDOCK_ADMIN_GROUPS", "DRYDOCK_SECRET_KEY",
	} {
		values := valid()
		delete(values, key)
		_, err := Load(env(values))
		if err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("without %s: error = %v, want it to name the variable", key, err)
		}
	}
}

func TestLoadReportsEveryProblemAtOnce(t *testing.T) {
	_, err := Load(env(map[string]string{}))
	if err == nil {
		t.Fatal("an empty environment was accepted")
	}
	for _, key := range []string{"DRYDOCK_DATABASE_URL", "DRYDOCK_PUBLIC_URL", "DRYDOCK_SECRET_KEY"} {
		if !strings.Contains(err.Error(), key) {
			t.Errorf("the error does not mention %s: %v", key, err)
		}
	}
}

func TestLoadNeverEchoesSecrets(t *testing.T) {
	const secret = "s3cr3t-password"
	bad := map[string]string{
		"DRYDOCK_DATABASE_URL": "mysql://u:" + secret + "@db/x",
		"DRYDOCK_PUBLIC_URL":   "https://user:" + secret + "@drydock.example.org",
		"DRYDOCK_OIDC_ISSUER":  "https://idp.example.org/?key=" + secret,
	}
	for key, value := range bad {
		values := valid()
		values[key] = value
		_, err := Load(env(values))
		if err == nil {
			t.Errorf("%s: accepted, want an error", key)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: the error leaks the secret: %v", key, err)
		}
	}
}

func TestAdminGroupListMustNotBeBlank(t *testing.T) {
	values := valid()
	values["DRYDOCK_ADMIN_GROUPS"] = " , ,"
	if _, err := Load(env(values)); err == nil {
		t.Error("a blank administrator group list was accepted")
	}
}

func TestLoadScopes(t *testing.T) {
	cfg, err := Load(env(valid()))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.OIDC.Scopes; len(got) != 2 || got[0] != "profile" || got[1] != "email" {
		t.Errorf("default scopes = %v", got)
	}

	values := valid()
	values["DRYDOCK_OIDC_SCOPES"] = "profile, email ,groups"
	cfg, err = Load(env(values))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.OIDC.Scopes; len(got) != 3 || got[2] != "groups" {
		t.Errorf("scopes = %v", got)
	}
}

func TestLoadRejectsAWeakSecretKey(t *testing.T) {
	for _, key := range []string{"too-short", "MDEyMzQ1Njc4OWFiY2RlZg==", "not base64 at all!"} {
		values := valid()
		values["DRYDOCK_SECRET_KEY"] = key
		_, err := Load(env(values))
		if err == nil {
			t.Errorf("key %q was accepted", key)
			continue
		}
		if strings.Contains(err.Error(), key) {
			t.Errorf("the error echoes the key: %v", err)
		}
	}
}

func TestLoadPreviousSecretKeys(t *testing.T) {
	const previous = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU="
	values := valid()
	values["DRYDOCK_SECRET_KEY_PREVIOUS"] = previous
	cfg, err := Load(env(values))
	if err != nil || len(cfg.PreviousSecretKeys) != 1 || cfg.PreviousSecretKeys[0] != previous {
		t.Fatalf("previous keys = %v, %v", cfg.PreviousSecretKeys, err)
	}
	for _, bad := range []string{"too-short", values["DRYDOCK_SECRET_KEY"], previous + ",nope"} {
		values["DRYDOCK_SECRET_KEY_PREVIOUS"] = bad
		_, err := Load(env(values))
		if err == nil {
			t.Errorf("previous keys %q were accepted", bad)
		} else if strings.Contains(err.Error(), bad) {
			t.Errorf("the error echoes the keys: %v", err)
		}
	}
}

func TestLoadTrustedProxies(t *testing.T) {
	values := valid()
	values["DRYDOCK_TRUSTED_PROXIES"] = "10.0.0.5, 172.16.0.0/12,::1"
	cfg, err := Load(env(values))
	if err != nil || len(cfg.TrustedProxies) != 3 || cfg.TrustedProxies[0].String() != "10.0.0.5/32" || cfg.TrustedProxies[2].String() != "::1/128" {
		t.Fatalf("proxies = %v, %v", cfg.TrustedProxies, err)
	}
	values["DRYDOCK_TRUSTED_PROXIES"] = "proxy.example.org"
	if _, err := Load(env(values)); err == nil {
		t.Error("a host name was accepted as a proxy")
	}
}

func TestLoadScanNetworks(t *testing.T) {
	cfg, err := Load(env(valid()))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.ScanNetworks) != 4 || cfg.ScanNetworks[0].String() != "10.0.0.0/8" {
		t.Errorf("default scan networks = %v, want the private ranges", cfg.ScanNetworks)
	}

	values := valid()
	values["DRYDOCK_SCAN_NETWORKS"] = "10.20.0.0/16, 192.168.5.0/24"
	cfg, err = Load(env(values))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.ScanNetworks) != 2 || cfg.ScanNetworks[1].String() != "192.168.5.0/24" {
		t.Errorf("scan networks = %v", cfg.ScanNetworks)
	}

	values["DRYDOCK_SCAN_NETWORKS"] = "10.20.0.0"
	if _, err = Load(env(values)); err == nil || !strings.Contains(err.Error(), "DRYDOCK_SCAN_NETWORKS") {
		t.Errorf("error = %v, want DRYDOCK_SCAN_NETWORKS refused", err)
	}
}
