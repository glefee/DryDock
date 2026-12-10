// Package config reads the Drydock server configuration from the environment.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"

	"drydock/internal/auth"
	"drydock/internal/netscan"
	"drydock/internal/notify"
	"drydock/internal/secretbox"
)

// Config is the configuration of the "serve" command.
type Config struct {
	Listen      string
	DatabaseURL string
	PublicURL   *url.URL
	OIDC        auth.OIDCConfig
	Roles       auth.RoleMapping
	// SecretKey is the base64 master key that encrypts secrets at rest.
	SecretKey string
	// PreviousSecretKeys still open secrets while a key is being replaced.
	PreviousSecretKeys []string
	// ScanNetworks are the networks an address scan may reach.
	ScanNetworks []netip.Prefix
	// TrustedProxies are the reverse proxies whose X-Forwarded-For is believed.
	TrustedProxies []netip.Prefix
	// SecondPerson requires a remediation to be applied by someone else than its author.
	SecondPerson bool
	// Feeds says whether the server reads vulnerability feeds, and where.
	Feeds   bool
	OSVURL  string
	KEVURL  string
	EPSSURL string
	EOLURL  string
	CVEURL  string
	// SMTP is the mail server alerts go through; empty for none.
	SMTPURL      string
	SMTPFrom     string
	SMTPUsername string
	SMTPPassword string
	// SMTPNotify receives the security notices when the environment sets the mail server.
	SMTPNotify string
}

// DefaultListen is the address the server listens on when DRYDOCK_LISTEN is unset.
const DefaultListen = "127.0.0.1:8443"

// OIDCEnabled reports whether an identity provider is configured.
func (c Config) OIDCEnabled() bool { return c.OIDC.Issuer != "" }

// SecureTransport reports whether the public URL uses HTTPS.
func (c Config) SecureTransport() bool {
	return c.PublicURL.Scheme == "https"
}

// Load builds a Config from getenv and reports every problem at once.
func Load(getenv func(string) string) (Config, error) {
	var problems []error
	require := func(key string) string {
		value := getenv(key)
		if value == "" {
			problems = append(problems, fmt.Errorf("%s is not set", key))
		}
		return value
	}

	cfg := Config{
		Listen:      DefaultListen,
		DatabaseURL: require("DRYDOCK_DATABASE_URL"),
	}
	if v := getenv("DRYDOCK_LISTEN"); v != "" {
		cfg.Listen = v
	}
	if cfg.DatabaseURL != "" {
		u, err := url.Parse(cfg.DatabaseURL)
		if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
			// The URL holds a password: never echo it.
			problems = append(problems, errors.New("DRYDOCK_DATABASE_URL must be a postgres:// URL"))
		}
	}

	if raw := require("DRYDOCK_PUBLIC_URL"); raw != "" {
		u, err := parseBaseURL(raw)
		if err != nil {
			problems = append(problems, fmt.Errorf("DRYDOCK_PUBLIC_URL %w", err))
		} else {
			cfg.PublicURL = u
			cfg.OIDC.RedirectURL = u.String() + "/auth/callback"
		}
	}

	// Without an identity provider, people sign in with local accounts only.
	oidc := getenv("DRYDOCK_OIDC_ISSUER") != "" || getenv("DRYDOCK_OIDC_CLIENT_ID") != "" || getenv("DRYDOCK_OIDC_CLIENT_SECRET") != ""
	if oidc {
		cfg.OIDC.Issuer = require("DRYDOCK_OIDC_ISSUER")
		if cfg.OIDC.Issuer != "" {
			if _, err := parseBaseURL(cfg.OIDC.Issuer); err != nil {
				problems = append(problems, fmt.Errorf("DRYDOCK_OIDC_ISSUER %w", err))
			}
		}
		cfg.OIDC.ClientID = require("DRYDOCK_OIDC_CLIENT_ID")
		cfg.OIDC.ClientSecret = require("DRYDOCK_OIDC_CLIENT_SECRET")
	}
	cfg.OIDC.GroupsClaim = "groups"
	if v := getenv("DRYDOCK_OIDC_GROUPS_CLAIM"); v != "" {
		cfg.OIDC.GroupsClaim = v
	}

	cfg.SecretKey = require("DRYDOCK_SECRET_KEY")
	if cfg.SecretKey != "" {
		if _, err := secretbox.New(cfg.SecretKey); err != nil {
			problems = append(problems, errors.New("DRYDOCK_SECRET_KEY must be 32 random bytes, base64-encoded"))
		}
	}
	if v := getenv("DRYDOCK_SECRET_KEY_PREVIOUS"); v != "" {
		cfg.PreviousSecretKeys = splitList(v)
		if _, err := secretbox.New(cfg.SecretKey, cfg.PreviousSecretKeys...); cfg.SecretKey != "" && err != nil {
			problems = append(problems, errors.New("DRYDOCK_SECRET_KEY_PREVIOUS must list former keys, 32 random bytes each, base64-encoded, other than DRYDOCK_SECRET_KEY"))
		}
	}

	for _, v := range splitList(getenv("DRYDOCK_TRUSTED_PROXIES")) {
		prefix, err := netip.ParsePrefix(v)
		if err != nil {
			addr, aerr := netip.ParseAddr(v)
			if aerr != nil {
				problems = append(problems, errors.New("DRYDOCK_TRUSTED_PROXIES must be a list of addresses or CIDR blocks"))
				break
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		cfg.TrustedProxies = append(cfg.TrustedProxies, prefix.Masked())
	}

	cfg.ScanNetworks = netscan.DefaultNetworks
	if v := getenv("DRYDOCK_SCAN_NETWORKS"); v != "" {
		networks, err := netscan.ParseNetworks(splitList(v))
		if err != nil {
			problems = append(problems, errors.New("DRYDOCK_SCAN_NETWORKS must be a list of CIDR blocks"))
		}
		cfg.ScanNetworks = networks
	}

	switch v := getenv("DRYDOCK_REMEDIATION_SECOND_PERSON"); v {
	case "", "false":
	case "true":
		cfg.SecondPerson = true
	default:
		problems = append(problems, errors.New("DRYDOCK_REMEDIATION_SECOND_PERSON must be true or false"))
	}

	switch v := getenv("DRYDOCK_VULN_FEEDS"); v {
	case "", "on":
		cfg.Feeds = true
	case "off":
	default:
		problems = append(problems, errors.New("DRYDOCK_VULN_FEEDS must be on or off"))
	}
	for name, target := range map[string]*string{"DRYDOCK_OSV_URL": &cfg.OSVURL, "DRYDOCK_KEV_URL": &cfg.KEVURL, "DRYDOCK_EPSS_URL": &cfg.EPSSURL, "DRYDOCK_EOL_URL": &cfg.EOLURL, "DRYDOCK_CVE_URL": &cfg.CVEURL} {
		v := getenv(name)
		if v == "" {
			continue
		}
		if _, err := parseBaseURL(v); err != nil {
			problems = append(problems, fmt.Errorf("%s %w", name, err))
		}
		*target = strings.TrimRight(v, "/")
	}

	cfg.SMTPURL, cfg.SMTPFrom = getenv("DRYDOCK_SMTP_URL"), getenv("DRYDOCK_SMTP_FROM")
	cfg.SMTPUsername, cfg.SMTPPassword = getenv("DRYDOCK_SMTP_USERNAME"), getenv("DRYDOCK_SMTP_PASSWORD")
	cfg.SMTPNotify = getenv("DRYDOCK_SMTP_NOTIFY")
	if cfg.SMTPNotify != "" {
		if _, err := notify.Address(cfg.SMTPNotify); err != nil {
			problems = append(problems, errors.New("DRYDOCK_SMTP_NOTIFY must be a mail address"))
		}
	}
	if cfg.SMTPURL != "" {
		if _, err := notify.NewMailer(cfg.SMTPURL, cfg.SMTPFrom, cfg.SMTPUsername, cfg.SMTPPassword); err != nil {
			problems = append(problems, errors.New("DRYDOCK_SMTP_URL must be smtp://host:port or smtps://host:port, and DRYDOCK_SMTP_FROM a mail address"))
		}
	}

	cfg.OIDC.Scopes = []string{"profile", "email"}
	if v := getenv("DRYDOCK_OIDC_SCOPES"); v != "" {
		cfg.OIDC.Scopes = splitList(v)
	}

	cfg.Roles = auth.RoleMapping{
		Admin:    splitList(getenv("DRYDOCK_ADMIN_GROUPS")),
		Operator: splitList(getenv("DRYDOCK_OPERATOR_GROUPS")),
		Viewer:   splitList(getenv("DRYDOCK_VIEWER_GROUPS")),
	}
	if oidc && len(cfg.Roles.Admin) == 0 {
		problems = append(problems, errors.New("DRYDOCK_ADMIN_GROUPS is not set"))
	}

	if len(problems) > 0 {
		return Config{}, errors.Join(problems...)
	}
	return cfg, nil
}

// parseBaseURL accepts https, or http on the loopback interface.
func parseBaseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || u.Host == "" {
		return nil, errors.New("must be an absolute URL")
	}
	if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, errors.New("must not carry credentials, a query or a fragment")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopback(u.Hostname()) {
			return nil, errors.New("must use https, plain http is accepted on the loopback interface only")
		}
	default:
		return nil, errors.New("must use https")
	}
	return u, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func splitList(raw string) []string {
	var list []string
	for _, item := range strings.Split(raw, ",") {
		if item = strings.TrimSpace(item); item != "" {
			list = append(list, item)
		}
	}
	return list
}
