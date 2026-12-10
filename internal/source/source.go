// Package source reads machines from the registers a company already keeps:
// an Ansible inventory, NetBox, OpenNebula, FreeIPA. It only ever reads.
package source

import (
	"context"
	"sort"
	"strings"

	"drydock/internal/naming"
)

// Kinds of source.
const (
	KindAnsible    = "ansible"
	KindNetBox     = "netbox"
	KindOpenNebula = "opennebula"
	KindFreeIPA    = "freeipa"
)

// Host is a machine as a source describes it.
type Host struct {
	// Ref identifies the host in its source and survives a rename.
	Ref     string   `json:"ref"`
	Name    string   `json:"name"`
	Address string   `json:"address"`
	Port    int      `json:"port,omitempty"`
	Tags    []string `json:"tags,omitempty"`
	Groups  []string `json:"groups,omitempty"`
}

// Config is what a source needs besides its secret. It is stored in clear.
type Config struct {
	URL     string `json:"url,omitempty"`
	Account string `json:"account,omitempty"`
	// Filter narrows a NetBox query, as "status=active&tag=linux".
	Filter string `json:"filter,omitempty"`
	// Devices adds the physical devices of NetBox to its virtual machines.
	Devices       bool   `json:"devices,omitempty"`
	CACertificate string `json:"caCertificate,omitempty"`
	// Hosts is an uploaded Ansible inventory, reduced to what Drydock keeps.
	Hosts []Host `json:"hosts,omitempty"`
}

// Error is a failure a user can act on, named by a stable code.
type Error struct {
	Code string
	Err  error
}

func (e *Error) Error() string {
	if e.Err == nil {
		return e.Code
	}
	return e.Code + ": " + e.Err.Error()
}

func (e *Error) Unwrap() error { return e.Err }

// Failure codes.
const (
	CodeInvalidConfig      = "invalid_config"
	CodeInvalidInventory   = "invalid_inventory"
	CodeUnreachable        = "unreachable"
	CodeUnauthorized       = "unauthorized"
	CodeUnexpectedResponse = "unexpected_response"
	CodeTooLarge           = "too_large"
)

func failure(code string, err error) error { return &Error{Code: code, Err: err} }

// MaxHosts bounds what one source may return.
const MaxHosts = 10000

// Validate checks a configuration before it is stored.
func (c Config) Validate(kind string, hasSecret bool) error {
	needsURL := true
	switch kind {
	case KindAnsible:
		needsURL = len(c.Hosts) == 0
		if c.URL != "" && len(c.Hosts) > 0 {
			return failure(CodeInvalidConfig, nil)
		}
	case KindNetBox:
		if !hasSecret {
			return failure(CodeInvalidConfig, nil)
		}
		if _, err := netboxFilter(c.Filter); err != nil {
			return err
		}
	case KindOpenNebula, KindFreeIPA:
		if !hasSecret || !accountRE.MatchString(c.Account) {
			return failure(CodeInvalidConfig, nil)
		}
	default:
		return failure(CodeInvalidConfig, nil)
	}
	if needsURL {
		if _, err := checkURL(c.URL); err != nil {
			return err
		}
	}
	if c.CACertificate != "" {
		if _, err := newClient(c); err != nil {
			return err
		}
	}
	return nil
}

// Fetch reads the hosts of a source.
func Fetch(ctx context.Context, kind string, cfg Config, secret string) ([]Host, error) {
	if kind == KindAnsible && len(cfg.Hosts) > 0 {
		return cfg.Hosts, nil
	}
	client, err := newClient(cfg)
	if err != nil {
		return nil, err
	}
	switch kind {
	case KindAnsible:
		return fetchAnsible(ctx, client, cfg, secret)
	case KindNetBox:
		return fetchNetBox(ctx, client, cfg, secret)
	case KindOpenNebula:
		return fetchOpenNebula(ctx, client, cfg, secret)
	case KindFreeIPA:
		return fetchFreeIPA(ctx, client, cfg, secret)
	default:
		return nil, failure(CodeInvalidConfig, nil)
	}
}

// Rejection is a host a source returned and Drydock refused.
type Rejection struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// Clean validates what a source returned: it is untrusted data. Hosts that
// break a rule are rejected; tags and groups that do are dropped.
func Clean(hosts []Host) ([]Host, []Rejection) {
	var (
		kept     = make([]Host, 0, len(hosts))
		rejected []Rejection
		refs     = map[string]bool{}
		names    = map[string]bool{}
	)
	reject := func(h Host, reason string) {
		name := h.Name
		if len(name) > 100 {
			name = name[:100]
		}
		rejected = append(rejected, Rejection{Name: strings.ToValidUTF8(name, "?"), Reason: reason})
	}
	for _, h := range hosts {
		h.Name, h.Address, h.Ref = strings.TrimSpace(h.Name), strings.TrimSpace(h.Address), strings.TrimSpace(h.Ref)
		switch {
		case !naming.Name(h.Name):
			reject(h, "invalid_name")
		case !naming.Address(h.Address):
			reject(h, "invalid_address")
		case h.Port != 0 && !naming.Port(h.Port):
			reject(h, "invalid_port")
		case h.Ref == "" || len(h.Ref) > 200:
			reject(h, "invalid_name")
		case refs[h.Ref] || names[strings.ToLower(h.Name)]:
			reject(h, "duplicate")
		default:
			refs[h.Ref], names[strings.ToLower(h.Name)] = true, true
			h.Tags = cleanList(h.Tags, naming.MaxTags, func(s string) (string, bool) {
				s = slug(s)
				return s, naming.Tag(s)
			})
			h.Groups = cleanList(h.Groups, naming.MaxGroups, func(s string) (string, bool) { return s, naming.Group(s) })
			kept = append(kept, h)
		}
	}
	sort.Slice(kept, func(i, j int) bool { return strings.ToLower(kept[i].Name) < strings.ToLower(kept[j].Name) })
	return kept, rejected
}

func cleanList(items []string, limit int, check func(string) (string, bool)) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, item := range items {
		item, ok := check(strings.TrimSpace(item))
		if !ok || seen[item] || len(out) == limit {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	sort.Strings(out)
	return out
}

// slug turns a label into a tag: lower case, other characters become dashes.
func slug(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_', r == '-':
			return r
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		default:
			return '-'
		}
	}, s)
	s = strings.Trim(s, "-_")
	if len(s) > 40 {
		s = s[:40]
	}
	return s
}
