// Package directory checks people against an LDAP directory: it finds them
// with a service account, verifies their password by binding as them, and
// gives them a role from their groups. It never speaks LDAP in the clear.
package directory

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"drydock/internal/auth"
)

// Group modes.
const (
	// GroupsMemberOf reads the memberOf attribute of the person.
	GroupsMemberOf = "memberof"
	// GroupsMember searches the groups whose member or uniqueMember is the person.
	GroupsMember = "member"
)

// Stages of a check, as a StageError names them.
const (
	StageReach    = "reach"
	StageTLS      = "tls"
	StageBind     = "bind"
	StageSearch   = "search"
	StagePassword = "password"
	StageGroups   = "groups"
)

// Errors of a check.
var (
	ErrConfig        = errors.New("invalid directory configuration")
	ErrUnknownPerson = errors.New("no single person has this user name")
	ErrWrongPassword = errors.New("the password is wrong")
	ErrNoRole        = errors.New("no group of the person gives a role")
)

// StageError tells which stage of a check failed.
type StageError struct {
	Stage string
	Err   error
}

func (e *StageError) Error() string { return e.Stage + ": " + e.Err.Error() }

func (e *StageError) Unwrap() error { return e.Err }

func stage(name string, err error) error { return &StageError{Stage: name, Err: err} }

// timeout bounds every network operation.
const timeout = 10 * time.Second

// Config is how to reach the directory and read it.
type Config struct {
	// URLs are tried in turn; ldaps:// or ldap:// with StartTLS.
	URLs []string
	// CA is the PEM certificate of an internal authority, if any.
	CA            string
	BindDN        string
	BindPassword  string
	UserBase      string
	UserAttr      string
	UserFilter    string
	GroupMode     string
	GroupBase     string
	AdminGroup    string
	OperatorGroup string
	ViewerGroup   string
}

// Person is someone the directory knows.
type Person struct {
	DN       string
	Username string
	Name     string
	Email    string
	// Groups are the groups found, by DN.
	Groups []string
	Role   auth.Role
}

var attrPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,63}$`)

// Check reports what makes a configuration unusable.
func (c Config) Check() error {
	if len(c.URLs) == 0 || len(c.URLs) > 4 {
		return fmt.Errorf("%w: one to four addresses", ErrConfig)
	}
	for _, raw := range c.URLs {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "ldaps" && u.Scheme != "ldap") || u.Hostname() == "" || u.User != nil ||
			(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("%w: address %q", ErrConfig, raw)
		}
	}
	if c.CA != "" {
		if _, err := pool(c.CA); err != nil {
			return err
		}
	}
	for _, dn := range []string{c.BindDN, c.UserBase} {
		if _, err := ldap.ParseDN(dn); err != nil || dn == "" {
			return fmt.Errorf("%w: distinguished name %q", ErrConfig, dn)
		}
	}
	if c.BindPassword == "" {
		return fmt.Errorf("%w: the service account needs a password", ErrConfig)
	}
	if !attrPattern.MatchString(c.UserAttr) {
		return fmt.Errorf("%w: attribute %q", ErrConfig, c.UserAttr)
	}
	if c.UserFilter != "" {
		if _, err := ldap.CompileFilter(c.UserFilter); err != nil {
			return fmt.Errorf("%w: filter", ErrConfig)
		}
	}
	switch c.GroupMode {
	case GroupsMemberOf:
	case GroupsMember:
		if _, err := ldap.ParseDN(c.GroupBase); err != nil || c.GroupBase == "" {
			return fmt.Errorf("%w: group base", ErrConfig)
		}
	default:
		return fmt.Errorf("%w: group mode", ErrConfig)
	}
	roles := 0
	for _, dn := range []string{c.AdminGroup, c.OperatorGroup, c.ViewerGroup} {
		if dn == "" {
			continue
		}
		if _, err := ldap.ParseDN(dn); err != nil {
			return fmt.Errorf("%w: group %q", ErrConfig, dn)
		}
		roles++
	}
	if roles == 0 {
		return fmt.Errorf("%w: no group gives a role", ErrConfig)
	}
	return nil
}

// pool reads PEM certificates, refusing anything else.
func pool(text string) (*x509.CertPool, error) {
	p, rest, n := x509.NewCertPool(), []byte(text), 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if block.Type != "CERTIFICATE" || err != nil {
			return nil, fmt.Errorf("%w: certificate authority", ErrConfig)
		}
		p.AddCert(cert)
		n++
	}
	if n == 0 || strings.TrimSpace(string(rest)) != "" {
		return nil, fmt.Errorf("%w: certificate authority", ErrConfig)
	}
	return p, nil
}

// connect opens a TLS connection to the first address that answers and
// binds with the service account.
func (c Config) connect() (*ldap.Conn, error) {
	var roots *x509.CertPool
	if c.CA != "" {
		var err error
		if roots, err = pool(c.CA); err != nil {
			return nil, err
		}
	}
	last := stage(StageReach, errors.New("no address"))
	for _, raw := range c.URLs {
		u, _ := url.Parse(raw)
		config := &tls.Config{ServerName: u.Hostname(), RootCAs: roots, MinVersion: tls.VersionTLS12}
		dialer := &net.Dialer{Timeout: timeout}
		conn, err := ldap.DialURL(raw, ldap.DialWithDialer(dialer), ldap.DialWithTLSConfig(config))
		if err != nil {
			last = classify(err, u.Scheme == "ldaps")
			continue
		}
		conn.SetTimeout(timeout)
		if u.Scheme == "ldap" {
			if err := conn.StartTLS(config); err != nil {
				_ = conn.Close()
				last = stage(StageTLS, err)
				continue
			}
		}
		if err := conn.Bind(c.BindDN, c.BindPassword); err != nil {
			_ = conn.Close()
			return nil, stage(StageBind, err)
		}
		return conn, nil
	}
	return nil, last
}

// classify tells a TLS failure from an unreachable server.
func classify(err error, implicit bool) error {
	var (
		unknown   x509.UnknownAuthorityError
		hostname  x509.HostnameError
		invalid   x509.CertificateInvalidError
		recordErr tls.RecordHeaderError
	)
	if implicit && (errors.As(err, &unknown) || errors.As(err, &hostname) || errors.As(err, &invalid) || errors.As(err, &recordErr)) {
		return stage(StageTLS, err)
	}
	return stage(StageReach, err)
}

// Authenticate finds username, checks its password and reads its role.
// A person without a role gets ErrNoRole, with the person filled in.
func (c Config) Authenticate(username, password string) (Person, error) {
	if password == "" || len(password) > 1024 || username == "" || len(username) > 256 {
		return Person{}, stage(StagePassword, ErrWrongPassword)
	}
	conn, err := c.connect()
	if err != nil {
		return Person{}, err
	}
	defer func() { _ = conn.Close() }()

	filter := "(" + c.UserAttr + "=" + ldap.EscapeFilter(username) + ")"
	if c.UserFilter != "" {
		filter = "(&" + c.UserFilter + filter + ")"
	}
	found, err := conn.Search(ldap.NewSearchRequest(c.UserBase, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, int(timeout/time.Second), false,
		filter, []string{c.UserAttr, "cn", "displayName", "mail", "memberOf"}, nil))
	if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return Person{}, stage(StageSearch, err)
	}
	if found == nil || len(found.Entries) != 1 {
		return Person{}, stage(StageSearch, ErrUnknownPerson)
	}
	entry := found.Entries[0]
	p := Person{DN: entry.DN, Username: strings.ToLower(username), Name: entry.GetAttributeValue("displayName"), Email: entry.GetAttributeValue("mail")}
	if p.Name == "" {
		p.Name = entry.GetAttributeValue("cn")
	}

	if err := conn.Bind(entry.DN, password); err != nil {
		return p, stage(StagePassword, ErrWrongPassword)
	}
	// Read the groups as the service account, whatever the person may read.
	if err := conn.Bind(c.BindDN, c.BindPassword); err != nil {
		return p, stage(StageBind, err)
	}
	if c.GroupMode == GroupsMemberOf {
		p.Groups = entry.GetAttributeValues("memberOf")
	} else {
		dn := ldap.EscapeFilter(entry.DN)
		groups, err := conn.Search(ldap.NewSearchRequest(c.GroupBase, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 500, int(timeout/time.Second), false,
			"(|(member="+dn+")(uniqueMember="+dn+"))", []string{"cn"}, nil))
		if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
			return p, stage(StageGroups, err)
		}
		if groups != nil {
			for _, g := range groups.Entries {
				p.Groups = append(p.Groups, g.DN)
			}
		}
	}
	p.Role = c.role(p.Groups)
	if p.Role == "" {
		return p, stage(StageGroups, ErrNoRole)
	}
	return p, nil
}

// role returns the highest role a group gives, or "".
func (c Config) role(groups []string) auth.Role {
	member := func(group string) bool {
		want, err := ldap.ParseDN(group)
		if group == "" || err != nil {
			return false
		}
		for _, g := range groups {
			if have, err := ldap.ParseDN(g); err == nil && have.EqualFold(want) {
				return true
			}
		}
		return false
	}
	switch {
	case member(c.AdminGroup):
		return auth.RoleAdmin
	case member(c.OperatorGroup):
		return auth.RoleOperator
	case member(c.ViewerGroup):
		return auth.RoleViewer
	}
	return ""
}
