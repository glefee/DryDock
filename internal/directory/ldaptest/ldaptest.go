// Package ldaptest runs a minimal LDAP directory for tests and local
// development: simple bind, search with and, or, not, equality and presence
// filters, and StartTLS. It listens on the loopback interface only.
package ldaptest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
)

// Entry is a directory entry. Password, when set, lets the entry bind.
type Entry struct {
	DN       string
	Password string
	Attrs    map[string][]string
}

// Mode is how the directory offers TLS.
type Mode int

// Modes of the directory.
const (
	// Plain offers no TLS at all.
	Plain Mode = iota
	// StartTLS answers the StartTLS operation.
	StartTLS
	// LDAPS speaks TLS from the start.
	LDAPS
)

// Server is a running directory.
type Server struct {
	listener net.Listener
	tls      *tls.Config
	mode     Mode
	mu       sync.Mutex
	entries  []Entry
	binds    int
	wg       sync.WaitGroup
}

// Start listens on a loopback address with the given entries. config is
// needed for StartTLS and LDAPS.
func Start(address string, mode Mode, config *tls.Config, entries []Entry) (*Server, error) {
	host, _, err := net.SplitHostPort(address)
	if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
		return nil, errors.New("ldaptest listens on the loopback interface only")
	}
	if mode != Plain && config == nil {
		return nil, errors.New("ldaptest needs a TLS configuration for StartTLS and LDAPS")
	}
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", address)
	if err != nil {
		return nil, err
	}
	if mode == LDAPS {
		listener = tls.NewListener(listener, config)
	}
	s := &Server{listener: listener, tls: config, mode: mode, entries: entries}
	s.wg.Add(1)
	go s.serve()
	return s, nil
}

// Addr returns the address the server listens on.
func (s *Server) Addr() string { return s.listener.Addr().String() }

// Binds counts the successful binds, for tests.
func (s *Server) Binds() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.binds
}

// Close stops the server.
func (s *Server) Close() {
	_ = s.listener.Close()
	s.wg.Wait()
}

func (s *Server) serve() {
	defer s.wg.Done()
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() { _ = conn.Close() }()
			s.session(conn)
		}()
	}
}

// LDAP result codes.
const (
	success                 = 0
	protocolError           = 2
	insufficientAccessRight = 50
	invalidCredentials      = 49
	unwillingToPerform      = 53
)

const startTLSOID = "1.3.6.1.4.1.1466.20037"

func (s *Server) session(conn net.Conn) {
	bound := ""
	for {
		packet, err := ber.ReadPacket(conn)
		if err != nil || len(packet.Children) < 2 {
			return
		}
		id := packet.Children[0].Value
		op := packet.Children[1]
		if op.ClassType != ber.ClassApplication {
			return
		}
		var replies []*ber.Packet
		switch op.Tag {
		case 2: // UnbindRequest
			return
		case 0: // BindRequest
			code := invalidCredentials
			if len(op.Children) == 3 {
				name, password := text(op.Children[1]), text(op.Children[2])
				if name == "" && password == "" {
					code, bound = success, ""
				} else if e, ok := s.find(name); ok && e.Password != "" && password == e.Password {
					code, bound = success, e.DN
					s.mu.Lock()
					s.binds++
					s.mu.Unlock()
				}
			}
			replies = append(replies, result(1, code))
		case 3: // SearchRequest
			if bound == "" {
				replies = append(replies, result(5, insufficientAccessRight))
				break
			}
			replies = append(s.search(op), result(5, success))
		case 23: // ExtendedRequest
			name := ""
			if len(op.Children) > 0 {
				name = text(op.Children[0])
			}
			if name != startTLSOID || s.mode != StartTLS {
				replies = append(replies, result(24, protocolError))
				break
			}
			if _, err := conn.Write(message(id, result(24, success)).Bytes()); err != nil {
				return
			}
			secure := tls.Server(conn, s.tls)
			if err := secure.HandshakeContext(context.Background()); err != nil {
				return
			}
			conn = secure
			continue
		default:
			replies = append(replies, result(1, unwillingToPerform))
		}
		for _, r := range replies {
			if _, err := conn.Write(message(id, r).Bytes()); err != nil {
				return
			}
		}
	}
}

func text(p *ber.Packet) string {
	if p.Data != nil && p.Data.Len() > 0 {
		return p.Data.String()
	}
	if v, ok := p.Value.(string); ok {
		return v
	}
	return ""
}

func message(id any, op *ber.Packet) *ber.Packet {
	m := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAPMessage")
	m.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "id"))
	m.AppendChild(op)
	return m
}

func result(tag ber.Tag, code int) *ber.Packet {
	p := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "result")
	p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, "code"))
	p.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matched"))
	p.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "message"))
	return p
}

func (s *Server) find(dn string) (Entry, bool) {
	for _, e := range s.entries {
		if strings.EqualFold(e.DN, dn) {
			return e, true
		}
	}
	return Entry{}, false
}

func (s *Server) search(op *ber.Packet) []*ber.Packet {
	if len(op.Children) < 8 {
		return nil
	}
	base := strings.ToLower(text(op.Children[0]))
	scope, _ := op.Children[1].Value.(int64)
	filter := op.Children[6]
	var wanted []string
	for _, a := range op.Children[7].Children {
		wanted = append(wanted, strings.ToLower(text(a)))
	}
	var out []*ber.Packet
	for _, e := range s.entries {
		dn := strings.ToLower(e.DN)
		inScope := dn == base
		if scope != 0 {
			inScope = inScope || strings.HasSuffix(dn, ","+base)
		}
		if !inScope || !matches(e, filter) {
			continue
		}
		entry := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 4, nil, "entry")
		entry.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, e.DN, "dn"))
		attrs := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "attributes")
		for name, values := range e.Attrs {
			if len(wanted) > 0 && !contains(wanted, strings.ToLower(name)) {
				continue
			}
			attr := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "attribute")
			attr.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, "type"))
			set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "values")
			for _, v := range values {
				set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, "value"))
			}
			attr.AppendChild(set)
			attrs.AppendChild(attr)
		}
		entry.AppendChild(attrs)
		out = append(out, entry)
	}
	return out
}

func contains(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

func values(e Entry, name string) []string {
	for k, v := range e.Attrs {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return nil
}

// matches evaluates the and, or, not, equality and presence filters.
func matches(e Entry, f *ber.Packet) bool {
	switch f.Tag {
	case 0:
		for _, c := range f.Children {
			if !matches(e, c) {
				return false
			}
		}
		return true
	case 1:
		for _, c := range f.Children {
			if matches(e, c) {
				return true
			}
		}
		return false
	case 2:
		return len(f.Children) == 1 && !matches(e, f.Children[0])
	case 3:
		if len(f.Children) != 2 {
			return false
		}
		want := text(f.Children[1])
		for _, v := range values(e, text(f.Children[0])) {
			if strings.EqualFold(v, want) {
				return true
			}
		}
		return false
	case 7:
		name := text(f)
		return strings.EqualFold(name, "objectClass") || len(values(e, name)) > 0
	}
	return false
}

// Certificate returns a TLS configuration for 127.0.0.1 and localhost,
// signed by a throwaway authority, and the PEM certificate of that authority.
func Certificate() (*tls.Config, string, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ldaptest authority"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, "", err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour),
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	parent, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, "", err
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, parent, &key.PublicKey, caKey)
	if err != nil {
		return nil, "", err
	}
	config := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS12,
	}
	return config, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})), nil
}
