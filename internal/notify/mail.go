// Package notify sends alerts: mail over SMTP and signed webhooks.
package notify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ErrConfig reports a mail server address that cannot be used.
var ErrConfig = errors.New("invalid mail server configuration")

// Mailer sends mail through one server.
type Mailer struct {
	host     string
	port     string
	implicit bool
	from     *mail.Address
	username string
	password string
	// Roots verifies the certificate of the server; the system's when nil.
	Roots *x509.CertPool
	// Dial is replaced by tests; it opens the connection to the server.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
}

// NewMailer reads "smtp://host:587" (STARTTLS, required unless the host is
// on the loopback interface) or "smtps://host:465" (TLS from the start).
func NewMailer(serverURL, from, username, password string) (*Mailer, error) {
	u, err := url.Parse(serverURL)
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" {
		return nil, ErrConfig
	}
	var implicit bool
	port := u.Port()
	switch u.Scheme {
	case "smtp":
		if port == "" {
			port = "587"
		}
	case "smtps":
		implicit = true
		if port == "" {
			port = "465"
		}
	default:
		return nil, ErrConfig
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return nil, ErrConfig
	}
	return NewMailerFor(u.Hostname(), n, implicit, from, username, password)
}

// hostPattern is what a mail server name or address may hold.
var hostPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$|^[0-9A-Fa-f:.]+$`)

// NewMailerFor returns a mailer for host and port, with TLS from the start
// when implicit, STARTTLS otherwise.
func NewMailerFor(host string, port int, implicit bool, from, username, password string) (*Mailer, error) {
	if !hostPattern.MatchString(host) || port < 1 || port > 65535 {
		return nil, ErrConfig
	}
	sender, err := mail.ParseAddress(from)
	if err != nil {
		return nil, ErrConfig
	}
	if strings.ContainsAny(username+password, "\r\n\x00") {
		return nil, ErrConfig
	}
	m := &Mailer{host: host, port: strconv.Itoa(port), implicit: implicit, from: sender, username: username, password: password}
	m.Dial = (&net.Dialer{Timeout: 15 * time.Second}).DialContext
	return m, nil
}

// Describe returns the server, the TLS mode and the sender of the mailer.
func (m *Mailer) Describe() (host string, port int, implicit bool, from string) {
	port, _ = strconv.Atoi(m.port)
	return m.host, port, m.implicit, m.from.String()
}

// Stages of a delivery, as a SendError names them.
const (
	StageReach     = "reach"
	StageTLS       = "tls"
	StageAuth      = "auth"
	StageSender    = "sender"
	StageRecipient = "recipient"
	StageData      = "data"
)

// SendError tells at which stage a delivery failed.
type SendError struct {
	Stage string
	Err   error
}

func (e *SendError) Error() string { return e.Stage + ": " + e.Err.Error() }

func (e *SendError) Unwrap() error { return e.Err }

func stage(name string, err error) error { return &SendError{Stage: name, Err: err} }

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Address returns a checked mail address, or an error.
func Address(s string) (string, error) {
	a, err := mail.ParseAddress(s)
	if err != nil || a.Name != "" || strings.ContainsAny(a.Address, "\r\n<>") || len(a.Address) > 254 {
		return "", errors.New("invalid mail address")
	}
	return a.Address, nil
}

// Message builds a plain text message. Every header Drydock writes is
// encoded: nothing from an alert can add a header.
func (m *Mailer) Message(to []string, subject, body string, now time.Time) ([]byte, error) {
	for _, address := range to {
		if _, err := Address(address); err != nil {
			return nil, err
		}
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s\r\n", m.from.String())
	fmt.Fprintf(&b, "To: %s\r\n", strings.Join(to, ", "))
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", strings.Join(strings.Fields(subject), " ")))
	fmt.Fprintf(&b, "Date: %s\r\n", now.Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <%s@drydock>\r\n", hex.EncodeToString(id))
	b.WriteString("Auto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	qp := quotedprintable.NewWriter(&b)
	if _, err := qp.Write([]byte(strings.ReplaceAll(body, "\n", "\r\n"))); err != nil {
		return nil, err
	}
	if err := qp.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Send delivers a message to its recipients.
func (m *Mailer) Send(ctx context.Context, to []string, subject, body string) error {
	msg, err := m.Message(to, subject, body, time.Now())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	conn, err := m.Dial(ctx, "tcp", net.JoinHostPort(m.host, m.port))
	if err != nil {
		return stage(StageReach, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	config := &tls.Config{ServerName: m.host, MinVersion: tls.VersionTLS12, RootCAs: m.Roots}
	if m.implicit {
		conn = tls.Client(conn, config)
	}
	client, err := smtp.NewClient(conn, m.host)
	if err != nil {
		_ = conn.Close()
		if m.implicit {
			return stage(StageTLS, err)
		}
		return stage(StageReach, err)
	}
	defer func() { _ = client.Close() }()
	if !m.implicit {
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(config); err != nil {
				return stage(StageTLS, err)
			}
		} else if !loopback(m.host) {
			// Credentials and alerts do not travel in clear across a network.
			return stage(StageTLS, errors.New("the mail server does not offer STARTTLS"))
		}
	}
	if m.username != "" {
		if err := client.Auth(smtp.PlainAuth("", m.username, m.password, m.host)); err != nil {
			return stage(StageAuth, err)
		}
	}
	if err := client.Mail(m.from.Address); err != nil {
		return stage(StageSender, err)
	}
	for _, address := range to {
		if err := client.Rcpt(address); err != nil {
			return stage(StageRecipient, err)
		}
	}
	w, err := client.Data()
	if err != nil {
		return stage(StageData, err)
	}
	if _, err := w.Write(msg); err != nil {
		return stage(StageData, err)
	}
	if err := w.Close(); err != nil {
		return stage(StageData, err)
	}
	if err := client.Quit(); err != nil {
		return stage(StageData, err)
	}
	return nil
}
