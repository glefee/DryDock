package source

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"time"
)

var accountRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,99}$`)

// maxResponse bounds what Drydock reads from a source.
const maxResponse = 32 << 20

// checkURL accepts https addresses, and http on the loopback interface only:
// the access secret travels with every request.
func checkURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || len(raw) > 500 {
		return nil, failure(CodeInvalidConfig, errors.New("the address is not valid"))
	}
	switch u.Scheme {
	case "https":
	case "http":
		host := u.Hostname()
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return nil, failure(CodeInvalidConfig, errors.New("the address must use https"))
		}
	default:
		return nil, failure(CodeInvalidConfig, errors.New("the address must use https"))
	}
	return u, nil
}

// newClient returns a client that follows no redirect, so that a secret is
// never carried to another address than the configured one.
func newClient(cfg Config) (*http.Client, error) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CACertificate != "" {
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM([]byte(cfg.CACertificate)) {
			return nil, failure(CodeInvalidConfig, errors.New("the certificate authority is not a PEM certificate"))
		}
		tlsConfig.RootCAs = pool
	}
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:       tlsConfig,
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 20 * time.Second,
			DisableKeepAlives:     true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// do sends a request and returns the body and the cookies of a 200 answer.
// Nothing a source answers is copied into the error.
func do(ctx context.Context, client *http.Client, method, target string, header http.Header, body []byte) ([]byte, []*http.Cookie, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return nil, nil, failure(CodeInvalidConfig, nil)
	}
	req.Header = header
	req.Header.Set("User-Agent", "drydock")
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, failure(CodeUnreachable, nil)
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, nil, failure(CodeUnauthorized, nil)
	case resp.StatusCode != http.StatusOK:
		return nil, nil, failure(CodeUnexpectedResponse, nil)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return nil, nil, failure(CodeUnreachable, nil)
	}
	if len(data) > maxResponse {
		return nil, nil, failure(CodeTooLarge, nil)
	}
	return data, resp.Cookies(), nil
}
