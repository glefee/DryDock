package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// ErrAddress reports a webhook address that is refused.
var ErrAddress = errors.New("webhook address refused")

// CheckURL accepts an https address; with private set, also http on the
// loopback interface. An address written as a private IP is refused unless
// private is set; names are checked when connecting.
func CheckURL(raw string, private bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || len(raw) > 500 {
		return ErrAddress
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && private && loopback(u.Hostname()):
	default:
		return ErrAddress
	}
	if ip, err := netip.ParseAddr(strings.Trim(u.Hostname(), "[]")); err == nil && refused(ip, private) {
		return ErrAddress
	}
	return nil
}

// shared is the carrier-grade NAT range, not routed on the internet.
var shared = netip.MustParsePrefix("100.64.0.0/10")

// refused tells the addresses a webhook may not reach whatever its name
// says: link-local (cloud metadata), multicast, unspecified; and unless
// private is set, private, shared and loopback addresses.
func refused(ip netip.Addr, private bool) bool {
	ip = ip.Unmap()
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return true
	}
	return !private && (ip.IsPrivate() || ip.IsLoopback() || shared.Contains(ip))
}

// WebhookClient posts JSON with no redirection and refuses forbidden
// addresses at connection time, after name resolution.
func WebhookClient(private bool) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || refused(ap.Addr(), private) {
			return ErrAddress
		}
		return nil
	}}
	transport := &http.Transport{DialContext: dialer.DialContext, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 15 * time.Second, Proxy: nil}
	return &http.Client{
		Transport:     transport,
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Sign returns the signature a receiver checks: HMAC-SHA256 of the body.
func Sign(secret, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// Post sends a signed JSON body. A status outside 2xx is a failure.
func Post(ctx context.Context, client *http.Client, private bool, address, event string, secret, body []byte) error {
	if err := CheckURL(address, private); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(body))
	if err != nil {
		return ErrAddress
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "drydock")
	req.Header.Set("X-Drydock-Event", event)
	req.Header.Set("X-Drydock-Signature", Sign(secret, body))
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("post: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("the receiver answered %d", resp.StatusCode)
	}
	return nil
}
