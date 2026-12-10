// Package netscan looks for SSH servers in an address range. It opens a TCP
// connection, reads the banner the server sends first, and sends nothing.
package netscan

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// MaxAddresses bounds the size of a scanned range.
const MaxAddresses = 1024

const (
	workers        = 128
	connectTimeout = 2 * time.Second
	bannerTimeout  = 2 * time.Second
	lookupTimeout  = time.Second
	maxBanner      = 255
)

// Errors a range can be refused with.
var (
	ErrInvalidRange = errors.New("the range is not a CIDR block")
	ErrTooLarge     = errors.New("the range holds too many addresses")
	ErrNotAllowed   = errors.New("the range is outside the networks Drydock may scan")
)

// DefaultNetworks are the private ranges scanned when none is configured.
var DefaultNetworks = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

// ParseNetworks reads a list of CIDR blocks.
func ParseNetworks(list []string) ([]netip.Prefix, error) {
	networks := make([]netip.Prefix, 0, len(list))
	for _, item := range list {
		prefix, err := netip.ParsePrefix(item)
		if err != nil {
			return nil, ErrInvalidRange
		}
		networks = append(networks, prefix.Masked())
	}
	return networks, nil
}

// Addresses lists the addresses of a CIDR block that lies inside one of the
// allowed networks. The network and broadcast addresses of an IPv4 block are
// left out.
func Addresses(block string, allowed []netip.Prefix) ([]netip.Addr, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(block))
	if err != nil {
		addr, addrErr := netip.ParseAddr(strings.TrimSpace(block))
		if addrErr != nil || addr.Zone() != "" {
			return nil, ErrInvalidRange
		}
		prefix = netip.PrefixFrom(addr, addr.BitLen())
	}
	if prefix.Addr().Is4In6() {
		return nil, ErrInvalidRange
	}
	prefix = prefix.Masked()
	hostBits := prefix.Addr().BitLen() - prefix.Bits()
	if hostBits > 10 {
		return nil, ErrTooLarge
	}
	first := prefix.Addr()
	if first.IsLinkLocalUnicast() || first.IsMulticast() || first.IsUnspecified() || !within(prefix, allowed) {
		return nil, ErrNotAllowed
	}

	count := 1 << hostBits
	addresses := make([]netip.Addr, 0, count)
	for addr, i := first, 0; i < count; addr, i = addr.Next(), i+1 {
		if first.Is4() && hostBits >= 2 && (i == 0 || i == count-1) {
			continue
		}
		addresses = append(addresses, addr)
	}
	return addresses, nil
}

func within(prefix netip.Prefix, allowed []netip.Prefix) bool {
	for _, network := range allowed {
		if network.Bits() <= prefix.Bits() && network.Contains(prefix.Addr()) {
			return true
		}
	}
	return false
}

// Host is an address where an SSH server answered.
type Host struct {
	Address string
	// Banner is the software the server announces, reduced to printable ASCII.
	Banner string
	// Name is the reverse DNS name of the address, when it has a usable one.
	Name string
}

// Scanner finds SSH servers. The zero value is ready to use.
type Scanner struct {
	// Lookup resolves an address to names; the system resolver when nil.
	Lookup func(ctx context.Context, addr string) ([]string, error)
}

// Scan returns the addresses that answer as SSH servers on port, in order.
func (s Scanner) Scan(ctx context.Context, addresses []netip.Addr, port int) []Host {
	found := make([]*Host, len(addresses))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range min(workers, len(addresses)) {
		wg.Go(func() {
			for i := range jobs {
				found[i] = s.probe(ctx, addresses[i], port)
			}
		})
	}
feed:
	for i := range addresses {
		select {
		case jobs <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()

	hosts := make([]Host, 0)
	for _, h := range found {
		if h != nil {
			hosts = append(hosts, *h)
		}
	}
	return hosts
}

func (s Scanner) probe(ctx context.Context, addr netip.Addr, port int) *Host {
	dialer := net.Dialer{Timeout: connectTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(addr.String(), strconv.Itoa(port)))
	if err != nil {
		return nil
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(bannerTimeout)); err != nil {
		return nil
	}
	line, err := bufio.NewReaderSize(conn, maxBanner).ReadSlice('\n')
	if err != nil || !strings.HasPrefix(string(line), "SSH-") {
		return nil
	}
	host := &Host{Address: addr.String(), Banner: printable(string(line))}

	lookup := s.Lookup
	if lookup == nil {
		lookup = net.DefaultResolver.LookupAddr
	}
	lookupCtx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	if names, err := lookup(lookupCtx, host.Address); err == nil && len(names) > 0 {
		host.Name = strings.TrimSuffix(names[0], ".")
	}
	return host
}

// printable keeps the visible ASCII characters of what a server announces.
func printable(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if r >= 0x20 && r < 0x7f {
			b.WriteRune(r)
		}
	}
	return b.String()
}
