package netscan

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
)

func TestAddresses(t *testing.T) {
	loopback := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	cases := []struct {
		block   string
		allowed []netip.Prefix
		count   int
		first   string
		err     error
	}{
		{"192.168.1.0/24", DefaultNetworks, 254, "192.168.1.1", nil},
		{"192.168.1.77/24", DefaultNetworks, 254, "192.168.1.1", nil},
		{"10.0.0.4/31", DefaultNetworks, 2, "10.0.0.4", nil},
		{"10.0.0.7", DefaultNetworks, 1, "10.0.0.7", nil},
		{"10.0.0.0/22", DefaultNetworks, 1022, "10.0.0.1", nil},
		{"fd00::/120", DefaultNetworks, 256, "fd00::", nil},
		{"::ffff:10.0.0.7/128", DefaultNetworks, 0, "", ErrInvalidRange},
		{"10.0.0.0/21", DefaultNetworks, 0, "", ErrTooLarge},
		{"fd00::/64", DefaultNetworks, 0, "", ErrTooLarge},
		{"8.8.8.0/24", DefaultNetworks, 0, "", ErrNotAllowed},
		{"127.0.0.0/30", DefaultNetworks, 0, "", ErrNotAllowed},
		{"127.0.0.0/30", loopback, 2, "127.0.0.1", nil},
		{"169.254.169.254", []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, 0, "", ErrNotAllowed},
		{"224.0.0.0/24", []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, 0, "", ErrNotAllowed},
		{"172.16.0.0/11", DefaultNetworks, 0, "", ErrTooLarge},
		{"192.168.1.0/33", DefaultNetworks, 0, "", ErrInvalidRange},
		{"fe80::1%eth0", DefaultNetworks, 0, "", ErrInvalidRange},
		{"example.com", DefaultNetworks, 0, "", ErrInvalidRange},
		{"", DefaultNetworks, 0, "", ErrInvalidRange},
	}
	for _, c := range cases {
		got, err := Addresses(c.block, c.allowed)
		if !errors.Is(err, c.err) {
			t.Errorf("%q: error %v, want %v", c.block, err, c.err)
			continue
		}
		if len(got) != c.count || (c.count > 0 && got[0].String() != c.first) {
			t.Errorf("%q: %d addresses from %v, want %d from %s", c.block, len(got), got[:min(1, len(got))], c.count, c.first)
		}
	}
}

func TestAddressesRefusesABlockWiderThanTheAllowedNetwork(t *testing.T) {
	allowed := []netip.Prefix{netip.MustParsePrefix("10.1.2.0/25")}
	if _, err := Addresses("10.1.2.0/24", allowed); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("error %v, want %v", err, ErrNotAllowed)
	}
}

func TestParseNetworks(t *testing.T) {
	got, err := ParseNetworks([]string{"10.1.2.3/24", "fd00::/8"})
	if err != nil || len(got) != 2 || got[0].String() != "10.1.2.0/24" {
		t.Fatalf("got %v, %v", got, err)
	}
	if _, err := ParseNetworks([]string{"10.1.2.3"}); err == nil {
		t.Fatal("a bare address was accepted as a network")
	}
}

// serve answers every connection with greeting and returns the port.
func serve(t *testing.T, greeting string) int {
	t.Helper()
	var lc net.ListenConfig
	listener, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte(greeting))
			_ = conn.Close()
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

func TestScanKeepsSSHServersOnly(t *testing.T) {
	local := []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	scanner := Scanner{Lookup: func(context.Context, string) ([]string, error) { return []string{"host.example.com."}, nil }}

	hosts := scanner.Scan(t.Context(), local, serve(t, "SSH-2.0-OpenSSH_9.9\x1b[31m\r\n"))
	if len(hosts) != 1 || hosts[0].Address != "127.0.0.1" || hosts[0].Banner != "SSH-2.0-OpenSSH_9.9[31m" || hosts[0].Name != "host.example.com" {
		t.Fatalf("hosts = %+v", hosts)
	}

	if hosts := scanner.Scan(t.Context(), local, serve(t, "HTTP/1.1 400 Bad Request\r\n")); len(hosts) != 0 {
		t.Fatalf("a server that is not SSH was kept: %+v", hosts)
	}
	if hosts := scanner.Scan(t.Context(), local, serve(t, "")); len(hosts) != 0 {
		t.Fatalf("a silent server was kept: %+v", hosts)
	}
}

func TestScanStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	addresses, err := Addresses("10.255.255.0/24", DefaultNetworks)
	if err != nil {
		t.Fatal(err)
	}
	if hosts := (Scanner{}).Scan(ctx, addresses, 22); len(hosts) != 0 {
		t.Fatalf("hosts = %+v", hosts)
	}
}
