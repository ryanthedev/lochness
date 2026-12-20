package connmgr

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/memnet"
)

var bg = context.Background()

// fakeIfaces replaces the interface list for one test: each interface
// name maps to its addresses, in order.
func fakeIfaces(t *testing.T, order []string, addrs map[string][]net.Addr) {
	t.Helper()
	setList(t, func() ([]net.Interface, error) {
		out := make([]net.Interface, len(order))
		for i, n := range order {
			out[i] = net.Interface{Index: i + 1, Name: n}
		}
		return out, nil
	})
	setAddrs(t, func(i *net.Interface) ([]net.Addr, error) { return addrs[i.Name], nil })
}

func ipnet(s string) *net.IPNet {
	ip, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	n.IP = ip
	return n
}

// bound is a Conn open on memnet port 41641 whose overlay is the node's
// own addresses 100.64.0.1/32 and fd7a::1/128 (as the Reconciler passes
// them with no netmap prefixes).
func bound(t *testing.T) *Conn {
	t.Helper()
	c, _ := open(t, memnet.New(), hostA4, hostA6, 41641)
	c.SetOverlay([]netip.Prefix{pfx("100.64.0.1/32"), pfx("fd7a::1/128")})
	return c
}

// DW-2.5 (same result as plan 1 DW-7.6): the TUN carrying the node's own
// addresses, an overlay address on another interface, link-local v4/v6,
// loopback, multicast, unspecified, a global IPv6 and two LAN IPv4
// addresses give the two IPv4 addresses in enumeration order, then the
// IPv6, each with the bound port, and nothing else.
func TestDW_2_5_FilterAndOrder(t *testing.T) {
	c := bound(t)
	fakeIfaces(t, []string{"lo", "vpn", "en0", "utun3", "en1"}, map[string][]net.Addr{
		"lo":    {ipnet("127.0.0.1/8"), ipnet("::1/128")},
		"vpn":   {ipnet("100.64.0.1/32"), ipnet("fd7a::1/128")},
		"en0":   {ipnet("fe80::1/64"), ipnet("2001:db8::5/64"), ipnet("192.168.1.10/24"), ipnet("169.254.3.4/16")},
		"utun3": {ipnet("100.64.0.1/32"), ipnet("fe80::99/64")}, // the node's TUN
		"en1":   {ipnet("224.0.0.251/32"), ipnet("0.0.0.0/0"), ipnet("10.0.0.7/8")},
	})
	got, err := c.LocalEndpoints(bg)
	want := aps("192.168.1.10:41641", "10.0.0.7:41641", "[2001:db8::5]:41641")
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("LocalEndpoints = %v, %v; want %v", got, err, want)
	}
}

// DW-2.5: an address inside a netmap overlay prefix is never returned.
func TestDW_2_5_OverlayPrefixExcluded(t *testing.T) {
	c := bound(t)
	c.SetOverlay([]netip.Prefix{pfx("100.64.0.0/10"), pfx("100.64.0.1/32")})
	fakeIfaces(t, []string{"en0"}, map[string][]net.Addr{
		"en0": {ipnet("100.100.1.1/32"), ipnet("192.0.2.9/24")},
	})
	got, err := c.LocalEndpoints(bg)
	if want := aps("192.0.2.9:41641"); err != nil || !slices.Equal(got, want) {
		t.Fatalf("LocalEndpoints = %v, %v; want %v", got, err, want)
	}
}

// DW-2.5: with only loopback (plus link-local and overlay addresses),
// loopback is returned, each address once.
func TestDW_2_5_LoopbackLastResort(t *testing.T) {
	c := bound(t)
	fakeIfaces(t, []string{"lo", "en0"}, map[string][]net.Addr{
		"lo":  {ipnet("127.0.0.1/8"), ipnet("::1/128"), ipnet("127.0.0.1/8")},
		"en0": {ipnet("fe80::1/64"), ipnet("100.64.0.1/32")},
	})
	got, err := c.LocalEndpoints(bg)
	if want := aps("127.0.0.1:41641", "[::1]:41641"); err != nil || !slices.Equal(got, want) {
		t.Fatalf("LocalEndpoints = %v, %v; want %v", got, err, want)
	}
}

type otherAddr struct{}

func (otherAddr) Network() string { return "other" }
func (otherAddr) String() string  { return "other" }

// DW-2.5: an address that is not a *net.IPNet is skipped, and so is a
// malformed one; a repeat of a non-loopback address is listed once.
func TestDW_2_5_NonIPNetSkipped(t *testing.T) {
	c := bound(t)
	fakeIfaces(t, []string{"en0"}, map[string][]net.Addr{
		"en0": {otherAddr{}, &net.IPAddr{IP: net.ParseIP("192.0.2.1")}, &net.IPNet{IP: net.IP{1, 2, 3}},
			ipnet("192.0.2.9/24"), ipnet("192.0.2.9/24")},
	})
	got, err := c.LocalEndpoints(bg)
	if want := aps("192.0.2.9:41641"); err != nil || !slices.Equal(got, want) {
		t.Fatalf("LocalEndpoints = %v, %v; want %v", got, err, want)
	}
}

// At most wire.MaxEndpoints are returned.
func TestLocalEndpointsCap(t *testing.T) {
	c := bound(t)
	var addrs []net.Addr
	for i := range wire.MaxEndpoints + 5 {
		addrs = append(addrs, &net.IPNet{IP: net.IPv4(10, 1, byte(i/256), byte(i)), Mask: net.CIDRMask(8, 32)})
	}
	fakeIfaces(t, []string{"en0"}, map[string][]net.Addr{"en0": addrs})
	if got, err := c.LocalEndpoints(bg); err != nil || len(got) != wire.MaxEndpoints {
		t.Fatalf("got %d endpoints, %v", len(got), err)
	}
}

// DW-2.5: before Open, after Close, and on a listInterfaces or
// interfaceAddrs error, LocalEndpoints fails (never port 0).
func TestDW_2_5_Errors(t *testing.T) {
	c, _ := New(baseOpts())
	if eps, err := c.LocalEndpoints(bg); err == nil || eps != nil || !strings.Contains(err.Error(), "not bound") {
		t.Fatalf("before Open: %v, %v", eps, err)
	}
	b := bound(t)
	b.Close()
	if _, err := b.LocalEndpoints(bg); err == nil || !strings.Contains(err.Error(), "not bound") {
		t.Fatalf("after Close: %v", err)
	}
	b = bound(t)
	setList(t, func() ([]net.Interface, error) { return nil, errors.New("no list") })
	if _, err := b.LocalEndpoints(bg); err == nil || !strings.Contains(err.Error(), "no list") {
		t.Fatalf("listInterfaces error: %v", err)
	}
	fakeIfaces(t, []string{"en0"}, nil)
	setAddrs(t, func(*net.Interface) ([]net.Addr, error) { return nil, errors.New("no addrs") })
	if _, err := b.LocalEndpoints(bg); err == nil || !strings.Contains(err.Error(), "en0: no addrs") {
		t.Fatalf("interfaceAddrs error: %v", err)
	}
}

func TestLocalEndpointsIgnoresAppleVirtualInterfaces(t *testing.T) {
	c := bound(t)
	fakeIfaces(t, []string{"en0", "ipsec0", "awdl0", "llw0", "anpi0"}, map[string][]net.Addr{
		"en0":    {ipnet("192.168.1.73/24")},
		"ipsec0": {ipnet("fd74:6572:6d6e:7573:d:3193:f110:d53/64")},
		"awdl0":  {ipnet("fd00:1234::1/64")},
		"llw0":   {ipnet("fd00:5678::1/64")},
		"anpi0":  {ipnet("fdf4:8a00:5990::1/64")},
	})
	got, err := c.LocalEndpoints(bg)
	want := aps("192.168.1.73:41641")
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("LocalEndpoints = %v, %v; want %v", got, err, want)
	}
}
