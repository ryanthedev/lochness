//go:build darwin && !ios

package linkmon

import (
	"errors"
	"net"
	"testing"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// The real PF_ROUTE socket opens without privilege and closes; a socket
// error is reported.
func TestOpenRouteSocket(t *testing.T) {
	r, err := openRouteSocket()
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	old := socket
	defer func() { socket = old }()
	socket = func(int, int, int) (int, error) { return -1, unix.EMFILE }
	if _, err := openRouteSocket(); !errors.Is(err, unix.EMFILE) {
		t.Fatalf("socket error: %v", err)
	}
}

// The real RIB yields this Mac's default interface (when it has one);
// RIB read and parse errors are reported.
func TestDefaultInterfaceDarwin(t *testing.T) {
	name, skipped, err := defaultInterface()
	if err != nil || skipped != 0 {
		t.Fatal(skipped, err)
	}
	if name != "" {
		if _, err := net.InterfaceByName(name); err != nil {
			t.Fatalf("default interface %q: %v", name, err)
		}
	}
	old := fetchRIB
	defer func() { fetchRIB = old }()
	fetchRIB = func(int, route.RIBType, int) ([]byte, error) { return nil, errors.New("boom") }
	if _, _, err := defaultInterface(); err == nil {
		t.Fatal("fetch error")
	}
	fetchRIB = func(int, route.RIBType, int) ([]byte, error) { return []byte{0, 0, 5, 1, 0, 0}, nil } // length 0: invalid
	if _, _, err := defaultInterface(); err == nil {
		t.Fatal("parse error")
	}
}

// defaultIndex takes the unscoped, up IPv4 default route, else the first
// IPv6 one, ignoring other messages, scoped, down and non-default routes,
// and counts the route messages too short to hold a netmask.
func TestDefaultIndexDarwin(t *testing.T) {
	v4 := func(idx, flags int, dst, mask [4]byte) *route.RouteMessage {
		addrs := make([]route.Addr, unix.RTAX_MAX)
		addrs[unix.RTAX_DST] = &route.Inet4Addr{IP: dst}
		addrs[unix.RTAX_NETMASK] = &route.Inet4Addr{IP: mask}
		return &route.RouteMessage{Index: idx, Flags: flags, Addrs: addrs}
	}
	v6 := func(idx int, dst [16]byte, mask route.Addr) *route.RouteMessage {
		addrs := make([]route.Addr, unix.RTAX_MAX)
		addrs[unix.RTAX_DST] = &route.Inet6Addr{IP: dst}
		addrs[unix.RTAX_NETMASK] = mask
		return &route.RouteMessage{Index: idx, Flags: unix.RTF_UP, Addrs: addrs}
	}
	up := unix.RTF_UP | unix.RTF_GATEWAY
	msgs := []route.Message{
		&route.InterfaceMessage{},
		&route.RouteMessage{Flags: up, Addrs: []route.Addr{nil}}, // too few addresses
		v4(1, 0, [4]byte{}, [4]byte{}),                           // down
		v4(2, up|unix.RTF_IFSCOPE, [4]byte{}, [4]byte{}),         // scoped
		v4(3, up, [4]byte{10}, [4]byte{255}),                     // not a default route
		v4(4, up, [4]byte{10}, [4]byte{}),                        // a /0 to 10.0.0.0 is no default either
		v6(5, [16]byte{}, &route.Inet6Addr{IP: [16]byte{0xff}}),  // not /0
		v6(6, [16]byte{1}, nil),                                  // not ::
		v6(7, [16]byte{}, nil),
		v6(8, [16]byte{}, &route.Inet6Addr{}),
	}
	if got, skipped := defaultIndex(msgs); got != 7 || skipped != 1 {
		t.Fatalf("v6 fallback: %d, skipped %d", got, skipped)
	}
	v4first := append(msgs, v4(9, up, [4]byte{}, [4]byte{}), v4(11, up, [4]byte{}, [4]byte{}), msgs[1])
	if got, skipped := defaultIndex(v4first); got != 9 || skipped != 2 {
		t.Fatalf("v4 default: %d, skipped %d", got, skipped)
	}
	// Review major 3 / row 137: an IPv4 default without an interface
	// (index 0) neither wins nor hides the IPv6 one (an IPv6-only uplink).
	if got, _ := defaultIndex(append([]route.Message{v4(0, up, [4]byte{}, [4]byte{})}, msgs...)); got != 7 {
		t.Fatalf("index-0 IPv4 default: %d, want the IPv6 fallback", got)
	}
	if got, _ := defaultIndex([]route.Message{v6(0, [16]byte{}, nil)}); got != 0 {
		t.Fatalf("index-0 IPv6 default: %d", got)
	}
	if got, _ := defaultIndex(msgs[:5]); got != 0 {
		t.Fatalf("none: %d", got)
	}
	bad := v4(10, up, [4]byte{}, [4]byte{})
	bad.Addrs[unix.RTAX_NETMASK] = &route.LinkAddr{}
	if got, skipped := defaultIndex([]route.Message{bad}); got != 0 || skipped != 0 {
		t.Fatalf("link-address mask: %d", got)
	}
}
