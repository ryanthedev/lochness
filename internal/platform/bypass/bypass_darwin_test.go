package bypass

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// DW-7.3 (macOS socket binding): with a default interface known, a
// socket made through the hook is bound to it (IP_BOUND_IF for IPv4,
// IPV6_BOUND_IF for IPv6) before it connects or binds; a loopback
// destination and an unknown default interface bind nothing; a socket
// that cannot be bound is not used; a real bind to lo0 works.
func TestP3_DW_7_3_DarwinBoundIf(t *testing.T) {
	r := &recorder{}
	h := New(Options{Setsockopt: r.set, InterfaceIndex: index})
	apply := func(network, address string) error { return h.apply(3, network, address) }
	// No default interface: nothing.
	if err := apply("udp4", "0.0.0.0:0"); err != nil || len(r.calls()) != 0 {
		t.Fatalf("unknown interface: %v %+v", err, r.calls())
	}
	if err := h.SetDefaultInterface("en0"); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{{"tcp4", "198.51.100.1:443"}, {"udp6", "[::]:0"}, {"tcp6", "[2001:db8::1]:443"}, {"udp4", "0.0.0.0:41641"},
		{"tcp4", "127.0.0.1:443"}, {"tcp6", "[::1]:443"}} {
		if err := apply(c[0], c[1]); err != nil {
			t.Fatal(c, err)
		}
	}
	v4, v6 := opt{unix.IPPROTO_IP, unix.IP_BOUND_IF, 4}, opt{unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, 4}
	if got := r.calls(); !slices.Equal(got, []opt{v4, v6, v6, v4}) {
		t.Fatalf("setsockopt calls %+v", got)
	}
	r.err = errors.New("invalid argument")
	if err := apply("tcp6", "[2001:db8::1]:443"); err == nil || !strings.Contains(err.Error(), "IPV6_BOUND_IF to interface 4: invalid argument") {
		t.Fatalf("unbindable: %v", err)
	}
	if err := apply("tcp4", "198.51.100.1:443"); err == nil || !strings.Contains(err.Error(), "IP_BOUND_IF to interface 4") {
		t.Fatalf("unbindable: %v", err)
	}

	// Review major 3: with no default interface known (Wi-Fi gone, the
	// link monitor failing) and an exit node's default routes in the
	// tunnel, a socket is refused, never left unbound; loopback still
	// works; without the default routes unbound is fine again.
	calls := len(r.calls())
	if err := h.SetDefaultInterface(""); err != nil {
		t.Fatal(err)
	}
	h.SetTunnelRoutes([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")})
	for _, c := range [][2]string{{"tcp4", "198.51.100.1:443"}, {"udp6", "[::]:0"}} {
		if err := apply(c[0], c[1]); !errors.Is(err, ErrNoDefaultInterface) {
			t.Fatalf("%v with no default interface: %v", c, err)
		}
	}
	if err := apply("tcp4", "127.0.0.1:443"); err != nil {
		t.Fatalf("loopback: %v", err)
	}
	h.SetTunnelRoutes(nil)
	if err := apply("tcp4", "198.51.100.1:443"); err != nil || len(r.calls()) != calls {
		t.Fatalf("no exit node: %v", err)
	}

	// The real setsockopt, through Dial and ListenConfig: bound to lo0, a
	// UDP socket still binds and a dial to a local listener (not loopback:
	// skipped) connects.
	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Skip(err)
	}
	real := New(Options{})
	if err := real.SetDefaultInterface(lo.Name); err != nil {
		t.Fatal(err)
	}
	pc, err := real.ListenConfig().ListenPacket(context.Background(), "udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close() // drop: test cleanup
	got, err := unix.GetsockoptInt(fdOf(t, pc), unix.IPPROTO_IP, unix.IP_BOUND_IF)
	if err != nil || got != lo.Index {
		t.Fatalf("IP_BOUND_IF %d %v, want %d", got, err, lo.Index)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close() // drop: test cleanup
	c, err := real.Dial(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Close() // drop: test cleanup
}

func fdOf(t *testing.T, pc net.PacketConn) int {
	t.Helper()
	sc, err := pc.(*net.UDPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	fd := -1
	if err := sc.Control(func(f uintptr) { fd = int(f) }); err != nil {
		t.Fatal(err)
	}
	return fd
}
