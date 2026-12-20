package memnet

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/batchconn"
)

var (
	v4 = netip.MustParseAddr("192.0.2.1")
	v6 = netip.MustParseAddr("2001:db8::1")
)

func slots(n int) []batchconn.Msg {
	m := make([]batchconn.Msg, n)
	for i := range m {
		m[i].Buf = make([]byte, 16)
	}
	return m
}

func TestHostAndListen(t *testing.T) {
	n := New()
	listen := n.Host(v4, netip.Addr{})
	if _, err := listen("udp6", 0); !errors.Is(err, syscall.EAFNOSUPPORT) {
		t.Fatalf("udp6 on a v4-only host: %v", err)
	}
	// The first automatic port is taken, so the next one is used.
	if _, err := n.Listen(netip.AddrPortFrom(v4, firstPort)); err != nil {
		t.Fatal(err)
	}
	c, err := listen("udp4", 0)
	if err != nil || c.LocalAddr() != netip.AddrPortFrom(v4, firstPort+1) {
		t.Fatalf("auto port: %v, %v", c, err)
	}
	if _, err := listen("udp4", firstPort+1); !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("taken address: %v", err)
	}
	c.Close()
	if _, err := listen("udp4", firstPort+1); err != nil {
		t.Fatalf("address not freed by Close: %v", err)
	}
	if c6, err := n.Host(netip.Addr{}, v6)("udp6", 7); err != nil || c6.LocalAddr() != netip.AddrPortFrom(v6, 7) {
		t.Fatalf("udp6: %v, %v", c6, err)
	}
}

func TestDelivery(t *testing.T) {
	n := New()
	a, _ := n.Listen(netip.AddrPortFrom(v4, 1))
	b, _ := n.Listen(netip.AddrPortFrom(v4, 2))
	if k, err := a.WriteBatch([]batchconn.Msg{{Buf: []byte("one"), Addr: b.LocalAddr()}, {Buf: []byte("two"), Addr: b.LocalAddr()},
		{Buf: []byte("lost"), Addr: netip.AddrPortFrom(v4, 9)}}); k != 3 || err != nil {
		t.Fatalf("WriteBatch = %d, %v", k, err)
	}
	if !n.Deliver(netip.MustParseAddrPort("198.51.100.1:5"), b.LocalAddr(), []byte("forged")) {
		t.Fatal("Deliver failed")
	}
	msgs := slots(2)
	if k, err := b.ReadBatch(msgs); k != 2 || err != nil || string(msgs[1].Buf[:msgs[1].N]) != "two" || msgs[0].Addr != a.LocalAddr() {
		t.Fatalf("ReadBatch = %d, %v, %+v", k, err, msgs)
	}
	msgs = slots(4)
	if k, _ := b.ReadBatch(msgs); k != 1 || msgs[0].Addr != netip.MustParseAddrPort("198.51.100.1:5") {
		t.Fatalf("forged datagram: %d %+v", k, msgs[0])
	}
	if k, err := b.ReadBatch(nil); k != 0 || err != nil {
		t.Fatalf("empty ReadBatch = %d, %v", k, err)
	}
	if n.Deliver(a.LocalAddr(), netip.AddrPortFrom(v4, 9), nil) {
		t.Fatal("Deliver to nobody succeeded")
	}
	for range QueueLen {
		n.Deliver(a.LocalAddr(), b.LocalAddr(), []byte("x"))
	}
	if n.Deliver(a.LocalAddr(), b.LocalAddr(), []byte("x")) {
		t.Fatal("Deliver to a full queue succeeded")
	}
}

func TestClose(t *testing.T) {
	n := New()
	a, _ := n.Listen(netip.AddrPortFrom(v4, 1))
	done := make(chan error)
	go func() { _, err := a.ReadBatch(slots(1)); done <- err }()
	a.Close()
	a.Close()
	if err := <-done; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("read after Close = %v", err)
	}
	if _, err := a.WriteBatch(slots(1)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("write after Close = %v", err)
	}
}

// recvFrom reads one datagram from c and returns its source.
func recvFrom(t *testing.T, c *Conn) netip.AddrPort {
	t.Helper()
	m := slots(1)
	if n, err := c.ReadBatch(m); n != 1 || err != nil {
		t.Fatalf("read %d, %v", n, err)
	}
	return m[0].Addr
}

func send(c *Conn, dst netip.AddrPort) {
	c.WriteBatch([]batchconn.Msg{{Buf: []byte("x"), Addr: dst}})
}

// EIM keeps the inner port and one mapping for every destination;
// address-and-port filtering lets in only replies from where the mapping
// sent; inner hosts reach each other directly; a taken port moves.
func TestNATEIM(t *testing.T) {
	n := New()
	pub := netip.MustParseAddr("198.51.100.1")
	in1, in2 := netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.3")
	n.AddNAT(pub, EIM, AddrPortFiltering, in1, in2)
	a, _ := n.Listen(netip.AddrPortFrom(in1, firstPort)) // the NAT's first free port too
	a2, _ := n.Listen(netip.AddrPortFrom(in2, firstPort))
	x, _ := n.Listen(netip.MustParseAddrPort("203.0.113.1:1"))
	y, _ := n.Listen(netip.MustParseAddrPort("203.0.113.2:1"))
	send(a, x.LocalAddr())
	send(a, y.LocalAddr())
	if sx, sy := recvFrom(t, x), recvFrom(t, y); sx != netip.AddrPortFrom(pub, firstPort) || sy != sx {
		t.Fatalf("mapped sources %v %v", sx, sy)
	}
	send(a2, x.LocalAddr()) // same inner port: another public port
	if s := recvFrom(t, x); s.Addr() != pub || s.Port() == firstPort {
		t.Fatalf("second host mapped to %v", s)
	}
	send(x, netip.AddrPortFrom(pub, firstPort))
	if s := recvFrom(t, a); s != x.LocalAddr() {
		t.Fatalf("reply from %v", s)
	}
	z, _ := n.Listen(netip.MustParseAddrPort("203.0.113.3:1"))
	if n.Deliver(z.LocalAddr(), netip.AddrPortFrom(pub, firstPort), []byte("x")) {
		t.Fatal("unsolicited datagram let in")
	}
	if n.Deliver(z.LocalAddr(), netip.AddrPortFrom(pub, 9), []byte("x")) {
		t.Fatal("datagram to an unmapped port let in")
	}
	send(a, a2.LocalAddr())
	if s := recvFrom(t, a2); s != a.LocalAddr() {
		t.Fatalf("inner datagram from %v", s)
	}
}

// EDM maps every destination to its own port; with no filtering anyone
// can send through a mapping. The tap sees each datagram after NAT.
func TestNATEDMAndTap(t *testing.T) {
	n := New()
	pub := netip.MustParseAddr("198.51.100.2")
	inner := netip.MustParseAddr("10.0.1.2")
	n.AddNAT(pub, EDM, NoFiltering, inner)
	var seen []netip.AddrPort
	n.Tap(func(src, dst netip.AddrPort, b []byte) { seen = append(seen, src, dst) })
	a, _ := n.Listen(netip.AddrPortFrom(inner, 4000))
	x, _ := n.Listen(netip.MustParseAddrPort("203.0.113.1:1"))
	y, _ := n.Listen(netip.MustParseAddrPort("203.0.113.2:1"))
	send(a, x.LocalAddr())
	send(a, y.LocalAddr())
	sx, sy := recvFrom(t, x), recvFrom(t, y)
	if sx.Addr() != pub || sy.Addr() != pub || sx == sy {
		t.Fatalf("mapped sources %v %v", sx, sy)
	}
	if !n.Deliver(y.LocalAddr(), sx, []byte("x")) || recvFrom(t, a) != y.LocalAddr() {
		t.Fatal("no filtering: y could not use x's mapping")
	}
	if len(seen) != 6 || seen[0] != sx || seen[1] != x.LocalAddr() || seen[5] != a.LocalAddr() {
		t.Fatalf("tap saw %v", seen)
	}
	n.Tap(nil)
	send(a, x.LocalAddr())
	if len(seen) != 6 {
		t.Fatal("tap still called")
	}
}

// A Blocked NAT lets no datagram of its inner hosts out, so none can come
// back; inner hosts still reach each other.
func TestNATBlocked(t *testing.T) {
	n := New()
	pub := netip.MustParseAddr("198.51.100.3")
	in1, in2 := netip.MustParseAddr("10.0.2.2"), netip.MustParseAddr("10.0.2.3")
	n.AddNAT(pub, Blocked, NoFiltering, in1, in2)
	a, _ := n.Listen(netip.AddrPortFrom(in1, 4000))
	b, _ := n.Listen(netip.AddrPortFrom(in2, 4000))
	x, _ := n.Listen(netip.MustParseAddrPort("203.0.113.1:1"))
	if n.Deliver(a.LocalAddr(), x.LocalAddr(), []byte("x")) {
		t.Fatal("datagram left a blocked NAT")
	}
	if n.Deliver(x.LocalAddr(), netip.AddrPortFrom(pub, 4000), []byte("x")) {
		t.Fatal("datagram let into a blocked NAT")
	}
	send(a, b.LocalAddr())
	if s := recvFrom(t, b); s != a.LocalAddr() {
		t.Fatalf("inner datagram from %v", s)
	}
}

// PacketConn reads and writes datagrams with *net.UDPAddr addresses.
func TestPacketConn(t *testing.T) {
	n := New()
	s, _ := n.Listen(netip.MustParseAddrPort("192.0.2.9:3478"))
	c, _ := n.Listen(netip.MustParseAddrPort("192.0.2.10:5"))
	pc := s.PacketConn()
	if pc.LocalAddr().String() != "192.0.2.9:3478" {
		t.Fatalf("local %v", pc.LocalAddr())
	}
	send(c, s.LocalAddr())
	buf := make([]byte, 8)
	k, from, err := pc.ReadFrom(buf)
	if err != nil || k != 1 || from.String() != "192.0.2.10:5" {
		t.Fatalf("ReadFrom %d %v %v", k, from, err)
	}
	if _, err := pc.WriteTo([]byte("yy"), from); err != nil || recvFrom(t, c) != s.LocalAddr() {
		t.Fatalf("WriteTo: %v", err)
	}
	if _, err := pc.WriteTo([]byte("yy"), &net.IPAddr{}); err == nil {
		t.Fatal("WriteTo a non-UDP address")
	}
	for _, f := range []func(time.Time) error{pc.SetDeadline, pc.SetReadDeadline, pc.SetWriteDeadline} {
		if f(time.Time{}) == nil {
			t.Fatal("deadline accepted")
		}
	}
	pc.Close()
	if _, _, err := pc.ReadFrom(buf); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("ReadFrom after Close: %v", err)
	}
}
