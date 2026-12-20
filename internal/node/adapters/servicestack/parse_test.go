package servicestack

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// tcpSeg is an IPv4 (v 4) or IPv6 (v 6) packet carrying a bare TCP SYN
// header from src:sport to dst:dport (checksums zero: parseTCP reads
// none).
func tcpSeg(v int, src, dst netip.Addr, sport, dport uint16) []byte {
	l4 := make([]byte, 20)
	binary.BigEndian.PutUint16(l4[0:], sport)
	binary.BigEndian.PutUint16(l4[2:], dport)
	l4[12], l4[13] = 5<<4, 0x02
	if v == 4 {
		h := make([]byte, 20, 20+len(l4))
		h[0] = 0x45
		binary.BigEndian.PutUint16(h[2:], uint16(20+len(l4)))
		h[8], h[9] = 64, 6
		s, d := src.As4(), dst.As4()
		copy(h[12:], s[:])
		copy(h[16:], d[:])
		return append(h, l4...)
	}
	h := make([]byte, 40, 40+len(l4))
	h[0] = 0x60
	binary.BigEndian.PutUint16(h[4:], uint16(len(l4)))
	h[6], h[7] = 6, 64
	s, d := src.As16(), dst.As16()
	copy(h[8:], s[:])
	copy(h[24:], d[:])
	return append(h, l4...)
}

// parseTCP takes only whole, unfragmented TCP segments with every header
// inside the packet; untrusted input never panics and never yields a
// port from outside the TCP header.
func TestParseTCP(t *testing.T) {
	ok4, ok6 := tcpSeg(4, peer4, self4, 40000, 22), tcpSeg(6, peer6, self6, 40001, 22)
	mod := func(b []byte, f func([]byte) []byte) []byte { return f(append([]byte(nil), b...)) }
	for _, c := range []struct {
		name string
		pkt  []byte
		ok   bool
	}{
		{"ipv4", ok4, true},
		{"ipv6", ok6, true},
		{"empty", nil, false},
		{"short ipv4", ok4[:19], false},
		{"short ipv6", ok6[:39], false},
		{"version 5", mod(ok4, func(b []byte) []byte { b[0] = 0x55; return b }), false},
		{"ihl 4", mod(ok4, func(b []byte) []byte { b[0] = 0x44; return b }), false},
		{"ihl past total", mod(ok4, func(b []byte) []byte { b[0] = 0x4f; return b }), false},
		{"total past the packet", mod(ok4, func(b []byte) []byte { binary.BigEndian.PutUint16(b[2:], 41); return b }), false},
		{"more fragments", mod(ok4, func(b []byte) []byte { b[6] = 0x20; return b }), false},
		{"later fragment", mod(ok4, func(b []byte) []byte { b[7] = 1; return b }), false},
		{"don't fragment is fine", mod(ok4, func(b []byte) []byte { b[6] = 0x40; return b }), true},
		{"udp", mod(ok4, func(b []byte) []byte { b[9] = 17; return b }), false},
		{"tcp header cut", mod(ok4, func(b []byte) []byte { binary.BigEndian.PutUint16(b[2:], 39); return b[:39] }), false},
		{"ipv6 extension header", mod(ok6, func(b []byte) []byte { b[6] = 0; return b }), false},
		{"ipv6 payload past the packet", mod(ok6, func(b []byte) []byte { binary.BigEndian.PutUint16(b[4:], 21); return b }), false},
		{"ipv6 tcp header cut", mod(ok6, func(b []byte) []byte { binary.BigEndian.PutUint16(b[4:], 19); return b[:59] }), false},
	} {
		id, _, ok := parseTCP(c.pkt)
		if ok != c.ok {
			t.Errorf("%s: ok %v, want %v", c.name, ok, c.ok)
			continue
		}
		if ok && id.LocalPort != 22 {
			t.Errorf("%s: port %d", c.name, id.LocalPort)
		}
	}
}

func FuzzParseTCP(f *testing.F) {
	f.Add(tcpSeg(4, peer4, self4, 1, 22))
	f.Add(tcpSeg(6, peer6, self6, 1, 22))
	f.Fuzz(func(t *testing.T, b []byte) {
		if id, _, ok := parseTCP(b); ok && id.LocalAddress.Len() != 4 && id.LocalAddress.Len() != 16 {
			t.Fatal(id)
		}
	})
}

// New refuses a missing Inject and an MTU out of range; a nil Hold is
// always on.
func TestNewOptions(t *testing.T) {
	inject := func(context.Context, []byte) error { return nil }
	for _, o := range []Options{{MTU: 1280}, {Inject: inject, MTU: 1279}, {Inject: inject, MTU: 65536}} {
		if _, err := New(o); err == nil {
			t.Errorf("New(%+v) accepted", o)
		}
	}
	s, err := New(Options{Inject: inject, MTU: 1280})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := s.Listen(22)
	if err != nil || !s.live.Load() {
		t.Fatalf("Listen without Hold: %v", err)
	}
	if _, err := s.Listen(22); err == nil {
		t.Fatal("a second listener on 22")
	}
	if _, err := s.Listen(0); err == nil {
		t.Fatal("port 0")
	}
	ln.Close()
	s.Close()
}

// An Inject error (the path off or gone) drops the packet, counted.
func TestInjectErrorCounted(t *testing.T) {
	p := newPeer(t, peer4)
	s, err := New(Options{Inject: func(context.Context, []byte) error { return errors.New("off") }, MTU: 1280})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetAddresses(selfs)
	p.svc.Store(s)
	ln, _ := s.Listen(22)
	defer ln.Close()
	if _, err := p.dial(shortCtx(t), netip.AddrPortFrom(self4, 22)); err == nil {
		t.Fatal("connected with every reply dropped")
	}
	if st := s.Stats(); st.Taken == 0 || st.Dropped == 0 || st.Sent != 0 {
		t.Fatalf("stats %+v", st)
	}
}

// While a listener exists, packets that are not whole TCP segments to an
// own address are still left to the OS: malformed, fragments, UDP.
func TestInboundLeavesNonTCP(t *testing.T) {
	s, _, _ := newPair(t)
	ln, _ := s.Listen(22)
	defer ln.Close()
	syn := tcpSeg(4, peer4, self4, 40000, 22)
	frag := append([]byte(nil), syn...)
	frag[6] = 0x20
	for _, pkt := range [][]byte{nil, {0x45}, frag, tcpSeg(4, peer4, other4, 40000, 22)} {
		if s.Inbound(pkt) {
			t.Fatalf("took %x", pkt)
		}
	}
	if !s.Inbound(syn) {
		t.Fatal("a SYN to an own address on a listening port was not taken")
	}
}

// Stack.Close closes its listeners: a blocked Accept returns
// net.ErrClosed. A linger check racing a new listener or Close does
// nothing.
func TestCloseClosesListeners(t *testing.T) {
	s, _, h := newPair(t)
	ln, _ := s.Listen(22)
	errc := make(chan error, 1)
	go func() { _, err := ln.Accept(); errc <- err }()
	s.mu.Lock()
	s.lingerCheck() // a listener is open: nothing
	s.mu.Unlock()
	if h.released.Load() != 0 || !s.live.Load() {
		t.Fatal("released with a listener open")
	}
	s.Close()
	if err := <-errc; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept after Stack.Close: %v", err)
	}
	s.mu.Lock()
	s.lingerCheck() // closed: nothing
	s.mu.Unlock()
	if h.released.Load() != 1 {
		t.Fatalf("released %d", h.released.Load())
	}
}

// connection skips an endpoint that is not a tcpip.Endpoint.
func TestConnectionNotEndpoint(t *testing.T) {
	if _, _, ok := connection(struct{ stack.TransportEndpoint }{}); ok {
		t.Fatal("a non-endpoint counted as a connection")
	}
}
