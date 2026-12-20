package servicestack

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

var (
	self4  = netip.MustParseAddr("100.64.0.1")
	self6  = netip.MustParseAddr("fd7a:115c:a1e0::1")
	other4 = netip.MustParseAddr("100.64.0.9") // the node's former address
	peer4  = netip.MustParseAddr("100.64.0.2")
	peer6  = netip.MustParseAddr("fd7a:115c:a1e0::2")
	selfs  = []netip.Prefix{netip.PrefixFrom(self4, 32), netip.PrefixFrom(self6, 128)}
)

// peer is a remote node's TCP stack wired to a Stack as the tunnel
// would: its packets are offered to Stack.Inbound (the packet filter's
// LocalService call) and those not taken go to the OS (os); the Stack's
// Inject delivers to it.
type peer struct {
	st  *stack.Stack
	ep  *channel.Endpoint
	os  chan []byte
	svc atomic.Pointer[Stack]
}

func newPeer(t testing.TB, addrs ...netip.Addr) *peer {
	t.Helper()
	p := &peer{
		st: stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
		}),
		ep: channel.New(1024, 1280, ""),
		os: make(chan []byte, 4096),
	}
	if err := p.st.CreateNIC(1, p.ep); err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if err := p.st.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: netProto(a), AddressWithPrefix: tcpip.AddrFromSlice(a.AsSlice()).WithPrefix()}, stack.AddressProperties{}); err != nil {
			t.Fatal(err)
		}
	}
	p.st.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			pkt := p.ep.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			pkt.DecRef()
			b := bytes.Clone(v.AsSlice())
			v.Release()
			if s := p.svc.Load(); s == nil || !s.Inbound(b) {
				select {
				case p.os <- b:
				default:
				}
			}
		}
	}()
	t.Cleanup(func() { cancel(); <-done; p.st.Close() })
	return p
}

// inject is a Stack's Options.Inject delivering to p.
func (p *peer) inject(_ context.Context, pkt []byte) error {
	b := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(pkt)})
	defer b.DecRef()
	proto := ipv4.ProtocolNumber
	if pkt[0]>>4 == 6 {
		proto = ipv6.ProtocolNumber
	}
	p.ep.InjectInbound(proto, b)
	return nil
}

func (p *peer) dial(ctx context.Context, to netip.AddrPort) (*gonet.TCPConn, error) {
	return gonet.DialContextTCP(ctx, p.st, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(to.Addr().AsSlice()), Port: to.Port()}, netProto(to.Addr()))
}

// holds counts a Stack's Options.Hold calls and releases.
type holds struct{ held, released atomic.Int32 }

func (h *holds) hold() func() {
	h.held.Add(1)
	return func() { h.released.Add(1) }
}

// newPair is a Stack with selfs and a peer at peer4/peer6, wired.
func newPair(t testing.TB) (*Stack, *peer, *holds) {
	t.Helper()
	p := newPeer(t, peer4, peer6)
	h := &holds{}
	s, err := New(Options{Inject: p.inject, Hold: h.hold, MTU: 1280})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	s.SetAddresses(selfs)
	p.svc.Store(s)
	return s, p, h
}

func ctxT(t testing.TB) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// echo serves ln: every connection gets back what it sends, then EOF.
func echo(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			io.Copy(c, c)
			c.(interface{ CloseWrite() error }).CloseWrite()
		}()
	}
}

// roundTrip sends n random bytes on c and reads them back; it fails t
// unless the echo is intact.
func roundTrip(t testing.TB, c *gonet.TCPConn, n int) {
	t.Helper()
	data := make([]byte, n)
	rand.Read(data)
	errc := make(chan error, 1)
	go func() {
		_, err := c.Write(data)
		if err == nil {
			err = c.CloseWrite()
		}
		errc <- err
	}()
	c.SetReadDeadline(time.Now().Add(30 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read back: %v after %d bytes", err, len(got))
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(got) != sha256.Sum256(data) {
		t.Fatalf("echo: %d bytes back, want %d intact", len(got), n)
	}
}

// DW-1.3: an accepted connection's RemoteAddr is exactly the peer's
// packets' source, IPv4 and IPv6 (no v4-mapped form), and LocalAddr the
// own address it dialed; both directions carry data.
func TestDW_1_3_RemoteAddrExact(t *testing.T) {
	s, p, _ := newPair(t)
	ln, err := s.Listen(22)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for _, to := range []netip.Addr{self4, self6} {
		c, err := p.dial(ctxT(t), netip.AddrPortFrom(to, 22))
		if err != nil {
			t.Fatalf("dial %s: %v", to, err)
		}
		a, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		want := c.LocalAddr().(*net.TCPAddr).AddrPort()
		if got := a.RemoteAddr().(*net.TCPAddr).AddrPort(); got != want || got.Addr().Is4In6() {
			t.Fatalf("RemoteAddr %v, want exactly %v", got, want)
		}
		if got := a.LocalAddr().(*net.TCPAddr).AddrPort(); got != netip.AddrPortFrom(to, 22) {
			t.Fatalf("LocalAddr %v", got)
		}
		if _, err := a.Write([]byte("hi")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2)
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hi" {
			t.Fatalf("read %q %v", buf, err)
		}
		a.Close()
		c.Close()
	}
}

// DW-1.1 (the stack's part): 10 MiB echo over IPv4 and IPv6, intact.
func TestDW_1_1_BulkEcho(t *testing.T) {
	s, p, _ := newPair(t)
	ln, err := s.Listen(22)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go echo(ln)
	for _, to := range []netip.Addr{self4, self6} {
		c, err := p.dial(ctxT(t), netip.AddrPortFrom(to, 22))
		if err != nil {
			t.Fatal(err)
		}
		roundTrip(t, c, 10<<20)
		c.Close()
	}
	if st := s.Stats(); st.Taken == 0 || st.Sent == 0 || st.Dropped != 0 {
		t.Fatalf("stats %+v", st)
	}
}

// Packets the stack must not take go on to the OS: a SYN to a port with
// no listener, to an address that is not the node's, and everything
// before the first listener, before any address and after Close.
func TestNotTaken(t *testing.T) {
	s, p, h := newPair(t)
	if _, err := p.dial(shortCtx(t), netip.AddrPortFrom(self4, 22)); err == nil {
		t.Fatal("dial with no listener connected")
	}
	if len(p.os) == 0 || h.held.Load() != 0 {
		t.Fatalf("no listener: %d packets to the OS, %d holds", len(p.os), h.held.Load())
	}
	ln, err := s.Listen(22)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	drainOS(p)
	if _, err := p.dial(shortCtx(t), netip.AddrPortFrom(self4, 2222)); err == nil {
		t.Fatal("dial to another port connected")
	}
	if len(p.os) == 0 {
		t.Fatal("a SYN to another port was taken")
	}
	drainOS(p)
	if _, err := p.dial(shortCtx(t), netip.AddrPortFrom(other4, 22)); err == nil {
		t.Fatal("dial to a non-own address connected")
	}
	if len(p.os) == 0 {
		t.Fatal("a SYN to a non-own address was taken")
	}
	s.SetAddresses(nil)
	drainOS(p)
	if _, err := p.dial(shortCtx(t), netip.AddrPortFrom(self4, 22)); err == nil || len(p.os) == 0 {
		t.Fatalf("no addresses (Down): dial %v, %d to the OS", err, len(p.os))
	}
	s.Close()
	s.Close() // idempotent
	syn := tcpSeg(4, peer4, self4, 40000, 22)
	if s.Inbound(syn) || s.Outbound(syn) {
		t.Fatal("taken after Close")
	}
	if _, err := s.Listen(23); !errors.Is(err, ErrClosed) {
		t.Fatalf("Listen after Close: %v", err)
	}
	s.SetAddresses(selfs) // after Close: nothing
	if s.self.Load() != nil && len(*s.self.Load()) != 0 {
		t.Fatal("SetAddresses after Close changed the addresses")
	}
}

func shortCtx(t testing.TB) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	t.Cleanup(cancel)
	return ctx
}

func drainOS(p *peer) {
	for len(p.os) > 0 {
		<-p.os
	}
}

// Closing the listener gives the port back for new connections (their
// SYN goes to the OS) while an accepted connection runs on; Accept then
// returns net.ErrClosed; the outbound path stays held until the last
// connection is gone, then is released.
func TestCloseUnregisters(t *testing.T) {
	old := lingerTick
	lingerTick = 10 * time.Millisecond
	defer func() { lingerTick = old }()
	s, p, h := newPair(t)
	ln, err := s.Listen(22)
	if err != nil {
		t.Fatal(err)
	}
	if h.held.Load() != 1 {
		t.Fatalf("holds %d", h.held.Load())
	}
	c, err := p.dial(ctxT(t), netip.AddrPortFrom(self4, 22))
	if err != nil {
		t.Fatal(err)
	}
	a, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	acceptErr := make(chan error, 1)
	go func() { _, err := ln.Accept(); acceptErr <- err }()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	ln.Close() // idempotent
	if err := <-acceptErr; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept after Close: %v", err)
	}
	drainOS(p)
	if _, err := p.dial(shortCtx(t), netip.AddrPortFrom(self4, 22)); err == nil || len(p.os) == 0 {
		t.Fatalf("after Close: dial %v, %d packets to the OS", err, len(p.os))
	}
	go func() { io.Copy(a, a); a.Close() }()
	roundTrip(t, c, 64<<10)
	c.Close()
	if h.released.Load() != 0 {
		t.Fatal("released while a connection is open")
	}
	deadline := time.Now().Add(10 * time.Second)
	for h.released.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("not released after the last connection: %d endpoints", len(s.st.RegisteredEndpoints()))
		}
		time.Sleep(10 * time.Millisecond)
	}
	if s.live.Load() {
		t.Fatal("still live")
	}
	// A new listener holds again; Close releases it.
	ln2, err := s.Listen(22)
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	if h.held.Load() != 2 {
		t.Fatalf("holds %d", h.held.Load())
	}
	s.Close()
	if h.released.Load() != 2 {
		t.Fatalf("released %d after Close", h.released.Load())
	}
}

// A listener closed while another runs keeps the path held; a listener
// opened again while lingering stops the linger.
func TestLingerStops(t *testing.T) {
	old := lingerTick
	lingerTick = 10 * time.Millisecond
	defer func() { lingerTick = old }()
	s, p, h := newPair(t)
	ln, _ := s.Listen(22)
	ln2, _ := s.Listen(23)
	ln2.Close()
	if s.linger != nil || h.released.Load() != 0 {
		t.Fatal("lingering with a listener left")
	}
	c, err := p.dial(ctxT(t), netip.AddrPortFrom(self4, 22))
	if err != nil {
		t.Fatal(err)
	}
	a, _ := ln.Accept()
	ln.Close()
	s.mu.Lock()
	lingering := s.linger != nil
	s.mu.Unlock()
	if !lingering {
		t.Fatal("no linger with a connection open")
	}
	ln3, err := s.Listen(22)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	lingering = s.linger != nil
	s.mu.Unlock()
	if lingering || h.held.Load() != 1 {
		t.Fatalf("linger %v, holds %d", lingering, h.held.Load())
	}
	a.Close()
	c.Close()
	ln3.Close()
	s.Close() // stops a linger in progress
	if h.released.Load() != 1 {
		t.Fatalf("released %d", h.released.Load())
	}
}

// An address change mid-connection: the connection on the address that
// went is aborted (its Read fails, no hang); the one on the address that
// stayed carries on; the listener is on the new address too.
func TestAddressChange(t *testing.T) {
	s, p, _ := newPair(t)
	ln, _ := s.Listen(22)
	defer ln.Close()
	var mu sync.Mutex
	var accepted []net.Conn
	go func() {
		for {
			a, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			accepted = append(accepted, a)
			mu.Unlock()
			go func() { io.Copy(a, a); a.(interface{ CloseWrite() error }).CloseWrite() }()
		}
	}()
	c4, err := p.dial(ctxT(t), netip.AddrPortFrom(self4, 22))
	if err != nil {
		t.Fatal(err)
	}
	c6, err := p.dial(ctxT(t), netip.AddrPortFrom(self6, 22))
	if err != nil {
		t.Fatal(err)
	}
	new4 := netip.MustParseAddr("100.64.0.7")
	waitAccepted := func(n int) {
		for range 500 {
			mu.Lock()
			k := len(accepted)
			mu.Unlock()
			if k >= n {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("fewer than %d accepted", n)
	}
	waitAccepted(2)
	s.SetAddresses([]netip.Prefix{netip.PrefixFrom(new4, 32), netip.PrefixFrom(self6, 128), netip.PrefixFrom(self6, 128)}) // a duplicate is one address
	var a4 net.Conn
	mu.Lock()
	for _, a := range accepted {
		if a.LocalAddr().(*net.TCPAddr).AddrPort().Addr() == self4 {
			a4 = a
		}
	}
	mu.Unlock()
	a4.SetReadDeadline(time.Now().Add(5 * time.Second))
	var ne net.Error
	if _, err := a4.Read(make([]byte, 1)); err == nil || errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("Read on the aborted connection: %v (want an error, not a hang)", err)
	}
	roundTrip(t, c6, 32<<10)
	c4.Close()
	c6.Close()
	c, err := p.dial(ctxT(t), netip.AddrPortFrom(new4, 22))
	if err != nil {
		t.Fatalf("dial the new address: %v", err)
	}
	roundTrip(t, c, 1024)
}

// Queue full: while Inject waits (the filter's queue full), the stack's
// own queue fills to queueLen and its further packets are dropped and
// counted, yet Inbound (the packet path) still returns at once; once the
// path drains, a connection made before carries 1 MiB intact (TCP
// retransmitted what was dropped).
func TestQueueFull(t *testing.T) {
	p := newPeer(t, peer4, peer6)
	var blocked atomic.Bool
	gate := make(chan struct{})
	inject := func(ctx context.Context, pkt []byte) error {
		if blocked.Load() {
			select {
			case <-gate:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return p.inject(ctx, pkt)
	}
	s, err := New(Options{Inject: inject, MTU: 1280})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetAddresses(selfs)
	p.svc.Store(s)
	ln, _ := s.Listen(22)
	defer ln.Close()
	go echo(ln)
	c, err := p.dial(ctxT(t), netip.AddrPortFrom(self4, 22))
	if err != nil {
		t.Fatal(err)
	}
	blocked.Store(true)
	// Each SYN from the peer gets a SYN-ACK into the stack's queue.
	flood, stop := context.WithCancel(context.Background())
	defer stop()
	for range queueLen + 200 {
		go func() {
			if c, err := p.dial(flood, netip.AddrPortFrom(self4, 22)); err == nil {
				c.Close()
			}
		}()
	}
	deadline := time.Now().Add(20 * time.Second)
	for s.Stats().Overflow == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the queue never overflowed: %d queued, %+v", s.ep.NumQueued(), s.Stats())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if n := s.ep.NumQueued(); n != queueLen {
		t.Fatalf("%d packets queued, want %d", n, queueLen)
	}
	took := make(chan bool, 1)
	go func() { took <- s.Inbound(tcpSeg(4, peer4, self4, 50000, 22)) }()
	select {
	case ok := <-took:
		if !ok {
			t.Fatal("a SYN to the listener was not taken")
		}
	case <-time.After(time.Second):
		t.Fatal("Inbound blocked behind the full queue")
	}
	stop()
	blocked.Store(false)
	close(gate)
	roundTrip(t, c, 1<<20)
}

// A linger timer that a newer listener superseded (activate stopped it,
// but its callback had already started and waited for s.mu) does
// nothing when it runs at last: not after the newer chain released the
// outbound path (that once called the nil release on the timer's
// goroutine, killing lochnessd), and not beside a newer chain (two
// chains would both release).
func TestStaleLingerIsNoOp(t *testing.T) {
	var mu sync.Mutex
	var fired []func()
	saved := afterFunc
	afterFunc = func(d time.Duration, f func()) *time.Timer {
		mu.Lock()
		fired = append(fired, f)
		mu.Unlock()
		return time.AfterFunc(time.Hour, func() {}) // never fires: the test calls f
	}
	t.Cleanup(func() { afterFunc = saved })
	callback := func(i int) func() {
		mu.Lock()
		defer mu.Unlock()
		if len(fired) <= i {
			t.Fatalf("%d linger timers, want callback %d", len(fired), i)
		}
		return fired[i]
	}
	s, p, h := newPair(t)
	ln, _ := s.Listen(22)
	c, err := p.dial(ctxT(t), netip.AddrPortFrom(self4, 22))
	if err != nil {
		t.Fatal(err)
	}
	a, _ := ln.Accept()
	ln.Close() // a connection is open: linger chain 0
	stale := callback(0)
	ln2, _ := s.Listen(22) // supersedes chain 0
	ln2.Close()            // the connection is still open: chain 1
	newer := callback(1)
	stale() // chain 0 runs late, beside chain 1: nothing
	s.mu.Lock()
	n := len(fired)
	s.mu.Unlock()
	if n != 2 || h.released.Load() != 0 {
		t.Fatalf("stale callback beside a newer chain: %d timers, %d releases", n, h.released.Load())
	}
	a.Close()
	c.Close()
	s.SetAddresses(nil) // aborts what is left of the connection
	deadline := time.Now().Add(10 * time.Second)
	for {
		s.mu.Lock()
		left := len(s.st.RegisteredEndpoints())
		s.mu.Unlock()
		if left == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d endpoints left", left)
		}
		time.Sleep(10 * time.Millisecond)
	}
	newer() // chain 1: no connection left, released
	if h.released.Load() != 1 || s.live.Load() {
		t.Fatalf("released %d, live %v", h.released.Load(), s.live.Load())
	}
	stale() // chain 0 again, after the release: no panic, no second release
	newer() // chain 1 ran already: nothing
	if h.released.Load() != 1 {
		t.Fatalf("released %d", h.released.Load())
	}
}
