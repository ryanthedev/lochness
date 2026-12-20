package servicestack

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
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
	"gvisor.dev/gvisor/pkg/waiter"
)

// nic is the stack's one NIC.
const nic tcpip.NICID = 1

// queueLen bounds the packets the stack holds for Options.Inject; a TCP
// sender writing into a full queue has the packet dropped (and
// retransmits it), never waits.
const queueLen = 1024

// lingerTick is how often a Stack with no listener left checks whether
// its last connection ended, to release Options.Hold.
var lingerTick = time.Second // a test shortens it

// afterFunc is time.AfterFunc; a test captures the callbacks to fire a
// superseded one by hand.
var afterFunc = time.AfterFunc

// Options configure New.
type Options struct {
	// Inject sends one IP packet of the stack toward WireGuard (copied),
	// waiting while that path is full until ctx ends: packetfilter's
	// InjectOutboundWait. Required.
	Inject func(ctx context.Context, pkt []byte) error
	// Hold turns the outbound path on until release (packetfilter's
	// HoldOutbound); nil = always on.
	Hold func() (release func())
	// MTU is the NIC's: the tunnel's (wgdevice.DefaultMTU). 1280 to 65535.
	MTU int
}

// Stats are a Stack's counters since New.
type Stats struct {
	Taken    uint64 // inbound packets handed to the stack
	Sent     uint64 // packets the stack sent through Inject
	Dropped  uint64 // packets of the stack Inject refused (the path is off, closed or gone)
	Overflow uint64 // packets the stack wrote while its queue was full (Inject waiting): dropped, TCP retransmits
}

// ErrClosed is Listen's error after Close.
var ErrClosed = errors.New("servicestack: closed")

// Stack is the in-tunnel TCP stack. Safe for concurrent use.
type Stack struct {
	opts   Options
	st     *stack.Stack
	ep     *channel.Endpoint
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{} // closed when the drain goroutine ends

	self atomic.Pointer[[]netip.Addr] // own addresses; nil or empty: take nothing
	live atomic.Bool                  // a listener or connection may exist: Inbound looks

	mu        sync.Mutex
	listeners map[*listener]bool
	release   func()      // the Hold in force, nil when none
	linger    *time.Timer // checks for the last connection after the last listener
	closed    bool

	taken, sent, dropped, overflow atomic.Uint64
}

// link is the stack's NIC: its channel endpoint, counting the packets a
// full queue drops (the endpoint drops them without an error).
type link struct {
	*channel.Endpoint
	overflow *atomic.Uint64
}

func (l link) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	n, err := l.Endpoint.WritePackets(pkts)
	l.overflow.Add(uint64(pkts.Len() - n))
	return n, err
}

// New returns a Stack with no addresses and no listener.
func New(o Options) (*Stack, error) {
	switch {
	case o.Inject == nil:
		return nil, errors.New("servicestack: no Inject")
	case o.MTU < 1280 || o.MTU > 65535:
		return nil, fmt.Errorf("servicestack: MTU %d: want 1280 to 65535", o.MTU)
	}
	s := &Stack{
		opts: o,
		st: stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
		}),
		ep:        channel.New(queueLen, uint32(o.MTU), ""),
		done:      make(chan struct{}),
		listeners: map[*listener]bool{},
	}
	// Neither fails on a new stack: TCP is registered, NIC 1 is new.
	sack := tcpip.TCPSACKEnabled(true)
	s.st.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	s.st.CreateNIC(nic, link{s.ep, &s.overflow})
	s.st.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nic},
		{Destination: header.IPv6EmptySubnet, NIC: nic},
	})
	s.ctx, s.cancel = context.WithCancel(context.Background())
	go s.drain()
	return s, nil
}

// drain sends the stack's packets through Inject until Close.
func (s *Stack) drain() {
	defer close(s.done)
	for {
		pkt := s.ep.ReadContext(s.ctx)
		if pkt == nil {
			return
		}
		v := pkt.ToView()
		pkt.DecRef()
		if err := s.opts.Inject(s.ctx, v.AsSlice()); err != nil {
			s.dropped.Add(1)
		} else {
			s.sent.Add(1)
		}
		v.Release()
	}
}

// Stats reads the counters.
func (s *Stack) Stats() Stats {
	return Stats{Taken: s.taken.Load(), Sent: s.sent.Load(), Dropped: s.dropped.Load(), Overflow: s.overflow.Load()}
}

// SetAddresses makes self the node's own addresses (the packet filter's
// self: core.PacketFilter.SetRules), the only destinations Inbound takes.
// A connection on an address that is gone is aborted (its Read and Write
// fail) rather than left to hang; listeners are on every address, so
// they stay. Down (no addresses) takes nothing and aborts every
// connection.
func (s *Stack) SetAddresses(self []netip.Prefix) {
	next := make([]netip.Addr, 0, len(self))
	for _, p := range self {
		if a := p.Addr().Unmap(); a.IsValid() && !slices.Contains(next, a) {
			next = append(next, a)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	var prev []netip.Addr
	if p := s.self.Load(); p != nil {
		prev = *p
	}
	s.self.Store(&next)
	for _, a := range prev {
		if !slices.Contains(next, a) {
			s.st.RemoveAddress(nic, tcpip.AddrFromSlice(a.AsSlice())) // drop: the address is there (added below, under s.mu)
		}
	}
	for _, a := range next {
		if !slices.Contains(prev, a) {
			s.st.AddProtocolAddress(nic, tcpip.ProtocolAddress{Protocol: netProto(a), AddressWithPrefix: tcpip.AddrFromSlice(a.AsSlice()).WithPrefix()}, stack.AddressProperties{}) // drop: a new valid address on a NIC that exists
		}
	}
	for _, e := range s.st.RegisteredEndpoints() {
		if te, a, ok := connection(e); ok && !slices.Contains(next, a) {
			te.Abort()
		}
	}
}

// connection is e as a connection on own address a; false for a
// listener (bound to every address).
func connection(e stack.TransportEndpoint) (tcpip.Endpoint, netip.Addr, bool) {
	te, ok := e.(tcpip.Endpoint)
	if !ok {
		return nil, netip.Addr{}, false
	}
	la, err := te.GetLocalAddress()
	a, _ := netip.AddrFromSlice(la.Addr.AsSlice())
	return te, a.Unmap(), err == nil && a.IsValid()
}

func netProto(a netip.Addr) tcpip.NetworkProtocolNumber {
	if a.Is4() {
		return ipv4.ProtocolNumber
	}
	return ipv6.ProtocolNumber
}

// Outbound implements the packet filter's LocalService: the OS's packets
// are never the stack's.
func (s *Stack) Outbound([]byte) bool { return false }

// Inbound implements the packet filter's LocalService: it takes pkt (a
// packet from a peer the filter accepted, copied) when it is a whole TCP
// segment to an own address that a listener or connection of the stack
// owns. Every other packet, malformed ones included, is left to the OS.
func (s *Stack) Inbound(pkt []byte) bool {
	if !s.live.Load() {
		return false
	}
	self := s.self.Load()
	if self == nil || len(*self) == 0 {
		return false
	}
	id, proto, ok := parseTCP(pkt)
	if !ok {
		return false
	}
	dst, _ := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !slices.Contains(*self, dst) || s.st.FindTransportEndpoint(proto, tcp.ProtocolNumber, id, nic) == nil {
		return false
	}
	b := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(pkt)})
	s.ep.InjectInbound(proto, b)
	b.DecRef()
	s.taken.Add(1)
	return true
}

// parseTCP is pkt's TCP endpoint ID as the stack sees it (local = the
// destination) when pkt is a whole IPv4 or IPv6 TCP segment: IPv4
// without fragmentation, IPv6 with TCP as its first next header, and a
// full TCP header inside the packet. Anything else is not the stack's.
func parseTCP(pkt []byte) (stack.TransportEndpointID, tcpip.NetworkProtocolNumber, bool) {
	var src, dst []byte
	var l4 []byte
	var proto tcpip.NetworkProtocolNumber
	switch {
	case len(pkt) >= header.IPv4MinimumSize && pkt[0]>>4 == 4:
		ihl := int(pkt[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(pkt[2:4]))
		frag := binary.BigEndian.Uint16(pkt[6:8])
		if ihl < header.IPv4MinimumSize || total < ihl || total > len(pkt) || frag&0x3fff != 0 || pkt[9] != byte(header.TCPProtocolNumber) {
			return stack.TransportEndpointID{}, 0, false // short, a fragment (MF or an offset) or not TCP
		}
		src, dst, l4, proto = pkt[12:16], pkt[16:20], pkt[ihl:total], ipv4.ProtocolNumber
	case len(pkt) >= header.IPv6MinimumSize && pkt[0]>>4 == 6:
		end := header.IPv6MinimumSize + int(binary.BigEndian.Uint16(pkt[4:6]))
		if end > len(pkt) || pkt[6] != byte(header.TCPProtocolNumber) {
			return stack.TransportEndpointID{}, 0, false // short, or an extension header first, or not TCP
		}
		src, dst, l4, proto = pkt[8:24], pkt[24:40], pkt[header.IPv6MinimumSize:end], ipv6.ProtocolNumber
	default:
		return stack.TransportEndpointID{}, 0, false
	}
	if len(l4) < header.TCPMinimumSize {
		return stack.TransportEndpointID{}, 0, false
	}
	return stack.TransportEndpointID{
		LocalPort:     binary.BigEndian.Uint16(l4[2:4]),
		LocalAddress:  tcpip.AddrFromSlice(dst),
		RemotePort:    binary.BigEndian.Uint16(l4[0:2]),
		RemoteAddress: tcpip.AddrFromSlice(src),
	}, proto, true
}

// Listen is the in-tunnel listener (plan 8's ServiceListener, which
// cmd/lochnessd hands on: a core cannot name net.Listener, buildcheck
// keeps package net out of the cores): a listener on port of every own
// address, IPv4 and IPv6, inside the tunnel. Port 0 and a
// port already listening are refused. Its Close gives the port back:
// later connections to it go on to the OS; accepted ones run on.
func (s *Stack) Listen(port uint16) (net.Listener, error) {
	if port == 0 {
		return nil, errors.New("servicestack: listen: port 0")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrClosed
	}
	var wq waiter.Queue
	ep, terr := s.st.NewEndpoint(tcp.ProtocolNumber, ipv6.ProtocolNumber, &wq) // fails only for an unregistered protocol
	if terr == nil {
		ep.SocketOptions().SetV6Only(false)      // one endpoint for IPv4 and IPv6
		ep.SocketOptions().SetReuseAddress(true) // listen again while connections of an earlier listener run
		if terr = ep.Bind(tcpip.FullAddress{Port: port}); terr == nil {
			terr = ep.Listen(listenBacklog)
		}
		if terr != nil {
			ep.Close()
		}
	}
	if terr != nil {
		return nil, fmt.Errorf("servicestack: listen on port %d: %s", port, terr)
	}
	l := &listener{TCPListener: gonet.NewTCPListener(s.st, &wq, ep), s: s}
	s.listeners[l] = true
	s.activate()
	return l, nil
}

// listenBacklog bounds the connections a listener holds that Accept has
// not taken.
const listenBacklog = 128

// activate holds the outbound path and lets Inbound look (s.mu held).
func (s *Stack) activate() {
	if s.linger != nil {
		s.linger.Stop()
		s.linger = nil
	}
	if s.release == nil {
		s.release = func() {}
		if s.opts.Hold != nil {
			s.release = s.opts.Hold()
		}
	}
	s.live.Store(true)
}

// listenerClosed forgets l; after the last listener, the outbound path
// is held until the stack has no connection left (lingerCheck).
func (s *Stack) listenerClosed(l *listener) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.listeners, l)
	s.lingerCheck()
}

// lingerCheck releases the outbound path when no listener and no
// connection is left, else looks again after lingerTick (s.mu held). A
// timer's callback acts only while its timer is still s.linger: one that
// activate or Close stopped too late (it was already waiting for s.mu)
// is superseded and does nothing, so no two chains run and none releases
// twice.
func (s *Stack) lingerCheck() {
	s.linger = nil
	if len(s.listeners) > 0 || s.closed {
		return
	}
	if len(s.st.RegisteredEndpoints()) > 0 {
		var t *time.Timer
		t = afterFunc(lingerTick, func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.linger == t {
				s.lingerCheck()
			}
		})
		s.linger = t
		return
	}
	s.live.Store(false)
	s.releaseHold()
}

// releaseHold releases the outbound path when held (s.mu held).
func (s *Stack) releaseHold() {
	if s.release != nil {
		s.release()
		s.release = nil
	}
}

// Close ends every listener (Accept returns net.ErrClosed) and connection, the stack and its goroutine,
// and releases the outbound path. Inbound takes nothing after it.
func (s *Stack) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.live.Store(false)
	if s.linger != nil {
		s.linger.Stop()
		s.linger = nil // a callback already waiting for s.mu is superseded
	}
	s.releaseHold()
	ls := slices.Collect(maps.Keys(s.listeners))
	s.mu.Unlock()
	for _, l := range ls {
		l.Close() // drop: always nil
	}
	s.cancel()
	<-s.done
	for _, e := range s.st.RegisteredEndpoints() {
		if te, ok := e.(tcpip.Endpoint); ok {
			te.Abort()
		}
	}
	s.st.Close()
	s.ep.Close()
	return nil
}

// listener is Listen's net.Listener: connections with exact peer
// addresses, and a Close that also unblocks Accept and gives the port
// back.
type listener struct {
	*gonet.TCPListener
	s     *Stack
	once  sync.Once
	close atomic.Bool
}

// Accept returns the next connection; after Close, net.ErrClosed.
func (l *listener) Accept() (net.Conn, error) {
	c, err := l.TCPListener.Accept()
	if err != nil {
		if l.close.Load() {
			err = net.ErrClosed
		}
		return nil, err
	}
	return &conn{TCPConn: c.(*gonet.TCPConn)}, nil
}

// Close stops listening: Accept returns net.ErrClosed, and the port's
// next SYN goes on to the OS. Idempotent.
func (l *listener) Close() error {
	l.once.Do(func() {
		l.close.Store(true)
		l.TCPListener.Shutdown()
		l.TCPListener.Close() // drop: gonet's Close always returns nil
		l.s.listenerClosed(l)
	})
	return nil
}

// conn is an accepted connection whose addresses are exact: unmapped,
// as the peer's packets carried them.
type conn struct{ *gonet.TCPConn }

// RemoteAddr is the peer's address and port as its packets' source.
func (c *conn) RemoteAddr() net.Addr { return exact(c.TCPConn.RemoteAddr()) }

// LocalAddr is the own address and port the peer connected to.
func (c *conn) LocalAddr() net.Addr { return exact(c.TCPConn.LocalAddr()) }

func exact(a net.Addr) net.Addr {
	ap := a.(*net.TCPAddr).AddrPort()
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
}
