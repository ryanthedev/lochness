package memnet

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/batchconn"
)

// QueueLen is the number of datagrams a socket holds before it drops.
const QueueLen = 1024

// firstPort is where automatic port numbers start.
const firstPort = 30000

// Network is one in-memory UDP network. Safe for concurrent use.
type Network struct {
	mu    sync.Mutex
	socks map[netip.AddrPort]*Conn
	next  uint16
	nats  map[netip.Addr]*nat // by inner address and by public address
	tap   func(src, dst netip.AddrPort, b []byte)
}

// New returns an empty network.
func New() *Network {
	return &Network{socks: map[netip.AddrPort]*Conn{}, next: firstPort, nats: map[netip.Addr]*nat{}}
}

// Mapping is how a NAT picks the public port of an outgoing datagram.
type Mapping int

const (
	// EIM (endpoint-independent mapping, "easy"): one public port per
	// inner address and port, whatever the destination; the inner port
	// is kept when it is free, as Linux MASQUERADE does.
	EIM Mapping = iota
	// EDM (endpoint-dependent mapping, "hard"): a new public port for
	// every destination.
	EDM
	// Blocked: no UDP leaves for the outside, so no mapping exists and
	// nothing comes back in either (a network that allows only TCP).
	// Inner hosts still reach each other.
	Blocked
)

// Filtering is which incoming datagrams a NAT lets through a mapping.
type Filtering int

const (
	// AddrPortFiltering lets through only datagrams from an address and
	// port the mapping has sent to (Linux conntrack).
	AddrPortFiltering Filtering = iota
	// NoFiltering lets through datagrams from anyone.
	NoFiltering
)

// nat is a router in front of some inner addresses, translating them to
// pub.
type nat struct {
	pub     netip.Addr
	mapping Mapping
	filter  Filtering
	ports   map[natKey]uint16
	entries map[uint16]*natEntry
	next    uint16
}

type natKey struct{ inner, dst netip.AddrPort } // dst only under EDM

type natEntry struct {
	inner   netip.AddrPort
	allowed map[netip.AddrPort]bool // destinations sent to
}

// AddNAT puts the hosts at the inner addresses behind a NAT whose public
// address is pub: their datagrams leave from pub with a port the mapping
// picks, and datagrams to pub reach them only through a mapping that the
// filtering lets them through. Inner hosts reach each other directly.
func (n *Network) AddNAT(pub netip.Addr, m Mapping, f Filtering, inner ...netip.Addr) {
	n.mu.Lock()
	defer n.mu.Unlock()
	t := &nat{pub: pub, mapping: m, filter: f, ports: map[natKey]uint16{}, entries: map[uint16]*natEntry{}, next: firstPort}
	n.nats[pub] = t
	for _, a := range inner {
		n.nats[a] = t
	}
}

// out maps a datagram from inner to dst to its public source.
func (t *nat) out(inner, dst netip.AddrPort) netip.AddrPort {
	k := natKey{inner: inner}
	if t.mapping == EDM {
		k.dst = dst
	}
	port, ok := t.ports[k]
	if !ok {
		port = inner.Port()
		for t.mapping == EDM || t.entries[port] != nil {
			if t.entries[t.next] == nil {
				port = t.next
				t.next++
				break
			}
			t.next++
		}
		t.ports[k] = port
		t.entries[port] = &natEntry{inner: inner, allowed: map[netip.AddrPort]bool{}}
	}
	t.entries[port].allowed[dst] = true
	return netip.AddrPortFrom(t.pub, port)
}

// in maps a datagram from src to the public dst to its inner
// destination; false: no mapping lets it through.
func (t *nat) in(src, dst netip.AddrPort) (netip.AddrPort, bool) {
	e := t.entries[dst.Port()]
	if e == nil || t.filter == AddrPortFiltering && !e.allowed[src] {
		return netip.AddrPort{}, false
	}
	return e.inner, true
}

// Tap makes fn see every datagram the network carries, after NAT
// translation (nil: none). fn must not keep b.
func (n *Network) Tap(fn func(src, dst netip.AddrPort, b []byte)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.tap = fn
}

// Host returns a listen function for connmgr.Options.Listen: "udp4"
// binds v4 and "udp6" binds v6; an invalid address means the host lacks
// that family (EAFNOSUPPORT).
func (n *Network) Host(v4, v6 netip.Addr) func(network string, port uint16) (batchconn.Conn, error) {
	return func(network string, port uint16) (batchconn.Conn, error) {
		ip := v4
		if network == "udp6" {
			ip = v6
		}
		if !ip.IsValid() {
			return nil, syscall.EAFNOSUPPORT
		}
		return n.Listen(netip.AddrPortFrom(ip, port))
	}
}

// Listen opens a socket on ap; port 0 picks a free one. A taken address
// fails with EADDRINUSE.
func (n *Network) Listen(ap netip.AddrPort) (*Conn, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for ap.Port() == 0 {
		if cand := netip.AddrPortFrom(ap.Addr(), n.next); n.socks[cand] == nil {
			ap = cand
		}
		n.next++
	}
	if n.socks[ap] != nil {
		return nil, syscall.EADDRINUSE
	}
	c := &Conn{net: n, laddr: ap, q: make(chan datagram, QueueLen), done: make(chan struct{})}
	n.socks[ap] = c
	return c, nil
}

// Deliver queues a copy of b for the socket at dst as if src sent it,
// through the NATs in between. It reports false when no socket is there,
// a NAT drops it, or the socket's queue is full.
func (n *Network) Deliver(src, dst netip.AddrPort, b []byte) bool {
	n.mu.Lock()
	if t := n.nats[src.Addr()]; t != nil && t.pub != src.Addr() && n.nats[dst.Addr()] != t {
		if t.mapping == Blocked {
			n.mu.Unlock()
			return false
		}
		src = t.out(src, dst)
	}
	if t := n.nats[dst.Addr()]; t != nil && t.pub == dst.Addr() {
		inner, ok := t.in(src, dst)
		if !ok {
			n.mu.Unlock()
			return false
		}
		dst = inner
	}
	c, tap := n.socks[dst], n.tap
	n.mu.Unlock()
	if tap != nil {
		tap(src, dst, b)
	}
	if c == nil {
		return false
	}
	select {
	case c.q <- datagram{src: src, b: slices.Clone(b)}:
		return true
	default:
		return false
	}
}

type datagram struct {
	src netip.AddrPort
	b   []byte
}

// Conn is a memnet socket; it implements batchconn.Conn.
type Conn struct {
	net   *Network
	laddr netip.AddrPort
	q     chan datagram
	done  chan struct{}
	once  sync.Once
}

var _ batchconn.Conn = (*Conn)(nil)

// LocalAddr is the socket's address.
func (c *Conn) LocalAddr() netip.AddrPort { return c.laddr }

// ReadBatch waits for one datagram, then takes what else is queued, up to
// len(msgs).
func (c *Conn) ReadBatch(msgs []batchconn.Msg) (int, error) {
	if len(msgs) == 0 {
		return 0, nil
	}
	select {
	case <-c.done:
		return 0, net.ErrClosed
	case d := <-c.q:
		c.fill(&msgs[0], d)
	}
	n := 1
	for ; n < len(msgs); n++ {
		select {
		case d := <-c.q:
			c.fill(&msgs[n], d)
		default:
			return n, nil
		}
	}
	return n, nil
}

func (c *Conn) fill(m *batchconn.Msg, d datagram) {
	m.N, m.Addr = copy(m.Buf, d.b), d.src
}

// WriteBatch delivers every msg from this socket's address.
func (c *Conn) WriteBatch(msgs []batchconn.Msg) (int, error) {
	select {
	case <-c.done:
		return 0, net.ErrClosed
	default:
	}
	for _, m := range msgs {
		c.net.Deliver(c.laddr, m.Addr, m.Buf)
	}
	return len(msgs), nil
}

// PacketConn is c as a net.PacketConn (for a STUN responder); addresses
// are *net.UDPAddr, and deadlines are not supported.
func (c *Conn) PacketConn() net.PacketConn { return packetConn{c} }

type packetConn struct{ c *Conn }

var errNoDeadlines = errors.New("memnet: deadlines are not supported")

func (p packetConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case <-p.c.done:
		return 0, nil, net.ErrClosed
	case d := <-p.c.q:
		return copy(b, d.b), net.UDPAddrFromAddrPort(d.src), nil
	}
}

func (p packetConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, fmt.Errorf("memnet: address %v is not a *net.UDPAddr", addr)
	}
	_, err := p.c.WriteBatch([]batchconn.Msg{{Buf: b, Addr: ua.AddrPort()}})
	return len(b), err
}

func (p packetConn) Close() error                     { return p.c.Close() }
func (p packetConn) LocalAddr() net.Addr              { return net.UDPAddrFromAddrPort(p.c.laddr) }
func (p packetConn) SetDeadline(time.Time) error      { return errNoDeadlines }
func (p packetConn) SetReadDeadline(time.Time) error  { return errNoDeadlines }
func (p packetConn) SetWriteDeadline(time.Time) error { return errNoDeadlines }

// Close frees the address; reads and writes then fail with
// net.ErrClosed. Closing twice does nothing.
func (c *Conn) Close() error {
	c.once.Do(func() {
		close(c.done)
		c.net.mu.Lock()
		delete(c.net.socks, c.laddr)
		c.net.mu.Unlock()
	})
	return nil
}
