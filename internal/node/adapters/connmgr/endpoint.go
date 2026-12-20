package connmgr

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/netaddr"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/pathsel"
)

// peerEndpoint is a peer's WireGuard endpoint: one per node key, so
// wireguard-go's view of the peer never changes, while connmgr picks the
// address packets go to. Its Dst methods describe that address.
type peerEndpoint struct {
	c   *Conn
	key keys.NodePublic
	ts  key.NodePublic // key, as DERP names it
	str string         // endpointPrefix + key hex, what UAPI's IpcGet shows

	direct         atomic.Pointer[source] // the candidate the last direct packet came from
	lastDirect     atomic.Int64           // when (nanotime)
	gone           atomic.Bool            // the relay reported the peer gone
	lastActive     atomic.Int64           // a disco peer's last packet sent (nanotime, to activeSpacing)
	lastDERPActive atomic.Int64           // a disco peer's last DERP-relayed WG packet (nanotime, to activeSpacing)

	hsMu   sync.Mutex
	lastHS [hsKeep][hsSize]byte // the last handshake messages delivered, zero-padded
	nextHS int                  // the lastHS slot to overwrite next
}

// hsKeep handshake messages are remembered per peer, so a copy is still
// caught when other handshake messages (the peer's answer to ours, a
// cookie reply) arrive between the two copies.
const hsKeep = 4

// hsSize holds the longest handshake message, an initiation. Whole
// messages are compared, not a prefix: a forged copy that shares a real
// message's type, index and ephemeral key but not its MACs must not get
// the real one dropped as its copy. A message's type fixes its size, so
// zero padding cannot make two different messages equal.
const hsSize = device.MessageInitiationSize

// dupHandshake reports whether b, a handshake message from e, repeats one
// of the last hsKeep delivered: the same message relayed and sent over
// UDP (Send uses both paths for a peer without a disco key, and a disco
// peer's path can change while packets are in flight). wireguard-go
// checks an initiation for replay under a read lock and records it under
// a separate write lock (device/noise-protocol.go:405-421), so two copies on two handshake
// workers can both be consumed; each answer then makes a different
// keypair and the session never forms. WireGuard never resends a
// handshake message byte for byte, so only copies are dropped.
func (e *peerEndpoint) dupHandshake(b []byte) bool {
	var p [hsSize]byte
	copy(p[:], b)
	e.hsMu.Lock()
	defer e.hsMu.Unlock()
	for i := range e.lastHS {
		if e.lastHS[i] == p {
			return true
		}
	}
	e.lastHS[e.nextHS] = p
	e.nextHS = (e.nextHS + 1) % hsKeep
	return false
}

// trustDirect is how long a direct packet from a candidate of a peer
// without a disco key keeps its direct path confirmed (Tailscale's
// trustUDPAddrDuration). Such a peer has no disco, so a received packet
// is the only proof that its address is reachable, and it proves one
// direction only, so Send keeps relaying a confirmed peer's packets too.
// A disco peer's path is trusted only through pongs (pathsel).
const trustDirect = 6500 * time.Millisecond

// epoch anchors nanotime: monotonic nanoseconds, never 0 after start.
var epoch = time.Now().Add(-time.Nanosecond)

func nanotime() int64 { return int64(time.Since(epoch)) }

// activeTimeout is how long after the last packet sent to it a disco peer
// counts as active, so path selection heartbeats its direct path (Tailscale's
// sessionActiveTimeout); activeSpacing bounds how often lastActive is
// written, keeping its cache line quiet on the packet path.
const (
	activeTimeout = 45 * time.Second
	activeSpacing = time.Second
)

// noteActive records a packet sent to e at now (nanotime), returning true
// when lastActive was updated (at most once per activeSpacing, and always
// on the first send). Received UDP packets mark nothing: one from an
// attributed source may be spoofed (WireGuard has not checked it yet),
// and traffic in one direction still makes WireGuard send its passive
// keepalives (Tailscale's heartbeat likewise keys on sends only,
// lastSendExt).
func (e *peerEndpoint) noteActive(now int64) bool {
	if last := e.lastActive.Load(); last == 0 || now-last >= int64(activeSpacing) {
		e.lastActive.Store(now)
		return true
	}
	return false
}

// noteDERPActive records an authenticated DERP-relayed WireGuard packet
// from e at now (nanotime), returning true at most once per activeSpacing.
func (e *peerEndpoint) noteDERPActive(now int64) bool {
	if last := e.lastDERPActive.Load(); last == 0 || now-last >= int64(activeSpacing) {
		e.lastDERPActive.Store(now)
		return true
	}
	return false
}

// active is pathsel's Config.Active: whether a packet went to
// disco peer k within activeTimeout.
func (c *Conn) active(k keys.NodePublic) bool {
	dp := c.tab.Load().disco[k]
	if dp == nil {
		return false
	}
	last := dp.ep.lastActive.Load()
	return last != 0 && nanotime()-last < int64(activeTimeout)
}

// confirm records a packet from src, one of e's candidates, at now.
func (e *peerEndpoint) confirm(src *source, now int64) {
	e.lastDirect.Store(now)
	if e.direct.Load() != src {
		e.direct.Store(src)
	}
}

// confirmed is e's confirmed direct source in t, or nil: a packet came
// from it within trustDirect and t still maps it to e.
func (e *peerEndpoint) confirmed(t *table) *source {
	src := e.direct.Load()
	if src == nil || t.bySrc[src.ap] != src || nanotime()-e.lastDirect.Load() > int64(trustDirect) {
		return nil
	}
	return src
}

var (
	_ conn.Endpoint = (*peerEndpoint)(nil)
	_ conn.Endpoint = (*rawEndpoint)(nil)
)

// dst is where UDP packets to the peer go now: a disco peer's verified
// direct path, a peer without disco's confirmed direct source, else its
// first candidate (invalid: none).
func (e *peerEndpoint) dst() netip.AddrPort {
	t := e.c.tab.Load()
	if t.disco[e.key] == nil {
		return e.dstIn(t, e.confirmed(t))
	}
	if s := e.c.cur.Load(); s != nil {
		if p := s.sel.Path(e.key, 0); p.Kind == pathsel.Direct {
			return p.Addr
		}
	}
	return t.send[e.key]
}

// dstIn is dst for table t and the confirmed source src (nil: none).
func (e *peerEndpoint) dstIn(t *table, src *source) netip.AddrPort {
	if src != nil {
		return src.ap
	}
	return t.send[e.key]
}

func (e *peerEndpoint) ClearSrc()           {}
func (e *peerEndpoint) SrcToString() string { return "" }
func (e *peerEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }
func (e *peerEndpoint) DstToString() string { return e.str }
func (e *peerEndpoint) DstIP() netip.Addr   { return e.dst().Addr() }

// DstToBytes feeds wireguard-go's cookie MAC; it is the send address,
// where a cookie reply to this peer goes.
func (e *peerEndpoint) DstToBytes() []byte {
	b, _ := e.dst().MarshalBinary() // drop: netip.AddrPort.MarshalBinary never fails
	return b
}

// rawEndpoint is a fixed address: a source claimed by several peers
// (prebuilt in SetPeers, so receiving allocates nothing) or an ip:port
// from ParseEndpoint.
type rawEndpoint struct {
	ap netip.AddrPort
	b  []byte
}

func newRawEndpoint(ap netip.AddrPort) *rawEndpoint {
	ap = netaddr.UnmapAddrPort(ap)
	b, _ := ap.MarshalBinary() // drop: netip.AddrPort.MarshalBinary never fails
	return &rawEndpoint{ap: ap, b: b}
}

func (e *rawEndpoint) ClearSrc()           {}
func (e *rawEndpoint) SrcToString() string { return "" }
func (e *rawEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }
func (e *rawEndpoint) DstToString() string { return e.ap.String() }
func (e *rawEndpoint) DstIP() netip.Addr   { return e.ap.Addr() }
func (e *rawEndpoint) DstToBytes() []byte  { return e.b }
