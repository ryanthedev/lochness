package connmgr

import (
	"cmp"
	"context"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/kernel/netaddr"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/batchconn"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/derpclient"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/pathsel"
	"github.com/ryanthedev/lochness/internal/node/core"
	pclock "github.com/ryanthedev/lochness/internal/platform/clock"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
)

// endpointPrefix starts the UAPI endpoint string that names a peer by its
// node key ("lk:<64 hex>"), so ParseEndpoint returns that peer's endpoint.
const endpointPrefix = "lk:"

// Options configure New.
type Options struct {
	NodeKey      interface{ NodePrivate() key.NodePrivate }
	Disco        interface{ DiscoPrivate() key.DiscoPrivate }
	ListenConfig *net.ListenConfig // every UDP socket comes from it; nil = the zero ListenConfig
	// BatchSize is the most packets per receive or send call (0 = the
	// platform default: 128 on Linux, 1 elsewhere). ReadersPerFamily is
	// the number of receive functions per address family (0 = 1); each
	// gets a wireguard-go reader goroutine.
	BatchSize, ReadersPerFamily int
	Logf                        func(format string, args ...any) // nil = discard
	// Listen opens the UDP socket of one family ("udp4" or "udp6") on
	// port; nil = batchconn.Listen through ListenConfig. The e2e harness
	// passes memnet's.
	Listen func(network string, port uint16) (batchconn.Conn, error)
	// Dial opens the TCP connections to DERP relays (nil = a net.Dialer).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// LookupNetIP resolves a STUN server's host name (nil = the OS's
	// resolver): cmd/lochnessd passes the bypass hook's, so the lookup
	// never goes through an exit node's DNS capture.
	LookupNetIP func(ctx context.Context, network, host string) ([]netip.Addr, error)
	// DERPConnectTimeout bounds a DERP connect attempt (0 = 10 s);
	// DERPWriteTimeout every write to a DERP connection (0 = 5 s).
	DERPConnectTimeout, DERPWriteTimeout time.Duration
	// DERPQueueLen is the number of packets each DERP queue (send and
	// receive) holds before it drops the oldest (0 = 128); DERPSlotSize
	// is each slot's initial size in bytes (0 = 2048; a slot grows to the
	// largest packet it held).
	DERPQueueLen, DERPSlotSize int
	// MaxLearnedSources bounds, per peer, the addresses learned from disco
	// pings and pongs beyond its netmap candidates (0 = 8).
	MaxLearnedSources int
	// DERPRebindPingTimeout: after a Rebind, a DERP connection whose local
	// address is still the host's is pinged, and redialed when no pong
	// comes within it (0 = 3 s).
	DERPRebindPingTimeout time.Duration
	// IdleSleepAfter puts idle peers to sleep (stopping periodic disco
	// pings and CallMeMaybe) once they have had no activity for this long
	// (0 = pathsel.DefaultIdleSleepAfter; negative = disabled).
	IdleSleepAfter time.Duration
}

// DefaultDERPRebindPingTimeout is Options.DERPRebindPingTimeout's default.
const DefaultDERPRebindPingTimeout = 3 * time.Second

// Stats are connmgr's counters since New.
type Stats struct {
	Malformed      uint64 // received datagrams that are not WireGuard messages
	NonCandidate   uint64 // received from an address no peer claims
	Ambiguous      uint64 // received from an address claimed by more than one peer
	NoPath         uint64 // sends to a peer with no usable candidate
	UDPSendErrors  uint64 // failed UDP sends: returned to wireguard-go, or logged where nothing else reports them
	UDPSendUnreach uint64 // IPv6 UDP sends that failed with ENETUNREACH/EHOSTUNREACH/EAFNOSUPPORT (e.g. IPv4-only host)
	ReadErrors     uint64 // socket read errors (retried)
	RXQOverflows   uint64 // the kernel's receive-queue drops (Linux)
	SplitDrops     uint64 // received GRO segments dropped because they did not fit once split (Linux)

	DERPRecvDrops   uint64 // relayed packets dropped because WireGuard did not keep up
	DERPSendDrops   uint64 // packets for the relay dropped because it did not keep up
	DERPSendTooLong uint64 // packets for the relay larger than derp.MaxPacketSize, not sent
	DERPUnknown     uint64 // relayed packets from a key that is no peer
	DERPTooLong     uint64 // relayed packets larger than WireGuard's buffer
	DERPCopySkips   uint64 // relay copies for a confirmed direct peer not queued: the send queue was full
	Duplicates      uint64 // handshake messages that arrived over both UDP and DERP (the copy dropped)

	DERPConnects        uint64 // DERP connections made
	DERPConnectFailures uint64 // DERP connect attempts that failed
	DERPDisconnects     uint64 // DERP connections ended (lost, redialed or closed)
	DERPWriteErrors     uint64 // failed writes to a DERP connection
	DERPRedials         uint64 // DERP connections dropped to redial: after a link change, or an unanswered liveness ping

	DiscoUnknownKey uint64 // disco messages from a disco key no peer has (or not the relaying peer's)
	DiscoDropped    uint64 // disco messages that do not open or parse, fail a key check, come from the overlay, or are of an unknown type
	PingsRefused    uint64 // disco pings not answered: a replayed or stale TxID, a source over its reply rate, or no room for the source
	PongsUnknown    uint64 // disco pongs for no outstanding ping (unknown or replayed TxID)
	DiscoSendDrops  uint64 // disco messages for the relay not queued: its send queue was full
	STUNTimeouts    uint64 // STUN probes that got no answer in time (not those whose send failed)

	CallMeMaybes       uint64 // CallMeMaybe messages accepted
	CallMeMaybeRefused uint64 // CallMeMaybe messages refused: over UDP, too many entries, or an unusable entry
	CallMeMaybeLimited uint64 // CallMeMaybe messages dropped by the per-peer rate limit
	Rebinds            uint64 // Rebind calls that replaced the UDP sockets
}

// Conn is the connection manager: wireguard-go's conn.Bind, the node
// core's Paths and its EndpointSource. Safe for concurrent use.
type Conn struct {
	opts   Options
	listen func(network string, port uint16) (batchconn.Conn, error)
	probe  func(network string, port uint16) (batchconn.Conn, error) // listen for CanListen: no log lines

	mu sync.Mutex // serialises Open, Close and configuration
	// rootsPEM and roots are SetTLSRoots' CA (nil: the system roots),
	// passed to every DERP client startDERP makes.
	rootsPEM []byte
	roots    *x509.CertPool
	eps      map[keys.NodePublic]*peerEndpoint
	peers    []core.PeerConfig
	overlay  []netip.Prefix

	cur  atomic.Pointer[sockets] // nil while closed
	tab  atomic.Pointer[table]
	conf atomic.Pointer[conf] // what tables are built from; written under mu

	// tabMu serialises table builds. It is taken without mu by disco
	// handling on reader goroutines (the DERP reader among them, which
	// derpclient.Close waits for under mu), so it never waits for mu.
	tabMu  sync.Mutex
	shared map[key.DiscoPublic]key.DiscoShared // tabMu

	home     wire.DERPRegion                 // the home region (ID 0: none); c.mu
	homeReg  atomic.Pointer[wire.DERPRegion] // home, for the readers and the probe loop
	derp     atomic.Pointer[derpLink]        // the home region's client while open
	derpRecv *derpclient.Queue               // relayed packets for the DERP receive function

	clock          clock.Clock // path selection's time
	idleSleepAfter time.Duration
	sleeping       atomic.Bool // SetSleeping: quiets probeLoop while device is asleep
	discoPriv      key.DiscoPrivate
	discoPub       key.DiscoPublic
	// nodePub is the node public key disco pings carry. The probe loop
	// and sendPings read it without c.mu, so Rekey swaps it atomically.
	nodePub atomic.Pointer[key.NodePublic]
	replay  *pathsel.Replay // disco ping replay memory and stamps: one per disco key, shared by every Open's Selector

	changes chan struct{} // EndpointSource.Changes
	sigMu   sync.Mutex
	sigEps  []netip.AddrPort // the endpoints and home region last signalled
	sigHome int

	malformed, nonCandidate, ambiguous, noPath, udpSendErrors, udpSendUnreach atomic.Uint64
	derpUnknown, derpTooLong, duplicates                                      atomic.Uint64
	derpCopySkips, discoUnknownKey, discoDropped                              atomic.Uint64
	pingsRefused, pongsUnknown, discoSendDrops, stunTimeouts                  atomic.Uint64
	callMeMaybes, cmmRefused, cmmLimited, rebinds                             atomic.Uint64

	// Failure logging (docs/errors-and-logging.md, section 5). The
	// Failures are cumulative (never Recovered), so no success path pays
	// for them: readErrors counts every read error (Stats.ReadErrors);
	// the other three log the UDP sends whose errors nothing else reports.
	readErrors, copySendFails, discoSendFails, stunSendFails lf.Failures
	// Persistent errors, logged when their text changes: the STUN
	// server's name lookup, and the endpoint lists of the change check
	// and of CallMeMaybe.
	lookupFail, sigEpFail, cmmEpFail lf.Changed

	sendMsgs sync.Pool // of *[]batchconn.Msg

	// pingMu guards pings: the Ping calls waiting for a pong, by peer and
	// TxID (at most MaxPingWaiters per peer). A leaf lock, taken without
	// mu by the readers that resolve pongs.
	pingMu sync.Mutex
	pings  map[keys.NodePublic]map[pathsel.TxID]*pingWaiter

	// The counters of closed DERP clients and closed sockets, which Stats
	// adds to the live ones'. statsMu covers each close from taking the
	// client or socket away to adding its counters here, so Stats sees it
	// in exactly one of the two places and its sums never fall. It is a
	// leaf: nothing is called while it is held but those closes.
	statsMu  sync.Mutex
	derpDone derpclient.Stats // statsMu
	sockDone sockCounters     // statsMu
	// counted is the Open whose live sockets Stats reads, from before cur
	// holds it until Close folded its sockets (Close empties cur first).
	counted *sockets // statsMu
}

// sockCounters are the counters a batchconn socket may have (Linux ones
// do): the kernel's receive-queue drops and the GRO segments dropped by a
// split.
type sockCounters struct{ rxqOverflows, splitDrops uint64 }

// add adds bc's counters (a nil bc, or one without them, adds nothing).
func (sc *sockCounters) add(bc batchconn.Conn) {
	if o, ok := bc.(interface{ RXQOverflows() uint64 }); ok {
		sc.rxqOverflows += o.RXQOverflows()
	}
	if o, ok := bc.(interface{ SplitDrops() uint64 }); ok {
		sc.splitDrops += o.SplitDrops()
	}
}

// sockets is one Open: a UDP socket per available family, and the path
// and STUN state that belong to them (a new socket proves nothing an old
// one learned). Rebind replaces the sockets in place, so the receive
// functions of this Open keep running.
type sockets struct {
	udp      [2]atomic.Pointer[udpSock] // by family (0 IPv4, 1 IPv6); nil while it has none
	had      [2]bool                    // the families Open bound (Rebind binds the same)
	retrying bool                       // c.mu: a retryBind runs for s
	port     atomic.Uint32
	swapped  atomic.Pointer[chan struct{}] // closed once Rebind stored new sockets
	closed   atomic.Bool                   // set by Close before the sockets close
	done     chan struct{}                 // closed by Close
	ctx      context.Context
	cancel   context.CancelFunc // ends ctx (a STUN server's name lookup): Close
	sel      *pathsel.Selector
	stun     stunState
	kick     chan struct{}              // wakes the probe loop
	loopDone chan struct{}              // closed when the probe loop has exited
	logged   map[keys.NodePublic]string // each disco peer's path as last logged (probe loop only)
}

// udpSock holds one socket, so it can sit behind an atomic pointer.
type udpSock struct{ bc batchconn.Conn }

// sock is s's current socket of family fam (0 IPv4, 1 IPv6), or nil.
func (s *sockets) sock(fam int) batchconn.Conn {
	if u := s.udp[fam].Load(); u != nil {
		return u.bc
	}
	return nil
}

// store makes socks s's sockets and port.
func (s *sockets) store(socks [2]batchconn.Conn, port uint16) {
	for f, bc := range socks {
		if bc != nil {
			s.udp[f].Store(&udpSock{bc})
		}
	}
	s.port.Store(uint32(port))
}

// conf is the configuration a table is built from: the peers (with their
// endpoints and usable candidates) and the overlay.
type conf struct {
	peers   []confPeer
	overlay []netip.Prefix
}

type confPeer struct {
	ep    *peerEndpoint
	cands []netip.AddrPort // valid, unmapped, outside the overlay, without repeats
	disco key.DiscoPublic  // zero: the peer has no disco key
}

// table is the immutable demux state built from conf and the path state;
// readers and senders load it without a lock.
type table struct {
	bySrc   map[netip.AddrPort]*source
	send    map[keys.NodePublic]netip.AddrPort // each peer's first usable candidate
	byKey   map[key.NodePublic]*peerEndpoint   // relayed packets' senders
	byDisco map[key.DiscoPublic]*discoPeer     // disco messages' senders
	disco   map[keys.NodePublic]*discoPeer     // the peers with a disco key
}

// source is a UDP address some peer accepts: received packets from it
// are delivered with ep, the peer's endpoint when exactly one peer is
// attributed the address, else a fixed-address endpoint owned by none
// (peer nil; shared when several peers accept it). stock marks a source
// attributed to a peer without a disco key, whose packets confirm its
// direct path; a disco peer's path is trusted only through pongs.
type source struct {
	ap     netip.AddrPort
	ep     conn.Endpoint
	peer   *peerEndpoint
	shared bool
	stock  bool
}

var (
	_ conn.Bind           = (*Conn)(nil)
	_ core.Paths          = (*Conn)(nil)
	_ core.EndpointSource = (*Conn)(nil)

	errNoPath = errors.New("connmgr: no path to peer")
)

// New checks opts and returns a closed Conn.
func New(o Options) (*Conn, error) {
	switch {
	case o.NodeKey == nil || o.NodeKey.NodePrivate().IsZero():
		return nil, errors.New("connmgr: no node private key")
	case o.Disco == nil || o.Disco.DiscoPrivate().IsZero():
		return nil, errors.New("connmgr: no disco private key")
	case o.BatchSize < 0 || o.ReadersPerFamily < 0 || o.MaxLearnedSources < 0:
		return nil, fmt.Errorf("connmgr: batch size %d, readers %d, learned sources %d", o.BatchSize, o.ReadersPerFamily, o.MaxLearnedSources)
	}
	if o.BatchSize == 0 {
		o.BatchSize = batchconn.DefaultBatchSize
	}
	o.ReadersPerFamily = max(o.ReadersPerFamily, 1)
	o.Logf = lf.Or(o.Logf)
	idleSleep := o.IdleSleepAfter
	if idleSleep == 0 {
		idleSleep = pathsel.DefaultIdleSleepAfter
	} else if idleSleep < 0 {
		idleSleep = 0
	}
	c := &Conn{opts: o, listen: o.Listen, eps: map[keys.NodePublic]*peerEndpoint{},
		derpRecv: derpclient.NewQueue(cmp.Or(o.DERPQueueLen, derpclient.DefaultQueueLen), cmp.Or(o.DERPSlotSize, derpclient.DefaultSlotSize)),
		shared:   map[key.DiscoPublic]key.DiscoShared{}, clock: pclock.Real{}, idleSleepAfter: idleSleep, changes: make(chan struct{}, 1),
		discoPriv: o.Disco.DiscoPrivate(), replay: pathsel.NewReplay()}
	c.discoPub = c.discoPriv.Public()
	c.loadNodeKey()
	c.conf.Store(&conf{})
	c.homeReg.Store(&wire.DERPRegion{})
	c.probe = c.listen
	if c.listen == nil {
		dial := func(logf func(string, ...any)) func(string, uint16) (batchconn.Conn, error) {
			return func(network string, port uint16) (batchconn.Conn, error) {
				return batchconn.Listen(context.Background(), o.ListenConfig, network, port,
					batchconn.Options{BatchSize: o.BatchSize, Readers: o.ReadersPerFamily, Logf: logf})
			}
		}
		c.listen, c.probe = dial(o.Logf), dial(lf.Or(nil))
	}
	c.tab.Store(&table{})
	c.sendMsgs.New = func() any {
		m := make([]batchconn.Msg, o.BatchSize)
		return &m
	}
	return c, nil
}

// Open binds a UDP socket per family on port (0 = any free port; IPv6
// then takes IPv4's port), connects to the home DERP region, and returns
// ReadersPerFamily receive functions per family plus one for relayed
// packets. Peers, overlay and DERP map survive a Close and the next Open.
func (c *Conn) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cur.Load() != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	socks, port, err := c.listenBoth(c.listen, port, [2]bool{true, true})
	if err != nil {
		return nil, 0, err
	}
	c.loadNodeKey() // a rotation while closed is taken here
	s := &sockets{done: make(chan struct{}), logged: map[keys.NodePublic]string{}}
	s.store(socks, port)
	swapped := make(chan struct{})
	s.swapped.Store(&swapped)
	var fns []conn.ReceiveFunc
	for f, bc := range socks {
		s.had[f] = bc != nil
		for range c.opts.ReadersPerFamily {
			if bc != nil {
				fns = append(fns, newReader(c, s, f).receive)
			}
		}
	}
	fns = append(fns, c.derpReceive(s))
	s.sel = pathsel.New(pathsel.Config{Clock: c.clock, NewTxID: newTxID, Replay: c.replay, MaxLearned: c.opts.MaxLearnedSources, Active: c.active, IdleSleepAfter: c.idleSleepAfter})
	s.kick, s.loopDone = make(chan struct{}, 1), make(chan struct{})
	s.ctx, s.cancel = context.WithCancel(context.Background())
	c.statsMu.Lock()
	c.counted = s
	c.statsMu.Unlock()
	c.cur.Store(s)
	c.rebuild(true)
	c.startDERP()
	go c.probeLoop(s)
	return fns, port, nil
}

// CanListen reports whether Open (or a rebind) could bind UDP port now
// (nil) or why not, without touching the open sockets: it listens on port
// through Options.Listen / ListenConfig as Open does, and closes the
// sockets again at once (wgdevice.PortProber: its listen-port retry
// asks first, as a rebind that fails would cost path selection and the
// DERP connection for nothing). Another socket may take the port before
// the rebind; that rebind then fails as any would.
func (c *Conn) CanListen(port uint16) error {
	socks, _, err := c.listenBoth(c.probe, port, [2]bool{true, true})
	if err != nil {
		return err
	}
	for _, bc := range socks {
		if bc != nil {
			bc.Close() // drop: a probe socket that was bound: a Close error leaves nothing to undo
		}
	}
	return nil
}

// listenBoth opens the wanted families (IPv4, IPv6) on one port and
// returns the sockets by family and the port bound; a family the host
// lacks (EAFNOSUPPORT) is skipped, but one socket is needed. With port 0
// a v6 port clash retries.
func (c *Conn) listenBoth(lis func(string, uint16) (batchconn.Conn, error), port uint16, want [2]bool) ([2]batchconn.Conn, uint16, error) {
	listen := func(network string, port uint16, want bool) (batchconn.Conn, error) {
		if !want {
			return nil, syscall.EAFNOSUPPORT
		}
		return lis(network, port)
	}
	for tries := 0; ; tries++ {
		v4, err := listen("udp4", port, want[0])
		if err != nil && !errors.Is(err, syscall.EAFNOSUPPORT) {
			return [2]batchconn.Conn{}, 0, fmt.Errorf("connmgr: udp4: %w", err)
		}
		p := port
		if v4 != nil {
			p = v4.LocalAddr().Port()
		}
		v6, err := listen("udp6", p, want[1])
		switch {
		case err == nil, errors.Is(err, syscall.EAFNOSUPPORT):
		case port == 0 && v4 != nil && errors.Is(err, syscall.EADDRINUSE) && tries < 100:
			v4.Close()
			continue
		default:
			if v4 != nil {
				v4.Close()
			}
			return [2]batchconn.Conn{}, 0, fmt.Errorf("connmgr: udp6: %w", err)
		}
		if v4 == nil && v6 == nil {
			return [2]batchconn.Conn{}, 0, fmt.Errorf("connmgr: no IPv4 or IPv6 UDP socket: %w", syscall.EAFNOSUPPORT)
		}
		if v6 != nil {
			p = v6.LocalAddr().Port()
		}
		return [2]batchconn.Conn{v4, v6}, p, nil
	}
}

// Close disconnects from DERP and closes the sockets; the receive
// functions of this Open then return net.ErrClosed. Closing a closed Conn
// does nothing.
func (c *Conn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.cur.Swap(nil)
	if s == nil {
		return nil
	}
	c.stopDERP()
	s.closed.Store(true)
	close(s.done)
	s.cancel()
	<-s.loopDone // the loop takes no lock
	err := c.closeSockets(s, true)
	c.rebuild(false) // the closed Open's learned sources no longer count
	return err
}

// closeSockets takes s's sockets away (its readers then wait for new
// ones, or see Close), closes them and keeps their counters for Stats;
// last (Close) also stops Stats reading s.
func (c *Conn) closeSockets(s *sockets, last bool) error {
	c.statsMu.Lock()
	defer c.statsMu.Unlock()
	if last {
		c.counted = nil
	}
	var errs []error
	for f := range s.udp {
		if u := s.udp[f].Swap(nil); u != nil {
			errs = append(errs, u.bc.Close())
			c.sockDone.add(u.bc) // after Close: no read counts any more
		}
	}
	return errors.Join(errs...)
}

// SetMark is a no-op: lochness keeps its sockets off the tunnel through
// Options.ListenConfig (plan 3), not a firewall mark.
func (c *Conn) SetMark(uint32) error { return nil }

// BatchSize is Options.BatchSize.
func (c *Conn) BatchSize() int { return c.opts.BatchSize }

// ParseEndpoint turns UAPI's endpoint= value into an endpoint:
// "lk:<node key hex>" is that peer's endpoint (the same one for every
// call, whether or not SetPeers has named the peer yet); an ip:port is a
// fixed address.
func (c *Conn) ParseEndpoint(s string) (conn.Endpoint, error) {
	if h, ok := strings.CutPrefix(s, endpointPrefix); ok {
		raw, err := hex.DecodeString(h)
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("connmgr: endpoint %q: not %s followed by a 64-digit hex node key", s, endpointPrefix)
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.endpoint(keys.NodePublicFromRaw32([32]byte(raw))), nil
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, fmt.Errorf("connmgr: endpoint %q: %w", s, err)
	}
	return newRawEndpoint(ap), nil
}

// endpoint is k's endpoint, created on first use. c.mu must be held.
func (c *Conn) endpoint(k keys.NodePublic) *peerEndpoint {
	e, ok := c.eps[k]
	if !ok {
		raw := k.Raw32()
		e = &peerEndpoint{c: c, key: k, ts: tskey.ToNode(k), str: endpointPrefix + hex.EncodeToString(raw[:])}
		c.eps[k] = e
	}
	return e
}

// Send writes bufs to ep. A fixed address gets them over UDP. A peer with
// a disco key gets them on one path (sendDisco). A peer without one
// (static peers) gets them over UDP to its confirmed direct source (a
// packet from one of its candidates arrived within trustDirect), else to
// its first candidate outside the overlay, and, while the Bind has a
// home DERP region, also through the relay. Such a peer has no disco to
// prove the direct path both ways, and a packet from it proves only that
// its packets reach us, so the relay copy is kept after confirmation: a
// node whose UDP sends are lost would otherwise lose the peer. A
// confirmed peer's relay copy is queued only into a free slot, so a bulk
// flow to a direct peer never pushes relay-only peers' packets out of the
// shared send queue. The receiver drops the extra copies (dupHandshake,
// WireGuard's replay window). A UDP error is not returned when the relay
// took the packets. Send never blocks on DERP.
func (c *Conn) Send(bufs [][]byte, ep conn.Endpoint) error {
	s := c.cur.Load()
	if s == nil {
		return net.ErrClosed
	}
	switch e := ep.(type) {
	case *peerEndpoint:
		t := c.tab.Load()
		if t.disco[e.key] != nil {
			return c.sendDisco(s, t, e, bufs)
		}
		src := e.confirmed(t)
		if l := c.derp.Load(); l != nil {
			for _, b := range bufs {
				if src == nil {
					l.cl.Send(e.ts, b)
				} else if !l.cl.SendIfRoom(e.ts, b) {
					c.derpCopySkips.Add(1)
				}
			}
			if dst := e.dstIn(t, src); dst.IsValid() {
				if err := c.sendUDP(s, bufs, dst); err != nil { // the relay took the packets: logged, not returned
					c.logDropped(&c.copySendFails, err, dst, "UDP copy for peer "+e.ts.ShortString()+", relayed too")
				}
			}
			return nil
		}
		if dst := e.dstIn(t, src); dst.IsValid() {
			return c.sendUDP(s, bufs, dst)
		}
		c.noPath.Add(1)
		return errNoPath
	case *rawEndpoint:
		return c.sendUDP(s, bufs, e.ap)
	}
	return conn.ErrWrongEndpointType
}

// SetSleeping quiets periodic probing (STUN, disco pings and CallMeMaybe)
// while sleeping is true and resumes it when false. Safe to call before
// Open or after Close.
func (c *Conn) SetSleeping(sleeping bool) {
	if c.sleeping.Swap(sleeping) == sleeping {
		return
	}
	if s := c.cur.Load(); s != nil {
		s.wake()
	}
}

// Sleeping reports whether SetSleeping(true) is currently active.
func (c *Conn) Sleeping() bool { return c.sleeping.Load() }

// sendDisco sends a disco peer's packets on exactly one path, so no
// packet arrives twice: over UDP to its pong-verified direct path; else
// through the relay while the Bind has a home DERP region; else, with no
// relay at all, over UDP to its first candidate.
func (c *Conn) sendDisco(s *sockets, t *table, e *peerEndpoint, bufs [][]byte) error {
	if e.noteActive(nanotime()) || (c.idleSleepAfter > 0 && c.idleSleepAfter < activeSpacing) {
		if s.sel.NoteActivity(e.key) {
			s.wake()
		}
	}
	if p := s.sel.Path(e.key, 0); p.Kind == pathsel.Direct {
		return c.sendUDP(s, bufs, p.Addr)
	}
	if l := c.derp.Load(); l != nil {
		for _, b := range bufs {
			l.cl.Send(e.ts, b)
		}
		return nil
	}
	if dst := t.send[e.key]; dst.IsValid() {
		return c.sendUDP(s, bufs, dst)
	}
	c.noPath.Add(1)
	return errNoPath
}

// sendUDP writes bufs to dst on s's socket of dst's family. A failure is
// counted (UDPSendUnreach for IPv6 unreachable/no-socket errors, else
// UDPSendErrors) and returned with the destination; it logs nothing: the
// caller reports it (wireguard-go logs what Send returns).
func (c *Conn) sendUDP(s *sockets, bufs [][]byte, dst netip.AddrPort) error {
	n := len(bufs)
	bc := s.sock(family(dst.Addr()))
	if bc == nil {
		if dst.Addr().Is6() {
			c.udpSendUnreach.Add(1)
		} else {
			c.udpSendErrors.Add(1)
		}
		return fmt.Errorf("connmgr: send %d packets to %v: no socket of that family: %w", n, dst, syscall.EAFNOSUPPORT)
	}
	mp := c.sendMsgs.Get().(*[]batchconn.Msg)
	defer c.sendMsgs.Put(mp)
	// wireguard-go may pass up to the TUN's batch size, which can be
	// larger than ours: send in chunks of our batch.
	for len(bufs) > 0 {
		msgs := (*mp)[:min(len(bufs), len(*mp))]
		for i := range msgs {
			msgs[i] = batchconn.Msg{Buf: bufs[i], Addr: dst}
		}
		_, err := bc.WriteBatch(msgs)
		clear(msgs) // the pool must not keep wireguard-go's buffers alive
		if err != nil {
			if dst.Addr().Is6() && (errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH)) {
				c.udpSendUnreach.Add(1)
			} else {
				c.udpSendErrors.Add(1)
			}
			return fmt.Errorf("connmgr: send %d packets to %v: %w", n, dst, err)
		}
		bufs = bufs[len(msgs):]
	}
	return nil
}

// logDropped logs err, a sendUDP error its caller drops (the send is for
// dst), through f: at failures 1, 2, 4, ... of that site since New. err
// already reads "connmgr: send N packets to <dst>: <cause>", so the line
// appends what the send was for and the socket's family.
func (c *Conn) logDropped(f *lf.Failures, err error, dst netip.AddrPort, what string) {
	if n, log := f.Fail(); log {
		c.opts.Logf("%v (%s, %s socket; failure %d)", err, what, network(dst.Addr()), n)
	}
}

// logChanged logs a persistent error through ch when its text changed
// (logf.Changed), saying how often the previous one repeated unlogged.
func (c *Conn) logChanged(ch *lf.Changed, err error) {
	switch log, n := ch.Fail(err); {
	case log && n > 0:
		c.opts.Logf("connmgr: %v (the previous error repeated %d more times)", err, n)
	case log:
		c.opts.Logf("connmgr: %v", err)
	}
}

// logRecovered ends ch's failure, logging "<what> ok again" when there
// was one.
func (c *Conn) logRecovered(ch *lf.Changed, what string) {
	if ch.Recover() {
		c.opts.Logf("connmgr: %s ok again", what)
	}
}

// SetOverlay implements core.Paths.
func (c *Conn) SetOverlay(prefixes []netip.Prefix) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.overlay = slices.Clone(prefixes)
	c.publish()
}

// SetPeers implements core.Paths. A candidate inside the overlay is never
// used (UDP to it would loop into the tunnel). New candidates are pinged
// at once.
func (c *Conn) SetPeers(peers []core.PeerConfig) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.peers = slices.Clone(peers)
	want := make(map[keys.NodePublic]bool, len(peers))
	for _, p := range peers {
		want[p.NodeKey] = true
	}
	maps.DeleteFunc(c.eps, func(k keys.NodePublic, _ *peerEndpoint) bool { return !want[k] })
	for _, e := range c.eps {
		e.gone.Store(false)
	}
	c.publish()
	if s := c.cur.Load(); s != nil {
		s.wake()
	}
}

// publish stores the conf made from c.peers and c.overlay and rebuilds
// the table from it. c.mu must be held.
func (c *Conn) publish() {
	cf := &conf{overlay: c.overlay}
	for _, p := range c.peers {
		cp := confPeer{ep: c.endpoint(p.NodeKey), disco: tskey.ToDisco(p.DiscoKey)}
		for _, ap := range p.Endpoints {
			ap = netaddr.UnmapAddrPort(ap)
			if ap.IsValid() && !cf.inOverlay(ap.Addr()) && !slices.Contains(cp.cands, ap) {
				cp.cands = append(cp.cands, ap)
			}
		}
		cf.peers = append(cf.peers, cp)
	}
	c.conf.Store(cf)
	c.rebuild(true)
}

// rebuild makes a new table from the conf and the open Bind's path
// state, first handing the conf's disco peers to path selection when
// feed is set. Each peer's send address is its first candidate. A source
// is accepted for a peer when it is a candidate or, for a disco peer, a
// source path selection learned. It is attributed to a peer (delivered
// with its endpoint) when exactly one peer has it pong-verified, or when
// no peer has and its only claimant is a peer without a disco key (the
// rule before disco). Any other accepted source gets a fixed-address
// endpoint no peer owns.
func (c *Conn) rebuild(feed bool) {
	c.tabMu.Lock()
	defer c.tabMu.Unlock()
	cf, s := c.conf.Load(), c.cur.Load()
	if feed {
		c.feed(cf, s)
	}
	type claim struct{ by, ponged, stock []*peerEndpoint }
	claims := map[netip.AddrPort]*claim{}
	add := func(aps []netip.AddrPort, e *peerEndpoint, list func(*claim) *[]*peerEndpoint) {
		for _, ap := range aps {
			cl := claims[ap]
			if cl == nil {
				cl = &claim{}
				claims[ap] = cl
			}
			for _, l := range []*[]*peerEndpoint{&cl.by, list(cl)} {
				if !slices.Contains(*l, e) {
					*l = append(*l, e)
				}
			}
		}
	}
	by := func(cl *claim) *[]*peerEndpoint { return &cl.by }
	t := &table{bySrc: map[netip.AddrPort]*source{}, send: map[keys.NodePublic]netip.AddrPort{}, byKey: map[key.NodePublic]*peerEndpoint{},
		byDisco: map[key.DiscoPublic]*discoPeer{}, disco: map[keys.NodePublic]*discoPeer{}}
	for _, p := range cf.peers {
		e := p.ep
		t.byKey[e.ts] = e
		if len(p.cands) > 0 {
			t.send[e.key] = p.cands[0]
		}
		if p.disco.IsZero() {
			add(p.cands, e, func(cl *claim) *[]*peerEndpoint { return &cl.stock })
			continue
		}
		dp := &discoPeer{ep: e, key: p.disco, shared: c.shared[p.disco]}
		t.byDisco[p.disco], t.disco[e.key] = dp, dp
		accepted, verified := p.cands, []netip.AddrPort(nil)
		if s != nil {
			accepted, verified = s.sel.Sources(e.key)
		}
		add(accepted, e, by)
		add(verified, e, func(cl *claim) *[]*peerEndpoint { return &cl.ponged })
	}
	for ap, cl := range claims {
		switch {
		case len(cl.ponged) == 1:
			t.bySrc[ap] = &source{ap: ap, ep: cl.ponged[0], peer: cl.ponged[0]}
		case len(cl.ponged) == 0 && len(cl.by) == 1 && len(cl.stock) == 1:
			t.bySrc[ap] = &source{ap: ap, ep: cl.stock[0], peer: cl.stock[0], stock: true}
		default:
			t.bySrc[ap] = &source{ap: ap, ep: newRawEndpoint(ap), shared: len(cl.by) > 1}
		}
	}
	c.tab.Store(t)
}

// feed hands cf's disco peers to s's path selection (s may be nil) and
// keeps the shared disco keys of exactly those peers. c.tabMu must be
// held.
func (c *Conn) feed(cf *conf, s *sockets) {
	var ps []pathsel.Peer
	keep := map[key.DiscoPublic]bool{}
	for _, p := range cf.peers {
		if p.disco.IsZero() {
			continue
		}
		if _, ok := c.shared[p.disco]; !ok {
			c.shared[p.disco] = c.discoPriv.Shared(p.disco)
		}
		keep[p.disco] = true
		ps = append(ps, pathsel.Peer{Key: p.ep.key, Disco: p.disco.Raw32(), Candidates: p.cands})
	}
	maps.DeleteFunc(c.shared, func(k key.DiscoPublic, _ key.DiscoShared) bool { return !keep[k] })
	if s != nil {
		s.sel.SetPeers(ps, cf.inOverlay)
	}
}

func (cf *conf) inOverlay(ip netip.Addr) bool {
	return slices.ContainsFunc(cf.overlay, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// Status implements core.Paths. A peer with a disco key shows the path
// its packets take (discoStatus). A peer without one is direct while its direct path
// is confirmed (its packets still go through the relay too, see Send);
// otherwise derp while the home region's client is connected and the
// relay has not reported the peer gone; otherwise direct to its first
// candidate (unconfirmed), or none.
func (c *Conn) Status() []core.PeerPath {
	c.mu.Lock()
	defer c.mu.Unlock()
	t, l, s := c.tab.Load(), c.derp.Load(), c.cur.Load()
	out := make([]core.PeerPath, len(c.peers))
	for i, p := range c.peers {
		e := c.eps[p.NodeKey]
		out[i] = core.PeerPath{NodeKey: p.NodeKey, Kind: core.PathNone}
		first, ok := t.send[p.NodeKey]
		if t.disco[p.NodeKey] != nil {
			out[i] = discoStatus(out[i], s, l, e, first)
			continue
		}
		switch src, region := e.confirmed(t), l.regionFor(e); {
		case src != nil:
			out[i].Kind, out[i].Addr = core.PathDirect, src.ap
		case region != 0:
			out[i].Kind, out[i].Region = core.PathDERP, region
		case ok:
			out[i].Kind, out[i].Addr = core.PathDirect, first
		}
	}
	return out
}

// discoStatus is a disco peer's path: its pong-verified direct path; else
// derp while the home region's client is connected and the relay has not
// reported the peer gone; else, with no relay at all, its first
// candidate (unverified); else none. LastPong is the path's last pong,
// Latency its round trip.
func discoStatus(pp core.PeerPath, s *sockets, l *derpLink, e *peerEndpoint, first netip.AddrPort) core.PeerPath {
	if s == nil {
		return pp
	}
	switch p := s.sel.Path(e.key, l.regionFor(e)); {
	case p.Kind == pathsel.Direct:
		pp.Kind, pp.Addr, pp.LastPong, pp.Latency = core.PathDirect, p.Addr, p.LastPong, p.Latency
	case p.Kind == pathsel.DERP:
		pp.Kind, pp.Region, pp.LastPong, pp.Latency = core.PathDERP, p.Region, p.LastPong, p.Latency
	case l == nil && first.IsValid():
		pp.Kind, pp.Addr = core.PathDirect, first
	}
	return pp
}

// Stats returns the counters: since New, across DERP clients (SetDERPMap,
// Close) and sockets (Rebind, Close).
func (c *Conn) Stats() Stats {
	c.statsMu.Lock()
	defer c.statsMu.Unlock()
	d, sc := c.derpDone, c.sockDone
	if l := c.derp.Load(); l != nil {
		d = addDERPStats(d, l.cl.Stats())
	}
	if s := c.counted; s != nil {
		for f := range s.udp {
			sc.add(s.sock(f))
		}
	}
	return Stats{Malformed: c.malformed.Load(), NonCandidate: c.nonCandidate.Load(), Ambiguous: c.ambiguous.Load(),
		NoPath: c.noPath.Load(), UDPSendErrors: c.udpSendErrors.Load(), UDPSendUnreach: c.udpSendUnreach.Load(), ReadErrors: c.readErrors.Total(),
		DERPRecvDrops: c.derpRecv.Drops(), DERPSendDrops: d.SendDrops, DERPSendTooLong: d.TooLong, DERPUnknown: c.derpUnknown.Load(), DERPTooLong: c.derpTooLong.Load(),
		DERPCopySkips: c.derpCopySkips.Load(), Duplicates: c.duplicates.Load(),
		DiscoUnknownKey: c.discoUnknownKey.Load(), DiscoDropped: c.discoDropped.Load(), PingsRefused: c.pingsRefused.Load(),
		PongsUnknown: c.pongsUnknown.Load(), DiscoSendDrops: c.discoSendDrops.Load(), STUNTimeouts: c.stunTimeouts.Load(),
		CallMeMaybes: c.callMeMaybes.Load(), CallMeMaybeRefused: c.cmmRefused.Load(), CallMeMaybeLimited: c.cmmLimited.Load(),
		Rebinds: c.rebinds.Load(), RXQOverflows: sc.rxqOverflows, SplitDrops: sc.splitDrops,
		DERPConnects: d.Connects, DERPConnectFailures: d.ConnectFailures, DERPDisconnects: d.Disconnects,
		DERPWriteErrors: d.WriteErrors, DERPRedials: d.Redials}
}

// addDERPStats is the field-wise sum of a and b.
func addDERPStats(a, b derpclient.Stats) derpclient.Stats {
	return derpclient.Stats{Connects: a.Connects + b.Connects, ConnectFailures: a.ConnectFailures + b.ConnectFailures,
		Disconnects: a.Disconnects + b.Disconnects, SendDrops: a.SendDrops + b.SendDrops,
		WriteErrors: a.WriteErrors + b.WriteErrors, TooLong: a.TooLong + b.TooLong, Redials: a.Redials + b.Redials}
}
