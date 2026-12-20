package linkapi

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/backoff"
	kclock "github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/clock"
	"github.com/ryanthedev/lochness/internal/platform/httpx"
	"github.com/ryanthedev/lochness/internal/platform/noise"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
	"github.com/ryanthedev/lochness/internal/server/core"
)

// Defaults for zero Options fields.
const (
	// DefaultMaxConns: a feed in each direction for every link the
	// server may hold, twice over for reconnects.
	DefaultMaxConns = 4 * core.MaxLinks
	DefaultTimeout  = 10 * time.Second
	// DefaultIdleTimeout: a dialer that reads no frame for this long (three
	// keepalive intervals) closes and redials.
	DefaultIdleTimeout = 3 * core.LinkKeepAlive
	// DefaultMaxFeedsPerPeer: feeds one linked server may hold open at
	// once (protocol-threats §2.8), so one peer cannot take every slot.
	DefaultMaxFeedsPerPeer = 4
	// DefaultMaxStrangers: connections from keys no link pins (while an
	// invite is unexpired: accepters) held open at once, in a pool of
	// their own, so they cannot take the slots linked peers need.
	DefaultMaxStrangers = 8
	// DefaultPreAuthTimeout bounds the upgrade answer and the handshake
	// reply, before the dialer's key is checked.
	DefaultPreAuthTimeout = 2 * time.Second
	// Redial backoff after a feed fails or ends.
	minRedial, maxRedial = time.Second, 5 * time.Minute
	// healthyFeed: a feed that imported a snapshot and stayed up this
	// long resets the redial backoff and the failure throttle.
	healthyFeed = 30 * time.Second
	// Incoming frames pass three token buckets (protocol-threats §2.8),
	// the first two charged from a frame's length, before its body is
	// read: any frame takes one of frameBurst, refilled frameRate per
	// second (a compliant peer sends at most core.LinkMaxDeltas frames,
	// and a keepalive, per core.LinkPollInterval), and its length from
	// byteBurst, refilled byteRate per second (snapBytes, a snapshot of
	// wire.MaxLinkNodes in full frames, per core.LinkPollInterval:
	// whatever a frame's shape, its parse costs about its size); a
	// snapshot's Begin also takes one of snapBurst, refilled one per
	// core.LinkPollInterval (a compliant peer sends at most one snapshot
	// per look).
	frameBurst, frameRate = 2*core.LinkMaxDeltas + 16, 50
	snapBurst             = 5
	snapBytes             = (wire.MaxLinkNodes + wire.MaxLinkChunk - 1) / wire.MaxLinkChunk * wire.MaxLinkFrame
	byteBurst             = snapBurst * snapBytes
)

// byteRate is byteBurst's refill, in bytes per second.
var byteRate = snapBytes / core.LinkPollInterval.Seconds()

const (
	msg1Len          = 96 // the Noise IK msg1 with an empty payload
	maxUpgradeAnswer = 64 << 10
	upgradeReply     = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: " + wire.LinkUpgradeProtocol + "\r\nConnection: Upgrade\r\n\r\n"
)

// Options configure a Link.
type Options struct {
	Core *core.Service
	Key  key.MachinePrivate // the server's key: the Noise static key at both ends
	Logf func(format string, args ...any)
	// MaxConns caps concurrent responder connections (0 =
	// DefaultMaxConns); more are answered 503.
	MaxConns int
	// MaxFeedsPerPeer caps the feeds one linked server holds open (0 =
	// DefaultMaxFeedsPerPeer); one more is closed before its request.
	MaxFeedsPerPeer int
	// MaxStrangers caps the connections from keys no link pins (0 =
	// DefaultMaxStrangers); one more is closed before its request. They
	// hold one of MaxConns only until the key is checked.
	MaxStrangers int
	// PreAuthTimeout bounds the upgrade answer and the handshake reply (0
	// = DefaultPreAuthTimeout).
	PreAuthTimeout time.Duration
	// ReadTimeout bounds the dialer's request at the responder and the
	// upgrade at the dialer; WriteTimeout bounds every write (0 =
	// DefaultTimeout each).
	ReadTimeout, WriteTimeout time.Duration
	// IdleTimeout: a dialer that reads no frame for this long redials
	// (0 = DefaultIdleTimeout).
	IdleTimeout time.Duration
	// Dial opens the dialers' TCP connections (nil = a net.Dialer whose
	// Control refuses non-public addresses unless AllowPrivate; a Dial
	// given here replaces that guard).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// TLS is the base config of an https dial (its RootCAs; nil = the
	// system roots). ServerName is set per link.
	TLS *tls.Config
	// Clock drives Run's link poll and redial backoff (nil = the wall
	// clock).
	Clock kclock.Clock
	// AllowPrivate lets the dialers connect to a peer whose host is, or
	// resolves to, an address core.LinkAddrRefused refuses (loopback,
	// private, link-local and the like), which they refuse otherwise
	// (protocol-threats T18): for labs, tests and LAN-only links.
	AllowPrivate bool
	// Relay is the DERP relay's link forwarding (nil = none): each active
	// link then also keeps a relay connection to its peer, and the
	// peer's is served (relay.go).
	Relay core.LinkRelay
}

// Link serves and dials the link channel. Safe for concurrent use.
type Link struct {
	core                   *core.Service
	key                    key.MachinePrivate
	logf                   func(format string, args ...any)
	slots, strangers       chan struct{}
	perPeer                int
	preAuth                time.Duration
	readTimeout, writeTime time.Duration
	idle                   time.Duration
	dial                   func(ctx context.Context, network, addr string) (net.Conn, error)
	tls                    *tls.Config
	clock                  kclock.Clock
	allowPrivate           bool
	relay                  core.LinkRelay

	n counters
	// Throttles of peer- or network-driven lines (cumulative: never
	// recovered, as anyone can drive them).
	badUpgradeFails, handshakeFails, refusedFails, requestFails, feedFails, dropFails, floodFails, contactFails, relayFails lf.Failures

	mu    sync.Mutex
	conns map[net.Conn]struct{}      // responder connections
	feeds map[keys.MachinePublic]int // authorized responder connections by peer
	// wakes are the running dialers' wake-ups, by peer key: a feed served
	// to a peer cuts its dialer's redial wait short (the peer is up).
	wakes map[keys.MachinePublic]chan struct{}
	// relayWakes are the running relay dialers' wake-ups, by peer key
	// (wakeRelay).
	relayWakes map[keys.MachinePublic]chan struct{}
	closed     bool
	active     sync.WaitGroup
}

// counters are the Link's counters (Counters).
type counters struct {
	refused, handshakeFailed, unknownPeer, peerFeedCap, strangerCap, badRequest, feedsServed, dials, dialFailed, importRefused, flooded, accepted,
	acceptRefused, versionRefused, resyncs, relayServed, relayRefused, relayDials, relayDialFailed atomic.Uint64
}

// New returns a Link for o.
func New(o Options) *Link {
	l := &Link{core: o.Core, key: o.Key, logf: lf.Or(o.Logf), conns: map[net.Conn]struct{}{}, feeds: map[keys.MachinePublic]int{},
		wakes: map[keys.MachinePublic]chan struct{}{}, relayWakes: map[keys.MachinePublic]chan struct{}{}, allowPrivate: o.AllowPrivate,
		slots:     make(chan struct{}, orDefault(o.MaxConns, DefaultMaxConns)),
		strangers: make(chan struct{}, orDefault(o.MaxStrangers, DefaultMaxStrangers)),
		perPeer:   orDefault(o.MaxFeedsPerPeer, DefaultMaxFeedsPerPeer), preAuth: orDefault(o.PreAuthTimeout, DefaultPreAuthTimeout),
		readTimeout: orDefault(o.ReadTimeout, DefaultTimeout), writeTime: orDefault(o.WriteTimeout, DefaultTimeout),
		idle: orDefault(o.IdleTimeout, DefaultIdleTimeout), dial: o.Dial, tls: o.TLS, clock: o.Clock, relay: o.Relay}
	if l.dial == nil {
		l.dial = (&net.Dialer{Control: l.guard}).DialContext
	}
	if l.clock == nil {
		l.clock = clock.Real{}
	}
	return l
}

func orDefault[T int | time.Duration](v, def T) T {
	if v <= 0 {
		return def
	}
	return v
}

// Counters are the Link's counters by name, for the stats line.
func (l *Link) Counters() map[string]uint64 {
	n := &l.n
	return map[string]uint64{"refused": n.refused.Load(), "handshake_failed": n.handshakeFailed.Load(), "unknown_peer": n.unknownPeer.Load(),
		"peer_feed_cap": n.peerFeedCap.Load(), "stranger_cap": n.strangerCap.Load(), "bad_request": n.badRequest.Load(), "feeds_served": n.feedsServed.Load(), "dials": n.dials.Load(),
		"dial_failed": n.dialFailed.Load(), "import_refused": n.importRefused.Load(), "flooded": n.flooded.Load(), "accepted": n.accepted.Load(),
		"accept_refused": n.acceptRefused.Load(), "version_refused": n.versionRefused.Load(), "resyncs": n.resyncs.Load(),
		"relay_served": n.relayServed.Load(), "relay_refused": n.relayRefused.Load(), "relay_dials": n.relayDials.Load(), "relay_dial_failed": n.relayDialFailed.Load()}
}

// ServeHTTP is the responder (POST wire.LinkPath): it checks the upgrade
// headers and the connection cap, upgrades, completes the Noise
// handshake under wire.LinkPrologue (a control handshake cannot), checks
// the dialer's key at once (any key completes the handshake: a dialer no
// link or tombstone pins gets the connection closed with nothing sent,
// unless an invite is unexpired, and then holds a slot of MaxStrangers
// instead of MaxConns; one already holding MaxFeedsPerPeer feeds, or
// over MaxStrangers, is closed too), reads its one request and answers it:
// wire.RouteLinkRelay (a pinned dialer only, with Options.Relay set) is
// its link's relay connection (serveRelay);
// wire.RouteLinkFeed (a pinned dialer only) is the feed of its link until
// either side closes; wire.RouteLinkAccept (only while an invite is
// unexpired;
// a dialer no link pins has PreAuthTimeout to send it) is one answer
// (core.AcceptLinkInvite). Anything else is closed too.
func (l *Link) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), wire.LinkUpgradeProtocol) || !hasToken(r.Header.Values("Connection"), "upgrade") {
		l.n.refused.Add(1)
		w.Header().Set("Upgrade", wire.LinkUpgradeProtocol)
		http.Error(w, "this endpoint needs Upgrade: "+wire.LinkUpgradeProtocol, http.StatusUpgradeRequired)
		return
	}
	msg1, err := base64.StdEncoding.DecodeString(r.Header.Get(wire.HandshakeHeader))
	if err != nil || len(msg1) != msg1Len {
		l.n.refused.Add(1)
		http.Error(w, "missing or malformed "+wire.HandshakeHeader+" header", http.StatusBadRequest)
		return
	}
	var once sync.Once
	release := func() { once.Do(func() { <-l.slots }) }
	select {
	case l.slots <- struct{}{}:
		defer release()
	default:
		l.n.refused.Add(1)
		http.Error(w, "too many link connections, try again later", http.StatusServiceUnavailable)
		return
	}
	conn, err := hijack(w)
	if err != nil {
		l.fault(&l.badUpgradeFails, "link from %s: %v", r.RemoteAddr, err)
		return
	}
	if !l.track(conn) {
		conn.Close() // drop: Close is shutting the Link down; the dialer sees the close
		return
	}
	defer l.untrack(conn)
	l.respond(r.Context(), conn, msg1, r.RemoteAddr, release)
}

// respond runs the upgraded side of ServeHTTP on conn; release gives
// back its slot of MaxConns (once a stranger holds one of MaxStrangers).
func (l *Link) respond(ctx context.Context, conn net.Conn, msg1 []byte, remote string, release func()) {
	// Until the key is checked, the slot is held PreAuthTimeout at most.
	if err := conn.SetWriteDeadline(time.Now().Add(l.preAuth)); err != nil {
		l.fault(&l.badUpgradeFails, "link from %s: setting the write deadline: %v", remote, err)
		return
	}
	if _, err := io.WriteString(conn, upgradeReply); err != nil {
		l.fault(&l.badUpgradeFails, "link from %s: writing the 101: %v", remote, err)
		return
	}
	nc, err := noise.Respond(ctx, conn, msg1, noise.ServerOptions{Key: l.key, Prologue: []byte(wire.LinkPrologue)})
	if err != nil {
		l.n.handshakeFailed.Add(1)
		l.fault(&l.handshakeFails, "link from %s: %v", remote, err)
		return
	}
	peer := tskey.FromMachine(nc.Peer())
	caller, err := l.core.Caller(ctx, peer)
	switch {
	case err != nil:
		l.fault(&l.requestFails, "link from %s (%s): checking the link keys: %v", remote, peer, err)
		return
	case !caller.Known && !caller.Invites:
		l.n.unknownPeer.Add(1)
		l.fault(&l.refusedFails, "link from %s: refused %s: no link has its key", remote, peer)
		return
	}
	if !caller.Known {
		// A stranger: an accepter, or anyone while an invite is open.
		select {
		case l.strangers <- struct{}{}:
			defer func() { <-l.strangers }()
			release()
		default:
			l.n.strangerCap.Add(1)
			l.fault(&l.refusedFails, "link from %s: refused %s: no link has its key, and %d such connections are open", remote, peer, cap(l.strangers))
			return
		}
	}
	if !l.claim(peer) {
		l.n.peerFeedCap.Add(1)
		l.fault(&l.refusedFails, "link from %s: refused %s: %d feeds open already", remote, peer, l.perPeer)
		return
	}
	defer l.release(peer)
	// A dialer no link pins may only accept an invite: it gets the short
	// deadline for its request.
	if err := conn.SetReadDeadline(time.Now().Add(map[bool]time.Duration{true: l.readTimeout, false: l.preAuth}[caller.Known])); err != nil {
		l.fault(&l.requestFails, "link from %s (%s): setting the read deadline: %v", remote, peer, err)
		return
	}
	req, err := wire.ReadLinkRequest(nc)
	switch {
	case err != nil:
		l.n.badRequest.Add(1)
		l.fault(&l.requestFails, "link from %s (%s): reading the request: %v", remote, peer, err)
		return
	case req.V == wire.Version && req.Route == wire.RouteLinkAccept && caller.Invites:
		l.accept(ctx, conn, nc, peer, remote, req)
		return
	case req.V == wire.Version && req.Route == wire.RouteLinkRelay && caller.Known && l.relay != nil:
		l.serveRelay(ctx, conn, nc, peer, remote, req)
		return
	case req.V != wire.Version || req.Route != wire.RouteLinkFeed || !caller.Known:
		l.n.badRequest.Add(1)
		l.fault(&l.requestFails, "link from %s (%s): refused version %d route %q", remote, peer, req.V, req.Route)
		return
	}
	feed, err := wire.ParseLinkBody[wire.LinkFeedRequest](req.Body)
	if err != nil {
		l.n.badRequest.Add(1)
		l.fault(&l.requestFails, "link from %s (%s): feed request: %v", remote, peer, err)
		return
	}
	sink := &feedSink{nc: nc, conn: conn, timeout: l.writeTime}
	if !feed.Speaks(wire.LinkVersion) {
		// A version 1 dialer rejects this frame as "version 2, want 1".
		l.n.versionRefused.Add(1)
		l.fault(&l.requestFails, "link from %s (%s): refused feed versions %v (this server speaks %d)", remote, peer, feed.Versions, wire.LinkVersion)
		if err := sink.Send(wire.LinkMsg{V: wire.LinkVersion, Refused: "unsupported link version"}); err != nil {
			l.fault(&l.requestFails, "link from %s (%s): refusing the feed: %v", remote, peer, err)
		}
		return
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		l.fault(&l.requestFails, "link from %s (%s): clearing the read deadline: %v", remote, peer, err)
		return
	}
	// The dialer sends nothing more: any read result (its close, or data
	// it should not send) ends the feed.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		var b [1]byte
		nc.Read(b[:]) // drop: whatever it returns, the feed ends
		cancel()
	}()
	// The feed is authorized once its first snapshot starts (a pending
	// link, a removed incarnation or a refusal sends none): only then is
	// it served, and once that snapshot is out the peer is known to be up.
	sink.began = func() { l.n.feedsServed.Add(1) }
	sink.ended = func() { l.wake(peer) }
	err = l.core.ServeLinkFeed(ctx, peer, feed.Incarnation, sink)
	// ErrNotAuthorized here: the link is pending, or went between the
	// check and the feed.
	if err != nil && ctx.Err() == nil {
		l.fault(&l.feedFails, "link from %s (%s): feed: %v", remote, peer, err)
	}
}

// feedSink is a served feed's connection (core.LinkSink): every frame
// gets the write timeout; began and ended (nil = none) run once, before
// the first snapshot's Begin is written and after its End is.
type feedSink struct {
	nc           *noise.Conn
	conn         net.Conn
	timeout      time.Duration
	began, ended func()
}

func (k *feedSink) Send(m wire.LinkMsg) error {
	if m.Begin != nil && k.began != nil {
		k.began()
		k.began = nil
	}
	if err := k.conn.SetWriteDeadline(time.Now().Add(k.timeout)); err != nil {
		return err
	}
	err := wire.WriteLinkMsg(k.nc, m)
	if err == nil && m.End && k.ended != nil {
		k.ended()
		k.ended = nil
	}
	return err
}

func (k *feedSink) Close() { k.conn.Close() } // drop: closing is the point

// accept answers an accept request from peer (core.AcceptLinkInvite):
// the core's answer, its refusal text, or "internal error" when the store
// failed. The answer (at most wire.MaxLinkRequestSize bytes) gets
// PreAuthTimeout to be written, not the write timeout, so a dialer that
// stops reading lets go of its slot as soon.
func (l *Link) accept(ctx context.Context, conn net.Conn, nc *noise.Conn, peer keys.MachinePublic, remote string, req wire.Request) {
	var resp wire.LinkAcceptResponse
	ar, err := wire.ParseLinkBody[wire.LinkAcceptRequest](req.Body)
	why := core.InviteRefused
	if err == nil {
		resp, why, err = l.core.AcceptLinkInvite(ctx, peer, ar)
	}
	switch {
	case err != nil:
		l.fault(&l.requestFails, "link from %s (%s): accept: %v", remote, peer, err)
		why = map[bool]string{true: core.InviteRefused, false: "internal error"}[errors.Is(err, wire.ErrMalformed)]
		l.n.acceptRefused.Add(1)
	case why != "":
		l.n.acceptRefused.Add(1)
		l.fault(&l.refusedFails, "link from %s (%s): accept refused: %s", remote, peer, why)
	default:
		l.n.accepted.Add(1)
	}
	if err := conn.SetWriteDeadline(time.Now().Add(l.preAuth)); err != nil {
		l.fault(&l.requestFails, "link from %s (%s): setting the write deadline: %v", remote, peer, err)
		return
	}
	if err := wire.WriteLinkResponse(nc, wire.RouteLinkAccept, resp, why); err != nil {
		l.fault(&l.requestFails, "link from %s (%s): answering the accept: %v", remote, peer, err)
	}
}

// wake cuts the redial wait of peer's dialers short, the feed's and the
// relay's, if they run.
func (l *Link) wake(peer keys.MachinePublic) {
	l.signal(l.wakes, peer)
	l.wakeRelay(peer)
}

// wakeRelay cuts the redial wait of peer's relay dialer short, if one
// runs: the peer is up (it was served an authorized feed or relay here,
// or this server imported its snapshot).
func (l *Link) wakeRelay(peer keys.MachinePublic) { l.signal(l.relayWakes, peer) }

func (l *Link) signal(wakes map[keys.MachinePublic]chan struct{}, peer keys.MachinePublic) {
	l.mu.Lock()
	defer l.mu.Unlock()
	select {
	case wakes[peer] <- struct{}{}:
	default: // no dialer, or a wake-up is pending already
	}
}

// wakeup registers and returns the wake-up of the dialer of peer in
// wakes (l.wakes or l.relayWakes); done removes it.
func (l *Link) wakeup(wakes map[keys.MachinePublic]chan struct{}, peer keys.MachinePublic) (wake <-chan struct{}, done func()) {
	c := make(chan struct{}, 1)
	l.mu.Lock()
	wakes[peer] = c
	l.mu.Unlock()
	return c, func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if wakes[peer] == c {
			delete(wakes, peer)
		}
	}
}

// claim counts one more feed for peer; false when it holds
// MaxFeedsPerPeer already.
func (l *Link) claim(peer keys.MachinePublic) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.feeds[peer] >= l.perPeer {
		return false
	}
	l.feeds[peer]++
	return true
}

func (l *Link) release(peer keys.MachinePublic) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.feeds[peer]--; l.feeds[peer] == 0 {
		delete(l.feeds, peer)
	}
}

// fault logs a line a peer or the network caused through fails.
func (l *Link) fault(fails *lf.Failures, format string, args ...any) {
	if n, log := fails.Fail(); log {
		l.logf("linkapi: "+format+fmt.Sprintf(" (failure %d)", n), args...)
	}
}

// hasToken reports whether a comma-separated header has token (any case).
func hasToken(values []string, token string) bool {
	for _, v := range values {
		for t := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

// hijack takes the connection over from net/http, reading through the
// bytes it had already buffered.
func hijack(w http.ResponseWriter) (net.Conn, error) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "this connection cannot be upgraded (HTTP/1.1 is needed)", http.StatusInternalServerError)
		return nil, errors.New("the ResponseWriter cannot hijack its connection")
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return nil, fmt.Errorf("hijack: %w", err)
	}
	return httpx.BufferedConn{Conn: conn, R: brw.Reader}, nil
}

// track records a responder connection so Close can close it; false once
// Close ran.
func (l *Link) track(c net.Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false
	}
	l.conns[c] = struct{}{}
	l.active.Add(1)
	return true
}

func (l *Link) untrack(c net.Conn) {
	l.mu.Lock()
	delete(l.conns, c)
	l.mu.Unlock()
	c.Close() // drop: the feed is over; nothing is left to send
	l.active.Done()
}

// Close closes every responder connection and waits for their handlers;
// later upgrades are refused. Run stops with its ctx.
func (l *Link) Close() error {
	l.mu.Lock()
	l.closed = true
	for c := range l.conns {
		c.Close() // drop: closing is the point; its handler finishes on the error
	}
	l.mu.Unlock()
	l.active.Wait()
	return nil
}

// dialer is one link's running dialer.
type dialer struct {
	link   core.Link
	cancel context.CancelFunc
	done   chan struct{}
}

// Run keeps a dialer going for every active link (looked up every
// core.LinkPollInterval) until ctx is done: a new or confirmed link gets
// one, a removed link's stops, and a link whose peer key, URL or
// incarnation changed is redialed. A pending link is not dialed. It
// returns once every dialer has stopped.
func (l *Link) Run(ctx context.Context) {
	running := map[string]*dialer{}
	defer func() {
		for _, d := range running {
			d.cancel()
			<-d.done
		}
	}()
	t := l.clock.NewTimer(0)
	defer t.Stop()
	var fails lf.Failures
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C():
		}
		t.Reset(core.LinkPollInterval)
		links, err := l.core.Links(ctx)
		if err != nil {
			if n, log := fails.Fail(); log && ctx.Err() == nil {
				l.logf("linkapi: listing the links: %v (failure %d)", err, n)
			}
			continue
		}
		if n := fails.Recover(); n > 0 {
			l.logf("linkapi: listing the links: recovered after %d failures", n)
		}
		want := map[string]core.Link{}
		for _, lk := range links {
			if !lk.Pending {
				want[lk.Name] = lk
			}
		}
		for name, d := range running {
			if lk, ok := want[name]; !ok || lk.PeerKey != d.link.PeerKey || lk.URL != d.link.URL || lk.Incarnation != d.link.Incarnation {
				d.cancel()
				<-d.done
				delete(running, name)
			}
		}
		for name, lk := range want {
			if running[name] == nil {
				dctx, cancel := context.WithCancel(ctx)
				d := &dialer{link: lk, cancel: cancel, done: make(chan struct{})}
				running[name] = d
				go func() {
					defer close(d.done)
					if l.relay != nil {
						relayed := make(chan struct{})
						go func() {
							defer close(relayed)
							l.keepRelay(dctx, lk)
						}()
						defer func() { <-relayed }()
					}
					l.keep(dctx, lk)
				}()
			}
		}
	}
}

var (
	// errUnlinked: the peer removed the link.
	errUnlinked = errors.New("the peer removed the link")
	// errFlood: the peer sent frames faster than the token buckets allow
	// (frameBurst and frameRate; snapBurst and one snapshot per
	// core.LinkPollInterval).
	errFlood = fmt.Errorf("the peer sent frames faster than %d at once and %d per second, bytes faster than %d KiB at once and %.0f KiB per second, or snapshots faster than %d at once and one per %v",
		frameBurst, frameRate, byteBurst>>10, byteRate/1024, snapBurst, core.LinkPollInterval)
	// errRefused: the peer refused the feed (wire.LinkMsg.Refused).
	errRefused = errors.New("the peer refused the feed")
)

// keep pulls link lk's feed until ctx is done, redialing with backoff
// (cut short when the peer's feed here is authorized and served: it is
// up; but never to less than minRedial after the last dial began, so a
// peer opening feeds here cannot make this server redial it faster than
// that, and never after a feed the peer ended). Only a feed
// that imported a snapshot and stayed up healthyFeed, and that ended
// neither by an unlink, a refused import or feed, a flood nor a message
// out of step (core.ErrLinkResync), resets the backoff
// and the failure throttle: a peer that connects and closes at once is
// redialed ever more slowly, its lines throttled. When a feed ends, what
// the link imported is dropped at once after an unlink (core.Unlinked);
// otherwise it is kept for the stale TTL (core.LinkFeedEnded).
func (l *Link) keep(ctx context.Context, lk core.Link) {
	b := backoff.Backoff{Base: minRedial, Max: maxRedial}
	var fails lf.Failures
	wake, done := l.wakeup(l.wakes, lk.PeerKey)
	defer done()
	for {
		start := l.clock.Now()
		imported, err := l.feed(ctx, lk)
		if errors.Is(err, errUnlinked) {
			// Recorded even while stopping: the peer's word is final.
			if err := l.core.Unlinked(context.WithoutCancel(ctx), lk); err != nil {
				l.logf("linkapi: link %s: %v", lk.Name, err)
			}
		} else {
			l.core.LinkFeedEnded(lk)
		}
		if ctx.Err() != nil {
			return
		}
		peerEnded := errors.Is(err, errUnlinked) || errors.Is(err, core.ErrImportRefused) || errors.Is(err, errFlood) ||
			errors.Is(err, core.ErrLinkResync) || errors.Is(err, errRefused) || errors.Is(err, wire.ErrMalformed) || errors.Is(err, wire.ErrTooLarge)
		if imported && !peerEnded && l.clock.Now().Sub(start) >= healthyFeed {
			b.Reset()
			fails.Recover()
		}
		if n, log := fails.Fail(); log {
			l.logf("linkapi: link %s: %v; redialing (failure %d)", lk.Name, err, n)
		}
		// After a feed the peer ended, its feeds here wake nothing (it could
		// otherwise pull one every second to be redialed every second), and
		// a wake-up that came meanwhile is dropped.
		w := wake
		if peerEnded {
			w = nil
		}
		t := l.clock.NewTimer(b.Next())
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-w:
			t.Stop()
			if !l.sleep(ctx, minRedial-l.clock.Now().Sub(start)) {
				return
			}
		case <-t.C():
		}
		if peerEnded {
			select {
			case <-wake:
			default:
			}
		}
	}
}

// sleep waits d (nothing when d <= 0) on the Link's clock; false when
// ctx ended first.
func (l *Link) sleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return true
	}
	t := l.clock.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C():
		return true
	}
}

// feed dials link lk once, asks for the feed of lk's incarnation (in
// wire.LinkVersion), and hands what its peer sends to a core importer
// (core.OpenLinkFeed) until the feed fails or ctx is done (keepalives
// record the contact, at most once per core.LinkPersistInterval in the
// store); imported reports whether a snapshot was imported.
// Frames pass the token buckets (frameBurst and frameRate, byteBurst and
// byteRate, both charged from a frame's length before its body is read;
// snapBurst and one per core.LinkPollInterval for snapshots): a peer
// sending faster ends the feed (errFlood). A message out of step ends it
// too (core.ErrLinkResync): the redial gets a fresh snapshot.
func (l *Link) feed(ctx context.Context, lk core.Link) (imported bool, err error) {
	l.n.dials.Add(1)
	conn, br, finish, err := l.upgrade(ctx, lk)
	if err != nil {
		l.n.dialFailed.Add(1)
		return false, err
	}
	defer conn.Close() // drop: the feed is over
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	// msg2 may already sit in br, and the upgrade's deadline still bounds
	// it. ctx is handled above, so finish never touches the deadline.
	nc, err := finish(context.Background(), httpx.BufferedConn{Conn: conn, R: br})
	if err != nil {
		l.n.dialFailed.Add(1)
		return false, fmt.Errorf("handshake with %s failed (is %s its server key?): %w", lk.URL, lk.PeerKey, err)
	}
	if err := conn.SetWriteDeadline(time.Now().Add(l.writeTime)); err != nil {
		return false, err
	}
	req := wire.LinkFeedRequest{Incarnation: lk.Incarnation, Versions: []int{wire.LinkVersion}}
	if err := wire.WriteLinkRequest(nc, wire.RouteLinkFeed, req); err != nil {
		return false, fmt.Errorf("sending the request: %w", err)
	}
	imp := l.core.OpenLinkFeed(ctx, lk)
	defer imp.Close()
	got := false // a frame arrived
	now := l.clock.Now()
	frames := tokens{n: frameBurst, burst: frameBurst, rate: frameRate, at: now}
	sizes := tokens{n: byteBurst, burst: byteBurst, rate: byteRate, at: now}
	snaps := tokens{n: snapBurst, burst: snapBurst, rate: 1 / core.LinkPollInterval.Seconds(), at: now}
	admit := func(n int) error {
		now := l.clock.Now()
		if !frames.take(now, 1) || !sizes.take(now, float64(n)) {
			return errFlood
		}
		return nil
	}
	for {
		if err := conn.SetReadDeadline(time.Now().Add(l.idle)); err != nil {
			return got, err
		}
		m, err := wire.ReadLinkMsgAdmit(nc, admit)
		switch {
		case errors.Is(err, errFlood) || err == nil && m.Begin != nil && !snaps.take(l.clock.Now(), 1):
			l.n.flooded.Add(1)
			l.fault(&l.floodFails, "link %s: %v; closing", lk.Name, errFlood)
			return imported, errFlood
		// The responder closes a dialer it does not pin right after the
		// handshake, maybe before reading the request: a reset, not EOF.
		case err != nil && !got && (errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET)):
			return false, fmt.Errorf("%s closed the link before sending anything (does it have a link with this server's key?)", lk.URL)
		case err != nil:
			return imported, fmt.Errorf("reading the feed: %w", err)
		case m.Unlink: // keep logs it, and drops the imports
			imp.Discard()
			return imported, errUnlinked
		case m.Refused != "":
			return imported, fmt.Errorf("%w: %s", errRefused, wire.PeerText(m.Refused))
		}
		got = true
		rep, err := imp.Apply(m)
		switch {
		case errors.Is(err, core.ErrLinkResync):
			l.n.resyncs.Add(1)
			return imported, err
		case err != nil:
			l.n.importRefused.Add(1)
			return imported, err
		case m.KeepAlive:
			if err := imp.Contact(); errors.Is(err, core.ErrLinkContact) {
				l.fault(&l.contactFails, "link %s: %v; closing the feed", lk.Name, err)
				return imported, err
			} else if err != nil {
				l.fault(&l.contactFails, "link %s: %v", lk.Name, err)
			}
		case rep == nil: // part of a snapshot, or a delta
		case !imported:
			l.logf("linkapi: link %s: connected to %s: %s", lk.Name, lk.URL, rep)
			imported = true
			l.wakeRelay(lk.PeerKey) // the peer is up and serves this link
		case len(rep.Dropped) > 0:
			l.fault(&l.dropFails, "link %s: %s", lk.Name, rep)
		}
	}
}

// ErrAcceptRefused: the inviter refused an accept; the error text has
// its reason.
var ErrAcceptRefused = errors.New("the inviter refused")

// Accept is the accepter's side of an invite (wire.RouteLinkAccept): it
// dials the URL in inv (through the dial guard, as every dial), completes
// the link handshake straight to the key in inv (never GET /key: a wrong
// key in the code fails here, before anything is sent), sends req and
// returns the inviter's answer, or its refusal (ErrAcceptRefused). The
// whole exchange is bounded by ReadTimeout. It does not use the core.
func (l *Link) Accept(ctx context.Context, inv wire.LinkInvite, req wire.LinkAcceptRequest) (wire.LinkAcceptResponse, error) {
	lk := core.Link{PeerKey: inv.ServerKey, URL: inv.URL}
	conn, br, finish, err := l.upgrade(ctx, lk)
	if err != nil {
		return wire.LinkAcceptResponse{}, err
	}
	defer conn.Close() // drop: the exchange is over
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	nc, err := finish(context.Background(), httpx.BufferedConn{Conn: conn, R: br})
	if err != nil {
		return wire.LinkAcceptResponse{}, fmt.Errorf("handshake with %s failed: the server there does not hold the code's key %s: %w", inv.URL, inv.ServerKey, err)
	}
	if err := wire.WriteLinkRequest(nc, wire.RouteLinkAccept, req); err != nil {
		return wire.LinkAcceptResponse{}, fmt.Errorf("sending the accept: %w", err)
	}
	resp, err := wire.ReadLinkResponse(nc)
	switch {
	case err != nil:
		return wire.LinkAcceptResponse{}, fmt.Errorf("reading the answer from %s: %w", inv.URL, err)
	case resp.Error != "":
		return wire.LinkAcceptResponse{}, fmt.Errorf("%w: %s", ErrAcceptRefused, wire.PeerText(resp.Error))
	}
	ans, err := wire.ParseLinkBody[wire.LinkAcceptResponse](resp.Body)
	if err != nil {
		return wire.LinkAcceptResponse{}, fmt.Errorf("the answer from %s: %w", inv.URL, err)
	}
	return ans, nil
}

// guard is the default dialer's Control: it refuses (unless
// AllowPrivate) to connect to an address core.LinkAddrRefused refuses.
// It sees the address actually connected to, after resolving, at every
// dial, so neither a host name nor DNS rebinding gets around it.
func (l *Link) guard(network, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("refusing to dial %s: not an address", address)
	}
	if !l.allowPrivate && core.LinkAddrRefused(ap.Addr()) {
		return fmt.Errorf("refusing to dial %s: not a public address (serve --link-allow-private allows it)", ap.Addr())
	}
	return nil
}

// tokens is a token bucket of burst tokens, refilled rate per second.
type tokens struct {
	n, burst, rate float64
	at             time.Time
}

// take takes k tokens at now; false when there are fewer.
func (t *tokens) take(now time.Time, k float64) bool {
	t.n = min(t.burst, t.n+now.Sub(t.at).Seconds()*t.rate)
	t.at = now
	if t.n < k {
		return false
	}
	t.n -= k
	return true
}

// upgrade dials lk's URL (TLS for https), sends the upgrade with the
// Noise msg1 and reads the 101, all within ReadTimeout. It returns the
// connection (that deadline still set, for msg2), the reader holding
// what came after the answer, and the handshake's finish.
func (l *Link) upgrade(ctx context.Context, lk core.Link) (net.Conn, *bufio.Reader, func(context.Context, net.Conn) (*noise.Conn, error), error) {
	u, err := url.Parse(lk.URL)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("URL %q: %w", lk.URL, err)
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	msg1, finish, err := noise.Initiate(noise.ClientOptions{Machine: l.key, Server: tskey.ToMachine(lk.PeerKey), Prologue: []byte(wire.LinkPrologue)})
	if err != nil {
		return nil, nil, nil, err
	}
	dctx, cancel := context.WithTimeout(ctx, l.readTimeout) // a blackholed peer fails in ReadTimeout, not the OS SYN timeout
	conn, err := l.dial(dctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	cancel()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("dial %s: %w", u.Host, err)
	}
	if err := conn.SetDeadline(time.Now().Add(l.readTimeout)); err != nil {
		conn.Close() // drop: the deadline's failure is the error returned
		return nil, nil, nil, err
	}
	if u.Scheme == "https" {
		cfg := &tls.Config{}
		if l.tls != nil {
			cfg = l.tls.Clone()
		}
		cfg.ServerName = u.Hostname()
		tc := tls.Client(conn, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			conn.Close() // drop: the handshake's failure is the error returned
			return nil, nil, nil, fmt.Errorf("TLS with %s: %w", u.Host, err)
		}
		conn = tc
	}
	req := &http.Request{Method: http.MethodPost, URL: &url.URL{Path: wire.LinkPath}, Host: u.Host, ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{"Upgrade": {wire.LinkUpgradeProtocol}, "Connection": {"Upgrade"},
			wire.HandshakeHeader: {base64.StdEncoding.EncodeToString(msg1)}}}
	lr := &io.LimitedReader{R: conn, N: maxUpgradeAnswer}
	br := bufio.NewReader(lr)
	var resp *http.Response
	if err = req.Write(conn); err == nil {
		resp, err = http.ReadResponse(br, req)
	}
	switch {
	case err != nil:
		err = fmt.Errorf("upgrading at %s: %w", u.Host, err)
	case resp.StatusCode != http.StatusSwitchingProtocols:
		err = httpx.CheckStatus(resp, http.StatusSwitchingProtocols)
	case !strings.EqualFold(resp.Header.Get("Upgrade"), wire.LinkUpgradeProtocol):
		err = fmt.Errorf("%s upgraded to %q, want %q", u.Host, resp.Header.Get("Upgrade"), wire.LinkUpgradeProtocol)
	}
	if err != nil {
		conn.Close() // drop: the upgrade's failure is the error returned
		return nil, nil, nil, err
	}
	lr.N = math.MaxInt64 // the answer is read; frames bound themselves
	return conn, br, finish, nil
}
