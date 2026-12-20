package connmgr

import (
	"crypto/rand"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"go4.org/mem"
	"tailscale.com/disco"
	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/pathsel"
)

// discoHeaderLen is the clear prefix of a disco datagram: magic, then the
// sender's disco public key; the NaCl box (nonce first) follows.
const discoHeaderLen = len(disco.Magic) + key.DiscoPublicRawLen

// discoPeer is a peer with a disco key, and the shared key its messages
// are sealed with (computed once per key, in feed).
type discoPeer struct {
	ep     *peerEndpoint
	key    key.DiscoPublic
	shared key.DiscoShared
}

func newTxID() pathsel.TxID {
	var tx pathsel.TxID
	rand.Read(tx[:]) // never fails (crypto/rand)
	return tx
}

// wake asks the probe loop of s for a round now (coalesced).
func (s *sockets) wake() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// probeLoop runs a probe round at once and then whenever the next STUN or
// path-selection event is due (or when woken), until s closes: STUN, expiry
// of stale learned sources, pings and CallMeMaybes, and a log line for every
// path change. While SetSleeping(true) is active, it stops its timer and
// waits for wake or close. It takes no lock of the Conn, so Close may wait
// for it while holding c.mu.
func (c *Conn) probeLoop(s *sockets) {
	defer close(s.loopDone)
	var timer *time.Timer
	stopTimer := func() {
		if timer != nil {
			timer.Stop()
		}
	}
	defer stopTimer()
	for {
		if c.sleeping.Load() {
			stopTimer()
			select {
			case <-s.done:
				return
			case <-s.kick:
			}
			continue
		}
		c.stunRound(s)
		if s.sel.Expire() {
			c.rebuild(false)
		}
		c.sendPings(s)
		c.logPaths(s)
		var timerCh <-chan time.Time
		if due, ok := c.nextProbeDue(s); ok {
			d := max(due.Sub(c.clock.Now()), 0)
			if timer == nil {
				timer = time.NewTimer(d)
			} else {
				timer.Stop()
				timer.Reset(d)
			}
			timerCh = timer.C
		} else {
			stopTimer()
		}
		select {
		case <-s.done:
			return
		case <-timerCh:
		case <-s.kick:
		}
	}
}

// nextProbeDue returns the earliest time the probe loop next has STUN or
// path-selection work due, or (zero, false) when nothing is scheduled.
// While a home DERP client exists but is still connecting and at least one
// peer is awake, it rechecks in 1 s so DERP pings and path logs start once
// connected without racing peer netmap delivery.
func (c *Conn) nextProbeDue(s *sockets) (time.Time, bool) {
	l := c.derp.Load()
	connected := l != nil && l.cl.Connected()
	due, ok := s.sel.NextDue(connected)
	if l != nil && !connected {
		if _, want := s.sel.NextDue(true); want {
			t := c.clock.Now().Add(time.Second)
			if !ok || t.Before(due) {
				due, ok = t, true
			}
		}
	}
	if sd, sok := c.stunNextDue(s); sok && (!ok || sd.Before(due)) {
		due, ok = sd, true
	}
	return due, ok
}

// sendPings sends the pings path selection says are due: over UDP, and
// through the relay while it is connected; then, through the relay, a
// CallMeMaybe with this node's endpoints to each peer pinged without a
// direct path, so it pings them back at once and both NATs open.
func (c *Conn) sendPings(s *sockets) {
	l := c.derp.Load()
	t := c.tab.Load()
	for _, p := range s.sel.Pings(l != nil && l.cl.Connected()) {
		if dp := t.disco[p.Peer]; dp != nil {
			c.sendDiscoMsg(s, dp, &disco.Ping{TxID: p.TxID, NodeKey: *c.nodePub.Load()}, p.To)
		}
	}
	ks := s.sel.CallMeMaybes()
	if len(ks) == 0 {
		return
	}
	eps := c.callMeMaybeEntries(s)
	if len(eps) == 0 {
		return // nothing to offer yet
	}
	for _, k := range ks {
		if dp := t.disco[k]; dp != nil {
			c.sendDiscoMsg(s, dp, &disco.CallMeMaybe{MyNumber: eps}, netip.AddrPort{})
		}
	}
}

// callMeMaybeEntries are this node's endpoints a peer accepts in a
// CallMeMaybe (usableCandidate), STUN-mapped first, at most
// pathsel.MaxCallMeMaybe.
func (c *Conn) callMeMaybeEntries(s *sockets) []netip.AddrPort {
	eps, err := c.endpoints(s)
	if err != nil {
		c.logChanged(&c.cmmEpFail, fmt.Errorf("CallMeMaybe: %w", err))
		return nil
	}
	c.logRecovered(&c.cmmEpFail, "CallMeMaybe: local endpoints")
	cf := c.conf.Load()
	eps = slices.DeleteFunc(eps, func(ap netip.AddrPort) bool { return !cf.usableCandidate(ap) })
	return eps[:min(len(eps), pathsel.MaxCallMeMaybe)]
}

// usableCandidate reports whether ap may be a CallMeMaybe entry
// (usableEndpoint, loopback refused).
func (cf *conf) usableCandidate(ap netip.AddrPort) bool { return cf.usableEndpoint(ap, false) }

// usableEndpoint reports whether ap may be an endpoint of this node or a
// candidate of a peer: a valid address and port that is not unspecified,
// multicast, link-local, inside the overlay or, unless allowLoopback,
// loopback (pinging those would reach this host, a whole group, or the
// tunnel). Callers unmap a 4-in-6 address first where they need to. Only
// the interface walk allows loopback, as its last resort; a STUN answer
// and a CallMeMaybe entry never do.
func (cf *conf) usableEndpoint(ap netip.AddrPort, allowLoopback bool) bool {
	ip := ap.Addr()
	return ap.IsValid() && ap.Port() != 0 && !ip.IsUnspecified() && (allowLoopback || !ip.IsLoopback()) &&
		!ip.IsMulticast() && !ip.IsLinkLocalUnicast() && !cf.inOverlay(ip)
}

// logPaths logs each disco peer's path when it changed since the last
// round (probe loop only). It asks path selection as discoStatus does
// (regionFor), so a peer the relay reported gone logs none as Status
// shows it; unlike Status it logs none, not the unverified first
// candidate, while there is no relay at all.
func (c *Conn) logPaths(s *sockets) {
	l, t := c.derp.Load(), c.tab.Load()
	for k, dp := range t.disco {
		var txt string
		switch p := s.sel.Path(k, l.regionFor(dp.ep)); p.Kind {
		case pathsel.Direct:
			txt = fmt.Sprintf("direct(%v)", p.Addr)
		case pathsel.DERP:
			txt = fmt.Sprintf("derp(%d)", p.Region)
		default:
			txt = "none"
		}
		if s.logged[k] != txt {
			s.logged[k] = txt
			c.opts.Logf("connmgr: peer %s path %s", dp.ep.ts.ShortString(), txt)
		}
	}
	maps.DeleteFunc(s.logged, func(k keys.NodePublic, _ string) bool { return t.disco[k] == nil })
}

// sendDiscoMsg seals m for dp and sends it over UDP to to, or through the
// relay when to is invalid. Losses are not returned, since disco retries:
// a UDP send error is logged (throttled), and a message the relay's full
// queue did not take is counted (DiscoSendDrops).
func (c *Conn) sendDiscoMsg(s *sockets, dp *discoPeer, m disco.Message, to netip.AddrPort) {
	pkt := make([]byte, 0, discoHeaderLen+128)
	pkt = append(pkt, disco.Magic...)
	pkt = c.discoPub.AppendTo(pkt)
	pkt = append(pkt, dp.shared.Seal(m.AppendMarshal(nil))...)
	if to.IsValid() {
		if err := c.sendUDP(s, [][]byte{pkt}, to); err != nil {
			c.logDropped(&c.discoSendFails, err, to, "disco "+discoName(m)+" to peer "+dp.ep.ts.ShortString())
		}
	} else if l := c.derp.Load(); l != nil && !l.cl.SendIfRoom(dp.ep.ts, pkt) { // never pushes a WireGuard packet out of the queue
		c.discoSendDrops.Add(1)
	}
}

// discoName names m's type for a log line: Ping, Pong or CallMeMaybe.
func discoName(m disco.Message) string { return strings.TrimPrefix(fmt.Sprintf("%T", m), "*disco.") }

// handleDisco handles a disco datagram b of s (disco.LooksLikeDiscoWrapper
// holds, so the header and nonce are there), from src over UDP or, when
// relayed is non-nil, through the relay from that known peer. The
// sender's disco key must be a peer's (and the relaying peer's), the box
// must open, and a ping must name the peer's node key. A ping that path
// selection accepts is answered on the path it came by; a ping that
// admitted a new source, a pong that verified one, or an accepted
// CallMeMaybe rebuilds the table. It never delivers anything to
// WireGuard.
func (c *Conn) handleDisco(s *sockets, b []byte, src netip.AddrPort, relayed *peerEndpoint) {
	t := c.tab.Load()
	dp := t.byDisco[key.DiscoPublicFromRaw32(mem.B(b[len(disco.Magic):discoHeaderLen]))]
	if dp == nil || relayed != nil && relayed != dp.ep {
		c.discoUnknownKey.Add(1)
		return
	}
	if src.IsValid() && c.conf.Load().inOverlay(src.Addr()) {
		c.discoDropped.Add(1)
		return
	}
	clear, ok := dp.shared.Open(b[discoHeaderLen:])
	if !ok {
		c.discoDropped.Add(1)
		return
	}
	m, _ := disco.Parse(clear) // drop: a parse error leaves m nil: dropped below
	switch m := m.(type) {
	case *disco.Ping:
		c.gotPing(s, dp, m, src)
	case *disco.Pong:
		ok, changed := s.sel.GotPong(dp.ep.key, m.TxID, src)
		waited := c.resolvePing(dp, m.TxID, src) // also after its outstanding ping expired
		switch {
		case !ok && !waited:
			c.pongsUnknown.Add(1)
		case changed:
			c.rebuild(false)
			s.wake()
		default:
			s.wake()
		}
	case *disco.CallMeMaybe:
		c.gotCallMeMaybe(s, dp, m, relayed != nil)
	default: // unparsable, or a relay message
		c.discoDropped.Add(1)
	}
}

// gotCallMeMaybe takes a CallMeMaybe from dp: only one that came through
// the relay (from dp's own node key, checked by handleDisco), with at
// most pathsel.MaxCallMeMaybe entries, every one a usable candidate, and
// not within the per-peer rate limit. Its entries become dp's accepted
// sources and are pinged at once. A message that fails a check is
// dropped whole.
func (c *Conn) gotCallMeMaybe(s *sockets, dp *discoPeer, m *disco.CallMeMaybe, relayed bool) {
	cf := c.conf.Load()
	if !relayed || len(m.MyNumber) > pathsel.MaxCallMeMaybe ||
		slices.ContainsFunc(m.MyNumber, func(ap netip.AddrPort) bool { return !cf.usableCandidate(ap) }) {
		c.cmmRefused.Add(1)
		return
	}
	if !s.sel.GotCallMeMaybe(dp.ep.key, m.MyNumber) {
		c.cmmLimited.Add(1)
		return
	}
	c.callMeMaybes.Add(1)
	c.rebuild(false)
	s.wake()
}

func (c *Conn) gotPing(s *sockets, dp *discoPeer, m *disco.Ping, src netip.AddrPort) {
	if m.NodeKey != dp.ep.ts {
		c.discoDropped.Add(1)
		return
	}
	answer, admitted := s.sel.GotPing(dp.ep.key, m.TxID, src)
	if !answer {
		c.pingsRefused.Add(1)
		return
	}
	if admitted {
		c.rebuild(false) // before the pong, so the peer's packets from src are accepted
	}
	c.sendDiscoMsg(s, dp, &disco.Pong{TxID: m.TxID, Src: src}, src)
	s.wake() // pings src back or resumes probing an idle-sleeping peer
}
