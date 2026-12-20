// Package pathsel is connmgr's path selection state machine: for every
// peer with a disco key it keeps the addresses to ping, the pings still
// outstanding, the pongs that came back and the selected direct path. It
// does no I/O and no crypto: connmgr seals, sends and opens disco
// messages and tells the Selector what happened. Time comes from a
// kernel/clock.Clock.
//
// A peer's accepted sources are its claimed candidates (from the netmap),
// the entries of its last accepted CallMeMaybe, and learned sources:
// addresses a pong under the peer's disco key came from (pong-verified)
// and addresses a first-seen ping came from (ping-only). Only an accepted
// source is ever selected or answered, so a path the peer uses after our
// pong is never one whose packets connmgr drops. Learned sources are
// bounded per peer; a pong-verified source is never evicted to make room
// for a ping-only one, and a ping-only source the peer stops pinging from
// expires.
//
// Replays: every ping TxID carries its sender's stamp (see Replay), and a
// peer's ping is answered only once and only while its stamp is within
// ReplayWindow of the newest stamp accepted from that peer, so a captured
// ping replayed at any later time is neither answered nor admitted. A UDP
// source that has not answered our ping within trust draws at most
// replyBurst pongs at once and one per replyEvery after, counted per
// source host and kept while the source comes and goes, so a spoofed
// source cannot turn this node into a reflector.
//
// Path health: a direct path counts while its last pong is within Trust
// (IdleTrust for a peer without recent traffic). While a peer has no
// direct path every target is pinged each PingInterval and connmgr is
// asked to send a CallMeMaybe through the relay, so both sides probe at
// once; with a direct path only that path is pinged (every
// HeartbeatInterval while traffic flows, else every PingInterval) and the
// other targets every UpgradeInterval. Hysteresis: the selected path is
// kept while it counts unless another is clearly faster, and a path that
// expired while selected needs two pongs in a row before it is selected
// again; the first selection needs one pong.
//
// Layer: pure helper under connmgr. Imports: the pure stdlib set and
// kernel/** only, never node/core.
package pathsel

import (
	"encoding/binary"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// Defaults for Config's zero fields.
const (
	DefaultMaxLearned = 8
	// DefaultPingInterval spaces the pings to each target while a peer has
	// no direct path, and the pings to an idle peer's direct path.
	DefaultPingInterval = 5 * time.Second
	// DefaultHeartbeatInterval spaces the pings to an active peer's
	// direct path.
	DefaultHeartbeatInterval = 2 * time.Second
	// DefaultUpgradeInterval spaces the pings to a direct peer's other
	// targets, looking for a faster path.
	DefaultUpgradeInterval = 30 * time.Second
	// DefaultTrust is how long an active peer's direct path counts after
	// its last pong (Tailscale's trustUDPAddrDuration): three heartbeats
	// plus slack, so a path that died falls back to the relay within it.
	DefaultTrust = 6500 * time.Millisecond
	// DefaultIdleTrust is DefaultTrust for an idle peer: two ping
	// intervals plus slack, so one lost pong does not drop the path.
	DefaultIdleTrust = 12 * time.Second
	// DefaultIdleSleepAfter is how long a peer with no recent activity
	// keeps probing before entering idle-sleep mode when enabled.
	DefaultIdleSleepAfter = 60 * time.Second
	// DefaultCallMeMaybeSpacing is the least time between two accepted
	// CallMeMaybe messages from one peer (the sender's are a ping
	// interval apart).
	DefaultCallMeMaybeSpacing = 2 * time.Second
	// DefaultLearnedTTL: a ping-only learned source expires this long
	// after the last ping from it (three ping intervals).
	DefaultLearnedTTL = 15 * time.Second
	// DefaultVerifiedTTL: a pong-verified learned source expires this
	// long after its last pong.
	DefaultVerifiedTTL = 2 * time.Minute
	// DefaultCallMeMaybeTTL: a CallMeMaybe's entries stop being targets
	// this long after it was accepted (a pong-verified entry is learned,
	// so it stays).
	DefaultCallMeMaybeTTL = time.Minute
	// ReplayWindow: a peer's ping is accepted only while its stamp is
	// within this of the newest stamp accepted from that peer, both in the
	// peer's own time (two ping intervals: pings that took different
	// paths may arrive out of order; one later than its sender's
	// PingInterval is useless anyway).
	ReplayWindow = 10 * time.Second
	// maxSeen is how many accepted ping TxIDs inside ReplayWindow a peer
	// remembers; a peer that sends more within the window is refused,
	// never forgotten (a genuine peer sends one per target per ping
	// interval).
	maxSeen = 256
	// maxDeparted is how many peers that left the netmap keep their
	// replay floor (see Replay.setPeers); beyond it the earliest to leave
	// is forgotten.
	maxDeparted = 4096
	// replyBurst and replyEvery: a UDP source host that has not answered
	// our ping within trust gets at most replyBurst pongs at once and one
	// per replyEvery after. The burst is one genuine round: a peer pings
	// every endpoint of ours (at most wire.MaxEndpoints) at once, from one
	// address, before our ping-back can verify that address.
	replyBurst = wire.MaxEndpoints
	replyEvery = time.Second
	// replyAllBurst and replyAllEvery bound the pongs to all of a peer's
	// unverified source hosts together: replyAllBurst at once, then one
	// per replyAllEvery (16 a second). Without it a sender of fresh pings
	// spread over maxReplyHosts spoofed hosts drew 256 x 64 = 16384 pongs
	// at once towards third parties, and 256 a second after. A genuine
	// round pings each endpoint of ours once, whatever source host each
	// ping arrives from, so it fits in wire.MaxEndpoints; the burst holds
	// two (one more before our ping-back verifies a source), and the
	// rate refills a full round within 4 s, inside DefaultPingInterval.
	// Measured (plan 3 row 202, 2026-11-25): over the whole e2e suite
	// (476 pongs to unverified sources, 235 Selector-peer pairs) no pair
	// drew more than 4 in any second, from at most 2 hosts.
	replyAllBurst = 2 * wire.MaxEndpoints
	replyAllEvery = replyEvery / 16
	// maxReplyHosts is how many source hosts per peer the reply rate limit
	// tracks while they still pay off earlier pongs; a new host beyond it
	// is refused, never one forgotten (it would get a full burst again).
	maxReplyHosts = 256
	// pingBackSpacing: a ping from a source whose path is not verified
	// makes that source due for our own ping at once, at most this often
	// per source.
	pingBackSpacing = time.Second
	// MaxCallMeMaybe is the most entries a CallMeMaybe may carry.
	MaxCallMeMaybe = 16
	// regainPongs is how many pongs in a row a path that expired while
	// selected needs before it is selected again.
	regainPongs = 2
	// switchMargin, switchMin and directSwitchCooldown: a valid direct
	// path is replaced by a faster one only after it has been held for
	// directSwitchCooldown, and only when the other's latency is lower by
	// more than a tenth and by more than switchMin.
	switchMargin         = 10
	switchMin            = 20 * time.Millisecond
	directSwitchCooldown = 30 * time.Second
)

// TxID is a disco transaction ID: four bytes from Config.NewTxID, then
// the sender's stamp (big-endian, see Replay). It travels sealed, so only
// the peer it was sealed for can read or forge it.
type TxID [12]byte

// stamp is tx's sender stamp.
func (tx TxID) stamp() uint64 { return binary.BigEndian.Uint64(tx[4:]) }

// Kind is how packets to a peer travel.
type Kind uint8

const (
	None   Kind = iota // no path known
	Direct             // UDP to Path.Addr
	DERP               // through the relay of Path.Region
)

// Path is a peer's current path.
type Path struct {
	Kind     Kind
	Addr     netip.AddrPort // Direct
	Region   int            // DERP
	LastPong time.Time      // the last pong on this path; zero = none
	Latency  time.Duration  // that pong's round trip
}

// Peer is a peer as the netmap names it. Disco is its disco key's raw
// bytes: a change forgets everything learned about the peer. Candidates
// must already be filtered (valid, unmapped, outside the overlay).
type Peer struct {
	Key        keys.NodePublic
	Disco      [32]byte
	Candidates []netip.AddrPort
}

// Ping is a ping to send: over UDP to To, or through the relay when To is
// invalid.
type Ping struct {
	Peer keys.NodePublic
	To   netip.AddrPort
	TxID TxID
}

// Config configures New. Clock and NewTxID are required; zero durations
// take the defaults above.
type Config struct {
	Clock   clock.Clock
	NewTxID func() TxID // random; the Selector overwrites the stamp bytes
	// Replay is the ping replay memory this Selector shares with the ones
	// before and after it on the same disco key (nil: a new one).
	Replay     *Replay
	MaxLearned int // learned sources per peer; 0 = DefaultMaxLearned
	// Active reports whether packets lately went to a peer
	// (nil: no peer is ever active).
	Active             func(keys.NodePublic) bool
	PingInterval       time.Duration
	HeartbeatInterval  time.Duration
	UpgradeInterval    time.Duration
	Trust, IdleTrust   time.Duration
	CallMeMaybeSpacing time.Duration
	LearnedTTL         time.Duration
	VerifiedTTL        time.Duration
	CallMeMaybeTTL     time.Duration
	// IdleSleepAfter puts a peer to sleep (stopping periodic disco pings
	// and CallMeMaybe) once it has had no activity for this long; 0 (or
	// negative) disables idle-sleep (legacy always-probe).
	IdleSleepAfter time.Duration
}

// Selector is the state of every peer. Safe for concurrent use.
type Selector struct {
	cfg Config

	mu    sync.Mutex
	peers map[keys.NodePublic]*peer
	out   map[TxID]outstanding
}

type outstanding struct {
	peer keys.NodePublic
	to   netip.AddrPort // invalid: via DERP
	sent time.Time
}

type peer struct {
	disco      [32]byte
	candidates []netip.AddrPort
	cmm        []netip.AddrPort // the last accepted CallMeMaybe's entries
	cmmAt      time.Time        // when it was accepted; zero = none yet
	learned    []learned        // oldest first
	addrs      map[netip.AddrPort]*addrState
	derp       addrState // pings and pongs through the relay
	// replies is the reply rate limit (see reply). Kept apart from
	// addrs, so a source that is evicted, expires, is pruned or is wiped
	// by Reset, or comes back on another port, does not get a new burst,
	// and shared with the peer that replaces this one on a disco-key
	// change.
	replies *replyLimits

	cur        netip.AddrPort // the selected direct path; invalid: none
	curSetAt   time.Time      // when cur was last set to a valid direct path
	lastFull   time.Time      // the last ping to every target
	wantCMM    bool           // the last round pinged targets of this peer without a direct path
	lastCMMTx  time.Time      // when connmgr was last asked for a CallMeMaybe
	lastActive time.Time      // the last activity (traffic, authenticated disco, SetPeers, Reprobe, Reset)
	slept      bool           // true after idle-sleep suppressed probing; avoids penalizing cur with regain on wake
}

type learned struct {
	ap       netip.AddrPort
	verified bool
	seen     time.Time // the last ping from it (ping-only)
}

// replyLimits is a peer's pong budget for UDP sources that have not
// answered our ping within trust: per source host, and for all of them
// together. Each is a generic cell rate: the time the pongs counted so
// far are paid off.
type replyLimits struct {
	hosts map[netip.Addr]time.Time // at one per replyEvery; an entry paid off by now is the same as none
	all   time.Time                // at one per replyAllEvery
}

// addrState is one ping target's history.
type addrState struct {
	lastPing, lastPong time.Time
	lastPingBack       time.Time // when a received ping last made it due
	latency            time.Duration
	streak             int  // pongs since its last unanswered ping
	regain             bool // it expired while selected: needs regainPongs to be selected again
}

// New returns a Selector with no peers.
func New(cfg Config) *Selector {
	if cfg.MaxLearned <= 0 {
		cfg.MaxLearned = DefaultMaxLearned
	}
	if cfg.Replay == nil {
		cfg.Replay = NewReplay()
	}
	if cfg.Active == nil {
		cfg.Active = func(keys.NodePublic) bool { return false }
	}
	for _, d := range []struct {
		v   *time.Duration
		def time.Duration
	}{
		{&cfg.PingInterval, DefaultPingInterval}, {&cfg.HeartbeatInterval, DefaultHeartbeatInterval},
		{&cfg.UpgradeInterval, DefaultUpgradeInterval}, {&cfg.Trust, DefaultTrust}, {&cfg.IdleTrust, DefaultIdleTrust},
		{&cfg.CallMeMaybeSpacing, DefaultCallMeMaybeSpacing}, {&cfg.LearnedTTL, DefaultLearnedTTL},
		{&cfg.VerifiedTTL, DefaultVerifiedTTL}, {&cfg.CallMeMaybeTTL, DefaultCallMeMaybeTTL},
	} {
		if *d.v <= 0 {
			*d.v = d.def
		}
	}
	return &Selector{cfg: cfg, peers: map[keys.NodePublic]*peer{}, out: map[TxID]outstanding{}}
}

// SetPeers replaces the peer list. A peer that left, or whose disco key
// changed, loses its learned sources, CallMeMaybe entries, pongs and
// outstanding pings (a disco-key change keeps its reply limits); a peer whose candidates changed loses its
// CallMeMaybe entries; a remaining peer keeps the pong history of
// addresses it still accepts, and learned sources inside the excluded
// addresses (excluded may be nil) are dropped.
func (s *Selector) SetPeers(ps []Peer, excluded func(netip.Addr) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Clock.Now()
	next := make(map[keys.NodePublic]*peer, len(ps))
	for _, np := range ps {
		p := s.peers[np.Key]
		switch {
		case p == nil:
			p = &peer{disco: np.Disco, addrs: map[netip.AddrPort]*addrState{}, replies: &replyLimits{hosts: map[netip.Addr]time.Time{}}, lastActive: now}
		case p.disco != np.Disco: // the reply limits stay: a peer must not buy new bursts with new disco keys
			p = &peer{disco: np.Disco, addrs: map[netip.AddrPort]*addrState{}, replies: p.replies, lastActive: now}
		}
		if !slices.Equal(p.candidates, np.Candidates) {
			// The netmap caught up with the peer's endpoints: its earlier
			// CallMeMaybe may name ones it no longer has (a rebind), and a
			// new one comes within a ping interval while it is needed.
			p.cmm, p.cmmAt = nil, time.Time{}
		}
		p.candidates = slices.Clone(np.Candidates)
		p.learned = slices.DeleteFunc(p.learned, func(l learned) bool {
			return excluded != nil && excluded(l.ap.Addr()) || slices.Contains(p.candidates, l.ap)
		})
		p.prune()
		next[np.Key] = p
	}
	s.peers = next
	s.pruneOut()
	s.cfg.Replay.setPeers(ps)
}

// prune forgets the pong history of addresses p no longer accepts, and
// its selected path if that is one.
func (p *peer) prune() {
	for ap := range p.addrs {
		if !p.accepts(ap) {
			delete(p.addrs, ap)
		}
	}
	if p.cur.IsValid() && !p.accepts(p.cur) {
		p.cur, p.curSetAt = netip.AddrPort{}, time.Time{}
	}
}

// pruneOut forgets outstanding pings of peers that left or to addresses
// their peer no longer accepts.
func (s *Selector) pruneOut() {
	for tx, o := range s.out {
		if p := s.peers[o.peer]; p == nil || o.to.IsValid() && !p.accepts(o.to) {
			delete(s.out, tx)
		}
	}
}

// accepts reports whether ap is a candidate, a CallMeMaybe entry or a
// learned source of p.
func (p *peer) accepts(ap netip.AddrPort) bool {
	return p.listed(ap) || slices.ContainsFunc(p.learned, func(l learned) bool { return l.ap == ap })
}

// listed reports whether ap is a candidate or a CallMeMaybe entry of p.
func (p *peer) listed(ap netip.AddrPort) bool {
	return slices.Contains(p.candidates, ap) || slices.Contains(p.cmm, ap)
}

// Pings returns the pings due now and records them as outstanding.
// Outstanding pings older than PingInterval are forgotten first (a late
// pong counts for nothing, and the target's pong streak ends). For a peer
// without a direct path every target (candidates, CallMeMaybe entries,
// learned sources) not pinged within PingInterval is due; for a direct
// peer its path is due after HeartbeatInterval while it is active, else
// after PingInterval, and the other targets every UpgradeInterval. A
// target made due (new, pinged back, CallMeMaybe, Reprobe) is due at
// once, and a target regaining trust after an expiry after
// HeartbeatInterval. When viaDERP, one ping per PingInterval also goes
// through the relay.
func (s *Selector) Pings(viaDERP bool) []Ping {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Clock.Now()
	s.expireOutstanding(now)
	var out []Ping
	for k, p := range s.peers {
		if s.sleeping(k, p, now) {
			p.wantCMM = false
			p.slept = true
			continue
		}
		out = s.peerPings(out, k, p, viaDERP, now)
	}
	return out
}

// expireOutstanding forgets outstanding pings older than PingInterval
// and ends their target's pong streak.
func (s *Selector) expireOutstanding(now time.Time) {
	for tx, o := range s.out {
		if now.Sub(o.sent) < s.cfg.PingInterval {
			continue
		}
		delete(s.out, tx)
		if p := s.peers[o.peer]; p != nil && o.to.IsValid() && p.addrs[o.to] != nil {
			p.addrs[o.to].streak = 0
		}
	}
}

// peerPings appends peer k's due pings to out (see Pings) and notes
// whether it wants a CallMeMaybe.
func (s *Selector) peerPings(out []Ping, k keys.NodePublic, p *peer, viaDERP bool, now time.Time) []Ping {
	cur := s.path(k, p, now)
	full := !cur.IsValid() || now.Sub(p.lastFull) >= s.cfg.UpgradeInterval
	if full {
		p.lastFull = now
	}
	n := len(out)
	for _, ap := range p.targets() {
		st := p.state(ap)
		if every, ok := s.pingEvery(k, ap, st, cur, full); ok {
			out = s.ping(out, k, st, ap, every, now)
		}
	}
	p.wantCMM = p.wantCMM || viaDERP && len(out) > n && !cur.IsValid()
	if viaDERP {
		out = s.ping(out, k, &p.derp, netip.AddrPort{}, s.cfg.PingInterval, now)
	}
	return out
}

// pingEvery is how long after its last ping target ap (state st) of
// peer k is due, given k's selected path cur and whether this is a full
// round; ok is false while it waits for the next full round.
func (s *Selector) pingEvery(k keys.NodePublic, ap netip.AddrPort, st *addrState, cur netip.AddrPort, full bool) (every time.Duration, ok bool) {
	switch {
	case ap == cur && s.cfg.Active(k):
		return s.cfg.HeartbeatInterval, true
	case ap == cur:
		return s.cfg.PingInterval, true
	case st.regain && st.streak > 0:
		return s.cfg.HeartbeatInterval, true
	case full || st.lastPing.IsZero():
		return s.cfg.PingInterval, true
	}
	return 0, false // a direct peer's other targets wait for the next full round
}

// ping appends a ping of peer k to to (invalid: through the relay; st
// is its target's state) unless its last one is less than every ago,
// and records it as outstanding.
func (s *Selector) ping(out []Ping, k keys.NodePublic, st *addrState, to netip.AddrPort, every time.Duration, now time.Time) []Ping {
	if !st.lastPing.IsZero() && now.Sub(st.lastPing) < every {
		return out
	}
	st.lastPing = now
	return append(out, s.mint(k, to, now))
}

// mint makes a ping of peer k to to (invalid: through the relay) with a
// fresh stamped TxID and records it as outstanding.
func (s *Selector) mint(k keys.NodePublic, to netip.AddrPort, now time.Time) Ping {
	tx := s.cfg.NewTxID()
	binary.BigEndian.PutUint64(tx[4:], s.cfg.Replay.stamp(now))
	s.out[tx] = outstanding{peer: k, to: to, sent: now}
	return Ping{Peer: k, To: to, TxID: tx}
}

// ActivePing mints a ping of peer k on demand (lochness ping): to its
// selected direct path when it has one, else through the relay (To
// invalid). It is recorded as outstanding, so its pong counts like any
// other, and it marks k active, waking it from idle sleep. Without a
// direct path it also makes k's targets not pinged within
// pingBackSpacing, and a CallMeMaybe not sent within CallMeMaybeSpacing,
// due at once, so the next Pings round probes for a direct path a later
// ActivePing can use. ok is false for an unknown peer.
func (s *Selector) ActivePing(k keys.NodePublic) (ping Ping, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.peers[k]
	if p == nil {
		return Ping{}, false
	}
	now := s.cfg.Clock.Now()
	p.lastActive = now
	cur := s.path(k, p, now)
	if !cur.IsValid() {
		p.lastFull, p.derp.lastPing = time.Time{}, time.Time{}
		if now.Sub(p.lastCMMTx) >= s.cfg.CallMeMaybeSpacing {
			p.lastCMMTx = time.Time{}
		}
		for _, ap := range p.targets() {
			if st := p.state(ap); now.Sub(st.lastPing) >= pingBackSpacing {
				st.lastPing = time.Time{}
			}
		}
	}
	return s.mint(k, cur, now), true
}

// CallMeMaybes returns the peers that should get a CallMeMaybe through
// the relay now: those Pings lately pinged over UDP without a direct
// path, at most once per PingInterval each.
func (s *Selector) CallMeMaybes() []keys.NodePublic {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Clock.Now()
	var out []keys.NodePublic
	for k, p := range s.peers {
		if s.sleeping(k, p, now) {
			p.wantCMM = false
			p.slept = true
			continue
		}
		if !p.wantCMM || !p.lastCMMTx.IsZero() && now.Sub(p.lastCMMTx) < s.cfg.PingInterval {
			continue
		}
		p.wantCMM, p.lastCMMTx = false, now
		out = append(out, k)
	}
	return out
}

// targets are p's candidates, then its CallMeMaybe entries, then its
// learned sources, without repeats.
func (p *peer) targets() []netip.AddrPort {
	t := slices.Clone(p.candidates)
	for _, ap := range p.cmm {
		if !slices.Contains(t, ap) {
			t = append(t, ap)
		}
	}
	for _, l := range p.learned {
		if !slices.Contains(t, l.ap) {
			t = append(t, l.ap)
		}
	}
	return t
}

func (p *peer) state(ap netip.AddrPort) *addrState {
	st := p.addrs[ap]
	if st == nil {
		st = &addrState{}
		p.addrs[ap] = st
	}
	return st
}

// GotPing records a ping with tx from src (invalid: through the relay)
// under peer's disco key. answer is false for an unknown peer, a ping the
// replay memory refuses (see Replay.fresh), a UDP source that has not
// answered our ping within trust and whose host, or the peer's
// unverified hosts together, are over their reply rate (see reply), or
// a source that cannot be accepted because the learned set is full of
// pong-verified sources; then nothing else changes (nothing is
// allocated), except that a source refused for want of room still
// spends one of its host's replies and one of the peer's. A UDP source
// that was not yet accepted is admitted as ping-only and becomes a ping
// target (admitted), and a ping-only source's expiry starts again.
// An answered UDP source whose path is not verified is due for our own
// ping at once (at most once per pingBackSpacing), so the pair need not
// wait a ping interval when the peer learned of us first.
func (s *Selector) GotPing(k keys.NodePublic, tx TxID, src netip.AddrPort) (answer, admitted bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.peers[k]
	if p == nil || !s.cfg.Replay.fresh(k, tx) {
		return false, false
	}
	if !src.IsValid() {
		now := s.cfg.Clock.Now()
		if s.sleeping(k, p, now) {
			p.lastActive = now
			p.wakeTargets()
		}
		return true, false
	}
	now := s.cfg.Clock.Now()
	st := p.addrs[src] // nil: no history, so not verified
	verified := st != nil && s.verified(st, now, s.trust(k))
	if !verified && !p.reply(src.Addr(), now) {
		return false, false // before any allocation: a refused flood makes no garbage
	}
	if !p.accepts(src) {
		if !p.learn(src, false, s.cfg.MaxLearned, now) {
			return false, false
		}
		admitted = true
	}
	if st == nil {
		st = &addrState{}
		p.addrs[src] = st
	}
	if i := slices.IndexFunc(p.learned, func(l learned) bool { return l.ap == src }); i >= 0 {
		p.learned[i].seen = now
	}
	if s.sleeping(k, p, now) {
		p.lastActive = now
		p.wakeTargets()
	}
	if !verified && (st.lastPingBack.IsZero() || now.Sub(st.lastPingBack) >= pingBackSpacing) {
		st.lastPing, st.lastPingBack = time.Time{}, now
	}
	return true, admitted
}

// reply reports whether a pong may go to source host a now under both
// rate limits (replyBurst at once to the host, then one per replyEvery;
// replyAllBurst at once to all the peer's unverified hosts, then one per
// replyAllEvery), and counts it against both when so; a refused pong
// counts against neither. When maxReplyHosts hosts are still paying off
// earlier pongs, a new host is refused.
func (p *peer) reply(a netip.Addr, now time.Time) bool {
	l := p.replies
	next, ok := l.hosts[a]
	if !ok && len(l.hosts) >= maxReplyHosts {
		maps.DeleteFunc(l.hosts, func(_ netip.Addr, at time.Time) bool { return !at.After(now) })
		if len(l.hosts) >= maxReplyHosts {
			return false
		}
	}
	next, all := later(next, now), later(l.all, now)
	if next.Sub(now) > (replyBurst-1)*replyEvery || all.Sub(now) > (replyAllBurst-1)*replyAllEvery {
		return false
	}
	l.hosts[a], l.all = next.Add(replyEvery), all.Add(replyAllEvery)
	return true
}

// later is the later of a and b.
func later(a, b time.Time) time.Time {
	if a.Before(b) {
		return b
	}
	return a
}

// GotCallMeMaybe records a CallMeMaybe from peer k, which connmgr has
// checked (sealed under k's disco key, relayed by k, at most
// MaxCallMeMaybe usable entries). Its entries replace k's previous
// CallMeMaybe entries as accepted sources and are due for our ping at
// once, so both sides probe together; an entry already pinged within
// PingInterval keeps its schedule, so repeated CallMeMaybes cannot make
// this node ping their entries faster than that. ok is false for an unknown peer or
// one whose last CallMeMaybe was accepted less than CallMeMaybeSpacing
// ago (rate limit); then nothing changes.
func (s *Selector) GotCallMeMaybe(k keys.NodePublic, entries []netip.AddrPort) (ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.peers[k]
	now := s.cfg.Clock.Now()
	if p == nil || !p.cmmAt.IsZero() && now.Sub(p.cmmAt) < s.cfg.CallMeMaybeSpacing {
		return false
	}
	p.cmmAt, p.cmm = now, nil
	if s.sleeping(k, p, now) {
		p.lastActive = now
	}
	for _, ap := range entries[:min(len(entries), MaxCallMeMaybe)] {
		if !slices.Contains(p.cmm, ap) {
			p.cmm = append(p.cmm, ap)
		}
	}
	p.prune()
	s.pruneOut()
	for _, ap := range p.cmm {
		// Spaced per entry: a peer repeating CallMeMaybes every spacing
		// makes each entry due at most once per PingInterval.
		if st := p.state(ap); now.Sub(st.lastPing) >= s.cfg.PingInterval {
			st.lastPing = time.Time{}
		}
	}
	return true
}

// verified reports whether st had a pong within trust.
func (s *Selector) verified(st *addrState, now time.Time, trust time.Duration) bool {
	return !st.lastPong.IsZero() && now.Sub(st.lastPong) <= trust
}

// trust is Trust for an active peer, else IdleTrust.
func (s *Selector) trust(k keys.NodePublic) time.Duration {
	if s.cfg.Active(k) {
		return s.cfg.Trust
	}
	return s.cfg.IdleTrust
}

// learn adds ap as a learned source, evicting the oldest ping-only one
// when the set is full; a pong-verified ap may also evict the oldest
// pong-verified one. It reports whether ap was added.
func (p *peer) learn(ap netip.AddrPort, verified bool, limit int, now time.Time) bool {
	if len(p.learned) >= limit {
		i := slices.IndexFunc(p.learned, func(l learned) bool { return !l.verified })
		switch {
		case i >= 0:
		case verified:
			i = 0
		default:
			return false
		}
		p.drop(i)
	}
	p.learned = append(p.learned, learned{ap: ap, verified: verified, seen: now})
	return true
}

// drop removes learned source i and, unless ap is still listed, its pong
// history and selection.
func (p *peer) drop(i int) {
	ap := p.learned[i].ap
	p.learned = slices.Delete(p.learned, i, i+1)
	if !p.listed(ap) {
		delete(p.addrs, ap)
		if p.cur == ap {
			p.cur, p.curSetAt = netip.AddrPort{}, time.Time{}
		}
	}
}

// GotPong records a pong with tx from src (invalid: through the relay)
// under peer's disco key. ok is false unless tx is an outstanding ping of
// that peer, which it then stops being (a replayed pong counts once). A
// UDP pong verifies its observed source, which need not be the address
// pinged (a source not among the candidates is learned as pong-verified);
// changed reports that the peer's verified or accepted sources changed.
func (s *Selector) GotPong(k keys.NodePublic, tx TxID, src netip.AddrPort) (ok, changed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, found := s.out[tx]
	p := s.peers[k]
	if !found || o.peer != k || p == nil {
		return false, false
	}
	delete(s.out, tx)
	now := s.cfg.Clock.Now()
	if !src.IsValid() {
		p.derp.lastPong, p.derp.latency = now, now.Sub(o.sent)
		return true, false
	}
	switch i := slices.IndexFunc(p.learned, func(l learned) bool { return l.ap == src }); {
	case i >= 0:
		changed = !p.learned[i].verified
		p.learned[i].verified = true
	case slices.Contains(p.candidates, src):
		changed = p.addrs[src] == nil || p.addrs[src].lastPong.IsZero()
	default: // a CallMeMaybe entry or an unlisted source: learned, so it outlives the CallMeMaybe
		p.learn(src, true, s.cfg.MaxLearned, now) // a verified source always fits
		changed = true
	}
	st := p.state(src)
	rtt := now.Sub(o.sent)
	if st.lastPong.IsZero() {
		st.latency = rtt
	} else {
		st.latency = (7*st.latency + rtt) / 8
	}
	st.lastPong = now
	st.streak++
	return true, changed
}

// Path is k's best path: its selected direct path (see the package doc
// for selection and hysteresis); else, when region is non-zero (the
// relay connected), DERP; else None.
func (s *Selector) Path(k keys.NodePublic, region int) Path {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.peers[k]
	if p == nil {
		return s.relay(nil, region)
	}
	if cur := s.path(k, p, s.cfg.Clock.Now()); cur.IsValid() {
		st := p.addrs[cur]
		return Path{Kind: Direct, Addr: cur, LastPong: st.lastPong, Latency: st.latency}
	}
	return s.relay(p, region)
}

// path updates and returns p's selected direct path (invalid: none). The
// selected path stays while it counts, unless directSwitchCooldown has
// elapsed since it was selected and a counting target is faster by more
// than a tenth and more than switchMin; one that stopped counting is
// marked to regain trust, and the fastest counting target that is not
// regaining (or has regainPongs pongs in a row) is selected immediately.
func (s *Selector) path(k keys.NodePublic, p *peer, now time.Time) netip.AddrPort {
	trust := s.trust(k)
	curSt := s.keepCur(p, now, trust)
	if curSt != nil && now.Sub(p.curSetAt) < directSwitchCooldown {
		return p.cur
	}
	best, bestSt := p.cur, curSt
	for _, ap := range p.targets() {
		st := p.addrs[ap]
		if st == nil || ap == p.cur || !s.selectable(st, now, trust) {
			continue
		}
		if beats(st, bestSt, curSt) {
			best, bestSt = ap, st
		}
	}
	if bestSt != nil {
		bestSt.regain = false
	}
	if best != p.cur {
		p.cur, p.curSetAt = best, now
	}
	return best
}

// beats reports whether a target with state st should replace the best
// one so far (state best, nil: none): by being faster, or, when best is
// the selected path (state cur), faster by more than a tenth and more
// than switchMin.
func beats(st, best, cur *addrState) bool {
	if best == nil {
		return true
	}
	if best != cur {
		return st.latency < best.latency
	}
	d := cur.latency - st.latency
	return d*switchMargin > cur.latency && d > switchMin
}

// keepCur returns the state of p's selected path while it still counts
// (verified within trust); otherwise it marks that path to regain trust,
// clears the selection and returns nil.
func (s *Selector) keepCur(p *peer, now time.Time, trust time.Duration) *addrState {
	if !p.cur.IsValid() {
		p.slept = false
		return nil
	}
	st := p.addrs[p.cur]
	if st != nil && s.verified(st, now, trust) {
		p.slept = false
		return st
	}
	if st != nil {
		if p.slept {
			p.slept = false
		} else {
			st.regain, st.streak = true, 0
		}
	} else {
		p.slept = false
	}
	p.cur, p.curSetAt = netip.AddrPort{}, time.Time{}
	return nil
}

// selectable reports whether a target with state st may be selected: it
// counts, and it is not regaining trust or has regainPongs pongs in a
// row.
func (s *Selector) selectable(st *addrState, now time.Time, trust time.Duration) bool {
	return s.verified(st, now, trust) && (!st.regain || st.streak >= regainPongs)
}

func (s *Selector) relay(p *peer, region int) Path {
	if region == 0 {
		return Path{}
	}
	r := Path{Kind: DERP, Region: region}
	if p != nil {
		r.LastPong, r.Latency = p.derp.lastPong, p.derp.latency
	}
	return r
}

// Sources returns k's accepted sources and, among them, those a pong
// verified (at any time while accepted).
func (s *Selector) Sources(k keys.NodePublic) (accepted, verified []netip.AddrPort) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.peers[k]
	if p == nil {
		return nil, nil
	}
	accepted = p.targets()
	for _, ap := range accepted {
		if st := p.addrs[ap]; st != nil && !st.lastPong.IsZero() {
			verified = append(verified, ap)
		}
	}
	return accepted, verified
}

// Expire drops learned sources and CallMeMaybe entries that went stale: a
// ping-only source LearnedTTL after the last ping from it, a
// pong-verified one VerifiedTTL after its last pong, and a CallMeMaybe's
// entries CallMeMaybeTTL after it was accepted. changed reports that some
// peer's accepted sources changed.
func (s *Selector) Expire() (changed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Clock.Now()
	for _, p := range s.peers {
		for i := len(p.learned) - 1; i >= 0; i-- {
			l := p.learned[i]
			stale := now.Sub(l.seen) > s.cfg.LearnedTTL
			if l.verified {
				st := p.addrs[l.ap]
				stale = st == nil || now.Sub(st.lastPong) > s.cfg.VerifiedTTL
			}
			if stale {
				p.drop(i)
				changed = true
			}
		}
		if len(p.cmm) > 0 && now.Sub(p.cmmAt) > s.cfg.CallMeMaybeTTL {
			p.cmm = nil
			p.prune()
			changed = true
		}
	}
	if changed {
		s.pruneOut()
	}
	return changed
}

// Reprobe makes every target of every peer due at once, wakes idle-sleeping
// peers, and lets the next round ask for CallMeMaybes again (this node's
// endpoints changed).
func (s *Selector) Reprobe() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Clock.Now()
	for _, p := range s.peers {
		p.lastActive = now
		p.wakeTargets()
	}
}

// Reset forgets every pong, outstanding ping, learned source, CallMeMaybe
// entry and selected path, keeping the peers, their candidates, their
// reply rate limits and the replay memory (a socket rebind: what the old socket proved no longer
// counts); everything is due at once and idle-sleeping peers wake.
func (s *Selector) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Clock.Now()
	clear(s.out)
	for _, p := range s.peers {
		p.addrs, p.derp = map[netip.AddrPort]*addrState{}, addrState{}
		p.learned, p.cmm, p.cmmAt = nil, nil, time.Time{}
		p.cur, p.curSetAt, p.lastFull, p.lastCMMTx, p.wantCMM = netip.AddrPort{}, time.Time{}, time.Time{}, time.Time{}, false
		p.lastActive = now
	}
}

// NoteActivity records authenticated traffic for peer k (outbound send or
// DERP-relayed packet), resetting its idle-sleep clock. If k was
// idle-sleeping, every target is made due at once and woke is true so the
// caller can wake the probe loop immediately.
func (s *Selector) NoteActivity(k keys.NodePublic) (woke bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.peers[k]
	if p == nil {
		return false
	}
	now := s.cfg.Clock.Now()
	woke = s.cfg.IdleSleepAfter > 0 && now.Sub(p.lastActive) >= s.cfg.IdleSleepAfter
	p.lastActive = now
	if woke {
		p.wakeFromSleep()
	}
	return woke
}

// sleeping reports whether peer k has entered idle-sleep mode at now.
func (s *Selector) sleeping(k keys.NodePublic, p *peer, now time.Time) bool {
	return s.cfg.IdleSleepAfter > 0 && !s.cfg.Active(k) && now.Sub(p.lastActive) >= s.cfg.IdleSleepAfter
}

// wakeFromSleep probes p's current path (or every target when none is
// selected) and its relay ping on wake from idle sleep, avoiding a race
// across LAN alternatives that would otherwise flip v4 <-> v6 on every wake.
func (p *peer) wakeFromSleep() {
	p.derp.lastPing = time.Time{}
	if p.cur.IsValid() {
		p.state(p.cur).lastPing = time.Time{}
		return
	}
	p.wakeTargets()
}

// wakeTargets makes every target of p (and its relay ping and CallMeMaybe)
// due at once (used by Reprobe and wakeFromSleep when no path is selected).
func (p *peer) wakeTargets() {
	p.lastFull, p.lastCMMTx = time.Time{}, time.Time{}
	p.derp.lastPing = time.Time{}
	for _, ap := range p.targets() {
		p.state(ap).lastPing = time.Time{}
	}
}

// NextDue returns the earliest time at which Pings(viaDERP), CallMeMaybes
// or Expire will next have work to do, or (zero, false) when nothing is
// scheduled (every peer is idle-sleeping and nothing is outstanding or
// expiring).
func (s *Selector) NextDue(viaDERP bool) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Clock.Now()
	var due time.Time
	add := func(t time.Time) {
		if due.IsZero() || t.Before(due) {
			due = t
		}
	}
	for _, o := range s.out {
		add(o.sent.Add(s.cfg.PingInterval))
	}
	for k, p := range s.peers {
		for _, l := range p.learned {
			if l.verified {
				if st := p.addrs[l.ap]; st != nil {
					add(st.lastPong.Add(s.cfg.VerifiedTTL + 1))
				}
			} else {
				add(l.seen.Add(s.cfg.LearnedTTL + 1))
			}
		}
		if len(p.cmm) > 0 {
			add(p.cmmAt.Add(s.cfg.CallMeMaybeTTL + 1))
		}
		if s.sleeping(k, p, now) {
			continue
		}
		s.addPeerDue(add, k, p, viaDERP, now)
	}
	return due, !due.IsZero()
}

// addPeerDue passes peer k's next ping, CallMeMaybe, upgrade and trust
// expiry times to add.
func (s *Selector) addPeerDue(add func(time.Time), k keys.NodePublic, p *peer, viaDERP bool, now time.Time) {
	addPing := add
	if s.cfg.IdleSleepAfter > 0 && !s.cfg.Active(k) {
		sleepAt := p.lastActive.Add(s.cfg.IdleSleepAfter)
		addPing = func(t time.Time) {
			if t.Before(sleepAt) {
				add(t)
			}
		}
	}
	cur := s.path(k, p, now)
	targets := p.targets()
	if cur.IsValid() {
		addPing(p.addrs[cur].lastPong.Add(s.trust(k) + 1))
		if len(targets) > 1 {
			addPing(p.lastFull.Add(s.cfg.UpgradeInterval))
		}
	}
	for _, ap := range targets {
		st := p.addrs[ap]
		switch {
		case st == nil || st.lastPing.IsZero():
			addPing(now)
		case ap == cur:
			every := s.cfg.PingInterval
			if s.cfg.Active(k) {
				every = s.cfg.HeartbeatInterval
			}
			addPing(st.lastPing.Add(every))
		case st.regain && st.streak > 0:
			addPing(st.lastPing.Add(s.cfg.HeartbeatInterval))
		case !cur.IsValid():
			addPing(st.lastPing.Add(s.cfg.PingInterval))
		}
	}
	if p.wantCMM {
		if p.lastCMMTx.IsZero() {
			addPing(now)
		} else {
			addPing(p.lastCMMTx.Add(s.cfg.PingInterval))
		}
	}
	if viaDERP {
		if p.derp.lastPing.IsZero() {
			addPing(now)
		} else {
			addPing(p.derp.lastPing.Add(s.cfg.PingInterval))
		}
	}
}
