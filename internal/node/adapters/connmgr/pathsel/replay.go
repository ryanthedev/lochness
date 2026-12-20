package pathsel

import (
	"maps"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
)

// Replay is the disco ping replay memory of one disco key: the stamps this
// node puts in its pings and, for every peer, which pings it already
// answered. connmgr makes one per Conn and hands it to every Selector of
// that Conn, so a Close and Open (a new Selector) neither forgets what a
// peer sent nor lets this node's stamps go back. Safe for concurrent use;
// a Selector calls it while holding its own lock, never the reverse.
//
// A stamp counts nanoseconds: the first is the wall clock, and each later
// one adds the time elapsed since the previous one (measured on the
// monotonic clock, at least one nanosecond), so a sender's stamps only
// grow, and keep pace with real time even when its wall clock is stepped
// back. The receiver compares a peer's stamps only with each
// other: a ping is fresh while its stamp is no more than ReplayWindow
// below the newest stamp accepted from that peer and it was not accepted
// before. So clocks need not agree, an accepted ping is remembered until
// its stamp falls out of the window and is refused by the window from
// then on, and no captured ping is ever answered twice. Before a peer's
// first accepted ping there is no newest stamp: the first ping from a peer
// is fresh whatever its stamp (a capture replayed before any genuine ping
// under the same pair of disco keys is answered once).
//
// A ping that never reached this node is not a replay, and no replay
// memory can refuse it: whoever withheld it can deliver it once, from any
// source address, while its stamp is above the newest accepted or within
// ReplayWindow below it. While the peer is silent that newest stamp does
// not move, so a withheld ping is accepted however late; while the peer
// pings, pings it sends to endpoints of ours that it cannot reach can be
// sent on from elsewhere every round. The bound: each such ping is
// answered at most once in all, however many sources it is released from
// and however often (its first delivery records it, answered or refused
// by the reply limits, and every later one is a replay), and an answered
// one admits its source as ping-only (DefaultLearnedTTL); the source is
// never pong-verified or selected, and its pongs count against its
// host's and the peer's reply budgets (see Selector.GotPing). Pinned by
// TestP3_DW_8_3_WithheldPingAnsweredOnce. No lateness rule against this
// node's clock bounds it further (plan 3 Decision 9).
type Replay struct {
	mu      sync.Mutex
	last    uint64                    // the last stamp this node issued
	lastAt  time.Time                 // when; zero: none yet
	peers   map[keys.NodePublic]*memo // the peers in the netmap
	gone    map[keys.NodePublic]*memo // peers that left it: only their floor
	left    uint64                    // departures so far (memo.left order)
	maxGone int                       // len(gone) at most (maxDeparted; tests lower it)
}

// memo is one peer's replay memory under one disco key.
type memo struct {
	disco [32]byte
	hi    uint64 // the newest stamp accepted
	floor uint64 // stamps below it are refused
	seen  []TxID // accepted pings whose stamp is within ReplayWindow of hi
	left  uint64 // when the peer left the netmap (Replay.left order)
}

// NewReplay returns an empty Replay.
func NewReplay() *Replay {
	return &Replay{peers: map[keys.NodePublic]*memo{}, gone: map[keys.NodePublic]*memo{}, maxGone: maxDeparted}
}

// stamp returns the stamp of a ping sent at now.
func (r *Replay) stamp(now time.Time) uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.lastAt.IsZero() {
		r.last = uint64(now.UnixNano())
	} else {
		r.last += uint64(max(now.Sub(r.lastAt), 1))
	}
	r.lastAt = now
	return r.last
}

// setPeers follows a new peer list. A new peer, or one whose disco key
// changed, starts with an empty memory (pings under another disco key do
// not open under the new one). A peer that left keeps only a floor above
// every stamp it sent, so after it returns with the same disco key its
// old pings stay refused while its new ones (larger stamps) are accepted;
// at most maxGone peers that left are kept, the earliest to leave
// forgotten first.
func (r *Replay) setPeers(ps []Peer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	next := make(map[keys.NodePublic]*memo, len(ps))
	for _, p := range ps {
		m := r.peers[p.Key]
		if m == nil {
			m = r.gone[p.Key]
			delete(r.gone, p.Key)
		}
		if m == nil || m.disco != p.Disco {
			m = &memo{disco: p.Disco}
		}
		next[p.Key] = m
	}
	for k, m := range r.peers {
		if next[k] == nil {
			r.left++
			m.left, m.seen, m.floor = r.left, nil, max(m.floor, m.hi+1)
			r.gone[k] = m
		}
	}
	r.peers = next
	if n := len(r.gone) - r.maxGone; n > 0 {
		cut := r.earliestGone(n)
		maps.DeleteFunc(r.gone, func(_ keys.NodePublic, m *memo) bool { return m.left <= cut })
	}
}

// earliestGone returns the departure number at or below which exactly
// the n earliest peers to leave left (departures are numbered uniquely):
// one scan when n is 1 (a peer leaving at the bound), one sort when many
// leave at once, never a scan per peer.
func (r *Replay) earliestGone(n int) uint64 {
	if n == 1 {
		cut := uint64(math.MaxUint64)
		for _, m := range r.gone {
			cut = min(cut, m.left)
		}
		return cut
	}
	lefts := make([]uint64, 0, len(r.gone))
	for _, m := range r.gone {
		lefts = append(lefts, m.left)
	}
	slices.Sort(lefts)
	return lefts[n-1]
}

// fresh reports whether peer k's ping tx may be answered and, when so,
// remembers it. It is not fresh when k has no memory, its stamp is below
// k's floor or more than ReplayWindow below the newest stamp accepted
// from k, or it was accepted before. When accepting it would leave more
// than maxSeen pings inside the window, it is refused, and the floor
// rises above it so it can never be accepted later.
func (r *Replay) fresh(k keys.NodePublic, tx TxID) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	m := r.peers[k]
	st := tx.stamp()
	if m == nil || st < m.floor || !inWindow(st, m.hi) || slices.Contains(m.seen, tx) {
		return false
	}
	hi := max(m.hi, st)
	n := 0
	for _, t := range m.seen {
		if inWindow(t.stamp(), hi) {
			n++
		}
	}
	if n >= maxSeen {
		m.floor = max(m.floor, st+1)
		return false
	}
	m.seen = slices.DeleteFunc(m.seen, func(t TxID) bool { return !inWindow(t.stamp(), hi) })
	m.seen, m.hi = append(m.seen, tx), hi
	return true
}

// inWindow reports whether stamp st is no more than ReplayWindow below
// the newest stamp hi.
func inWindow(st, hi uint64) bool {
	return st >= hi || hi-st <= uint64(ReplayWindow)
}
