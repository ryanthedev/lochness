package pathsel

import (
	"encoding/binary"
	"maps"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// sent is the TxID of a genuine ping peer sends at its clock reading at,
// told apart from others at the same instant by n.
func sent(at time.Time, n byte) TxID {
	tx := TxID{n}
	binary.BigEndian.PutUint64(tx[4:], uint64(at.UnixNano()))
	return tx
}

// replayRig is a rig with peer pA (candidate c1) whose genuine pings are
// stamped by the shared fake clock, and a spoofed address z.
type replayRig struct {
	*rig
	c1, z  netip.AddrPort
	n      byte
	sender *Replay // stamps pA's genuine pings, as pA's own Replay would
}

func newReplayRig() *replayRig {
	r := &replayRig{rig: newRig(Config{}), c1: ap("192.0.2.1:1"), z: ap("192.0.2.66:7"), sender: NewReplay()}
	r.s.SetPeers([]Peer{peerOf(pA, 1, r.c1.String())}, nil)
	return r
}

// genuine has pA send a ping now, through the relay (no reply rate
// limit); it must be answered.
func (r *replayRig) genuine(t *testing.T) TxID {
	t.Helper()
	r.n++
	tx := TxID{r.n}
	binary.BigEndian.PutUint64(tx[4:], r.sender.stamp(r.clk.Now()))
	if ans, _ := r.s.GotPing(pA, tx, netip.AddrPort{}); !ans {
		t.Fatalf("genuine ping %d refused", r.n)
	}
	return tx
}

// refused fails unless a replay of tx from z is neither answered nor
// admits z.
func (r *replayRig) refused(t *testing.T, tx TxID, what string) {
	t.Helper()
	if ans, adm := r.s.GotPing(pA, tx, r.z); ans || adm {
		t.Fatalf("%s: answer %v admitted %v", what, ans, adm)
	}
	if acc, _ := r.s.Sources(pA); slices.Contains(acc, r.z) {
		t.Fatalf("%s: z accepted: %v", what, acc)
	}
}

// The old gate probe's first half: a captured ping replayed after 32 or
// more newer pings (the old ring's size) is refused, whether the newer
// pings came within the window (the capture is remembered) or over a
// minute (the capture fell out of the window).
func TestReplayAfterManyNewerPingsRefused(t *testing.T) {
	r := newReplayRig()
	captured := r.genuine(t)
	for range 40 {
		r.clk.Advance(10 * time.Millisecond)
		r.genuine(t)
	}
	r.refused(t, captured, "replay after 40 newer pings within the window")
	for range 60 {
		r.clk.Advance(time.Second)
		r.genuine(t)
	}
	r.refused(t, captured, "replay after a minute of newer pings")
}

// A replay five minutes later is refused, with the peer silent in
// between (the capture is still the newest it sent) or pinging all along.
func TestReplayFiveMinutesLaterRefused(t *testing.T) {
	r := newReplayRig()
	captured := r.genuine(t)
	r.clk.Advance(5 * time.Minute)
	r.refused(t, captured, "replay after 5 min of silence")
	r.genuine(t) // a genuine ping after the silence is fresh
	r.refused(t, captured, "replay after 5 min, then a genuine ping")

	r = newReplayRig()
	captured = r.genuine(t)
	for range 5 * time.Minute / DefaultPingInterval {
		r.clk.Advance(DefaultPingInterval)
		r.genuine(t)
	}
	r.refused(t, captured, "replay after 5 min of pings")
}

// The old gate probe verbatim, which used to print "z still accepted
// after 300 s; 30 of 30 replays answered": 33 captured pings replayed
// from z one every 10 s for 300 s, the peer pinging all along. None is
// answered and z is never accepted.
func TestSustainedReplayNeverAdmits(t *testing.T) {
	r := newReplayRig()
	var captured []TxID
	for range 33 {
		captured = append(captured, r.genuine(t))
	}
	for i := range 30 {
		r.refused(t, captured[i%len(captured)], "sustained replay")
		for range 10 {
			r.clk.Advance(time.Second)
			if r.clk.Now().Second()%5 == 0 {
				r.genuine(t)
			}
			r.s.Pings(false)
			r.s.Expire()
		}
	}
}

// Liveness: pings that took different paths may arrive out of order, so
// one older than the newest accepted is fresh while it is within
// ReplayWindow of it, and refused beyond; a relayed ping counts the same.
func TestReplayWindowAllowsReordering(t *testing.T) {
	r := newReplayRig()
	early := sent(r.clk.Now(), 100)
	edge := sent(r.clk.Now().Add(time.Second), 101)
	r.clk.Advance(ReplayWindow + time.Second)
	r.genuine(t) // the newest stamp is now ReplayWindow+1s after early
	if ans, _ := r.s.GotPing(pA, edge, netip.AddrPort{}); !ans {
		t.Fatal("a ping exactly ReplayWindow older than the newest refused")
	}
	if ans, _ := r.s.GotPing(pA, early, r.c1); ans {
		t.Fatal("a ping more than ReplayWindow older than the newest answered")
	}
	if ans, _ := r.s.GotPing(pA, edge, netip.AddrPort{}); ans {
		t.Fatal("a relayed replay answered")
	}
}

// Memory is bounded: maxSeen pings inside the window are remembered, the
// next is refused (not forgetting one), and the floor keeps it refused
// even once the window moved on; a newer ping that fits is fresh.
func TestReplayMemoryBounded(t *testing.T) {
	r := newReplayRig()
	base := r.clk.Now()
	for i := range maxSeen {
		tx := sent(base.Add(time.Duration(i)*time.Millisecond), 1)
		if ans, _ := r.s.GotPing(pA, tx, netip.AddrPort{}); !ans {
			t.Fatalf("ping %d of the window refused", i)
		}
	}
	over := sent(base.Add(maxSeen*time.Millisecond), 1)
	if ans, _ := r.s.GotPing(pA, over, netip.AddrPort{}); ans {
		t.Fatal("ping over the bound answered")
	}
	if n := len(r.s.cfg.Replay.peers[pA].seen); n != maxSeen {
		t.Fatalf("%d remembered, want %d", n, maxSeen)
	}
	if ans, _ := r.s.GotPing(pA, sent(base, 2), netip.AddrPort{}); ans {
		t.Fatal("ping below the raised floor answered")
	}
	later := base.Add(ReplayWindow + time.Second) // the first pings fall out of the window
	if ans, _ := r.s.GotPing(pA, sent(later, 1), netip.AddrPort{}); !ans {
		t.Fatal("newer ping refused")
	}
	if ans, _ := r.s.GotPing(pA, over, netip.AddrPort{}); ans {
		t.Fatal("the ping refused at the bound answered later")
	}
	if n := len(r.s.cfg.Replay.peers[pA].seen); n > maxSeen {
		t.Fatalf("%d remembered", n)
	}
	// Sustained genuine traffic never grows the memory past the window.
	r.clk.Advance(ReplayWindow + 2*time.Second) // past later
	for range 1000 {
		r.clk.Advance(100 * time.Millisecond)
		r.genuine(t)
	}
	if n := len(r.s.cfg.Replay.peers[pA].seen); n > int(ReplayWindow/(100*time.Millisecond))+1 {
		t.Fatalf("%d remembered after sustained traffic", n)
	}
}

// A source that has not answered our ping gets at most replyBurst pongs
// at once and one per replyEvery after; a refused ping neither admits nor
// makes the source due, and is still remembered, so its replay after the
// rate recovers is refused too. A verified source is not limited.
func TestUnverifiedSourceReplyRateLimit(t *testing.T) {
	r := newReplayRig()
	x := ap("198.51.100.9:1")
	ping := func(src netip.AddrPort) (TxID, bool) {
		r.n++
		tx := sent(r.clk.Now(), r.n)
		ans, _ := r.s.GotPing(pA, tx, src)
		return tx, ans
	}
	for i := range replyBurst {
		if _, ans := ping(x); !ans {
			t.Fatalf("ping %d of the burst refused", i)
		}
	}
	r.s.Pings(false) // the ping-back to x and the candidate
	limited, ans := ping(x)
	if ans {
		t.Fatal("ping over the burst answered")
	}
	if ps := r.s.Pings(false); len(ps) != 0 {
		t.Fatalf("a refused ping made x due: %+v", ps)
	}
	r.clk.Advance(replyEvery)
	if _, ans := ping(x); !ans {
		t.Fatal("ping a replyEvery later refused")
	}
	if _, ans := ping(x); ans {
		t.Fatal("two pings answered in one replyEvery")
	}
	r.clk.Advance(replyBurst * replyEvery)
	if ans, _ := r.s.GotPing(pA, limited, x); ans {
		t.Fatal("a rate-limited ping answered when replayed")
	}
	// Over a minute of flooding, at most replyBurst plus one per second.
	answered := 0
	for range 600 {
		r.clk.Advance(100 * time.Millisecond)
		if _, ans := ping(r.z); ans {
			answered++
		}
	}
	if answered > replyBurst+60 || answered < 60 {
		t.Fatalf("%d of 600 flood pings answered", answered)
	}
	// Once x answers our ping it is verified and not limited.
	r.clk.Advance(DefaultPingInterval)
	if ok, _ := r.s.GotPong(pA, pingTo(t, r.s.Pings(false), pA, x), x); !ok {
		t.Fatal("pong from x")
	}
	for i := range 3 * replyBurst {
		if _, ans := ping(x); !ans {
			t.Fatalf("verified source: ping %d refused", i)
		}
	}
}

// The replay memory outlives a Selector: a new Selector on the same
// Replay (a Close and Open) refuses a ping the old one answered, and its
// own stamps keep growing even when the clock stands still.
func TestReplaySurvivesNewSelector(t *testing.T) {
	r := newReplayRig()
	captured := r.genuine(t)
	old := r.s.Pings(false)
	cfg := r.s.cfg
	r.s = New(Config{Clock: r.clk, NewTxID: cfg.NewTxID, Replay: cfg.Replay})
	r.s.SetPeers([]Peer{peerOf(pA, 1, r.c1.String())}, nil)
	r.refused(t, captured, "replay to a new Selector")
	ps := r.s.Pings(false)
	if len(old) != 1 || len(ps) != 1 || ps[0].TxID.stamp() <= old[0].TxID.stamp() {
		t.Fatalf("stamps did not grow: %+v then %+v", old, ps)
	}
	if got := ps[0].TxID.stamp(); got != uint64(r.clk.Now().UnixNano())+1 {
		t.Fatalf("stamp %d at %d", got, r.clk.Now().UnixNano())
	}
	// Default Config: each Selector has its own Replay.
	if a, b := New(Config{Clock: r.clk}), New(Config{Clock: r.clk}); a.cfg.Replay == nil || a.cfg.Replay == b.cfg.Replay {
		t.Fatal("no Replay of its own")
	}
}

// A Selector whose Replay no longer lists the peer (another Selector on
// the same Replay set other peers) answers none of its pings.
func TestReplayUnknownToReplayRefused(t *testing.T) {
	r := newReplayRig()
	other := New(Config{Clock: r.clk, NewTxID: r.s.cfg.NewTxID, Replay: r.s.cfg.Replay})
	other.SetPeers([]Peer{peerOf(pB, 2)}, nil)
	if ans, _ := r.s.GotPing(pA, sent(r.clk.Now(), 1), r.c1); ans {
		t.Fatal("ping of a peer the Replay does not list answered")
	}
}

// A peer that leaves the netmap and returns with the same disco key keeps
// refusing its old pings and accepts its new ones; one that returns with
// a new disco key starts afresh. At most maxGone departed peers are kept,
// the earliest to leave forgotten first.
func TestReplaySurvivesPeerLeaving(t *testing.T) {
	r := newReplayRig()
	captured := r.genuine(t)
	r.s.SetPeers(nil, nil)
	r.s.SetPeers([]Peer{peerOf(pA, 1, r.c1.String())}, nil)
	r.refused(t, captured, "replay after the peer left and returned")
	r.genuine(t)
	r.s.SetPeers([]Peer{peerOf(pA, 2, r.c1.String())}, nil) // new disco key
	if ans, _ := r.s.GotPing(pA, captured, r.c1); !ans {
		t.Fatal("a new disco key kept the old key's memory")
	}

	rp := r.s.cfg.Replay
	rp.maxGone = 1
	pC := keys.NodePublicFromRaw32([32]byte{3})
	r.s.SetPeers([]Peer{peerOf(pA, 2), peerOf(pB, 2), peerOf(pC, 3)}, nil)
	oldB := sent(r.clk.Now(), 1)
	if ans, _ := r.s.GotPing(pB, oldB, netip.AddrPort{}); !ans {
		t.Fatal("pB's first ping")
	}
	r.s.SetPeers([]Peer{peerOf(pA, 2), peerOf(pC, 3)}, nil) // pB leaves first
	r.s.SetPeers([]Peer{peerOf(pA, 2)}, nil)                // then pC: pB is forgotten
	if len(rp.gone) != 1 || rp.gone[pC] == nil {
		t.Fatalf("departed kept: %v", rp.gone)
	}
	r.s.SetPeers([]Peer{peerOf(pA, 2), peerOf(pB, 2)}, nil)
	if ans, _ := r.s.GotPing(pB, oldB, netip.AddrPort{}); !ans {
		t.Fatal("a forgotten departed peer kept its floor")
	}
}

// Pings carry the sender's stamp: the clock in nanoseconds, one more than
// the previous stamp when the clock stands still.
func TestPingsCarryStamp(t *testing.T) {
	r := newRig(Config{})
	r.s.SetPeers([]Peer{peerOf(pA, 1, "192.0.2.1:1", "192.0.2.2:1")}, nil)
	ps := r.s.Pings(true)
	now := uint64(r.clk.Now().UnixNano())
	for i, p := range ps {
		if p.TxID.stamp() != now+uint64(i) || p.TxID[0] == 0 {
			t.Fatalf("ping %d: %x at %d", i, p.TxID, now)
		}
	}
}

// A sender whose clock is stepped back an hour keeps being answered: its
// stamps grow by the time elapsed between pings (at least 1 ns), so its
// pings keep moving the window instead of crowding into it.
func TestStampSurvivesClockStepBack(t *testing.T) {
	r := newReplayRig()
	t0 := r.clk.Now()
	send := func(at time.Time, n byte) bool {
		tx := TxID{n}
		binary.BigEndian.PutUint64(tx[4:], r.sender.stamp(at))
		ans, _ := r.s.GotPing(pA, tx, netip.AddrPort{})
		return ans
	}
	if !send(t0, 1) {
		t.Fatal("first ping")
	}
	back := t0.Add(-time.Hour)
	for i := range 400 {
		if !send(back.Add(time.Duration(i)*DefaultPingInterval), byte(i)) {
			t.Fatalf("ping %d after the step back refused", i)
		}
	}
	if got, want := r.sender.last, uint64(t0.UnixNano())+1+399*uint64(DefaultPingInterval); got != want {
		t.Fatalf("stamp %d, want %d", got, want)
	}
}

// fresh has pA send a ping now from src; it reports whether it was
// answered.
func (r *replayRig) fresh(src netip.AddrPort) bool {
	r.n++
	tx := TxID{r.n}
	binary.BigEndian.PutUint64(tx[4:], r.sender.stamp(r.clk.Now()))
	ans, _ := r.s.GotPing(pA, tx, src)
	return ans
}

// host is a spoofed source: host i on port port.
func host(i int, port uint16) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}), port)
}

// The gate probe that bypassed the first limiter: every 100 ms, 5 fresh
// pings from victim x, then one from each of DefaultMaxLearned decoys,
// which evict x from the learned set (dropping its addrState). Over 60 s
// x still draws at most replyBurst pongs plus one a second, and no more
// of our pings than it drew pongs.
func TestReplyLimitSurvivesEviction(t *testing.T) {
	r := newReplayRig()
	x := host(1, 1000)
	pongs, pings := 0, 0
	for range 600 {
		for range 5 {
			if r.fresh(x) {
				pongs++
			}
		}
		for i := range DefaultMaxLearned {
			r.fresh(host(100+i, 1000))
		}
		for _, p := range r.s.Pings(false) {
			if p.To.Addr() == x.Addr() {
				pings++
			}
		}
		r.clk.Advance(100 * time.Millisecond)
	}
	if pongs > replyBurst+60 || pongs < 60 {
		t.Fatalf("x drew %d pongs in 60 s (limit %d)", pongs, replyBurst+60)
	}
	if pings > pongs {
		t.Fatalf("x drew %d pings for %d pongs", pings, pongs)
	}
}

// The limit is per source host: fresh pings from x on a new port each
// time share one budget.
func TestReplyLimitPerHost(t *testing.T) {
	r := newReplayRig()
	pongs, pings := 0, 0
	for i := range 600 {
		if r.fresh(host(1, uint16(1000+i))) {
			pongs++
		}
		for _, p := range r.s.Pings(false) {
			if p.To.Addr() == host(1, 0).Addr() {
				pings++
			}
		}
		r.s.Expire()
		r.clk.Advance(100 * time.Millisecond)
	}
	if pongs > replyBurst+60 || pongs < 60 {
		t.Fatalf("x drew %d pongs over 600 ports in 60 s (limit %d)", pongs, replyBurst+60)
	}
	// Every answered port is admitted and pinged back once; while admitted
	// (at most DefaultMaxLearned ports at a time) it is pinged each round.
	if limit := pongs + DefaultMaxLearned*int(time.Minute/DefaultPingInterval); pings > limit {
		t.Fatalf("x drew %d pings for %d pongs (limit %d)", pings, pongs, limit)
	}
	t.Logf("600 ports in 60 s: %d pongs, %d pings to host x", pongs, pings)
}

// A source that stops being accepted (its CallMeMaybe entry replaced) and
// is wiped by Reset keeps its spent budget: after the burst only what
// the elapsed time paid off is answered, on any port.
func TestReplyLimitSurvivesPruneAndReset(t *testing.T) {
	r := newReplayRig()
	x := host(1, 1000)
	if !r.s.GotCallMeMaybe(pA, []netip.AddrPort{x}) {
		t.Fatal("CallMeMaybe refused")
	}
	for i := range replyBurst {
		if !r.fresh(x) {
			t.Fatalf("listed unverified x: ping %d of the burst refused", i)
		}
	}
	if r.fresh(x) {
		t.Fatal("ping over the burst answered")
	}
	r.clk.Advance(DefaultCallMeMaybeSpacing)
	if !r.s.GotCallMeMaybe(pA, []netip.AddrPort{host(2, 1000)}) { // prunes x
		t.Fatal("second CallMeMaybe refused")
	}
	r.s.Reset()
	answered := 0
	for i := range replyBurst {
		if r.fresh(host(1, uint16(2000+i))) {
			answered++
		}
	}
	if want := int(DefaultCallMeMaybeSpacing / replyEvery); answered != want {
		t.Fatalf("after prune and Reset: %d answered, want %d (paid off by elapsed time)", answered, want)
	}
	// A new disco key (its replay memory starts afresh) buys no new burst.
	r.s.SetPeers([]Peer{peerOf(pA, 2, r.c1.String())}, nil)
	r.sender = NewReplay()
	r.clk.Advance(replyEvery)
	answered = 0
	for i := range replyBurst {
		if r.fresh(host(1, uint16(3000+i))) {
			answered++
		}
	}
	if answered != 1 {
		t.Fatalf("after a disco-key change: %d answered, want 1", answered)
	}
}

// The limit tracks at most maxReplyHosts hosts still paying off pongs: a
// new host beyond them is refused (none is forgotten), a tracked one is
// still served, and once entries are paid off a new host fits again.
// The table is filled in-package, each host with one pong to pay off:
// the peer-wide budget (replyAllBurst) no longer lets maxReplyHosts
// hosts draw a pong in one instant, and a full table must still hold.
func TestReplyLimitTableBounded(t *testing.T) {
	r := newReplayRig()
	stamp := r.clk.Now()
	ping := func(src netip.AddrPort) bool {
		r.n++
		stamp = stamp.Add(ReplayWindow / maxSeen * 2) // the sender's pings spread out: the replay memory has room
		ans, _ := r.s.GotPing(pA, sent(stamp, r.n), src)
		return ans
	}
	for i := range maxReplyHosts {
		r.s.peers[pA].replies.hosts[host(i, 1000).Addr()] = r.clk.Now().Add(replyEvery)
	}
	if ping(host(maxReplyHosts, 1000)) {
		t.Fatal("a host beyond maxReplyHosts answered")
	}
	if !ping(host(0, 1000)) {
		t.Fatal("a tracked host within its burst refused while the table is full")
	}
	r.clk.Advance(replyEvery)
	if !ping(host(maxReplyHosts, 1000)) {
		t.Fatal("a new host refused after the table's entries were paid off")
	}
	if n := len(r.s.peers[pA].replies.hosts); n > maxReplyHosts {
		t.Fatalf("%d hosts tracked", n)
	}
}

// A genuine peer's first round pings every endpoint of ours (up to
// wire.MaxEndpoints) at once from one address our ping-back has not
// verified yet: none of those pings loses its pong, and once our
// ping-back's pong verifies the address it is not limited at all.
func TestGenuineFirstRoundNotLimited(t *testing.T) {
	r := newReplayRig()
	for i := range wire.MaxEndpoints {
		if !r.fresh(r.c1) {
			t.Fatalf("genuine first round: ping %d of %d refused", i, wire.MaxEndpoints)
		}
	}
	if ok, _ := r.s.GotPong(pA, pingTo(t, r.s.Pings(false), pA, r.c1), r.c1); !ok {
		t.Fatal("pong to our ping-back")
	}
	for i := range 2 * wire.MaxEndpoints {
		if !r.fresh(r.c1) {
			t.Fatalf("verified source: ping %d refused", i)
		}
	}
}

// Many peers leaving in one netmap update past maxGone: exactly the
// earliest to leave are forgotten, in one pass.
func TestReplayManyPeersLeaveAtOnce(t *testing.T) {
	r := newReplayRig()
	rp := r.s.cfg.Replay
	rp.maxGone = 3
	var ks []keys.NodePublic
	var all []Peer
	for i := range 5 {
		k := keys.NodePublicFromRaw32([32]byte{10 + byte(i)})
		ks, all = append(ks, k), append(all, peerOf(k, 1))
	}
	r.s.SetPeers(all, nil)
	r.s.SetPeers(all[1:], nil) // ks[0] leaves first
	r.s.SetPeers(all[2:], nil) // then ks[1]
	r.s.SetPeers(nil, nil)     // then the other three at once: five gone, two too many
	if len(rp.gone) != 3 || rp.gone[ks[0]] != nil || rp.gone[ks[1]] != nil {
		t.Fatalf("departed kept: %v", slices.Collect(maps.Keys(rp.gone)))
	}
}

// What a withheld ping can still do (row 101): an undelivered genuine
// ping sent on from z is answered once (it is a first delivery, not a
// replay), z is never pong-verified or selected, and the same ping again
// is refused.
func TestWithheldPingsBounded(t *testing.T) {
	r := newReplayRig()
	for range 60 {
		r.genuine(t)
		r.n++
		held := TxID{r.n}
		binary.BigEndian.PutUint64(held[4:], r.sender.stamp(r.clk.Now()))
		r.s.GotPing(pA, held, r.z)
		if ans, _ := r.s.GotPing(pA, held, r.z); ans {
			t.Fatal("a withheld ping answered twice")
		}
		r.clk.Advance(DefaultPingInterval)
		r.s.Pings(false)
		r.s.Expire()
		if _, verified := r.s.Sources(pA); slices.Contains(verified, r.z) {
			t.Fatal("z verified")
		}
		if p := r.s.Path(pA, 1); p.Addr == r.z {
			t.Fatal("z selected")
		}
	}
}
