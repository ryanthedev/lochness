package pathsel

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
)

// Every test runs on a fake clock with sequential TxIDs; no sockets.

var (
	pA = keys.NodePublicFromRaw32([32]byte{1})
	pB = keys.NodePublicFromRaw32([32]byte{2})
)

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

type rig struct {
	clk *clock.Fake
	s   *Selector
	n   byte
}

func newRig(cfg Config) *rig {
	r := &rig{clk: clock.NewFake(time.Unix(1e9, 0))}
	cfg.Clock = r.clk
	cfg.NewTxID = func() TxID { r.n++; return TxID{r.n} }
	r.s = New(cfg)
	return r
}

func peerOf(k keys.NodePublic, disco byte, cands ...string) Peer {
	p := Peer{Key: k, Disco: [32]byte{disco}}
	for _, c := range cands {
		p.Candidates = append(p.Candidates, ap(c))
	}
	return p
}

// pingTo is the TxID of the ping in ps to to.
func pingTo(t *testing.T, ps []Ping, k keys.NodePublic, to netip.AddrPort) TxID {
	t.Helper()
	tx, ok := findPing(ps, k, to)
	if !ok {
		t.Fatalf("no ping to %v in %+v", to, ps)
	}
	return tx
}

func findPing(ps []Ping, k keys.NodePublic, to netip.AddrPort) (TxID, bool) {
	for _, p := range ps {
		if p.Peer == k && p.To == to {
			return p.TxID, true
		}
	}
	return TxID{}, false
}

// nextPing advances the clock a ping interval at a time (a direct peer's
// other targets wait for a full round, at most UpgradeInterval) until a
// round pings to, and returns that ping's TxID.
func (r *rig) nextPing(t *testing.T, k keys.NodePublic, to netip.AddrPort) TxID {
	t.Helper()
	for range DefaultUpgradeInterval/DefaultPingInterval + 1 {
		r.clk.Advance(DefaultPingInterval)
		if tx, ok := findPing(r.s.Pings(false), k, to); ok {
			return tx
		}
	}
	t.Fatalf("no ping to %v within %v", to, DefaultUpgradeInterval)
	return TxID{}
}

func TestDefaults(t *testing.T) {
	r := newRig(Config{})
	if r.s.cfg.MaxLearned != DefaultMaxLearned || r.s.cfg.PingInterval != DefaultPingInterval || r.s.cfg.Trust != DefaultTrust {
		t.Fatalf("config %+v", r.s.cfg)
	}
}

// Every target is pinged at once, then again after PingInterval; through
// the relay only when asked; an unknown peer has no path but the relay.
func TestPingsSchedule(t *testing.T) {
	r := newRig(Config{})
	r.s.SetPeers([]Peer{peerOf(pA, 1, "192.0.2.1:1", "192.0.2.2:1")}, nil)
	ps := r.s.Pings(true)
	if len(ps) != 3 {
		t.Fatalf("pings %+v", ps)
	}
	pingTo(t, ps, pA, netip.AddrPort{})
	if ps := r.s.Pings(true); len(ps) != 0 {
		t.Fatalf("pinged again at once: %+v", ps)
	}
	r.clk.Advance(DefaultPingInterval)
	if ps := r.s.Pings(false); len(ps) != 2 {
		t.Fatalf("after the interval: %+v", ps)
	}
	if p := r.s.Path(pB, 0); p.Kind != None {
		t.Fatalf("unknown peer %+v", p)
	}
	if p := r.s.Path(pB, 900); p != (Path{Kind: DERP, Region: 900}) {
		t.Fatalf("unknown peer with a relay %+v", p)
	}
	if a, v := r.s.Sources(pB); a != nil || v != nil {
		t.Fatal("unknown peer has sources")
	}
}

// A pong to an outstanding ping verifies its observed source and gives
// the direct path the lowest latency; a pong counts once; a late pong
// (after PingInterval) counts for nothing; an idle peer's direct path is
// pinged alone; the path lapses after IdleTrust, falling back to the
// relay; a relayed pong dates the relay path.
func TestPongsAndPath(t *testing.T) {
	r := newRig(Config{})
	c1, c2 := ap("192.0.2.1:1"), ap("192.0.2.2:1")
	r.s.SetPeers([]Peer{peerOf(pA, 1, c1.String(), c2.String())}, nil)
	ps := r.s.Pings(true)
	r.clk.Advance(30 * time.Millisecond)
	if ok, changed := r.s.GotPong(pA, pingTo(t, ps, pA, c1), c1); !ok || !changed {
		t.Fatalf("pong: %v %v", ok, changed)
	}
	if ok, _ := r.s.GotPong(pA, pingTo(t, ps, pA, c1), c1); ok {
		t.Fatal("replayed pong counted")
	}
	r.clk.Advance(10 * time.Millisecond)
	if ok, changed := r.s.GotPong(pA, pingTo(t, ps, pA, c2), c2); !ok || !changed {
		t.Fatal("second pong")
	}
	if ok, changed := r.s.GotPong(pA, pingTo(t, ps, pA, netip.AddrPort{}), netip.AddrPort{}); !ok || changed {
		t.Fatal("relayed pong")
	}
	if p := r.s.Path(pA, 900); p.Kind != Direct || p.Addr != c1 || p.Latency != 30*time.Millisecond {
		t.Fatalf("path %+v, want the faster c1", p)
	}
	if _, v := r.s.Sources(pA); !slices.Equal(v, []netip.AddrPort{c1, c2}) {
		t.Fatalf("verified %v", v)
	}
	// A second pong for c1 changes nothing structural.
	r.clk.Advance(DefaultPingInterval)
	ps = r.s.Pings(false)
	if _, changed := r.s.GotPong(pA, pingTo(t, ps, pA, c1), c1); changed {
		t.Fatal("re-verification reported as a change")
	}
	r.clk.Advance(DefaultPingInterval)
	late := r.s.Pings(false) // only the direct path c1 (an idle peer's other targets wait)
	if _, ok := findPing(late, pA, c2); ok {
		t.Fatalf("idle direct peer's other target pinged: %+v", late)
	}
	r.clk.Advance(DefaultPingInterval)
	r.s.Pings(false) // forgets the late ones
	if ok, _ := r.s.GotPong(pA, pingTo(t, late, pA, c1), c1); ok {
		t.Fatal("late pong counted")
	}
	r.clk.Advance(DefaultIdleTrust)
	p := r.s.Path(pA, 900)
	if p.Kind != DERP || p.Region != 900 || p.LastPong.IsZero() {
		t.Fatalf("after Trust: %+v", p)
	}
	if p := r.s.Path(pA, 0); p.Kind != None {
		t.Fatalf("no relay: %+v", p)
	}
}

// Pongs from the wrong peer or for a peer that left do not count.
func TestPongWrongPeer(t *testing.T) {
	r := newRig(Config{})
	r.s.SetPeers([]Peer{peerOf(pA, 1, "192.0.2.1:1"), peerOf(pB, 2)}, nil)
	ps := r.s.Pings(false)
	tx := pingTo(t, ps, pA, ap("192.0.2.1:1"))
	if ok, _ := r.s.GotPong(pB, tx, ap("192.0.2.1:1")); ok {
		t.Fatal("pong under another peer's key")
	}
	r.s.SetPeers([]Peer{peerOf(pB, 2)}, nil)
	if ok, _ := r.s.GotPong(pA, tx, ap("192.0.2.1:1")); ok {
		t.Fatal("pong for a peer that left")
	}
}

// DW-5.6: a pong from a source that is not a candidate (the peer's reply
// left from another address) admits that source as pong-verified, and it
// becomes the direct path.
func TestDW_5_6_PongFromUnlistedSource(t *testing.T) {
	r := newRig(Config{})
	c1, x := ap("192.0.2.1:1"), ap("198.51.100.9:30001")
	r.s.SetPeers([]Peer{peerOf(pA, 1, c1.String())}, nil)
	ps := r.s.Pings(false)
	if ok, changed := r.s.GotPong(pA, pingTo(t, ps, pA, c1), x); !ok || !changed {
		t.Fatal("pong from x")
	}
	acc, ver := r.s.Sources(pA)
	if !slices.Equal(acc, []netip.AddrPort{c1, x}) || !slices.Equal(ver, []netip.AddrPort{x}) {
		t.Fatalf("accepted %v verified %v", acc, ver)
	}
	if p := r.s.Path(pA, 0); p.Kind != Direct || p.Addr != x {
		t.Fatalf("path %+v", p)
	}
}

// DW-5.6: a first-seen ping from an unlisted source admits it as
// ping-only and answers; the same TxID again (a replay, here from another
// address) is neither answered nor admitted; a relayed ping is answered
// and admits nothing; a ping from an unverified source makes it due for
// our ping at once, at most once per pingBackSpacing.
func TestDW_5_6_PingsAdmitAndReplays(t *testing.T) {
	r := newRig(Config{})
	c1, x, z := ap("192.0.2.1:1"), ap("198.51.100.9:30001"), ap("192.0.2.66:7")
	r.s.SetPeers([]Peer{peerOf(pA, 1, c1.String())}, nil)
	r.s.Pings(false)
	if ans, adm := r.s.GotPing(pB, TxID{9}, x); ans || adm {
		t.Fatal("ping from an unknown peer answered")
	}
	if ans, adm := r.s.GotPing(pA, TxID{1, 1}, x); !ans || !adm {
		t.Fatal("first ping from x")
	}
	if ans, adm := r.s.GotPing(pA, TxID{1, 1}, z); ans || adm {
		t.Fatal("replayed ping answered")
	}
	if acc, _ := r.s.Sources(pA); slices.Contains(acc, z) || !slices.Contains(acc, x) {
		t.Fatalf("accepted %v", acc)
	}
	if ans, adm := r.s.GotPing(pA, TxID{1, 2}, netip.AddrPort{}); !ans || adm {
		t.Fatal("relayed ping")
	}
	// x is due now (new), and c1 too: the ping from the candidate.
	if ans, adm := r.s.GotPing(pA, TxID{1, 3}, c1); !ans || adm {
		t.Fatal("ping from a candidate")
	}
	ps := r.s.Pings(false)
	pingTo(t, ps, pA, x)
	pingTo(t, ps, pA, c1)
	// Within pingBackSpacing a further ping does not make c1 due again.
	r.s.GotPing(pA, TxID{1, 4}, c1)
	if ps := r.s.Pings(false); len(ps) != 0 {
		t.Fatalf("pinged back twice within the spacing: %+v", ps)
	}
	r.clk.Advance(pingBackSpacing)
	r.s.GotPing(pA, TxID{1, 5}, c1)
	pingTo(t, r.s.Pings(false), pA, c1)
	// A verified source is not pinged back.
	ps = r.s.Pings(false)
	r.clk.Advance(DefaultPingInterval)
	ps = r.s.Pings(false)
	r.s.GotPong(pA, pingTo(t, ps, pA, c1), c1)
	r.clk.Advance(2 * pingBackSpacing)
	r.s.GotPing(pA, TxID{1, 6}, c1)
	if ps := r.s.Pings(false); len(ps) != 0 {
		t.Fatalf("verified source pinged back: %+v", ps)
	}
}

// DW-5.6: the learned set never exceeds MaxLearned. A flood of ping-only
// sources evicts the oldest ping-only one, never a pong-verified one;
// with only pong-verified sources left, a ping-only source is refused
// (not answered), while a pong-verified newcomer evicts the oldest
// verified one.
func TestDW_5_6_LearnedBound(t *testing.T) {
	r := newRig(Config{MaxLearned: 3})
	r.s.SetPeers([]Peer{peerOf(pA, 1, "192.0.2.1:1")}, nil)
	src := func(i int) netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), 1)
	}
	verify := func(to, from netip.AddrPort) {
		t.Helper()
		if ok, _ := r.s.GotPong(pA, r.nextPing(t, pA, to), from); !ok {
			t.Fatal("pong")
		}
	}
	verify(ap("192.0.2.1:1"), src(1)) // learned, verified
	for i := 2; i < 40; i++ {         // a flood of ping-only sources
		if ans, adm := r.s.GotPing(pA, TxID{3, byte(i)}, src(i)); !ans || !adm {
			t.Fatalf("ping-only source %d refused", i)
		}
		if acc, _ := r.s.Sources(pA); len(acc) > 1+3 || !slices.Contains(acc, src(1)) {
			t.Fatalf("after %d: accepted %v", i, acc)
		}
	}
	acc, _ := r.s.Sources(pA)
	if !slices.Equal(acc, []netip.AddrPort{ap("192.0.2.1:1"), src(1), src(38), src(39)}) {
		t.Fatalf("accepted %v", acc)
	}
	verify(src(38), src(38))
	verify(src(39), src(39))
	if ans, adm := r.s.GotPing(pA, TxID{3, 100}, src(100)); ans || adm {
		t.Fatal("ping-only source admitted into a set of verified ones")
	}
	verify(ap("192.0.2.1:1"), src(101)) // verified newcomer: evicts src(1)
	acc, ver := r.s.Sources(pA)
	if !slices.Equal(acc, []netip.AddrPort{ap("192.0.2.1:1"), src(38), src(39), src(101)}) || len(ver) != 3 {
		t.Fatalf("accepted %v verified %v", acc, ver)
	}
}

// DW-5.6: a disco-key change, or the peer leaving, forgets what was
// learned; a candidate that is no longer listed loses its pongs and its
// outstanding pings; learned sources that become excluded or listed are
// dropped from the learned set.
func TestDW_5_6_SetPeersForgets(t *testing.T) {
	r := newRig(Config{})
	c1, x, y := ap("192.0.2.1:1"), ap("198.51.100.9:1"), ap("100.64.0.9:1")
	r.s.SetPeers([]Peer{peerOf(pA, 1, c1.String())}, nil)
	ps := r.s.Pings(false)
	r.s.GotPong(pA, pingTo(t, ps, pA, c1), c1)
	r.s.GotPing(pA, TxID{4, 1}, x)
	r.s.GotPing(pA, TxID{4, 2}, y)
	r.s.SetPeers([]Peer{peerOf(pA, 1, c1.String(), x.String())}, func(a netip.Addr) bool { return a == y.Addr() })
	if acc, ver := r.s.Sources(pA); !slices.Equal(acc, []netip.AddrPort{c1, x}) || !slices.Equal(ver, []netip.AddrPort{c1}) {
		t.Fatalf("accepted %v verified %v", acc, ver)
	}
	r.clk.Advance(DefaultPingInterval)
	ps = r.s.Pings(false)
	r.s.SetPeers([]Peer{peerOf(pA, 1, x.String())}, nil) // c1 unlisted
	if ok, _ := r.s.GotPong(pA, pingTo(t, ps, pA, c1), c1); ok {
		t.Fatal("pong for a ping to an unlisted candidate counted")
	}
	if p := r.s.Path(pA, 0); p.Kind != None {
		t.Fatalf("path through an unlisted candidate: %+v", p)
	}
	r.s.GotPing(pA, TxID{4, 3}, y)
	r.s.SetPeers([]Peer{peerOf(pA, 2, x.String())}, nil) // new disco key
	if acc, _ := r.s.Sources(pA); !slices.Equal(acc, []netip.AddrPort{x}) {
		t.Fatalf("after a disco-key change: %v", acc)
	}
	if ans, _ := r.s.GotPing(pA, TxID{4, 3}, x); !ans {
		t.Fatal("the old key's ping TxIDs still remembered")
	}
}

// xorshift is a deterministic generator (the pure set has no math/rand).
type xorshift uint64

func (x *xorshift) next(n int) int {
	*x ^= *x << 13
	*x ^= *x >> 7
	*x ^= *x << 17
	return int(uint64(*x) % uint64(n))
}

// DW-5.6 property: under random peer updates, pings, pongs (from pinged
// and other sources, with fresh, outstanding and replayed TxIDs), clock
// steps and (phase 6) CallMeMaybes, expiry, resets, re-probes and
// activity changes, every direct path Path selects is in the peer's
// accepted sources, the learned set stays within MaxLearned and the
// CallMeMaybe entries within MaxCallMeMaybe.
func TestDW_5_6_PropertySelectedIsAccepted(t *testing.T) {
	active := false
	r := newRig(Config{MaxLearned: 4, Active: func(keys.NodePublic) bool { return active }})
	rnd := xorshift(0x9e3779b97f4a7c15)
	addr := func() netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, byte(rnd.next(12))}), 1)
	}
	peers := []keys.NodePublic{pA, pB}
	var out []Ping
	for step := range 20000 {
		k := peers[rnd.next(2)]
		switch rnd.next(11) {
		case 0:
			var ps []Peer
			for i, pk := range peers {
				p := Peer{Key: pk, Disco: [32]byte{byte(i), byte(rnd.next(2))}}
				for range rnd.next(3) {
					p.Candidates = append(p.Candidates, addr())
				}
				ps = append(ps, p)
			}
			r.s.SetPeers(ps, func(a netip.Addr) bool { return a.As4()[3] == 11 })
		case 1:
			out = append(out, r.s.Pings(rnd.next(2) == 0)...)
		case 2:
			if len(out) > 0 {
				p := out[rnd.next(len(out))]
				src := p.To
				if rnd.next(2) == 0 {
					src = addr()
				}
				r.s.GotPong(p.Peer, p.TxID, src)
			}
		case 3:
			r.s.GotPing(k, TxID{byte(rnd.next(50))}, addr())
		case 4:
			r.clk.Advance(time.Duration(rnd.next(4000)) * time.Millisecond)
		case 5:
			r.s.GotPong(k, TxID{byte(rnd.next(250))}, addr())
		case 6: // phase 6: CallMeMaybe entries, expiry, rebind, re-probe, activity
			var es []netip.AddrPort
			for range rnd.next(20) {
				es = append(es, addr())
			}
			r.s.GotCallMeMaybe(k, es)
		case 7:
			r.s.Expire()
		case 8:
			if rnd.next(20) == 0 {
				r.s.Reset()
			} else {
				r.s.Reprobe()
			}
		case 9:
			active = !active
		case 10:
			r.s.CallMeMaybes()
		}
		for _, pk := range peers {
			acc, _ := r.s.Sources(pk)
			if p := r.s.Path(pk, 900); p.Kind == Direct && !slices.Contains(acc, p.Addr) {
				t.Fatalf("step %d: %v selected %v outside %v", step, pk, p.Addr, acc)
			}
			r.s.mu.Lock()
			if pp := r.s.peers[pk]; pp != nil && (len(pp.learned) > 4 || len(pp.cmm) > MaxCallMeMaybe) {
				t.Fatalf("step %d: %d learned, %d CallMeMaybe entries", step, len(pp.learned), len(pp.cmm))
			}
			r.s.mu.Unlock()
		}
	}
}

// pongAll answers every UDP ping in ps from its own address after rtt.
func (r *rig) pongAll(ps []Ping, rtt time.Duration) {
	r.clk.Advance(rtt)
	for _, p := range ps {
		r.s.GotPong(p.Peer, p.TxID, p.To)
	}
}

// Phase 6 schedule: without a direct path every target is pinged each
// PingInterval; once direct, only the path is pinged, every
// HeartbeatInterval while the peer is active and every PingInterval while
// it is idle; the other targets wait for UpgradeInterval.
func TestScheduleDirectPeer(t *testing.T) {
	active := false
	r := newRig(Config{Active: func(keys.NodePublic) bool { return active }})
	c1, c2 := ap("192.0.2.1:1"), ap("192.0.2.2:1")
	r.s.SetPeers([]Peer{peerOf(pA, 1, c1.String(), c2.String())}, nil)
	start := r.clk.Now()
	ps := r.s.Pings(false)
	if len(ps) != 2 {
		t.Fatalf("first round %+v", ps)
	}
	r.clk.Advance(5 * time.Millisecond)
	r.s.GotPong(pA, pingTo(t, ps, pA, c1), c1) // c1 direct; c2 never answers
	// last is the TxID of the last ping drawn.
	var last TxID
	targets := func() []netip.AddrPort {
		var out []netip.AddrPort
		for _, p := range r.s.Pings(false) {
			out, last = append(out, p.To), p.TxID
		}
		return out
	}
	r.clk.Advance(DefaultHeartbeatInterval)
	if got := targets(); len(got) != 0 {
		t.Fatalf("idle peer pinged after a heartbeat interval: %v", got)
	}
	active = true
	if got := targets(); !slices.Equal(got, []netip.AddrPort{c1}) {
		t.Fatalf("active heartbeat: %v", got)
	}
	r.clk.Advance(DefaultHeartbeatInterval - time.Millisecond)
	if got := targets(); len(got) != 0 {
		t.Fatalf("heartbeat too early: %v", got)
	}
	active = false
	for r.clk.Now().Sub(start)+DefaultPingInterval < DefaultUpgradeInterval {
		r.clk.Advance(DefaultPingInterval)
		got := targets()
		if !slices.Equal(got, []netip.AddrPort{c1}) {
			t.Fatalf("idle round at %v: %v", r.clk.Now().Sub(start), got)
		}
		r.clk.Advance(time.Millisecond)
		r.s.GotPong(pA, last, c1) // the last ping drawn was c1's
	}
	r.clk.Advance(DefaultPingInterval)
	if got := targets(); !slices.Contains(got, c2) {
		t.Fatalf("no upgrade round: %v", got)
	}
}

// DW-6.3 basis: an active peer's direct path that stops answering falls
// back to the relay DefaultTrust after its last pong, within the 10 s
// budget; an idle one only after DefaultIdleTrust.
func TestExpiryFallsBack(t *testing.T) {
	active := true
	r := newRig(Config{Active: func(keys.NodePublic) bool { return active }})
	c1 := ap("192.0.2.1:1")
	r.s.SetPeers([]Peer{peerOf(pA, 1, c1.String())}, nil)
	r.pongAll(r.s.Pings(false), time.Millisecond)
	r.clk.Advance(DefaultTrust)
	if p := r.s.Path(pA, 900); p.Kind != Direct {
		t.Fatalf("at Trust: %+v", p)
	}
	r.clk.Advance(time.Millisecond)
	if p := r.s.Path(pA, 900); p.Kind != DERP {
		t.Fatalf("after Trust, active: %+v", p)
	}
	if DefaultTrust+DefaultHeartbeatInterval >= 10*time.Second {
		t.Fatalf("Trust %v + heartbeat %v exceeds the 10 s failover budget", DefaultTrust, DefaultHeartbeatInterval)
	}
	active = false
	r.s.Reset()
	r.pongAll(r.s.Pings(false), time.Millisecond)
	r.clk.Advance(DefaultIdleTrust)
	if p := r.s.Path(pA, 900); p.Kind != Direct {
		t.Fatalf("idle at IdleTrust: %+v", p)
	}
	r.clk.Advance(time.Millisecond)
	if p := r.s.Path(pA, 900); p.Kind != DERP {
		t.Fatalf("idle after IdleTrust: %+v", p)
	}
}

// Hysteresis between direct paths: the selected path is kept unless
// directSwitchCooldown has elapsed and another is faster by more than a
// tenth and more than switchMin (20 ms).
func TestHysteresisSwitchMargin(t *testing.T) {
	r := newRig(Config{})
	c1, c2 := ap("192.0.2.1:1"), ap("192.0.2.2:1")
	r.s.SetPeers([]Peer{peerOf(pA, 1, c1.String(), c2.String())}, nil)
	ps := r.s.Pings(false)
	r.clk.Advance(100 * time.Millisecond)
	r.s.GotPong(pA, pingTo(t, ps, pA, c1), c1)
	r.clk.Advance(time.Millisecond)
	r.s.GotPong(pA, pingTo(t, ps, pA, c2), c2) // 101 ms
	if p := r.s.Path(pA, 0); p.Addr != c1 {
		t.Fatalf("first selection %+v", p)
	}
	// set gives c1 and c2 fresh pongs with these latencies.
	set := func(now time.Time, l1, l2 time.Duration) {
		r.s.mu.Lock()
		defer r.s.mu.Unlock()
		r.s.peers[pA].addrs[c1] = &addrState{lastPong: now, latency: l1, streak: 1}
		r.s.peers[pA].addrs[c2] = &addrState{lastPong: now, latency: l2, streak: 1}
	}

	// (b) >20ms & >10% better within 30s cooldown does not flap.
	r.clk.Advance(directSwitchCooldown - time.Second)
	set(r.clk.Now(), 100*time.Millisecond, 30*time.Millisecond)
	if p := r.s.Path(pA, 0); p.Addr != c1 {
		t.Fatalf("switched within cooldown to %v, want %v", p.Addr, c1)
	}

	// (a) After cooldown: <20ms delta does not flap even when >10% faster,
	// and <=10% faster does not flap even when >20ms delta.
	r.clk.Advance(time.Second) // now at directSwitchCooldown
	for _, c := range []struct {
		l1, l2 time.Duration
		desc   string
	}{
		{50 * time.Millisecond, 35 * time.Millisecond, "30% faster but 15ms < 20ms"},
		{25 * time.Millisecond, 5 * time.Millisecond, "80% faster but exactly 20ms (not > 20ms)"},
		{300 * time.Millisecond, 275 * time.Millisecond, "25ms faster but 8.3% <= 10%"},
	} {
		set(r.clk.Now(), c.l1, c.l2)
		if p := r.s.Path(pA, 0); p.Addr != c1 {
			t.Fatalf("%s: switched to %v, want %v", c.desc, p.Addr, c1)
		}
	}

	// (c) >20ms & >10% better after 30s cooldown switches, and restarts cooldown.
	set(r.clk.Now(), 100*time.Millisecond, 75*time.Millisecond) // 25ms and 25% faster
	if p := r.s.Path(pA, 0); p.Addr != c2 {
		t.Fatalf("after cooldown with 25ms/25%% gain: selected %v, want %v", p.Addr, c2)
	}
	// Immediately after switching to c2, c1 being much faster does not flap back during cooldown.
	r.clk.Advance(directSwitchCooldown - time.Second)
	set(r.clk.Now(), 10*time.Millisecond, 100*time.Millisecond)
	if p := r.s.Path(pA, 0); p.Addr != c2 {
		t.Fatalf("flapped back within new cooldown to %v, want %v", p.Addr, c2)
	}
	// Once the new cooldown elapses, c1 wins.
	r.clk.Advance(time.Second)
	set(r.clk.Now(), 10*time.Millisecond, 100*time.Millisecond)
	if p := r.s.Path(pA, 0); p.Addr != c1 {
		t.Fatalf("after second cooldown: selected %v, want %v", p.Addr, c1)
	}
}

// (d) Switching from None, DERP, or an expired direct path to a direct path
// is always immediate (never delayed by directSwitchCooldown).
func TestHysteresisImmediateFromNoneDERPOrExpired(t *testing.T) {
	r := newRig(Config{Active: func(keys.NodePublic) bool { return true }})
	c1, c2 := ap("192.0.2.1:1"), ap("192.0.2.2:1")
	r.s.SetPeers([]Peer{peerOf(pA, 1, c1.String(), c2.String())}, nil)

	// None -> Direct is immediate.
	if p := r.s.Path(pA, 0); p.Kind != None {
		t.Fatalf("before pong: %+v", p)
	}
	ps := r.s.Pings(true)
	r.clk.Advance(20 * time.Millisecond)
	r.s.GotPong(pA, pingTo(t, ps, pA, c1), c1)
	if p := r.s.Path(pA, 0); p.Kind != Direct || p.Addr != c1 {
		t.Fatalf("None -> Direct: %+v", p)
	}

	// Expired direct path -> another direct path is immediate (well inside 30s cooldown).
	r.clk.Advance(DefaultTrust - time.Second)
	// Keep c2 fresh right before c1 expires.
	r.s.mu.Lock()
	r.s.peers[pA].addrs[c2] = &addrState{lastPong: r.clk.Now(), latency: 120 * time.Millisecond, streak: 1}
	r.s.mu.Unlock()
	r.clk.Advance(time.Second + time.Millisecond) // c1 is now expired; total elapsed < 10s << 30s
	if p := r.s.Path(pA, 900); p.Kind != Direct || p.Addr != c2 {
		t.Fatalf("expired direct -> c2: %+v", p)
	}

	// DERP -> Direct is immediate when c2 expires and a fresh direct path answers.
	r.clk.Advance(DefaultTrust + time.Millisecond)
	if p := r.s.Path(pA, 900); p.Kind != DERP {
		t.Fatalf("expected DERP after c2 expired: %+v", p)
	}
	c3 := ap("192.0.2.3:1")
	r.s.GotCallMeMaybe(pA, []netip.AddrPort{c3})
	ps = r.s.Pings(false)
	r.clk.Advance(10 * time.Millisecond)
	r.s.GotPong(pA, pingTo(t, ps, pA, c3), c3)
	if p := r.s.Path(pA, 900); p.Kind != Direct || p.Addr != c3 {
		t.Fatalf("DERP -> Direct: %+v", p)
	}
}

// Hysteresis against flapping: the first selection needs one pong, but a
// path that expired while selected needs two pongs in a row (an
// unanswered ping in between starts the count again) before it is
// selected again, and while it regains trust it is pinged every
// HeartbeatInterval.
func TestHysteresisRegain(t *testing.T) {
	r := newRig(Config{Active: func(keys.NodePublic) bool { return true }})
	c1 := ap("192.0.2.1:1")
	r.s.SetPeers([]Peer{peerOf(pA, 1, c1.String())}, nil)
	r.pongAll(r.s.Pings(false), time.Millisecond)
	if p := r.s.Path(pA, 900); p.Kind != Direct {
		t.Fatalf("one pong: %+v", p)
	}
	r.clk.Advance(DefaultTrust + time.Millisecond) // the path dies
	if p := r.s.Path(pA, 900); p.Kind != DERP {
		t.Fatalf("expired: %+v", p)
	}
	ps := r.s.Pings(false)
	r.pongAll(ps, time.Millisecond) // first pong back
	if p := r.s.Path(pA, 900); p.Kind != DERP {
		t.Fatalf("regained on one pong: %+v", p)
	}
	r.clk.Advance(DefaultHeartbeatInterval)
	ps = r.s.Pings(false)
	if _, ok := findPing(ps, pA, c1); !ok {
		t.Fatalf("regaining path not pinged at the heartbeat: %+v", ps)
	}
	r.clk.Advance(DefaultPingInterval) // unanswered: the streak ends
	ps = r.s.Pings(false)
	r.pongAll(ps, time.Millisecond)
	if p := r.s.Path(pA, 900); p.Kind != DERP {
		t.Fatalf("regained after an unanswered ping and one pong: %+v", p)
	}
	r.clk.Advance(DefaultHeartbeatInterval)
	r.pongAll(r.s.Pings(false), time.Millisecond)
	if p := r.s.Path(pA, 900); p.Kind != Direct || p.Addr != c1 {
		t.Fatalf("two pongs in a row: %+v", p)
	}
}

// DW-6.4 at pathsel: an accepted CallMeMaybe's entries become accepted
// sources and are due at once; the next one (after the spacing) replaces
// them; one within the spacing is refused; at most MaxCallMeMaybe entries
// count and repeats collapse; an unknown peer's is refused; a
// pong-verified entry is learned and outlives the CallMeMaybe's expiry,
// the others expire.
func TestCallMeMaybe(t *testing.T) {
	r := newRig(Config{})
	c1, e1, e2, e3 := ap("192.0.2.1:1"), ap("203.0.113.1:1"), ap("203.0.113.2:1"), ap("203.0.113.3:1")
	r.s.SetPeers([]Peer{peerOf(pA, 1, c1.String())}, nil)
	r.s.Pings(false)
	if !r.s.GotCallMeMaybe(pA, []netip.AddrPort{e1, e2, e1}) {
		t.Fatal("first CallMeMaybe refused")
	}
	if acc, _ := r.s.Sources(pA); !slices.Equal(acc, []netip.AddrPort{c1, e1, e2}) {
		t.Fatalf("accepted %v", acc)
	}
	ps := r.s.Pings(false)
	if len(ps) != 2 || pingTo(t, ps, pA, e1) == pingTo(t, ps, pA, e2) {
		t.Fatalf("entries not pinged at once: %+v", ps)
	}
	if r.s.GotCallMeMaybe(pA, []netip.AddrPort{e3}) {
		t.Fatal("a CallMeMaybe within the spacing accepted")
	}
	if r.s.GotCallMeMaybe(pB, []netip.AddrPort{e3}) {
		t.Fatal("an unknown peer's CallMeMaybe accepted")
	}
	r.clk.Advance(time.Millisecond)
	r.s.GotPong(pA, pingTo(t, ps, pA, e1), e1) // e1 verified: learned
	r.clk.Advance(DefaultCallMeMaybeSpacing)
	if !r.s.GotCallMeMaybe(pA, []netip.AddrPort{e3, e2}) {
		t.Fatal("CallMeMaybe after the spacing refused")
	}
	if acc, _ := r.s.Sources(pA); !slices.Equal(acc, []netip.AddrPort{c1, e3, e2, e1}) {
		t.Fatalf("after the replacement: %v", acc)
	}
	var many []netip.AddrPort
	for i := range 20 {
		many = append(many, netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, 0, byte(i)}), 1))
	}
	r.clk.Advance(DefaultCallMeMaybeSpacing)
	r.s.GotCallMeMaybe(pA, many)
	if acc, _ := r.s.Sources(pA); len(acc) != 1+MaxCallMeMaybe+1 {
		t.Fatalf("%d accepted from a 20-entry CallMeMaybe", len(acc))
	}
	r.clk.Advance(DefaultCallMeMaybeTTL)
	if r.s.Expire() {
		t.Fatal("expired at the TTL")
	}
	r.clk.Advance(time.Millisecond)
	if !r.s.Expire() {
		t.Fatal("no expiry after the TTL")
	}
	if acc, _ := r.s.Sources(pA); !slices.Equal(acc, []netip.AddrPort{c1, e1}) {
		t.Fatalf("after the CallMeMaybe expired: %v", acc)
	}
}

// A peer sending a CallMeMaybe naming MaxCallMeMaybe addresses every
// CallMeMaybeSpacing for a minute gets each entry pinged at most once per
// PingInterval (gate review: resetting every entry on each CallMeMaybe
// pinged them every spacing, 480 pings instead of at most 208).
func TestCallMeMaybeFloodSpacedPerEntry(t *testing.T) {
	r := newRig(Config{})
	r.s.SetPeers([]Peer{peerOf(pA, 1, "192.0.2.1:1")}, nil)
	var entries []netip.AddrPort
	for i := range MaxCallMeMaybe {
		entries = append(entries, netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}), 80))
	}
	last := map[netip.AddrPort]time.Time{}
	pings, accepted := 0, 0
	for range 600 { // 60 s in 100 ms steps
		if r.s.GotCallMeMaybe(pA, entries) {
			accepted++
		}
		for _, p := range r.s.Pings(true) {
			if !slices.Contains(entries, p.To) {
				continue
			}
			now := r.clk.Now()
			if at, ok := last[p.To]; ok && now.Sub(at) < DefaultPingInterval {
				t.Fatalf("%v pinged %v after its last ping", p.To, now.Sub(at))
			}
			last[p.To] = now
			pings++
		}
		r.s.Expire()
		r.clk.Advance(100 * time.Millisecond)
	}
	if accepted != 30 || pings > MaxCallMeMaybe*(1+int(time.Minute/DefaultPingInterval)) || len(last) != MaxCallMeMaybe {
		t.Fatalf("%d CallMeMaybes accepted, %d pings to %d entries", accepted, pings, len(last))
	}
}

// A direct peer's CallMeMaybe makes an entry due at once only when it was
// not pinged within PingInterval: one pinged 2 s earlier waits for the
// next full round, one pinged a ping interval earlier is pinged now.
func TestCallMeMaybeKeepsRecentEntrySchedule(t *testing.T) {
	r := newRig(Config{})
	c1, e1 := ap("192.0.2.1:1"), ap("203.0.113.1:1")
	r.s.SetPeers([]Peer{peerOf(pA, 1, c1.String())}, nil)
	r.pongAll(r.s.Pings(false), time.Millisecond)
	if p := r.s.Path(pA, 0); p.Kind != Direct || p.Addr != c1 {
		t.Fatalf("path %+v", p)
	}
	r.s.GotCallMeMaybe(pA, []netip.AddrPort{e1})
	pingTo(t, r.s.Pings(false), pA, e1)
	r.clk.Advance(DefaultCallMeMaybeSpacing)
	if !r.s.GotCallMeMaybe(pA, []netip.AddrPort{e1}) {
		t.Fatal("CallMeMaybe after the spacing refused")
	}
	if _, ok := findPing(r.s.Pings(false), pA, e1); ok {
		t.Fatal("an entry pinged 2 s ago was pinged again")
	}
	r.clk.Advance(DefaultPingInterval - DefaultCallMeMaybeSpacing)
	r.s.GotCallMeMaybe(pA, []netip.AddrPort{e1})
	ps := r.s.Pings(false)
	pingTo(t, ps, pA, e1)
	if _, ok := findPing(ps, pA, c1); !ok {
		t.Fatalf("the path's own ping missing: %+v", ps)
	}
}

// A peer without a direct path whose round pinged it over UDP is due for
// a CallMeMaybe while the relay is up, at most once per PingInterval; a
// direct peer, or a round without the relay, asks for none.
func TestCallMeMaybesRequested(t *testing.T) {
	r := newRig(Config{})
	c1 := ap("192.0.2.1:1")
	r.s.SetPeers([]Peer{peerOf(pA, 1, c1.String()), peerOf(pB, 2)}, nil)
	r.s.Pings(false)
	if got := r.s.CallMeMaybes(); len(got) != 0 {
		t.Fatalf("without the relay: %v", got)
	}
	r.clk.Advance(DefaultPingInterval)
	ps := r.s.Pings(true)
	if got := r.s.CallMeMaybes(); !slices.Equal(got, []keys.NodePublic{pA}) {
		t.Fatalf("want pA only (pB has no target): %v", got)
	}
	if got := r.s.CallMeMaybes(); len(got) != 0 {
		t.Fatalf("asked twice: %v", got)
	}
	r.s.Reprobe() // our endpoints changed: due again at once
	r.s.Pings(true)
	if got := r.s.CallMeMaybes(); len(got) != 1 {
		t.Fatalf("after Reprobe: %v", got)
	}
	r.clk.Advance(time.Millisecond)
	r.s.GotPong(pA, pingTo(t, ps, pA, c1), c1)
	r.clk.Advance(DefaultPingInterval)
	r.s.Pings(true)
	if got := r.s.CallMeMaybes(); len(got) != 0 {
		t.Fatalf("direct peer: %v", got)
	}
}

// Add-on (b): a ping-only learned source expires LearnedTTL after the
// last ping from it (a fresh ping restarts the count); a pong-verified
// one VerifiedTTL after its last pong. Expire reports the change.
func TestLearnedExpiry(t *testing.T) {
	r := newRig(Config{})
	c1, x, y := ap("192.0.2.1:1"), ap("198.51.100.1:1"), ap("198.51.100.2:1")
	r.s.SetPeers([]Peer{peerOf(pA, 1, c1.String())}, nil)
	r.s.GotPing(pA, TxID{1}, x)
	r.s.GotPing(pA, TxID{2}, y)
	ps := r.s.Pings(false)
	r.clk.Advance(time.Millisecond)
	r.s.GotPong(pA, pingTo(t, ps, pA, y), y) // y verified
	r.clk.Advance(DefaultLearnedTTL - time.Millisecond)
	r.s.GotPing(pA, TxID{3}, x) // refreshed
	r.clk.Advance(DefaultLearnedTTL)
	if r.s.Expire() {
		t.Fatal("expired at the TTL after a fresh ping")
	}
	r.clk.Advance(time.Millisecond)
	if !r.s.Expire() {
		t.Fatal("ping-only source not expired")
	}
	if acc, _ := r.s.Sources(pA); !slices.Equal(acc, []netip.AddrPort{c1, y}) {
		t.Fatalf("after the ping-only expiry: %v", acc)
	}
	r.clk.Advance(DefaultVerifiedTTL)
	if !r.s.Expire() {
		t.Fatal("stale verified source not expired")
	}
	if acc, _ := r.s.Sources(pA); !slices.Equal(acc, []netip.AddrPort{c1}) {
		t.Fatalf("after the verified expiry: %v", acc)
	}
	if r.s.Expire() {
		t.Fatal("nothing left to expire")
	}
}

// Reset (a socket rebind) forgets pongs, learned sources, CallMeMaybe
// entries and the selection but keeps the candidates and the replay memory;
// everything is due at once.
func TestReset(t *testing.T) {
	r := newRig(Config{})
	c1, x, e1 := ap("192.0.2.1:1"), ap("198.51.100.1:1"), ap("203.0.113.1:1")
	r.s.SetPeers([]Peer{peerOf(pA, 1, c1.String())}, nil)
	r.pongAll(r.s.Pings(true), time.Millisecond)
	r.s.GotPing(pA, TxID{1}, x)
	r.s.GotCallMeMaybe(pA, []netip.AddrPort{e1})
	r.s.Reset()
	if p := r.s.Path(pA, 900); p.Kind != DERP || !p.LastPong.IsZero() {
		t.Fatalf("path after Reset: %+v", p)
	}
	if acc, ver := r.s.Sources(pA); !slices.Equal(acc, []netip.AddrPort{c1}) || len(ver) != 0 {
		t.Fatalf("after Reset: %v %v", acc, ver)
	}
	if ps := r.s.Pings(true); len(ps) != 2 {
		t.Fatalf("not due at once: %+v", ps)
	}
	if ans, _ := r.s.GotPing(pA, TxID{1}, c1); ans {
		t.Fatal("replay memory forgotten by Reset")
	}
}

// A selected learned path evicted by a pong-verified newcomer (the set is
// full) is no longer selected; the newcomer is.
func TestSelectedLearnedEvicted(t *testing.T) {
	r := newRig(Config{MaxLearned: 1})
	c1, x, y := ap("192.0.2.1:1"), ap("198.51.100.1:1"), ap("198.51.100.2:1")
	r.s.SetPeers([]Peer{peerOf(pA, 1, c1.String())}, nil)
	ps := r.s.Pings(false)
	r.clk.Advance(time.Millisecond)
	r.s.GotPong(pA, pingTo(t, ps, pA, c1), x)
	if p := r.s.Path(pA, 0); p.Addr != x {
		t.Fatalf("path %+v", p)
	}
	r.s.GotPong(pA, r.nextPing(t, pA, x), y)
	if p := r.s.Path(pA, 0); p.Addr != y {
		t.Fatalf("after the eviction: %+v", p)
	}
}

// A single jitter spike on the active direct path is smoothed by EWMA and
// does not cause a path flap after directSwitchCooldown.
func TestDirectLatencyEWMAResistsSingleSpike(t *testing.T) {
	r := newRig(Config{})
	c1, c2 := ap("192.0.2.1:1"), ap("[2001:db8::1]:1")
	r.s.SetPeers([]Peer{peerOf(pA, 1, c1.String(), c2.String())}, nil)

	// Initial pongs: c1 = 20ms, c2 = 22ms -> c1 selected.
	ps := r.s.Pings(false)
	r.clk.Advance(20 * time.Millisecond)
	r.s.GotPong(pA, pingTo(t, ps, pA, c1), c1)
	r.clk.Advance(2 * time.Millisecond)
	r.s.GotPong(pA, pingTo(t, ps, pA, c2), c2)
	if p := r.s.Path(pA, 0); p.Addr != c1 {
		t.Fatalf("initial selection = %v, want %v", p.Addr, c1)
	}

	// Advance past directSwitchCooldown while keeping both paths verified.
	for range 6 {
		r.clk.Advance(5 * time.Second)
		ps = r.s.Pings(false)
		r.clk.Advance(20 * time.Millisecond)
		if tx, ok := findPing(ps, pA, c1); ok {
			r.s.GotPong(pA, tx, c1)
		}
		r.clk.Advance(2 * time.Millisecond)
		if tx, ok := findPing(ps, pA, c2); ok {
			r.s.GotPong(pA, tx, c2)
		}
	}

	// Now past cooldown (and c2 was just refreshed by the 30s full probe),
	// a single 120ms spike on c1 (EWMA -> (7*20+120)/8 = 32.5ms) is only
	// 10.5ms slower than c2 (22ms), below switchMin (20ms): no flap.
	r.clk.Advance(5 * time.Second)
	ps = r.s.Pings(false)
	r.clk.Advance(120 * time.Millisecond)
	r.s.GotPong(pA, pingTo(t, ps, pA, c1), c1)
	if p := r.s.Path(pA, 0); p.Addr != c1 {
		t.Fatalf("flapped to %v on single jitter spike, want %v", p.Addr, c1)
	}
}
