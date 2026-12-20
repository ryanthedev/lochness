package pathsel

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// spreadPinger has pA send fresh pings whose stamps are spread out (the
// sender's clock is its own: the receiver never compares it with its
// own), so the replay memory always has room and what refuses a ping is
// the reply budget, not maxSeen.
type spreadPinger struct {
	r     *replayRig
	stamp time.Time
	n     uint32
}

func newSpreadPinger(r *replayRig) *spreadPinger { return &spreadPinger{r: r, stamp: r.clk.Now()} }

func (p *spreadPinger) tx() TxID {
	p.n++
	p.stamp = p.stamp.Add(ReplayWindow/maxSeen*2 + time.Millisecond)
	var tx TxID
	binary.BigEndian.PutUint32(tx[:4], p.n)
	binary.BigEndian.PutUint64(tx[4:], uint64(p.stamp.UnixNano()))
	return tx
}

func (p *spreadPinger) ping(src netip.AddrPort) bool {
	ans, _ := p.r.s.GotPing(pA, p.tx(), src)
	return ans
}

// limitedRig is a rig whose spoofed host z has spent its burst, so its
// next fresh ping is refused by the reply limit, plus its pinger.
func limitedRig(tb testing.TB) (*replayRig, *spreadPinger) {
	r := newReplayRig()
	p := newSpreadPinger(r)
	for range replyBurst {
		if !p.ping(r.z) {
			tb.Fatal("z's burst refused")
		}
	}
	if p.ping(r.z) {
		tb.Fatal("z's ping over its burst answered")
	}
	if !p.ping(r.c1) { // the replay memory still takes fresh pings: the next refusal is the limit's
		tb.Fatal("a fresh ping from another host refused")
	}
	return r, p
}

// DW-8.1 (task 40a): a fresh ping from an unverified source over its
// reply limit is refused without allocating, from a source with history
// (z) and from sources never seen (new ports of z's host, one per ping:
// each would have had an addrState allocated before the refusal).
func TestP3_DW_8_1_RefusedPingAllocatesNothing(t *testing.T) {
	r, p := limitedRig(t)
	const runs = 1000
	for _, newPorts := range []bool{false, true} {
		txs, srcs := make([]TxID, runs+1), make([]netip.AddrPort, runs+1)
		for i := range txs {
			txs[i], srcs[i] = p.tx(), r.z
			if newPorts {
				srcs[i] = netip.AddrPortFrom(r.z.Addr(), uint16(10000+i))
			}
		}
		i := 0
		if n := testing.AllocsPerRun(runs, func() {
			if ans, _ := r.s.GotPing(pA, txs[i], srcs[i]); ans {
				t.Fatal("a rate-limited ping answered")
			}
			i++
		}); n != 0 {
			t.Fatalf("refused ping (new ports %v): %v allocs/op, want 0", newPorts, n)
		}
	}
	if acc, _ := r.s.Sources(pA); slices.ContainsFunc(acc, func(a netip.AddrPort) bool { return a.Port() >= 10000 }) {
		t.Fatalf("a refused source was admitted: %v", acc)
	}
	if n := len(r.s.peers[pA].addrs); n > 2 {
		t.Fatalf("%d addresses have history after the refused flood", n)
	}
}

// BenchmarkGotPingRateLimited is DW-8.1: GotPing for an unverified source
// over its reply limit (a spoofed flood). It must report 0 allocs/op.
func BenchmarkGotPingRateLimited(b *testing.B) {
	r, p := limitedRig(b)
	txs := make([]TxID, b.N)
	for i := range txs {
		txs[i] = p.tx()
	}
	// Each ping comes from a port of z's host that was never answered or
	// admitted: the refusal path for an unknown source (ports repeat after
	// 50000, but a refused source leaves no history).
	srcs := make([]netip.AddrPort, 50000)
	for i := range srcs {
		srcs[i] = netip.AddrPortFrom(r.z.Addr(), uint16(10000+i))
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		r.s.GotPing(pA, txs[i], srcs[i%len(srcs)])
	}
}

// DW-8.2 (task 40b): 256 spoofed source hosts each sending 64 fresh pings
// within one second draw at most the per-peer burst plus the per-peer
// rate in total (16384 before), then at most the per-peer rate; a
// verified source is answered throughout.
func TestP3_DW_8_2_ManySpoofedHostsShareOneBudget(t *testing.T) {
	r := newReplayRig()
	p := newSpreadPinger(r)
	// Verify c1 first: its pongs are not limited.
	if !p.ping(r.c1) {
		t.Fatal("first ping from c1 refused")
	}
	if ok, _ := r.s.GotPong(pA, pingTo(t, r.s.Pings(false), pA, r.c1), r.c1); !ok {
		t.Fatal("pong from c1")
	}
	const hosts, each = maxReplyHosts, wire.MaxEndpoints
	step := time.Second / (hosts * each)
	answered, perHost := 0, map[netip.Addr]int{}
	verifiedRefused := 0
	for i := range each {
		for h := range hosts {
			src := host(h, uint16(1000+i))
			if p.ping(src) {
				answered++
				perHost[src.Addr()]++
			}
			r.clk.Advance(step)
		}
		if !p.ping(r.c1) {
			verifiedRefused++
		}
	}
	// Within the second: the burst, plus what the elapsed time paid off.
	if limit := replyAllBurst + int(time.Second/replyAllEvery); answered > limit || answered < replyAllBurst {
		t.Fatalf("%d hosts x %d pings in 1 s: %d answered, want %d..%d", hosts, each, answered, replyAllBurst, limit)
	}
	for a, n := range perHost {
		if n > replyBurst {
			t.Fatalf("host %v drew %d pongs, over its own burst %d", a, n, replyBurst)
		}
	}
	// Then the flood goes on for 10 s: at most the per-peer rate.
	after := 0
	for i := range 10 * hosts * each {
		if p.ping(host(i%hosts, uint16(2000+i/hosts))) {
			after++
		}
		r.clk.Advance(step)
	}
	if limit := int(10*time.Second/replyAllEvery) + 1; after > limit {
		t.Fatalf("10 s more of the flood: %d answered, want at most %d", after, limit)
	}
	if verifiedRefused != 0 {
		t.Fatalf("the verified source was refused %d times during the flood", verifiedRefused)
	}
	for range 3 * replyAllBurst {
		if !p.ping(r.c1) {
			t.Fatal("the verified source refused after the flood")
		}
	}
	t.Logf("%d spoofed hosts x %d pings in 1 s: %d pongs; the next 10 s: %d", hosts, each, answered, after)
}

// DW-8.2: a genuine first round (wire.MaxEndpoints pings from one
// unverified address at once) is answered in full under the per-peer
// budget, and so is a second one from another host before any pong
// (two rounds fit replyAllBurst).
func TestP3_DW_8_2_GenuineRoundsFitThePeerBudget(t *testing.T) {
	r := newReplayRig()
	p := newSpreadPinger(r)
	for _, src := range []netip.AddrPort{r.c1, ap("[2001:db8::1]:1")} {
		for i := range wire.MaxEndpoints {
			if !p.ping(src) {
				t.Fatalf("round from %v: ping %d of %d refused", src, i, wire.MaxEndpoints)
			}
		}
	}
	// The budget is now spent: a third host is refused until it refills,
	// and a full round fits again within DefaultPingInterval.
	if p.ping(r.z) {
		t.Fatal("a third host answered with the peer budget spent")
	}
	r.clk.Advance(wire.MaxEndpoints * replyAllEvery)
	if wire.MaxEndpoints*replyAllEvery >= DefaultPingInterval {
		t.Fatalf("a round refills in %v, not within a ping interval", wire.MaxEndpoints*replyAllEvery)
	}
	for i := range wire.MaxEndpoints {
		if !p.ping(host(1, uint16(i+1))) {
			t.Fatalf("refilled round: ping %d refused", i)
		}
	}
}

// The peer budget survives what the per-host limit survives: a
// disco-key change (a new peer entry) and Reset.
func TestPeerBudgetSurvivesDiscoChangeAndReset(t *testing.T) {
	r := newReplayRig()
	p := newSpreadPinger(r)
	for i := range replyAllBurst {
		if !p.ping(host(i%4, uint16(i))) {
			t.Fatalf("ping %d of the peer burst refused", i)
		}
	}
	r.s.Reset()
	if p.ping(host(9, 1)) {
		t.Fatal("Reset bought a new peer burst")
	}
	r.s.SetPeers([]Peer{peerOf(pA, 2, r.c1.String())}, nil)
	r.sender = NewReplay()
	if p.ping(host(9, 1)) {
		t.Fatal("a disco-key change bought a new peer burst")
	}
}

// DW-8.3 (task 40c): one withheld genuine ping, released from two spoofed
// sources, or twice from one, is answered exactly once; released first
// while its source is over the reply limit it is refused, and then
// refused from anywhere (the replay memory took it): at most once.
func TestP3_DW_8_3_WithheldPingAnsweredOnce(t *testing.T) {
	z2 := ap("192.0.2.67:7")
	for name, srcs := range map[string][]netip.AddrPort{
		"two sources":    {ap("192.0.2.66:7"), z2},
		"twice from one": {ap("192.0.2.66:7"), ap("192.0.2.66:7")},
		"from many":      {ap("192.0.2.66:7"), z2, ap("[2001:db8::66]:7"), ap("192.0.2.66:8"), {}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newReplayRig()
			r.genuine(t)
			r.clk.Advance(DefaultPingInterval)
			r.n++
			held := TxID{r.n}
			binary.BigEndian.PutUint64(held[4:], r.sender.stamp(r.clk.Now()))
			r.clk.Advance(time.Minute) // withheld while the peer is silent
			answers := 0
			for _, src := range srcs {
				if ans, _ := r.s.GotPing(pA, held, src); ans {
					answers++
				}
			}
			if answers != 1 {
				t.Fatalf("withheld ping released from %v answered %d times, want once", srcs, answers)
			}
		})
	}
	r, p := limitedRig(t)
	held := p.tx()
	if ans, _ := r.s.GotPing(pA, held, r.z); ans {
		t.Fatal("a release from a limited source answered")
	}
	if ans, _ := r.s.GotPing(pA, held, z2); ans {
		t.Fatal("a ping refused by the limit answered from another source")
	}
}
