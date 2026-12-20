package pathsel

import (
	"net/netip"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
)

// DW-4.2: with IdleSleepAfter > 0, an idle peer probes normally until
// IdleSleepAfter elapses, then stops periodic UDP pings, DERP pings, and
// CallMeMaybe. Active peers never sleep; unrelated SetPeers updates do not
// wake a sleeping peer, whereas a disco-key change does. IdleSleepAfter == 0
// keeps legacy always-probe behavior.
func TestDW_4_2_IdleSleepStopsPingsAndCMM(t *testing.T) {
	active := false
	r := newRig(Config{
		IdleSleepAfter: DefaultIdleSleepAfter,
		Active:         func(k keys.NodePublic) bool { return k == pA && active },
	})
	c1 := ap("192.0.2.1:1")
	r.s.SetPeers([]Peer{peerOf(pA, 1, c1.String())}, nil)

	// Initial round probes UDP + DERP and queues CallMeMaybe.
	if ps := r.s.Pings(true); len(ps) != 2 {
		t.Fatalf("initial pings = %d, want 2", len(ps))
	}
	if ks := r.s.CallMeMaybes(); len(ks) != 1 || ks[0] != pA {
		t.Fatalf("initial CallMeMaybes = %v, want [pA]", ks)
	}

	// Just before IdleSleepAfter: still probes.
	r.clk.Advance(DefaultIdleSleepAfter - time.Second)
	if ps := r.s.Pings(true); len(ps) != 2 {
		t.Fatalf("pings before IdleSleepAfter = %d, want 2", len(ps))
	}

	// At IdleSleepAfter: CallMeMaybes (pending from the round above) and
	// Pings both suppress the sleeping peer.
	r.clk.Advance(time.Second)
	if ks := r.s.CallMeMaybes(); len(ks) != 0 {
		t.Fatalf("CallMeMaybes while sleeping = %v, want empty", ks)
	}
	r.clk.Advance(DefaultPingInterval)
	if ps := r.s.Pings(true); len(ps) != 0 {
		t.Fatalf("pings while sleeping = %+v, want empty", ps)
	}

	// SetPeers keeping the same disco key does not wake a sleeping peer.
	r.s.SetPeers([]Peer{peerOf(pA, 1, c1.String()), peerOf(pB, 2, "192.0.2.2:1")}, nil)
	ps := r.s.Pings(true)
	if _, ok := findPing(ps, pA, c1); ok {
		t.Fatalf("SetPeers woke sleeping pA: %+v", ps)
	}
	if _, ok := findPing(ps, pB, ap("192.0.2.2:1")); !ok {
		t.Fatalf("new peer pB not pinged: %+v", ps)
	}

	// Active callback prevents sleeping even after IdleSleepAfter.
	active = true
	if ps := r.s.Pings(false); len(ps) == 0 {
		t.Fatal("active peer did not probe")
	}
	active = false
	r.clk.Advance(DefaultPingInterval)
	if ps := r.s.Pings(false); len(ps) != 0 {
		// pB was added 5s ago, still awake; pA is sleeping again.
		if _, ok := findPing(ps, pA, c1); ok {
			t.Fatalf("pA probed after active became false: %+v", ps)
		}
	}

	// Disco-key change creates a fresh peer state and wakes it.
	r.s.SetPeers([]Peer{peerOf(pA, 9, c1.String())}, nil)
	if ps := r.s.Pings(false); len(ps) != 1 {
		t.Fatalf("disco-key change did not wake pA: %+v", ps)
	}
}

// DW-4.2: a sleeping peer wakes immediately on NoteActivity, authenticated
// UDP GotPing, authenticated DERP GotPing, GotCallMeMaybe, Reprobe, and
// Reset; refused pings and unknown-peer NoteActivity do not wake anything.
func TestDW_4_2_IdleSleepWakeOnNoteActivityPingCMMReprobe(t *testing.T) {
	r := newRig(Config{IdleSleepAfter: DefaultIdleSleepAfter})
	c1 := ap("192.0.2.1:1")
	r.s.SetPeers([]Peer{peerOf(pA, 1, c1.String())}, nil)
	r.s.Pings(true)
	r.s.CallMeMaybes()

	if r.s.NoteActivity(pB) {
		t.Fatal("unknown peer NoteActivity returned woke=true")
	}
	if r.s.NoteActivity(pA) {
		t.Fatal("awake peer NoteActivity returned woke=true")
	}

	putToSleep := func() {
		t.Helper()
		r.clk.Advance(DefaultIdleSleepAfter + DefaultPingInterval)
		if ps := r.s.Pings(true); len(ps) != 0 {
			t.Fatalf("not sleeping: %+v", ps)
		}
	}

	// 1. NoteActivity wakes immediately.
	putToSleep()
	if !r.s.NoteActivity(pA) {
		t.Fatal("NoteActivity on sleeping peer returned woke=false")
	}
	if ps := r.s.Pings(true); len(ps) != 2 {
		t.Fatalf("after NoteActivity: pings %+v", ps)
	}

	// 2. Authenticated UDP GotPing wakes immediately; replayed ping does not.
	putToSleep()
	tx1 := stampedTxAt(r.clk.Now(), 1)
	if ans, _ := r.s.GotPing(pA, tx1, c1); !ans {
		t.Fatal("fresh UDP ping refused")
	}
	if ps := r.s.Pings(true); len(ps) != 2 {
		t.Fatalf("after UDP GotPing: pings %+v", ps)
	}
	putToSleep()
	if ans, _ := r.s.GotPing(pA, tx1, c1); ans {
		t.Fatal("replayed UDP ping answered")
	}
	if ps := r.s.Pings(true); len(ps) != 0 {
		t.Fatalf("replayed ping woke peer: %+v", ps)
	}

	// 3. Authenticated DERP GotPing wakes immediately.
	putToSleep()
	if ans, _ := r.s.GotPing(pA, stampedTxAt(r.clk.Now(), 2), netip.AddrPort{}); !ans {
		t.Fatal("fresh DERP ping refused")
	}
	if ps := r.s.Pings(true); len(ps) != 2 {
		t.Fatalf("after DERP GotPing: pings %+v", ps)
	}

	// 4. GotCallMeMaybe wakes immediately.
	putToSleep()
	if !r.s.GotCallMeMaybe(pA, []netip.AddrPort{c1}) {
		t.Fatal("GotCallMeMaybe refused")
	}
	if ps := r.s.Pings(false); len(ps) != 1 {
		t.Fatalf("after GotCallMeMaybe: pings %+v", ps)
	}

	// 5. Reprobe wakes immediately.
	putToSleep()
	r.s.Reprobe()
	if ps := r.s.Pings(false); len(ps) != 1 {
		t.Fatalf("after Reprobe: pings %+v", ps)
	}

	// 6. Reset wakes immediately.
	putToSleep()
	r.s.Reset()
	if ps := r.s.Pings(false); len(ps) != 1 {
		t.Fatalf("after Reset: pings %+v", ps)
	}
}

func stampedTxAt(now time.Time, n byte) TxID {
	var tx TxID
	tx[0] = n
	ns := uint64(now.UnixNano())
	for i := range 8 {
		tx[11-i] = byte(ns >> (8 * i))
	}
	return tx
}

// DW-4.2: NextDue returns the earliest scheduled ping, CallMeMaybe, trust
// expiry, outstanding expiry, or learned/CMM TTL expiry, and returns
// (zero, false) when every peer is idle-sleeping and nothing is expiring.
func TestDW_4_2_NextDueIdleAndActive(t *testing.T) {
	active := false
	r := newRig(Config{
		IdleSleepAfter: DefaultIdleSleepAfter,
		Active:         func(k keys.NodePublic) bool { return k == pA && active },
	})
	if _, ok := r.s.NextDue(true); ok {
		t.Fatal("empty selector has NextDue")
	}

	c1, c2, x, y := ap("192.0.2.1:1"), ap("192.0.2.2:1"), ap("198.51.100.1:1"), ap("198.51.100.2:1")
	r.s.SetPeers([]Peer{peerOf(pA, 1, c1.String(), c2.String())}, nil)

	// Before any ping: due immediately (now).
	due, ok := r.s.NextDue(true)
	if !ok || !due.Equal(r.clk.Now()) {
		t.Fatalf("initial NextDue = (%v, %v), want (%v, true)", due, ok, r.clk.Now())
	}

	// After Pings(true), wantCMM is set with zero lastCMMTx -> due now.
	ps := r.s.Pings(true)
	due, ok = r.s.NextDue(true)
	if !ok || !due.Equal(r.clk.Now()) {
		t.Fatalf("with pending CMM NextDue = (%v, %v), want now", due, ok)
	}
	r.s.CallMeMaybes()

	// Now next due is PingInterval (5s).
	due, ok = r.s.NextDue(true)
	if !ok || due.Sub(r.clk.Now()) != DefaultPingInterval {
		t.Fatalf("after round NextDue delta = %v, want %v", due.Sub(r.clk.Now()), DefaultPingInterval)
	}

	// Verify c1 and c2, plus an unlisted verified source x and a ping-only source y, plus a CMM.
	r.s.GotPong(pA, pingTo(t, ps, pA, c1), c1)
	r.s.GotPong(pA, pingTo(t, ps, pA, c2), x)
	r.s.GotPing(pA, stampedTxAt(r.clk.Now(), 7), y)
	r.s.GotCallMeMaybe(pA, []netip.AddrPort{c2})

	// Active direct peer: NextDue is HeartbeatInterval (2s) or now (y ping-back).
	r.s.Pings(false)
	active = true
	due, ok = r.s.NextDue(false)
	if !ok || due.Sub(r.clk.Now()) != DefaultHeartbeatInterval {
		t.Fatalf("active direct NextDue delta = %v, want %v", due.Sub(r.clk.Now()), DefaultHeartbeatInterval)
	}

	// Trigger regain state on c1: let c1 expire, get 1 pong on c1 -> regain && streak > 0 schedules HeartbeatInterval.
	active = false
	r.clk.Advance(DefaultIdleTrust + time.Second)
	ps = r.s.Pings(false)
	r.s.GotPong(pA, pingTo(t, ps, pA, c1), c1)
	due, ok = r.s.NextDue(false)
	if !ok || due.Sub(r.clk.Now()) != DefaultHeartbeatInterval {
		t.Fatalf("regain NextDue delta = %v, want %v", due.Sub(r.clk.Now()), DefaultHeartbeatInterval)
	}

	// Pending CMM with non-zero lastCMMTx:
	r.clk.Advance(DefaultPingInterval)
	r.s.Pings(true) // sets wantCMM again while lastCMMTx is non-zero
	if _, ok := r.s.NextDue(true); !ok {
		t.Fatal("expected NextDue with wantCMM")
	}
	r.s.CallMeMaybes()

	// Advance past IdleSleepAfter + VerifiedTTL so everything expires and peer sleeps.
	r.clk.Advance(DefaultVerifiedTTL + DefaultIdleSleepAfter)
	r.s.Expire()
	r.s.Pings(true)
	if due, ok := r.s.NextDue(true); ok {
		t.Fatalf("all sleeping and expired, yet NextDue = %v", due)
	}
}
