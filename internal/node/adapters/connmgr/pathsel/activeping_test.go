package pathsel

import (
	"net/netip"
	"testing"
	"time"
)

// ActivePing goes through the relay while a peer has no direct path,
// wakes it from idle sleep, makes its targets and CallMeMaybe due (each
// at most once per its spacing), and its pong counts like a round's.
// With a direct path it pings that path and changes no schedule; an
// unknown peer gets none.
func TestActivePing(t *testing.T) {
	r := newRig(Config{IdleSleepAfter: DefaultIdleSleepAfter})
	c1 := ap("192.0.2.1:1")
	if _, ok := r.s.ActivePing(pA); ok {
		t.Fatal("unknown peer pinged")
	}
	r.s.SetPeers([]Peer{peerOf(pA, 1, c1.String())}, nil)
	if ps := r.s.Pings(true); len(ps) != 2 || len(r.s.CallMeMaybes()) != 1 {
		t.Fatalf("first round %+v", ps)
	}
	r.clk.Advance(DefaultIdleSleepAfter)
	if ps := r.s.Pings(true); len(ps) != 0 {
		t.Fatalf("asleep: %+v", ps)
	}

	p, ok := r.s.ActivePing(pA)
	if !ok || p.Peer != pA || p.To.IsValid() {
		t.Fatalf("relay ping %+v %v", p, ok)
	}
	// The next round probes the candidate and the relay again and asks
	// for a CallMeMaybe: the peer woke.
	ps := r.s.Pings(true)
	if _, ok := findPing(ps, pA, c1); !ok || len(ps) != 2 || len(r.s.CallMeMaybes()) != 1 {
		t.Fatalf("after wake %+v", ps)
	}
	// Another ActivePing right away makes nothing due again (spacing).
	r.clk.Advance(100 * time.Millisecond)
	if _, ok := r.s.ActivePing(pA); !ok {
		t.Fatal("second ping")
	}
	if ps := r.s.Pings(true); len(ps) != 1 || ps[0].To.IsValid() || len(r.s.CallMeMaybes()) != 0 {
		t.Fatalf("within spacing %+v", ps)
	}
	// Its pong counts once, for the relay path's latency.
	r.clk.Advance(20 * time.Millisecond)
	if ok, _ := r.s.GotPong(pA, p.TxID, netip.AddrPort{}); !ok {
		t.Fatal("pong of the relay ping refused")
	}
	if ok, _ := r.s.GotPong(pA, p.TxID, netip.AddrPort{}); ok {
		t.Fatal("replayed pong accepted")
	}
	if got := r.s.Path(pA, 7); got.Kind != DERP || got.Latency != 120*time.Millisecond {
		t.Fatalf("relay path %+v", got)
	}

	// Past the spacings it makes the candidate and CallMeMaybe due again.
	r.clk.Advance(DefaultCallMeMaybeSpacing)
	r.s.ActivePing(pA)
	ps = r.s.Pings(false)
	if len(ps) != 1 || ps[0].To != c1 || len(r.s.CallMeMaybes()) != 0 {
		t.Fatalf("UDP-only round %+v", ps) // no relay: no CallMeMaybe wanted
	}

	// With a direct path the ping goes to it and no schedule changes.
	r.pongAll(ps, 5*time.Millisecond)
	if got := r.s.Path(pA, 7); got.Kind != Direct || got.Addr != c1 {
		t.Fatalf("not direct: %+v", got)
	}
	r.clk.Advance(time.Second)
	if p, ok := r.s.ActivePing(pA); !ok || p.To != c1 {
		t.Fatalf("direct ping %+v", p)
	}
	if ps := r.s.Pings(false); len(ps) != 0 {
		t.Fatalf("direct ping changed the schedule: %+v", ps)
	}
}
