package linkapi

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/types/key"

	kclock "github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/noise"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

// pipePeer answers a dial on a net.Pipe as fakePeer does over TCP (so it
// runs inside a synctest bubble): the upgrade, the handshake with key k
// and the request, then script.
func pipePeer(k key.MachinePrivate, script func(w *fw)) net.Conn {
	c, s := net.Pipe()
	go func() {
		defer s.Close()
		req, err := http.ReadRequest(bufio.NewReader(s))
		if err != nil {
			return
		}
		msg1, _ := base64.StdEncoding.DecodeString(req.Header.Get(wire.HandshakeHeader))
		if _, err := io.WriteString(s, upgradeReply); err != nil {
			return
		}
		nc, err := noise.Respond(context.Background(), s, msg1, noise.ServerOptions{Key: k, Prologue: []byte(wire.LinkPrologue)})
		if err != nil {
			return
		}
		if _, err := wire.ReadLinkRequest(nc); err != nil {
			return
		}
		script(&fw{nc: nc})
	}()
	return c
}

// A feed the peer ended (here: it floods) backs off whatever the peer
// does meanwhile: its feeds pulled here wake nothing, and a wake-up that
// came during such a wait is dropped, so it cannot cut the wait after
// the next feed either (plan 7 Phase 3 review: a flooding peer that
// pulled this server's feed every second was redialed every second).
func TestP7_3_PeerEndedIgnoresWake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := kclock.NewFake(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
		svc := core.New(core.Deps{Store: storetest.NewMem(), Clock: clk, Random: storetest.NewSeqRand(0)})
		if _, err := svc.Init(t.Context()); err != nil {
			t.Fatal(err)
		}
		k := key.NewMachine()
		lk, err := svc.AddStaticLink(t.Context(), core.LinkOptions{Name: "f", PeerKey: tskey.FromMachine(k.Public()), URL: "http://f:1", Prefix: fakePrefix})
		if err != nil {
			t.Fatal(err)
		}
		var mu sync.Mutex
		dials, flood := 0, true
		l := New(Options{Core: svc, Key: key.NewMachine(), Clock: clk, Dial: func(context.Context, string, string) (net.Conn, error) {
			mu.Lock()
			defer mu.Unlock()
			dials++
			if !flood { // a plain close: not the peer's doing
				return pipePeer(k, func(*fw) {}), nil
			}
			return pipePeer(k, func(w *fw) {
				for range snapBurst + 1 {
					if w.snapshot() != nil {
						return
					}
				}
			}), nil
		}})
		count := func() int { mu.Lock(); defer mu.Unlock(); return dials }
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); l.keep(ctx, lk) }()
		defer func() { cancel(); <-done }()
		advance := func(d time.Duration) { clk.Advance(d); synctest.Wait() }
		wake := func() { l.wake(lk.PeerKey); synctest.Wait() }
		advance(0) // the first dial floods: a minRedial wait
		wake()
		advance(minRedial) // the second, then 2*minRedial
		if count() != 2 || l.Counters()["flooded"] != 2 {
			t.Fatalf("%d dials, counters %v", count(), l.Counters())
		}
		wake()
		advance(minRedial)
		wake()
		if count() != 2 {
			t.Fatal("a wake-up cut short the wait after a flood")
		}
		mu.Lock()
		flood = false
		mu.Unlock()
		advance(minRedial) // the third dial, 2*minRedial after the second: closed, a 4*minRedial wait
		if count() != 3 {
			t.Fatalf("%d dials after the backoff", count())
		}
		advance(minRedial)
		if count() != 3 {
			t.Fatal("a wake-up from a flood's wait cut the next wait short")
		}
		wake() // a feed that was not the peer's doing: a wake-up cuts its wait
		if count() != 4 {
			t.Fatalf("%d dials after a wake-up", count())
		}
	})
}

// The relay dialer is woken like the feed's: after its backoff has grown
// (a peer that refused, e.g. a link it had not confirmed yet), a sign
// that the peer is up redials at once, but never sooner than minRedial
// after the last dial began; serving the peer's relay and importing its
// snapshot are such signs (TestP7_4_RelayConnection, TestP7_4_KeepRelay).
func TestP7_4_RelayWake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := kclock.NewFake(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
		svc := core.New(core.Deps{Store: storetest.NewMem(), Clock: clk, Random: storetest.NewSeqRand(0)})
		var mu sync.Mutex
		dials := 0
		l := New(Options{Core: svc, Key: key.NewMachine(), Clock: clk, Relay: newFakeRelay(), Dial: func(context.Context, string, string) (net.Conn, error) {
			mu.Lock()
			defer mu.Unlock()
			dials++
			return nil, errors.New("no route")
		}})
		lk := core.Link{Name: "f", PeerKey: tskey.FromMachine(key.NewMachine().Public()), URL: "http://f:1", Prefix: fakePrefix}
		count := func() int { mu.Lock(); defer mu.Unlock(); return dials }
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); l.keepRelay(ctx, lk) }()
		defer func() { cancel(); <-done }()
		advance := func(d time.Duration) { clk.Advance(d); synctest.Wait() }
		advance(0)
		advance(minRedial)     // the second dial, then a 2*minRedial wait
		advance(2 * minRedial) // the third, then 4*minRedial
		if count() != 3 {
			t.Fatalf("%d dials", count())
		}
		advance(minRedial)
		l.wakeRelay(lk.PeerKey)
		synctest.Wait()
		if count() != 4 {
			t.Fatalf("%d dials after a wake-up", count())
		}
		l.wake(lk.PeerKey) // at once: waits out minRedial from that dial
		synctest.Wait()
		if count() != 4 {
			t.Fatal("a wake-up redialed sooner than minRedial after the last dial")
		}
		advance(minRedial)
		if count() != 5 {
			t.Fatalf("%d dials minRedial after the wake-up", count())
		}
		l.wakeRelay(lk.PeerKey) // stopped while it waits out minRedial
		synctest.Wait()
		cancel()
		synctest.Wait()
		if count() != 5 {
			t.Fatal("a dial after the stop")
		}
	})
}

// Plan 7 final review 4: the relay dialer after a connection the peer
// ended by sending what a receiving side never sends (here a packet
// frame) backs off whatever the peer does meanwhile, as keep does after
// a feed the peer ended: its connections here wake nothing, and a
// wake-up that came during such a wait is dropped. A connection closed
// without a frame (a peer that has not confirmed the link yet, in the
// invite flow) is not the peer's doing: a wake-up still cuts its wait.
func TestP7_5_RelayPeerEndedIgnoresWake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := kclock.NewFake(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
		svc := core.New(core.Deps{Store: storetest.NewMem(), Clock: clk, Random: storetest.NewSeqRand(0)})
		k := key.NewMachine()
		var mu sync.Mutex
		dials, bad := 0, true
		l := New(Options{Core: svc, Key: key.NewMachine(), Clock: clk, Relay: newFakeRelay(), Dial: func(context.Context, string, string) (net.Conn, error) {
			mu.Lock()
			defer mu.Unlock()
			dials++
			if !bad { // closed without a frame
				return pipePeer(k, func(*fw) {}), nil
			}
			return pipePeer(k, func(w *fw) {
				pkt, _ := wire.AppendLinkRelayFrame(nil, wire.LinkRelayFrame{Payload: []byte("from the receiving side")}) // drop: it encodes
				w.nc.Write(pkt)                                                                                           // drop: the dialer reads it or is gone
			}), nil
		}})
		lk := core.Link{Name: "f", PeerKey: tskey.FromMachine(k.Public()), URL: "http://f:1", Prefix: fakePrefix}
		count := func() int { mu.Lock(); defer mu.Unlock(); return dials }
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); l.keepRelay(ctx, lk) }()
		defer func() { cancel(); <-done }()
		advance := func(d time.Duration) { clk.Advance(d); synctest.Wait() }
		wake := func() { l.wakeRelay(lk.PeerKey); synctest.Wait() }
		advance(0) // the first dial: a packet from the receiving side, then a minRedial wait
		wake()
		advance(minRedial) // the second, then 2*minRedial
		if count() != 2 {
			t.Fatalf("%d dials", count())
		}
		wake()
		advance(minRedial)
		wake()
		if count() != 2 {
			t.Fatal("a wake-up cut short the wait after a connection the peer ended")
		}
		mu.Lock()
		bad = false
		mu.Unlock()
		advance(minRedial) // the third dial, 2*minRedial after the second: refused, a 4*minRedial wait
		if count() != 3 {
			t.Fatalf("%d dials after the backoff", count())
		}
		advance(minRedial)
		if count() != 3 {
			t.Fatal("a wake-up from the peer-ended wait cut the next wait short")
		}
		wake() // refused is not the peer's doing: a wake-up cuts its wait
		if count() != 4 {
			t.Fatalf("%d dials after a wake-up", count())
		}
	})
}
