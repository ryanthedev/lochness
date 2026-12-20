package linkapi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/types/key"

	kclock "github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/clock"
	"github.com/ryanthedev/lochness/internal/platform/noise"
	"github.com/ryanthedev/lochness/internal/platform/poll"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

// A stranger (any key completes the handshake) is checked against the
// pinned link keys right after the handshake and closed at once: it
// never holds a responder slot, so with one slot a linked peer still
// gets its feed. It is never counted as a feed served.
func TestP7_1_StrangerHoldsNoSlot(t *testing.T) {
	a, b := newSide(t, 1), newSide(t, 2, func(o *Options) { o.MaxConns = 1 })
	la := a.linkTo(t, "b", b)
	b.linkTo(t, "a", a)
	stranger := handshake(t, b, key.NewMachine())
	if _, err := io.ReadAll(stranger); err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Logf("stranger: %v", err)
	}
	poll.Until(t, 5*time.Second, "the stranger refused", func() bool { return b.link.Counters()["unknown_peer"] == 1 },
		func() string { return fmt.Sprint(b.link.Counters()) })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := a.feedAsync(ctx, la)
	waitImported(t, a, "b", 1)
	cancel()
	<-done
	if c := b.link.Counters(); c["feeds_served"] != 1 || c["unknown_peer"] != 1 || !b.logs.Has("no link has its key") {
		t.Fatalf("counters %v, logs %v", c, b.logs.Lines())
	}
}

// One linked peer holds at most MaxFeedsPerPeer feeds (protocol-threats
// §2.8): one more is closed before its request, counted, and the feeds
// it holds go on.
func TestP7_1_FeedsPerPeerCapped(t *testing.T) {
	if DefaultMaxFeedsPerPeer != 4 {
		t.Fatalf("DefaultMaxFeedsPerPeer %d", DefaultMaxFeedsPerPeer)
	}
	a, b := newSide(t, 1), newSide(t, 2, func(o *Options) { o.MaxFeedsPerPeer = 2 })
	b.linkTo(t, "a", a)
	open := func() *noise.Conn {
		nc := handshake(t, b, a.key)
		if err := wire.WriteLinkRequest(nc, wire.RouteLinkFeed, feedReq); err != nil {
			t.Fatal(err)
		}
		return nc
	}
	for i := range 2 {
		if m, err := wire.ReadLinkMsg(open()); err != nil || m.Begin == nil {
			t.Fatalf("feed %d: %+v %v", i, m, err)
		}
	}
	if m, err := wire.ReadLinkMsg(open()); err == nil {
		t.Fatalf("a third feed got %+v", m)
	}
	if c := b.link.Counters(); c["peer_feed_cap"] != 1 || c["feeds_served"] != 2 || !b.logs.Has("feeds open already") {
		t.Fatalf("counters %v, logs %v", c, b.logs.Lines())
	}
}

// The upgrade answer and the handshake reply get PreAuthTimeout, not the
// (longer) write timeout: a dialer that never reads lets go of its slot
// soon.
func TestP7_1_PreAuthDeadline(t *testing.T) {
	a := newSide(t, 1)
	b := newSide(t, 2, func(o *Options) { o.PreAuthTimeout, o.WriteTimeout = 50*time.Millisecond, time.Minute })
	b.linkTo(t, "a", a)
	msg1, _, err := noise.Initiate(noise.ClientOptions{Machine: a.key, Server: b.key.Public(), Prologue: []byte(wire.LinkPrologue)})
	if err != nil {
		t.Fatal(err)
	}
	server, client := net.Pipe() // nobody reads client: every write blocks
	defer client.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		b.link.respond(t.Context(), server, msg1, "pipe", func() {})
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the responder waited past the pre-auth deadline")
	}
	if !b.logs.Has("writing the 101") {
		t.Fatalf("logs %v", b.logs.Lines())
	}
}

// A store failure while checking the pinned keys refuses the dialer,
// logged.
func TestP7_1_PinCheckStoreFailure(t *testing.T) {
	a := newSide(t, 1)
	fs := &failingStore{Store: storetest.NewMem()}
	b := newSideDeps(t, 2, func(d *core.Deps) { d.Store = fs })
	fs.fail.Store(true)
	c := &deadlineConn{}
	respondPipe(t, b, a.key, c, true)
	if !b.logs.Has("checking the link keys: core: link caller") || !b.logs.Has("store down") || b.link.Counters()["feeds_served"] != 0 {
		t.Fatalf("logs %v, counters %v", b.logs.Lines(), b.link.Counters())
	}
}

// recClock is the real clock for timers, except that keep's backoff
// waits are recorded and fire at once, and Now moves step on every
// call (a feed "lasts" as long as the test says).
type recClock struct {
	mu    sync.Mutex
	now   time.Time
	step  time.Duration
	waits []time.Duration
}

func (c *recClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(c.step)
	return c.now
}

func (c *recClock) NewTimer(d time.Duration) kclock.Timer {
	c.mu.Lock()
	c.waits = append(c.waits, d)
	c.mu.Unlock()
	return clock.Real{}.NewTimer(0)
}

func (c *recClock) AfterFunc(d time.Duration, f func()) kclock.Timer {
	return clock.Real{}.AfterFunc(d, f)
}

func (c *recClock) recorded() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Duration(nil), c.waits...)
}

// keepWaits runs keep against a peer running script, with each feed
// lasting step, until it has waited n times, and returns the waits.
func keepWaits(t *testing.T, step time.Duration, n int, script func(w *fw)) ([]time.Duration, *side) {
	t.Helper()
	k := key.NewMachine()
	srv := fakePeer(t, k, script)
	clk := &recClock{now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), step: step}
	a := newSide(t, 1, func(o *Options) { o.Clock = clk })
	l := linkFake(t, a, k, srv.URL)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); a.link.keep(ctx, l) }()
	poll.Until(t, 10*time.Second, fmt.Sprintf("%d waits", n), func() bool { return len(clk.recorded()) >= n }, func() string { return fmt.Sprint(clk.recorded()) })
	cancel()
	<-done
	return clk.recorded()[:n], a
}

// Only a feed that imported a snapshot and stayed up healthyFeed resets
// the redial backoff and the failure throttle: a peer that sends a
// snapshot (or only a keepalive) and closes at once, or unlinks, or
// floods, is redialed ever more slowly.
func TestP7_1_KeepBackoff(t *testing.T) {
	snapThenClose := func(w *fw) { w.snapshot(fakeNode(1)) }
	grow := []time.Duration{minRedial, 2 * minRedial, 4 * minRedial, 8 * minRedial}
	for _, tc := range []struct {
		name   string
		step   time.Duration
		script func(w *fw)
		want   []time.Duration
	}{
		{"short feed", 0, snapThenClose, grow},
		{"keepalive only", healthyFeed, func(w *fw) { w.keepAlive() }, grow},
		{"unlink", healthyFeed, func(w *fw) {
			w.snapshot(fakeNode(1))
			w.unlink()
		}, grow},
		{"out of step", healthyFeed, func(w *fw) {
			w.snapshot(fakeNode(1))
			w.seq++
			w.keepAlive()
		}, grow},
		{"malformed frame", healthyFeed, func(w *fw) {
			w.snapshot(fakeNode(1))
			w.nc.Write(frame(`{"v":2,"v":2}`))
		}, grow},
		{"refused feed", healthyFeed, func(w *fw) { wire.WriteLinkMsg(w.nc, wire.LinkMsg{V: wire.LinkVersion, Refused: "no"}) }, grow},
		{"refused import", healthyFeed, func(w *fw) {
			w.snapshot(fakeNode(1))
			w.snapshot(fakeNode(1), fakeNode(2), fakeNode(3))
		}, nil}, // set below: over a cap of 2
		{"healthy feed", healthyFeed, snapThenClose, []time.Duration{minRedial, minRedial, minRedial, minRedial}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := tc.want
			if want == nil {
				want = grow
			}
			var waits []time.Duration
			var a *side
			if tc.name == "refused import" {
				waits, a = keepWaitsDeps(t, tc.step, 4, tc.script, func(d *core.Deps) { d.LinkMaxImports = 2 })
			} else {
				waits, a = keepWaits(t, tc.step, 4, tc.script)
			}
			if fmt.Sprint(waits) != fmt.Sprint(want) {
				t.Fatalf("waits %v, want %v", waits, want)
			}
			if tc.name != "healthy feed" && a.logs.Has("(failure 3)") {
				t.Fatalf("the throttle was reset: %v", a.logs.Lines())
			}
		})
	}
}

// keepWaitsDeps is keepWaits with the core's Deps adjusted.
func keepWaitsDeps(t *testing.T, step time.Duration, n int, script func(w *fw), dm func(*core.Deps)) ([]time.Duration, *side) {
	t.Helper()
	k := key.NewMachine()
	srv := fakePeer(t, k, script)
	clk := &recClock{now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), step: step}
	a := newSideDeps(t, 1, dm, func(o *Options) { o.Clock = clk })
	l := linkFake(t, a, k, srv.URL)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); a.link.keep(ctx, l) }()
	poll.Until(t, 10*time.Second, fmt.Sprintf("%d waits", n), func() bool { return len(clk.recorded()) >= n }, func() string { return fmt.Sprint(clk.recorded()) })
	cancel()
	<-done
	return clk.recorded()[:n], a
}

// Incoming frames pass the link's token buckets: snapshots (snapBurst,
// then one per core.LinkPollInterval, what a compliant peer sends at
// most) and frames (frameBurst, then frameRate per second): a peer
// sending faster has its feed closed, counted, before more than the
// bursts are imported, and deltas reach the netmaps only through the
// core's commit tick.
func TestP7_1_FeedFlood(t *testing.T) {
	for _, tc := range []struct {
		name   string
		script func(w *fw)
		pushes int
	}{
		{"snapshots", func(w *fw) {
			for i := range 50 {
				n := fakeNode(1)
				n.Online = i%2 == 0 // every snapshot differs
				if w.snapshot(n) != nil {
					return
				}
			}
		}, snapBurst + 1}, // the link's own add, then at most the burst
		{"upserts", func(w *fw) {
			w.snapshot(fakeNode(1))
			for i := range 10_000 {
				n := fakeNode(2 + i%200)
				n.RID = uint64(2 + i%200)
				if w.send(wire.LinkMsg{Upsert: &n}) != nil {
					return
				}
			}
		}, 4}, // the add, the snapshot, a commit tick, the commit at the feed's end
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := key.NewMachine()
			srv := fakePeer(t, k, tc.script)
			notes := &countNotifier{}
			a := newSideDeps(t, 1, func(d *core.Deps) { d.Notifier = notes })
			got, err := a.link.feed(t.Context(), linkFake(t, a, k, srv.URL))
			if !got || !errors.Is(err, errFlood) || a.link.Counters()["flooded"] != 1 {
				t.Fatalf("flood: %v %v, counters %v", got, err, a.link.Counters())
			}
			if n := notes.all(); n > tc.pushes {
				t.Fatalf("%d netmap pushes for a flood, want at most %d", n, tc.pushes)
			}
			if !strings.Contains(err.Error(), "faster than") {
				t.Fatalf("error text %q", err)
			}
		})
	}
}

// countNotifier counts NotifyAll.
type countNotifier struct {
	mu sync.Mutex
	n  int
}

func (c *countNotifier) NotifyNodeChanged(uint64) {}
func (c *countNotifier) NotifyAll()               { c.mu.Lock(); c.n++; c.mu.Unlock() }
func (c *countNotifier) all() int                 { c.mu.Lock(); defer c.mu.Unlock(); return c.n }

// The dialer's TCP dial gets ReadTimeout as its deadline (a blackholed
// peer fails in seconds, not the OS SYN timeout).
func TestP7_1_DialTimeout(t *testing.T) {
	var left time.Duration
	a := newSide(t, 1, func(o *Options) {
		o.ReadTimeout = 3 * time.Second
		o.Dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
			if d, ok := ctx.Deadline(); ok {
				left = time.Until(d)
			}
			return nil, errors.New("no")
		}
	})
	a.link.feed(t.Context(), core.Link{Name: "f", PeerKey: storetest.MachineKey(1), URL: "http://peer.example:1", Prefix: fakePrefix})
	if left <= 0 || left > 3*time.Second {
		t.Fatalf("dial deadline in %v, want within 3s", left)
	}
}

// A dialer no link pins (while an invite is open) holds a slot of
// MaxStrangers, not of MaxConns, once its key is checked: strangers that
// connect and stall cannot take the slots linked peers need (plan 7
// Phase 3 review), and one stranger over MaxStrangers is closed before
// its request.
func TestP7_3_StrangersOwnPool(t *testing.T) {
	a := newSide(t, 1)
	b := newSide(t, 2, func(o *Options) { o.MaxConns, o.MaxStrangers, o.PreAuthTimeout = 1, 1, 5*time.Second })
	la := a.linkTo(t, "b", b)
	b.linkTo(t, "a", a)
	b.invite(t, "carol")
	stalled := handshake(t, b, key.NewMachine()) // sends no request
	defer stalled.Close()
	poll.Until(t, 5*time.Second, "the stranger in its pool", func() bool { return len(b.link.strangers) == 1 && len(b.link.slots) == 0 }, nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := a.feedAsync(ctx, la)
	waitImported(t, a, "b", 1)
	cancel()
	<-done
	poll.Until(t, 5*time.Second, "the feed's slot back", func() bool { return len(b.link.slots) == 0 }, nil)
	over := handshake(t, b, key.NewMachine())
	if _, err := io.ReadAll(over); err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Logf("over: %v", err)
	}
	if c := b.link.Counters(); c["stranger_cap"] != 1 || !b.logs.Has("such connections are open") {
		t.Fatalf("counters %v, logs %v", c, b.logs.Lines())
	}
}

// An accept's answer gets PreAuthTimeout to be written, not the write
// timeout.
func TestP7_3_AcceptAnswerDeadline(t *testing.T) {
	a := newSide(t, 1, func(o *Options) { o.PreAuthTimeout, o.WriteTimeout = time.Second, time.Hour })
	a.invite(t, "bob")
	c := &deadlineConn{}
	resp, err := pipeRequest(t, a, key.NewMachine(), c, wire.RouteLinkAccept, wire.LinkAcceptRequest{InviteID: "x"}, false)
	if err != nil || resp.Error == "" {
		t.Fatalf("accept: %+v %v", resp, err)
	}
	if left := time.Until(c.lastWrite); left > time.Minute {
		t.Fatalf("the refusal's write deadline is %v away", left)
	}
}
