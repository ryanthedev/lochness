package nebridge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/poll"
)

// fakeMono replaces monoNow for the test; set moves it.
type fakeMono struct {
	mu sync.Mutex
	d  time.Duration
}

func useFakeMono(t *testing.T, start time.Duration) *fakeMono {
	m := &fakeMono{d: start}
	saved := monoNow
	monoNow = func() time.Duration { m.mu.Lock(); defer m.mu.Unlock(); return m.d }
	t.Cleanup(func() { monoNow = saved })
	return m
}

func (m *fakeMono) advance(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.d += d
}

func gapOf(st status) string {
	if st.Bridge.LastWakeGapMS == nil {
		return "none"
	}
	return fmt.Sprint(*st.Bridge.LastWakeGapMS)
}

// DW-8.1: last_wake_gap_ms is the wall clock's gap minus the monotonic
// clock's across a Sleep-Wake pair, from a fake clock pair (Options.Clock
// for the wall, monoNow for the monotonic clock). It is omitted before the
// first pair; a second Sleep keeps the first readings; a Wake without a
// Sleep leaves it as it was. A wall clock set back gives a negative gap,
// reported as is.
func TestP4_DW_8_1_WakeGap(t *testing.T) {
	newFakeServer(t)
	wall := clock.NewFake(time.Date(2026, 11, 24, 8, 0, 0, 0, time.UTC))
	mono := useFakeMono(t, 100*time.Second)
	b, host, _ := testBridge(t, Options{Clock: wall})
	h := startT(t, b, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)
	waitStatus(t, b, h, "Running", running)
	if raw, _ := b.Status(h); bytes.Contains(raw, []byte("last_wake_gap_ms")) {
		t.Fatalf("last_wake_gap_ms before any sleep: %s", raw)
	}

	// A 10 min lock during which the monotonic clock ran 2 s.
	check(t, b.Sleep(h))
	wall.Advance(10 * time.Minute)
	mono.advance(2 * time.Second)
	check(t, b.Wake(h))
	if st := statusOf(t, b, h); gapOf(st) != "598000" || st.Bridge.Sleeping {
		t.Fatalf("after a 10 min sleep: gap %s, %+v", gapOf(st), st.Bridge)
	}
	if !host.has("wake: slept 600000 ms by the wall clock, 2000 ms by the monotonic clock: last_wake_gap_ms 598000") {
		t.Fatalf("no wake gap log line: %q", host.lines())
	}

	// Sleep twice: the gap runs from the first Sleep.
	check(t, b.Sleep(h))
	wall.Advance(time.Minute)
	check(t, b.Sleep(h))
	wall.Advance(time.Minute)
	mono.advance(30 * time.Second)
	check(t, b.Wake(h))
	if st := statusOf(t, b, h); gapOf(st) != "90000" {
		t.Fatalf("after Sleep, Sleep, Wake: gap %s, want 90000", gapOf(st))
	}

	// Wake without Sleep: harmless, the gap stays.
	wall.Advance(time.Hour)
	check(t, b.Wake(h))
	if st := statusOf(t, b, h); gapOf(st) != "90000" || st.Bridge.Wakes != 3 || st.Bridge.Sleeping {
		t.Fatalf("after a Wake without Sleep: gap %s, %+v", gapOf(st), st.Bridge)
	}
	if !host.has("wake (no sleep before it)") {
		t.Fatalf("no log line for the wake without sleep: %q", host.lines())
	}

	// No sleep lost to the monotonic clock: 0. A wall clock set back
	// during the sleep: negative.
	check(t, b.Sleep(h))
	wall.Advance(5 * time.Second)
	mono.advance(5 * time.Second)
	check(t, b.Wake(h))
	if st := statusOf(t, b, h); gapOf(st) != "0" {
		t.Fatalf("a sleep the monotonic clock saw whole: gap %s, want 0", gapOf(st))
	}
	check(t, b.Sleep(h))
	mono.advance(3 * time.Second)
	check(t, b.Wake(h))
	if st := statusOf(t, b, h); gapOf(st) != "-3000" {
		t.Fatalf("a wall clock that did not move: gap %s, want -3000", gapOf(st))
	}
}

// The real monotonic seam counts up from the package's start.
func TestMonoNowAdvances(t *testing.T) {
	a := monoNow()
	poll.Until(t, 5*time.Second, "monoNow to advance", func() bool { return monoNow() > a }, nil)
}

// pathJSON is a path update with an interface name; the core compares the
// default interface and the addresses, so a new name is a change.
func pathJSON(status, iface string) []byte {
	return fmt.Appendf(nil, `{"v":1,"status":%q,"interface":%q,"expensive":false}`, status, iface)
}

// DW-8.1: sleep, wake and path changes in sequence. Each wake and each
// path change the core counts as a change ends with exactly one Rebind; a
// path change during a sleep with no wake still rebinds; a wake after it
// rebinds once more (the state is the one the core holds, so wake does it
// itself); a wake without sleep rebinds once and is otherwise harmless.
// Exactness: each step ends with a barrier change whose own Rebind is
// awaited, so any extra Rebind from an earlier step would show (the core
// takes link changes one at a time, in order). Goroutines come back to the
// count before the sequence.
func TestP4_DW_8_1_SleepWakePathSequences(t *testing.T) {
	newFakeServer(t)
	wall := clock.NewFake(time.Date(2026, 11, 24, 9, 0, 0, 0, time.UTC))
	b, host, _ := testBridge(t, Options{Clock: wall})
	h := startT(t, b, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)
	waitStatus(t, b, h, "Running", running)
	check(t, b.LinkChanged(h, pathJSON("satisfied", "en0")))
	poll.Until(t, 10*time.Second, "the baseline link state", func() bool { return host.has(`network: default interface "en0"`) }, nil)
	rebinds := func() uint64 { return statusOf(t, b, h).Bridge.Rebinds }
	if r := rebinds(); r != 0 {
		t.Fatalf("%d rebinds after the baseline", r)
	}
	base := runtime.NumGoroutine()

	waitRebinds := func(want uint64, what string) {
		t.Helper()
		poll.Until(t, 10*time.Second, fmt.Sprintf("%s: %d rebinds", what, want), func() bool { return rebinds() >= want },
			func() string { return fmt.Sprint(rebinds(), " rebinds") })
		if r := rebinds(); r != want {
			t.Fatalf("%s: %d rebinds, want %d", what, r, want)
		}
	}
	barrier := 0
	fence := func(want uint64, what string) { // a change of its own, then exactly want rebinds
		t.Helper()
		barrier++
		check(t, b.LinkChanged(h, pathJSON("satisfied", fmt.Sprintf("barrier%d", barrier))))
		waitRebinds(want, what+" then a barrier change")
	}

	// sleep (>= minRebindSleep) -> wake on an unchanged network: wake rebinds once itself.
	check(t, b.Sleep(h))
	wall.Advance(minRebindSleep)
	check(t, b.Wake(h))
	if r := rebinds(); r != 1 {
		t.Fatalf("sleep, wake: %d rebinds, want 1", r)
	}
	fence(2, "sleep, wake")

	// sleep -> path change (no wake): the change rebinds; then wake (>= minRebindSleep): once more.
	check(t, b.Sleep(h))
	check(t, b.LinkChanged(h, pathJSON("unsatisfied", "")))
	waitRebinds(3, "sleep, unsatisfied path")
	wall.Advance(minRebindSleep)
	check(t, b.Wake(h))
	if r := rebinds(); r != 4 {
		t.Fatalf("sleep, path change, wake: %d rebinds, want 4", r)
	}
	fence(5, "sleep, path change, wake")

	// wake -> path change: one each.
	check(t, b.Sleep(h))
	wall.Advance(minRebindSleep)
	check(t, b.Wake(h))
	check(t, b.LinkChanged(h, pathJSON("satisfied", "pdp_ip0")))
	waitRebinds(7, "sleep, wake, cellular")
	fence(8, "sleep, wake, cellular")

	// An unchanged path update is no change: no rebind.
	check(t, b.LinkChanged(h, pathJSON("satisfied", fmt.Sprintf("barrier%d", barrier))))
	fence(9, "an unchanged path update")

	// Wake without sleep: one rebind, nothing else changes.
	before := statusOf(t, b, h).Bridge
	check(t, b.Wake(h))
	after := statusOf(t, b, h).Bridge
	if after.Rebinds != before.Rebinds+1 || after.Sleeping || after.LastWakeGapMS == nil || *after.LastWakeGapMS != *before.LastWakeGapMS {
		t.Fatalf("wake without sleep: before %+v, after %+v", before, after)
	}
	fence(11, "wake without sleep")

	poll.Until(t, 10*time.Second, "goroutines back", func() bool { return runtime.NumGoroutine() <= base },
		func() string { return fmt.Sprint(runtime.NumGoroutine(), " goroutines, before the sequence ", base) })
	if st := statusOf(t, b, h); st.Bridge.Wakes != 4 || st.Bridge.Sleeping || !running(st) {
		t.Fatalf("after the sequence: %+v", st)
	}
}

// liveFake is a ControlClient whose stream's local address the test sets
// and whose stream delivers envs envelopes, then ends; watch, when set,
// is read as each envelope is sent (seen).
type liveFake struct {
	mu    sync.Mutex
	addr  netip.AddrPort
	ok    bool
	envs  int
	watch *controlLive
	seen  []bool
}

func (l *liveFake) set(a string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if a == "" {
		l.ok = false
		return
	}
	l.addr, l.ok = netip.MustParseAddrPort(a), true
}

func (l *liveFake) StreamLocalAddr() (netip.AddrPort, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.addr, l.ok
}

func (*liveFake) Register(context.Context, wire.RegisterRequest) (wire.RegisterResponse, error) {
	return wire.RegisterResponse{}, nil
}

func (l *liveFake) Map(_ context.Context, req wire.MapRequest, on func(*wire.MapResponse) error) error {
	if !req.Stream {
		return on(&wire.MapResponse{})
	}
	for range l.envs {
		if l.watch != nil {
			l.seen = append(l.seen, l.watch.get())
		}
		if err := on(&wire.MapResponse{KeepAlive: true}); err != nil {
			return err
		}
	}
	return errors.New("stream ended")
}

func prefixes(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// liveServer is a ControlConnector handing out one liveFake.
type liveServer struct {
	fakeServer
	cl *liveFake
}

func (s *liveServer) Client(string, keys.MachinePublic) core.ControlClient { return s.cl }

// controlLive: an envelope makes the stream live; a Rebind that keeps the
// stream's local address (also one with the address unknown, or with an
// IPv4-mapped spelling) keeps it; one that drops it clears it until the
// next stream's first envelope, and a late envelope of the dropped stream
// does not set it again; the stream's end clears it, but an old stream's
// end does not clear a newer one; a Rebind before any client, or with no
// stream open, is a no-op.
func TestControlLive(t *testing.T) {
	c := &controlLive{}
	c.rebound(prefixes("192.0.2.1/24")) // no client yet
	fc := &liveFake{}
	liveConnector{&liveServer{cl: fc}, c}.Client(fakeURL, mkey(1))

	id := c.opened()
	if c.get() {
		t.Fatal("live before an envelope")
	}
	c.envelope(id)
	if !c.get() {
		t.Fatal("not live after an envelope")
	}
	fc.set("192.0.2.1:50000")
	c.rebound(prefixes("192.0.2.1/24", "198.51.100.7/24"))
	if !c.get() {
		t.Fatal("a Rebind that kept the stream's address cleared live")
	}
	c.rebound(prefixes("::ffff:192.0.2.1/120"))
	if !c.get() {
		t.Fatal("a Rebind with the mapped spelling of the address cleared live")
	}
	fc.set("")
	c.rebound(nil)
	if !c.get() {
		t.Fatal("a Rebind with the stream's address unknown cleared live")
	}
	fc.set("192.0.2.1:50000")
	c.rebound(prefixes("198.51.100.7/24"))
	if c.get() {
		t.Fatal("still live after a Rebind dropped the stream's address")
	}
	c.envelope(id) // the dropped stream's late envelope
	if c.get() {
		t.Fatal("the dropped stream's late envelope set live")
	}
	id2 := c.opened() // the core reopens before the old Map has returned
	c.envelope(id2)
	if !c.get() {
		t.Fatal("the reopened stream's envelope did not set live")
	}
	c.closed(id) // the old stream's end, after the new one opened
	if !c.get() {
		t.Fatal("the old stream's end cleared the new one")
	}
	c.closed(id2)
	if c.get() {
		t.Fatal("live after the stream ended")
	}
	c.rebound(prefixes("198.51.100.7/24")) // no stream open
	if c.get() || c.gone != id {
		t.Fatalf("a Rebind with no stream open: live %v, gone %d", c.get(), c.gone)
	}
}

// liveClient: a stream is live from its first envelope that onNetmap
// took (not while onNetmap runs) until Map returns; a refused envelope's
// error comes back unchanged and marks nothing; a non-stream Map opens
// no stream.
func TestLiveClientMap(t *testing.T) {
	c := &controlLive{}
	fc := &liveFake{envs: 3, watch: c}
	cl := liveConnector{&liveServer{cl: fc}, c}.Client(fakeURL, mkey(1))
	refused := errors.New("refused")
	if err := cl.Map(context.Background(), wire.MapRequest{Stream: true}, func(*wire.MapResponse) error { return refused }); err != refused || c.get() {
		t.Fatalf("refused envelope: err %v, live %v", err, c.get())
	}
	fc.seen = nil
	err := cl.Map(context.Background(), wire.MapRequest{Stream: true}, func(*wire.MapResponse) error { return nil })
	if err == nil || c.get() || fmt.Sprint(fc.seen) != "[false true true]" {
		t.Fatalf("stream: err %v, live after its end %v, live as each envelope was sent %v", err, c.get(), fc.seen)
	}
	seq := c.seq
	if err := cl.Map(context.Background(), wire.MapRequest{}, func(*wire.MapResponse) error { return nil }); err != nil || c.seq != seq {
		t.Fatalf("a non-stream Map: err %v, streams %d -> %d", err, seq, c.seq)
	}
}

// A running node's map stream is live in Status.
func TestControlLiveInStatus(t *testing.T) {
	newFakeServer(t)
	b, _, _ := testBridge(t, Options{})
	h := startT(t, b, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)
	waitStatus(t, b, h, "control_live", func(st status) bool { return running(st) && st.Bridge.ControlLive })
}

// DW-4.3: Sleep quiets connmgr probing (SetSleeping(true)) and Wake
// resumes it (SetSleeping(false)) cleanly before rebinding.
func TestDW_4_3_SleepQuietsProbingAndWakeResumes(t *testing.T) {
	newFakeServer(t)
	wall := clock.NewFake(time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC))
	b, host, _ := testBridge(t, Options{Clock: wall})
	h := startT(t, b, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)
	waitStatus(t, b, h, "Running", running)
	check(t, b.LinkChanged(h, pathJSON("satisfied", "en0")))
	poll.Until(t, 10*time.Second, "baseline link state", func() bool { return host.has(`network: default interface "en0"`) }, nil)

	b.mu.Lock()
	tun := b.tunnels[h]
	b.mu.Unlock()
	cm := tun.n.Load().cm
	if cm.Sleeping() {
		t.Fatal("connmgr sleeping before Sleep")
	}

	check(t, b.Sleep(h))
	if !cm.Sleeping() {
		t.Fatal("connmgr not sleeping after Sleep")
	}

	wall.Advance(minRebindSleep)
	rebindsBefore := statusOf(t, b, h).Bridge.Rebinds
	check(t, b.Wake(h))
	if cm.Sleeping() {
		t.Fatal("connmgr still sleeping after Wake")
	}
	if got := statusOf(t, b, h).Bridge.Rebinds; got != rebindsBefore+1 {
		t.Fatalf("rebinds after Wake = %d, want %d", got, rebindsBefore+1)
	}
}

// Smart wake coalescing, FreeOSMemory on sleep, and link-changed wake:
//   - micro-sleep (<10s): freeOSMemory called on sleep, no rebind, no wake
//     event, no signalLive, micro_wakes incremented;
//   - medium sleep (10s-14s): wake event emitted with wall_sleep_ms/wake_gap_ms
//     and micro_wakes, no rebind;
//   - real sleep (>=15s): rebind + wake event with wall_sleep_ms & wake_gap_ms;
//   - link-changed wake during micro-sleep: still rebinds via pathmon.Poke.
func TestSmartWakeCoalescingAndFreeOSMemory(t *testing.T) {
	ts := newTelemetryServer(t)
	wall := clock.NewFake(time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC))
	mono := useFakeMono(t, 100*time.Second)

	var freed atomic.Int64
	savedFree := freeOSMemory
	freeOSMemory = func() { freed.Add(1) }
	t.Cleanup(func() { freeOSMemory = savedFree })

	b, host, _ := testBridge(t, Options{Clock: wall})
	h := startT(t, b, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)
	waitStatus(t, b, h, "running and control_live", func(st status) bool {
		return running(st) && st.Bridge.ControlLive
	})
	check(t, b.LinkChanged(h, pathJSON("satisfied", "en0")))
	poll.Until(t, 10*time.Second, "baseline link state", func() bool { return host.has(`network: default interface "en0"`) }, nil)
	waitTelemetry(t, ts, "baseline link_change flushed", func() bool {
		_, ok := hasEvent(ts.events(), "link_change")
		return ok
	})

	b.mu.Lock()
	tun := b.tunnels[h]
	b.mu.Unlock()

	wakeEvents := func() []wire.TelemetryEvent {
		var out []wire.TelemetryEvent
		for _, e := range ts.events() {
			if e.Kind == "wake" {
				out = append(out, e)
			}
		}
		return out
	}

	// 1. Micro-sleep (5s < 10s): freeOSMemory called, no rebind, no wake event, micro_wakes == 1.
	callsBefore := ts.callCount()
	rebindsBefore := statusOf(t, b, h).Bridge.Rebinds
	check(t, b.Sleep(h))
	if got := freed.Load(); got != 1 {
		t.Fatalf("freeOSMemory calls after 1st sleep = %d, want 1", got)
	}
	wall.Advance(5 * time.Second)
	mono.advance(4 * time.Second)
	check(t, b.Wake(h))
	if got := statusOf(t, b, h).Bridge.Rebinds; got != rebindsBefore {
		t.Fatalf("micro-sleep rebinds = %d, want %d", got, rebindsBefore)
	}
	if got := tun.microWakes.Load(); got != 1 {
		t.Fatalf("microWakes = %d, want 1", got)
	}
	time.Sleep(30 * time.Millisecond)
	if got := ts.callCount(); got != callsBefore {
		t.Fatalf("micro-sleep triggered SendTelemetry: before=%d after=%d", callsBefore, got)
	}
	if _, hasSleep := hasEvent(ts.events(), "sleep"); hasSleep {
		t.Fatal("standalone sleep event emitted")
	}
	if got := len(wakeEvents()); got != 0 {
		t.Fatalf("micro-sleep emitted %d wake events, want 0", got)
	}

	// 2. Medium sleep (12s: >= 10s, < 15s): wake event emitted, no rebind.
	check(t, b.Sleep(h))
	if got := freed.Load(); got != 2 {
		t.Fatalf("freeOSMemory calls after 2nd sleep = %d, want 2", got)
	}
	wall.Advance(12 * time.Second)
	mono.advance(10 * time.Second)
	check(t, b.Wake(h))
	if got := statusOf(t, b, h).Bridge.Rebinds; got != rebindsBefore {
		t.Fatalf("medium-sleep rebinds = %d, want %d", got, rebindsBefore)
	}
	waitTelemetry(t, ts, "medium-sleep wake flushed", func() bool {
		return len(wakeEvents()) == 1
	})
	w1 := wakeEvents()[0]
	if w1.Metrics["micro_wakes"] != 1 || w1.Metrics["wall_sleep_ms"] != 12000 || w1.Metrics["wake_gap_ms"] != 2000 {
		t.Fatalf("medium-sleep wake metrics = %+v", w1.Metrics)
	}

	// 3. Real sleep (20s >= 15s): rebinds once + wake event with wall_sleep_ms & wake_gap_ms.
	check(t, b.Sleep(h))
	wall.Advance(20 * time.Second)
	mono.advance(5 * time.Second)
	check(t, b.Wake(h))
	if got := statusOf(t, b, h).Bridge.Rebinds; got != rebindsBefore+1 {
		t.Fatalf("real-sleep rebinds = %d, want %d", got, rebindsBefore+1)
	}
	waitTelemetry(t, ts, "real-sleep wake flushed", func() bool {
		return len(wakeEvents()) == 2
	})
	w2 := wakeEvents()[1]
	if w2.Metrics["rebinds"] != int64(rebindsBefore+1) || w2.Metrics["micro_wakes"] != 1 ||
		w2.Metrics["wall_sleep_ms"] != 20000 || w2.Metrics["wake_gap_ms"] != 15000 {
		t.Fatalf("real-sleep wake metrics = %+v", w2.Metrics)
	}

	// 4. Link-changed wake during micro-sleep (<10s): pathmon.Poke still triggers Rebind via core.Backend.
	check(t, b.Sleep(h))
	wall.Advance(3 * time.Second)
	mono.advance(3 * time.Second)
	// Simulate interface change discovered during/at wake.
	check(t, b.LinkChanged(h, pathJSON("satisfied", "pdp_ip0")))
	check(t, b.Wake(h))
	poll.Until(t, 10*time.Second, "link-changed micro-wake rebind", func() bool {
		return statusOf(t, b, h).Bridge.Rebinds == rebindsBefore+2
	}, nil)
	if got := tun.microWakes.Load(); got != 2 {
		t.Fatalf("microWakes after 2nd micro-sleep = %d, want 2", got)
	}
	// Health snapshot reports micro_wakes.
	he := tun.healthEvent(tun.n.Load())
	if he.Metrics["micro_wakes"] != 2 {
		t.Fatalf("healthEvent micro_wakes = %d, want 2", he.Metrics["micro_wakes"])
	}
}

// Stationary idle soak gate: 100 duplicate NWPathMonitor callbacks and 50
// micro-sleep/wake cycles (< minRebindSleep) on an unchanged network must
// trigger zero UDP rebinds, zero link_seq increments, and zero extra
// link_change telemetry events.
func TestStationaryIdleSoakNoSpuriousRebinds(t *testing.T) {
	ts := newTelemetryServer(t)
	wall := clock.NewFake(time.Date(2026, 12, 7, 1, 0, 0, 0, time.UTC))
	mono := useFakeMono(t, time.Hour)
	b, host, _ := testBridge(t, Options{Clock: wall})
	h := startT(t, b, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)
	waitStatus(t, b, h, "running and control_live", func(st status) bool {
		return running(st) && st.Bridge.ControlLive
	})

	check(t, b.LinkChanged(h, pathJSON("satisfied", "en0")))
	poll.Until(t, 10*time.Second, "baseline link state", func() bool { return host.has(`network: default interface "en0"`) }, nil)
	waitTelemetry(t, ts, "baseline link_change flushed", func() bool {
		_, ok := hasEvent(ts.events(), "link_change")
		return ok
	})

	rebindsBefore := statusOf(t, b, h).Bridge.Rebinds
	seqBefore := statusOf(t, b, h).Bridge.LinkSeq
	linkEventsBefore := 0
	for _, e := range ts.events() {
		if e.Kind == "link_change" {
			linkEventsBefore++
		}
	}

	for range 100 {
		check(t, b.LinkChanged(h, pathJSON("satisfied", "en0")))
	}
	for range 50 {
		check(t, b.Sleep(h))
		wall.Advance(1500 * time.Millisecond)
		mono.advance(1200 * time.Millisecond)
		check(t, b.Wake(h))
	}

	st := statusOf(t, b, h).Bridge
	if st.Rebinds != rebindsBefore {
		t.Fatalf("stationary soak rebinds = %d, want %d", st.Rebinds, rebindsBefore)
	}
	if st.LinkSeq != seqBefore {
		t.Fatalf("stationary soak link_seq = %d, want %d", st.LinkSeq, seqBefore)
	}
	linkEventsAfter := 0
	for _, e := range ts.events() {
		if e.Kind == "link_change" {
			linkEventsAfter++
		}
	}
	if linkEventsAfter != linkEventsBefore {
		t.Fatalf("stationary soak link_change telemetry events = %d, want %d", linkEventsAfter, linkEventsBefore)
	}
}
