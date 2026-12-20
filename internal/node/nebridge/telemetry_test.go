package nebridge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/adapters/control"
	"github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/poll"
)

// telemetryServer wraps fakeServer to also implement control.TelemetryClient.
type telemetryServer struct {
	*fakeServer
	tmu      sync.Mutex
	received []wire.TelemetryEvent
	sendErr  error
	calls    int
}

func newTelemetryServer(t *testing.T) *telemetryServer {
	t.Helper()
	ts := &telemetryServer{fakeServer: newFakeServer(t)}
	old := newControl
	newControl = func(control.Options) core.ControlConnector { return ts }
	t.Cleanup(func() { newControl = old })
	return ts
}

func (ts *telemetryServer) Client(u string, pin keys.MachinePublic) core.ControlClient {
	return &telemetryClient{ControlClient: ts.fakeServer.Client(u, pin), ts: ts}
}

func (ts *telemetryServer) events() []wire.TelemetryEvent {
	ts.tmu.Lock()
	defer ts.tmu.Unlock()
	out := make([]wire.TelemetryEvent, len(ts.received))
	copy(out, ts.received)
	return out
}

func (ts *telemetryServer) callCount() int {
	ts.tmu.Lock()
	defer ts.tmu.Unlock()
	return ts.calls
}

func (ts *telemetryServer) setSendErr(err error) {
	ts.tmu.Lock()
	defer ts.tmu.Unlock()
	ts.sendErr = err
}

type telemetryClient struct {
	core.ControlClient
	ts *telemetryServer
}

func (c *telemetryClient) SendTelemetry(_ context.Context, req wire.TelemetryRequest) (wire.TelemetryResponse, error) {
	c.ts.tmu.Lock()
	defer c.ts.tmu.Unlock()
	c.ts.calls++
	if c.ts.sendErr != nil {
		return wire.TelemetryResponse{}, c.ts.sendErr
	}
	c.ts.received = append(c.ts.received, req.Events...)
	return wire.TelemetryResponse{Accepted: len(req.Events)}, nil
}

func hasEvent(events []wire.TelemetryEvent, kind string) (wire.TelemetryEvent, bool) {
	for _, e := range events {
		if e.Kind == kind {
			return e, true
		}
	}
	return wire.TelemetryEvent{}, false
}

func waitTelemetry(t *testing.T, ts *telemetryServer, desc string, cond func() bool) {
	t.Helper()
	poll.Until(t, 5*time.Second, desc, cond, func() string {
		return fmt.Sprintf("calls=%d events=%+v", ts.callCount(), ts.events())
	})
}

func TestDW_3_2_QueuePersistenceAndBounds(t *testing.T) {
	dir := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 11, 27, 14, 0, 0, 0, time.UTC))
	var logs []string
	logf := func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }

	q := newTelemetryQueue(dir, clk, logf)
	if got := q.peek(10); got != nil {
		t.Fatalf("empty peek = %v, want nil", got)
	}
	for i := range maxTelemetryQueue + 15 {
		clk.Advance(time.Second)
		q.enqueue(wire.TelemetryEvent{Kind: "test", Detail: fmt.Sprintf("ev-%d", i)})
	}
	// Reload in a fresh queue instance from disk.
	q2 := newTelemetryQueue(dir, clk, logf)
	all := q2.peek(maxTelemetryQueue + 10)
	if len(all) != maxTelemetryQueue {
		t.Fatalf("reloaded %d events, want %d", len(all), maxTelemetryQueue)
	}
	if all[0].Detail != "ev-15" || all[len(all)-1].Detail != fmt.Sprintf("ev-%d", maxTelemetryQueue+14) {
		t.Fatalf("FIFO bounds wrong: first=%q last=%q", all[0].Detail, all[len(all)-1].Detail)
	}
	// Drop more than len clamps cleanly.
	q2.drop(maxTelemetryQueue + 5)
	if got := q2.peek(10); got != nil {
		t.Fatalf("after drop all: %v, want nil", got)
	}

	// Corrupt JSON file is ignored cleanly.
	qPath := filepath.Join(dir, telemetryQueueFileName)
	check(t, os.WriteFile(qPath, []byte("{corrupt"), 0o600))
	q3 := newTelemetryQueue(dir, clk, logf)
	if got := q3.peek(10); got != nil {
		t.Fatalf("corrupt file yielded %v, want nil", got)
	}

	// File with > maxTelemetryQueue events + invalid events filters and caps on load.
	var big []wire.TelemetryEvent
	big = append(big, wire.TelemetryEvent{Kind: ""}) // invalid: empty kind & zero time
	for i := range maxTelemetryQueue + 5 {
		big = append(big, wire.TelemetryEvent{At: clk.Now().UTC(), Kind: "k", Detail: fmt.Sprintf("d-%d", i)})
	}
	raw, err := json.Marshal(telemetryQueueFile{V: 1, Events: big})
	check(t, err)
	check(t, os.WriteFile(qPath, raw, 0o600))
	q4 := newTelemetryQueue(dir, clk, logf)
	got4 := q4.peek(maxTelemetryQueue + 5)
	if len(got4) != maxTelemetryQueue || got4[0].Detail != "d-5" {
		t.Fatalf("loaded %d events first=%q, want %d d-5", len(got4), got4[0].Detail, maxTelemetryQueue)
	}

	// Read error (directory in place of file) logs and starts empty.
	badDir := t.TempDir()
	check(t, os.Mkdir(filepath.Join(badDir, telemetryQueueFileName), 0o700))
	q5 := newTelemetryQueue(badDir, clk, logf)
	if got := q5.peek(10); got != nil {
		t.Fatalf("read error yielded %v, want nil", got)
	}

	// Save error on nonexistent dir logs without panicking.
	qBad := newTelemetryQueue("/nonexistent/lochness-telemetry-dir", clk, logf)
	qBad.enqueue(wire.TelemetryEvent{Kind: "k"})
	if !strings.Contains(strings.Join(logs, "\n"), "telemetry: save queue:") {
		t.Fatalf("expected save queue warning in logs: %v", logs)
	}
}

func TestDW_3_2_EmitEventValidation(t *testing.T) {
	newTelemetryServer(t)
	clk := clock.NewFake(time.Date(2026, 11, 27, 14, 0, 0, 0, time.UTC))
	b, _, _ := testBridge(t, Options{Clock: clk})
	h := startT(t, b, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)
	t.Cleanup(func() { _ = b.Stop(h) })

	if err := b.EmitEvent(999, []byte(`{"v":1,"kind":"x"}`)); !errors.Is(err, ErrNoHandle) {
		t.Fatalf("unknown handle: %v, want ErrNoHandle", err)
	}
	big := make([]byte, MaxConfigBytes+1)
	if err := b.EmitEvent(h, big); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversized: %v, want ErrInvalid", err)
	}
	for name, js := range map[string]string{
		"malformed":     `{"v":1`,
		"unknown field": `{"v":1,"kind":"k","extra":1}`,
		"wrong version": `{"v":2,"kind":"k"}`,
		"empty kind":    `{"v":1,"kind":""}`,
	} {
		if err := b.EmitEvent(h, []byte(js)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v, want ErrInvalid", name, err)
		}
	}
}

func TestDW_3_2_AutoEmitLifecycleAndHealth(t *testing.T) {
	ts := newTelemetryServer(t)
	// Add two peers so health snapshot exercises peer path counting.
	ts.set(func(f *fakeServer) {
		f.peers = []wire.Node{
			{ID: 2, Name: "p1", NodeKey: keys.NodePublicFromRaw32([32]byte{10}), Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")}},
			{ID: 3, Name: "p2", NodeKey: keys.NodePublicFromRaw32([32]byte{11}), Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.3/32")}},
		}
	})
	clk := clock.NewFake(time.Date(2026, 11, 27, 14, 0, 0, 0, time.UTC))
	var mono time.Duration
	origMono := monoNow
	monoNow = func() time.Duration { return mono }
	t.Cleanup(func() { monoNow = origMono })

	b, _, _ := testBridge(t, Options{Clock: clk})
	h := startT(t, b, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)
	waitStatus(t, b, h, "running and control_live", func(st status) bool {
		return st.BackendState == localapi.StateRunning && st.Bridge.ControlLive
	})

	// tunnel_start flushed automatically.
	waitTelemetry(t, ts, "tunnel_start flushed", func() bool {
		_, ok := hasEvent(ts.events(), "tunnel_start")
		return ok
	})

	// LinkChanged baseline + no-op duplicate + real roam.
	check(t, b.LinkChanged(h, []byte(`{"v":1,"status":"satisfied","interface":"en0","expensive":false}`)))
	check(t, b.LinkChanged(h, []byte(`{"v":1,"status":"satisfied","interface":"en0","expensive":false}`)))
	check(t, b.LinkChanged(h, []byte(`{"v":1,"status":"satisfied","interface":"pdp_ip0","expensive":true}`)))
	waitTelemetry(t, ts, "link_change pdp_ip0 flushed", func() bool {
		for _, e := range ts.events() {
			if e.Kind == "link_change" && e.Interface == "pdp_ip0" && e.Metrics["link_seq"] >= 1 {
				return true
			}
		}
		return false
	})

	// Swift emits footprint event.
	check(t, b.EmitEvent(h, []byte(`{"v":1,"kind":"footprint","interface":"pdp_ip0","detail":"up","metrics":{"phys_footprint_bytes":18432000}}`)))
	waitTelemetry(t, ts, "footprint flushed", func() bool {
		e, ok := hasEvent(ts.events(), "footprint")
		return ok && e.Metrics["phys_footprint_bytes"] == 18432000
	})

	// Sleep: must NOT flush sleep event or wake radio on 5-min timer while sleeping.
	callsBeforeSleep := ts.callCount()
	check(t, b.Sleep(h))
	clk.Advance(defaultHealthInterval + time.Second)
	mono += time.Second // wall advanced 5m1s, mono advanced 1s -> wake_gap_ms = 300000
	// Give worker goroutine a moment to process any timer tick if it were buggy.
	time.Sleep(50 * time.Millisecond)
	if got := ts.callCount(); got != callsBeforeSleep {
		t.Fatalf("SendTelemetry called while sleeping: before=%d after=%d", callsBeforeSleep, got)
	}
	if _, ok := hasEvent(ts.events(), "health"); ok {
		t.Fatal("health snapshot emitted while sleeping")
	}

	// Wake: advance fake clock past the 1s control retry (the 5m sleep tripped
	// the map stream's idle watchdog), then wake flushes automatically (no standalone sleep event).
	check(t, b.Wake(h))
	clk.Advance(2 * time.Second)
	waitTelemetry(t, ts, "wake flushed without standalone sleep", func() bool {
		evs := ts.events()
		_, hasSleep := hasEvent(evs, "sleep")
		w, hasWake := hasEvent(evs, "wake")
		return !hasSleep && hasWake &&
			w.Metrics["wake_gap_ms"] == 300000 &&
			w.Metrics["wall_sleep_ms"] == (defaultHealthInterval+time.Second).Milliseconds()
	})

	// Advance 5 minutes while awake -> health snapshot with all required metrics.
	// Advancing 5m trips the map stream idle watchdog (1m58s), so wait for it
	// to enter backoff and then advance 2s to reconnect and flush.
	clk.Advance(defaultHealthInterval)
	waitStatus(t, b, h, "map stream idle timeout", func(st status) bool {
		return !st.Bridge.ControlLive
	})
	clk.Advance(2 * time.Second)
	waitTelemetry(t, ts, "health snapshot flushed", func() bool {
		e, ok := hasEvent(ts.events(), "health")
		if !ok {
			return false
		}
		for _, k := range []string{"heap_bytes", "goroutines", "peers_direct", "peers_derp", "staged_flushes", "no_peer_dropped", "filter_dropped", "micro_wakes", "phys_footprint_bytes"} {
			if _, present := e.Metrics[k]; !present {
				return false
			}
		}
		return e.Metrics["phys_footprint_bytes"] == 18432000 && e.Metrics["goroutines"] > 0
	})

	// Stop flushes tunnel_stop best-effort.
	check(t, b.Stop(h))
	e, ok := hasEvent(ts.events(), "tunnel_stop")
	if !ok || e.Metrics["phys_footprint_bytes"] != 18432000 {
		t.Fatalf("tunnel_stop not flushed with footprint: %+v", ts.events())
	}
}

func TestDW_3_4_OfflineBufferedEventsFlushWhenOnline(t *testing.T) {
	ts := newTelemetryServer(t)
	ts.set(func(f *fakeServer) { f.down = true })
	stateDir := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 11, 27, 15, 0, 0, 0, time.UTC))

	// Session 1: completely offline. Buffer events to telemetry-queue.json.
	b1, _, _ := testBridge(t, Options{Clock: clk})
	h1 := startT(t, b1, fakeURL, stateDir, `,"auth_key":"`+testAuthKey+`"`)
	check(t, b1.LinkChanged(h1, []byte(`{"v":1,"status":"satisfied","interface":"en0","expensive":false}`)))
	check(t, b1.EmitEvent(h1, []byte(`{"v":1,"kind":"reasserting","interface":"en0","detail":"path satisfied","metrics":{"reasserting":1,"phys_footprint_bytes":16000000}}`)))
	check(t, b1.Sleep(h1))
	clk.Advance(minRebindSleep)
	check(t, b1.Wake(h1))
	check(t, b1.Stop(h1))

	if ts.callCount() != 0 {
		t.Fatalf("offline session made %d SendTelemetry calls, want 0", ts.callCount())
	}
	// Verify telemetry-queue.json exists on disk with all buffered events.
	raw, err := os.ReadFile(filepath.Join(stateDir, telemetryQueueFileName))
	check(t, err)
	var qf telemetryQueueFile
	check(t, json.Unmarshal(raw, &qf))
	if len(qf.Events) < 5 {
		t.Fatalf("expected >=5 offline buffered events on disk, got %d: %+v", len(qf.Events), qf.Events)
	}

	// Session 2: server comes online; same StateDir flushes buffered events automatically.
	ts.set(func(f *fakeServer) { f.down = false })
	b2, _, _ := testBridge(t, Options{Clock: clk})
	h2 := startT(t, b2, fakeURL, stateDir, `,"auth_key":"`+testAuthKey+`"`)
	t.Cleanup(func() { _ = b2.Stop(h2) })
	waitStatus(t, b2, h2, "running and control_live", func(st status) bool {
		return st.BackendState == localapi.StateRunning && st.Bridge.ControlLive
	})

	waitTelemetry(t, ts, "offline buffered events flushed", func() bool {
		evs := ts.events()
		_, hasReassert := hasEvent(evs, "reasserting")
		_, hasStop := hasEvent(evs, "tunnel_stop")
		return hasReassert && hasStop && len(evs) >= len(qf.Events)+1
	})

	// Test transient send error -> backoff -> retry timer flushes.
	callsBeforeErr := ts.callCount()
	ts.setSendErr(errors.New("transient 500"))
	check(t, b2.EmitEvent(h2, []byte(`{"v":1,"kind":"retry_test","detail":"after backoff"}`)))
	waitTelemetry(t, ts, "failed send attempted", func() bool {
		return ts.callCount() > callsBeforeErr
	})
	ts.setSendErr(nil)
	clk.Advance(telemetryRetryDelay)
	waitTelemetry(t, ts, "retry_test flushed after backoff", func() bool {
		_, ok := hasEvent(ts.events(), "retry_test")
		return ok
	})
}

func TestTelemetryNonSenderAndPeerPaths(t *testing.T) {
	// Exercise flushTelemetry when ControlClient does not implement TelemetryClient
	// and healthEvent peer path branches (PathDirect / PathDERP).
	f := newFakeServer(t)
	clk := clock.NewFake(time.Date(2026, 11, 27, 16, 0, 0, 0, time.UTC))
	b, _, _ := testBridge(t, Options{Clock: clk})
	h := startT(t, b, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)
	t.Cleanup(func() { _ = b.Stop(h) })
	waitStatus(t, b, h, "running and control_live", func(st status) bool {
		return st.BackendState == localapi.StateRunning && st.Bridge.ControlLive
	})
	// Non-TelemetryClient leaves queue intact without error.
	_ = f
	check(t, b.EmitEvent(h, []byte(`{"v":1,"kind":"buffered_only"}`)))

	b.mu.Lock()
	tun := b.tunnels[h]
	b.mu.Unlock()
	n := tun.n.Load()
	if err := tun.flushTelemetry(context.Background(), n, time.Second); err != nil {
		t.Fatalf("flushTelemetry with non-TelemetryClient: %v", err)
	}

	// Peer path classification helper covers PathDirect, PathDERP, PathNone.
	direct, derp := countPeerPaths([]localapi.PeerStatus{
		{Path: localapi.PeerPath{Kind: localapi.PathDirect}},
		{Path: localapi.PeerPath{Kind: localapi.PathDERP}},
		{Path: localapi.PeerPath{Kind: localapi.PathNone}},
	})
	if direct != 1 || derp != 1 {
		t.Fatalf("countPeerPaths = (%d, %d), want (1, 1)", direct, derp)
	}

	// flushTelemetry while not Running (even if live is flipped true) returns nil.
	f2 := newFakeServer(t)
	f2.set(func(f *fakeServer) { f.down = true })
	b2, _, _ := testBridge(t, Options{Clock: clk})
	h2 := startT(t, b2, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)
	t.Cleanup(func() { _ = b2.Stop(h2) })
	b2.mu.Lock()
	tun2 := b2.tunnels[h2]
	b2.mu.Unlock()
	n2 := tun2.n.Load()
	n2.live.mu.Lock()
	n2.live.live = true
	n2.live.mu.Unlock()
	if err := tun2.flushTelemetry(context.Background(), n2, time.Second); err != nil {
		t.Fatalf("flushTelemetry while not Running: %v", err)
	}
}
