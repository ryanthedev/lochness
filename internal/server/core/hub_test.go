package core_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

// sink is a fake StreamSink. With a gate, every Send waits for a value on
// it (or for Close); err makes Send fail.
type sink struct {
	mu     sync.Mutex
	got    []*wire.MapResponse
	gate   chan struct{}
	err    error
	closed bool
	done   chan struct{}
}

func newSink() *sink { return &sink{done: make(chan struct{})} }

func (k *sink) Send(nm *wire.MapResponse) error {
	k.mu.Lock()
	gate, err := k.gate, k.err
	k.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-k.done:
			return errors.New("sink closed")
		}
	}
	if err != nil {
		return err
	}
	k.mu.Lock()
	k.got = append(k.got, nm)
	k.mu.Unlock()
	return nil
}

func (k *sink) Close() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.closed {
		k.closed = true
		close(k.done)
	}
}

func (k *sink) set(f func(k *sink)) {
	k.mu.Lock()
	defer k.mu.Unlock()
	f(k)
}

// maps are the netmaps received (keepalives left out).
func (k *sink) maps() []*wire.MapResponse {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []*wire.MapResponse
	for _, m := range k.got {
		if !m.KeepAlive {
			out = append(out, m)
		}
	}
	return out
}

func (k *sink) keepAlives() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	n := 0
	for _, m := range k.got {
		if m.KeepAlive {
			n++
		}
	}
	return n
}

func (k *sink) reset() { k.set(func(k *sink) { k.got = nil }) }

func (k *sink) isClosed() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.closed
}

// last is the newest netmap received.
func (k *sink) last(t *testing.T) *wire.MapResponse {
	t.Helper()
	ms := k.maps()
	if len(ms) == 0 {
		t.Fatal("no netmap received")
	}
	return ms[len(ms)-1]
}

// hubEnv is an env with a reusable auth key, for stream tests; run them
// inside a synctest bubble so stream writers can be waited for.
type hubEnv struct {
	*env
	key string
}

func newHubEnv(t *testing.T, cfg core.HubConfig, mods ...func(*core.Deps)) *hubEnv {
	t.Helper()
	e := newEnvDeps(t, func(d *core.Deps) {
		d.Hub = cfg
		for _, m := range mods {
			m(d)
		}
	})
	return &hubEnv{env: e, key: e.authKey(t, core.PreAuthKeyOptions{Reusable: true})}
}

func (e *hubEnv) join(t *testing.T, i byte) uint64 {
	t.Helper()
	r := e.register(t, i, i, e.key)
	mustAuthorized(t, r)
	return r.NodeID
}

// open opens a stream for machine i (node key i).
func (e *hubEnv) open(t *testing.T, i byte) (*sink, func()) {
	t.Helper()
	k := newSink()
	end, err := e.svc.OpenStream(t.Context(), storetest.MachineKey(int(i)), wire.MapRequest{NodeKey: storetest.NodeKey(int(i)), DiscoKey: storetest.DiscoKey(int(i))}, k)
	if err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	return k, end
}

// advance moves the fake clock and lets every stream writer run.
func (e *hubEnv) advance(d time.Duration) {
	e.clock.Advance(d)
	synctest.Wait()
}

func peerOnline(nm *wire.MapResponse, id uint64) (online, listed bool) {
	for _, p := range nm.Peers {
		if p.ID == id {
			return p.Online, true
		}
	}
	return false, false
}

// DW-1.3: with BatchTick 250 ms, 20 joins within 1 s cause at most 6
// pushes per existing node, and the last push lists all 20.
func TestDW_1_3_BurstCoalesced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHubEnv(t, core.HubConfig{BatchTick: 250 * time.Millisecond})
		var sinks []*sink
		for i := byte(1); i <= 3; i++ {
			e.join(t, i)
		}
		for i := byte(1); i <= 3; i++ {
			k, _ := e.open(t, i)
			sinks = append(sinks, k)
		}
		if got := len(sinks[0].maps()); got != 1 {
			t.Fatalf("first netmap: %d sends before any tick", got)
		}
		e.advance(time.Second) // the opens' own pushes
		for _, k := range sinks {
			k.reset()
		}
		e.join(t, 4) // boundary: one join, one push
		e.advance(time.Second)
		for n, k := range sinks {
			if ms := k.maps(); len(ms) != 1 || len(ms[0].Peers) != 3 {
				t.Fatalf("node %d: %d pushes for one join", n+1, len(ms))
			}
			k.reset()
		}
		for i := byte(5); i < 25; i++ { // 20 joins in 1 s
			e.join(t, i)
			e.advance(50 * time.Millisecond)
		}
		e.advance(time.Second)
		for n, k := range sinks {
			ms := k.maps()
			if len(ms) == 0 || len(ms) > 6 {
				t.Fatalf("node %d got %d pushes, want 1..6", n+1, len(ms))
			}
			if last := ms[len(ms)-1]; len(last.Peers) != 23 {
				t.Fatalf("node %d's last push lists %d peers, want 3 + 20", n+1, len(last.Peers))
			}
			t.Logf("node %d: %d pushes for 20 joins", n+1, len(ms))
		}
		if st := e.svc.HubStats(); st.Streams != 3 || st.Pushes == 0 || st.Builds == 0 {
			t.Fatalf("stats %+v", st)
		}
	})
}

// DW-1.4: a stream that stops reading does not delay the others' pushes
// by more than one tick, holds at most one pending netmap (the newest),
// and is evicted at StallTimeout; its node shows offline after the
// grace period.
func TestDW_1_4_StalledStream(t *testing.T) {
	const tick = 250 * time.Millisecond
	cfg := core.HubConfig{BatchTick: tick, StallTimeout: 5 * time.Second, OfflineGrace: 10 * time.Second}
	t.Run("one pending, newest wins", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			e := newHubEnv(t, cfg)
			e.join(t, 1)
			e.join(t, 2)
			ka, _ := e.open(t, 1)
			kb, _ := e.open(t, 2)
			e.advance(time.Second)
			gate := make(chan struct{})
			ka.set(func(k *sink) { k.gate = gate })
			sent := len(ka.maps())
			for i := byte(3); i <= 7; i++ { // five changes while A is stuck
				e.join(t, i)
				e.advance(tick)
				if got := len(kb.last(t).Peers); got != int(i)-1 {
					t.Fatalf("B's push after join %d lists %d peers: delayed by the stalled stream", i, got)
				}
			}
			gate <- struct{}{} // the write in progress
			gate <- struct{}{} // the one pending netmap
			synctest.Wait()
			ms := ka.maps()[sent:]
			if len(ms) != 2 || len(ms[1].Peers) != 6 {
				t.Fatalf("stalled stream wrote %d netmaps (last %d peers), want 2: the stuck one and the newest", len(ms), len(ms[len(ms)-1].Peers))
			}
			if st := e.svc.HubStats(); st.Backpressure == 0 || st.Evictions != 0 {
				t.Fatalf("stats %+v", st)
			}
		})
	})
	t.Run("evicted at StallTimeout, offline after the grace", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			e := newHubEnv(t, cfg)
			a := e.join(t, 1)
			e.join(t, 2)
			ka, _ := e.open(t, 1)
			kb, _ := e.open(t, 2)
			e.advance(time.Second)
			ka.set(func(k *sink) { k.gate = make(chan struct{}) })
			e.join(t, 3)
			e.advance(tick) // A's write starts and blocks
			e.join(t, 4)
			e.advance(tick) // a newer netmap waits behind it
			e.advance(5*time.Second - tick - time.Millisecond)
			if ka.isClosed() {
				t.Fatal("evicted before StallTimeout")
			}
			e.advance(time.Millisecond)
			if !ka.isClosed() || e.svc.HubStats().Evictions != 1 || slices.Contains(e.svc.Streams(), a) {
				t.Fatalf("not evicted at StallTimeout: closed %v, stats %+v", ka.isClosed(), e.svc.HubStats())
			}
			if on, _ := peerOnline(kb.last(t), a); !on {
				t.Fatal("A offline before the grace period ended")
			}
			e.advance(10*time.Second + tick)
			if on, listed := peerOnline(kb.last(t), a); on || !listed {
				t.Fatalf("after the grace B sees A online=%v listed=%v", on, listed)
			}
		})
	})
}

// DW-1.6: keepalives arrive every KeepAlive plus the jitter read from
// Random; without randomness, no jitter.
func TestDW_1_6_KeepAlive(t *testing.T) {
	for name, tc := range map[string]struct {
		rnd  core.Random
		want time.Duration
	}{
		"jitter":    {fixedRand(0xff), 50*time.Second + time.Duration(^uint64(0)%uint64(9*time.Second+1))},
		"no jitter": {failJitter{storetest.NewSeqRand(0)}, 50 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := newHubEnv(t, core.HubConfig{}, func(d *core.Deps) { d.Random = tc.rnd })
				e.join(t, 1)
				k, _ := e.open(t, 1)
				e.advance(tc.want - time.Nanosecond)
				if n := k.keepAlives(); n != 0 {
					t.Fatalf("%d keepalives before %v", n, tc.want)
				}
				e.advance(time.Nanosecond)
				if n := k.keepAlives(); n != 1 {
					t.Fatalf("%d keepalives at %v", n, tc.want)
				}
				e.advance(tc.want)
				if n := k.keepAlives(); n != 2 || e.svc.HubStats().KeepAlives != 2 {
					t.Fatalf("%d keepalives after two intervals", n)
				}
			})
		})
	}
}

// failJitter fails the hub's 8-byte jitter reads and serves the rest
// (auth keys, the ULA prefix).
type failJitter struct{ core.Random }

func (r failJitter) Read(p []byte) (int, error) {
	if len(p) == 8 {
		return 0, errors.New("no entropy")
	}
	return r.Random.Read(p)
}

// fixedRand fills every Read with b.
type fixedRand byte

func (r fixedRand) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(r)
	}
	return len(p), nil
}

// A keepalive never replaces a netmap waiting behind a slow write.
func TestKeepAliveDoesNotReplaceNetmap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHubEnv(t, core.HubConfig{KeepAlive: time.Second, KeepAliveJitter: -1, StallTimeout: time.Hour})
		e.join(t, 1)
		e.join(t, 2)
		k, _ := e.open(t, 1)
		e.advance(500 * time.Millisecond)
		gate := make(chan struct{})
		k.set(func(k *sink) { k.gate = gate })
		e.join(t, 3)
		e.advance(250 * time.Millisecond) // netmap write blocks
		e.join(t, 4)
		e.advance(250 * time.Millisecond) // newer netmap waits
		e.advance(time.Second)            // a keepalive is due
		k.reset()
		gate <- struct{}{}
		gate <- struct{}{}
		synctest.Wait()
		if ms := k.maps(); len(ms) != 2 || len(ms[1].Peers) != 3 || k.keepAlives() != 0 {
			t.Fatalf("after the stall: %d netmaps, %d keepalives", len(ms), k.keepAlives())
		}
		close(gate)
	})
}

// DW-1.5 (core half): a node's second stream closes its first; the node
// stays online throughout (no offline push) and counts once against the
// cap.
func TestDW_1_5_SameNodeReplaces(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHubEnv(t, core.HubConfig{MaxStreams: 2})
		a := e.join(t, 1)
		e.join(t, 2)
		first, _ := e.open(t, 1)
		kb, _ := e.open(t, 2)
		e.advance(time.Second)
		second, _ := e.open(t, 1) // at the cap: a replacement is not refused
		if !first.isClosed() || second.isClosed() || len(e.svc.Streams()) != 2 {
			t.Fatalf("first closed %v, second closed %v, streams %v", first.isClosed(), second.isClosed(), e.svc.Streams())
		}
		e.advance(time.Minute)
		for _, nm := range kb.maps() {
			if on, _ := peerOnline(nm, a); !on {
				t.Fatal("B saw A offline across the replacement")
			}
		}
	})
}

// DW-1.5 (core half): beyond MaxStreams a new stream is refused with
// ErrStreamLimit, nothing recorded; register and one-shot map still work;
// once a stream ends a new one is admitted; 0 means no cap.
func TestDW_1_5_StreamCap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHubEnv(t, core.HubConfig{MaxStreams: 1})
		e.join(t, 1)
		e.join(t, 2)
		_, end := e.open(t, 1)
		before := e.snapshot(t)
		k := newSink()
		_, err := e.svc.OpenStream(t.Context(), storetest.MachineKey(2), wire.MapRequest{DiscoKey: storetest.DiscoKey(0), NodeKey: storetest.NodeKey(2), Endpoints: eps("192.0.2.9:1")}, k)
		if !errors.Is(err, core.ErrStreamLimit) || e.snapshot(t) != before {
			t.Fatalf("OpenStream beyond the cap = %v (store changed: %v)", err, e.snapshot(t) != before)
		}
		e.join(t, 3) // register is never refused by the cap
		if _, err := e.svc.Map(t.Context(), storetest.MachineKey(2), wire.MapRequest{DiscoKey: storetest.DiscoKey(0), NodeKey: storetest.NodeKey(2)}); err != nil {
			t.Fatal(err)
		}
		end()
		end() // idempotent
		e.open(t, 2)
	})
	synctest.Test(t, func(t *testing.T) {
		e := newHubEnv(t, core.HubConfig{})
		for i := byte(1); i <= 5; i++ {
			e.join(t, i)
			e.open(t, i)
		}
		if len(e.svc.Streams()) != 5 {
			t.Fatalf("streams %v with no cap", e.svc.Streams())
		}
	})
}

// DW-1.11 (core half): a stream from a machine that never registered, or
// naming another machine's node key, is refused with ErrNotAuthorized, is
// never in the hub (no push, not online) and leaves the store unchanged;
// the same holds for a one-shot map call.
func TestDW_1_11_StreamRefusals(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHubEnv(t, core.HubConfig{})
		e.join(t, 1)
		e.join(t, 2)
		watcher, _ := e.open(t, 1)
		e.advance(time.Second)
		watcher.reset()
		before := e.snapshot(t)
		for name, c := range map[string]struct {
			m, n byte
		}{"never registered": {9, 9}, "foreign node key": {2, 1}} {
			k := newSink()
			req := wire.MapRequest{DiscoKey: storetest.DiscoKey(0), NodeKey: storetest.NodeKey(int(c.n)), Endpoints: eps("192.0.2.7:7"), Stream: true}
			if _, err := e.svc.OpenStream(t.Context(), storetest.MachineKey(int(c.m)), req, k); !errors.Is(err, core.ErrNotAuthorized) {
				t.Fatalf("%s: OpenStream = %v", name, err)
			}
			if _, err := e.svc.Map(t.Context(), storetest.MachineKey(int(c.m)), req); !errors.Is(err, core.ErrNotAuthorized) {
				t.Fatalf("%s: Map = %v", name, err)
			}
			e.advance(time.Minute)
			if len(k.got) != 0 || len(e.svc.Streams()) != 1 || e.snapshot(t) != before {
				t.Fatalf("%s: pushes %d, streams %v, store changed %v", name, len(k.got), e.svc.Streams(), e.snapshot(t) != before)
			}
		}
		if len(watcher.maps()) != 0 {
			t.Fatal("a refused stream caused a push (marked a node online)")
		}
		if _, err := e.svc.OpenStream(t.Context(), storetest.MachineKey(1), wire.MapRequest{}, newSink()); !errors.Is(err, core.ErrInvalidRequest) {
			t.Fatalf("invalid request: %v", err)
		}
	})
}

// A node's first stream pushes it online to the others; a reconnect
// within the grace period pushes nothing; a one-shot map with new
// endpoints is pushed; one with the same endpoints is not.
func TestOnlineAndEndpointPushes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHubEnv(t, core.HubConfig{})
		e.join(t, 1)
		b := e.join(t, 2)
		ka, _ := e.open(t, 1)
		e.advance(time.Second)
		ka.reset()
		_, endB := e.open(t, 2)
		e.advance(time.Second)
		if on, _ := peerOnline(ka.last(t), b); !on {
			t.Fatal("B's stream did not push B online")
		}
		ka.reset()
		endB()
		e.advance(time.Second)
		e.open(t, 2) // within the grace
		e.advance(time.Minute)
		if n := len(ka.maps()); n != 0 {
			t.Fatalf("%d pushes for a reconnect within the grace", n)
		}
		req := wire.MapRequest{NodeKey: storetest.NodeKey(2), DiscoKey: storetest.DiscoKey(2), Endpoints: eps("192.0.2.2:2")}
		if _, err := e.svc.Map(t.Context(), storetest.MachineKey(2), req); err != nil {
			t.Fatal(err)
		}
		e.advance(time.Second)
		if got := ka.last(t); len(got.Peers) != 1 || !slices.Equal(got.Peers[0].Endpoints, req.Endpoints) {
			t.Fatalf("endpoint change not pushed: %+v", got.Peers)
		}
		ka.reset()
		if _, err := e.svc.Map(t.Context(), storetest.MachineKey(2), req); err != nil {
			t.Fatal(err)
		}
		e.advance(time.Second)
		if n := len(ka.maps()); n != 0 {
			t.Fatalf("%d pushes for unchanged endpoints", n)
		}
	})
}

// Deleting a node in process closes its stream at once and drops it from
// every netmap; a node re-registered under a new node key loses the
// stream opened under the old one.
func TestDeleteAndRekeyCloseStreams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHubEnv(t, core.HubConfig{})
		a := e.join(t, 1)
		e.join(t, 2)
		ka, _ := e.open(t, 1)
		kb, _ := e.open(t, 2)
		e.advance(time.Second)
		if err := e.svc.DeleteNode(t.Context(), a); err != nil {
			t.Fatal(err)
		}
		e.advance(time.Second)
		if !ka.isClosed() || len(kb.last(t).Peers) != 0 {
			t.Fatalf("after delete: A closed %v, B's peers %+v", ka.isClosed(), kb.last(t).Peers)
		}
		if gen, _ := e.store.Generation(t.Context()); gen < 2 { // key creation and the delete
			t.Fatalf("generation %d", gen)
		}
		mustAuthorized(t, e.register(t, 2, 7, e.key)) // machine 2, new node key 7
		if !kb.isClosed() {
			t.Fatal("stream opened under the old node key survived the re-key")
		}
	})
}

// A stream whose write fails is dropped (the sink closed) and its node
// goes offline after the grace period.
func TestWriteFailureDropsStream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHubEnv(t, core.HubConfig{OfflineGrace: time.Second})
		a := e.join(t, 1)
		e.join(t, 2)
		ka, _ := e.open(t, 1)
		kb, _ := e.open(t, 2)
		e.advance(time.Second)
		ka.set(func(k *sink) { k.err = errors.New("broken pipe") })
		e.join(t, 3)
		e.advance(250 * time.Millisecond)
		if !ka.isClosed() || slices.Contains(e.svc.Streams(), a) || !e.logs.Has("stream write failed") {
			t.Fatalf("closed %v, streams %v", ka.isClosed(), e.svc.Streams())
		}
		e.advance(2 * time.Second)
		if on, _ := peerOnline(kb.last(t), a); on {
			t.Fatal("A still online after the grace")
		}
	})
}

// A failed netmap build is logged and retried at the next tick.
func TestBuildFailureRetried(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHubEnv(t, core.HubConfig{})
		e.join(t, 1)
		e.join(t, 2)
		ka, _ := e.open(t, 1)
		e.advance(time.Second)
		ka.reset()
		for i, op := range []string{"View", "Nodes", "Pool"} {
			e.join(t, byte(3+i))
			ka.reset()
			e.store.set(op)
			e.advance(250 * time.Millisecond) // the join's push fails to build
			if len(ka.maps()) != 0 || !e.logs.Has("building 1 netmaps") {
				t.Fatalf("%s failing: no build failure", op)
			}
			e.store.set()
			e.advance(250 * time.Millisecond)
			if len(ka.maps()) != 1 || len(ka.last(t).Peers) != 2+i {
				t.Fatalf("%s failing: not retried: %d pushes", op, len(ka.maps()))
			}
		}
	})
}

// A node deleted by another process is dropped by the next push even
// before Run notices: its own stream is closed.
func TestFlushClosesDeletedNode(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHubEnv(t, core.HubConfig{})
		a := e.join(t, 1)
		e.join(t, 2)
		ka, _ := e.open(t, 1)
		e.open(t, 2)
		e.advance(time.Second)
		other := core.New(core.Deps{Store: e.store.Store, Clock: e.clock, Random: storetest.NewSeqRand(0)})
		if err := other.DeleteNode(t.Context(), a); err != nil {
			t.Fatal(err)
		}
		e.svc.NotifyNodeChanged(a)
		e.advance(time.Second)
		if !ka.isClosed() {
			t.Fatal("deleted node's stream still open")
		}
	})
}

// BatchTick < 0 pushes every change at once.
func TestNoBatching(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHubEnv(t, core.HubConfig{BatchTick: -1})
		e.join(t, 1)
		ka, _ := e.open(t, 1)
		ka.reset()
		for i := byte(2); i <= 4; i++ {
			e.join(t, i)
			synctest.Wait()
		}
		if n := len(ka.maps()); n != 3 || len(ka.last(t).Peers) != 3 {
			t.Fatalf("%d pushes for 3 joins without batching", n)
		}
	})
}

// A change committed between OpenStream's read and its attach is not
// lost: the new stream gets the newer netmap at the next tick (or at once
// without batching). The node reconnects within its grace period with the
// same endpoints, so OpenStream itself notifies nobody: only the epoch
// check can push the change.
func TestChangeDuringOpenIsPushed(t *testing.T) {
	for _, tick := range []time.Duration{0, -1} {
		synctest.Test(t, func(t *testing.T) {
			hook := &hookStore{}
			e := newHubEnv(t, core.HubConfig{BatchTick: tick}, func(d *core.Deps) { hook.Store = d.Store; d.Store = hook })
			e.join(t, 1)
			e.join(t, 2)
			_, end := e.open(t, 1)
			e.advance(time.Second)
			end() // node 1 stays online for the grace period
			other := core.New(core.Deps{Store: e.store.Store, Clock: e.clock, Random: storetest.NewSeqRand(0)})
			hook.after = func() { // inside OpenStream: another process registers node 3
				hook.after = nil
				if _, err := other.Register(t.Context(), storetest.MachineKey(3), wire.RegisterRequest{DiscoKey: storetest.DiscoKey(0), NodeKey: storetest.NodeKey(3), AuthKey: e.key}); err != nil {
					t.Error(err)
				}
				e.svc.NotifyAll()
			}
			k, _ := e.open(t, 1)
			e.advance(time.Second)
			if got := len(k.last(t).Peers); got != 2 {
				t.Fatalf("tick %v: the stream's last netmap lists %d peers, want 2 (the change made during the open)", tick, got)
			}
		})
	}
}

// hookStore runs after once each Update has committed.
type hookStore struct {
	core.Store
	after func()
}

func (h *hookStore) Update(ctx context.Context, fn func(core.Tx) error) error {
	err := h.Store.Update(ctx, fn)
	if h.after != nil {
		h.after()
	}
	return err
}

// After Run ends the hub arms no timers: changes push nothing and a
// keepalive does not come.
func TestRunEndStopsHub(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHubEnv(t, core.HubConfig{OfflineGrace: time.Second})
		e.join(t, 1)
		e.join(t, 2)
		ka, _ := e.open(t, 1)
		_, endB := e.open(t, 2)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); e.svc.Run(ctx) }()
		e.advance(time.Second)
		endB() // B's grace timer is pending
		cancel()
		<-done
		ka.reset()
		e.join(t, 3)
		e.advance(time.Hour)
		if len(ka.got) != 0 {
			t.Fatalf("%d envelopes after Run ended", len(ka.got))
		}
	})
}

// Plan 5 DW-8.1 (core half): HubStats.StreamsRefused counts each stream
// refused with ErrStreamLimit, and nothing else (not a node's replacement
// stream, not a refusal for another reason); MaxStreams reports the cap.
func TestP5_DW_8_1_StreamsRefusedCounted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHubEnv(t, core.HubConfig{MaxStreams: 1})
		if st := e.svc.HubStats(); st.StreamsRefused != 0 || e.svc.MaxStreams() != 1 {
			t.Fatalf("before any stream: %+v, MaxStreams %d", st, e.svc.MaxStreams())
		}
		e.join(t, 1)
		e.join(t, 2)
		e.open(t, 1)
		e.open(t, 1) // replaces: not refused
		for range 3 {
			_, err := e.svc.OpenStream(t.Context(), storetest.MachineKey(2), wire.MapRequest{DiscoKey: storetest.DiscoKey(2), NodeKey: storetest.NodeKey(2)}, newSink())
			if !errors.Is(err, core.ErrStreamLimit) {
				t.Fatal(err)
			}
		}
		_, err := e.svc.OpenStream(t.Context(), storetest.MachineKey(9), wire.MapRequest{DiscoKey: storetest.DiscoKey(9), NodeKey: storetest.NodeKey(9)}, newSink())
		if !errors.Is(err, core.ErrNotAuthorized) {
			t.Fatal(err)
		}
		if st := e.svc.HubStats(); st.StreamsRefused != 3 || st.Streams != 1 {
			t.Fatalf("stats %+v, want 3 refused and 1 open", st)
		}
	})
	if e := newHubEnv(t, core.HubConfig{}); e.svc.MaxStreams() != 0 {
		t.Fatalf("no cap: MaxStreams %d", e.svc.MaxStreams())
	}
}
