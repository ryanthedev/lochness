package core_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

const period = 24 * time.Hour

// lifeEnv is a hubEnv whose keys expire after period, with a relay that
// records evictions and Run going (inside a synctest bubble).
type lifeEnv struct {
	*hubEnv
	ev *recEvictor
}

func newLifeEnv(t *testing.T, mods ...func(*core.Deps)) *lifeEnv {
	t.Helper()
	l := &lifeEnv{ev: &recEvictor{}}
	// No keepalives: a fake-clock jump of a day can land while a
	// keepalive's Send is in flight on the writer goroutine, so the next
	// keepalive finds that Send a day old and the stream is evicted as
	// stalled.
	l.hubEnv = newHubEnv(t, core.HubConfig{OfflineGrace: time.Second, KeepAlive: 1000 * period, KeepAliveJitter: -1}, append([]func(*core.Deps){func(d *core.Deps) {
		d.KeyExpiry, d.Relay, d.EphemeralGrace = period, l.ev, time.Minute
	}}, mods...)...)
	l.key = l.authKey(t, core.PreAuthKeyOptions{Reusable: true, Expiry: 1000 * period})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); l.svc.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	synctest.Wait()
	return l
}

func (l *lifeEnv) node(t *testing.T, id uint64) core.Node {
	t.Helper()
	for _, n := range l.nodes(t) {
		if n.ID == id {
			return n
		}
	}
	t.Fatalf("node %d not found", id)
	return core.Node{}
}

// rotate registers machine m with node key n, naming old.
func (l *lifeEnv) rotate(t *testing.T, m, n byte, old keys.NodePublic, authKey string) wire.RegisterResponse {
	t.Helper()
	r, err := l.svc.Register(t.Context(), storetest.MachineKey(int(m)), wire.RegisterRequest{
		NodeKey: storetest.NodeKey(int(n)), DiscoKey: storetest.DiscoKey(int(n)), AuthKey: authKey, Hostname: "h", OldNodeKey: old})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (l *lifeEnv) mapAs(m, n byte) error {
	_, err := l.svc.Map(context.Background(), storetest.MachineKey(int(m)), wire.MapRequest{NodeKey: storetest.NodeKey(int(n)), DiscoKey: storetest.DiscoKey(int(n))})
	return err
}

func (l *lifeEnv) streamAs(m, n byte) error {
	_, err := l.svc.OpenStream(context.Background(), storetest.MachineKey(int(m)), wire.MapRequest{NodeKey: storetest.NodeKey(int(n)), DiscoKey: storetest.DiscoKey(int(n))}, newSink())
	return err
}

// DW-1.11 (server): a granted registration and a granted rotation set
// KeyExpiry = now + period on the server's clock; the same-key Register of
// an expired node answers NodeKeyExpired and writes nothing, with or
// without an auth key; a zero KeyExpiry never expires.
func TestP3_DW_1_11_ServerExpiryRules(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLifeEnv(t)
		id := l.join(t, 1)
		if got := l.node(t, id).KeyExpiry; !got.Equal(t0.Add(period)) {
			t.Fatalf("KeyExpiry %v, want %v", got, t0.Add(period))
		}
		l.advance(period)
		before := l.snapshot(t)
		for _, key := range []string{"", l.key} {
			r := l.register(t, 1, 1, key)
			if !r.NodeKeyExpired || r.Authorized || !strings.Contains(r.Error, "expired") {
				t.Fatalf("same-key register of an expired node (auth key %t): %+v", key != "", r)
			}
		}
		if after := l.snapshot(t); after != before {
			t.Fatalf("an expired same-key register wrote:\n%s\n%s", before, after)
		}
		// The rotation is granted with a fresh expiry, same ID and addresses.
		r := l.rotate(t, 1, 11, storetest.NodeKey(1), l.key)
		mustAuthorized(t, r)
		if n := l.node(t, id); r.NodeID != id || !n.KeyExpiry.Equal(l.clock.Now().Add(period)) || n.NodeKey != storetest.NodeKey(11) {
			t.Fatalf("after rotation: %+v (response %+v)", n, r)
		}
		// Zero KeyExpiry (a row from before plan 3) never expires.
		if err := l.svc.SetNodeExpiry(t.Context(), id, time.Time{}); err != nil {
			t.Fatal(err)
		}
		l.advance(100 * period)
		if err := l.mapAs(1, 11); err != nil {
			t.Fatalf("Map of a node without expiry: %v", err)
		}
		// NoExpiry survives a rotation.
		mustAuthorized(t, l.rotate(t, 1, 12, storetest.NodeKey(11), l.key))
		if n := l.node(t, id); !n.KeyExpiry.IsZero() || !n.NoExpiry {
			t.Fatalf("rotation of a node with expiry disabled: %+v", n)
		}
	})
}

// Keys never expire with KeyExpiry 0.
func TestNoKeyExpiryConfigured(t *testing.T) {
	e := newEnv(t, "")
	r := e.register(t, 1, 1, e.authKey(t, core.PreAuthKeyOptions{}))
	mustAuthorized(t, r)
	if n := e.nodes(t)[0]; !n.KeyExpiry.IsZero() || e.svc.Expired(n) {
		t.Fatalf("node %+v", n)
	}
}

// DW-1.2 (server half): expiry is decided on the server's Clock only. The
// request carries no client time, so a node whose own clock is a year
// off in either direction is served until the server's clock passes
// KeyExpiry and refused from then on, to the nanosecond.
func TestP3_DW_1_2_ExpiryFollowsServerClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLifeEnv(t)
		l.join(t, 1)
		l.clock.Advance(period - time.Nanosecond)
		if err := l.mapAs(1, 1); err != nil {
			t.Fatalf("1 ns before expiry: %v", err)
		}
		l.clock.Advance(time.Nanosecond)
		if err := l.mapAs(1, 1); !errors.Is(err, core.ErrNotAuthorized) {
			t.Fatalf("at expiry: %v, want ErrNotAuthorized", err)
		}
	})
}

// DW-1.5: a rotation naming an OldNodeKey that is not the machine's
// current key (another machine's, or a stale one of its own) is refused
// with no state change; after a rotation the old key's relay connection
// is evicted and refused, and Map and a stream with the old key get
// ErrNotAuthorized and record nothing, while the new key is served.
func TestP3_DW_1_5_RotationRules(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLifeEnv(t)
		id := l.join(t, 1)
		l.join(t, 2)
		before := l.snapshot(t)
		for _, old := range []keys.NodePublic{storetest.NodeKey(2), storetest.NodeKey(9)} {
			mustRefused(t, l.rotate(t, 1, 11, old, l.key), "old node key is not this machine's current node key")
		}
		if after := l.snapshot(t); after != before {
			t.Fatalf("a refused rotation wrote:\n%s\n%s", before, after)
		}
		k, _ := l.open(t, 1)
		r := l.rotate(t, 1, 11, storetest.NodeKey(1), l.key)
		mustAuthorized(t, r)
		synctest.Wait()
		if r.NodeID != id || !k.isClosed() || !slices.Contains(l.ev.got(), storetest.NodeKey(1)) {
			t.Fatalf("rotation: id %d, old stream closed %v, evicted %v", r.NodeID, k.isClosed(), l.ev.got())
		}
		if l.svc.AdmitRelayClient(t.Context(), storetest.NodeKey(1)) || !l.svc.AdmitRelayClient(t.Context(), storetest.NodeKey(11)) {
			t.Fatal("relay admission after rotation: old admitted or new refused")
		}
		before = l.snapshot(t)
		if err := l.mapAs(1, 1); !errors.Is(err, core.ErrNotAuthorized) {
			t.Fatalf("Map with the old key: %v", err)
		}
		if err := l.streamAs(1, 1); !errors.Is(err, core.ErrNotAuthorized) {
			t.Fatalf("stream with the old key: %v", err)
		}
		if after := l.snapshot(t); after != before {
			t.Fatalf("an old-key Map recorded:\n%s\n%s", before, after)
		}
		if err := l.mapAs(1, 11); err != nil {
			t.Fatalf("Map with the new key: %v", err)
		}
		// The current key named as OldNodeKey of a new machine is ignored:
		// it registers as a new node.
		r = l.rotate(t, 5, 15, storetest.NodeKey(9), l.key)
		mustAuthorized(t, r)
		if r.NodeID == id {
			t.Fatal("new machine took the rotated node's ID")
		}
	})
}

// DW-1.7 (server): an expired node's Map and stream open get
// ErrNotAuthorized and record nothing; its open stream is closed, its
// relay key evicted and it drops out of every peer's netmap once the
// Clock reaches its expiry (Run's next poll); nodes expire does the same
// at once in process.
func TestP3_DW_1_7_ExpiredNodeRefusedAndDropped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLifeEnv(t)
		a := l.join(t, 1)
		b := l.join(t, 2)
		ka, _ := l.open(t, 1)
		kb, _ := l.open(t, 2)
		l.advance(time.Second)
		if _, listed := peerOnline(kb.last(t), a); !listed {
			t.Fatal("A not in B's netmap")
		}
		// B's key gets a later expiry, so only A expires.
		if err := l.svc.SetNodeExpiry(t.Context(), b, t0.Add(10*period)); err != nil {
			t.Fatal(err)
		}
		l.advance(period) // A expires; Run's poll runs at a whole second
		l.advance(time.Second)
		l.advance(time.Second) // the hub's push
		if !ka.isClosed() || !slices.Contains(l.ev.got(), storetest.NodeKey(1)) {
			t.Fatalf("expired A: stream closed %v, evicted %v", ka.isClosed(), l.ev.got())
		}
		if _, listed := peerOnline(kb.last(t), a); listed {
			t.Fatalf("expired A still in B netmap: %+v logs %v", kb.last(t), l.logs.Lines())
		}
		if l.svc.AdmitRelayClient(t.Context(), storetest.NodeKey(1)) {
			t.Fatal("expired key admitted to the relay")
		}
		before := l.snapshot(t)
		if err := l.mapAs(1, 1); !errors.Is(err, core.ErrNotAuthorized) {
			t.Fatalf("expired Map: %v", err)
		}
		if err := l.streamAs(1, 1); !errors.Is(err, core.ErrNotAuthorized) {
			t.Fatalf("expired stream: %v", err)
		}
		if after := l.snapshot(t); after != before {
			t.Fatal("an expired node's Map recorded something")
		}
		ns := l.nodes(t)
		if !l.svc.Expired(ns[0]) || l.svc.Expired(ns[1]) || !core.WireNode(ns[0], nil, l.clock.Now()).Expired {
			t.Fatalf("Expired flags: %v %v", l.svc.Expired(ns[0]), l.svc.Expired(ns[1]))
		}
		// nodes expire, in process: B's stream closes at once.
		if err := l.svc.ExpireNode(t.Context(), b); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if !kb.isClosed() || !slices.Contains(l.ev.got(), storetest.NodeKey(2)) {
			t.Fatal("nodes expire: stream not closed or key not evicted")
		}
		// A later expiry makes the key valid again.
		if err := l.svc.SetNodeExpiry(t.Context(), b, l.clock.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if err := l.mapAs(2, 2); err != nil {
			t.Fatalf("Map after the expiry was moved later: %v", err)
		}
		// A past time expires at once, as nodes expire does.
		if err := l.svc.SetNodeExpiry(t.Context(), b, l.clock.Now().Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
		if err := l.mapAs(2, 2); !errors.Is(err, core.ErrNotAuthorized) {
			t.Fatalf("Map after an expiry in the past: %v", err)
		}
		if !l.logs.Has("expired node 2") || !l.logs.Has("key expires at") {
			t.Fatalf("log lines: %v", l.logs.Lines())
		}
	})
}

// A node expired by another process (lochness-server nodes expire) is
// noticed by Run's generation poll.
func TestP3_DW_1_7_ExpireFromAnotherProcess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLifeEnv(t)
		a := l.join(t, 1)
		ka, _ := l.open(t, 1)
		cli := core.New(core.Deps{Store: l.store.Store, Clock: l.clock, Random: storetest.NewSeqRand(100)})
		if err := cli.ExpireNode(t.Context(), a); err != nil {
			t.Fatal(err)
		}
		l.advance(core.GenerationPollInterval)
		if !ka.isClosed() || !slices.Contains(l.ev.got(), storetest.NodeKey(1)) {
			t.Fatal("expiry by another process not handled")
		}
	})
}

// Review m2: a node whose expiry another process lifts (lochness-server
// nodes set-expiry --state) is pushed to the peers' streams at the next
// reload, as a deletion or an expiry is.
func TestUnexpireFromAnotherProcessNotifies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLifeEnv(t)
		a := l.join(t, 1)
		l.join(t, 2)
		kb, _ := l.open(t, 2)
		if err := l.svc.ExpireNode(t.Context(), a); err != nil {
			t.Fatal(err)
		}
		l.advance(time.Second)
		if len(kb.last(t).Peers) != 0 {
			t.Fatal("the expired node is still a peer")
		}
		cli := core.New(core.Deps{Store: l.store.Store, Clock: l.clock, Random: storetest.NewSeqRand(100)})
		if err := cli.SetNodeExpiry(t.Context(), a, l.clock.Now().Add(period)); err != nil {
			t.Fatal(err)
		}
		kb.reset()
		l.advance(core.GenerationPollInterval)
		l.advance(time.Second) // the push's batch tick
		if nm := kb.maps(); len(nm) == 0 || len(nm[len(nm)-1].Peers) != 1 {
			t.Fatalf("after the other process lifted the expiry: %d netmaps pushed", len(nm))
		}
	})
}

// A node whose key expires while its stream is open is cut off at expiry
// even when this server did not register it (another Service on the same
// store, with no generation bump): the stream open notes the expiry.
// (Security review of the WIP commit, 2026-11-24.)
func TestP3_DW_1_7_StreamOpenNotesExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLifeEnv(t)
		l.advance(core.GenerationPollInterval) // Run's first reload: no nodes, no expiry
		other := core.New(core.Deps{Store: l.store.Store, Clock: l.clock, Random: storetest.NewSeqRand(100), KeyExpiry: period})
		r, err := other.Register(t.Context(), storetest.MachineKey(1), wire.RegisterRequest{
			NodeKey: storetest.NodeKey(1), DiscoKey: storetest.DiscoKey(1), AuthKey: l.key})
		if err != nil || !r.Authorized {
			t.Fatal(r, err)
		}
		k, _ := l.open(t, 1)
		l.advance(period - time.Second)
		if k.isClosed() {
			t.Fatal("closed before expiry")
		}
		l.advance(time.Second)
		l.advance(core.GenerationPollInterval)
		if !k.isClosed() || !slices.Contains(l.ev.got(), storetest.NodeKey(1)) {
			t.Fatal("stream of an expired key kept open")
		}
	})
}

// DW-1.7: the rotation, nodes expire and ephemeral GC take the held-set
// mutex before their commit and tell the Notifier, close streams and
// evict only after releasing it: a Notifier and an Evictor that call
// Register inside complete.
func TestP3_DW_1_7_LifecycleNotifiesOutsideMutex(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		notes := &recNotifier{}
		l := newLifeEnv(t, func(d *core.Deps) { d.Notifier = notes })
		eph := l.authKey(t, core.PreAuthKeyOptions{Reusable: true, Ephemeral: true, Expiry: 1000 * period})
		a := l.join(t, 1)
		e := l.register(t, 3, 3, eph)
		mustAuthorized(t, e)
		reentered, inside := 0, false
		reenter := func() {
			if inside { // the re-entrant Register's own notification
				return
			}
			inside = true
			defer func() { inside = false }()
			reentered++
			if _, err := l.svc.Register(context.Background(), storetest.MachineKey(9), wire.RegisterRequest{
				NodeKey: storetest.NodeKey(9), DiscoKey: storetest.DiscoKey(9), AuthKey: l.key}); err != nil {
				t.Errorf("re-entrant Register: %v", err)
			}
		}
		notes.hook = func(uint64) { reenter() }
		l.ev.hook = func(keys.NodePublic) { reenter() }
		mustAuthorized(t, l.rotate(t, 1, 11, storetest.NodeKey(1), l.key)) // rotation
		if err := l.svc.ExpireNode(t.Context(), a); err != nil {           // nodes expire
			t.Fatal(err)
		}
		_, end := l.open(t, 3)
		end()
		l.advance(time.Minute) // ephemeral GC
		if n := len(l.nodes(t)); n != 2 {
			t.Fatalf("%d nodes, want the expired one and machine 9 (ephemeral deleted)", n)
		}
		if reentered < 6 {
			t.Fatalf("hooks ran %d times", reentered)
		}
	})
}

// DW-1.3: an ephemeral node is deleted after the disconnect grace; a
// reconnect inside the grace keeps it; a non-ephemeral node stays.
func TestP3_DW_1_3_EphemeralGC(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLifeEnv(t)
		eph := l.authKey(t, core.PreAuthKeyOptions{Reusable: true, Ephemeral: true, Expiry: 1000 * period})
		mustAuthorized(t, l.register(t, 1, 1, eph))
		l.join(t, 2)
		_, end1 := l.open(t, 1)
		_, end2 := l.open(t, 2)
		end1()
		end2()
		l.advance(30 * time.Second)
		k, _ := l.open(t, 1) // back inside the grace
		l.advance(time.Hour)
		if n := len(l.nodes(t)); n != 2 || k.isClosed() {
			t.Fatalf("%d nodes after a reconnect inside the grace (stream closed %v)", n, k.isClosed())
		}
		_, end1 = l.open(t, 1)
		end1()
		l.advance(time.Minute - time.Nanosecond)
		if n := len(l.nodes(t)); n != 2 {
			t.Fatal("deleted before the grace ended")
		}
		l.advance(time.Nanosecond)
		ns := l.nodes(t)
		if len(ns) != 1 || ns[0].Ephemeral || !slices.Contains(l.ev.got(), storetest.NodeKey(1)) {
			t.Fatalf("after the grace: %+v, evicted %v", ns, l.ev.got())
		}
		if !l.logs.Has("deleted ephemeral node 1") {
			t.Fatal("no GC line")
		}
	})
}

// A stream end reads only its own node's row, never the node table: when
// every stream ends at once (a load generator exiting, a network blip),
// a whole-table read per stream end is n^2 rows in flight (the lab's
// 10,000-stream scale run was OOM-killed by it). With Nodes failing, the
// ephemeral node's stream end still arms its GC timer.
func TestStreamEndReadsOneRow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLifeEnv(t)
		eph := l.authKey(t, core.PreAuthKeyOptions{Ephemeral: true, Expiry: 1000 * period})
		mustAuthorized(t, l.register(t, 1, 1, eph))
		_, end := l.open(t, 1)
		l.store.set("Nodes")
		end()
		l.store.set()
		if l.logs.Has("ephemeral GC: reading node 1") {
			t.Fatalf("the stream end read the node table: %v", l.logs.Lines())
		}
		l.advance(time.Minute)
		if n := len(l.nodes(t)); n != 0 {
			t.Fatalf("%d nodes, want the ephemeral node deleted after its grace", n)
		}
	})
}

// Review M2a: Run does not return while an ephemeral GC that already
// started is still running, so the caller may close the store after it.
func TestRunWaitsForEphemeralGC(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHubEnv(t, core.HubConfig{OfflineGrace: time.Second, KeepAlive: 1000 * period, KeepAliveJitter: -1},
			// The grace ends between two store polls: a poll while the GC
			// holds heldMu would block Run on a mutex, which synctest.Wait
			// does not count as durably blocked.
			func(d *core.Deps) { d.EphemeralGrace = time.Minute + core.GenerationPollInterval/2 })
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); e.svc.Run(ctx) }()
		synctest.Wait()
		e.advance(0) // Run's first reload, before the node exists; its polls then fall on whole seconds
		eph := e.authKey(t, core.PreAuthKeyOptions{Ephemeral: true, Expiry: 1000 * period})
		mustAuthorized(t, e.register(t, 1, 1, eph))
		_, end := e.open(t, 1)
		end()
		for range 60 { // Run's polls, one at a time, up to just before the GC
			e.advance(core.GenerationPollInterval)
		}
		entered, release := make(chan struct{}), make(chan struct{})
		e.store.holdNext(func() { close(entered); <-release })
		go e.clock.Advance(core.GenerationPollInterval / 2) // the GC fires and blocks in its delete
		<-entered
		cancel()
		synctest.Wait()
		select {
		case <-done:
			close(release)
			t.Fatal("Run returned while an ephemeral GC was still running")
		default:
		}
		close(release)
		<-done
		if n := len(e.nodes(t)); n != 0 {
			t.Fatalf("%d nodes: the GC that was running did not finish", n)
		}
	})
}

// DW-1.3: ephemeral nodes that are offline when Run starts (never
// streamed, or left from an earlier run) are deleted after the grace.
func TestP3_DW_1_3_EphemeralOfflineAtStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHubEnv(t, core.HubConfig{}, func(d *core.Deps) { d.EphemeralGrace = time.Minute })
		mustAuthorized(t, e.register(t, 1, 1, e.authKey(t, core.PreAuthKeyOptions{Ephemeral: true})))
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); e.svc.Run(ctx) }()
		t.Cleanup(func() { cancel(); <-done })
		synctest.Wait()
		e.advance(time.Second) // Run's first reload arms the GC
		e.advance(time.Minute)
		if n := len(e.nodes(t)); n != 0 {
			t.Fatalf("%d nodes, want the offline ephemeral node deleted; logs %v", n, e.logs.Lines())
		}
	})
}

// The GC retries a failed delete after another grace, skips a node that
// is gone or opened a stream meanwhile, and arms nothing after Run ends.
func TestEphemeralGCEdges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLifeEnv(t)
		eph := l.authKey(t, core.PreAuthKeyOptions{Reusable: true, Ephemeral: true, Expiry: 1000 * period})
		id := l.register(t, 1, 1, eph).NodeID
		_, end := l.open(t, 1)
		end()
		l.store.set("BumpGeneration")
		l.advance(time.Minute)
		if !l.logs.Has("ephemeral GC: deleting node 1") || len(l.nodes(t)) != 1 {
			t.Fatal("failed delete not logged")
		}
		l.store.set()
		l.advance(time.Minute)
		if len(l.nodes(t)) != 0 {
			t.Fatal("retry did not delete")
		}
		// Deleted by the admin first: the timer finds nothing.
		id = l.register(t, 2, 2, eph).NodeID
		_, end = l.open(t, 2)
		end()
		if err := l.svc.DeleteNode(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		l.advance(time.Minute)
		// A stream end whose node read fails is logged.
		id = l.register(t, 3, 3, eph).NodeID
		_, end = l.open(t, 3)
		l.store.set("View")
		end()
		l.store.set()
		if !l.logs.Has("ephemeral GC: reading node 3") {
			t.Fatal("read failure not logged")
		}
		// A stream end of a node deleted meanwhile arms nothing.
		_, end = l.open(t, 3)
		if err := l.svc.DeleteNode(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		end()
		// A timer that fires while the node streams again keeps it (the
		// stream opened under the timer's feet: armed by a stall's end).
		id = l.register(t, 4, 4, eph).NodeID
		_, end = l.open(t, 4)
		end()
		l.advance(30 * time.Second)
		k, _ := l.open(t, 4)
		l.advance(time.Hour)
		if k.isClosed() || len(l.nodes(t)) != 1 {
			t.Fatal("streaming ephemeral node removed")
		}
		// A non-ephemeral node named by a stale timer stays: the GC checks
		// the row. Tested through a re-registration under a normal key.
		_, end = l.open(t, 4)
		end()
		mustAuthorized(t, l.rotate(t, 4, 14, storetest.NodeKey(4), l.key))
		l.advance(time.Minute)
		if len(l.nodes(t)) != 1 {
			t.Fatal("a node no longer ephemeral was deleted")
		}
	})
}

// Admin expiry writes fail cleanly: unknown node, store failure.
func TestExpiryWriteErrors(t *testing.T) {
	e := newEnv(t, "")
	if err := e.svc.ExpireNode(t.Context(), 9); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("ExpireNode(9) = %v", err)
	}
	id := e.register(t, 1, 1, e.authKey(t, core.PreAuthKeyOptions{})).NodeID
	e.store.set("BumpGeneration")
	if err := e.svc.SetNodeExpiry(t.Context(), id, time.Time{}); !errors.Is(err, errFault) {
		t.Fatalf("SetNodeExpiry with a store fault = %v", err)
	}
	e.store.set("NodeByID")
	if err := e.svc.ExpireNode(t.Context(), id); !errors.Is(err, errFault) {
		t.Fatalf("ExpireNode with a store fault = %v", err)
	}
}

// DW-1.4 (core): API keys are stored as a hash; a valid key is accepted,
// a malformed, unknown, wrong or revoked one is refused with ErrBadAPIKey.
func TestP3_DW_1_4_APIKeys(t *testing.T) {
	e := newEnv(t, "")
	text, k, err := e.svc.CreateAPIKey(t.Context())
	if err != nil || !strings.HasPrefix(text, "lnapi-"+k.ID+"-") {
		t.Fatalf("CreateAPIKey: %q %+v %v", text, k, err)
	}
	ks, err := e.svc.ListAPIKeys(t.Context())
	if err != nil || len(ks) != 1 || ks[0].ID != k.ID || ks[0].Hash != k.Hash {
		t.Fatalf("ListAPIKeys: %+v %v", ks, err)
	}
	if strings.Contains(e.snapshotAPI(t), text[len("lnapi-")+17:]) {
		t.Fatal("the secret is stored")
	}
	if id, err := e.svc.CheckAPIKey(t.Context(), text); err != nil || id != k.ID {
		t.Fatalf("valid key: %q %v", id, err)
	}
	wrong := text[:len(text)-1] + string("01"[text[len(text)-1]%2])
	for _, bad := range []string{"", "lnapi-", text[:20], strings.ToUpper(text), "lnauth-" + text[6:], wrong,
		"lnapi-ffffffffffffffff-" + strings.Repeat("0", 64)} {
		if _, err := e.svc.CheckAPIKey(t.Context(), bad); !errors.Is(err, core.ErrBadAPIKey) {
			t.Errorf("CheckAPIKey(%q) = %v", bad, err)
		}
	}
	if err := e.svc.RevokeAPIKey(t.Context(), k.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CheckAPIKey(t.Context(), text); !errors.Is(err, core.ErrBadAPIKey) {
		t.Fatalf("revoked key: %v", err)
	}
	if err := e.svc.RevokeAPIKey(t.Context(), "ffffffffffffffff"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("revoking an unknown key: %v", err)
	}
	if !e.logs.Has("created API key "+k.ID) || !e.logs.Has("revoked API key "+k.ID) || e.logs.Has(text) {
		t.Fatalf("log lines: %v", e.logs.Lines())
	}
	// Store and randomness failures.
	e.store.set("View")
	if _, err := e.svc.CheckAPIKey(t.Context(), text); err == nil || errors.Is(err, core.ErrBadAPIKey) {
		t.Fatalf("CheckAPIKey with a store fault = %v", err)
	}
	if _, err := e.svc.ListAPIKeys(t.Context()); !errors.Is(err, errFault) {
		t.Fatalf("ListAPIKeys with a store fault = %v", err)
	}
	e.store.set("Update")
	if _, _, err := e.svc.CreateAPIKey(t.Context()); !errors.Is(err, errFault) {
		t.Fatalf("CreateAPIKey with a store fault = %v", err)
	}
	e.store.set()
	bad := core.New(core.Deps{Store: storetest.NewMem(), Clock: e.clock, Random: failRand{}})
	if _, _, err := bad.CreateAPIKey(t.Context()); err == nil {
		t.Fatal("CreateAPIKey without randomness succeeded")
	}
}

func (e *env) snapshotAPI(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	err := e.store.Store.View(t.Context(), func(tx core.Tx) error {
		ks, err := tx.APIKeys()
		for _, k := range ks {
			b.WriteString(k.ID + string(k.Hash[:]))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}
