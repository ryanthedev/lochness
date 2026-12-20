package core_test

import (
	"context"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

// recEvictor records Evict calls; hook (if set) runs inside Evict.
type recEvictor struct {
	mu      sync.Mutex
	evicted []keys.NodePublic
	hook    func(keys.NodePublic)
}

func (r *recEvictor) Evict(k keys.NodePublic) {
	r.mu.Lock()
	r.evicted = append(r.evicted, k)
	hook := r.hook
	r.mu.Unlock()
	if hook != nil {
		hook(k)
	}
}

func (r *recEvictor) got() []keys.NodePublic {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.evicted)
}

func testDERPMap() wire.DERPMap {
	return wire.DERPMap{Regions: map[int]wire.DERPRegion{900: {ID: 900, Code: "lochness", Nodes: []wire.DERPNode{{
		Name: "900a", HostName: "relay.test", Scheme: "http", Port: 8080, PublicKey: storetest.NodeKey(99)}}}}}
}

func TestDW_3_4_AdmitRelayClient(t *testing.T) {
	e := newEnv(t, "")
	mustAuthorized(t, e.register(t, 1, 1, e.authKey(t, core.PreAuthKeyOptions{})))
	if !e.svc.AdmitRelayClient(t.Context(), storetest.NodeKey(1)) {
		t.Fatal("registered node refused")
	}
	if e.svc.AdmitRelayClient(t.Context(), storetest.NodeKey(2)) {
		t.Fatal("unregistered node key admitted")
	}
	if e.logs.Has("DERP admission") {
		t.Fatal("a plain refusal was logged as a failure")
	}
	// An admission callback error (the store fails) refuses.
	e.store.set("View")
	if e.svc.AdmitRelayClient(t.Context(), storetest.NodeKey(1)) {
		t.Fatal("admitted while the store fails")
	}
	if !e.logs.Has("DERP admission") {
		t.Fatal("store failure not logged")
	}
	e.store.set()
	// A deleted node is refused.
	id := e.nodes(t)[0].ID
	if err := e.svc.DeleteNode(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if e.svc.AdmitRelayClient(t.Context(), storetest.NodeKey(1)) {
		t.Fatal("deleted node admitted")
	}
	// A canceled context refuses (fails closed).
	mustAuthorized(t, e.register(t, 3, 3, e.authKey(t, core.PreAuthKeyOptions{})))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if e.svc.AdmitRelayClient(ctx, storetest.NodeKey(3)) {
		t.Fatal("admitted on a canceled context")
	}
}

// DW-3.4: every netmap (one-shot, the first of a stream, and pushes)
// carries the DERP map with the relay's key; SetDERPMap copies its input
// and pushes to every stream.
func TestDW_3_4_DERPMapInEveryNetmap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHubEnv(t, core.HubConfig{})
		e.join(t, 1)
		e.join(t, 2)
		k, end := e.open(t, 1)
		defer end()
		if m := k.last(t); !m.DERPMap.IsZero() {
			t.Fatalf("DERP map before SetDERPMap: %+v", m.DERPMap)
		}
		in := testDERPMap()
		e.svc.SetDERPMap(in)
		in.Regions[900].Nodes[0].PublicKey = storetest.NodeKey(1) // the Service holds a copy
		in.Regions[901] = wire.DERPRegion{}
		e.advance(time.Second)
		want := testDERPMap()
		check := func(what string, m *wire.MapResponse) {
			t.Helper()
			if err := m.Validate(); err != nil {
				t.Fatalf("%s: %v", what, err)
			}
			if len(m.DERPMap.Regions) != 1 || m.DERPMap.Regions[900].Nodes[0].PublicKey != want.Regions[900].Nodes[0].PublicKey {
				t.Fatalf("%s: DERP map %+v", what, m.DERPMap)
			}
		}
		check("push after SetDERPMap", k.last(t))
		resp, err := e.svc.Map(t.Context(), storetest.MachineKey(2), wire.MapRequest{DiscoKey: storetest.DiscoKey(0), NodeKey: storetest.NodeKey(2)})
		if err != nil {
			t.Fatal(err)
		}
		check("one-shot map", &resp)
		k2, end2 := e.open(t, 2)
		defer end2()
		check("first netmap of a stream", k2.last(t))
		e.svc.SetDERPMap(wire.DERPMap{}) // the zero map: none
		e.advance(time.Second)
		if m := k.last(t); !m.DERPMap.IsZero() {
			t.Fatalf("DERP map after clearing it: %+v", m.DERPMap)
		}
	})
}

// DW-3.4: a map call carrying HomeDERP from a machine that never
// registered, or naming another machine's NodeKey, is refused and records
// nothing; an accepted one shows the value in peers' Node.HomeDERP and
// notifies them; HomeDERP is the whole current value (0 clears it).
func TestDW_3_4_HomeDERP(t *testing.T) {
	notes := &recNotifier{}
	e := newEnvDeps(t, func(d *core.Deps) { d.Notifier = notes })
	key := e.authKey(t, core.PreAuthKeyOptions{Reusable: true})
	mustAuthorized(t, e.register(t, 1, 1, key))
	mustAuthorized(t, e.register(t, 2, 2, key))
	before := e.snapshot(t)
	for name, c := range map[string]struct {
		m byte
		n keys.NodePublic
	}{"unregistered machine": {9, storetest.NodeKey(9)}, "foreign node key": {1, storetest.NodeKey(2)}} {
		for _, stream := range []bool{false, true} {
			var err error
			req := wire.MapRequest{DiscoKey: storetest.DiscoKey(0), NodeKey: c.n, HomeDERP: 900}
			if stream {
				_, err = e.svc.OpenStream(t.Context(), storetest.MachineKey(int(c.m)), req, newSink())
			} else {
				_, err = e.svc.Map(t.Context(), storetest.MachineKey(int(c.m)), req)
			}
			if err != core.ErrNotAuthorized {
				t.Fatalf("%s (stream %v): %v, want ErrNotAuthorized", name, stream, err)
			}
		}
	}
	if after := e.snapshot(t); after != before {
		t.Fatalf("refused HomeDERP calls changed the store:\n%s\n%s", before, after)
	}
	id1 := e.nodes(t)[0].ID
	n := notes.count(id1)
	if _, err := e.svc.Map(t.Context(), storetest.MachineKey(1), wire.MapRequest{DiscoKey: storetest.DiscoKey(0), NodeKey: storetest.NodeKey(1), HomeDERP: 900}); err != nil {
		t.Fatal(err)
	}
	if notes.count(id1) != n+1 {
		t.Fatal("a HomeDERP change did not notify")
	}
	resp, err := e.svc.Map(t.Context(), storetest.MachineKey(2), wire.MapRequest{DiscoKey: storetest.DiscoKey(0), NodeKey: storetest.NodeKey(2)})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Peers[0].HomeDERP != 900 || resp.Self.HomeDERP != 0 {
		t.Fatalf("peer home DERP %d, self %d; want 900, 0", resp.Peers[0].HomeDERP, resp.Self.HomeDERP)
	}
	if e.nodes(t)[0].HomeDERP != 900 {
		t.Fatal("HomeDERP not stored")
	}
	// Unchanged: no notification. 0: cleared.
	if _, err := e.svc.Map(t.Context(), storetest.MachineKey(1), wire.MapRequest{DiscoKey: storetest.DiscoKey(0), NodeKey: storetest.NodeKey(1), HomeDERP: 900}); err != nil {
		t.Fatal(err)
	}
	if notes.count(id1) != n+1 {
		t.Fatal("an unchanged HomeDERP notified")
	}
	if _, err := e.svc.Map(t.Context(), storetest.MachineKey(1), wire.MapRequest{DiscoKey: storetest.DiscoKey(0), NodeKey: storetest.NodeKey(1)}); err != nil {
		t.Fatal(err)
	}
	if e.nodes(t)[0].HomeDERP != 0 || notes.count(id1) != n+2 {
		t.Fatal("HomeDERP 0 did not clear the home region")
	}
	if _, err := e.svc.Map(t.Context(), storetest.MachineKey(1), wire.MapRequest{DiscoKey: storetest.DiscoKey(0), NodeKey: storetest.NodeKey(1), HomeDERP: -1}); err == nil {
		t.Fatal("negative HomeDERP accepted")
	}
}

// DW-3.2 / DW-3.4: an in-process DeleteNode evicts the node's key from
// the relay, also before Run ever loaded the held set, and outside the
// held-set mutex (an Evict that registers a node completes).
func TestDW_3_2_DeleteNodeEvicts(t *testing.T) {
	ev := &recEvictor{}
	e := newEnvDeps(t, func(d *core.Deps) { d.Relay = ev })
	key := e.authKey(t, core.PreAuthKeyOptions{Reusable: true})
	mustAuthorized(t, e.register(t, 1, 1, key))
	done := make(chan error, 1)
	ev.hook = func(keys.NodePublic) {
		_, err := e.svc.Register(context.Background(), storetest.MachineKey(2), wire.RegisterRequest{DiscoKey: storetest.DiscoKey(0), NodeKey: storetest.NodeKey(2), AuthKey: key})
		done <- err
	}
	if err := e.svc.DeleteNode(t.Context(), e.nodes(t)[0].ID); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Evict ran under the held-set mutex")
	}
	if got := ev.got(); !slices.Equal(got, []keys.NodePublic{storetest.NodeKey(1)}) {
		t.Fatalf("evicted %v, want [%v]", got, storetest.NodeKey(1))
	}
	// A failed delete evicts nothing.
	if err := e.svc.DeleteNode(t.Context(), 999); err == nil {
		t.Fatal("deleting a missing node succeeded")
	}
	id2 := e.nodes(t)[0].ID
	e.store.set("Nodes")
	if err := e.svc.DeleteNode(t.Context(), id2); err == nil {
		t.Fatal("delete succeeded while Nodes fails")
	}
	e.store.set()
	if len(ev.got()) != 1 {
		t.Fatalf("failed deletes evicted %v", ev.got())
	}
}

// A machine that binds a new node key: the relay drops the old key.
func TestRekeyEvictsOldKey(t *testing.T) {
	ev := &recEvictor{}
	e := newEnvDeps(t, func(d *core.Deps) { d.Relay = ev })
	key := e.authKey(t, core.PreAuthKeyOptions{Reusable: true})
	mustAuthorized(t, e.register(t, 1, 1, key))
	mustAuthorized(t, e.register(t, 1, 1, key)) // same key: nothing
	if len(ev.got()) != 0 {
		t.Fatalf("re-register with the same key evicted %v", ev.got())
	}
	mustAuthorized(t, e.register(t, 1, 7, key))
	if got := ev.got(); !slices.Equal(got, []keys.NodePublic{storetest.NodeKey(1)}) {
		t.Fatalf("evicted %v, want the old key", got)
	}
}

// DW-3.2 / DW-3.4: a node deleted by another process is evicted by the
// generation poller, with or without a stream; the register that races a
// reload is never evicted (DW-1.10 with Evict).
func TestDW_3_2_PollerEvicts(t *testing.T) {
	ev := &recEvictor{}
	p := &pollEnv{notes: &recNotifier{}, bs: &blockStore{}}
	p.hubEnv = newHubEnv(t, core.HubConfig{}, func(d *core.Deps) {
		p.bs.Store = d.Store
		d.Store, d.Notifier, d.Relay = p.bs, p.notes, ev
	})
	p.cli = core.New(core.Deps{Store: p.store.Store, Clock: p.clock, Random: storetest.NewSeqRand(100)})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); p.svc.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })

	id1 := p.join(t, 1)
	p.bs.arm()
	p.pollUntilEntered(t)
	registered := make(chan uint64)
	go func() {
		r, _ := p.svc.Register(context.Background(), storetest.MachineKey(2), wire.RegisterRequest{DiscoKey: storetest.DiscoKey(0), NodeKey: storetest.NodeKey(2), AuthKey: p.key})
		registered <- r.NodeID
	}()
	time.Sleep(20 * time.Millisecond)
	close(p.bs.release)
	id2 := <-registered
	if _, _, err := p.cli.CreatePreAuthKey(t.Context(), core.PreAuthKeyOptions{Expiry: time.Hour}); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		p.poll()
		time.Sleep(5 * time.Millisecond)
	}
	if len(ev.got()) != 0 {
		t.Fatalf("racing register evicted: %v", ev.got())
	}
	p.cliDelete(t, id1, nil) // no stream
	eventually(t, "node 1's eviction", func() bool { return slices.Contains(ev.got(), storetest.NodeKey(1)) })
	k := p.openStream(t, 2)
	p.cliDelete(t, id2, k)
	eventually(t, "node 2's eviction", func() bool { return slices.Contains(ev.got(), storetest.NodeKey(2)) })
	if got := ev.got(); len(got) != 2 {
		t.Fatalf("evicted %v, want each deleted key once", got)
	}
	// Two nodes deleted between polls go in one reload, in ID order.
	id3, id4 := p.join(t, 3), p.join(t, 4)
	for _, id := range []uint64{id4, id3} {
		if err := p.cli.DeleteNode(t.Context(), id); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, "both evictions", func() bool { p.poll(); return len(ev.got()) == 4 })
	if got := ev.got(); !slices.Contains(got, storetest.NodeKey(3)) || !slices.Contains(got, storetest.NodeKey(4)) {
		t.Fatalf("evicted %v", got)
	}
}
