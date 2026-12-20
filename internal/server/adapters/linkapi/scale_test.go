package linkapi

import (
	"context"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/poll"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

// heapNow is the live heap after a GC.
func heapNow() uint64 {
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms.HeapAlloc
}

// Scale (plan 7 Phase 3): 1024 nodes, each with 4 endpoints, imported
// over one link (the importer's caps raised to 1024) through the real
// responder, Noise and a chunked snapshot; then every node changing at
// once (sent as a fresh snapshot) and three alone (sent as upserts). The
// heap the link holds, both ends in this process (the exporter's look
// and session state, the importer's set, imports and IDs, the importer's
// mem store copy, and the hub's state for one node streaming a netmap
// with the 1024 imported peers), stays under scaleBudget.
func TestP7_3_Scale1024(t *testing.T) {
	const (
		n           = wire.MaxLinkNodes
		scaleBudget = 4 << 20
	)
	a := newSideDeps(t, 1, func(d *core.Deps) { d.LinkMaxImports, d.LinkMaxPeers = n, n })
	b := newSide(t, 2)
	eps := func(i, port int) []netip.AddrPort {
		var out []netip.AddrPort
		for j := range 4 {
			out = append(out, netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, byte(j), byte(i)}), uint16(port+i)))
		}
		return out
	}
	setEndpoints := func(port int, ids ...uint64) {
		t.Helper()
		if err := b.store.Update(t.Context(), func(tx core.Tx) error {
			for _, id := range ids {
				nd, err := tx.NodeByID(id)
				if err != nil {
					return err
				}
				nd.Endpoints = eps(int(id), port)
				if err := tx.UpdateNode(nd); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	var ids []uint64
	if err := b.store.Update(t.Context(), func(tx core.Tx) error {
		for i := 2; i <= n; i++ {
			a6 := b.pool.IPv6.Addr().As16()
			a6[14], a6[15] = byte(i>>8), byte(i)
			id, err := tx.InsertNode(core.Node{Machine: storetest.MachineKey(10_000 + i), NodeKey: storetest.NodeKey(10_000 + i), DiscoKey: storetest.DiscoKey(10_000 + i),
				Name: fmt.Sprintf("s%d", i), Tags: []string{"tag:x"}, Addresses: []netip.Prefix{netip.PrefixFrom(netip.AddrFrom16(a6), 128)}, Endpoints: eps(i, 1000)})
			ids = append(ids, id)
			if err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	heap0 := heapNow()
	la := a.linkTo(t, "b", b)
	b.linkTo(t, "a", a)
	// a's node streams a netmap that sees the link (so the budget holds
	// the hub's netmaps with 1024 imported peers too).
	if err := a.svc.AddLinkRule(t.Context(), "b", core.LinkRule{Src: []string{"tag:x"}, Dst: []string{"link:b"}}); err != nil {
		t.Fatal(err)
	}
	k := &countSink{}
	end, err := a.svc.OpenStream(t.Context(), storetest.MachineKey(1), wire.MapRequest{NodeKey: storetest.NodeKey(1), DiscoKey: storetest.DiscoKey(1)}, k)
	if err != nil {
		t.Fatal(err)
	}
	defer end()
	ctx, cancel := context.WithCancel(t.Context())
	done := a.feedAsync(ctx, la)
	defer func() { cancel(); <-done }()
	start := time.Now()
	waitImported(t, a, "b", n)
	took := time.Since(start)
	heap1 := heapNow()
	waitPort := func(what string, port int, count int) {
		t.Helper()
		poll.Until(t, 10*time.Second, what, func() bool {
			got := 0
			for _, nd := range a.svc.Imported("b") {
				if len(nd.Endpoints) == 4 && int(nd.Endpoints[0].Port()) >= port && int(nd.Endpoints[0].Port()) < port+n+1 {
					got++
				}
			}
			return got == count
		}, nil)
	}
	setEndpoints(20_000, ids...) // all at once: a snapshot
	waitPort("every node's new endpoints", 20_000, n-1)
	setEndpoints(40_000, ids[:3]...) // three: upserts
	waitPort("three nodes' new endpoints", 40_000, 3)
	poll.Until(t, 5*time.Second, "a netmap with every imported peer", func() bool {
		k.mu.Lock()
		defer k.mu.Unlock()
		return k.peers == n
	}, nil)
	heap2 := heapNow()
	t.Logf("1024 nodes imported in %v; link heap %d KiB after the snapshot, %d KiB after the changes (budget %d KiB); counters %v",
		took.Round(time.Millisecond), (int64(heap1)-int64(heap0))>>10, (int64(heap2)-int64(heap0))>>10, scaleBudget>>10, a.link.Counters())
	for _, h := range []uint64{heap1, heap2} {
		if int64(h)-int64(heap0) > scaleBudget {
			t.Fatalf("the link holds %d bytes, over %d", int64(h)-int64(heap0), scaleBudget)
		}
	}
	if !slices.ContainsFunc(b.logs.Lines(), func(l string) bool { return l == "link a: feed to the peer opened (1024 nodes exported)" }) {
		t.Fatalf("logs %v", b.logs.Lines())
	}
}
