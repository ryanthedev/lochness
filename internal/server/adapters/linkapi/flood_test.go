package linkapi

import (
	"crypto/rand"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	kclock "github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

// countSink is a StreamSink that counts netmaps and keeps none (so the
// flood test measures the server's heap, not what it received).
type countSink struct {
	mu    sync.Mutex
	n     int
	peers int // in the last netmap
}

func (k *countSink) Send(m *wire.MapResponse) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !m.KeepAlive {
		k.n, k.peers = k.n+1, len(m.Peers)
	}
	return nil
}
func (k *countSink) Close() {}

// Flood (plan 7 Phase 3), on the core with a fake clock and the real
// hub (it lives here because the core's tests may not import runtime): a
// peer sending 10k upserts per second for 10 s, each with a new node
// key, address and name, over 256 RIDs (the import cap), to a server
// with one node streaming its netmap, causes at most 4 netmap builds per
// second (the link commit tick, then the hub's tick, both 250 ms), and
// leaves the heap bounded by the cap, not the number of upserts: under
// floodHeapBound after 100k upserts. The adapter's frame bucket would
// close such a feed at its 81st frame; this is the core's own bound.
func TestP7_3_FeedFlood(t *testing.T) {
	const (
		perSecond      = 10_000
		seconds        = 10
		floodHeapBound = 2 << 20
	)
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		clk := kclock.NewFake(time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC))
		svc := core.New(core.Deps{Store: storetest.NewMem(), Clock: clk, Random: rand.Reader})
		if _, err := svc.Init(ctx); err != nil {
			t.Fatal(err)
		}
		authKey, _, err := svc.CreatePreAuthKey(ctx, core.PreAuthKeyOptions{Expiry: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		req := wire.RegisterRequest{NodeKey: storetest.NodeKey(1), DiscoKey: storetest.DiscoKey(1), AuthKey: authKey, Hostname: "laptop"}
		reg, err := svc.Register(ctx, storetest.MachineKey(1), req)
		if err != nil {
			t.Fatal(err)
		}
		lk, err := svc.AddStaticLink(ctx, core.LinkOptions{Name: "f", PeerKey: storetest.MachineKey(200), URL: "https://f.example", Prefix: fakePrefix})
		if err == nil {
			err = svc.SetNodeTags(ctx, reg.NodeID, []string{"tag:l"})
		}
		if err == nil { // export means participate: only an exported node sees the link
			err = svc.SetLinkExports(ctx, "f", []string{"tag:l"})
		}
		if err == nil {
			err = svc.AddLinkRule(ctx, "f", core.LinkRule{Src: []string{"tag:l"}, Dst: []string{"link:f"}})
		}
		if err != nil {
			t.Fatal(err)
		}
		k := &countSink{}
		end, err := svc.OpenStream(ctx, storetest.MachineKey(1), wire.MapRequest{NodeKey: storetest.NodeKey(1), DiscoKey: storetest.DiscoKey(1)}, k)
		if err != nil {
			t.Fatal(err)
		}
		defer end()
		imp := svc.OpenLinkFeed(ctx, lk)
		var seq uint64
		apply := func(m wire.LinkMsg) {
			seq++
			m.V, m.Epoch, m.Seq = wire.LinkVersion, 7, seq
			if _, err := imp.Apply(m); err != nil {
				t.Fatal(err)
			}
		}
		apply(wire.LinkMsg{Begin: &wire.LinkBegin{}})
		apply(wire.LinkMsg{End: true})
		clk.Advance(time.Second)
		synctest.Wait()
		before, heap0 := svc.HubStats().Builds, heapNow()
		i := 0
		for range seconds * 1000 {
			for range perSecond / 1000 {
				n := fakeNode(1)
				n.RID = uint64(i%core.DefaultLinkMaxImports + 1)
				n.NodeKey, n.DiscoKey = storetest.NodeKey(100_000+i), storetest.DiscoKey(100_000+i)
				a := n.Addr.As16()
				a[12], a[13], a[14], a[15] = 1, byte(i>>16), byte(i>>8), byte(i)
				n.Addr, n.Name = netip.AddrFrom16(a), fmt.Sprintf("f%d", i)
				apply(wire.LinkMsg{Upsert: &n})
				i++
			}
			clk.Advance(time.Millisecond)
		}
		synctest.Wait()
		builds := svc.HubStats().Builds - before
		grew := int64(heapNow()) - int64(heap0)
		k.mu.Lock()
		pushes, peers := k.n, k.peers
		k.mu.Unlock()
		t.Logf("%d upserts in %d s: %d netmap builds (%.1f/s), %d netmaps pushed, heap %+d KiB", i, seconds, builds,
			float64(builds)/seconds, pushes, grew>>10)
		if builds > 4*seconds+1 {
			t.Fatalf("%d netmap builds in %d s, want at most %d", builds, seconds, 4*seconds+1)
		}
		if grew > floodHeapBound {
			t.Fatalf("heap grew %d bytes, over %d", grew, floodHeapBound)
		}
		if got := len(svc.Imported("f")); got != core.DefaultLinkMaxImports || peers != core.DefaultLinkMaxImports {
			t.Fatalf("%d imported, %d peers in the last netmap, want the cap %d", got, peers, core.DefaultLinkMaxImports)
		}
		imp.Close()
	})
}
