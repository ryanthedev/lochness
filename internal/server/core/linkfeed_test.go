package core_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

// peerFeed drives a LinkImporter as a peer would: epoch 7, seq from 1.
type peerFeed struct {
	t   *testing.T
	f   *core.LinkImporter
	seq uint64
}

func (e *linkEnv) openFeed(t *testing.T) *peerFeed {
	t.Helper()
	return &peerFeed{t: t, f: e.svc.OpenLinkFeed(t.Context(), e.mustLink(t, "bob"))}
}

// send applies m as the next message of the session.
func (p *peerFeed) send(m wire.LinkMsg) (*core.ImportReport, error) {
	p.t.Helper()
	p.seq++
	m.V, m.Epoch, m.Seq = wire.LinkVersion, 7, p.seq
	if err := m.Validate(); err != nil {
		p.t.Fatal(err)
	}
	return p.f.Apply(m)
}

func (p *peerFeed) must(m wire.LinkMsg) *core.ImportReport {
	p.t.Helper()
	rep, err := p.send(m)
	if err != nil {
		p.t.Fatal(err)
	}
	return rep
}

// withRID is n with RID r.
func withRID(n wire.LinkNode, r uint64) wire.LinkNode {
	n.RID = r
	return n
}

// snapshot sends nodes as one snapshot (a node without a RID gets its
// index plus one) and returns the End's report.
func (p *peerFeed) snapshot(nodes ...wire.LinkNode) *core.ImportReport {
	p.t.Helper()
	p.must(wire.LinkMsg{Begin: &wire.LinkBegin{Count: len(nodes)}})
	c := slices.Clone(nodes)
	for i := range c {
		if c[i].RID == 0 {
			c[i].RID = uint64(i + 1)
		}
	}
	for part := range slices.Chunk(c, wire.MaxLinkChunk) {
		p.must(wire.LinkMsg{Chunk: &wire.LinkChunk{Nodes: part}})
	}
	return p.must(wire.LinkMsg{End: true})
}

func (p *peerFeed) upsert(n wire.LinkNode) error {
	_, err := p.send(wire.LinkMsg{Upsert: &n})
	return err
}

// storedNames are the names of what the store holds as bob's imports.
func (e *linkEnv) storedNames(t *testing.T) []string {
	t.Helper()
	var im core.LinkImports
	if err := e.store.View(t.Context(), func(tx core.Tx) (err error) {
		im, err = tx.LinkImports("bob")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, n := range im.Nodes {
		out = append(out, n.Name)
	}
	return out
}

// Every message out of its place in the session is ErrLinkResync (the
// dialer then redials and gets a fresh snapshot): a first message that
// is not a snapshot, a seq gap, a seq regression, another epoch, a chunk
// or end outside a snapshot, a delta inside one, a chunk past the count,
// a repeated RID, an end short of the count, and a new node over the
// import cap.
func TestP7_3_FeedOutOfStep(t *testing.T) {
	at := func(epoch, seq uint64, m wire.LinkMsg) wire.LinkMsg {
		m.V, m.Epoch, m.Seq = wire.LinkVersion, epoch, seq
		return m
	}
	begin := func(n int) wire.LinkMsg { return wire.LinkMsg{Begin: &wire.LinkBegin{Count: n}} }
	chunk := func(nodes ...wire.LinkNode) wire.LinkMsg { return wire.LinkMsg{Chunk: &wire.LinkChunk{Nodes: nodes}} }
	end := wire.LinkMsg{End: true}
	ka := wire.LinkMsg{KeepAlive: true}
	n1, n2, n3 := withRID(linkNode(1), 1), withRID(linkNode(2), 2), withRID(linkNode(3), 3)
	for _, tc := range []struct {
		name string
		msgs []wire.LinkMsg
		want string
	}{
		{"no snapshot first", []wire.LinkMsg{at(7, 1, ka)}, "did not start with a snapshot"},
		{"gap", []wire.LinkMsg{at(7, 1, begin(0)), at(7, 2, end), at(7, 4, ka)}, "seq 4 after 2 (a gap)"},
		{"regression", []wire.LinkMsg{at(7, 1, begin(0)), at(7, 2, end), at(7, 2, ka)}, "seq 2 after 2 (a regression)"},
		{"first seq", []wire.LinkMsg{at(7, 2, begin(0))}, "seq 2 after 0 (a gap)"},
		{"wrong epoch", []wire.LinkMsg{at(7, 1, begin(0)), at(7, 2, end), at(8, 3, ka)}, "a message of epoch 8 in session 7"},
		{"chunk outside", []wire.LinkMsg{at(7, 1, begin(0)), at(7, 2, end), at(7, 3, chunk(n1))}, "out of place (inside a snapshot: false)"},
		{"delta inside", []wire.LinkMsg{at(7, 1, begin(1)), at(7, 2, wire.LinkMsg{Upsert: &n1})}, "out of place (inside a snapshot: true)"},
		{"past the count", []wire.LinkMsg{at(7, 1, begin(1)), at(7, 2, chunk(n1, n2))}, "more than the 1 nodes it announced"},
		{"repeated RID", []wire.LinkMsg{at(7, 1, begin(2)), at(7, 2, chunk(n1, withRID(n2, 1)))}, "repeats RID 1"},
		{"short end", []wire.LinkMsg{at(7, 1, begin(2)), at(7, 2, chunk(n1)), at(7, 3, end)}, "ended with 1 of the 2"},
		{"over the cap", []wire.LinkMsg{at(7, 1, begin(1)), at(7, 2, chunk(n1)), at(7, 3, end), at(7, 4, wire.LinkMsg{Upsert: &n2}),
			at(7, 5, wire.LinkMsg{Upsert: &n3})}, "a node over the import cap of 2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newLinkEnv(t, func(d *core.Deps) { d.LinkMaxImports = 2 })
			e.link(t, []string{"tag:x"}, webRule, laptopRule)
			f := e.svc.OpenLinkFeed(t.Context(), e.mustLink(t, "bob"))
			var err error
			for i, m := range tc.msgs {
				if err = m.Validate(); err != nil {
					t.Fatal(err)
				}
				_, err = f.Apply(m)
				if i < len(tc.msgs)-1 && err != nil {
					t.Fatalf("message %d: %v", i, err)
				}
			}
			if !errors.Is(err, core.ErrLinkResync) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want ErrLinkResync with %q", err, tc.want)
			}
		})
	}
}

// Deltas: a snapshot imports at its End; upserts and removes are
// published together by the next commit tick, validated whole as a
// snapshot is (a node a local node's key collides with, or outside the
// prefix, is left out and logged); a remove of a RID the peer does not
// export changes nothing; the store gets what changed at most once per
// LinkPersistInterval, and at once when the feed closes.
func TestP7_3_FeedDeltas(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, []string{"tag:x"}, webRule, laptopRule)
	p := e.openFeed(t)
	if rep := p.snapshot(linkNode(1), linkNode(2)); rep.Accepted != 2 {
		t.Fatalf("snapshot %+v", rep)
	}
	n := e.notes.allCount()
	moved := linkNode(1)
	moved.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("198.51.100.7:41641")}
	for _, u := range []wire.LinkNode{withRID(linkNode(3), 3), withRID(moved, 1)} {
		if err := p.upsert(u); err != nil {
			t.Fatal(err)
		}
	}
	if got := names(e.svc.Imported("bob")); !slices.Equal(got, []string{"n1.bob", "n2.bob"}) || e.notes.allCount() != n {
		t.Fatalf("published before the tick: %v", got)
	}
	e.clock.Advance(core.LinkCommitInterval)
	im := e.svc.Imported("bob")
	if got := names(im); !slices.Equal(got, []string{"n1.bob", "n2.bob", "n3.bob"}) || !slices.Equal(im[0].Endpoints, moved.Endpoints) {
		t.Fatalf("after the tick: %+v", im)
	}
	if e.notes.allCount() != n+1 {
		t.Fatalf("%d netmap pushes for one tick", e.notes.allCount()-n)
	}
	p.must(wire.LinkMsg{Remove: 2})
	p.must(wire.LinkMsg{Remove: 99}) // not exported: nothing
	p.must(wire.LinkMsg{KeepAlive: true})
	clash := withRID(linkNode(5), 5)
	clash.NodeKey = storetest.NodeKey(1) // local node 1's
	outside := withRID(linkNode(6), 6)
	outside.Addr = netip.MustParseAddr("fd99::6")
	for _, u := range []wire.LinkNode{clash, outside} {
		if err := p.upsert(u); err != nil {
			t.Fatal(err)
		}
	}
	e.clock.Advance(core.LinkCommitInterval)
	if got := names(e.svc.Imported("bob")); !slices.Equal(got, []string{"n1.bob", "n3.bob"}) {
		t.Fatalf("after removes and refused upserts: %v", got)
	}
	if !e.logs.Has("link bob: 2 imported, 1 dropped (address outside the link's prefix), 1 dropped (node key held") {
		t.Fatalf("logs %v", e.logs.Lines())
	}
	// The store still holds the snapshot: deltas are stored
	// LinkPersistInterval after the last write at the soonest.
	if got := e.storedNames(t); !slices.Equal(got, []string{"n1", "n2"}) {
		t.Fatalf("stored before the interval: %v", got)
	}
	e.clock.Advance(core.LinkPersistInterval - 2*core.LinkCommitInterval)
	if got := e.storedNames(t); !slices.Equal(got, []string{"n1", "n3"}) {
		t.Fatalf("stored after the interval: %v", got)
	}
	// Close stores and publishes what is left at once.
	if err := p.upsert(withRID(linkNode(4), 4)); err != nil {
		t.Fatal(err)
	}
	p.f.Close()
	if got := e.storedNames(t); !slices.Equal(got, []string{"n1", "n3", "n4"}) || len(e.svc.Imported("bob")) != 3 {
		t.Fatalf("after Close: stored %v, imported %v", got, names(e.svc.Imported("bob")))
	}
	// A closed feed's tick commits nothing.
	n = e.notes.allCount()
	e.clock.Advance(core.LinkPersistInterval)
	if e.notes.allCount() != n {
		t.Fatal("a push after Close")
	}
}

// A commit tick's store failures: a failed read publishes nothing and is
// retried at the next tick; a failed write is retried, and its recovery
// logged; a set refused whole at a commit (the link's prefix overlaps the
// local /48 now) drops the imports and ends the feed at its next message;
// a link removed meanwhile is left alone, at the read or at the write.
func TestP7_3_FeedCommitFailures(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, []string{"tag:x"}, webRule, laptopRule)
	p := e.openFeed(t)
	p.snapshot(linkNode(1))
	e.store.set("View")
	if err := p.upsert(withRID(linkNode(2), 2)); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(core.LinkCommitInterval)
	if len(e.svc.Imported("bob")) != 1 || !e.logs.Has("core: link imports: injected fault; retrying (failure 1)") {
		t.Fatalf("a failed read: %v", e.logs.Lines())
	}
	e.store.set()
	e.clock.Advance(core.LinkCommitInterval)
	if len(e.svc.Imported("bob")) != 2 {
		t.Fatal("not retried")
	}
	// A failed write (the second Pool read: the tick's View is the
	// first), then one of SetLinkImports, then the recovery.
	e.store.failAfter("Pool", 1)
	e.clock.Advance(core.LinkPersistInterval)
	if !e.logs.Has("(failure 2)") {
		t.Fatalf("a failed write: %v", e.logs.Lines())
	}
	e.store.failAfter("", 0)
	e.store.set("SetLinkImports")
	e.clock.Advance(core.LinkCommitInterval)
	e.store.set()
	e.clock.Advance(core.LinkCommitInterval)
	if got := e.storedNames(t); !slices.Equal(got, []string{"n1", "n2"}) || !e.logs.Has("storing recovered after") {
		t.Fatalf("stored %v, logs %v", got, e.logs.Lines())
	}

	// The link goes between the tick's read and its write: not stored.
	if err := p.upsert(withRID(linkNode(3), 3)); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(core.LinkPersistInterval - core.LinkCommitInterval)
	e.store.holdNext(func() {
		if err := e.store.Store.Update(t.Context(), func(tx core.Tx) error { return tx.DeleteLink("bob") }); err != nil {
			t.Error(err)
		}
	})
	e.clock.Advance(core.LinkCommitInterval)
	if len(e.svc.Imported("bob")) != 3 {
		t.Fatalf("imported %v", names(e.svc.Imported("bob")))
	}
	// Gone at the read: nothing is published.
	if err := p.upsert(withRID(linkNode(4), 4)); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(core.LinkCommitInterval)
	if len(e.svc.Imported("bob")) != 3 {
		t.Fatal("published for a link no longer stored")
	}
	// Closing with a failed commit: nothing is retried later.
	e.store.set("View")
	p.f.Close()
	e.store.set()
	n := e.notes.allCount()
	e.clock.Advance(core.LinkPersistInterval)
	if e.notes.allCount() != n {
		t.Fatal("a closed feed's failed commit was retried")
	}
}

// A set refused whole at a commit (here the link's prefix was changed in
// the store to overlap the local /48) drops the link's imports, and the
// feed's next message ends it (ErrImportRefused).
func TestP7_3_FeedRefusedAtCommit(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, []string{"tag:x"}, webRule, laptopRule)
	p := e.openFeed(t)
	p.snapshot(linkNode(1))
	l := e.mustLink(t, "bob")
	if err := e.store.Update(t.Context(), func(tx core.Tx) error {
		l.Prefix = netip.PrefixFrom(e.pool.IPv6.Addr(), 48)
		return tx.UpdateLink(l)
	}); err != nil {
		t.Fatal(err)
	}
	if err := p.upsert(withRID(linkNode(2), 2)); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(core.LinkCommitInterval)
	if e.svc.Imported("bob") != nil || !e.logs.Has("the imports are refused: prefix") {
		t.Fatalf("imported %v, logs %v", e.svc.Imported("bob"), e.logs.Lines())
	}
	if _, err := p.send(wire.LinkMsg{KeepAlive: true}); !errors.Is(err, core.ErrImportRefused) {
		t.Fatalf("the next message: %v", err)
	}
}

// flushSink is a StreamSink that drops every netmap.
type flushSink struct{}

func (flushSink) Send(*wire.MapResponse) error { return nil }
func (flushSink) Close()                       {}

// A feed whose reader stalls is closed LinkStallTimeout after its frame
// started, on the Service's clock (ErrLinkStalled).
func TestP7_3_StalledReaderEvicted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newLinkEnv(t)
		e.link(t, []string{"tag:x"})
		k := &feedSink{gate: make(chan struct{})}
		done := make(chan error, 1)
		go func() { done <- e.svc.ServeLinkFeed(context.Background(), bobKey, 0, k) }()
		synctest.Wait()
		e.clock.Advance(core.LinkStallTimeout - time.Millisecond)
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("ended before the stall timeout: %v", err)
		default:
		}
		e.clock.Advance(time.Millisecond)
		if err := <-done; !errors.Is(err, core.ErrLinkStalled) {
			t.Fatalf("got %v, want ErrLinkStalled", err)
		}
		// One that writes in time is not.
		k = &feedSink{gate: make(chan struct{})}
		ctx, cancel := context.WithCancel(context.Background())
		go func() { done <- e.svc.ServeLinkFeed(ctx, bobKey, 0, k) }()
		synctest.Wait()
		e.clock.Advance(core.LinkStallTimeout - time.Millisecond)
		for range 3 { // Begin, Chunk, End
			k.gate <- struct{}{}
			synctest.Wait()
		}
		e.clock.Advance(core.LinkStallTimeout)
		synctest.Wait()
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) || len(k.all()) != 3 {
			t.Fatalf("got %v and %d messages", err, len(k.all()))
		}
	})
}

// The exporter: a node that changes (its endpoints, as a roaming node's
// do) is sent as one Upsert at the next look, a node that gets the
// export tag too; more than LinkMaxDeltas changes at once are sent as a
// fresh snapshot (RIDs kept), and the peer's view always equals the
// export.
func TestP7_3_ExporterDeltas(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newLinkEnv(t)
		e.link(t, []string{"tag:x"})
		k := &feedSink{}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- e.svc.ServeLinkFeed(ctx, bobKey, 0, k) }()
		synctest.Wait()
		look := func(what string, want int) []wire.LinkMsg {
			t.Helper()
			e.clock.Advance(core.LinkPollInterval)
			synctest.Wait()
			m := k.all()
			view := peerView(t, m)
			_, exp, err := e.svc.ExportTo(t.Context(), bobKey, 0)
			if err != nil {
				t.Fatal(err)
			}
			if len(view) != len(exp) {
				t.Fatalf("%s: the peer holds %d nodes, %d exported", what, len(view), len(exp))
			}
			for _, x := range exp {
				if !slices.ContainsFunc(slices.Collect(maps.Values(view)), func(v wire.LinkNode) bool { return v.NodeKey == x.NodeKey && slices.Equal(v.Endpoints, x.Endpoints) }) {
					t.Fatalf("%s: the peer lacks %+v", what, x)
				}
			}
			if len(m) != want {
				t.Fatalf("%s: %d messages, want %d: %+v", what, len(m), want, m)
			}
			return m
		}
		eps := []netip.AddrPort{netip.MustParseAddrPort("198.51.100.1:41641")}
		if _, err := e.svc.Map(t.Context(), storetest.MachineKey(1), wire.MapRequest{NodeKey: storetest.NodeKey(1), DiscoKey: storetest.DiscoKey(1), Endpoints: eps}); err != nil {
			t.Fatal(err)
		}
		m := look("roamed", 4)
		if m[3].Upsert == nil || !slices.Equal(m[3].Upsert.Endpoints, eps) {
			t.Fatalf("roamed: %+v", m[3])
		}
		rid1 := m[3].Upsert.RID
		if err := e.svc.SetNodeTags(t.Context(), 3, []string{"tag:x"}); err != nil {
			t.Fatal(err)
		}
		look("tagged", 5)
		// Many at once: a snapshot.
		if err := e.store.Update(t.Context(), func(tx core.Tx) error {
			for i := range core.LinkMaxDeltas + 1 {
				a := netip.AddrFrom16([16]byte{0xfd, 1, 2, 3, 14: 1, 15: byte(i)})
				if _, err := tx.InsertNode(core.Node{Machine: storetest.MachineKey(100 + i), NodeKey: storetest.NodeKey(100 + i), DiscoKey: storetest.DiscoKey(100 + i),
					Name: fmt.Sprintf("m%d", i), Tags: []string{"tag:x"}, Addresses: []netip.Prefix{netip.PrefixFrom(a, 128)}}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		m = look("many", 5+3)
		if m[5].Begin == nil || m[5].Begin.Count != 3+core.LinkMaxDeltas+1 || m[6].Chunk.Nodes[0].RID != rid1 {
			t.Fatalf("many: %+v", m[5:])
		}
		cancel()
		<-done
	})
}

// A node whose stream ends and reopens within the hub's OfflineGrace is
// never sent offline (no Upsert); one that stays away is, once its grace
// has passed.
func TestP7_3_ExporterOfflineGrace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newLinkEnv(t)
		e.link(t, []string{"tag:x"})
		open := func() func() {
			end, err := e.svc.OpenStream(t.Context(), storetest.MachineKey(1), wire.MapRequest{NodeKey: storetest.NodeKey(1), DiscoKey: storetest.DiscoKey(1)}, flushSink{})
			if err != nil {
				t.Fatal(err)
			}
			return end
		}
		end := open()
		k := &feedSink{}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- e.svc.ServeLinkFeed(ctx, bobKey, 0, k) }()
		synctest.Wait()
		tick := func() {
			e.clock.Advance(core.LinkPollInterval)
			synctest.Wait()
		}
		end() // flaps: back within the grace
		tick()
		end = open()
		tick()
		if m := k.all(); len(m) != 3 {
			t.Fatalf("a flap within the grace was sent: %+v", m[3:])
		}
		end()
		for range int(core.DefaultOfflineGrace / core.LinkPollInterval) {
			tick()
		}
		if m := k.all(); len(m) != 4 || m[3].Upsert == nil || m[3].Upsert.Online {
			t.Fatalf("gone for good: %+v", m)
		}
		cancel()
		<-done
	})
}

// failingRand fails once fail is set.
type failingRand struct {
	fail atomic.Bool
	r    storetest.SeqRand
}

func (f *failingRand) Read(p []byte) (int, error) {
	if f.fail.Load() {
		return 0, io.ErrUnexpectedEOF
	}
	return f.r.Read(p)
}

// No randomness for the epoch: no feed.
func TestP7_3_FeedEpochFailure(t *testing.T) {
	r := &failingRand{}
	e := newLinkEnv(t, func(d *core.Deps) { d.Random = r })
	e.link(t, []string{"tag:x"})
	r.fail.Store(true)
	k := &feedSink{}
	if err := e.svc.ServeLinkFeed(t.Context(), bobKey, 0, k); err == nil || !strings.Contains(err.Error(), "feed epoch") || len(k.all()) != 0 {
		t.Fatalf("got %v, %d messages", err, len(k.all()))
	}
}

// Two links' feeds: one tick commits both (one netmap push), a node key
// another link imports is refused across links, and each link's set is
// stored LinkPersistInterval after its own last write.
func TestP7_3_FeedTwoLinks(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, []string{"tag:x"}, webRule, laptopRule)
	carolPrefix := netip.MustParsePrefix("fd44:7777:8888::/48")
	if _, err := e.svc.AddStaticLink(t.Context(), core.LinkOptions{Name: "carol", PeerKey: storetest.MachineKey(201), URL: "https://carol.example", Prefix: carolPrefix}); err != nil {
		t.Fatal(err)
	}
	pb := e.openFeed(t)
	pc := &peerFeed{t: t, f: e.svc.OpenLinkFeed(t.Context(), e.mustLink(t, "carol"))}
	pb.snapshot(linkNode(1))
	pc.snapshot()
	carolNode := func(i int) wire.LinkNode {
		n := withRID(linkNode(i), uint64(i))
		a := n.Addr.As16()
		copy(a[:6], carolPrefix.Addr().AsSlice()[:6])
		n.Addr = netip.AddrFrom16(a)
		return n
	}
	if err := pb.upsert(withRID(linkNode(2), 2)); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(time.Second)
	n := e.notes.allCount()
	if err := pb.upsert(withRID(linkNode(3), 3)); err != nil {
		t.Fatal(err)
	}
	stolen := carolNode(5)
	stolen.NodeKey = linkNode(1).NodeKey // bob imports it
	for _, u := range []wire.LinkNode{carolNode(4), stolen} {
		if err := pc.upsert(u); err != nil {
			t.Fatal(err)
		}
	}
	e.clock.Advance(core.LinkCommitInterval)
	if e.notes.allCount() != n+1 || len(e.svc.Imported("bob")) != 3 || len(e.svc.Imported("carol")) != 1 {
		t.Fatalf("%d pushes, bob %v, carol %v", e.notes.allCount()-n, names(e.svc.Imported("bob")), names(e.svc.Imported("carol")))
	}
	// bob's deltas were first stored at 5 s; carol's are due at 6 s.
	e.clock.Advance(core.LinkPersistInterval - time.Second - core.LinkCommitInterval)
	if got := e.storedNames(t); !slices.Equal(got, []string{"n1", "n2", "n3"}) {
		t.Fatalf("bob stored %v", got)
	}
	pb.f.Close()
	pc.f.Close()
}

// A snapshot is validated in RID order, as every commit of its deltas
// is: two nodes with one name keep their suffixes across a commit.
func TestP7_3_FeedRIDOrder(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, []string{"tag:x"}, webRule, laptopRule)
	p := e.openFeed(t)
	a, b := withRID(linkNode(1), 2), withRID(linkNode(2), 1)
	a.Name, b.Name = "twin", "twin"
	p.snapshot(a, b) // RID 2 first on the wire
	byKey := func() map[string]string {
		out := map[string]string{}
		for _, n := range e.svc.Imported("bob") {
			out[n.NodeKey.String()] = n.Name
		}
		return out
	}
	before := byKey()
	if before[b.NodeKey.String()] != "twin.bob" || before[a.NodeKey.String()] != "twin-2.bob" {
		t.Fatalf("after the snapshot: %v", before)
	}
	if err := p.upsert(withRID(linkNode(3), 3)); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(core.LinkCommitInterval)
	if after := byKey(); after[a.NodeKey.String()] != before[a.NodeKey.String()] || after[b.NodeKey.String()] != before[b.NodeKey.String()] {
		t.Fatalf("names changed at a commit: %v -> %v", before, after)
	}
}

// countStore counts Updates.
type countStore struct {
	core.Store
	updates atomic.Int32
}

func (c *countStore) Update(ctx context.Context, fn func(core.Tx) error) error {
	c.updates.Add(1)
	return c.Store.Update(ctx, fn)
}

// Keepalives at 50 a second (what the adapter's frame bucket admits)
// cost at most one store write per LinkPersistInterval; the feed's end
// writes the last message's time as the contact, and the stale TTL counts
// from it.
func TestP7_3_KeepaliveContactThrottled(t *testing.T) {
	const seconds = 20
	var cs *countStore
	e := newLinkEnv(t, func(d *core.Deps) { cs = &countStore{Store: d.Store}; d.Store = cs })
	e.link(t, []string{"tag:x"}, webRule, laptopRule)
	p := e.openFeed(t)
	p.snapshot(linkNode(1))
	before := cs.updates.Load()
	for range seconds * 50 {
		p.must(wire.LinkMsg{KeepAlive: true})
		if err := p.f.Contact(); err != nil {
			t.Fatal(err)
		}
		e.clock.Advance(20 * time.Millisecond)
	}
	if n := cs.updates.Load() - before; n > seconds/5+1 {
		t.Fatalf("%d store writes for %d s of keepalives, want at most %d", n, seconds, seconds/5+1)
	}
	last := e.clock.Now().Add(-20 * time.Millisecond)
	p.f.Close()
	e.svc.LinkFeedEnded(e.mustLink(t, "bob"))
	var im core.LinkImports
	if err := e.store.View(t.Context(), func(tx core.Tx) (err error) { im, err = tx.LinkImports("bob"); return err }); err != nil {
		t.Fatal(err)
	}
	if !im.Contact.Equal(last) {
		t.Fatalf("stored contact %v, want the last message's %v", im.Contact, last)
	}
}

// A session that imported no snapshot stores nothing at its end, so
// what the store holds from an earlier session (for the stale TTL)
// stays.
func TestP7_3_CloseWithoutSnapshotStoresNothing(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, []string{"tag:x"}, webRule, laptopRule)
	p := e.openFeed(t)
	p.snapshot(linkNode(1), linkNode(2))
	p.f.Close()
	p = e.openFeed(t)
	p.must(wire.LinkMsg{Begin: &wire.LinkBegin{Count: 1}})
	p.f.Close()
	if got := e.storedNames(t); !slices.Equal(got, []string{"n1", "n2"}) {
		t.Fatalf("stored %v", got)
	}
}

// A snapshot whose import failed (the store) leaves the session's set as
// it was: Close publishes and stores the last imported set, not the one
// that failed (plan 7 Phase 3 review: end replaced the set first).
func TestP7_3_FailedSnapshotNotPublishedAtClose(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, []string{"tag:x"}, webRule, laptopRule)
	p := e.openFeed(t)
	p.snapshot(linkNode(1))
	e.store.set("SetLinkImports")
	if _, err := p.send(wire.LinkMsg{Begin: &wire.LinkBegin{Count: 3}}); err != nil {
		t.Fatal(err)
	}
	p.must(wire.LinkMsg{Chunk: &wire.LinkChunk{Nodes: []wire.LinkNode{withRID(linkNode(1), 1), withRID(linkNode(2), 2), withRID(linkNode(3), 3)}}})
	if _, err := p.send(wire.LinkMsg{End: true}); err == nil {
		t.Fatal("the import did not fail")
	}
	e.store.set()
	p.f.Close()
	if got, stored := names(e.svc.Imported("bob")), e.storedNames(t); len(got) != 1 || !slices.Equal(stored, []string{"n1"}) {
		t.Fatalf("imported %v, stored %v after Close", got, stored)
	}
}

// A set refused whole, at a commit or at a snapshot's End, is never
// published or stored again (Close forced a commit of it, which
// published it once the refusal's cause was gone), and both refusals
// clear what the store holds, so a restart does not bring it back.
func TestP7_3_RefusedSetStaysRefused(t *testing.T) {
	t.Run("at a commit", func(t *testing.T) {
		e := newLinkEnv(t)
		e.link(t, []string{"tag:x"}, webRule, laptopRule)
		p := e.openFeed(t)
		p.snapshot(linkNode(1))
		l := e.mustLink(t, "bob")
		good := l.Prefix
		setPrefix := func(pfx netip.Prefix) {
			t.Helper()
			l.Prefix = pfx
			if err := e.store.Update(t.Context(), func(tx core.Tx) error { return tx.UpdateLink(l) }); err != nil {
				t.Fatal(err)
			}
		}
		setPrefix(netip.PrefixFrom(e.pool.IPv6.Addr(), 48))
		if err := p.upsert(withRID(linkNode(2), 2)); err != nil {
			t.Fatal(err)
		}
		e.clock.Advance(core.LinkCommitInterval)
		if e.svc.Imported("bob") != nil || len(e.storedNames(t)) != 0 {
			t.Fatalf("after the refusal: imported %v, stored %v", e.svc.Imported("bob"), e.storedNames(t))
		}
		setPrefix(good)
		p.f.Close()
		if e.svc.Imported("bob") != nil || len(e.storedNames(t)) != 0 {
			t.Fatalf("after Close: imported %v, stored %v", e.svc.Imported("bob"), e.storedNames(t))
		}
	})
	t.Run("at a snapshot", func(t *testing.T) {
		e := newLinkEnv(t, func(d *core.Deps) { d.LinkMaxImports = 2 })
		e.link(t, []string{"tag:x"}, webRule, laptopRule)
		p := e.openFeed(t)
		p.snapshot(linkNode(1))
		if err := p.upsert(withRID(linkNode(2), 2)); err != nil {
			t.Fatal(err)
		}
		p.must(wire.LinkMsg{Begin: &wire.LinkBegin{Count: 2}}) // within the cap; refused at End for its prefix
		p.must(wire.LinkMsg{Chunk: &wire.LinkChunk{Nodes: []wire.LinkNode{withRID(linkNode(1), 1), withRID(linkNode(2), 2)}}})
		l := e.mustLink(t, "bob")
		l.Prefix = netip.PrefixFrom(e.pool.IPv6.Addr(), 48)
		if err := e.store.Update(t.Context(), func(tx core.Tx) error { return tx.UpdateLink(l) }); err != nil {
			t.Fatal(err)
		}
		if _, err := p.send(wire.LinkMsg{End: true}); !errors.Is(err, core.ErrImportRefused) {
			t.Fatalf("End: %v", err)
		}
		p.f.Close()
		if e.svc.Imported("bob") != nil || len(e.storedNames(t)) != 0 || e.logs.Has("the imports are refused") {
			t.Fatalf("after Close: imported %v, stored %v, logs %v", e.svc.Imported("bob"), e.storedNames(t), e.logs.Lines())
		}
	})
	t.Run("a failed clear", func(t *testing.T) {
		e := newLinkEnv(t)
		e.link(t, []string{"tag:x"}, webRule, laptopRule)
		p := e.openFeed(t)
		p.snapshot(linkNode(1))
		l := e.mustLink(t, "bob")
		l.Prefix = netip.PrefixFrom(e.pool.IPv6.Addr(), 48)
		if err := e.store.Update(t.Context(), func(tx core.Tx) error { return tx.UpdateLink(l) }); err != nil {
			t.Fatal(err)
		}
		if err := p.upsert(withRID(linkNode(2), 2)); err != nil {
			t.Fatal(err)
		}
		e.store.set("SetLinkImports")
		e.clock.Advance(core.LinkCommitInterval)
		e.store.set()
		if e.svc.Imported("bob") != nil || !e.logs.Has("core: link imports: injected fault") {
			t.Fatalf("imported %v, logs %v", e.svc.Imported("bob"), e.logs.Lines())
		}
	})
}

// A snapshot announcing more nodes than the import cap is refused whole
// at its Begin, as it was at its End: the link's imports are dropped, in
// memory and in the store.
func TestP7_3_BeginOverCap(t *testing.T) {
	e := newLinkEnv(t, func(d *core.Deps) { d.LinkMaxImports = 1 })
	e.link(t, []string{"tag:x"}, webRule, laptopRule)
	p := e.openFeed(t)
	p.snapshot(linkNode(1))
	if _, err := p.send(wire.LinkMsg{Begin: &wire.LinkBegin{Count: 2}}); !errors.Is(err, core.ErrImportRefused) {
		t.Fatalf("Begin over the cap: %v", err)
	}
	p.f.Close()
	if e.svc.Imported("bob") != nil || len(e.storedNames(t)) != 0 {
		t.Fatalf("imported %v, stored %v", e.svc.Imported("bob"), e.storedNames(t))
	}
}

// A session discarded (its peer unlinked) publishes and stores nothing
// more: Close leaves its deltas out.
func TestP7_3_DiscardedFeed(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, []string{"tag:x"}, webRule, laptopRule)
	p := e.openFeed(t)
	p.snapshot(linkNode(1))
	if err := p.upsert(withRID(linkNode(2), 2)); err != nil {
		t.Fatal(err)
	}
	n := e.notes.allCount()
	p.f.Discard()
	p.f.Close()
	e.clock.Advance(core.LinkPersistInterval)
	if e.notes.allCount() != n || len(e.svc.Imported("bob")) != 1 || !slices.Equal(e.storedNames(t), []string{"n1"}) {
		t.Fatalf("pushes %d -> %d, imported %v, stored %v", n, e.notes.allCount(), names(e.svc.Imported("bob")), e.storedNames(t))
	}
}

// A session that goes out of step stores, at its Close, the set as of
// its last valid message (the message out of step changed nothing).
func TestP7_3_ResyncThenClose(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, []string{"tag:x"}, webRule, laptopRule)
	p := e.openFeed(t)
	p.snapshot(linkNode(1), linkNode(2))
	if _, err := p.send(wire.LinkMsg{Remove: 1}); err != nil {
		t.Fatal(err)
	}
	if err := p.upsert(withRID(linkNode(3), 3)); err != nil {
		t.Fatal(err)
	}
	p.seq++ // a gap
	if err := p.upsert(withRID(linkNode(4), 4)); !errors.Is(err, core.ErrLinkResync) {
		t.Fatalf("a gap: %v", err)
	}
	p.f.Close()
	if got := e.storedNames(t); !slices.Equal(got, []string{"n2", "n3"}) {
		t.Fatalf("stored %v", got)
	}
}

// The offline grace counts from the last contact (protocol-threats §2.9:
// 0 to 10 s since it, unchanged), not from the feed's end: a feed that
// went silent and ended at the idle timeout shows its nodes offline at
// once; one that ended 4 s after its last message, 6 s later.
func TestP7_3_OfflineGraceFromLastContact(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, []string{"tag:x"}, webRule, laptopRule)
	lk := e.mustLink(t, "bob")
	p := e.openFeed(t)
	p.snapshot(linkNode(1))
	e.clock.Advance(75 * time.Second) // silent until the dialer's idle timeout
	p.f.Close()
	e.svc.LinkFeedEnded(lk)
	if im := e.svc.Imported("bob"); len(im) != 1 || im[0].Online {
		t.Fatalf("75 s after the last contact: %+v", im)
	}
	p = e.openFeed(t)
	p.snapshot(linkNode(1))
	e.clock.Advance(4 * time.Second)
	p.f.Close()
	e.svc.LinkFeedEnded(lk)
	e.clock.Advance(core.LinkOfflineGrace - 4*time.Second - time.Millisecond)
	if im := e.svc.Imported("bob"); !im[0].Online {
		t.Fatal("offline before the grace since the last contact")
	}
	e.clock.Advance(time.Millisecond)
	if im := e.svc.Imported("bob"); im[0].Online {
		t.Fatal("online after the grace since the last contact")
	}
}

// With the store failing, keepalives at 50 a second (what the adapter's
// frame bucket admits) try the contact write at most once per
// LinkContactRetry, never per frame; failing for LinkContactGiveUp ends
// the feed (ErrLinkContact). Once the store is back, writes are once per
// LinkPersistInterval again.
func TestP7_3_ContactRetryThrottled(t *testing.T) {
	var cs *countStore
	e := newLinkEnv(t, func(d *core.Deps) { cs = &countStore{Store: d.Store}; d.Store = cs })
	e.link(t, []string{"tag:x"}, webRule, laptopRule)
	p := e.openFeed(t)
	p.snapshot(linkNode(1))
	e.store.set("Update")
	before := cs.updates.Load()
	var err error
	frames := 0
	for ; frames < 50*int(2*core.LinkContactGiveUp/time.Second); frames++ {
		p.must(wire.LinkMsg{KeepAlive: true})
		if err = p.f.Contact(); errors.Is(err, core.ErrLinkContact) {
			break
		}
		e.clock.Advance(time.Second / 50)
	}
	tries := cs.updates.Load() - before
	t.Logf("%d keepalives over %v, %d write attempts: %v", frames, time.Duration(frames)*time.Second/50, tries, err)
	if want := int32(core.LinkContactGiveUp/core.LinkContactRetry) + 1; tries > want || tries < want-1 {
		t.Fatalf("%d attempts, want about %d", tries, want)
	}
	if !errors.Is(err, core.ErrLinkContact) || time.Duration(frames)*time.Second/50 < core.LinkContactGiveUp {
		t.Fatalf("gave up after %d frames: %v", frames, err)
	}
	e.store.set()
	e.clock.Advance(core.LinkContactRetry)
	before = cs.updates.Load()
	for range 50 * 4 {
		if err := p.f.Contact(); err != nil {
			t.Fatal(err)
		}
		e.clock.Advance(time.Second / 50)
	}
	if n := cs.updates.Load() - before; n != 1 {
		t.Fatalf("%d writes in 4 s after recovering", n)
	}
}
