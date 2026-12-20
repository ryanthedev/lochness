package core_test

import (
	"errors"
	"maps"
	"sync"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

// relayRec is a core.LinkRelay that records the views it is handed.
type relayRec struct {
	mu    sync.Mutex
	views []*core.RelayView
}

func (r *relayRec) SetRelayView(v *core.RelayView) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.views = append(r.views, v)
}

func (r *relayRec) AttachLinkOut(core.LinkID, func([]core.RelayFrame) error, func()) func() {
	return func() {}
}
func (r *relayRec) AttachLinkIn(core.LinkID, func()) (func(core.RelayFrame) error, func()) {
	return func(core.RelayFrame) error { return nil }, func() {}
}

func (r *relayRec) last() (*core.RelayView, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.views) == 0 {
		return nil, 0
	}
	return r.views[len(r.views)-1], len(r.views)
}

func newRelayEnv(t *testing.T) (*linkEnv, *relayRec) {
	rec := &relayRec{}
	e := newLinkEnv(t, func(d *core.Deps) { d.LinkRelay = rec })
	return e, rec
}

// waitView waits for a view handed over after the n-th one that passes
// ok, and returns it.
// tick (nil = none) runs before each look.
func waitView(t *testing.T, rec *relayRec, n int, what string, tick func(), ok func(*core.RelayView) bool) *core.RelayView {
	t.Helper()
	var v *core.RelayView
	eventually(t, what, func() bool {
		if tick != nil {
			tick()
		}
		var m int
		v, m = rec.last()
		return m > n && ok(v)
	})
	return v
}

var nodeKey = storetest.NodeKey

// Run hands the relay the view of each active link: bob imports n1
// (online) and n2 (offline) and exports nodes 1 and 2 (tag:x), of which
// only node 1 is paired (link:bob -> tag:web). Every reason a frame is
// refused, in Check's order, and what is forwarded.
func TestP7_4_RelayView(t *testing.T) {
	e, rec := newRelayEnv(t)
	e.link(t, []string{"tag:x"}, webRule)
	off := linkNode(2)
	off.Online = false
	e.importBob(t, linkNode(1), off)
	newRunEnv(t, e)
	n1, n2 := linkNode(1).NodeKey, off.NodeKey
	v := waitView(t, rec, 0, "a view with bob", nil, func(v *core.RelayView) bool { _, ok := v.Link("bob"); return ok })
	bob := e.mustLink(t, "bob").ID()
	if id, _ := v.Link("bob"); id != bob {
		t.Fatalf("bob's identity %+v, want %+v", id, bob)
	}
	other, otherInc := bob, bob
	other.PeerKey, otherInc.Incarnation = storetest.MachineKey(201), 7
	carol := core.LinkID{Name: "carol"}
	for _, c := range []struct {
		link     core.LinkID
		src, dst keys.NodePublic
		want     core.RelayVerdict
	}{
		{bob, n1, nodeKey(1), core.RelayOK},
		{bob, n2, nodeKey(1), core.RelayOK}, // offline: still bob's node
		{carol, n1, nodeKey(1), core.RelayNoLink},
		{other, n1, nodeKey(1), core.RelayNoLink},        // bob under another peer key
		{otherInc, n1, nodeKey(1), core.RelayNoLink},     // or another incarnation
		{bob, nodeKey(3), nodeKey(1), core.RelayTransit}, // both ours
		{bob, n1, n2, core.RelayTransit},                 // both bob's
		{bob, storetest.NodeKey(77), nodeKey(1), core.RelaySrcNotImported},
		{bob, n1, nodeKey(3), core.RelayDstNotExported},
		{bob, n1, storetest.NodeKey(77), core.RelayDstNotExported},
		{bob, n1, nodeKey(2), core.RelayPairDenied}, // exported, no rule pairs it
	} {
		if got := v.Check(c.link, c.src, c.dst); got != c.want {
			t.Errorf("Check(%+v, %v, %v) = %d, want %d", c.link, c.src, c.dst, got, c.want)
		}
	}
	// Outbound: a local client sending to bob's node must be exported
	// to bob and paired with it.
	for _, c := range []struct {
		link     core.LinkID
		src, dst keys.NodePublic
		want     core.RelayVerdict
	}{
		{bob, nodeKey(1), n1, core.RelayOK},
		{bob, nodeKey(1), n2, core.RelayOK},
		{other, nodeKey(1), n1, core.RelayNoLink},
		{carol, nodeKey(1), n1, core.RelayNoLink},
		{bob, nodeKey(1), nodeKey(2), core.RelayOutDstNotImported},
		{bob, nodeKey(3), n1, core.RelayOutSrcNotExported},
		{bob, nodeKey(2), n1, core.RelayOutPairDenied},
	} {
		if got := v.CheckOut(c.link, c.src, c.dst); got != c.want {
			t.Errorf("CheckOut(%+v, %v, %v) = %d, want %d", c.link, c.src, c.dst, got, c.want)
		}
	}
	var nilView *core.RelayView
	if nilView.CheckOut(bob, nodeKey(1), n1) != core.RelayNoLink {
		t.Error("the nil view passes a frame out")
	}
	if got := v.Forwards(); !maps.Equal(got, map[keys.NodePublic]core.LinkID{n1: bob}) {
		t.Fatalf("forwards %v, want n1 only (n2 is offline)", got)
	}

	// An import change hands over a fresh view at once (no tick: the
	// fake clock stands still), as does a rule change (NotifyAll).
	_, seen := rec.last()
	e.importBob(t, linkNode(1), linkNode(2))
	v = waitView(t, rec, seen, "n2 forwarded", nil, func(v *core.RelayView) bool { return v.Forwards()[n2] == bob })
	if v.Check(bob, n1, nodeKey(2)) != core.RelayPairDenied {
		t.Fatal("node 2 paired before the rule")
	}
	_, seen = rec.last()
	if err := e.svc.AddLinkRule(t.Context(), "bob", laptopRule); err != nil {
		t.Fatal(err)
	}
	waitView(t, rec, seen, "node 2 paired", nil, func(v *core.RelayView) bool { return v.Check(bob, n1, nodeKey(2)) == core.RelayOK })

	// The tick: a change the core is not told of (a link removed by
	// another process) is in the next view.
	if err := e.store.Update(t.Context(), func(tx core.Tx) error { return tx.DeleteLink("bob") }); err != nil {
		t.Fatal(err)
	}
	_, seen = rec.last()
	tick := func() { e.clock.Advance(core.LinkPollInterval) }
	waitView(t, rec, seen, "bob gone", tick, func(v *core.RelayView) bool { _, ok := v.Link("bob"); return !ok && len(v.Forwards()) == 0 })
}

// Relay-only reaches the view (plan 7 final review 1): the view carries
// the link's switch, under its identity only, and a change of it is
// handed over at once (SetLinkRelayOnly pushes, which kicks the relay).
func TestP7_5_RelayViewRelayOnly(t *testing.T) {
	e, rec := newRelayEnv(t)
	e.link(t, []string{"tag:x"}, webRule)
	newRunEnv(t, e)
	v := waitView(t, rec, 0, "a view with bob", nil, func(v *core.RelayView) bool { _, ok := v.Link("bob"); return ok })
	bob := e.mustLink(t, "bob").ID()
	if v.RelayOnly(bob) {
		t.Fatal("bob relay-only before it was turned on")
	}
	_, seen := rec.last()
	if err := e.svc.SetLinkRelayOnly(t.Context(), "bob", true); err != nil {
		t.Fatal(err)
	}
	v = waitView(t, rec, seen, "bob relay-only", nil, func(v *core.RelayView) bool { return v.RelayOnly(bob) })
	other := bob
	other.Incarnation++
	var nilView *core.RelayView
	if v.RelayOnly(other) || v.RelayOnly(core.LinkID{Name: "carol"}) || nilView.RelayOnly(bob) {
		t.Fatal("relay-only under another identity, for no link, or in the nil view")
	}
}

// A view built by hand: no forwards for a link no local node sees, nor
// for an import holding a local key; members not exported are ignored;
// the nil view holds nothing.
func TestP7_4_NewRelayView(t *testing.T) {
	a, b, l, l2 := storetest.NodeKey(50), storetest.NodeKey(51), storetest.NodeKey(1), storetest.NodeKey(2)
	v := core.NewRelayView([]keys.NodePublic{l, l2}, []core.RelayLinkView{
		{ID: core.LinkID{Name: "seen"}, Imports: map[keys.NodePublic]bool{a: true, l2: true}, Exported: []keys.NodePublic{l}, Members: []keys.NodePublic{l, storetest.NodeKey(9)}},
		{ID: core.LinkID{Name: "unseen"}, Imports: map[keys.NodePublic]bool{b: true}, Exported: []keys.NodePublic{l}},
	})
	if got := v.Forwards(); !maps.Equal(got, map[keys.NodePublic]core.LinkID{a: {Name: "seen"}}) {
		t.Fatalf("forwards %v", got)
	}
	if v.Check(core.LinkID{Name: "seen"}, a, storetest.NodeKey(9)) != core.RelayDstNotExported || v.Check(core.LinkID{Name: "unseen"}, b, l) != core.RelayPairDenied {
		t.Fatal("a member not exported, or a link without members")
	}
	// Two links: nothing crosses from one to the other (no transit).
	seen, unseen := core.LinkID{Name: "seen"}, core.LinkID{Name: "unseen"}
	if v.Check(unseen, a, l) != core.RelaySrcNotImported || v.Check(seen, a, b) != core.RelayTransit || v.CheckOut(unseen, l, a) != core.RelayOutDstNotImported {
		t.Fatal("a frame crosses from one link to another")
	}
	var nilView *core.RelayView
	if nilViewHas(nilView) || nilView.Check(core.LinkID{Name: "seen"}, a, l) != core.RelayNoLink || len(nilView.Forwards()) != 0 {
		t.Fatal("the nil view holds something")
	}
}

// A pending link is left out of the view; a failed read keeps the last
// view and is logged through a throttle, then recovers.
func TestP7_4_RelayViewPendingAndFailure(t *testing.T) {
	e, rec := newRelayEnv(t)
	code := e.invite(t, inviteOpts("bob"))
	if _, _, err := e.svc.AcceptLinkInvite(t.Context(), bobKey, acceptReq(code)); err != nil {
		t.Fatal(err)
	}
	newRunEnv(t, e)
	v := waitView(t, rec, 0, "a first view", nil, func(*core.RelayView) bool { return true })
	if _, ok := v.Link("bob"); ok {
		t.Fatal("a pending link is in the view")
	}
	// Each read the view needs fails in turn (logged at failures 1, 2
	// and 4).
	for _, c := range []struct{ op, line string }{{"Nodes", "injected fault (failure 1)"}, {"Pool", "injected fault (failure 2)"},
		{"Policy", "reading the policy: injected fault (failure 4)"}} {
		e.store.set(c.op)
		eventually(t, c.op+" failing logged", func() bool {
			e.clock.Advance(core.LinkPollInterval)
			return e.logs.Has("core: the link relay view: " + c.line)
		})
	}
	_, seen := rec.last()
	e.store.set()
	waitView(t, rec, seen, "a view again", func() { e.clock.Advance(core.LinkPollInterval) }, func(*core.RelayView) bool { return true })
	eventually(t, "the recovery logged", func() bool { return e.logs.Has("core: the link relay view: recovered after") })
}

// RelayGate lets a linked peer open its relay connection only for its
// active link's incarnation.
func TestP7_4_RelayGate(t *testing.T) {
	e := newLinkEnv(t)
	if _, err := e.svc.RelayGate(t.Context(), bobKey, 0); !errors.Is(err, core.ErrNotAuthorized) {
		t.Fatalf("no link: %v", err)
	}
	code := e.invite(t, inviteOpts("bob"))
	resp, _, err := e.svc.AcceptLinkInvite(t.Context(), bobKey, acceptReq(code))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.RelayGate(t.Context(), bobKey, resp.Incarnation); !errors.Is(err, core.ErrNotAuthorized) {
		t.Fatalf("pending: %v", err)
	}
	if err := e.svc.ConfirmLink(t.Context(), "bob", bobKey); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.RelayGate(t.Context(), bobKey, resp.Incarnation+1); !errors.Is(err, core.ErrUnlinked) {
		t.Fatalf("another incarnation: %v", err)
	}
	if l, err := e.svc.RelayGate(t.Context(), bobKey, resp.Incarnation); err != nil || l.Name != "bob" {
		t.Fatalf("active: %+v %v", l, err)
	}
	e.store.set("Links")
	if _, err := e.svc.RelayGate(t.Context(), bobKey, resp.Incarnation); !errors.Is(err, errFault) {
		t.Fatalf("store failure: %v", err)
	}
}

func nilViewHas(v *core.RelayView) bool {
	_, ok := v.Link("seen")
	return ok
}
