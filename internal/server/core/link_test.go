package core_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

func (t faultTx) Links() ([]core.Link, error) {
	if err := t.f.failing("Links"); err != nil {
		return nil, err
	}
	return t.Tx.Links()
}

func (t faultTx) InsertLink(l core.Link) error {
	if err := t.f.failing("InsertLink"); err != nil {
		return err
	}
	return t.Tx.InsertLink(l)
}

func (t faultTx) UpdateLink(l core.Link) error {
	if err := t.f.failing("UpdateLink"); err != nil {
		return err
	}
	return t.Tx.UpdateLink(l)
}

func (t faultTx) DeleteLink(name string) error {
	if err := t.f.failing("DeleteLink"); err != nil {
		return err
	}
	return t.Tx.DeleteLink(name)
}

var (
	bobKey    = storetest.MachineKey(200)
	bobPrefix = netip.MustParsePrefix("fd44:5555:6666::/48")
)

func bobLink() core.LinkOptions {
	return core.LinkOptions{Name: "bob", PeerKey: bobKey, URL: "https://bob.example:8080", Prefix: bobPrefix}
}

// linkEnv is an env with machines 1..3 registered (names host-1..3),
// node 1 tagged tag:web, node 2 tag:laptop, node 3 tag:web (not
// exported), a link "bob" exporting tag:web is not enough: exports are
// tag:x (node 1 and 2 carry it), with rules link:bob -> tag:web on 443
// and tag:laptop -> link:bob.
type linkEnv struct {
	*env
	notes *recNotifier
	pool  core.Pool
}

func newLinkEnv(t *testing.T, mods ...func(*core.Deps)) *linkEnv {
	t.Helper()
	e := &linkEnv{notes: &recNotifier{}}
	e.env = newEnvDeps(t, func(d *core.Deps) {
		d.Notifier = e.notes
		for _, m := range mods {
			m(d)
		}
	})
	var err error
	if e.pool, err = e.svc.Init(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.svc.SetDERPMap(wire.DERPMap{Regions: map[int]wire.DERPRegion{
		901: {ID: 901, Code: "b", Nodes: []wire.DERPNode{{Name: "b", HostName: "b", Scheme: "http", Port: 1, PublicKey: storetest.NodeKey(9)}}},
		900: {ID: 900, Code: "a", Nodes: []wire.DERPNode{{Name: "a", HostName: "a", Scheme: "http", Port: 1, PublicKey: storetest.NodeKey(9)}}},
	}})
	e.joinAll(t, 3)
	for id, tags := range map[uint64][]string{1: {"tag:web", "tag:x"}, 2: {"tag:laptop", "tag:x"}, 3: {"tag:web"}} {
		if err := e.svc.SetNodeTags(t.Context(), id, tags); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

// link adds bob with exports and rules.
func (e *linkEnv) link(t *testing.T, exports []string, rules ...core.LinkRule) {
	t.Helper()
	if _, err := e.svc.AddStaticLink(t.Context(), bobLink()); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetLinkExports(t.Context(), "bob", exports); err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		if err := e.svc.AddLinkRule(t.Context(), "bob", r); err != nil {
			t.Fatal(err)
		}
	}
}

var (
	webRule    = core.LinkRule{Src: []string{"link:bob"}, Dst: []string{"tag:web"}, Ports: []string{"443"}, Proto: []string{"tcp"}}
	laptopRule = core.LinkRule{Src: []string{"tag:laptop"}, Dst: []string{"link:bob"}}
)

// linkNode is node i as bob exports it.
func linkNode(i int) wire.LinkNode {
	return wire.LinkNode{Name: fmt.Sprintf("n%d", i), NodeKey: storetest.NodeKey(1000 + i), DiscoKey: storetest.DiscoKey(1000 + i),
		Addr:      netip.AddrFrom16([16]byte{0xfd, 0x44, 0x55, 0x55, 0x66, 0x66, 15: byte(i)}),
		Endpoints: []netip.AddrPort{netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}), 41641)}, Online: true}
}

func (e *linkEnv) importBob(t *testing.T, nodes ...wire.LinkNode) core.ImportReport {
	t.Helper()
	rep, err := e.svc.ImportLink(t.Context(), core.Link{Name: "bob", PeerKey: bobKey}, nodes)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func names(ns []wire.Node) []string {
	var out []string
	for _, n := range ns {
		out = append(out, n.Name)
	}
	return out
}

func TestP7_1_AddStaticLink(t *testing.T) {
	e := newLinkEnv(t)
	gen, _ := e.store.Generation(t.Context())
	all := e.notes.allCount()
	l, err := e.svc.AddStaticLink(t.Context(), bobLink())
	if err != nil {
		t.Fatal(err)
	}
	links, err := e.svc.Links(t.Context())
	if err != nil || len(links) != 1 || links[0].Name != "bob" || links[0].PeerKey != bobKey || links[0].Prefix != bobPrefix ||
		links[0].URL != "https://bob.example:8080" || !links[0].Created.Equal(t0) || l.Name != "bob" || links[0].Exports != nil || links[0].Rules != nil {
		t.Fatalf("links %+v, %v", links, err)
	}
	if g, _ := e.store.Generation(t.Context()); g != gen+1 || e.notes.allCount() != all+1 || !e.logs.Has("link bob: added") {
		t.Fatalf("generation %d -> %d, notified %d -> %d", gen, g, all, e.notes.allCount())
	}
	// A route approved for node 1 that a later link would overlap, and
	// an exit offer, which overlaps every prefix but is no clash.
	if err := e.store.Update(t.Context(), func(tx core.Tx) error {
		n, _ := tx.NodeByID(1)
		n.ApprovedRoutes = []netip.Prefix{netip.MustParsePrefix("fd99::/16"), netip.MustParsePrefix("::/0"), netip.MustParsePrefix("0.0.0.0/0")}
		return tx.UpdateNode(n)
	}); err != nil {
		t.Fatal(err)
	}
	mod := func(f func(*core.LinkOptions)) core.LinkOptions {
		o := core.LinkOptions{Name: "carol", PeerKey: storetest.MachineKey(201), URL: "http://192.0.2.7:8080/", Prefix: netip.MustParsePrefix("fd77::/48")}
		f(&o)
		return o
	}
	for _, tc := range []struct {
		o    core.LinkOptions
		want string
	}{
		{mod(func(o *core.LinkOptions) { o.Name = "Carol" }), "link name"},
		{mod(func(o *core.LinkOptions) { o.PeerKey = keys.MachinePublic{} }), "zero peer key"},
		{mod(func(o *core.LinkOptions) { o.URL = "ftp://x" }), "want http://HOST"},
		{mod(func(o *core.LinkOptions) { o.URL = "http://" }), "no host"},
		{mod(func(o *core.LinkOptions) { o.URL = "http://:80" }), "no host"},
		{mod(func(o *core.LinkOptions) { o.URL = "http://x/path" }), "only scheme://HOST"},
		{mod(func(o *core.LinkOptions) { o.URL = "http://u@x" }), "only scheme://HOST"},
		{mod(func(o *core.LinkOptions) { o.URL = "http://x y" }), "only scheme://HOST"},
		{mod(func(o *core.LinkOptions) { o.URL = "http://" + strings.Repeat("x", 194) }), "201 bytes, at most 200"},
		{mod(func(o *core.LinkOptions) { o.Prefix = netip.Prefix{} }), "not an IPv6 /48"},
		{mod(func(o *core.LinkOptions) { o.Prefix = netip.MustParsePrefix("fd77::/64") }), "not an IPv6 /48"},
		{mod(func(o *core.LinkOptions) { o.Prefix = netip.MustParsePrefix("10.0.0.0/8") }), "not an IPv6 /48"},
		{mod(func(o *core.LinkOptions) { o.Prefix = netip.MustParsePrefix("fd77::1/48") }), "did you mean fd77::/48"},
		{mod(func(o *core.LinkOptions) { o.Prefix = netip.MustParsePrefix("2001:db8::/48") }), "not inside fd00::/8"},
		{mod(func(o *core.LinkOptions) { o.Prefix = e.pool.IPv6 }), "overlaps this server's overlay"},
		{mod(func(o *core.LinkOptions) { o.Name = "bob" }), `a link named "bob" exists`},
		{mod(func(o *core.LinkOptions) { o.PeerKey = bobKey }), `link "bob" has peer key`},
		{mod(func(o *core.LinkOptions) { o.Prefix = bobPrefix }), `overlaps link "bob"'s`},
		{mod(func(o *core.LinkOptions) { o.Prefix = netip.MustParsePrefix("fd99:1:2::/48") }), "overlaps route fd99::/16 approved for node 1"},
	} {
		_, err := e.svc.AddStaticLink(t.Context(), tc.o)
		if !errors.Is(err, core.ErrInvalidLink) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("AddStaticLink(%+v) = %v, want ErrInvalidLink with %q", tc.o, err, tc.want)
		}
	}
	if _, err := e.svc.AddStaticLink(t.Context(), mod(func(*core.LinkOptions) {})); err != nil {
		t.Fatalf("a valid second link: %v", err)
	}
}

func TestP7_1_LinkLimitsAndBudget(t *testing.T) {
	e := newLinkEnv(t)
	for i := range core.MaxLinks {
		if _, err := e.svc.AddStaticLink(t.Context(), core.LinkOptions{Name: fmt.Sprintf("l%d", i), PeerKey: storetest.MachineKey(300 + i),
			URL: "http://x", Prefix: netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfd, 0x80, byte(i)}), 48)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.svc.AddStaticLink(t.Context(), bobLink()); !errors.Is(err, core.ErrInvalidLink) || !strings.Contains(err.Error(), "at most 32") {
		t.Fatalf("link 33: %v", err)
	}
	for i := range core.MaxLinkRules {
		if err := e.svc.AddLinkRule(t.Context(), "l0", core.LinkRule{Src: []string{"link:l0"}, Dst: []string{fmt.Sprintf("node:%d", i+1)}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.svc.AddLinkRule(t.Context(), "l0", core.LinkRule{Src: []string{"link:l0"}, Dst: []string{"*"}}); !errors.Is(err, core.ErrInvalidLink) || !strings.Contains(err.Error(), "at most 256") {
		t.Fatalf("rule 257: %v", err)
	}

	// A policy that fits without links but not with one: each fc00::/7
	// source loses the linked /48 (41 prefixes instead of 1).
	e = newLinkEnv(t)
	var rules []string
	for range 1024 {
		rules = append(rules, `{"src": ["fc00::/7"], "dst": ["node:1"]}`)
	}
	e.setPolicy(t, `{"rules": [`+strings.Join(rules, ",")+`]}`)
	if _, err := e.svc.AddStaticLink(t.Context(), bobLink()); !errors.Is(err, core.ErrInvalidLink) || !strings.Contains(err.Error(), "node 1 would have") {
		t.Fatalf("over-budget link: %v", err)
	}
	if links, _ := e.svc.Links(t.Context()); len(links) != 0 {
		t.Fatalf("a refused link was stored: %+v", links)
	}
}

func TestP7_1_LinkExportsAndRules(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, []string{"tag:x", "tag:x"}, webRule, laptopRule)
	links, _ := e.svc.Links(t.Context())
	if !slices.Equal(links[0].Exports, []string{"tag:x"}) || len(links[0].Rules) != 2 || !e.logs.Has("link bob: rule link:bob -> tag:web ports 443 proto tcp added") {
		t.Fatalf("link %+v, logs %v", links[0], e.logs.Lines())
	}
	for _, err := range []error{
		e.svc.SetLinkExports(t.Context(), "bob", []string{"x"}),
		e.svc.AddLinkRule(t.Context(), "bob", core.LinkRule{Src: []string{"*"}, Dst: []string{"*"}}),
		e.svc.AddLinkRule(t.Context(), "bob", core.LinkRule{Src: []string{"link:carol"}, Dst: []string{"*"}}),
	} {
		if !errors.Is(err, core.ErrInvalidLink) {
			t.Errorf("got %v, want ErrInvalidLink", err)
		}
	}
	for _, err := range []error{
		e.svc.SetLinkExports(t.Context(), "carol", nil),
		e.svc.AddLinkRule(t.Context(), "carol", core.LinkRule{Src: []string{"link:carol"}, Dst: []string{"*"}}),
		e.svc.RemoveLink(t.Context(), "carol"),
	} {
		if !errors.Is(err, core.ErrNotFound) {
			t.Errorf("got %v, want ErrNotFound", err)
		}
	}
	if got := core.LinkRuleText(laptopRule); got != "tag:laptop -> link:bob" {
		t.Fatalf("LinkRuleText = %q", got)
	}
	e.importBob(t, linkNode(1))
	if err := e.svc.RemoveLink(t.Context(), "bob"); err != nil {
		t.Fatal(err)
	}
	if links, _ := e.svc.Links(t.Context()); len(links) != 0 || e.svc.Imported("bob") != nil {
		t.Fatalf("after remove: links %+v, imports %v", links, e.svc.Imported("bob"))
	}
}

func TestP7_1_LinkStoreFailures(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, nil)
	add := func() error {
		_, err := e.svc.AddStaticLink(t.Context(), core.LinkOptions{Name: "carol", PeerKey: storetest.MachineKey(201), URL: "http://c", Prefix: netip.MustParsePrefix("fd77::/48")})
		return err
	}
	for _, op := range []string{"Update", "Links", "Pool", "Nodes", "InsertLink", "Policy", "BumpGeneration"} {
		e.store.set(op)
		if err := add(); !errors.Is(err, errFault) {
			t.Errorf("add with %s failing: %v", op, err)
		}
	}
	// checkLinkBudget's own reads.
	for _, op := range []string{"Nodes", "Pool"} {
		e.store.set()
		e.store.failAfter(op, 1)
		if err := add(); !errors.Is(err, errFault) {
			t.Errorf("add with the second %s failing: %v", op, err)
		}
	}
	e.store.set()
	e.store.failAfter("", 0)
	for _, op := range []string{"Update", "Links", "UpdateLink"} {
		e.store.set(op)
		if err := e.svc.SetLinkExports(t.Context(), "bob", nil); !errors.Is(err, errFault) {
			t.Errorf("exports with %s failing: %v", op, err)
		}
		if err := e.svc.AddLinkRule(t.Context(), "bob", webRule); !errors.Is(err, errFault) {
			t.Errorf("rule with %s failing: %v", op, err)
		}
	}
	for _, op := range []string{"Update", "DeleteLink"} {
		e.store.set(op)
		if err := e.svc.RemoveLink(t.Context(), "bob"); !errors.Is(err, errFault) {
			t.Errorf("remove with %s failing: %v", op, err)
		}
	}
	for _, op := range []string{"View", "Links"} {
		e.store.set(op)
		if _, err := e.svc.Links(t.Context()); !errors.Is(err, errFault) {
			t.Errorf("list with %s failing: %v", op, err)
		}
		if _, _, err := e.svc.ExportTo(t.Context(), bobKey, 0); !errors.Is(err, errFault) {
			t.Errorf("export with %s failing: %v", op, err)
		}
	}
	// (SetLinkImports failing: TestP7_2_UnchangedSnapshotNotRewritten;
	// an empty snapshot over empty imports writes the contact only.)
	for _, op := range []string{"Update", "Links", "Pool", "Nodes", "LinkImports", "SetLinkContact"} {
		e.store.set(op)
		if _, err := e.svc.ImportLink(t.Context(), core.Link{Name: "bob", PeerKey: bobKey}, nil); !errors.Is(err, errFault) {
			t.Errorf("import with %s failing: %v", op, err)
		}
	}
	for _, op := range []string{"Nodes", "Pool"} {
		e.store.set(op)
		if _, _, err := e.svc.ExportTo(t.Context(), bobKey, 0); !errors.Is(err, errFault) {
			t.Errorf("export with %s failing: %v", op, err)
		}
	}
	// A netmap build whose link read fails fails (never served without
	// its links).
	e.store.set("Links")
	if _, err := e.svc.Map(t.Context(), storetest.MachineKey(1), wire.MapRequest{NodeKey: storetest.NodeKey(1), DiscoKey: storetest.DiscoKey(1)}); err == nil || !strings.Contains(err.Error(), "reading the links") {
		t.Fatalf("map with Links failing: %v", err)
	}
	if _, err := e.svc.SetPolicy(t.Context(), []byte(`{"rules": []}`)); !errors.Is(err, errFault) {
		t.Fatalf("set policy with Links failing: %v", err)
	}
}

// failAfter makes op fail from its (n+1)th call on; "" turns it off.
func (f *faultStore) failAfter(op string, n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.after, f.afterN, f.calls = op, n, 0
}

// Every per-node rejection of protocol-threats 2.7: each bad node is
// dropped and counted while the good ones are imported, rebuilt from
// what the importer trusts.
// §2.7 item 4: an imported node may not hold the server's own key or
// its relay's key (Deps.ReservedKeys), as its node or its disco key.
// §2.7: once a link exists, approving a route that overlaps its /48 is
// refused (a local router would claim the other network's addresses);
// an exit node's default routes still are approved.
func TestP7_1_RouteOverlapsLink(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, nil)
	inside, exit := netip.MustParsePrefix("fd44:5555:6666:1::/64"), []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	if err := e.store.Update(t.Context(), func(tx core.Tx) error {
		n, _ := tx.NodeByID(1)
		n.AdvertisedRoutes = append([]netip.Prefix{inside}, exit...)
		return tx.UpdateNode(n)
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ApproveRoutes(t.Context(), 1, []netip.Prefix{inside}); !errors.Is(err, core.ErrInvalidRoute) || !strings.Contains(err.Error(), "overlaps link bob's prefix fd44:5555:6666::/48") {
		t.Fatalf("approving a route inside bob's /48: %v", err)
	}
	if err := e.svc.ApproveRoutes(t.Context(), 1, exit[:1]); err != nil {
		t.Fatalf("approving the exit offer: %v", err)
	}
	e.store.set("Links")
	if err := e.svc.ApproveRoutes(t.Context(), 1, []netip.Prefix{inside}); !errors.Is(err, errFault) {
		t.Fatalf("approving with Links failing: %v", err)
	}
	e.store.set()
}

func TestP7_1_ImportReservedKeys(t *testing.T) {
	server, relay := storetest.MachineKey(77).Raw32(), storetest.NodeKey(78).Raw32()
	e := newLinkEnv(t, func(d *core.Deps) { d.ReservedKeys = [][32]byte{server, relay} })
	e.link(t, []string{"tag:x"}, webRule)
	mod := func(i int, f func(*wire.LinkNode)) wire.LinkNode {
		n := linkNode(i)
		f(&n)
		return n
	}
	rep := e.importBob(t,
		linkNode(1),
		mod(2, func(n *wire.LinkNode) { n.NodeKey = keys.NodePublicFromRaw32(server) }),
		mod(3, func(n *wire.LinkNode) { n.NodeKey = keys.NodePublicFromRaw32(relay) }),
		mod(4, func(n *wire.LinkNode) { n.DiscoKey = keys.DiscoPublicFromRaw32(server) }),
	)
	want := map[string]int{core.DropNodeKey: 2, core.DropDiscoKey: 1}
	if rep.Accepted != 1 || fmt.Sprint(rep.Dropped) != fmt.Sprint(want) {
		t.Fatalf("report %+v, want 1 accepted, dropped %v", rep, want)
	}
}

func TestP7_1_ImportRejections(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, []string{"tag:x"}, webRule)
	if _, err := e.svc.AddStaticLink(t.Context(), core.LinkOptions{Name: "carol", PeerKey: storetest.MachineKey(201), URL: "http://c", Prefix: netip.MustParsePrefix("fd77::/48")}); err != nil {
		t.Fatal(err)
	}
	carol := linkNode(50)
	carol.Addr = netip.MustParseAddr("fd77::50")
	if _, err := e.svc.ImportLink(t.Context(), core.Link{Name: "carol", PeerKey: storetest.MachineKey(201)}, []wire.LinkNode{carol}); err != nil {
		t.Fatal(err)
	}
	// A local node named as an import would be published.
	if err := e.store.Update(t.Context(), func(tx core.Tx) error {
		_, err := tx.InsertNode(core.Node{Machine: storetest.MachineKey(90), NodeKey: storetest.NodeKey(90), DiscoKey: storetest.DiscoKey(90), Name: "taken.bob",
			Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.9.9/32")}})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	mod := func(i int, f func(*wire.LinkNode)) wire.LinkNode {
		n := linkNode(i)
		f(&n)
		return n
	}
	snap := []wire.LinkNode{
		linkNode(1),
		mod(2, func(n *wire.LinkNode) { n.Addr = netip.MustParseAddr("fd44:5555:6667::2") }),   // outside the /48
		mod(3, func(n *wire.LinkNode) { n.Addr = bobPrefix.Addr() }),                           // the subnet-router address
		mod(4, func(n *wire.LinkNode) { n.Addr = linkNode(1).Addr }),                           // repeated address
		mod(5, func(n *wire.LinkNode) { n.NodeKey = storetest.NodeKey(2) }),                    // a local node's key
		mod(6, func(n *wire.LinkNode) { n.NodeKey = carol.NodeKey }),                           // another link's import
		mod(7, func(n *wire.LinkNode) { n.NodeKey = linkNode(1).NodeKey }),                     // repeated in the snapshot
		mod(8, func(n *wire.LinkNode) { n.DiscoKey = storetest.DiscoKey(3) }),                  // a local disco key
		mod(9, func(n *wire.LinkNode) { n.DiscoKey = carol.DiscoKey }),                         // another link's disco key
		mod(10, func(n *wire.LinkNode) { n.DiscoKey = linkNode(1).DiscoKey }),                  // repeated disco key
		mod(11, func(n *wire.LinkNode) { n.Name = "Taken" }),                                   // taken.bob is local
		mod(12, func(n *wire.LinkNode) { n.Name = "N1" }),                                      // n1 is taken in the link: n1-2
		mod(13, func(n *wire.LinkNode) { n.Name = "" }),                                        // node
		mod(14, func(n *wire.LinkNode) { n.Name = strings.Repeat("a", 62) + "-" }),             // trimmed
		mod(15, func(n *wire.LinkNode) { n.Name = strings.Repeat("a", 62) }),                   // then aaa...-2
		mod(16, func(n *wire.LinkNode) { n.Endpoints = append(n.Endpoints, badEndpoints...) }), // filtered
		mod(17, func(n *wire.LinkNode) {
			n.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("[::ffff:198.51.100.1]:9")}
		}), // unmapped
	}
	rep := e.importBob(t, snap...)
	want := map[string]int{core.DropOutside: 2, core.DropAddress: 1, core.DropNodeKey: 3, core.DropDiscoKey: 3, core.DropName: 1}
	if rep.Accepted != 7 || fmt.Sprint(rep.Dropped) != fmt.Sprint(want) || rep.Endpoints != len(badEndpoints) {
		t.Fatalf("report %+v, want 7 accepted, dropped %v, %d endpoints", rep, want, len(badEndpoints))
	}
	if !strings.Contains(rep.String(), "7 imported, 2 dropped (address outside the link's prefix)") || !strings.Contains(rep.String(), "endpoints left out") {
		t.Fatalf("report text %q", rep.String())
	}
	got := e.svc.Imported("bob")
	wantNames := []string{"n1.bob", "n1-2.bob", "node.bob", strings.Repeat("a", 62) + ".bob", strings.Repeat("a", 61) + "-2.bob", "n16.bob", "n17.bob"}
	if !slices.Equal(names(got), wantNames) {
		t.Fatalf("names %q, want %q", names(got), wantNames)
	}
	for i, n := range got {
		a := []netip.Prefix{netip.PrefixFrom(snap[[]int{0, 11, 12, 13, 14, 15, 16}[i]].Addr, 128)}
		if n.ID <= core.ImportedIDBase || !slices.Equal(n.Addresses, a) || !slices.Equal(n.AllowedIPs, a) || n.PrimaryRoutes != nil ||
			n.HomeDERP != 900 || !n.Online || n.KeyExpiry != (time.Time{}) {
			t.Fatalf("import %d: %+v", i, n)
		}
	}
	if eps := got[5].Endpoints; len(eps) != 1 || eps[0] != linkNode(16).Endpoints[0] {
		t.Fatalf("filtered endpoints %v", eps)
	}
	if eps := got[6].Endpoints; len(eps) != 1 || eps[0] != netip.MustParseAddrPort("198.51.100.1:9") {
		t.Fatalf("unmapped endpoint %v", eps)
	}
	// IDs are stable while imported.
	first := got[0].ID
	e.importBob(t, linkNode(20), linkNode(1))
	if again := e.svc.Imported("bob"); again[1].ID != first || again[0].ID == first {
		t.Fatalf("IDs %d, %d; n1 had %d", again[0].ID, again[1].ID, first)
	}
}

var badEndpoints = []netip.AddrPort{
	netip.MustParseAddrPort("127.0.0.1:1"), netip.MustParseAddrPort("[::1]:1"), netip.MustParseAddrPort("10.1.2.3:1"),
	netip.MustParseAddrPort("192.168.1.1:1"), netip.MustParseAddrPort("172.16.0.1:1"), netip.MustParseAddrPort("100.100.1.1:1"),
	netip.MustParseAddrPort("[fe80::1]:1"), netip.MustParseAddrPort("169.254.1.1:1"), netip.MustParseAddrPort("0.0.0.0:1"),
	netip.MustParseAddrPort("224.0.0.1:1"), netip.MustParseAddrPort("[fd44:5555:6666::9]:1"), netip.MustParseAddrPort("[fd77::1]:1"),
	netip.MustParseAddrPort("[fd12::1]:1"),
}

// With LinkLocalEndpoints, loopback and private endpoints stay (a lab or
// test on one host), while overlay, linked, multicast and unspecified
// ones still go.
func TestP7_1_ImportLocalEndpoints(t *testing.T) {
	e := newLinkEnv(t, func(d *core.Deps) { d.LinkLocalEndpoints = true })
	e.link(t, nil)
	n := linkNode(1)
	n.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:5"), netip.MustParseAddrPort("10.0.0.1:5"), netip.MustParseAddrPort("[fd44:5555:6666::9]:1"),
		netip.MustParseAddrPort("0.0.0.0:1"), netip.MustParseAddrPort("[ff02::1]:1"), netip.AddrPortFrom(e.pool.IPv6.Addr().Next(), 1)}
	rep := e.importBob(t, n)
	if eps := e.svc.Imported("bob")[0].Endpoints; rep.Endpoints != 4 || !slices.Equal(eps, n.Endpoints[:2]) {
		t.Fatalf("endpoints %v, %d left out", eps, rep.Endpoints)
	}
}

// Whole-snapshot refusals: over the cap, a prefix that is not a /48 or
// overlaps the local /48 or another link's; each drops what the link
// imported. A link that is gone, or has another key, imports nothing.
func TestP7_1_ImportRefusals(t *testing.T) {
	e := newLinkEnv(t, func(d *core.Deps) { d.LinkMaxImports = 2 })
	e.link(t, []string{"tag:x"}, webRule)
	e.importBob(t, linkNode(1))
	before := e.notes.allCount()
	if _, err := e.svc.ImportLink(t.Context(), core.Link{Name: "bob", PeerKey: bobKey}, []wire.LinkNode{linkNode(1), linkNode(2), linkNode(3)}); !errors.Is(err, core.ErrImportRefused) || !strings.Contains(err.Error(), "over the link's cap of 2") {
		t.Fatalf("over the cap: %v", err)
	}
	if e.svc.Imported("bob") != nil || e.notes.allCount() != before+1 {
		t.Fatalf("over the cap kept %v (notified %d)", e.svc.Imported("bob"), e.notes.allCount()-before)
	}
	if _, err := e.svc.ImportLink(t.Context(), core.Link{Name: "bob", PeerKey: storetest.MachineKey(5)}, nil); !errors.Is(err, core.ErrNotAuthorized) {
		t.Fatalf("wrong peer: %v", err)
	}
	if _, err := e.svc.ImportLink(t.Context(), core.Link{Name: "nobody", PeerKey: bobKey}, nil); !errors.Is(err, core.ErrNotAuthorized) {
		t.Fatalf("unknown link: %v", err)
	}
	// Links stored past AddStaticLink's checks (another version, a hand
	// edit): the importer checks the prefix again.
	for _, tc := range []struct {
		prefix string
		want   string
	}{
		{"fd44:5555::/32", "not an IPv6 /48"},
		{e.pool.IPv6.String(), "overlaps this server's overlay"},
		{"fd77::/48", `overlaps link "zed"'s fd77::/40`},
		{"fc44:5555:6666::/48", "not inside fd00::/8"},
	} {
		err := e.store.Update(t.Context(), func(tx core.Tx) error {
			links, _ := tx.Links()
			for _, l := range links {
				if l.Name != "bob" {
					tx.DeleteLink(l.Name)
				}
			}
			l := links[0]
			l.Prefix = netip.MustParsePrefix(tc.prefix)
			return errors.Join(tx.UpdateLink(l), tx.InsertLink(core.Link{Name: "zed", PeerKey: storetest.MachineKey(7), Prefix: netip.MustParsePrefix("fd77::/40")}))
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.ImportLink(t.Context(), core.Link{Name: "bob", PeerKey: bobKey}, nil); !errors.Is(err, core.ErrImportRefused) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("prefix %s: %v, want %q", tc.prefix, err, tc.want)
		}
	}
}

// Netmaps: imported nodes appear, after the local peers, only for
// exported members a link rule pairs them with; the inbound link rule
// admits bob's /48 on its port only; imports get MagicDNS records where
// they are seen (Phase 5; Phase 1 had none); an
// import whose key a local node registers later is left out (local
// wins); nothing shows without rules.
func TestP7_1_ImportedNodesInNetmaps(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, []string{"tag:x"})
	if _, err := e.svc.AddStaticLink(t.Context(), core.LinkOptions{Name: "carol", PeerKey: storetest.MachineKey(201), URL: "http://c", Prefix: netip.MustParsePrefix("fd77::/48")}); err != nil {
		t.Fatal(err) // a link that imports nothing
	}
	e.importBob(t, linkNode(1), linkNode(2))
	before := e.notes.allCount()
	e.importBob(t, linkNode(1), linkNode(2))
	if e.notes.allCount() != before {
		t.Fatal("the same snapshot again pushed netmaps")
	}
	for i := byte(1); i <= 3; i++ {
		if nm := e.mapOf(t, i); slices.ContainsFunc(nm.Peers, func(p wire.Node) bool { return p.ID > core.ImportedIDBase }) {
			t.Fatalf("node %d sees imports with no link rules: %v", i, names(nm.Peers))
		}
	}
	for _, r := range []core.LinkRule{webRule, laptopRule} {
		if err := e.svc.AddLinkRule(t.Context(), "bob", r); err != nil {
			t.Fatal(err)
		}
	}
	for i, want := range map[byte][]string{1: {"host-2", "host-3", "n1.bob", "n2.bob"}, 2: {"host-1", "host-3", "n1.bob", "n2.bob"}, 3: {"host-1", "host-2"}} {
		nm := e.mapOf(t, i)
		if !slices.Equal(names(nm.Peers), want) {
			t.Errorf("node %d peers %v, want %v", i, names(nm.Peers), want)
		}
		// Phase 5: a record for each import the node sees, none for
		// those it does not.
		var dns []string
		for name := range nm.DNS.Records {
			if strings.Contains(name, ".bob.") {
				dns = append(dns, name)
			}
		}
		slices.Sort(dns)
		if wantDNS := map[byte][]string{1: {"n1.bob.lochness.internal", "n2.bob.lochness.internal"}, 2: {"n1.bob.lochness.internal", "n2.bob.lochness.internal"}}[i]; !slices.Equal(dns, wantDNS) {
			t.Errorf("node %d has DNS records %v for imports, want %v", i, dns, wantDNS)
		}
	}
	nm := e.mapOf(t, 1)
	var linkRules []wire.FilterRule
	for _, r := range nm.PacketFilter {
		if slices.Contains(r.SrcPrefixes, bobPrefix) {
			linkRules = append(linkRules, r)
		}
		for _, p := range r.SrcPrefixes {
			if p != bobPrefix && p.Overlaps(bobPrefix) {
				t.Fatalf("a non-link rule admits bob: %+v", r)
			}
		}
	}
	if len(linkRules) != 1 || len(linkRules[0].Dsts) != 1 || linkRules[0].Dsts[0].Ports != (wire.PortRange{First: 443, Last: 443}) ||
		!linkRules[0].Dsts[0].Net.Addr().Is6() || !slices.Equal(linkRules[0].Proto, []int{6}) {
		t.Fatalf("link rules at node 1: %+v", linkRules)
	}
	if nm := e.mapOf(t, 2); slices.ContainsFunc(nm.PacketFilter, func(r wire.FilterRule) bool { return slices.Contains(r.SrcPrefixes, bobPrefix) }) {
		t.Fatalf("node 2 (outbound rule only) admits bob: %+v", nm.PacketFilter)
	}
	// A local machine registering n2's node key later wins.
	resp, err := e.svc.Register(t.Context(), storetest.MachineKey(9), wire.RegisterRequest{NodeKey: linkNode(2).NodeKey, DiscoKey: storetest.DiscoKey(9),
		AuthKey: e.authKey(t, core.PreAuthKeyOptions{}), Hostname: "late"})
	if err != nil || !resp.Authorized {
		t.Fatal(resp, err)
	}
	if got := names(e.mapOf(t, 1).Peers); slices.Contains(got, "n2.bob") || !slices.Contains(got, "n1.bob") {
		t.Fatalf("after a local key collision: %v", got)
	}
	// So does a local disco key.
	if _, err := e.svc.Map(t.Context(), storetest.MachineKey(9), wire.MapRequest{NodeKey: linkNode(2).NodeKey, DiscoKey: linkNode(1).DiscoKey}); err != nil {
		t.Fatal(err)
	}
	if got := names(e.mapOf(t, 1).Peers); slices.Contains(got, "n1.bob") {
		t.Fatalf("after a local disco key collision: %v", got)
	}
}

// A stored link rule that no longer parses allows nothing (logged).
func TestP7_1_StoredBadLinkRule(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, []string{"tag:x"})
	if err := e.store.Update(t.Context(), func(tx core.Tx) error {
		links, _ := tx.Links()
		l := links[0]
		l.Rules = []core.LinkRule{{Src: []string{"link:bob"}, Dst: []string{"group:x"}}}
		return tx.UpdateLink(l)
	}); err != nil {
		t.Fatal(err)
	}
	e.importBob(t, linkNode(1))
	if nm := e.mapOf(t, 1); len(nm.Peers) != 2 || !e.logs.Has("stored rule 0 does not parse") {
		t.Fatalf("peers %v, logs %v", names(nm.Peers), e.logs.Lines())
	}
}

// What a server exports to a link: its unexpired nodes with an export
// tag, a disco key and an IPv6 address, with their endpoints (at most
// wire.MaxLinkEndpoints) and online state.
func TestP7_1_ExportTo(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, []string{"tag:x", "tag:web"})
	if _, _, err := e.svc.ExportTo(t.Context(), storetest.MachineKey(5), 0); !errors.Is(err, core.ErrNotAuthorized) {
		t.Fatalf("unknown peer: %v", err)
	}
	eps := make([]netip.AddrPort, 20)
	for i := range eps {
		eps[i] = netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), 7)
	}
	if _, err := e.svc.Map(t.Context(), storetest.MachineKey(1), wire.MapRequest{NodeKey: storetest.NodeKey(1), DiscoKey: storetest.DiscoKey(1), Endpoints: eps}); err != nil {
		t.Fatal(err)
	}
	if err := e.store.Update(t.Context(), func(tx core.Tx) error {
		n, _ := tx.NodeByID(3)
		n.Addresses = n.Addresses[:1] // IPv4 only
		m, _ := tx.NodeByID(2)
		m.KeyExpiry = t0                                                                                                            // expired
		_, err := tx.InsertNode(core.Node{Machine: storetest.MachineKey(8), NodeKey: storetest.NodeKey(8), Tags: []string{"tag:x"}, // no disco key
			Addresses: []netip.Prefix{netip.MustParsePrefix("fd00::8/128")}})
		return errors.Join(tx.UpdateNode(n), tx.UpdateNode(m), err)
	}); err != nil {
		t.Fatal(err)
	}
	l, snap, err := e.svc.ExportTo(t.Context(), bobKey, 0)
	if err != nil || l.Name != "bob" || len(snap) != 1 {
		t.Fatalf("export %+v %+v %v", l, snap, err)
	}
	n := snap[0]
	if n.Name != "host-1" || n.NodeKey != storetest.NodeKey(1) || n.DiscoKey != storetest.DiscoKey(1) || !e.pool.IPv6.Contains(n.Addr) ||
		!slices.Equal(n.Endpoints, eps[:wire.MaxLinkEndpoints]) || n.Online {
		t.Fatalf("exported %+v", n)
	}
	n.RID = 1
	if err := (wire.LinkMsg{V: wire.LinkVersion, Epoch: 1, Seq: 2, Chunk: &wire.LinkChunk{Nodes: []wire.LinkNode{n}}}).Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestP7_1_ExportCap(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, []string{"tag:many"})
	if err := e.store.Update(t.Context(), func(tx core.Tx) error {
		for i := range wire.MaxLinkNodes + 1 {
			a := netip.AddrFrom16([16]byte{0xfd, 1, 2, 3, 14: byte(i >> 8), 15: byte(i)})
			if _, err := tx.InsertNode(core.Node{Machine: storetest.MachineKey(1000 + i), NodeKey: storetest.NodeKey(5000 + i), DiscoKey: storetest.DiscoKey(1),
				Tags: []string{"tag:many"}, Addresses: []netip.Prefix{netip.PrefixFrom(a, 128)}}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	_, snap, err := e.svc.ExportTo(t.Context(), bobKey, 0)
	if err != nil || len(snap) != wire.MaxLinkNodes || !e.logs.Has("the rest are left out") {
		t.Fatalf("export %d nodes, %v", len(snap), err)
	}
}

// feedSink records what ServeLinkFeed sends (a core.LinkSink); fail
// makes the next send fail; with a gate, every Send waits for a value on
// it (or for Close).
type feedSink struct {
	mu     sync.Mutex
	msgs   []wire.LinkMsg
	fail   error
	gate   chan struct{}
	closed chan struct{}
	once   sync.Once
}

func (k *feedSink) Send(m wire.LinkMsg) error {
	k.mu.Lock()
	gate, closed := k.gate, k.done()
	k.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-closed:
			return errors.New("sink closed")
		}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.fail != nil {
		return k.fail
	}
	k.msgs = append(k.msgs, m)
	return nil
}

// done is closed by Close. k.mu.
func (k *feedSink) done() chan struct{} {
	if k.closed == nil {
		k.closed = make(chan struct{})
	}
	return k.closed
}

func (k *feedSink) Close() {
	k.mu.Lock()
	c := k.done()
	k.mu.Unlock()
	k.once.Do(func() { close(c) })
}

func (k *feedSink) all() []wire.LinkMsg {
	k.mu.Lock()
	defer k.mu.Unlock()
	return slices.Clone(k.msgs)
}

// peerView replays a feed's messages (as an importer would, checking the
// epoch and seq) and returns the nodes the peer holds at the end, by
// RID.
func peerView(t *testing.T, msgs []wire.LinkMsg) map[uint64]wire.LinkNode {
	t.Helper()
	held := map[uint64]wire.LinkNode{}
	var snap map[uint64]wire.LinkNode
	for i, m := range msgs {
		if err := m.Validate(); err != nil {
			t.Fatalf("message %d: %v", i, err)
		}
		if m.Unlink {
			continue
		}
		if m.Epoch != msgs[0].Epoch || m.Seq != uint64(i+1) {
			t.Fatalf("message %d: epoch %d seq %d, want %d and %d", i, m.Epoch, m.Seq, msgs[0].Epoch, i+1)
		}
		switch {
		case m.Begin != nil:
			snap = map[uint64]wire.LinkNode{}
		case m.Chunk != nil:
			for _, n := range m.Chunk.Nodes {
				snap[n.RID] = n
			}
		case m.End:
			held, snap = snap, nil
		case m.Upsert != nil:
			held[m.Upsert.RID] = *m.Upsert
		case m.Remove != 0:
			delete(held, m.Remove)
		}
	}
	return held
}

// The feed: a snapshot at once, a new one within a poll interval of a
// change (at most one per interval), keepalives when idle, Unlink once
// the link is removed; store failures skip a look.
func TestP7_1_ServeLinkFeed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newLinkEnv(t)
		if err := e.svc.ServeLinkFeed(t.Context(), bobKey, 0, nil); !errors.Is(err, core.ErrNotAuthorized) {
			t.Fatalf("no link: %v", err)
		}
		e.link(t, []string{"tag:x"})
		k := &feedSink{}
		done := make(chan error, 1)
		go func() { done <- e.svc.ServeLinkFeed(context.Background(), bobKey, 0, k) }()
		synctest.Wait()
		if m := k.all(); len(m) != 3 || m[0].Begin == nil || m[0].Begin.Count != 2 || len(m[1].Chunk.Nodes) != 2 || !m[2].End || len(peerView(t, m)) != 2 {
			t.Fatalf("first messages %+v", m)
		}
		advance := func(d time.Duration) { e.clock.Advance(d); synctest.Wait() }
		advance(core.LinkPollInterval)
		if len(k.all()) != 3 {
			t.Fatal("a message without a change")
		}
		if err := e.svc.SetNodeTags(t.Context(), 2, nil); err != nil {
			t.Fatal(err)
		}
		advance(core.LinkPollInterval)
		if m := k.all(); len(m) != 4 || m[3].Remove == 0 || len(peerView(t, m)) != 1 {
			t.Fatalf("after a change: %+v", m)
		}
		e.store.set("Links")
		advance(core.LinkPollInterval)
		advance(core.LinkPollInterval)
		e.store.set()
		if !e.logs.Has("link bob: export: ") {
			t.Fatalf("logs %v", e.logs.Lines())
		}
		for range int(core.LinkKeepAlive/core.LinkPollInterval) - 2 {
			advance(core.LinkPollInterval)
		}
		if m := k.all(); len(m) != 5 || !m[4].KeepAlive || !e.logs.Has("export recovered after 2 failures") {
			t.Fatalf("keepalive: %+v", m)
		}
		if err := e.svc.RemoveLink(t.Context(), "bob"); err != nil {
			t.Fatal(err)
		}
		advance(core.LinkPollInterval)
		if m := k.all(); len(m) != 6 || !m[5].Unlink {
			t.Fatalf("after removal: %+v", m)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}

		// Send failures and cancellation end the feed.
		e.link(t, []string{"tag:x"})
		boom := errors.New("boom")
		if err := e.svc.ServeLinkFeed(t.Context(), bobKey, 0, &feedSink{fail: boom}); !errors.Is(err, boom) {
			t.Fatalf("first send failing: %v", err)
		}
		k = &feedSink{}
		go func() { done <- e.svc.ServeLinkFeed(context.Background(), bobKey, 0, k) }()
		synctest.Wait()
		k.mu.Lock()
		k.fail = boom
		k.mu.Unlock()
		if err := e.svc.SetNodeTags(t.Context(), 2, []string{"tag:x"}); err != nil {
			t.Fatal(err)
		}
		advance(core.LinkPollInterval)
		if err := <-done; !errors.Is(err, boom) {
			t.Fatalf("later send failing: %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		go func() { done <- e.svc.ServeLinkFeed(ctx, bobKey, 0, &feedSink{}) }()
		synctest.Wait()
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled: %v", err)
		}
		// Cancelled during a look: no failure logged.
		ctx, cancel = context.WithCancel(context.Background())
		go func() { done <- e.svc.ServeLinkFeed(ctx, bobKey, 0, &feedSink{}) }()
		synctest.Wait()
		e.store.mu.Lock()
		e.store.viewHook = cancel
		e.store.mu.Unlock()
		fails := len(e.logs.Lines())
		e.clock.Advance(core.LinkPollInterval)
		if err := <-done; !errors.Is(err, context.Canceled) || len(e.logs.Lines()) != fails {
			t.Fatalf("cancelled during a look: %v, logs %v", err, e.logs.Lines()[fails:])
		}
	})
}

// A link added, changed or removed by another process reaches the
// running server through the generation poll: fresh netmaps, and what
// a removed link imported is dropped.
func TestP7_1_LinksFromAnotherProcess(t *testing.T) {
	p := newPollEnv(t)
	p.join(t, 1)
	// Two reloads: the first has finished once the second (after a
	// generation bump) is entered.
	p.bs.arm()
	p.pollUntilEntered(t)
	close(p.bs.release)
	if _, _, err := p.cli.CreatePreAuthKey(t.Context(), core.PreAuthKeyOptions{Expiry: time.Hour}); err != nil {
		t.Fatal(err)
	}
	p.bs.arm()
	p.pollUntilEntered(t)
	close(p.bs.release)
	before := p.notes.allCount()
	if _, err := p.cli.AddStaticLink(t.Context(), bobLink()); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the link to be noticed", func() bool { p.poll(); return p.notes.allCount() > before })
	if _, err := p.svc.ImportLink(t.Context(), core.Link{Name: "bob", PeerKey: bobKey}, []wire.LinkNode{linkNode(1)}); err != nil {
		t.Fatal(err)
	}
	before = p.notes.allCount()
	if err := p.cli.AddLinkRule(t.Context(), "bob", webRule); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the rule to be noticed", func() bool { p.poll(); return p.notes.allCount() > before })
	if p.svc.Imported("bob") == nil {
		t.Fatal("a reload dropped the imports of a link still stored")
	}
	if err := p.cli.RemoveLink(t.Context(), "bob"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the removal to drop the imports", func() bool { p.poll(); return p.svc.Imported("bob") == nil })
}

// §1.3 (T12): exported endpoints are filtered as imported ones are
// (loopback, private, link-local, shared and overlay ones stay home)
// before the cap, so LAN addresses are never disclosed and a public
// endpoint listed after many LAN ones still goes out.
func TestP7_1_ExportFiltersEndpoints(t *testing.T) {
	var eps []netip.AddrPort
	for i := range 16 {
		eps = append(eps, netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)}), 7))
	}
	public := netip.MustParseAddrPort("198.51.100.9:7")
	eps = append(eps, netip.MustParseAddrPort("[fe80::1]:7"), netip.MustParseAddrPort("127.0.0.1:7"), netip.MustParseAddrPort("100.100.0.1:7"), public)
	for _, local := range []bool{false, true} {
		e := newLinkEnv(t, func(d *core.Deps) { d.LinkLocalEndpoints = local })
		e.link(t, []string{"tag:x"})
		if _, err := e.svc.Map(t.Context(), storetest.MachineKey(1), wire.MapRequest{NodeKey: storetest.NodeKey(1), DiscoKey: storetest.DiscoKey(1),
			Endpoints: append(eps, netip.AddrPortFrom(e.pool.IPv6.Addr().Next(), 7))}); err != nil {
			t.Fatal(err)
		}
		_, snap, err := e.svc.ExportTo(t.Context(), bobKey, 0)
		if err != nil {
			t.Fatal(err)
		}
		got := snap[0].Endpoints
		want := []netip.AddrPort{public}
		if local {
			want = eps[:wire.MaxLinkEndpoints] // the switch keeps LAN endpoints (a lab on one host)
		}
		if !slices.Equal(got, want) {
			t.Errorf("LinkLocalEndpoints %v: exported %v, want %v", local, got, want)
		}
	}
}

// Endpoints no node can be dialed at are left out whatever the switch:
// zoned IPv6 (a zone would hide a linked or overlay address from the
// prefix checks), limited broadcast, "this network", reserved 240/4,
// and the server's and its relay's own public addresses.
func TestP7_1_ImportEndpointGaps(t *testing.T) {
	for _, local := range []bool{false, true} {
		e := newLinkEnv(t, func(d *core.Deps) { d.LinkLocalEndpoints = local })
		e.svc.SetDERPMap(wire.DERPMap{Regions: map[int]wire.DERPRegion{900: {ID: 900, Code: "a", Nodes: []wire.DERPNode{
			{Name: "a", HostName: "198.51.100.77", Scheme: "http", Port: 1, PublicKey: storetest.NodeKey(9)},
			{Name: "b", HostName: "relay.example", IPv4: netip.MustParseAddr("192.0.2.50"), IPv6: netip.MustParseAddr("2001:db8::50"), Scheme: "http", Port: 1, PublicKey: storetest.NodeKey(9)},
		}}}})
		e.link(t, nil)
		good := netip.MustParseAddrPort("203.0.113.5:1")
		n := linkNode(1)
		n.Endpoints = []netip.AddrPort{good,
			netip.MustParseAddrPort("[fd44:5555:6666::9%eth0]:1"), netip.MustParseAddrPort("[2001:db8::9%eth0]:1"),
			netip.MustParseAddrPort("255.255.255.255:1"), netip.MustParseAddrPort("0.1.2.3:1"), netip.MustParseAddrPort("240.0.0.1:1"),
			netip.MustParseAddrPort("198.51.100.77:1"), netip.MustParseAddrPort("192.0.2.50:1"), netip.MustParseAddrPort("[2001:db8::50]:1"),
			netip.MustParseAddrPort("[::ffff:192.0.2.50]:1")}
		rep := e.importBob(t, n)
		if eps := e.svc.Imported("bob")[0].Endpoints; !slices.Equal(eps, []netip.AddrPort{good}) || rep.Endpoints != len(n.Endpoints)-1 {
			t.Errorf("LinkLocalEndpoints %v: kept %v, %d left out", local, eps, rep.Endpoints)
		}
	}
}

// The per-link import cap defaults to DefaultLinkMaxImports (256), and
// a netmap carries at most Deps.LinkMaxPeers imported peers across all
// links (DefaultLinkMaxPeers: an iPhone's soft budget is about 448
// peers), the rest left out in link name order and logged.
func TestP7_1_ImportCaps(t *testing.T) {
	if core.DefaultLinkMaxImports != 256 || core.DefaultLinkMaxPeers != 256 {
		t.Fatalf("defaults %d, %d", core.DefaultLinkMaxImports, core.DefaultLinkMaxPeers)
	}
	e := newLinkEnv(t)
	e.link(t, []string{"tag:x"}, webRule)
	many := make([]wire.LinkNode, core.DefaultLinkMaxImports+1)
	for i := range many {
		many[i] = linkNode(1)
		many[i].Addr = netip.AddrFrom16([16]byte{0xfd, 0x44, 0x55, 0x55, 0x66, 0x66, 14: byte(i >> 8), 15: byte(i + 1)})
	}
	if _, err := e.svc.ImportLink(t.Context(), core.Link{Name: "bob", PeerKey: bobKey}, many); !errors.Is(err, core.ErrImportRefused) || !strings.Contains(err.Error(), "cap of 256") {
		t.Fatalf("over the default cap: %v", err)
	}

	e = newLinkEnv(t, func(d *core.Deps) { d.LinkMaxPeers = 3 })
	e.link(t, []string{"tag:x"}, webRule)
	if _, err := e.svc.AddStaticLink(t.Context(), core.LinkOptions{Name: "carol", PeerKey: storetest.MachineKey(201), URL: "http://c", Prefix: netip.MustParsePrefix("fd77::/48")}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetLinkExports(t.Context(), "carol", []string{"tag:x"}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.AddLinkRule(t.Context(), "carol", core.LinkRule{Src: []string{"link:carol"}, Dst: []string{"tag:web"}}); err != nil {
		t.Fatal(err)
	}
	e.importBob(t, linkNode(1), linkNode(2))
	c1, c2 := linkNode(50), linkNode(51)
	c1.Addr, c2.Addr = netip.MustParseAddr("fd77::50"), netip.MustParseAddr("fd77::51")
	if _, err := e.svc.ImportLink(t.Context(), core.Link{Name: "carol", PeerKey: storetest.MachineKey(201)}, []wire.LinkNode{c1, c2}); err != nil {
		t.Fatal(err)
	}
	if got, want := names(e.mapOf(t, 1).Peers), []string{"host-2", "host-3", "n1.bob", "n2.bob", "n50.carol"}; !slices.Equal(got, want) {
		t.Fatalf("peers %v, want %v", got, want)
	}
	if !e.logs.Has("1 imported peers left out") {
		t.Fatalf("logs %v", e.logs.Lines())
	}
}

// Node and disco keys are checked against what the other links import
// now (the live imports), not the links the store listed: an import kept
// for a link the store no longer lists still holds its keys, so the
// same key never reaches a netmap twice.
func TestP7_1_ImportKeysAgainstLiveImports(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, []string{"tag:x"}, webRule)
	carolKey, carolPrefix := storetest.MachineKey(201), netip.MustParsePrefix("fd77::/48")
	if _, err := e.svc.AddStaticLink(t.Context(), core.LinkOptions{Name: "carol", PeerKey: carolKey, URL: "http://c", Prefix: carolPrefix}); err != nil {
		t.Fatal(err)
	}
	carol := linkNode(50)
	carol.Addr = netip.MustParseAddr("fd77::50")
	if _, err := e.svc.ImportLink(t.Context(), core.Link{Name: "carol", PeerKey: carolKey}, []wire.LinkNode{carol}); err != nil {
		t.Fatal(err)
	}
	// carol leaves the store behind the Service's back (another process;
	// Run's reload has not pruned yet).
	if err := e.store.Update(t.Context(), func(tx core.Tx) error { return tx.DeleteLink("carol") }); err != nil {
		t.Fatal(err)
	}
	dup := linkNode(1)
	dup.NodeKey = carol.NodeKey
	dupDisco := linkNode(2)
	dupDisco.DiscoKey = carol.DiscoKey
	rep := e.importBob(t, dup, dupDisco)
	if want := map[string]int{core.DropNodeKey: 1, core.DropDiscoKey: 1}; rep.Accepted != 0 || fmt.Sprint(rep.Dropped) != fmt.Sprint(want) {
		t.Fatalf("report %+v, want dropped %v", rep, want)
	}
}

// A link to this server's own key (Deps.ReservedKeys) is refused.
func TestP7_1_SelfLinkRefused(t *testing.T) {
	self := storetest.MachineKey(77)
	e := newLinkEnv(t, func(d *core.Deps) { d.ReservedKeys = [][32]byte{self.Raw32()} })
	o := bobLink()
	o.PeerKey = self
	if _, err := e.svc.AddStaticLink(t.Context(), o); !errors.Is(err, core.ErrInvalidLink) || !strings.Contains(err.Error(), "this server's own key") {
		t.Fatalf("self link: %v", err)
	}
}

// However many feeds one peer holds open, their looks share one export
// read per LinkPollInterval (store reads do not scale with
// connections), and a change still reaches every feed.
func TestP7_1_FeedsShareExport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newLinkEnv(t)
		e.link(t, []string{"tag:x"})
		ctx, cancel := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		defer func() { cancel(); wg.Wait() }()
		sinks := []*feedSink{{}, {}, {}}
		for _, k := range sinks {
			wg.Go(func() { e.svc.ServeLinkFeed(ctx, bobKey, 0, k) })
		}
		synctest.Wait()
		var views atomic.Int32
		e.store.mu.Lock()
		e.store.viewHook = func() { views.Add(1) }
		e.store.mu.Unlock()
		e.clock.Advance(core.LinkPollInterval)
		synctest.Wait()
		if n := views.Load(); n != 1 {
			t.Fatalf("%d store reads for 3 feeds' looks, want 1", n)
		}
		if err := e.svc.SetNodeTags(t.Context(), 2, nil); err != nil {
			t.Fatal(err)
		}
		e.clock.Advance(core.LinkPollInterval)
		synctest.Wait()
		for i, k := range sinks {
			if m := k.all(); len(m) != 4 || m[3].Remove == 0 || len(peerView(t, m)) != 1 {
				t.Errorf("feed %d: %+v", i, m)
			}
		}
	})
}

// Exports keep an endpoint on the server's or relay's own address (a
// node on the server's host, or behind its NAT, is dialed there); only
// imports leave such endpoints out.
func TestP7_1_ExportKeepsOwnAddress(t *testing.T) {
	e := newLinkEnv(t)
	e.svc.SetDERPMap(wire.DERPMap{Regions: map[int]wire.DERPRegion{900: {ID: 900, Code: "a", Nodes: []wire.DERPNode{
		{Name: "a", HostName: "relay.example", IPv4: netip.MustParseAddr("192.0.2.50"), Scheme: "http", Port: 1, PublicKey: storetest.NodeKey(9)}}}}})
	e.link(t, []string{"tag:x"})
	own := netip.MustParseAddrPort("192.0.2.50:41641")
	if _, err := e.svc.Map(t.Context(), storetest.MachineKey(1), wire.MapRequest{NodeKey: storetest.NodeKey(1), DiscoKey: storetest.DiscoKey(1),
		Endpoints: []netip.AddrPort{own}}); err != nil {
		t.Fatal(err)
	}
	_, snap, err := e.svc.ExportTo(t.Context(), bobKey, 0)
	if err != nil || !slices.Equal(snap[0].Endpoints, []netip.AddrPort{own}) {
		t.Fatalf("exported %+v, %v", snap, err)
	}
}

// Plan 7 final review 4 (Opus): add-static, invite and accept refuse a
// link named after a top-level domain.
func TestP7_5_LinkNameNotTLD(t *testing.T) {
	e := newLinkEnv(t)
	o := bobLink()
	o.Name = "com"
	_, err := e.svc.AddStaticLink(t.Context(), o)
	_, _, err2 := e.svc.CreateLinkInvite(t.Context(), inviteOpts("io"))
	_, err3 := e.svc.CheckLinkAccept(t.Context(), "dev", bobKey, "https://bob.example:8080")
	for _, err := range []error{err, err2, err3} {
		if !errors.Is(err, core.ErrInvalidLink) || !strings.Contains(err.Error(), "top-level domain") {
			t.Errorf("a TLD as a link name: %v", err)
		}
	}
}
