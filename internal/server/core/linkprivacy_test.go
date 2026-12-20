package core_test

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

// bobPeer is the node imported over bob named name in machine i's
// netmap, asked for with endpoints eps (fails when there is none).
func (e *linkEnv) bobPeer(t *testing.T, i byte, eps []netip.AddrPort, name string) wire.Node {
	t.Helper()
	nm, err := e.svc.Map(t.Context(), storetest.MachineKey(int(i)), wire.MapRequest{NodeKey: storetest.NodeKey(int(i)), DiscoKey: storetest.DiscoKey(int(i)), Endpoints: eps})
	if err != nil {
		t.Fatal(err)
	}
	j := slices.IndexFunc(nm.Peers, func(p wire.Node) bool { return p.Name == name })
	if j < 0 {
		t.Fatalf("node %d's netmap has no %s: %v", i, name, names(nm.Peers))
	}
	return nm.Peers[j]
}

// bobPeerless sends node 2's endpoints eps before anything is imported.
func (e *linkEnv) bobPeerless(t *testing.T, eps []netip.AddrPort) {
	t.Helper()
	if _, err := e.svc.Map(t.Context(), storetest.MachineKey(2), wire.MapRequest{NodeKey: storetest.NodeKey(2), DiscoKey: storetest.DiscoKey(2), Endpoints: eps}); err != nil {
		t.Fatal(err)
	}
}

// exported is what this server exports to bob, by name.
func (e *linkEnv) exported(t *testing.T) map[string]wire.LinkNode {
	t.Helper()
	_, snap, err := e.svc.ExportTo(t.Context(), bobKey, 0)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]wire.LinkNode{}
	for _, n := range snap {
		out[n.Name] = n
	}
	return out
}

// Plan 7 Phase 5 (§1.3): a link's LAN endpoints are dropped both ways by
// default, kept once the link's switch is on, and gone from netmaps at
// once when it is turned off again; relay-only sends no endpoints and
// keeps the imported ones out of every netmap, so no node can dial the
// other side directly or learn its addresses; off again, both come back.
func TestP7_5_RelayOnlyAndLANEndpoints(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, []string{"tag:x"}, laptopRule)
	public, lan := netip.MustParseAddrPort("198.51.100.2:41641"), netip.MustParseAddrPort("192.168.1.2:41641")
	e.bobPeerless(t, []netip.AddrPort{public, lan})
	n1 := linkNode(1)
	bobLAN := netip.MustParseAddrPort("10.9.9.9:41641")
	n1.Endpoints = append(n1.Endpoints, bobLAN)
	pub1 := n1.Endpoints[:1]
	steps := []struct {
		name             string
		set              func() error
		reimport         bool
		export, netmap   []netip.AddrPort
		relayOnly, lanOn bool
	}{
		{"default", nil, true, []netip.AddrPort{public}, pub1, false, false},
		// No new snapshot: the imports are validated again at once, so
		// the LAN endpoint the peer sent earlier shows up.
		{"LAN on", func() error { return e.svc.SetLinkLANEndpoints(t.Context(), "bob", true) }, false, []netip.AddrPort{public, lan}, n1.Endpoints, false, true},
		{"LAN off", func() error { return e.svc.SetLinkLANEndpoints(t.Context(), "bob", false) }, false, []netip.AddrPort{public}, pub1, false, false},
		{"LAN on again, relay-only", func() error {
			return errors.Join(e.svc.SetLinkLANEndpoints(t.Context(), "bob", true), e.svc.SetLinkRelayOnly(t.Context(), "bob", true))
		}, true, nil, nil, true, true},
		{"relay-only off", func() error { return e.svc.SetLinkRelayOnly(t.Context(), "bob", false) }, false, []netip.AddrPort{public, lan}, n1.Endpoints, false, true},
	}
	for _, st := range steps {
		if st.set != nil {
			if err := st.set(); err != nil {
				t.Fatalf("%s: %v", st.name, err)
			}
		}
		if st.reimport {
			e.importBob(t, n1)
		}
		if l := e.mustLink(t, "bob"); l.RelayOnly != st.relayOnly || l.LANEndpoints != st.lanOn {
			t.Fatalf("%s: stored %+v", st.name, l)
		}
		if got := e.exported(t)["host-2"].Endpoints; !slices.Equal(got, st.export) {
			t.Errorf("%s: exported %v, want %v", st.name, got, st.export)
		}
		p := e.bobPeer(t, 2, []netip.AddrPort{public, lan}, "n1.bob")
		if !slices.Equal(p.Endpoints, st.netmap) || len(p.Addresses) != 1 {
			t.Errorf("%s: n1.bob in node 2's netmap: endpoints %v, want %v (addresses %v)", st.name, p.Endpoints, st.netmap, p.Addresses)
		}
	}
	if !e.logs.Has("link bob: relay-only true") || !e.logs.Has("link bob: LAN endpoints false") {
		t.Fatalf("logs %v", e.logs.Lines())
	}
	for _, err := range []error{e.svc.SetLinkRelayOnly(t.Context(), "nobody", true), e.svc.SetLinkLANEndpoints(t.Context(), "nobody", true)} {
		if !errors.Is(err, core.ErrNotFound) {
			t.Errorf("unknown link: %v", err)
		}
	}
	// The store cannot be read for the new validation: the switch is
	// set, the imports keep what they had, and the caller is told.
	e.store.set("View")
	if err := e.svc.SetLinkLANEndpoints(t.Context(), "bob", false); !errors.Is(err, errFault) || !strings.Contains(err.Error(), "LAN endpoints set") {
		t.Fatalf("revalidation failing: %v", err)
	}
	e.store.set()
	if p := e.bobPeer(t, 2, []netip.AddrPort{public, lan}, "n1.bob"); !slices.Equal(p.Endpoints, pub1) {
		t.Fatalf("after the failed revalidation, n1.bob has %v (the switch is off, so netmaps drop LAN endpoints)", p.Endpoints)
	}
	// Imports over a link the store now holds with another incarnation
	// (re-added) are left for its feed: nothing is validated against it.
	if err := e.store.Update(t.Context(), func(tx core.Tx) error {
		l := e.mustLinkTx(t, tx, "bob")
		l.Incarnation = 77
		return tx.UpdateLink(l)
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetLinkLANEndpoints(t.Context(), "bob", true); err != nil {
		t.Fatal(err)
	}
	// And a link that imports nothing has nothing to validate.
	if _, err := e.svc.AddStaticLink(t.Context(), core.LinkOptions{Name: "carol", PeerKey: storetest.MachineKey(201), URL: "http://c", Prefix: netip.MustParsePrefix("fd77::/48")}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetLinkLANEndpoints(t.Context(), "carol", true); err != nil {
		t.Fatal(err)
	}
}

func (e *linkEnv) mustLinkTx(t *testing.T, tx core.Tx, name string) core.Link {
	t.Helper()
	links, err := tx.Links()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range links {
		if l.Name == name {
			return l
		}
	}
	t.Fatalf("no link %s", name)
	return core.Link{}
}

// Plan 7 Phase 5 (§3.2): an imported node a member sees has a MagicDNS
// record NAME.LINK.<suffix> with its IPv6 address only (AAAA: imports
// carry no IPv4), unique within the link (n1, n1-2) and across links
// (n1.bob, n1.carol); no import takes a local name: a local node whose
// stored name is the import's full name (a store from elsewhere) keeps
// the name, its record and its peer, and the import is dropped; a local
// node named like the link keeps its record beside the import's.
func TestP7_5_ImportedNamesInDNS(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, []string{"tag:x"}, laptopRule)
	carolKey := storetest.MachineKey(201)
	if _, err := e.svc.AddStaticLink(t.Context(), core.LinkOptions{Name: "carol", PeerKey: carolKey, URL: "http://c", Prefix: netip.MustParsePrefix("fd77::/48")}); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(e.svc.SetLinkExports(t.Context(), "carol", []string{"tag:x"}), e.svc.AddLinkRule(t.Context(), "carol", core.LinkRule{Src: []string{"tag:laptop"}, Dst: []string{"link:carol"}})); err != nil {
		t.Fatal(err)
	}
	// Node 3 is renamed "n9.bob" and node 1 "bob" in the store.
	if err := e.store.Update(t.Context(), func(tx core.Tx) error {
		n3, _ := tx.NodeByID(3)
		n1, _ := tx.NodeByID(1)
		n3.Name, n1.Name = "n9.bob", "bob"
		return errors.Join(tx.UpdateNode(n3), tx.UpdateNode(n1))
	}); err != nil {
		t.Fatal(err)
	}
	twin := linkNode(2)
	twin.Name = "n1"
	clash := linkNode(9)
	rep := e.importBob(t, linkNode(1), twin, clash)
	if rep.Accepted != 2 || rep.Dropped[core.DropName] != 1 {
		t.Fatalf("report %v", rep)
	}
	c1 := linkNode(1)
	c1.NodeKey, c1.DiscoKey, c1.Addr = storetest.NodeKey(3001), storetest.DiscoKey(3001), netip.MustParseAddr("fd77::1")
	if _, err := e.svc.ImportLink(t.Context(), core.Link{Name: "carol", PeerKey: carolKey}, []wire.LinkNode{c1}); err != nil {
		t.Fatal(err)
	}
	nm, err := e.svc.Map(t.Context(), storetest.MachineKey(2), wire.MapRequest{NodeKey: storetest.NodeKey(2), DiscoKey: storetest.DiscoKey(2)})
	if err != nil {
		t.Fatal(err)
	}
	if err := nm.Validate(); err != nil {
		t.Fatal(err)
	}
	r := nm.DNS.Records
	for name, want := range map[string]netip.Addr{
		"n1.bob.lochness.internal":   linkNode(1).Addr,
		"n1-2.bob.lochness.internal": twin.Addr,
		"n1.carol.lochness.internal": c1.Addr,
	} {
		if got := r[name]; len(got) != 1 || got[0] != want {
			t.Errorf("record %s = %v, want only %v (AAAA)", name, got, want)
		}
	}
	host := func(id uint64) []netip.Addr {
		var out []netip.Addr
		for _, p := range nm.Peers {
			if p.ID == id {
				for _, a := range p.Addresses {
					out = append(out, a.Addr())
				}
			}
		}
		return out
	}
	if got := r["n9.bob.lochness.internal"]; !slices.Equal(got, host(3)) || len(got) != 2 {
		t.Errorf("n9.bob is %v, want the local node 3's %v", got, host(3))
	}
	if got := r["bob.lochness.internal"]; !slices.Equal(got, host(1)) || len(got) != 2 {
		t.Errorf("bob is %v, want the local node 1's %v", got, host(1))
	}
	for name, addrs := range r {
		if strings.HasSuffix(name, ".bob.lochness.internal") || strings.HasSuffix(name, ".carol.lochness.internal") {
			if name != "n9.bob.lochness.internal" && slices.ContainsFunc(addrs, netip.Addr.Is4) {
				t.Errorf("import %s has an IPv4 record: %v", name, addrs)
			}
		}
	}
}

// Plan 7 Phase 5: the warnings over the store: a policy's literal
// overlapping a link's /48 (pending links included: their /48 is cut
// out too), and each link's own warnings, by name or all; a pending link
// has none; store failures are errors; an invalid doc has no warnings.
func TestP7_5_StoredWarnings(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, []string{"tag:x"}, webRule) // node 3 is tag:web, not exported
	if _, err := e.svc.AddStaticLink(t.Context(), core.LinkOptions{Name: "carol", PeerKey: storetest.MachineKey(201), URL: "http://c", Prefix: netip.MustParsePrefix("fd77::/48")}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetLinkExports(t.Context(), "carol", []string{"tag:x"}); err != nil {
		t.Fatal(err)
	}
	if err := e.store.Update(t.Context(), func(tx core.Tx) error {
		return tx.InsertLink(core.Link{Name: "dave", PeerKey: storetest.MachineKey(202), URL: "http://d", Prefix: netip.MustParsePrefix("fd88::/48"),
			Pending: true, Exports: []string{"tag:x"}})
	}); err != nil {
		t.Fatal(err)
	}
	doc := []byte(`{"rules": [{"src": ["fd88::/16"], "dst": ["*"]}]}`)
	w, err := e.svc.PolicyLinkWarnings(t.Context(), doc)
	if err != nil || len(w) != 1 || !strings.HasPrefix(w[0], "rules[0].src: fd88::/16 overlaps link dave's fd88::/48") {
		t.Fatalf("policy warnings %q %v", w, err)
	}
	if w, err := e.svc.PolicyLinkWarnings(t.Context(), []byte("{")); w != nil || err != nil {
		t.Fatalf("an invalid doc: %q %v", w, err)
	}
	all, err := e.svc.LinkWarnings(t.Context(), "")
	if err != nil || len(all) != 2 || !strings.HasPrefix(all[0], "link bob rule 1: tag:web names node:3") || !strings.HasPrefix(all[1], "link carol exports tag:x but has no rules") {
		t.Fatalf("link warnings %q %v", all, err)
	}
	if w, err := e.svc.LinkWarnings(t.Context(), "carol"); err != nil || !slices.Equal(w, all[1:]) {
		t.Fatalf("carol's warnings %q %v", w, err)
	}
	for _, op := range []string{"Links", "Nodes", "Pool"} {
		e.store.set(op)
		if _, err := e.svc.LinkWarnings(t.Context(), ""); !errors.Is(err, errFault) {
			t.Errorf("LinkWarnings with %s failing: %v", op, err)
		}
		if op == "Nodes" {
			continue
		}
		if _, err := e.svc.PolicyLinkWarnings(t.Context(), doc); !errors.Is(err, errFault) {
			t.Errorf("PolicyLinkWarnings with %s failing: %v", op, err)
		}
	}
	e.store.set()
}

// Plan 7 final review 2: the switches are set by the CLI, another
// process on the same store, so the serving Service must notice them at
// its reload. Relay-only (and LAN endpoints off) push fresh netmaps (the
// reload's fingerprint holds both switches); LAN endpoints on also
// validates what the link imported again, so the LAN endpoint the peer
// sent earlier shows up without a new snapshot.
func TestP7_5_SwitchesFromAnotherProcess(t *testing.T) {
	p := newPollEnv(t)
	p.join(t, 1)
	// Run's first reload is done once a second one is entered (as
	// TestP7_1_LinksFromAnotherProcess).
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
	n1 := linkNode(1)
	bobLAN := netip.MustParseAddrPort("10.9.9.9:41641")
	n1.Endpoints = append(n1.Endpoints, bobLAN)
	if _, err := p.svc.ImportLink(t.Context(), core.Link{Name: "bob", PeerKey: bobKey}, []wire.LinkNode{n1}); err != nil {
		t.Fatal(err)
	}
	eps := func() []netip.AddrPort { return p.svc.Imported("bob")[0].Endpoints }
	if !slices.Equal(eps(), n1.Endpoints[:1]) {
		t.Fatalf("imported %v before LAN endpoints on", eps())
	}
	for _, sw := range []struct {
		name string
		set  func() error
	}{
		{"relay-only on", func() error { return p.cli.SetLinkRelayOnly(t.Context(), "bob", true) }},
		{"relay-only off", func() error { return p.cli.SetLinkRelayOnly(t.Context(), "bob", false) }},
		{"LAN endpoints on", func() error { return p.cli.SetLinkLANEndpoints(t.Context(), "bob", true) }},
	} {
		before := p.notes.allCount()
		if err := sw.set(); err != nil {
			t.Fatal(err)
		}
		eventually(t, sw.name+" to push netmaps", func() bool { p.poll(); return p.notes.allCount() > before })
	}
	if !slices.Equal(eps(), n1.Endpoints) {
		t.Fatalf("imported %v after LAN endpoints on, want the LAN one back", eps())
	}
	// A failed revalidation fails the reload (logged); the imports keep
	// the old setting until Run's next poll reloads again.
	p.store.set("Pool")
	before = p.notes.allCount()
	if err := p.cli.SetLinkLANEndpoints(t.Context(), "bob", false); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the failure logged", func() bool {
		p.poll()
		return p.logs.Has("core: link bob: validating its imports for LAN endpoints false: ")
	})
	if !slices.Equal(eps(), n1.Endpoints) {
		t.Fatalf("imported %v after a failed revalidation", eps())
	}
	// The next reload (nothing else changed) tries again, and pushes.
	p.store.set()
	before = p.notes.allCount()
	eventually(t, "the retry to drop the LAN endpoint and push", func() bool {
		p.poll()
		return slices.Equal(eps(), n1.Endpoints[:1]) && p.notes.allCount() > before
	})
}

// Plan 7 final review 3: validating the imports again keeps each node's
// liveness. A link whose feed ended long ago shows its nodes offline,
// and a switch does not bring them back; one whose feed ended within
// the offline grace still goes offline when the grace is up (the
// scheduled transition survives the new imports). Netmaps are pushed
// once per switch (review nit 7).
func TestP7_5_RevalidateKeepsLiveness(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, []string{"tag:x"}, laptopRule)
	lk := e.mustLink(t, "bob")
	online := func() bool { return e.svc.Imported("bob")[0].Online }
	e.importBob(t, linkNode(1))
	e.clock.Advance(core.LinkOfflineGrace)
	e.svc.LinkFeedEnded(lk)
	if online() {
		t.Fatal("online after a feed that ended a grace after its last contact")
	}
	all := e.notes.allCount()
	if err := e.svc.SetLinkLANEndpoints(t.Context(), "bob", true); err != nil {
		t.Fatal(err)
	}
	if online() {
		t.Fatal("a switch brought an offline import back online")
	}
	if n := e.notes.allCount() - all; n != 1 {
		t.Fatalf("%d pushes for one switch, want 1", n)
	}

	e.importBob(t, linkNode(1))
	e.svc.LinkFeedEnded(lk)
	if err := e.svc.SetLinkLANEndpoints(t.Context(), "bob", false); err != nil {
		t.Fatal(err)
	}
	if !online() {
		t.Fatal("offline within the grace")
	}
	eventually(t, "offline after the grace", func() bool { e.clock.Advance(time.Second); return !online() })
	// A new feed's snapshot within the grace keeps the nodes online.
	e.importBob(t, linkNode(1))
	e.svc.LinkFeedEnded(lk)
	e.importBob(t, linkNode(1))
	e.clock.Advance(core.LinkOfflineGrace + time.Second)
	time.Sleep(10 * time.Millisecond)
	if !online() {
		t.Fatal("a fresh snapshot's nodes went offline at the old feed's grace")
	}
}

// Plan 7 final review nit: an imported node whose full name is over 253
// bytes with the MagicDNS suffix gets no record, and the import report
// (logged when a feed connects) says so.
func TestP7_5_ImportedNameTooLong(t *testing.T) {
	suffix := strings.Repeat("x", 60) + "." + strings.Repeat("y", 60) + "." + strings.Repeat("z", 28)
	e := newLinkEnv(t, func(d *core.Deps) { d.DNSSuffix = suffix })
	name := strings.Repeat("l", 63)
	o := bobLink()
	o.Name = name
	if _, err := e.svc.AddStaticLink(t.Context(), o); err != nil {
		t.Fatal(err)
	}
	long := linkNode(2)
	long.Name = strings.Repeat("n", 63)
	rep, err := e.svc.ImportLink(t.Context(), core.Link{Name: name, PeerKey: bobKey}, []wire.LinkNode{linkNode(1), long})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Accepted != 2 || rep.NoDNSName != 1 || !strings.Contains(rep.String(), "1 without a DNS name (over 253 bytes") {
		t.Fatalf("report %+v (%s)", rep, rep)
	}
}
