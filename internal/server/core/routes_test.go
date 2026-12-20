package core_test

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

func pfxs(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// advertise is machine i's map call (node key i) offering routes.
func (e *env) advertise(t *testing.T, i byte, routes ...string) wire.MapResponse {
	t.Helper()
	resp, err := e.svc.Map(t.Context(), storetest.MachineKey(int(i)), wire.MapRequest{NodeKey: storetest.NodeKey(int(i)),
		DiscoKey: storetest.DiscoKey(int(i)), AdvertiseRoutes: pfxs(routes...)})
	if err != nil {
		t.Fatalf("map of %d advertising %v: %v", i, routes, err)
	}
	if err := resp.Validate(); err != nil {
		t.Fatalf("netmap of %d fails wire validation: %v", i, err)
	}
	return resp
}

// mapKeep is machine i's netmap from a map call that re-sends the routes
// it advertises (every map call carries the whole value; mapOf sends
// none).
func (e *env) mapKeep(t *testing.T, i byte) wire.MapResponse {
	t.Helper()
	for _, n := range e.nodes(t) {
		if n.NodeKey == storetest.NodeKey(int(i)) {
			return e.advertise(t, i, prefixStrings(n.AdvertisedRoutes)...)
		}
	}
	t.Fatalf("no node %d", i)
	return wire.MapResponse{}
}

func peer(nm wire.MapResponse, id uint64) (wire.Node, bool) {
	for _, p := range nm.Peers {
		if p.ID == id {
			return p, true
		}
	}
	return wire.Node{}, false
}

// routesAt is peer id's non-own AllowedIPs in viewer's netmap, checked
// against its PrimaryRoutes.
func (e *env) routesAt(t *testing.T, viewer byte, id uint64) []string {
	t.Helper()
	p, ok := peer(e.mapKeep(t, viewer), id)
	if !ok {
		t.Fatalf("node %d does not see node %d", viewer, id)
	}
	extra := p.AllowedIPs[len(p.Addresses):]
	if !slices.Equal(p.AllowedIPs[:len(p.Addresses)], p.Addresses) || !slices.Equal(extra, p.PrimaryRoutes) {
		t.Fatalf("node %d's allowed IPs %v: want its addresses %v then its primary routes %v", id, p.AllowedIPs, p.Addresses, p.PrimaryRoutes)
	}
	return prefixStrings(extra)
}

func (e *env) routeList(t *testing.T) []core.NodeRoutes {
	t.Helper()
	rs, err := e.svc.ListRoutes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

// DW-6.4 (server) and DW-6.2 (overlay): a refused prefix reaching the
// server is listed as refused with its reason and is never approvable,
// while the node's Map succeeds and the route a peer gets is only the
// approved, allowed one.
func TestP3_DW_6_4_RefusedListedNotApprovable(t *testing.T) {
	e := newEnvDeps(t, func(d *core.Deps) { d.DNSAddr = netip.MustParseAddr("10.99.0.53") })
	e.joinAll(t, 2)
	// 0.0.0.0/0 without ::/0 is no exit offer (plan 3 phase 7: the pair
	// together is one, TestP3_DW_7_5_ExitOfferApprovable).
	routes := []string{"10.0.1.0/24", "100.64.0.0/10", "100.100.0.0/16", "0.0.0.0/0", "10.0.2.5/24", "10.99.0.0/24", "::ffff:10.0.0.0/104", "0.0.0.0/1"}
	nm := e.advertise(t, 1, routes...) // the Map is served
	if len(nm.Self.PrimaryRoutes) != 0 {
		t.Fatalf("before any approval: self routes %v", nm.Self.PrimaryRoutes)
	}
	if got := e.routesAt(t, 2, 1); len(got) != 0 {
		t.Fatalf("before approval node 2 routes %v to node 1", got)
	}
	if !e.logs.Has("node 1 advertises routes the server ignores: route 0.0.0.0/0") {
		t.Fatalf("logs %v", e.logs.Lines())
	}
	refused := map[string]string{
		"100.64.0.0/10":       "overlaps the overlay range 100.64.0.0/10",
		"100.100.0.0/16":      "overlaps the overlay range",
		"0.0.0.0/0":           "--advertise-exit-node",
		"10.0.2.5/24":         "not a network address",
		"10.99.0.0/24":        "holds the MagicDNS address 10.99.0.53",
		"::ffff:10.0.0.0/104": "IPv4-mapped",
		"0.0.0.0/1":           "overlaps",
	}
	list := e.routeList(t)
	if len(list) != 1 || list[0].ID != 1 || list[0].Name != "host-1" || len(list[0].Routes) != len(routes) {
		t.Fatalf("routes list %+v", list)
	}
	for _, st := range list[0].Routes {
		want, bad := refused[st.Prefix.String()]
		if !st.Advertised || st.Approved || st.Primary || bad != (st.Refused != "") || !strings.Contains(st.Refused, want) {
			t.Errorf("%s: %+v, want refused %v (%q)", st.Prefix, st, bad, want)
		}
		if bad {
			err := e.svc.ApproveRoutes(t.Context(), 1, []netip.Prefix{st.Prefix})
			if !errors.Is(err, core.ErrInvalidRoute) || !strings.Contains(err.Error(), want) {
				t.Errorf("approving refused %s: %v", st.Prefix, err)
			}
		}
	}
	if err := e.svc.ApproveRoutes(t.Context(), 1, pfxs("10.0.1.0/24")); err != nil {
		t.Fatal(err)
	}
	if got := e.routesAt(t, 2, 1); !slices.Equal(got, []string{"10.0.1.0/24"}) {
		t.Fatalf("after approval node 2 routes %v to node 1", got)
	}
	if got := e.advertise(t, 1, routes...).Self.PrimaryRoutes; !slices.Equal(prefixStrings(got), []string{"10.0.1.0/24"}) {
		t.Fatalf("node 1's own primary routes %v", got)
	}
	// Approving an approved route changes nothing; one the node does not
	// advertise is refused.
	if err := e.svc.ApproveRoutes(t.Context(), 1, pfxs("10.0.1.0/24", "10.0.1.0/24")); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ApproveRoutes(t.Context(), 1, pfxs("10.9.0.0/16")); !errors.Is(err, core.ErrInvalidRoute) || !strings.Contains(err.Error(), "does not advertise 10.9.0.0/16") {
		t.Fatalf("approving an unadvertised route: %v", err)
	}
	if !e.logs.Has("node 1: approve [10.0.1.0/24]; approved now [10.0.1.0/24]") {
		t.Fatalf("logs %v", e.logs.Lines())
	}
}

// DW-6.2 (server): revoking an approval takes the route out of every
// peer's netmap at the push it triggers; a route the node stops
// advertising is not served though it stays approved (listed as such)
// and is served again once advertised.
func TestP3_DW_6_2_RevokeAndWithdraw(t *testing.T) {
	notes := &recNotifier{}
	e := newEnvDeps(t, func(d *core.Deps) { d.Notifier = notes })
	e.joinAll(t, 2)
	e.advertise(t, 1, "10.0.1.0/24", "192.168.0.0/16")
	if got := notes.count(1); got == 0 {
		t.Fatal("a new advertisement was not notified")
	}
	before := notes.allCount()
	if err := e.svc.ApproveRoutes(t.Context(), 1, pfxs("192.168.0.0/16", "10.0.1.0/24")); err != nil {
		t.Fatal(err)
	}
	if notes.allCount() != before+1 {
		t.Fatal("an approval pushed no netmaps")
	}
	if got := e.routesAt(t, 2, 1); !slices.Equal(got, []string{"10.0.1.0/24", "192.168.0.0/16"}) {
		t.Fatalf("approved: %v", got)
	}
	if err := e.svc.RevokeRoutes(t.Context(), 1, pfxs("10.0.1.0/24")); err != nil {
		t.Fatal(err)
	}
	if notes.allCount() != before+2 {
		t.Fatal("a revocation pushed no netmaps")
	}
	if got := e.routesAt(t, 2, 1); !slices.Equal(got, []string{"192.168.0.0/16"}) {
		t.Fatalf("after revoking 10.0.1.0/24: %v", got)
	}
	if err := e.svc.RevokeRoutes(t.Context(), 1, pfxs("10.0.1.0/24")); !errors.Is(err, core.ErrInvalidRoute) || !strings.Contains(err.Error(), "is not approved") {
		t.Fatalf("revoking it again: %v", err)
	}
	// Withdrawn: still approved, no longer served.
	e.advertise(t, 1, "10.0.1.0/24")
	if got := e.routesAt(t, 2, 1); len(got) != 0 {
		t.Fatalf("withdrawn route still served: %v", got)
	}
	list := e.routeList(t)
	want := []core.RouteState{
		{Prefix: netip.MustParsePrefix("10.0.1.0/24"), Advertised: true},
		{Prefix: netip.MustParsePrefix("192.168.0.0/16"), Approved: true},
	}
	if len(list) != 1 || !slices.Equal(list[0].Routes, want) {
		t.Fatalf("routes list %+v, want %+v", list, want)
	}
	e.advertise(t, 1, "192.168.0.0/16")
	if got := e.routesAt(t, 2, 1); !slices.Equal(got, []string{"192.168.0.0/16"}) {
		t.Fatalf("advertised again: %v", got)
	}
}

// Two routers offering the same prefix: the lowest unexpired ID serves
// it, the same at every peer; nested prefixes from different routers all
// stay. When the primary expires, the other takes over.
func TestP3_OverlappingRoutersDeterministicPick(t *testing.T) {
	e := newEnv(t, "")
	e.joinAll(t, 3)
	e.advertise(t, 2, "10.0.1.0/24", "10.0.0.0/16")
	e.advertise(t, 1, "10.0.1.0/24")
	if err := e.svc.ApproveRoutes(t.Context(), 2, pfxs("10.0.1.0/24", "10.0.0.0/16")); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ApproveRoutes(t.Context(), 1, pfxs("10.0.1.0/24")); err != nil {
		t.Fatal(err)
	}
	if a, b := e.routesAt(t, 3, 1), e.routesAt(t, 3, 2); !slices.Equal(a, []string{"10.0.1.0/24"}) || !slices.Equal(b, []string{"10.0.0.0/16"}) {
		t.Fatalf("node 3: node 1 %v, node 2 %v", a, b)
	}
	// Node 1 sees node 2 with only the nested /16, node 2 sees node 1
	// with the /24.
	if b := e.routesAt(t, 1, 2); !slices.Equal(b, []string{"10.0.0.0/16"}) {
		t.Fatalf("node 1 sees node 2 with %v", b)
	}
	list := e.routeList(t)
	if !list[0].Routes[0].Primary || list[1].Routes[1].Primary || !list[1].Routes[0].Primary {
		t.Fatalf("routes list %+v", list)
	}
	if err := e.svc.ExpireNode(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	if b := e.routesAt(t, 3, 2); !slices.Equal(b, []string{"10.0.0.0/16", "10.0.1.0/24"}) {
		t.Fatalf("after node 1 expired, node 3 sees node 2 with %v", b)
	}
}

// DW-6.1 (compile side): with a policy allowing node 2 only the routed
// 10.0.1.0/24 on port 80, the router's filter has that destination and
// nothing for its own addresses, and node 2 sees the router (it would
// not otherwise: no rule names the router's addresses).
func TestP3_DW_6_1_PolicyOnARoutedDestination(t *testing.T) {
	e := newEnv(t, "")
	e.joinAll(t, 3)
	e.advertise(t, 1, "10.0.1.0/24")
	if err := e.svc.ApproveRoutes(t.Context(), 1, pfxs("10.0.1.0/24")); err != nil {
		t.Fatal(err)
	}
	// No policy: the allow-all rule covers the router's routes too.
	if f := e.mapKeep(t, 1).PacketFilter; len(f) != 1 || len(f[0].Dsts) != 3 || f[0].Dsts[2].Net != netip.MustParsePrefix("10.0.1.0/24") {
		t.Fatalf("no policy: router filter %+v", f)
	}
	e.setPolicy(t, `{"rules": [{"src": ["node:2"], "dst": ["10.0.1.0/24"], "ports": ["80"]}]}`)
	r := e.mapKeep(t, 1)
	if len(r.PacketFilter) != 1 {
		t.Fatalf("router filter %+v", r.PacketFilter)
	}
	f := r.PacketFilter[0]
	if !slices.Equal(f.Dsts, []wire.NetPortRange{{Net: netip.MustParsePrefix("10.0.1.0/24"), Ports: wire.PortRange{First: 80, Last: 80}}}) {
		t.Fatalf("router rule dsts %+v", f.Dsts)
	}
	if !slices.Equal(peerIDs(r), []uint64{2}) || !slices.Equal(peerIDs(e.mapOf(t, 2)), []uint64{1}) {
		t.Fatalf("visibility: router sees %v, node 2 sees %v", peerIDs(r), peerIDs(e.mapOf(t, 2)))
	}
	if got := e.routesAt(t, 2, 1); !slices.Equal(got, []string{"10.0.1.0/24"}) {
		t.Fatalf("node 2 routes %v to the router", got)
	}
	// A node destination covers the router's own addresses only.
	e.setPolicy(t, `{"rules": [{"src": ["node:2"], "dst": ["node:1"]}]}`)
	if f := e.mapKeep(t, 1).PacketFilter; len(f) != 1 || len(f[0].Dsts) != 2 || slices.ContainsFunc(f[0].Dsts, func(d wire.NetPortRange) bool { return d.Net.Addr().Is4() && d.Net.Bits() == 24 }) {
		t.Fatalf("node:1 destination %+v", f)
	}
}

// A route approval or revocation made by another process (lochness-server
// routes approve --state) reaches the running server's streams through
// its generation poll.
func TestP3_OtherProcessRouteApproval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPollEnv(t)
		p.join(t, 1)
		p.advertise(t, 1, "10.0.1.0/24")
		synctest.Wait()
		p.poll()
		synctest.Wait()
		before := p.notes.allCount()
		if err := p.cli.ApproveRoutes(t.Context(), 1, pfxs("10.0.1.0/24")); err != nil {
			t.Fatal(err)
		}
		p.poll()
		synctest.Wait()
		if p.notes.allCount() != before+1 {
			t.Fatalf("approval elsewhere: %d pushes (logs %v)", p.notes.allCount()-before, p.logs.Lines())
		}
		if err := p.cli.RevokeRoutes(t.Context(), 1, pfxs("10.0.1.0/24")); err != nil {
			t.Fatal(err)
		}
		p.poll()
		synctest.Wait()
		if p.notes.allCount() != before+2 {
			t.Fatalf("revocation elsewhere: %d pushes", p.notes.allCount()-before)
		}
	})
}

func TestRouteErrors(t *testing.T) {
	e := newEnv(t, "")
	e.joinAll(t, 1)
	e.advertise(t, 1, "10.0.1.0/24")
	if err := e.svc.ApproveRoutes(t.Context(), 1, nil); !errors.Is(err, core.ErrInvalidRoute) || !strings.Contains(err.Error(), "no routes given") {
		t.Fatalf("no routes: %v", err)
	}
	if err := e.svc.ApproveRoutes(t.Context(), 9, pfxs("10.0.1.0/24")); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("unknown node: %v", err)
	}
	for _, op := range []string{"Pool", "Nodes"} {
		e.store.set(op)
		if _, err := e.svc.ListRoutes(t.Context()); !errors.Is(err, errFault) {
			t.Errorf("ListRoutes with %s failing: %v", op, err)
		}
		e.store.set()
	}
	e.store.set("Pool")
	if err := e.svc.ApproveRoutes(t.Context(), 1, pfxs("10.0.1.0/24")); !errors.Is(err, errFault) {
		t.Errorf("approve with Pool failing: %v", err)
	}
	if _, err := e.svc.SetPolicy(t.Context(), []byte(`{}`)); !errors.Is(err, errFault) {
		t.Errorf("SetPolicy with Pool failing: %v", err)
	}
	e.store.set()
	// The approval's filter budget check reads the nodes and the policy.
	for _, op := range []string{"Nodes", "Policy"} {
		e.store.set(op)
		if err := e.svc.ApproveRoutes(t.Context(), 1, pfxs("10.0.1.0/24")); !errors.Is(err, errFault) {
			t.Errorf("approve with %s failing: %v", op, err)
		}
		e.store.set()
	}
	if list := e.routeList(t); list[0].Routes[0].Approved {
		t.Fatalf("a failed approval was stored: %+v", list)
	}
	// Nodes without routes are not listed.
	e.advertise(t, 1)
	if list := e.routeList(t); len(list) != 0 {
		t.Fatalf("routes list %+v", list)
	}
}

// An expired router serves nothing; an IPv6 route works like an IPv4 one.
func TestRoutesOfExpiredNodeAndIPv6(t *testing.T) {
	e := newEnvDeps(t, func(d *core.Deps) { d.KeyExpiry = time.Hour })
	e.joinAll(t, 2)
	e.advertise(t, 1, "fd12:3456::/64")
	if err := e.svc.ApproveRoutes(t.Context(), 1, pfxs("fd12:3456::/64")); err != nil {
		t.Fatal(err)
	}
	if got := e.routesAt(t, 2, 1); !slices.Equal(got, []string{"fd12:3456::/64"}) {
		t.Fatalf("v6 route: %v", got)
	}
	if err := e.svc.ExpireNode(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	if list := e.routeList(t); list[0].Routes[0].Primary || !list[0].Expired || !list[0].Routes[0].Approved {
		t.Fatalf("expired router: %+v", list)
	}
}

// A same-key Register (every connect sends one) and a rotation keep the
// node's advertised and approved routes: routes belong to the node row.
func TestRoutesSurviveRegisterAndRotation(t *testing.T) {
	e := newEnv(t, "")
	key := e.authKey(t, core.PreAuthKeyOptions{Reusable: true})
	mustAuthorized(t, e.register(t, 1, 1, key))
	mustAuthorized(t, e.register(t, 2, 2, key))
	e.advertise(t, 1, "10.0.1.0/24")
	if err := e.svc.ApproveRoutes(t.Context(), 1, pfxs("10.0.1.0/24")); err != nil {
		t.Fatal(err)
	}
	mustAuthorized(t, e.register(t, 1, 1, "")) // reconnect
	if got := e.routesAt(t, 2, 1); !slices.Equal(got, []string{"10.0.1.0/24"}) {
		t.Fatalf("after a same-key register: %v", got)
	}
	mustAuthorized(t, e.register(t, 1, 9, key)) // rotation to node key 9
	n := e.nodes(t)[0]
	if !slices.Equal(prefixStrings(n.ApprovedRoutes), []string{"10.0.1.0/24"}) || !slices.Equal(prefixStrings(n.AdvertisedRoutes), []string{"10.0.1.0/24"}) {
		t.Fatalf("after a rotation: %+v", n)
	}
}

// budgetPolicy is rules rules, each "*" to "*" on 64 ports.
func budgetPolicy(rules int) string {
	ps := make([]string, 64)
	for i := range ps {
		ps[i] = fmt.Sprintf("%q", fmt.Sprint(i+1))
	}
	r := `{"src": ["*"], "dst": ["*"], "ports": [` + strings.Join(ps, ",") + `]}`
	return `{"rules": [` + strings.Join(slices.Repeat([]string{r}, rules), ",") + `]}`
}

// The netmap-wide filter budget in the core: SetPolicy refuses a policy
// that would push a node's filter over wire.MaxNetmapFilterDsts (2
// addresses * 64 ports * 129 rules) and stores nothing; a route
// approval that would push its router over is refused too. A
// revocation never is: when it makes an overlapping router primary for
// more than fits, that router's netmap leaves out the rules that no
// longer fit (denied, never allowed), stays valid, and the server logs
// why.
func TestP3_FilterBudgetInTheCore(t *testing.T) {
	e := newEnv(t, "")
	e.joinAll(t, 3)
	_, err := e.svc.SetPolicy(t.Context(), []byte(budgetPolicy(129)))
	if !errors.Is(err, core.ErrInvalidPolicy) ||
		err.Error() != "invalid policy: at node 1 it would have 1 policy rules left out of its packet filter: 1 over the budget of 16384 destinations (matched addresses and routes times each rule's ports); use fewer port entries, narrower destinations or fewer rules from large source groups" {
		t.Fatalf("SetPolicy over the budget: %v", err)
	}
	if _, err := e.svc.Policy(t.Context()); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("a refused policy was stored: %v", err)
	}
	e.setPolicy(t, budgetPolicy(80)) // 2 * 64 * 80 = 10240 destinations per node; 3 addresses or routes fit, 4 do not
	routes := pfxs("10.0.1.0/24", "10.0.2.0/24")
	e.advertise(t, 1, "10.0.1.0/24", "10.0.2.0/24")
	e.advertise(t, 2, "10.0.1.0/24", "10.0.2.0/24")
	err = e.svc.ApproveRoutes(t.Context(), 2, routes)
	if !errors.Is(err, core.ErrInvalidRoute) || !strings.Contains(err.Error(), "under the policy in force node 2 would have 16 policy rules left out of its packet filter: 16 over the budget of 16384 destinations") {
		t.Fatalf("an over-budget approval: %v", err)
	}
	for _, step := range []struct {
		id    uint64
		route string
	}{{1, "10.0.1.0/24"}, {2, "10.0.2.0/24"}, {2, "10.0.1.0/24"}} { // router 1 primary for 10.0.1.0/24 (lowest ID)
		if err := e.svc.ApproveRoutes(t.Context(), step.id, pfxs(step.route)); err != nil {
			t.Fatalf("approve %s at %d: %v", step.route, step.id, err)
		}
	}
	if err := e.svc.RevokeRoutes(t.Context(), 1, pfxs("10.0.1.0/24")); err != nil {
		t.Fatalf("a revocation was refused: %v", err)
	}
	f := e.mapKeep(t, 2).PacketFilter // mapKeep checks the wire limits
	n := 0
	for _, r := range f {
		n += len(r.Dsts)
	}
	if len(f) != 64 || n != wire.MaxNetmapFilterDsts {
		t.Fatalf("router 2's filter: %d rules, %d destinations", len(f), n)
	}
	if !e.logs.Has("core: node 2: 16 policy rules left out of its packet filter: 16 over the budget of 16384 destinations (matched addresses and routes times each rule's ports), so what they allow is denied (failure 1)") {
		t.Fatalf("logs %v", e.logs.Lines())
	}
	if f := e.mapKeep(t, 1).PacketFilter; len(f) != 80 {
		t.Fatalf("router 1 (no route left): %d rules", len(f))
	}
}

// srcBudgetRule is a rule from n distinct literal /32 sources (from
// 10.<base>.x.y) plus extra selectors to dst.
func srcBudgetRule(base, n int, dst string, extra ...string) string {
	src := make([]string, 0, n+len(extra))
	for i := range n {
		src = append(src, fmt.Sprintf(`"10.%d.%d.%d/32"`, base, i/256, i%256))
	}
	for _, x := range extra {
		src = append(src, `"`+x+`"`)
	}
	return `{"src": [` + strings.Join(src, ",") + `], "dst": ["` + dst + `"]}`
}

func rulesDoc(rules ...string) string { return `{"rules": [` + strings.Join(rules, ",") + `]}` }

// Ruling on plan 3 row 103 in the core: SetPolicy refuses a policy that
// would push a node's filter over wire.MaxNetmapFilterSrcs and stores
// nothing; a route approval that would (a prefix destination then
// compiles at the router) is refused; a node joining is never refused:
// the netmap leaves out the rules that no longer fit (denied), stays
// valid, and the server logs why.
func TestP3P6F_4_SourceBudgetInTheCore(t *testing.T) {
	e := newEnv(t, "")
	e.joinAll(t, 3)
	over := slices.Repeat([]string{srcBudgetRule(0, 256, "*")}, 65) // 65 * 256 = 16640 sources at every node
	_, err := e.svc.SetPolicy(t.Context(), []byte(rulesDoc(over...)))
	if !errors.Is(err, core.ErrInvalidPolicy) || err.Error() != "invalid policy: at node 1 it would have 1 policy rules left out of its packet filter: "+
		"1 over the budget of 16384 source prefixes (each rule's source addresses, repeated per rule); use fewer port entries, narrower destinations or fewer rules from large source groups" {
		t.Fatalf("SetPolicy over the source budget: %v", err)
	}
	if _, err := e.svc.Policy(t.Context()); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("a refused policy was stored: %v", err)
	}

	// 64 rules from 255 literals and node 4 (not joined yet) to node 1:
	// 16320 sources fit; node 4's 2 addresses per rule push it to 16448.
	e.setPolicy(t, rulesDoc(slices.Repeat([]string{srcBudgetRule(0, 255, "node:1", "node:4")}, 64)...))
	if f := e.mapOf(t, 1).PacketFilter; len(f) != 64 {
		t.Fatalf("node 1 before the join: %d rules", len(f))
	}
	key := e.authKey(t, core.PreAuthKeyOptions{})
	mustAuthorized(t, e.register(t, 4, 4, key)) // never refused
	f := e.mapOf(t, 1).PacketFilter             // mapOf checks the wire limits
	n := 0
	for _, r := range f {
		n += len(r.SrcPrefixes)
	}
	if len(f) != 63 || n != 63*257 {
		t.Fatalf("node 1 after the join: %d rules, %d sources", len(f), n)
	}
	if !e.logs.Has("core: node 1: 1 policy rules left out of its packet filter: 1 over the budget of 16384 source prefixes (each rule's source addresses, repeated per rule), so what they allow is denied") {
		t.Fatalf("logs %v", e.logs.Lines())
	}

	// 64 rules of 256 sources to a route fill router 2's budget once the
	// route is approved; with one more rule from "*" to every node the
	// approval is refused, and router 2 keeps its netmap.
	e.setPolicy(t, rulesDoc(append(slices.Repeat([]string{srcBudgetRule(1, 256, "10.0.1.0/24")}, 64), `{"src": ["*"], "dst": ["*"]}`)...))
	e.advertise(t, 2, "10.0.1.0/24")
	err = e.svc.ApproveRoutes(t.Context(), 2, pfxs("10.0.1.0/24"))
	if !errors.Is(err, core.ErrInvalidRoute) || !strings.Contains(err.Error(),
		"under the policy in force node 2 would have 1 policy rules left out of its packet filter: 1 over the budget of 16384 source prefixes") {
		t.Fatalf("an approval over the source budget: %v", err)
	}
	if f := e.mapKeep(t, 2).PacketFilter; len(f) != 1 {
		t.Fatalf("router 2 after the refused approval: %d rules", len(f))
	}
}

// DW-7.5 (server): 0.0.0.0/0 and ::/0 advertised together are the exit
// offer, listed unrefused and approvable (either one approves both);
// each node offering it serves it (no primary pick between exit nodes),
// in its AllowedIPs and PrimaryRoutes at peers; one alone stays refused
// and unapprovable; revoking either revokes both; an exit offer
// withdrawn to one default route is served no more.
func TestP3_DW_7_5_ExitOfferApprovable(t *testing.T) {
	e := newEnv(t, "")
	e.joinAll(t, 3)
	e.advertise(t, 1, "0.0.0.0/0", "::/0", "10.0.1.0/24")
	e.advertise(t, 2, "0.0.0.0/0", "::/0")
	for _, st := range e.routeList(t)[0].Routes {
		if st.Refused != "" {
			t.Fatalf("node 1's offer: %+v refused", st)
		}
	}
	if err := e.svc.ApproveRoutes(t.Context(), 1, pfxs("0.0.0.0/0")); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ApproveRoutes(t.Context(), 2, pfxs("::/0", "0.0.0.0/0")); err != nil {
		t.Fatal(err)
	}
	for id := uint64(1); id <= 2; id++ {
		if got := e.routesAt(t, 3, id); !slices.Equal(got, []string{"0.0.0.0/0", "::/0"}) {
			t.Fatalf("node 3 sees exit node %d with %v", id, got)
		}
	}
	if !e.logs.Has("node 1: approve [0.0.0.0/0]; approved now [0.0.0.0/0 ::/0]") {
		t.Fatalf("logs %v", e.logs.Lines())
	}
	// Withdrawn to one default route: no offer, nothing served, and the
	// lone route is listed as refused.
	e.advertise(t, 2, "0.0.0.0/0")
	if got := e.routesAt(t, 3, 2); len(got) != 0 {
		t.Fatalf("a lone default route served: %v", got)
	}
	for _, st := range e.routeList(t)[1].Routes {
		if st.Prefix.String() == "0.0.0.0/0" && !strings.Contains(st.Refused, "alone") {
			t.Fatalf("lone default route listed %+v", st)
		}
	}
	if err := e.svc.ApproveRoutes(t.Context(), 2, pfxs("0.0.0.0/0")); !errors.Is(err, core.ErrInvalidRoute) || !strings.Contains(err.Error(), "--advertise-exit-node") {
		t.Fatalf("approving a lone default route: %v", err)
	}
	if err := e.svc.RevokeRoutes(t.Context(), 1, pfxs("::/0")); err != nil {
		t.Fatal(err)
	}
	if got := e.routesAt(t, 3, 1); len(got) != 0 {
		t.Fatalf("after revoking the exit offer node 3 sees node 1 with %v", got)
	}
	if !e.logs.Has("node 1: revoke [::/0]; approved now []") {
		t.Fatalf("logs %v", e.logs.Lines())
	}
}

// DW-7.8 (server): an approved exit offer makes the node an exit node to
// the policy: an "internet" grant from node 1 compiles at node 2 (its
// pool and DNS address left out, a public address in) with the DNS
// rule, node 1 and node 2 see each other, node 3 sees neither; the
// default routes are no literal-prefix route at node 2.
func TestP3_DW_7_8_InternetAtApprovedExitNode(t *testing.T) {
	e := newEnvDeps(t, func(d *core.Deps) { d.DNSAddr = netip.MustParseAddr("100.127.255.254") })
	e.joinAll(t, 3)
	e.setPolicy(t, `{"rules": [{"src": ["node:1"], "dst": ["internet"]}, {"src": ["node:3"], "dst": ["192.168.1.0/24"]}]}`)
	if f := e.advertise(t, 2, "0.0.0.0/0", "::/0").PacketFilter; len(f) != 0 {
		t.Fatalf("before approval node 2's filter %+v", f)
	}
	if err := e.svc.ApproveRoutes(t.Context(), 2, pfxs("0.0.0.0/0", "::/0")); err != nil {
		t.Fatal(err)
	}
	nm := e.advertise(t, 2, "0.0.0.0/0", "::/0")
	if len(nm.PacketFilter) != 2 || peerIDs(nm)[0] != 1 || len(nm.Peers) != 1 {
		t.Fatalf("node 2: filter %+v, peers %v", nm.PacketFilter, peerIDs(nm))
	}
	in := func(a string) bool {
		return slices.ContainsFunc(nm.PacketFilter[0].Dsts, func(d wire.NetPortRange) bool { return d.Net.Contains(netip.MustParseAddr(a)) })
	}
	if !in("8.8.8.8") || in("100.64.0.1") || in("100.127.255.254") || in("192.168.1.1") || nm.PacketFilter[1].Dsts[0].Ports.First != 53 {
		t.Fatalf("node 2's internet rule %+v", nm.PacketFilter)
	}
	if ids := peerIDs(e.mapOf(t, 1)); !slices.Equal(ids, []uint64{2}) {
		t.Fatalf("node 1 sees %v", ids)
	}
	if ids := peerIDs(e.mapOf(t, 3)); len(ids) != 0 {
		t.Fatalf("node 3 sees %v", ids)
	}
}

// Review major 6: revoking (or approving) both default routes in one
// call changes the exit offer once, never failing on the second half.
func TestP3F_6_RevokeExitPairTogether(t *testing.T) {
	e := newEnv(t, "")
	e.joinAll(t, 2)
	e.advertise(t, 1, "0.0.0.0/0", "::/0")
	if err := e.svc.ApproveRoutes(t.Context(), 1, pfxs("0.0.0.0/0", "::/0")); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RevokeRoutes(t.Context(), 1, pfxs("::/0", "0.0.0.0/0")); err != nil {
		t.Fatalf("revoking the pair together: %v", err)
	}
	if got := e.routesAt(t, 2, 1); len(got) != 0 {
		t.Fatalf("still served: %v", got)
	}
	if err := e.svc.RevokeRoutes(t.Context(), 1, pfxs("0.0.0.0/0", "::/0")); !errors.Is(err, core.ErrInvalidRoute) {
		t.Fatalf("revoking a pair not approved: %v", err)
	}
}

// TestBL_88_WithdrawnRoutesServedAgainWithoutApproval: a node that
// withdraws routes and its exit offer (task 88: their forwarding failed)
// keeps their approval, so advertising them again (after lochness up)
// serves them with no admin step; a withdrawal of the IPv6 half alone
// keeps the IPv4 route served.
func TestBL_88_WithdrawnRoutesServedAgainWithoutApproval(t *testing.T) {
	e := newEnv(t, "")
	e.joinAll(t, 2)
	all := []string{"0.0.0.0/0", "10.0.1.0/24", "::/0", "fd12::/64"}
	e.advertise(t, 1, all...)
	if err := e.svc.ApproveRoutes(t.Context(), 1, pfxs(all...)); err != nil {
		t.Fatal(err)
	}
	if got := e.routesAt(t, 2, 1); !slices.Equal(got, all) {
		t.Fatalf("approved: %v", got)
	}
	e.advertise(t, 1, "10.0.1.0/24")
	if got := e.routesAt(t, 2, 1); !slices.Equal(got, []string{"10.0.1.0/24"}) {
		t.Fatalf("IPv6 and the exit offer withdrawn: %v", got)
	}
	e.advertise(t, 1, all...)
	if got := e.routesAt(t, 2, 1); !slices.Equal(got, all) {
		t.Fatalf("advertised again: %v", got)
	}
}
