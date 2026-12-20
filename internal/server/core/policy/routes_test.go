package policy

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

func router(i int, routes ...string) Node {
	n := node(i)
	n.Routes = pfx(routes...)
	return n
}

// dstNets is node id's filter destinations' prefixes (all ports).
func dstNets(c Compiled) []string {
	var out []string
	for _, r := range c.Filter {
		for _, d := range r.Dsts {
			out = append(out, d.Net.String())
		}
	}
	return out
}

// DW-6.1 (compile): filter destinations include a router's approved
// routes: all of them for no policy and for "*", the narrower of route
// and prefix for a literal prefix overlapping a route (containing it or
// inside it), never for a tag, node or group destination; a prefix
// destination that overlaps only a route makes its router a destination
// member, so the source sees it.
func TestP3_DW_6_1_RouteDestinations(t *testing.T) {
	nodes := []Node{router(1, "10.0.1.0/24", "192.168.0.0/16", "fd12::/64"), node(2, "tag:a"), router(3, "10.0.2.0/24")}
	r1 := []string{"10.0.1.0/24", "100.64.0.1/32", "192.168.0.0/16", "fd00::1/128", "fd12::/64"} // sorted
	for _, tc := range []struct {
		name string
		doc  string // "" = no policy
		want map[uint64][]string
		sees bool // node 2 sees node 1
	}{
		{"no policy", "", map[uint64][]string{1: {"100.64.0.1/32", "fd00::1/128", "10.0.1.0/24", "192.168.0.0/16", "fd12::/64"}}, true},
		{"star", `{"rules": [{"src": ["tag:a"], "dst": ["*"]}]}`, map[uint64][]string{1: r1}, true},
		{"node dst: own addresses only", `{"rules": [{"src": ["tag:a"], "dst": ["node:1"]}]}`, map[uint64][]string{1: {"100.64.0.1/32", "fd00::1/128"}}, true},
		{"exact route", `{"rules": [{"src": ["tag:a"], "dst": ["10.0.1.0/24"]}]}`, map[uint64][]string{1: {"10.0.1.0/24"}, 3: nil}, true},
		{"inside a route", `{"rules": [{"src": ["tag:a"], "dst": ["192.168.7.0/24", "10.0.1.128/25"]}]}`, map[uint64][]string{1: {"10.0.1.128/25", "192.168.7.0/24"}}, true},
		{"holding routes", `{"rules": [{"src": ["tag:a"], "dst": ["10.0.0.0/8"]}]}`, map[uint64][]string{1: {"10.0.1.0/24"}, 3: {"10.0.2.0/24"}}, true},
		{"elsewhere", `{"rules": [{"src": ["tag:a"], "dst": ["172.16.0.0/12"]}]}`, map[uint64][]string{1: nil}, false},
		{"node and prefix", `{"rules": [{"src": ["tag:a"], "dst": ["node:1", "fd12::/48"]}]}`, map[uint64][]string{1: {"100.64.0.1/32", "fd00::1/128", "fd12::/64"}}, true},
	} {
		var p *Policy
		if tc.doc != "" {
			p = mustParse(t, tc.doc)
		}
		got, err := Compile(p, nodes, Tailnet{})
		if err != nil {
			t.Fatal(err)
		}
		for id, want := range tc.want {
			validNetmap(t, got[id])
			if g := dstNets(got[id]); !slices.Equal(g, want) {
				t.Errorf("%s: node %d destinations %v, want %v", tc.name, id, g, want)
			}
		}
		if s := got[2].Sees(1); s != tc.sees {
			t.Errorf("%s: node 2 sees node 1 = %v", tc.name, s)
		}
	}
}

// DW-6.1 (compile): R gets 10.0.1.0/24:80 from A and nothing for its own
// address, the rule the lab checks through R's filter.
func TestP3_DW_6_1_PortRuleOnRoute(t *testing.T) {
	got, err := Compile(mustParse(t, `{"rules": [{"src": ["node:2"], "dst": ["10.0.1.0/24"], "ports": ["80"], "proto": ["tcp"]}]}`),
		[]Node{router(1, "10.0.1.0/24"), node(2)}, Tailnet{})
	if err != nil {
		t.Fatal(err)
	}
	want := []wire.FilterRule{{SrcPrefixes: node(2).Addresses, Dsts: []wire.NetPortRange{{Net: netip.MustParsePrefix("10.0.1.0/24"), Ports: wire.PortRange{First: 80, Last: 80}}}, Proto: []int{6}}}
	if !sameFilter(got[1].Filter, want) || got[2].Filter != nil {
		t.Fatalf("router %+v, node 2 %+v", got[1].Filter, got[2].Filter)
	}
}

// A route is matched as a source prefix's member too (its router becomes
// visible), but a router's routes are never source prefixes of a node
// selector: the LAN behind it is not the router.
func TestRouteAsSource(t *testing.T) {
	got, err := Compile(mustParse(t, `{"rules": [{"src": ["10.0.1.0/24"], "dst": ["node:2"]}, {"src": ["node:1"], "dst": ["node:3"]}]}`),
		[]Node{router(1, "10.0.1.0/24"), node(2), node(3)}, Tailnet{})
	if err != nil {
		t.Fatal(err)
	}
	if !got[2].Sees(1) || !got[1].Sees(2) {
		t.Fatal("the router of a source prefix is not visible")
	}
	if src := got[3].Filter[0].SrcPrefixes; !slices.Equal(src, node(1).Addresses) {
		t.Fatalf("node:1 as a source: %v", src)
	}
}

func TestNarrower(t *testing.T) {
	a, b := netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("10.1.0.0/16")
	if narrower(a, b) != b || narrower(b, a) != b {
		t.Fatal("narrower")
	}
}

// With "*" among the destinations, a router's routes are listed whole:
// a literal prefix inside one adds no narrower, redundant entry.
func TestStarDestinationSkipsNarrowerRoutes(t *testing.T) {
	r, err := Resolve(mustParse(t, `{"rules": [{"src": ["*"], "dst": ["*", "10.0.1.0/25", "10.0.0.0/8"]}]}`), []Node{router(1, "10.0.1.0/24")}, Tailnet{})
	if err != nil {
		t.Fatal(err)
	}
	if got := dstNets(r.For(1)); !slices.Equal(got, []string{"10.0.1.0/24", "100.64.0.1/32", "fd00::1/128"}) {
		t.Fatalf("destinations %v", got)
	}
}
