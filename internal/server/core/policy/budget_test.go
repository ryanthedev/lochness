package policy

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// worstPolicy is rules rules, each "*" to "*" on ports port entries: the
// document that multiplies most per byte.
func worstPolicy(rules, ports int) string {
	return `{"rules": [` + strings.Join(slices.Repeat([]string{budgetRule("*", ports)}, rules), ",") + `]}`
}

// worstNode has every address and every route the wire allows.
func worstNode() Node {
	n := Node{ID: 1}
	for i := range wire.MaxAddresses {
		n.Addresses = append(n.Addresses, netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, 0, byte(i + 1)}), 32))
	}
	for i := range wire.MaxAdvertiseRoutes {
		n.Routes = append(n.Routes, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i), 0, 0}), 16))
	}
	return n
}

func filterDsts(c Compiled) (n int) {
	for _, r := range c.Filter {
		n += len(r.Dsts)
	}
	return n
}

// The netmap-wide destination budget: the worst policy under 1 MiB
// (every rule "*" to "*" on 64 ports, at a router with 8 addresses and
// 64 routes) would be 1024 * 72 * 64 = 4.7M destinations, hundreds of
// MiB. It compiles to at most MaxNetmapFilterDsts, under 1 MiB as JSON,
// the rules that fit kept in policy order and the rest counted as
// dropped (denied); Overflow names the node.
func TestFilterBudgetWorstCase(t *testing.T) {
	doc := worstPolicy(MaxRules, MaxPorts)
	if len(doc) >= 1<<20 {
		t.Fatalf("worst policy is %d bytes, want under 1 MiB", len(doc))
	}
	n := worstNode()
	r, err := Resolve(mustParse(t, doc), []Node{n}, Tailnet{})
	if err != nil {
		t.Fatal(err)
	}
	c := r.For(1)
	perRule := (wire.MaxAddresses + wire.MaxAdvertiseRoutes) * MaxPorts
	fit := wire.MaxNetmapFilterDsts / perRule
	if got := filterDsts(c); got > wire.MaxNetmapFilterDsts || got != fit*perRule || len(c.Filter) != fit || c.Dropped != MaxRules-fit {
		t.Fatalf("%d destinations in %d rules, %d dropped: want %d rules of %d and %d dropped", got, len(c.Filter), c.Dropped, fit, perRule, MaxRules-fit)
	}
	validNetmap(t, c)
	b, err := json.Marshal(c.Filter)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) >= 1<<20 {
		t.Fatalf("filter is %d bytes as JSON, want under 1 MiB", len(b))
	}
	if id, oc, ok := r.Overflow(); !ok || id != 1 || oc.Dropped != MaxRules-fit || oc.SrcDropped != 0 {
		t.Fatalf("Overflow() = %d, %+v, %t", id, oc, ok)
	}
}

// Rules are budgeted in policy order: one that does not fit is dropped
// whole (never cut short), a later one that fits is kept, and a filter
// exactly at the budget is accepted.
func TestFilterBudgetOrderAndBoundary(t *testing.T) {
	n := worstNode() // 72 destination prefixes for "*"
	perRule := (wire.MaxAddresses + wire.MaxAdvertiseRoutes) * MaxPorts
	fit := wire.MaxNetmapFilterDsts / perRule
	left := wire.MaxNetmapFilterDsts - fit*perRule
	big := budgetRule("*", MaxPorts)
	small := budgetRule("100.64.0.1/32", 1)
	compile := func(rules ...string) Compiled {
		t.Helper()
		r, err := Resolve(mustParse(t, `{"rules": [`+strings.Join(rules, ",")+`]}`), []Node{n}, Tailnet{})
		if err != nil {
			t.Fatal(err)
		}
		return r.For(1)
	}
	rules := append(slices.Repeat([]string{big}, fit+1), small)
	if c := compile(rules...); len(c.Filter) != fit+1 || c.Dropped != 1 || len(c.Filter[fit].Dsts) != 1 || filterDsts(c) != fit*perRule+1 {
		t.Fatalf("%d rules (%d destinations), %d dropped", len(c.Filter), filterDsts(c), c.Dropped)
	}
	// Exactly at the budget: fit big rules, then left destinations on
	// one address in rules of up to MaxPorts ports.
	rules = slices.Repeat([]string{big}, fit)
	for ; left > 0; left -= min(left, MaxPorts) {
		rules = append(rules, budgetRule("100.64.0.1/32", min(left, MaxPorts)))
	}
	if c := compile(rules...); c.Dropped != 0 || filterDsts(c) != wire.MaxNetmapFilterDsts {
		t.Fatalf("at the budget: %d destinations, %d dropped", filterDsts(c), c.Dropped)
	}
	// One more destination is dropped, and Overflow says so.
	r, err := Resolve(mustParse(t, `{"rules": [`+strings.Join(append(rules, small), ",")+`]}`), []Node{n, node(2)}, Tailnet{})
	if err != nil {
		t.Fatal(err)
	}
	if id, oc, ok := r.Overflow(); !ok || id != 1 || oc.Dropped != 1 {
		t.Fatalf("Overflow() = %d, %+v, %t", id, oc, ok)
	}
	// No policy: the allow-all rule always fits.
	if r, err = Resolve(nil, []Node{n}, Tailnet{}); err != nil {
		t.Fatal(err)
	}
	if c := r.For(1); c.Dropped != 0 || filterDsts(c) != wire.MaxAddresses+wire.MaxAdvertiseRoutes {
		t.Fatalf("allow-all: %d destinations, %d dropped", filterDsts(c), c.Dropped)
	}
	if _, _, ok := r.Overflow(); ok {
		t.Fatal("Overflow with no policy")
	}
}

// budgetRule is a rule from "*" to dst on ports distinct ports.
func budgetRule(dst string, ports int) string {
	ps := make([]string, ports)
	for i := range ps {
		ps[i] = fmt.Sprintf("%q", fmt.Sprint(i+1))
	}
	return `{"src": ["*"], "dst": ["` + dst + `"], "ports": [` + strings.Join(ps, ",") + `]}`
}

// BenchmarkFilterBudgetWorstCase is the cost of the worst node's part of
// the worst policy: bounded by the budget, not rules * ports * routes.
func BenchmarkFilterBudgetWorstCase(b *testing.B) {
	p, err := Parse([]byte(worstPolicy(MaxRules, MaxPorts)))
	if err != nil {
		b.Fatal(err)
	}
	r, err := Resolve(p, []Node{worstNode()}, Tailnet{})
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if c := r.For(1); c.Dropped == 0 {
			b.Fatal("nothing dropped")
		}
	}
}

func filterSrcs(c Compiled) (n int) {
	for _, r := range c.Filter {
		n += len(r.SrcPrefixes)
	}
	return n
}

// taggedNodes is n nodes with every address the wire allows, all tagged
// tag:x.
func taggedNodes(n int) []Node {
	nodes := make([]Node, n)
	for i := range nodes {
		nodes[i] = Node{ID: uint64(i + 1), Tags: []string{"tag:x"}}
		for j := range wire.MaxAddresses {
			a := i*wire.MaxAddresses + j
			nodes[i].Addresses = append(nodes[i].Addresses, netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, byte(a >> 8), byte(a)}), 32))
		}
	}
	return nodes
}

// Ruling on plan 3 row 103: the netmap-wide source budget. The worst
// source amplification under 1 MiB, 1024 rules from a tag every node
// holds (1024 nodes with 8 addresses: 8192 source prefixes per rule),
// would be 8.4M source prefixes in one netmap. It compiles to at most
// MaxNetmapFilterSrcs, the rules that fit kept in policy order and the
// rest counted as dropped for sources (denied); Overflow names the node
// and says why.
func TestP3P6F_4_SourceBudgetWorstCase(t *testing.T) {
	nodes := taggedNodes(1024)
	doc := `{"rules": [` + strings.Join(slices.Repeat([]string{`{"src": ["tag:x"], "dst": ["node:1"]}`}, MaxRules), ",") + `]}`
	if len(doc) >= 1<<20 {
		t.Fatalf("policy is %d bytes, want under 1 MiB", len(doc))
	}
	r, err := Resolve(mustParse(t, doc), nodes, Tailnet{})
	if err != nil {
		t.Fatal(err)
	}
	c := r.For(1)
	perRule := len(nodes) * wire.MaxAddresses
	fit := wire.MaxNetmapFilterSrcs / perRule
	if got := filterSrcs(c); got > wire.MaxNetmapFilterSrcs || got != fit*perRule || len(c.Filter) != fit || c.Dropped != MaxRules-fit || c.SrcDropped != c.Dropped {
		t.Fatalf("%d source prefixes in %d rules, %d dropped (%d for sources): want %d rules of %d", got, len(c.Filter), c.Dropped, c.SrcDropped, fit, perRule)
	}
	validNetmap(t, c)
	b, err := json.Marshal(c.Filter)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) >= 1<<20 {
		t.Fatalf("filter is %d bytes as JSON, want under 1 MiB", len(b))
	}
	id, oc, ok := r.Overflow()
	want := fmt.Sprintf("%d policy rules left out of its packet filter: %d over the budget of 16384 source prefixes (each rule's source addresses, repeated per rule)", MaxRules-fit, MaxRules-fit)
	if !ok || id != 1 || oc.DroppedText() != want {
		t.Fatalf("Overflow() = %d, %q, %t", id, oc.DroppedText(), ok)
	}
	// Other nodes are no rule's destination: nothing to drop there.
	if c := r.For(2); len(c.Filter) != 0 || c.Dropped != 0 || c.DroppedText() != "" {
		t.Fatalf("node 2: %d rules, %d dropped", len(c.Filter), c.Dropped)
	}
}

// The source budget in policy order: a rule whose sources do not fit is
// dropped whole, a later smaller one is kept, a filter exactly at the
// budget is accepted, and a rule is charged to neither budget when it
// fits only one of them (a rule over the destination budget leaves the
// source budget to later rules, and the other way round).
func TestP3P6F_4_SourceBudgetOrderAndBoundary(t *testing.T) {
	nodes := taggedNodes(1024) // 8192 source prefixes per rule from tag:x
	compile := func(rules ...string) Compiled {
		t.Helper()
		r, err := Resolve(mustParse(t, `{"rules": [`+strings.Join(rules, ",")+`]}`), nodes, Tailnet{})
		if err != nil {
			t.Fatal(err)
		}
		return r.For(1)
	}
	big := `{"src": ["tag:x"], "dst": ["node:1"]}`
	small := `{"src": ["10.0.0.1/32"], "dst": ["node:1"]}`
	c := compile(big, small, big, small)
	if len(c.Filter) != 3 || c.Dropped != 1 || c.SrcDropped != 1 || filterSrcs(c) != 8192+2 {
		t.Fatalf("over by one rule: %d rules (%d sources), %d dropped (%d for sources)", len(c.Filter), filterSrcs(c), c.Dropped, c.SrcDropped)
	}
	if c := compile(big, big); c.Dropped != 0 || filterSrcs(c) != wire.MaxNetmapFilterSrcs {
		t.Fatalf("at the budget: %d sources, %d dropped", filterSrcs(c), c.Dropped)
	}
	// Node 1 with 64 routes: a "*" rule on 64 ports costs 72*64 = 4608
	// destinations, so the 4th is over the destination budget and keeps
	// its 2 sources; then one big rule fits both budgets and a second is
	// over the source budget.
	nodes[0].Routes = worstNode().Routes
	wide := budgetRule("*", MaxPorts)
	c = compile(wide, wide, wide, wide, big, big)
	if len(c.Filter) != 4 || c.Dropped != 2 || c.SrcDropped != 1 || filterSrcs(c) != 3*2+8192 || filterDsts(c) != 3*4608+8 {
		t.Fatalf("both budgets: %d rules (%d sources, %d destinations), %d dropped (%d for sources)",
			len(c.Filter), filterSrcs(c), filterDsts(c), c.Dropped, c.SrcDropped)
	}
	want := "2 policy rules left out of its packet filter: 1 over the budget of 16384 destinations (matched addresses and routes times each rule's ports), " +
		"1 over the budget of 16384 source prefixes (each rule's source addresses, repeated per rule)"
	if c.DroppedText() != want {
		t.Fatalf("DroppedText() = %q", c.DroppedText())
	}
}
