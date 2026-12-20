package core

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// fakeFilter is a PacketFilter recording every SetRules into the shared
// call log.
type fakeFilter struct {
	log   *[]string
	specs []FilterSpec
	self  []netip.Prefix
}

func (f *fakeFilter) SetRules(spec FilterSpec, self []netip.Prefix) {
	f.specs = append(f.specs, spec)
	f.self = self
	*f.log = append(*f.log, fmt.Sprintf("filter %s", specName(spec)))
}

func (f *fakeFilter) last() FilterSpec { return f.specs[len(f.specs)-1] }

// specName is "pass", "deny" or "rules=N".
func specName(s FilterSpec) string {
	switch {
	case !s.Enforce:
		return "pass"
	case len(s.Rules) == 0:
		return "deny"
	}
	return fmt.Sprintf("rules=%d", len(s.Rules))
}

// logRouter records Set calls into the shared log.
type logRouter struct {
	log *[]string
	err error
}

func (r *logRouter) Set(context.Context, RouterConfig) error {
	*r.log = append(*r.log, "router")
	return r.err
}

// filterRig is a Reconciler whose data plane, paths, router and filter
// write one ordered log.
type filterRig struct {
	rec    *Reconciler
	paths  *recorder
	router *logRouter
	filter *fakeFilter
}

func newFilterRig(t *testing.T) *filterRig {
	r := &filterRig{paths: &recorder{}}
	r.router = &logRouter{log: &r.paths.log}
	r.filter = &fakeFilter{log: &r.paths.log}
	r.rec = NewReconciler(ReconcilerDeps{DataPlane: r.paths, Router: r.router, Paths: r.paths, Filter: r.filter, Logf: t.Logf})
	return r
}

func (r *filterRig) apply(t *testing.T, d Desired) ([]string, error) {
	t.Helper()
	r.paths.log = r.paths.log[:0]
	err := r.rec.Apply(context.Background(), d)
	// The router's place is fixed (after the data plane); the tests
	// compare the rest.
	return slices.DeleteFunc(slices.Clone(r.paths.log), func(s string) bool { return s == "router" }), err
}

// rule is a filter rule from src to the node's own IPv4 address on port.
func rule(src string, port uint16) wire.FilterRule {
	return wire.FilterRule{SrcPrefixes: pfxs(src), Dsts: []wire.NetPortRange{{Net: pfx("100.64.0.1/32"), Ports: wire.PortRange{First: port, Last: port}}}}
}

func enforce(rs ...wire.FilterRule) FilterSpec { return FilterSpec{Enforce: true, Rules: rs} }

// withFilter is twoPeers (or its first n peers) under spec.
func withFilter(n int, spec FilterSpec) Desired {
	d := twoPeers()
	d.Peers = d.Peers[:n]
	d.Filter = spec
	return d
}

// DW-4.8: in one reconcile that adds a peer and changes the rules, the
// filter is set before the peer reaches Paths or the data plane:
// tightened rules directly, a mixed change as deny-all first (then the
// new rules after every port). Rules that only widen go after the peers:
// the new peer is dropped for a moment, never let in under stale rules.
func TestP3_DW_4_8_SetRulesBeforePeers(t *testing.T) {
	r := newFilterRig(t)
	a, b, c := rule("100.64.0.2/32", 22), rule("100.64.0.3/32", 22), rule("100.64.0.3/32", 80)
	steps := []struct {
		name string
		d    Desired
		want []string
	}{
		{"first netmap (pass all to enforcing: tightens)", withFilter(1, enforce(a, b)),
			[]string{"filter rules=2", "overlay", "peers 1", "dataplane"}},
		{"add a peer, drop a rule (tightens)", withFilter(2, enforce(a)),
			[]string{"filter rules=1", "overlay", "peers 2", "dataplane"}},
		{"remove a peer, swap a rule (mixed)", withFilter(1, enforce(c)),
			[]string{"filter deny", "overlay", "peers 1", "dataplane", "filter rules=1"}},
		{"add a peer, add a rule (loosens)", withFilter(2, enforce(c, a)),
			[]string{"overlay", "peers 2", "dataplane", "filter rules=2"}},
		{"nothing changed", withFilter(2, enforce(c, a)), nil},
		{"the same rules in another order", withFilter(2, enforce(a, c)), []string{"filter rules=2"}},
		{"deny all (tightens)", withFilter(2, enforce()), []string{"filter deny"}},
		{"pass all with no peers (loosens, as Down)", withFilter(0, FilterSpec{}),
			[]string{"overlay", "peers 0", "dataplane", "filter pass"}},
		{"pass all with other ignored rules", withFilter(0, FilterSpec{Rules: []wire.FilterRule{a}}), nil},
	}
	for _, s := range steps {
		got, err := r.apply(t, s.d)
		if err != nil || !slices.Equal(got, s.want) {
			t.Fatalf("%s: calls %v (%v), want %v", s.name, got, err, s.want)
		}
	}
	// A change of own addresses under enforcement is mixed.
	d := withFilter(1, enforce(a))
	r.apply(t, d)
	d.Addresses = pfxs("100.64.0.9/32")
	got, err := r.apply(t, d)
	if err != nil || got[0] != "filter deny" || got[len(got)-1] != "filter rules=1" || !slices.Equal(r.filter.self, d.Addresses) {
		t.Fatalf("own addresses changed: %v %v, self %v", got, err, r.filter.self)
	}
}

// Fail closed: a looser filter is set only once every other port took
// its config. When the data plane, paths-then-data-plane or the router
// fails, the filter keeps the rules in force (or deny-all, for a mixed
// change) and the next reconcile retries the loosening.
func TestP3_FilterLoosenWaitsForEveryPort(t *testing.T) {
	boom := errors.New("boom")
	a, b := rule("100.64.0.2/32", 22), rule("100.64.0.3/32", 22)
	for name, tc := range map[string]struct {
		fail      func(r *filterRig, on bool)
		next      FilterSpec
		whileFail string
	}{
		"data plane, loosen to pass all": {func(r *filterRig, on bool) { r.paths.dpErr = errOr(on, boom) }, FilterSpec{}, "rules=1"},
		"router, loosen to pass all":     {func(r *filterRig, on bool) { r.router.err = errOr(on, boom) }, FilterSpec{}, "rules=1"},
		"data plane, wider rules":        {func(r *filterRig, on bool) { r.paths.dpErr = errOr(on, boom) }, enforce(a, b), "rules=1"},
		"data plane, mixed":              {func(r *filterRig, on bool) { r.paths.dpErr = errOr(on, boom) }, enforce(b), "deny"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newFilterRig(t)
			if _, err := r.apply(t, withFilter(2, enforce(a))); err != nil {
				t.Fatal(err)
			}
			tc.fail(r, true)
			if _, err := r.apply(t, withFilter(1, tc.next)); err == nil {
				t.Fatal("the failing port's error was not returned")
			}
			if got := specName(r.filter.last()); got != tc.whileFail {
				t.Fatalf("filter after the failure: %s, want %s", got, tc.whileFail)
			}
			tc.fail(r, false)
			if _, err := r.apply(t, withFilter(1, tc.next)); err != nil {
				t.Fatal(err)
			}
			if got, want := specName(r.filter.last()), specName(tc.next); got != want {
				t.Fatalf("filter after the retry: %s, want %s", got, want)
			}
		})
	}
}

func errOr(on bool, err error) error {
	if on {
		return err
	}
	return nil
}

// filterOrder classifies every kind of change.
func TestFilterOrder(t *testing.T) {
	a, b := rule("100.64.0.2/32", 22), rule("100.64.0.3/32", 22)
	self, other := pfxs("100.64.0.1/32"), pfxs("100.64.0.9/32")
	for name, tc := range map[string]struct {
		old, next FilterSpec
		nextSelf  []netip.Prefix
		want      int
	}{
		"to pass all":                  {enforce(a), FilterSpec{}, self, filterLoosen},
		"from pass all":                {FilterSpec{}, enforce(a), self, filterTighten},
		"own addresses changed":        {enforce(a), enforce(a), other, filterMixed},
		"pass all, own addresses":      {FilterSpec{}, enforce(a), other, filterTighten},
		"fewer rules":                  {enforce(a, b), enforce(b), self, filterTighten},
		"more rules":                   {enforce(a), enforce(b, a), self, filterLoosen},
		"other rules":                  {enforce(a), enforce(b), self, filterMixed},
		"a rule's protocol list grows": {enforce(a), enforce(wire.FilterRule{SrcPrefixes: a.SrcPrefixes, Dsts: a.Dsts, Proto: []int{6}}), self, filterMixed},
		"a node joins a group":         {enforce(srcs(22, "100.64.0.2/32")), enforce(srcs(22, "100.64.0.2/32", "100.64.0.4/32")), self, filterLoosen},
		"a node leaves a group":        {enforce(srcs(22, "100.64.0.2/32", "100.64.0.4/32")), enforce(srcs(22, "100.64.0.4/32")), self, filterTighten},
		"same sources, split in two":   {enforce(srcs(22, "100.64.0.2/32", "100.64.0.4/32")), enforce(srcs(22, "100.64.0.4/32"), srcs(22, "100.64.0.2/32")), self, filterTighten},
		"a route approved":             {enforce(a), enforce(routed("10.0.1.0/24")), self, filterLoosen},
		"a route revoked":              {enforce(routed("10.0.1.0/24")), enforce(a), self, filterTighten},
		"one route for another":        {enforce(routed("10.0.1.0/24")), enforce(routed("10.0.2.0/24")), self, filterMixed},
	} {
		if got, _ := filterOrder(tc.old, self, tc.next, tc.nextSelf); got != tc.want {
			t.Errorf("%s: %d, want %d", name, got, tc.want)
		}
	}
}

// An own-address change sets the deny-all interim with only the
// addresses old and new share; the new addresses reach the filter only
// with the new spec, after every port, so a failing data plane never
// leaves the filter delivering locally to an address the data plane does
// not hold.
func TestP3_FilterSelfChangeInterimKeepsCommonAddresses(t *testing.T) {
	r := newFilterRig(t)
	d := withFilter(1, enforce(rule("100.64.0.2/32", 22)))
	d.Addresses = pfxs("100.64.0.1/32", "fd7a::1/128")
	if _, err := r.apply(t, d); err != nil {
		t.Fatal(err)
	}
	d.Addresses = pfxs("100.64.0.9/32", "fd7a::1/128")
	r.paths.dpErr = errors.New("boom")
	if _, err := r.apply(t, d); err == nil {
		t.Fatal("the data plane's error was lost")
	}
	if got := r.filter.last(); !got.Enforce || len(got.Rules) != 0 || !slices.Equal(r.filter.self, pfxs("fd7a::1/128")) {
		t.Fatalf("after a failed apply: %s, self %v; want deny all with the common address only", specName(got), r.filter.self)
	}
	r.paths.dpErr = nil
	if _, err := r.apply(t, d); err != nil {
		t.Fatal(err)
	}
	if !r.filter.last().equal(d.Filter) || !slices.Equal(r.filter.self, d.Addresses) {
		t.Fatalf("after the retry: %s, self %v", specName(r.filter.last()), r.filter.self)
	}
}

// srcs is one rule from every source in ss to the node's own IPv4
// address on port.
func srcs(port uint16, ss ...string) wire.FilterRule {
	r := rule(ss[0], port)
	r.SrcPrefixes = pfxs(ss...)
	return r
}

// A mixed change sets, first, the sources both specs allow per
// destination and protocol group: a node joining while another leaves
// keeps every node in both allowed throughout (no deny-all gap), and
// neither the joining nor the leaving node is allowed in between.
func TestP3_FilterMixedInterimIsIntersection(t *testing.T) {
	r := newFilterRig(t)
	ssh := srcs(22, "100.64.0.2/32", "100.64.0.3/32")
	web := srcs(80, "100.64.0.3/32")
	if _, err := r.apply(t, withFilter(2, enforce(ssh, web))); err != nil {
		t.Fatal(err)
	}
	next := enforce(srcs(22, "100.64.0.3/32", "100.64.0.4/32"), srcs(443, "100.64.0.2/32"))
	got, err := r.apply(t, withFilter(1, next))
	if want := []string{"filter rules=1", "overlay", "peers 1", "dataplane", "filter rules=2"}; err != nil || !slices.Equal(got, want) {
		t.Fatalf("calls %v (%v), want %v", got, err, want)
	}
	interim := r.filter.specs[len(r.filter.specs)-2]
	if want := enforce(srcs(22, "100.64.0.3/32")); !interim.equal(want) {
		t.Fatalf("interim %+v, want %+v", interim, want)
	}
	if !r.filter.last().equal(next) {
		t.Fatalf("final %+v", r.filter.last())
	}
}

// DW-4.7 (deps): a nil Filter is no filter; an unchanged spec makes no
// second SetRules; an invalid rule fails Validate before any port runs.
func TestP3_DW_4_7_ReconcilerDepsFilter(t *testing.T) {
	rec, dp, _ := newRec(t)
	if err := rec.Apply(context.Background(), withFilter(1, enforce(rule("100.64.0.2/32", 22)))); err != nil || len(dp.calls) != 1 {
		t.Fatalf("nil Filter: %v, %d applies", err, len(dp.calls))
	}
	r := newFilterRig(t)
	d := withFilter(1, enforce(rule("100.64.0.2/32", 22)))
	r.apply(t, d)
	r.apply(t, d)
	if len(r.filter.specs) != 1 {
		t.Fatalf("%d SetRules for one spec", len(r.filter.specs))
	}
	bad := withFilter(1, enforce(wire.FilterRule{Dsts: d.Filter.Rules[0].Dsts}))
	if got, err := r.apply(t, bad); err == nil || !strings.Contains(err.Error(), "filter rule 0: no source prefixes") || len(got) != 0 {
		t.Fatalf("invalid rule: %v, calls %v", err, got)
	}
}

// DW-4.8: a netmap's PacketFilter is enforced as given, so an empty list
// denies all inbound; the zero FilterSpec (static peers, before the
// first netmap) passes all.
func TestP3_DW_4_8_NetmapFilterEnforced(t *testing.T) {
	var d Desired
	desiredFrom(&d, &wire.MapResponse{Self: wire.Node{Addresses: selfAddr}}, nil, selfKey, routing{})
	if !d.Filter.Enforce || len(d.Filter.Rules) != 0 {
		t.Fatalf("empty PacketFilter: %+v, want deny all", d.Filter)
	}
	r := rule("100.64.0.2/32", 22)
	desiredFrom(&d, &wire.MapResponse{Self: wire.Node{Addresses: selfAddr}, PacketFilter: []wire.FilterRule{r}}, nil, selfKey, routing{})
	if !d.Filter.equal(enforce(r)) {
		t.Fatalf("PacketFilter: %+v", d.Filter)
	}
	if (Desired{}).Filter.Enforce {
		t.Fatal("the zero Desired enforces a filter")
	}
}

// DW-4.8: Backend.Down leaves Desired.Filter at its zero value, set only
// after the peers left the data plane; a Down whose peer removal fails
// leaves the netmap's filter in force (never pass-all with peers still
// in the data plane).
func TestP3_DW_4_8_DownClearsFilterAfterPeers(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		h.peers = []wire.Node{peer(2)}
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP}); err != nil {
			t.Fatal(err)
		}
		h.set(func() { h.order = nil })
		if err := h.b.Down(context.Background()); err != nil {
			t.Fatal(err)
		}
		h.mu.Lock()
		order := slices.Clone(h.order)
		h.mu.Unlock()
		if want := []string{"apply 0 peer", "filter enforce=false rules=0"}; !slices.Equal(order, want) {
			t.Fatalf("Down: %v, want %v", order, want)
		}
		h.b.mu.Lock()
		f := h.b.desired.Filter
		h.b.mu.Unlock()
		if f.Enforce || f.Rules != nil {
			t.Fatalf("Desired.Filter after Down: %+v", f)
		}
	})
	bubble(t, 1, func(t *testing.T, h *harness) {
		h.peers = []wire.Node{peer(2)}
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP}); err != nil {
			t.Fatal(err)
		}
		h.set(func() { h.dpErr = errors.New("boom") })
		if err := h.b.Down(context.Background()); err == nil {
			t.Fatal("Down hid the data plane's error")
		}
		h.mu.Lock()
		last := h.filters[len(h.filters)-1]
		h.dpErr = nil
		h.mu.Unlock()
		if !last.Enforce {
			t.Fatal("a failed peer removal left the filter passing all")
		}
	})
}

// routed is rule (from 100.64.0.2 on port 22) with a served route's
// entry added after the router's own address, as the compiler builds a
// "*" destination's rule once the route is approved.
func routed(route string) wire.FilterRule {
	r := rule("100.64.0.2/32", 22)
	r.Dsts = append(slices.Clone(r.Dsts), wire.NetPortRange{Net: pfx(route), Ports: wire.PortRange{First: 22, Last: 22}})
	return r
}

// A route approval at a router adds destination entries to rules that
// keep the rest: a pure loosening, set after the router (no interim);
// a revocation is a pure tightening that removes only the route's
// entries, before the router. With the router failing, the filter never
// passes through a spec that denies the router's own addresses: before,
// the changed destination list made either change mixed, and a failed
// router left a deny-all interim in force.
func TestP3_FilterRouteChangeIsNotMixed(t *testing.T) {
	own, served := enforce(rule("100.64.0.2/32", 22)), enforce(routed("10.0.1.0/24"))
	withRoute := func(spec FilterSpec) Desired {
		d := withFilter(1, spec)
		d.Forward = Forwarding{IPv4: true, Routes: pfxs("10.0.1.0/24"), SNAT: true, Sources: pfxs("100.64.0.0/10")}
		return d
	}
	r := newFilterRig(t)
	if _, err := r.apply(t, withFilter(1, own)); err != nil {
		t.Fatal(err)
	}
	r.router.err = errors.New("boom")
	n := len(r.filter.specs)
	if _, err := r.apply(t, withRoute(served)); err == nil {
		t.Fatal("the router's error was lost")
	}
	if len(r.filter.specs) != n || !r.filter.last().equal(own) {
		t.Fatalf("approval with a failing router: filter specs %d -> %d, last %+v; want no change (own addresses allowed)", n, len(r.filter.specs), r.filter.last())
	}
	r.router.err = nil
	if _, err := r.apply(t, withRoute(served)); err != nil || !r.filter.last().equal(served) {
		t.Fatalf("approval retried: %v, filter %+v", err, r.filter.last())
	}
	// Revocation: the route's entries go first; the own address stays.
	r.router.err = errors.New("boom")
	n = len(r.filter.specs)
	got, err := r.apply(t, withFilter(1, own))
	if err == nil || len(r.filter.specs) != n+1 || !r.filter.last().equal(own) || got[0] != "filter rules=1" {
		t.Fatalf("revocation with a failing router: %v %v, specs %d -> %d, last %+v", got, err, n, len(r.filter.specs), r.filter.last())
	}
}

// The interim of a mixed change is built per destination entry: the
// entries both specs hold keep the sources both allow, whatever rule
// lists them, and entries in one spec only are left out.
func TestFilterInterimPerEntry(t *testing.T) {
	old := enforce(routed("10.0.1.0/24"), srcs(80, "100.64.0.3/32"))
	nr := routed("10.0.2.0/24")
	nr.SrcPrefixes = pfxs("100.64.0.2/32", "100.64.0.4/32")
	next := enforce(nr)
	order, interim := filterOrder(old, nil, next, nil)
	want := enforce(rule("100.64.0.2/32", 22))
	if order != filterMixed || !interim.equal(want) {
		t.Fatalf("filterOrder = %d, interim %+v; want mixed with %+v", order, interim, want)
	}
	// Two rules holding one entry: their sources are unioned.
	a, b := rule("100.64.0.2/32", 22), routed("10.0.1.0/24")
	b.SrcPrefixes = pfxs("100.64.0.3/32")
	if order, _ := filterOrder(enforce(a, b), nil, enforce(srcs(22, "100.64.0.3/32", "100.64.0.2/32")), nil); order != filterTighten {
		t.Fatalf("one entry from two rules to one: %d, want tighten", order)
	}
	_, interim = filterOrder(enforce(a, b), nil, enforce(srcs(22, "100.64.0.3/32", "100.64.0.9/32")), nil)
	if want := enforce(srcs(22, "100.64.0.3/32")); !interim.equal(want) {
		t.Fatalf("interim %+v, want %+v", interim, want)
	}
}

// An interim entry held by two of next's rules takes the union of their
// sources (each once) that old also allows.
func TestFilterInterimUnionOfRules(t *testing.T) {
	old := routed("10.0.1.0/24")
	old.SrcPrefixes = pfxs("100.64.0.2/32", "100.64.0.3/32")
	b := routed("10.0.2.0/24")
	b.SrcPrefixes = pfxs("100.64.0.2/32", "100.64.0.4/32")
	order, interim := filterOrder(enforce(old), nil, enforce(rule("100.64.0.2/32", 22), b), nil)
	if want := enforce(rule("100.64.0.2/32", 22)); order != filterMixed || !interim.equal(want) {
		t.Fatalf("filterOrder = %d, interim %+v; want mixed with %+v", order, interim, want)
	}
}

// budgetSpec is a filter at wire.MaxNetmapFilterDsts: 64 rules from 100
// sources each to dsts addresses or routes times 64 ports.
func budgetSpec(dsts []netip.Prefix) FilterSpec {
	var src []netip.Prefix
	for i := range 100 {
		src = append(src, netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, byte(i / 250), byte(i%250 + 1)}), 32))
	}
	spec := FilterSpec{Enforce: true}
	for range wire.MaxNetmapFilterDsts / (len(dsts) * 64) {
		r := wire.FilterRule{SrcPrefixes: src}
		for _, d := range dsts {
			for p := range uint16(64) {
				r.Dsts = append(r.Dsts, wire.NetPortRange{Net: d, Ports: wire.PortRange{First: p + 1, Last: p + 1}})
			}
		}
		spec.Rules = append(spec.Rules, r)
	}
	return spec
}

// BenchmarkFilterOrderAtBudget is the cost of ordering a route approval
// at a router whose filter is at the netmap budget (16384 destinations
// before and after): the per-entry index of both specs.
func BenchmarkFilterOrderAtBudget(b *testing.B) {
	self := pfxs("100.64.0.1/32", "fd7a::1/128")
	old := budgetSpec(pfxs("100.64.0.1/32", "fd7a::1/128", "10.0.1.0/24", "10.0.2.0/24"))
	next := budgetSpec(pfxs("100.64.0.1/32", "fd7a::1/128", "10.0.1.0/24", "10.0.2.0/24"))
	next.Rules[len(next.Rules)-1].SrcPrefixes = append(slices.Clone(next.Rules[0].SrcPrefixes), pfx("100.64.9.9/32"))
	b.ReportAllocs()
	for b.Loop() {
		if o, _ := filterOrder(old, self, next, self); o != filterLoosen {
			b.Fatal(o)
		}
	}
}

// An entry repeated within one rule counts once: the rule list stays
// that rule, so the spec covers and is covered by the rule without the
// repeat.
func TestFilterOrderRepeatedEntry(t *testing.T) {
	a := rule("100.64.0.2/32", 22)
	twice := a
	twice.Dsts = slices.Repeat(a.Dsts, 2)
	o, n := indexRules([]wire.FilterRule{twice}), indexRules([]wire.FilterRule{a})
	if len(o.lists) != 1 || !covers(o, n) || !covers(n, o) {
		t.Fatalf("lists %v; covers %t %t", o.lists, covers(o, n), covers(n, o))
	}
}

// Security review (2026-11-24): the index is linear in the spec's
// destinations even when every entry is shared by all of a filter's
// rules. At the budget (1024 rules, 16 entries each, entry k missing
// from rule k so no two entries share their rule list) copying a parent
// list per extension allocated 116 MB (measured at 0e1c7cb); the bound
// is 4 MiB.
func TestIndexRulesLinearInDestinations(t *testing.T) {
	const entries = wire.MaxNetmapFilterDsts / wire.MaxFilterRules
	rs := make([]wire.FilterRule, wire.MaxFilterRules)
	for i := range rs {
		rs[i].SrcPrefixes = pfxs("100.64.0.2/32")
		for k := range entries {
			if k != i {
				rs[i].Dsts = append(rs[i].Dsts, wire.NetPortRange{Net: pfx("100.64.0.1/32"), Ports: wire.PortRange{First: uint16(k + 1), Last: uint16(k + 1)}})
			}
		}
	}
	// The core may not import runtime; testing measures the bytes.
	res := testing.Benchmark(func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			indexRules(rs)
		}
	})
	t.Logf("indexRules at the worst case: %d bytes, %d allocs", res.AllocedBytesPerOp(), res.AllocsPerOp())
	if got := res.AllocedBytesPerOp(); got > 4<<20 {
		t.Fatalf("indexRules allocated %d bytes, want at most 4 MiB", got)
	}
	x := indexRules(rs)
	if len(x.keys) != entries || len(x.lists) != entries {
		t.Fatalf("%d entries in %d lists, want %d each", len(x.keys), len(x.lists), entries)
	}
	for _, k := range x.order {
		if l := x.lists[x.keys[k]]; len(l) != wire.MaxFilterRules-1 {
			t.Fatalf("entry %v: %d rules", k, len(l))
		}
	}
}

// sharedEntrySpec is 1024 rules with 100 sources of their own each, all
// to the node's own address on the same 16 ports: every entry shared by
// every rule (each rule a policy rule whose destination is this node).
func sharedEntrySpec() FilterSpec {
	spec := FilterSpec{Enforce: true}
	for i := range wire.MaxFilterRules {
		r := wire.FilterRule{}
		for k := range 100 {
			n := i*100 + k
			r.SrcPrefixes = append(r.SrcPrefixes, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(n >> 16), byte(n >> 8), byte(n)}), 32))
		}
		for p := range uint16(wire.MaxNetmapFilterDsts / wire.MaxFilterRules) {
			r.Dsts = append(r.Dsts, wire.NetPortRange{Net: pfx("100.64.0.1/32"), Ports: wire.PortRange{First: p + 1, Last: p + 1}})
		}
		spec.Rules = append(spec.Rules, r)
	}
	return spec
}

// BenchmarkFilterOrderSharedEntries orders a change of one source at a
// filter where every entry is shared by all 1024 rules.
func BenchmarkFilterOrderSharedEntries(b *testing.B) {
	self := pfxs("100.64.0.1/32")
	old, next := sharedEntrySpec(), sharedEntrySpec()
	next.Rules[500].SrcPrefixes = append(slices.Clone(next.Rules[500].SrcPrefixes[1:]), pfx("10.200.0.1/32"))
	b.ReportAllocs()
	for b.Loop() {
		if o, _ := filterOrder(old, self, next, self); o != filterMixed {
			b.Fatal(o)
		}
	}
}

// Security review (2026-11-24, time): a filter whose entries are all
// shared by its 1024 rules, each with 100 sources of its own (every
// policy rule whose destination is this node), orders a one-source
// change as mixed with the interim allowing every unchanged source,
// without walking a list's rules per source: that walk took 1.65 s and
// 45 MB per change (measured at ed4169d); the bound is 24 MiB (the spec
// itself is about 7 MB).
func TestFilterOrderSharedEntriesBounded(t *testing.T) {
	self := pfxs("100.64.0.1/32")
	old, next := sharedEntrySpec(), sharedEntrySpec()
	next.Rules[500].SrcPrefixes = append(slices.Clone(next.Rules[500].SrcPrefixes[1:]), pfx("10.200.0.1/32"))
	res := testing.Benchmark(func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			filterOrder(old, self, next, self)
		}
	})
	t.Logf("filterOrder, shared entries: %v per change, %d bytes, %d allocs", time.Duration(res.NsPerOp()), res.AllocedBytesPerOp(), res.AllocsPerOp())
	if got := res.AllocedBytesPerOp(); got > 24<<20 {
		t.Fatalf("filterOrder allocated %d bytes, want at most 24 MiB", got)
	}
	order, interim := filterOrder(old, self, next, self)
	if order != filterMixed || len(interim.Rules) != 1 || len(interim.Rules[0].SrcPrefixes) != wire.MaxFilterRules*100-1 ||
		len(interim.Rules[0].Dsts) != wire.MaxNetmapFilterDsts/wire.MaxFilterRules || slices.Contains(interim.Rules[0].SrcPrefixes, old.Rules[500].SrcPrefixes[0]) {
		t.Fatalf("order %d, interim: %d rules", order, len(interim.Rules))
	}
}

// listHas: a source of a rule in the list, one only of a rule outside
// it, and one of no rule.
func TestRuleIndexListHas(t *testing.T) {
	a, b := rule("100.64.0.2/32", 22), routed("10.0.1.0/24")
	b.SrcPrefixes = pfxs("100.64.0.3/32")
	x := indexRules([]wire.FilterRule{a, b})
	only := x.keys[dstKey{b.Dsts[1], fmt.Sprint(b.Proto)}] // the route's entry: rule b only
	both := x.keys[dstKey{a.Dsts[0], fmt.Sprint(a.Proto)}]
	for _, c := range []struct {
		l    int
		p    string
		want bool
	}{{only, "100.64.0.3/32", true}, {only, "100.64.0.2/32", false}, {only, "100.64.0.9/32", false}, {both, "100.64.0.2/32", true}, {both, "100.64.0.3/32", true}} {
		if got := x.listHas(c.l, pfx(c.p)); got != c.want {
			t.Errorf("list %v has %s: %t", x.lists[c.l], c.p, got)
		}
	}
}
