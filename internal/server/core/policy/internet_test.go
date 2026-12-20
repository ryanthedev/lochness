package policy

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/netaddr"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

var testTailnet = Tailnet{Overlay: pfx("100.64.0.0/10", "fd00::/48"), DNSAddr: netip.MustParseAddr("100.127.255.254")}

// exitNode is node i serving an approved exit offer and routes.
func exitNode(i int, routes ...string) Node {
	n := router(i, routes...)
	n.Exit = true
	return n
}

// covered reports whether one of the rule's destinations holds a.
func covered(r wire.FilterRule, a netip.Addr) bool {
	return slices.ContainsFunc(r.Dsts, func(d wire.NetPortRange) bool { return d.Net.Contains(a) })
}

// overlapping reports whether one of the rule's destinations overlaps p.
func overlapping(r wire.FilterRule, p netip.Prefix) bool {
	return slices.ContainsFunc(r.Dsts, func(d wire.NetPortRange) bool { return d.Net.Overlaps(p) })
}

// DW-7.8 (compile table): a rule from A to "internet" compiles at the
// exit node E to the internet only (public addresses in, the tailnet,
// private, shared and special ranges and E's own route out) plus UDP 53
// to E's IPv4 /32, and A and E see each other; nowhere else; a literal
// prefix meant for a subnet router compiles there and not at E.
func TestP3_DW_7_8_InternetTarget(t *testing.T) {
	a, e, r, other := node(1), exitNode(5, "198.51.100.0/24"), router(6, "192.168.1.0/24"), node(7)
	nodes := []Node{a, e, r, other}
	got, err := Compile(mustParse(t, `{"rules": [
		{"src": ["node:1"], "dst": ["internet"]},
		{"src": ["node:1"], "dst": ["192.168.1.0/24"], "ports": ["80"], "proto": ["tcp"]}]}`), nodes, testTailnet)
	if err != nil {
		t.Fatal(err)
	}
	ce := got[5]
	if len(ce.Filter) != 2 {
		t.Fatalf("E's filter %+v, want the internet rule and its DNS rule", ce.Filter)
	}
	inet, dns := ce.Filter[0], ce.Filter[1]
	if !slices.Equal(inet.SrcPrefixes, a.Addresses) || !slices.Equal(dns.SrcPrefixes, a.Addresses) {
		t.Fatalf("sources %v and %v, want A's addresses", inet.SrcPrefixes, dns.SrcPrefixes)
	}
	for _, in := range []string{"8.8.8.8", "1.1.1.1", "2001:4860::8888", "100.128.0.1", "2600::1"} {
		if !covered(inet, netip.MustParseAddr(in)) {
			t.Errorf("internet does not cover %s", in)
		}
	}
	out := []string{"100.64.0.5/32", "100.64.0.1/32", "100.64.0.7/32", "fd00::5/128", "fd00::/48", "100.127.255.254/32",
		"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7", "198.51.100.0/24"}
	for _, r := range append(netaddr.SpecialIPv4, netaddr.SpecialIPv6...) {
		out = append(out, r.Prefix.String())
	}
	for _, o := range out {
		if overlapping(inet, netip.MustParsePrefix(o)) {
			t.Errorf("internet overlaps %s", o)
		}
	}
	if inet.Proto != nil || dns.Proto[0] != protoUDP || len(dns.Proto) != 1 ||
		!slices.Equal(dns.Dsts, []wire.NetPortRange{{Net: netip.MustParsePrefix("100.64.0.5/32"), Ports: wire.PortRange{First: 53, Last: 53}}}) {
		t.Fatalf("DNS rule %+v, internet proto %v", dns, inet.Proto)
	}
	if !got[1].Sees(5) || !got[5].Sees(1) || got[1].Sees(7) || got[7].Sees(5) {
		t.Fatalf("visibility: A sees %v, E sees %v, other sees %v", seen(got[1], nodes), seen(got[5], nodes), seen(got[7], nodes))
	}
	if len(got[7].Filter) != 0 || len(got[1].Filter) != 0 {
		t.Fatalf("internet compiled at a node without an exit offer: %+v %+v", got[7].Filter, got[1].Filter)
	}
	if want := []wire.FilterRule{{SrcPrefixes: a.Addresses, Dsts: dsts(pfx("192.168.1.0/24"), wire.PortRange{First: 80, Last: 80}), Proto: []int{6}}}; !rulesEqual(got[6].Filter, want) {
		t.Fatalf("router's filter %+v, want %+v", got[6].Filter, want)
	}
	validNetmap(t, ce)
}

func rulesEqual(a, b []wire.FilterRule) bool {
	return slices.EqualFunc(a, b, func(x, y wire.FilterRule) bool {
		return slices.Equal(x.SrcPrefixes, y.SrcPrefixes) && slices.Equal(x.Dsts, y.Dsts) && slices.Equal(x.Proto, y.Proto)
	})
}

// DW-7.8: a literal 0.0.0.0/0 destination is valid (every destination,
// at an exit node its default route too) with a warning naming
// "internet"; "*" and no policy cover an exit node's default routes.
func TestP3_DW_7_8_LiteralDefaultWarned(t *testing.T) {
	p := mustParse(t, `{"rules": [{"src": ["*"], "dst": ["0.0.0.0/0", "tag:x"]}, {"src": ["*"], "dst": ["::/0"]}]}`)
	ws := p.Warnings()
	if len(ws) != 2 || !strings.Contains(ws[0], `rules[0].dst: 0.0.0.0/0 is every destination`) || !strings.Contains(ws[1], `use "internet"`) {
		t.Fatalf("warnings %q", ws)
	}
	if w := mustParse(t, `{"rules": [{"src": ["*"], "dst": ["internet"]}]}`).Warnings(); len(w) != 0 {
		t.Fatalf("internet warned: %q", w)
	}
	if w := (&Policy{Rules: []Rule{{Src: []string{"x"}}}}).Warnings(); w != nil {
		t.Fatalf("an invalid policy warned: %q", w)
	}
	e, plain := exitNode(5, "198.51.100.0/24"), node(1)
	got, err := Compile(p, []Node{plain, e}, testTailnet)
	if err != nil {
		t.Fatal(err)
	}
	if d := dstNets(got[5]); !slices.Contains(d, "0.0.0.0/0") || !slices.Contains(d, "::/0") || !slices.Contains(d, "198.51.100.0/24") {
		t.Fatalf("E's destinations %v", d)
	}
	if d := dstNets(got[1]); !slices.Equal(d, []string{"100.64.0.1/32", "fd00::1/128"}) {
		t.Fatalf("a plain node's destinations %v", d)
	}
	for _, doc := range []string{`{"rules": [{"src": ["*"], "dst": ["*"]}]}`, ""} {
		var pol *Policy
		if doc != "" {
			pol = mustParse(t, doc)
		}
		got, err := Compile(pol, []Node{plain, e}, testTailnet)
		if err != nil {
			t.Fatal(err)
		}
		d := dstNets(got[5])
		slices.Sort(d)
		if !slices.Equal(d, []string{"0.0.0.0/0", "100.64.0.5/32", "198.51.100.0/24", "::/0", "fd00::5/128"}) {
			t.Fatalf("policy %q: E's destinations %v", doc, d)
		}
	}
}

// DW-7.8: the worst case of the "internet" complement fits the wire: the
// fixed lists, a /30 pool in public space, the /48, the DNS address and
// the per-node cap of approved routes on E (all but the exit pair, as
// single addresses spread over the space, the longest exclusions),
// with all ports. Measured: TestP3_DW_7_8_WorstCaseFitsTheWire logs the
// count (about 5000 prefixes).
func TestP3_DW_7_8_WorstCaseFitsTheWire(t *testing.T) {
	var routes []string
	for i := range wire.MaxAdvertiseRoutes - 2 {
		if i%2 == 0 {
			routes = append(routes, fmt.Sprintf("%d.%d.7.9/32", 11+i*3, i))
		} else {
			routes = append(routes, fmt.Sprintf("2%03x:%x::9/128", i*7, i))
		}
	}
	e := exitNode(5, routes...)
	e.Addresses = pfx("44.0.0.1/32", "fd00::5/128")
	tn := Tailnet{Overlay: pfx("44.0.0.0/30", "fd00:1:2::/48"), DNSAddr: netip.MustParseAddr("44.0.0.2")}
	got, err := Compile(mustParse(t, `{"rules": [{"src": ["*"], "dst": ["internet"]}]}`), []Node{node(1), e}, tn)
	if err != nil {
		t.Fatal(err)
	}
	c := got[5]
	if c.Dropped != 0 || len(c.Filter) != 2 {
		t.Fatalf("dropped %d, filter %d rules", c.Dropped, len(c.Filter))
	}
	n := len(c.Filter[0].Dsts)
	t.Logf("worst-case internet destinations: %d of %d", n, wire.MaxNetmapFilterDsts)
	if n > wire.MaxNetmapFilterDsts-1 || n < 4000 {
		t.Fatalf("%d destinations", n)
	}
	for _, r := range routes {
		if overlapping(c.Filter[0], netip.MustParsePrefix(r)) {
			t.Fatalf("internet covers E's route %s", r)
		}
	}
	validNetmap(t, c)
}

// Ports multiply the internet's prefixes: a grant on many ports that
// does not fit the budget is dropped (denied), counted.
func TestP3_InternetOverBudgetDropped(t *testing.T) {
	var routes []string
	for i := range 40 {
		routes = append(routes, fmt.Sprintf("2%03x:%x::9/128", i*7, i))
	}
	e := exitNode(5, routes...)
	ports := make([]string, MaxPorts)
	for i := range ports {
		ports[i] = fmt.Sprint(1000 + i)
	}
	got, err := Compile(mustParse(t, `{"rules": [{"src": ["*"], "dst": ["internet"], "ports": ["`+strings.Join(ports, `","`)+`"]}]}`), []Node{e}, testTailnet)
	if err != nil {
		t.Fatal(err)
	}
	if c := got[5]; c.Dropped != 1 || len(c.Filter) != 0 {
		t.Fatalf("dropped %d, filter %+v", c.Dropped, c.Filter)
	}
}

func TestSubtract(t *testing.T) {
	for _, tc := range []struct {
		p    string
		ex   []string
		want []string
	}{
		{"0.0.0.0/0", nil, []string{"0.0.0.0/0"}},
		{"0.0.0.0/0", []string{"0.0.0.0/0"}, nil},
		{"10.0.0.0/8", []string{"0.0.0.0/0"}, nil},
		{"0.0.0.0/0", []string{"::/0"}, []string{"0.0.0.0/0"}},
		{"0.0.0.0/0", []string{"128.0.0.0/1"}, []string{"0.0.0.0/1"}},
		{"0.0.0.0/0", []string{"64.0.0.0/2"}, []string{"0.0.0.0/2", "128.0.0.0/1"}},
		{"10.0.0.0/30", []string{"10.0.0.1/32"}, []string{"10.0.0.0/32", "10.0.0.2/31"}},
		{"::/0", []string{"8000::/1", "::/1"}, nil},
	} {
		var got []string
		for _, p := range subtract(nil, netip.MustParsePrefix(tc.p), pfx(tc.ex...)) {
			got = append(got, p.String())
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s minus %v = %v, want %v", tc.p, tc.ex, got, tc.want)
		}
	}
}

// DW-7.8: "internet" is not a tag name (nodes and pre-auth keys).
func TestP3_DW_7_8_InternetNotATag(t *testing.T) {
	if _, err := CheckTags([]string{"tag:internet"}); err == nil || !strings.Contains(err.Error(), `"internet" is reserved`) {
		t.Fatalf("CheckTags: %v", err)
	}
}

// An exit node without an IPv4 overlay address has no DNS endpoint: the
// internet rule alone.
func TestInternetWithoutIPv4NoDNSRule(t *testing.T) {
	e := exitNode(5)
	e.Addresses = pfx("fd00::5/128")
	got, err := Compile(mustParse(t, `{"rules": [{"src": ["*"], "dst": ["internet"]}]}`), []Node{e}, testTailnet)
	if err != nil {
		t.Fatal(err)
	}
	if f := got[5].Filter; len(f) != 1 || f[0].Proto != nil {
		t.Fatalf("filter %+v", f)
	}
}

// Review major 4: a rule naming "internet" and a tag compiles, at an exit
// node with that tag, to the internet prefixes and the node's own
// addresses (the tag's part did not replace the internet set).
func TestP3F_4_InternetAndTagAtExitNode(t *testing.T) {
	a := node(1)
	e := exitNode(5)
	e.Tags = []string{"tag:x"}
	got, err := Compile(mustParse(t, `{"rules": [{"src": ["node:1"], "dst": ["internet", "tag:x"]}]}`), []Node{a, e}, testTailnet)
	if err != nil {
		t.Fatal(err)
	}
	f := got[5].Filter
	if len(f) != 2 || !covered(f[0], netip.MustParseAddr("8.8.8.8")) || !covered(f[0], e.Addresses[0].Addr()) {
		t.Fatalf("E's filter %+v: want the internet and E's own addresses", f)
	}
}

// Review major 5: an exit node's filter never exceeds wire.MaxFilterRules.
// A 1024-rule policy whose "internet" grant compiles to two wire rules at
// the exit node drops the last rule there (counted, named in
// DroppedText), so the netmap still validates.
func TestP3F_5_RuleCountBudget(t *testing.T) {
	a, e := node(1), exitNode(5)
	var rules []string
	rules = append(rules, `{"src": ["node:1"], "dst": ["internet"]}`)
	for p := 1; len(rules) < MaxRules; p++ {
		rules = append(rules, fmt.Sprintf(`{"src": ["node:1"], "dst": ["node:5"], "ports": ["%d"], "proto": ["tcp"]}`, p))
	}
	got, err := Compile(mustParse(t, `{"rules": [`+strings.Join(rules, ",")+`]}`), []Node{a, e}, testTailnet)
	if err != nil {
		t.Fatal(err)
	}
	c := got[5]
	if len(c.Filter) != wire.MaxFilterRules || c.Dropped != 1 || c.RuleDropped != 1 || c.SrcDropped != 0 ||
		!strings.Contains(c.DroppedText(), "1 over the budget of 1024 packet filter rules") || strings.Contains(c.DroppedText(), "destinations") {
		t.Fatalf("%d wire rules, dropped %d (rules %d): %q", len(c.Filter), c.Dropped, c.RuleDropped, c.DroppedText())
	}
	if err := (wire.MapResponse{Self: wire.Node{ID: 5}, PacketFilter: c.Filter}).Validate(); err != nil && strings.Contains(err.Error(), "packet filter") {
		t.Fatalf("E's netmap: %v", err)
	}
}
