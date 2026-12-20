package policy

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

var (
	localOverlay = pfx("100.64.0.0/10", "fd00::/48")
	bobPrefix    = netip.MustParsePrefix("fd44:5555:6666::/48")
	bobNode      = netip.MustParseAddr("fd44:5555:6666::6440:1") // an imported node's address
)

func mustLinkRule(t *testing.T, link string, r Rule) LinkRule {
	t.Helper()
	lr, err := ParseLinkRule(link, r)
	if err != nil {
		t.Fatalf("ParseLinkRule(%s, %+v): %v", link, r, err)
	}
	return lr
}

// bob is the link "bob" exporting tags, with rules.
func bob(t *testing.T, export []string, rules ...Rule) Link {
	l := Link{Name: "bob", Prefix: bobPrefix, Export: export}
	for _, r := range rules {
		l.Rules = append(l.Rules, mustLinkRule(t, "bob", r))
	}
	return l
}

// admits reports whether c's filter accepts a packet from src to dst:port
// with protocol proto, as the node's filter matches.
func admits(c Compiled, src, dst netip.Addr, port uint16, proto int) bool {
	for _, r := range c.Filter {
		if !slices.ContainsFunc(r.SrcPrefixes, func(p netip.Prefix) bool { return p.Contains(src) }) {
			continue
		}
		if len(r.Proto) > 0 && !slices.Contains(r.Proto, proto) {
			continue
		}
		for _, d := range r.Dsts {
			if d.Net.Contains(dst) && d.Ports.First <= port && port <= d.Ports.Last {
				return true
			}
		}
	}
	return false
}

func compileFor(t *testing.T, p *Policy, nodes []Node, links ...Link) map[uint64]Compiled {
	t.Helper()
	got, err := Compile(p, nodes, Tailnet{Overlay: localOverlay, Links: links})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestP7_1_ParseLinkRule(t *testing.T) {
	in := mustLinkRule(t, "bob", Rule{Src: []string{"link:bob"}, Dst: []string{"tag:web", "node:3", "tag:web"}, Ports: []string{"443"}})
	if !in.in || len(in.local) != 2 || len(in.ports) != 1 || !slices.Equal(in.proto, []int{ProtoTCP, ProtoUDP}) {
		t.Fatalf("inbound rule: %+v", in)
	}
	out := mustLinkRule(t, "bob", Rule{Src: []string{"*"}, Dst: []string{"link:bob"}})
	if out.in || len(out.local) != 1 || out.ports != nil {
		t.Fatalf("outbound rule: %+v", out)
	}
	many := make([]string, MaxSelectors+1)
	for i := range many {
		many[i] = "*"
	}
	for _, tc := range []struct {
		link string
		r    Rule
		want string
	}{
		{"Bob", Rule{Src: []string{"link:Bob"}, Dst: []string{"*"}}, "link name"},
		{"internet", Rule{Src: []string{"link:internet"}, Dst: []string{"*"}}, "reserved"},
		{"bob", Rule{Src: []string{"link:bob"}, Dst: []string{"link:bob"}}, "both are link:bob"},
		{"bob", Rule{Src: []string{"*"}, Dst: []string{"tag:a"}}, `must be exactly "link:bob"`},
		{"bob", Rule{Src: []string{"link:bob", "*"}, Dst: []string{"tag:a"}}, `must be exactly "link:bob"`},
		{"bob", Rule{Src: []string{"link:alice"}, Dst: []string{"*"}}, `must be exactly "link:bob"`},
		{"bob", Rule{Src: []string{"link:bob"}, Dst: []string{"*"}, Comment: "x"}, "comment"},
		{"bob", Rule{Src: []string{"link:bob"}}, "dst: empty"},
		{"bob", Rule{Src: many, Dst: []string{"link:bob"}}, "src: 257 selectors"},
		{"bob", Rule{Src: []string{"tag:a", "link:alice"}, Dst: []string{"link:bob"}}, `src[1]: "link:alice": one side`},
		{"bob", Rule{Src: []string{"link:bob"}, Dst: []string{"tag:"}}, "dst[0]"},
		{"bob", Rule{Src: []string{"link:bob"}, Dst: []string{"10.0.0.0/8"}}, "takes *, tag:NAME and node:ID"},
		{"bob", Rule{Src: []string{"link:bob"}, Dst: []string{"group:a"}}, "dst[0]"},
		{"bob", Rule{Src: []string{"link:bob"}, Dst: []string{"internet"}}, "takes *, tag:NAME and node:ID"},
		{"bob", Rule{Src: []string{"link:bob"}, Dst: []string{"*"}, Ports: []string{"0"}}, "ports[0]"},
		{"bob", Rule{Src: []string{"link:bob"}, Dst: []string{"*"}, Proto: []string{"gre"}}, "proto[0]"},
	} {
		_, err := ParseLinkRule(tc.link, tc.r)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("ParseLinkRule(%s, %+v) = %v, want an error with %q", tc.link, tc.r, err, tc.want)
		}
	}
	// link:NAME is never a policy selector.
	if _, err := Parse([]byte(`{"rules": [{"src": ["link:bob"], "dst": ["*"]}]}`)); err == nil || !strings.Contains(err.Error(), "link rules") {
		t.Fatalf("policy with link:bob: %v", err)
	}
}

// "*" sources and no policy never admit an imported node once a link
// exists, while every local source stays admitted; without links "*"
// is still 0/0 and ::/0.
func TestP7_1_StarAndNoPolicyExcludeLinkedNetworks(t *testing.T) {
	nodes := []Node{node(1), node(2), router(3, "fd44::/16", "10.9.0.0/16")}
	star := mustParse(t, `{"rules": [{"src": ["*"], "dst": ["*"]}]}`)
	sources := []string{"100.64.0.2", "fd00::2", "8.8.8.8", "2001:db8::1", "fd44:1::1", "10.9.0.1"}
	for name, p := range map[string]*Policy{"no policy": nil, "star": star} {
		c := compileFor(t, p, nodes, bob(t, nil))[1]
		dst := netip.MustParseAddr("fd00::1")
		if admits(c, bobNode, dst, 22, ProtoTCP) {
			t.Errorf("%s: an imported node is admitted: %v", name, c.Filter)
		}
		for _, s := range sources {
			if !admits(c, netip.MustParseAddr(s), dst, 22, ProtoTCP) {
				t.Errorf("%s: local or internet source %s is not admitted: %v", name, s, c.Filter)
			}
		}
		if n := len(compileFor(t, p, nodes[:2], bob(t, nil))[1].Filter[0].SrcPrefixes); n != 9 {
			t.Errorf("%s: %d source prefixes for * without local ULA routes, want 9", name, n)
		}
		if c.SeesLink("bob") || c.Sees(2) != true {
			t.Errorf("%s: sees bob %v, sees node 2 %v", name, c.SeesLink("bob"), c.Sees(2))
		}
	}
	// No link: unchanged.
	if c := compileFor(t, star, nodes)[1]; !slices.Equal(c.Filter[0].SrcPrefixes, anyAddr) {
		t.Fatalf("without links * compiles to %v", c.Filter[0].SrcPrefixes)
	}
}

// A literal source prefix that covers a linked /48 is clipped.
func TestP7_1_LiteralSourcesClipped(t *testing.T) {
	p := mustParse(t, `{"rules": [{"src": ["fd00::/8", "10.0.0.0/8"], "dst": ["node:1"]}]}`)
	c := compileFor(t, p, []Node{node(1)}, bob(t, nil))[1]
	dst := netip.MustParseAddr("fd00::1")
	if admits(c, bobNode, dst, 1, ProtoUDP) || !admits(c, netip.MustParseAddr("fd44:1::1"), dst, 1, ProtoUDP) || !admits(c, netip.MustParseAddr("10.1.2.3"), dst, 1, ProtoUDP) {
		t.Fatalf("clipped literal: %v", c.Filter)
	}
}

// A link:NAME source compiles to the peer's /48 at the exported members
// its rule names, on its ports; out rules only grant visibility; a link
// without rules, and an unexported member, get nothing.
func TestP7_1_LinkRulesCompile(t *testing.T) {
	nodes := []Node{node(1, "tag:web", "tag:x"), node(2, "tag:laptop"), node(3, "tag:web"), {ID: 4, Tags: []string{"tag:x", "tag:web"}, Addresses: pfx("100.64.0.4/32")}}
	web := Rule{Src: []string{"link:bob"}, Dst: []string{"tag:web"}, Ports: []string{"443"}}
	laptops := Rule{Src: []string{"node:2"}, Dst: []string{"link:bob"}}
	for _, p := range []*Policy{nil, mustParse(t, `{"rules": [{"src": ["*"], "dst": ["*"]}]}`), mustParse(t, `{"rules": []}`)} {
		// node 3 carries tag:web but is not exported (tag:x is).
		got := compileFor(t, p, nodes, bob(t, []string{"tag:laptop", "tag:x"}, web, laptops), Link{Name: "carol", Prefix: netip.MustParsePrefix("fd77::/48"), Export: []string{"tag:web"}})
		n1 := got[1]
		if !n1.SeesLink("bob") || !admits(n1, bobNode, netip.MustParseAddr("fd00::1"), 443, ProtoTCP) {
			t.Errorf("policy %v: node 1 is not reachable on 443 from bob: %v", p, n1.Filter)
		}
		if admits(n1, bobNode, netip.MustParseAddr("fd00::1"), 22, ProtoTCP) || admits(n1, bobNode, netip.MustParseAddr("100.64.0.1"), 443, ProtoTCP) {
			t.Errorf("policy %v: node 1 admits bob beyond the rule: %v", p, n1.Filter)
		}
		var linkRule *wire.FilterRule
		for i, r := range n1.Filter {
			if slices.Equal(r.SrcPrefixes, []netip.Prefix{bobPrefix}) {
				linkRule = &n1.Filter[i]
			}
		}
		if linkRule == nil || len(linkRule.Dsts) != 1 || linkRule.Dsts[0].Net != netip.MustParsePrefix("fd00::1/128") {
			t.Errorf("policy %v: link:bob does not compile to its /48 at node 1's IPv6 address: %v", p, n1.Filter)
		}
		if n1.SeesLink("carol") || n1.SeesLink("nobody") {
			t.Errorf("policy %v: node 1 sees carol, which has no rules", p)
		}
		n2 := got[2]
		if !n2.SeesLink("bob") || admits(n2, bobNode, netip.MustParseAddr("fd00::2"), 443, ProtoTCP) {
			t.Errorf("policy %v: laptop: sees %v, filter %v", p, n2.SeesLink("bob"), n2.Filter)
		}
		n3 := got[3]
		if n3.SeesLink("bob") || admits(n3, bobNode, netip.MustParseAddr("fd00::3"), 443, ProtoTCP) {
			t.Errorf("policy %v: an unexported member sees or admits bob: %v", p, n3.Filter)
		}
		if n4 := got[4]; !n4.SeesLink("bob") || slices.ContainsFunc(n4.Filter, func(r wire.FilterRule) bool { return slices.Contains(r.SrcPrefixes, bobPrefix) }) {
			t.Errorf("policy %v: an IPv4-only member: %v", p, n4.Filter)
		}
	}
	if (Compiled{}).SeesLink("bob") {
		t.Fatal("the zero Compiled sees a link")
	}
}

// Link rules go through the netmap's filter budgets: past
// wire.MaxFilterRules a link rule is dropped (denied) and counted, and
// Overflow reports it.
func TestP7_1_LinkRulesCountAgainstBudgets(t *testing.T) {
	p := &Policy{}
	for range MaxRules {
		p.Rules = append(p.Rules, Rule{Src: []string{"*"}, Dst: []string{"*"}})
	}
	r, err := Resolve(p, []Node{node(1, "tag:a")}, Tailnet{Overlay: localOverlay,
		Links: []Link{bob(t, []string{"tag:a"}, Rule{Src: []string{"link:bob"}, Dst: []string{"*"}})}})
	if err != nil {
		t.Fatal(err)
	}
	c := r.For(1)
	if c.Dropped != 1 || c.RuleDropped != 1 || admits(c, bobNode, netip.MustParseAddr("fd00::1"), 1, ProtoTCP) {
		t.Fatalf("dropped %d (rule %d), admits bob %v", c.Dropped, c.RuleDropped, admits(c, bobNode, netip.MustParseAddr("fd00::1"), 1, ProtoTCP))
	}
	if _, _, over := r.Overflow(); !over {
		t.Fatal("Overflow misses the dropped link rule")
	}
}

// Filters are inbound only: an outbound rule (dst link:NAME) only lets
// its local side see the link's nodes, so ports or protocols on it would
// restrict nothing (the peer's server enforces its own). It is refused.
func TestP7_1_OutboundRuleRefusesPortsAndProto(t *testing.T) {
	for _, r := range []Rule{
		{Src: []string{"*"}, Dst: []string{"link:bob"}, Ports: []string{"443"}},
		{Src: []string{"tag:a"}, Dst: []string{"link:bob"}, Proto: []string{"tcp"}},
		{Src: []string{"tag:a"}, Dst: []string{"link:bob"}, Ports: []string{"443"}, Proto: []string{"tcp"}},
	} {
		if _, err := ParseLinkRule("bob", r); err == nil || !strings.Contains(err.Error(), "inbound") {
			t.Errorf("ParseLinkRule(bob, %+v) = %v, want a refusal naming inbound filters", r, err)
		}
	}
	// Inbound rules keep their ports and protocols.
	if in := mustLinkRule(t, "bob", Rule{Src: []string{"link:bob"}, Dst: []string{"*"}, Ports: []string{"443"}, Proto: []string{"tcp"}}); len(in.ports) != 1 {
		t.Fatalf("inbound rule lost its ports: %+v", in)
	}
}

// An exit node forwards what its filter admits: once a link exists, no
// policy, "*" and a literal ::/0 destination at an exit node admit the
// internet (v4 and v6) and the local overlay, never a linked /48 (a
// local node would otherwise reach the linked network through the exit
// node, bypassing exports and link rules). Without links nothing changes.
func TestP7_1_ExitNodeIsNoTransitIntoLinks(t *testing.T) {
	nodes := []Node{node(1), exitNode(2)}
	exit := netip.MustParseAddr("fd00::2")
	src := netip.MustParseAddr("fd00::1")
	policies := map[string]*Policy{
		"no policy": nil,
		"star":      mustParse(t, `{"rules": [{"src": ["*"], "dst": ["*"]}]}`),
		"literal":   mustParse(t, `{"rules": [{"src": ["*"], "dst": ["::/0", "0.0.0.0/0"]}]}`),
	}
	for name, p := range policies {
		c := compileFor(t, p, nodes, bob(t, nil))[2]
		if admits(c, src, bobNode, 22, ProtoTCP) {
			t.Errorf("%s: the exit node forwards into the linked /48: %v", name, c.Filter)
		}
		for _, d := range []string{"2001:db8::1", "8.8.8.8", "fd00::2"} {
			if !admits(c, src, netip.MustParseAddr(d), 22, ProtoTCP) {
				t.Errorf("%s: the exit node does not admit %s: %v", name, d, c.Filter)
			}
		}
		if !admits(c, src, exit, 22, ProtoTCP) {
			t.Errorf("%s: the exit node's own address is not admitted", name)
		}
		// Without a link the exit node's default route is whole.
		if c := compileFor(t, p, nodes)[2]; !admits(c, src, bobNode, 22, ProtoTCP) {
			t.Errorf("%s: without links the exit node lost ::/0: %v", name, c.Filter)
		}
	}
}

// node:ID in the range imported nodes get is refused: no stored node
// ever has such an ID.
func TestP7_1_NodeIDInImportedRangeRefused(t *testing.T) {
	if _, err := Parse([]byte(`{"rules": [{"src": ["node:4611686018427387904"], "dst": ["*"]}]}`)); err == nil || !strings.Contains(err.Error(), "imported") {
		t.Fatalf("node:1<<62: %v", err)
	}
	if _, err := Parse([]byte(`{"rules": [{"src": ["node:4611686018427387903"], "dst": ["*"]}]}`)); err != nil {
		t.Fatalf("node:1<<62-1: %v", err)
	}
}

// LinkMembers lists exactly the nodes SeesLink is true for, under any
// policy, without compiling them; a link without rules or unknown to
// the tailnet has none.
func TestP7_4_LinkMembers(t *testing.T) {
	nodes := []Node{node(1, "tag:web", "tag:x"), node(2, "tag:laptop"), node(3, "tag:web"), node(4, "tag:x")}
	web := Rule{Src: []string{"link:bob"}, Dst: []string{"tag:web"}, Ports: []string{"443"}}
	laptops := Rule{Src: []string{"node:2"}, Dst: []string{"link:bob"}}
	links := []Link{bob(t, []string{"tag:laptop", "tag:x"}, web, laptops), {Name: "carol", Prefix: netip.MustParsePrefix("fd77::/48"), Export: []string{"tag:web"}}}
	for _, p := range []*Policy{nil, mustParse(t, `{"rules": []}`)} {
		r, err := Resolve(p, nodes, Tailnet{Overlay: localOverlay, Links: links})
		if err != nil {
			t.Fatal(err)
		}
		if got := r.LinkMembers("bob"); !slices.Equal(got, []uint64{1, 2}) {
			t.Errorf("policy %v: bob's members %v, want [1 2]", p, got)
		}
		for _, id := range []uint64{1, 2, 3, 4} {
			if sees := r.For(id).SeesLink("bob"); sees != slices.Contains(r.LinkMembers("bob"), id) {
				t.Errorf("policy %v: node %d: SeesLink %v disagrees with LinkMembers", p, id, sees)
			}
		}
		if got := r.LinkMembers("carol"); got != nil {
			t.Errorf("carol (no rules) has members %v", got)
		}
		if got := r.LinkMembers("nobody"); got != nil {
			t.Errorf("an unknown link has members %v", got)
		}
	}
}

// Plan 7 Phase 5: a literal prefix overlapping a linked /48 warns, in
// src and dst, once per link; a default route, a prefix elsewhere and a
// prefix inside the local overlay do not; an invalid policy has none.
func TestP7_5_PolicyLinkWarnings(t *testing.T) {
	carol := Link{Name: "carol", Prefix: netip.MustParsePrefix("fd77::/48")}
	p, err := Parse([]byte(`{"rules": [
		{"src": ["fd44:5555::/32", "::/0", "10.0.0.0/8"], "dst": ["*"]},
		{"src": ["*"], "dst": ["fd00::/8", "0.0.0.0/0", "fd44:5555:6666::5"]},
		{"src": ["fd00::1"], "dst": ["tag:x"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	got := p.LinkWarnings([]Link{bob(t, nil), carol})
	want := []string{
		"rules[0].src: fd44:5555::/32 overlaps link bob's fd44:5555:6666::/48",
		"rules[1].dst: fd00::/8 overlaps link bob's",
		"rules[1].dst: fd00::/8 overlaps link carol's fd77::/48",
		"rules[1].dst: fd44:5555:6666::5/128 overlaps link bob's",
	}
	if len(got) != len(want) {
		t.Fatalf("warnings %q, want %d", got, len(want))
	}
	for i, w := range want {
		if !strings.HasPrefix(got[i], w) || !strings.Contains(got[i], "link allow") {
			t.Errorf("warning %d: %q, want %q...", i, got[i], w)
		}
	}
	if w := p.LinkWarnings(nil); w != nil {
		t.Errorf("no links: %q", w)
	}
	if w := (&Policy{Rules: []Rule{{Src: []string{"bad selector"}}}}).LinkWarnings([]Link{carol}); w != nil {
		t.Errorf("an invalid policy: %q", w)
	}
}

// Plan 7 Phase 5: a link's own warnings: exports without rules, rules
// without exports, and a rule naming (by tag or ID) nodes that are not
// exported; "*" and exported nodes do not warn, nor a well-formed link.
func TestP7_5_LinkWarnings(t *testing.T) {
	nodes := []Node{{ID: 1, Tags: []string{"tag:web", "tag:x"}}, {ID: 2, Tags: []string{"tag:web"}}, {ID: 3, Tags: []string{"tag:laptop"}},
		{ID: 4, Tags: []string{"tag:many"}}, {ID: 5, Tags: []string{"tag:many"}}, {ID: 6, Tags: []string{"tag:many"}}, {ID: 7, Tags: []string{"tag:many"}}}
	in := func(dst ...string) Rule { return Rule{Src: []string{"link:bob"}, Dst: dst} }
	out := func(src ...string) Rule { return Rule{Src: src, Dst: []string{"link:bob"}} }
	for _, c := range []struct {
		name string
		link Link
		want []string
	}{
		{"fine", bob(t, []string{"tag:x"}, in("tag:x"), out("*"), out("node:1")), nil},
		{"nothing at all", bob(t, nil), nil},
		{"exports, no rules", bob(t, []string{"tag:x", "tag:y"}), []string{"link bob exports tag:x,tag:y but has no rules: nothing crosses it (link allow bob)"}},
		{"rules, no exports", bob(t, nil, in("tag:web")), []string{"link bob has rules but exports nothing: no local node takes part, so nothing crosses it (link export bob TAGS)"}},
		{"unexported members", bob(t, []string{"tag:x"}, in("tag:web", "node:3", "*"), out("tag:many"), out("node:9")), []string{
			"link bob rule 1: tag:web names node:2, not exported to bob, so not taking part (export one of its tags: link export bob)",
			"link bob rule 1: node:3 names node:3, not exported to bob, so not taking part (export one of its tags: link export bob)",
			"link bob rule 2: tag:many names node:4, node:5, node:6 and 1 more, not exported to bob, so not taking part (export one of its tags: link export bob)",
		}},
	} {
		if got := c.link.Warnings(nodes); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// Plan 7 final review 4 (Opus): a new link may not be named after a
// top-level domain (two letters, or a common generic or special-use
// one), since its name is the last label before the MagicDNS suffix of
// every name it imports; a name with a digit or of another length
// passes, and a stored link's name is still valid (CheckLinkName).
func TestP7_5_CheckNewLinkName(t *testing.T) {
	for _, name := range []string{"com", "io", "us", "dev", "local", "internal", "onion"} {
		if err := CheckNewLinkName(name); err == nil || !strings.Contains(err.Error(), "top-level domain") {
			t.Errorf("%s: %v", name, err)
		}
		if err := CheckLinkName(name); err != nil {
			t.Errorf("stored %s: %v", name, err)
		}
	}
	for _, name := range []string{"a", "b1", "9z", "bob", "alice-home"} {
		if err := CheckNewLinkName(name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := CheckNewLinkName("Bad"); err == nil || strings.Contains(err.Error(), "top-level") {
		t.Errorf("a bad label: %v", err)
	}
}
