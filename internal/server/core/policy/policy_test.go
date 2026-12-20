package policy

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

func pfx(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, p := range s {
		out[i] = netip.MustParsePrefix(p)
	}
	return out
}

// node i has 100.64.0.i/32 and fd00::i/128, and tags.
func node(i int, tags ...string) Node {
	return Node{ID: uint64(i), Tags: tags, Addresses: pfx(fmt.Sprintf("100.64.0.%d/32", i), fmt.Sprintf("fd00::%x/128", i))}
}

func mustParse(t *testing.T, doc string) *Policy {
	t.Helper()
	p, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("Parse(%s): %v", doc, err)
	}
	return p
}

func dsts(addrs []netip.Prefix, ports ...wire.PortRange) []wire.NetPortRange {
	if len(ports) == 0 {
		ports = allPorts
	}
	return netPorts(addrs, ports)
}

// seen lists the peers c sees among nodes.
func seen(c Compiled, nodes []Node) []uint64 {
	var out []uint64
	for _, n := range nodes {
		if c.Sees(n.ID) {
			out = append(out, n.ID)
		}
	}
	return out
}

// validNetmap checks the compiled filter and SSH grants pass the node's
// wire check.
func validNetmap(t *testing.T, c Compiled) {
	t.Helper()
	nm := wire.MapResponse{Self: wire.Node{NodeKey: keys.NodePublicFromRaw32([32]byte{1})}, PacketFilter: c.Filter, SSH: c.SSH}
	if err := nm.Validate(); err != nil {
		t.Fatalf("compiled filter fails wire validation: %v", err)
	}
}

// DW-3.1: table-driven compile: groups, tags, a missing group, no policy
// = allow-all, default deny with a policy, destinations = the node's own
// addresses (IPv4 and IPv6), ports and protocols, visibility both ways.
func TestP3_DW_3_1_Compile(t *testing.T) {
	nodes := []Node{node(1, "tag:dev"), node(2, "tag:web"), node(3), node(4, "tag:dev", "tag:web")}
	n := map[int]Node{}
	for _, x := range nodes {
		n[int(x.ID)] = x
	}
	type want struct {
		filter []wire.FilterRule
		sees   []uint64
	}
	for _, tc := range []struct {
		name string
		doc  string // "" = no policy
		want map[uint64]want
	}{
		{name: "no policy allows all", doc: "", want: map[uint64]want{
			1: {[]wire.FilterRule{{SrcPrefixes: anyAddr, Dsts: dsts(n[1].Addresses)}}, []uint64{2, 3, 4}},
			3: {[]wire.FilterRule{{SrcPrefixes: anyAddr, Dsts: dsts(n[3].Addresses)}}, []uint64{1, 2, 4}},
		}},
		{name: "a policy without rules denies all", doc: `{}`, want: map[uint64]want{
			1: {nil, nil}, 2: {nil, nil}, 3: {nil, nil}, 4: {nil, nil},
		}},
		{name: "empty rule list denies all", doc: `{"rules": []}`, want: map[uint64]want{1: {nil, nil}, 3: {nil, nil}}},
		{name: "tags, one way, ports", doc: `{"rules": [{"src": ["tag:dev"], "dst": ["tag:web"], "ports": ["22", "8000-8099"]}]}`, want: map[uint64]want{
			// 2 accepts from both dev nodes on tcp/udp 22 and 8000-8099.
			2: {[]wire.FilterRule{{SrcPrefixes: pfx("100.64.0.1/32", "100.64.0.4/32", "fd00::1/128", "fd00::4/128"),
				Dsts: dsts(n[2].Addresses, wire.PortRange{First: 22, Last: 22}, wire.PortRange{First: 8000, Last: 8099}), Proto: []int{ProtoTCP, ProtoUDP}}}, []uint64{1, 4}},
			// 1 is a source only: no inbound rule, but it sees 2 and 4.
			1: {nil, []uint64{2, 4}},
			3: {nil, nil},
		}},
		{name: "groups of node IDs and tags", doc: `{"groups": {"group:ops": ["node:3", "tag:web"]}, "rules": [{"src": ["group:ops"], "dst": ["node:1"], "proto": ["icmp"], "comment": "ops ping"}]}`, want: map[uint64]want{
			1: {[]wire.FilterRule{{SrcPrefixes: pfx("100.64.0.2/32", "100.64.0.3/32", "100.64.0.4/32", "fd00::2/128", "fd00::3/128", "fd00::4/128"),
				Dsts: dsts(n[1].Addresses), Proto: []int{ProtoICMP, ProtoICMPv6}}}, []uint64{2, 3, 4}},
			3: {nil, []uint64{1}},
		}},
		{name: "star source is any address, star destination every node", doc: `{"rules": [{"src": ["*"], "dst": ["*"], "proto": ["tcp", "udp", "tcp"]}]}`, want: map[uint64]want{
			3: {[]wire.FilterRule{{SrcPrefixes: anyAddr, Dsts: dsts(n[3].Addresses), Proto: []int{ProtoTCP, ProtoUDP}}}, []uint64{1, 2, 4}},
		}},
		{name: "IPv6 prefix destination takes only the addresses inside it", doc: `{"rules": [{"src": ["100.64.0.3"], "dst": ["fd00::/112"], "ports": ["*"]}]}`, want: map[uint64]want{
			1: {[]wire.FilterRule{{SrcPrefixes: pfx("100.64.0.3/32"), Dsts: dsts(pfx("fd00::1/128"))}}, []uint64{3}},
			3: {[]wire.FilterRule{{SrcPrefixes: pfx("100.64.0.3/32"), Dsts: dsts(pfx("fd00::3/128"))}}, []uint64{1, 2, 4}},
		}},
		{name: "a source matching no node compiles to no rule", doc: `{"rules": [{"src": ["node:99", "tag:nobody"], "dst": ["*"]}]}`, want: map[uint64]want{
			1: {nil, nil},
		}},
		{name: "literal non-node source prefixes, sorted", doc: `{"rules": [{"src": ["10.0.0.0/16", "10.0.0.0/8", "10.0.0.0/16"], "dst": ["node:2"]}]}`, want: map[uint64]want{
			2: {[]wire.FilterRule{{SrcPrefixes: pfx("10.0.0.0/8", "10.0.0.0/16"), Dsts: dsts(n[2].Addresses)}}, nil},
		}},
		{name: "an untagged node is not matched by a tag", doc: `{"rules": [{"src": ["tag:dev"], "dst": ["tag:dev"]}]}`, want: map[uint64]want{
			3: {nil, nil},
			1: {[]wire.FilterRule{{SrcPrefixes: pfx("100.64.0.1/32", "100.64.0.4/32", "fd00::1/128", "fd00::4/128"), Dsts: dsts(n[1].Addresses)}}, []uint64{4}},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var p *Policy
			if tc.doc != "" {
				p = mustParse(t, tc.doc)
			}
			got, err := Compile(p, nodes, Tailnet{})
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(nodes) {
				t.Fatalf("%d nodes compiled, want %d", len(got), len(nodes))
			}
			for _, c := range got {
				validNetmap(t, c)
			}
			for id, w := range tc.want {
				c := got[id]
				if !sameFilter(c.Filter, w.filter) {
					t.Errorf("node %d filter:\n got %+v\nwant %+v", id, c.Filter, w.filter)
				}
				if s := seen(c, nodes); !slices.Equal(s, w.sees) {
					t.Errorf("node %d sees %v, want %v", id, s, w.sees)
				}
				for _, f := range c.Filter {
					for _, d := range f.Dsts {
						if !slices.Contains(n[int(id)].Addresses, d.Net) {
							t.Errorf("node %d: destination %s is not its own address", id, d.Net)
						}
					}
				}
			}
		})
	}
}

// DW-3.1: a rule naming a missing group is an error from Parse, from
// Validate and from Compile of a hand-made policy.
func TestP3_DW_3_1_MissingGroup(t *testing.T) {
	doc := `{"rules": [{"src": ["group:eng"], "dst": ["*"]}]}`
	if _, err := Parse([]byte(doc)); err == nil || err.Error() != `rules[0].src[0]: "group:eng" is not defined in groups` {
		t.Fatalf("Parse: %v", err)
	}
	p := &Policy{Rules: []Rule{{Src: []string{"*"}, Dst: []string{"group:x"}}}}
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), `rules[0].dst[0]: "group:x" is not defined`) {
		t.Fatalf("Validate: %v", err)
	}
	if _, err := Compile(p, []Node{node(1)}, Tailnet{}); err == nil {
		t.Fatal("Compile of an invalid hand-made policy succeeded")
	}
	// A hand-made valid policy compiles (checked on the way).
	p = &Policy{Rules: []Rule{{Src: []string{"*"}, Dst: []string{"node:1"}}}}
	if got, err := Compile(p, []Node{node(1), node(2)}, Tailnet{}); err != nil || !got[1].Sees(2) {
		t.Fatalf("hand-made policy: %v %+v", err, got)
	}
}

// The zero Compiled, and For on a node outside the set, deny all.
func TestCompiledZeroDenies(t *testing.T) {
	r, err := Resolve(nil, []Node{node(1)}, Tailnet{})
	if err != nil {
		t.Fatal(err)
	}
	c := r.For(7)
	if c.Filter != nil || c.Sees(1) || (Compiled{}).Sees(1) {
		t.Fatalf("outsider: %+v", c)
	}
	if r.For(1).Sees(1) || r.For(1).Sees(9) {
		t.Fatal("a node sees itself or an unknown node under no policy")
	}
	// A node without addresses gets no rule (nothing to accept on), with
	// no policy or named by a rule, and its netmap still validates.
	r, _ = Resolve(nil, []Node{{ID: 5}}, Tailnet{})
	if f := r.For(5).Filter; f != nil {
		t.Fatalf("addressless node filter %+v", f)
	}
	for _, dst := range []string{"*", "node:5", "tag:t"} {
		p := mustParse(t, `{"rules": [{"src": ["node:1"], "dst": ["`+dst+`"]}]}`)
		got, err := Compile(p, []Node{node(1), {ID: 5, Tags: []string{"tag:t"}}}, Tailnet{})
		if err != nil || got[5].Filter != nil || !got[5].Sees(1) {
			t.Fatalf("dst %s: addressless node %+v %v", dst, got[5], err)
		}
		validNetmap(t, got[5])
	}
}

// DW-3.5 (table): a comment is accepted and has no effect on the compiled
// rules; a non-string or over-long comment, or a misspelt field, is
// refused with the field named.
func TestP3_DW_3_5_Comment(t *testing.T) {
	nodes := []Node{node(1, "tag:a"), node(2)}
	plain := mustParse(t, `{"rules": [{"src": ["tag:a"], "dst": ["node:2"], "ports": ["443"]}]}`)
	commented := mustParse(t, `{"rules": [{"src": ["tag:a"], "dst": ["node:2"], "ports": ["443"], "comment": "web from a: `+strings.Repeat("x", MaxComment-12)+`"}]}`)
	if len(commented.Rules[0].Comment) != MaxComment {
		t.Fatalf("comment length %d", len(commented.Rules[0].Comment))
	}
	a, err := Compile(plain, nodes, Tailnet{})
	if err != nil {
		t.Fatal(err)
	}
	b, err := Compile(commented, nodes, Tailnet{})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []uint64{1, 2} {
		if !sameFilter(a[id].Filter, b[id].Filter) || !slices.Equal(seen(a[id], nodes), seen(b[id], nodes)) {
			t.Errorf("node %d: comment changed the compiled rules", id)
		}
	}
	for _, tc := range []struct{ doc, want string }{
		{`{"rules": [{"src": ["*"], "dst": ["*"], "comment": 7}]}`, "comment of type string"},
		{`{"rules": [{"src": ["*"], "dst": ["*"], "comment": ["x"]}]}`, "comment of type string"},
		{`{"rules": [{"src": ["*"], "dst": ["*"], "comment": "` + strings.Repeat("é", MaxComment/2+1) + `"}]}`, "rules[0].comment: 258 bytes, at most 256 allowed"},
		{`{"rules": [{"src": ["*"], "dst": ["*"], "comments": "x"}]}`, `unknown field "comments"`},
	} {
		if _, err := Parse([]byte(tc.doc)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("Parse(%.60s): %v, want %q", tc.doc, err, tc.want)
		}
	}
}

// Every refusal names the field; the boundaries of each limit.
func TestParseRefusals(t *testing.T) {
	rule := func(body string) string { return `{"rules": [{` + body + `}]}` }
	many := func(n int, s string) string {
		return `["` + strings.Join(slices.Repeat([]string{s}, n), `", "`) + `"]`
	}
	for _, tc := range []struct{ doc, want string }{
		{`[]`, "not a JSON object"},
		{`null`, "not a JSON object"},
		{``, "not a JSON object"},
		{`{"rules": []} {}`, "data after the JSON value"},
		{`{"rules": "x"}`, "json: cannot unmarshal"},
		{`{"groups": {"eng": ["node:1"]}}`, `groups: "eng" is not a group name`},
		{`{"groups": {"group:Eng": ["node:1"]}}`, `groups: "group:Eng" is not a group name`},
		{`{"groups": {"group:a": ["group:b"], "group:b": ["node:1"]}}`, `groups.group:a[0]: "group:b": a group cannot contain a group`},
		{`{"groups": {"group:a": ["*"]}}`, `groups.group:a[0]: "*": group members are node:ID and tag:NAME`},
		{`{"groups": {"group:a": ["10.0.0.0/8"]}}`, `group members are node:ID and tag:NAME`},
		{`{"groups": {"group:a": ["laptop"]}}`, `groups.group:a[0]: "laptop" is not a selector`},
		{`{"groups": {"group:a": ` + many(MaxGroupMembers+1, "node:1") + `}}`, "groups.group:a: 1025 members, at most 1024 allowed"},
		{rule(`"dst": ["*"]`), "rules[0].src: empty"},
		{rule(`"src": ["*"]`), "rules[0].dst: empty"},
		{rule(`"src": ` + many(MaxSelectors+1, "*") + `, "dst": ["*"]`), "rules[0].src: 257 selectors, at most 256 allowed"},
		{rule(`"src": ["*"], "dst": ["laptop"]`), `rules[0].dst[0]: "laptop" is not a selector`},
		// DW-7.8: "internet" is a destination only, and no group or tag
		// may take its name (it was refused everywhere before phase 7).
		{rule(`"src": ["internet"], "dst": ["*"]`), `rules[0].src[0]: "internet" is a destination only`},
		{`{"groups": {"group:internet": ["node:1"]}}`, `groups: "group:internet" is not a group name`},
		{`{"groups": {"group:a": ["internet"]}}`, `group members are node:ID and tag:NAME`},
		{rule(`"src": ["tag:internet"], "dst": ["*"]`), `"internet" is reserved`},
		{rule(`"src": ["*"], "dst": ["tag:internet"]`), `"internet" is reserved`},
		{rule(`"src": ["tag:"], "dst": ["*"]`), `rules[0].src[0]: "tag:": want a DNS label`},
		{rule(`"src": ["tag:-a"], "dst": ["*"]`), `want a DNS label`},
		{rule(`"src": ["tag:` + strings.Repeat("a", 64) + `"], "dst": ["*"]`), `want a DNS label`},
		{rule(`"src": ["node:0"], "dst": ["*"]`), `the node ID must be a positive decimal number`},
		{rule(`"src": ["node:01"], "dst": ["*"]`), `the node ID must be a positive decimal number`},
		{rule(`"src": ["node:x"], "dst": ["*"]`), `the node ID must be a positive decimal number`},
		{rule(`"src": ["node:"], "dst": ["*"]`), `the node ID must be a positive decimal number`},
		{rule(`"src": ["10.0.0.1/8"], "dst": ["*"]`), "not a network address (did you mean 10.0.0.0/8?)"},
		{rule(`"src": ["::ffff:10.0.0.0/104"], "dst": ["*"]`), "IPv4-mapped"},
		{rule(`"src": ["fe80::1%eth0"], "dst": ["*"]`), "zone"},
		{rule(`"src": ["300.0.0.1"], "dst": ["*"]`), "is not a selector"},
		{rule(`"src": ["10.0.0.0/33"], "dst": ["*"]`), "is not a selector"},
		{rule(`"src": ["` + strings.Repeat("1", 200) + `"], "dst": ["*"]`), `rules[0].src[0]: "` + strings.Repeat("1", 64) + `"... is not a selector (want *, group:NAME, tag:NAME, node:ID, or an IP address or prefix): too long for an IP address or prefix`},
		{rule(`"src": ["*"], "dst": ["*"], "ports": ["0"]`), `rules[0].ports[0]: "0": want *, PORT or FIRST-LAST`},
		{rule(`"src": ["*"], "dst": ["*"], "ports": ["65536"]`), `ports[0]`},
		{rule(`"src": ["*"], "dst": ["*"], "ports": ["22", "x-3"]`), `ports[1]`},
		{rule(`"src": ["*"], "dst": ["*"], "ports": ["9-8"]`), `rules[0].ports[0]: "9-8": the first port is above the last`},
		{rule(`"src": ["*"], "dst": ["*"], "ports": ` + many(MaxPorts+1, "1")), "rules[0].ports: 65 entries, at most 64 allowed"},
		{rule(`"src": ["*"], "dst": ["*"], "proto": ["gre"]`), `rules[0].proto[0]: "gre": want tcp, udp, sctp or icmp`},
		{rule(`"src": ["*"], "dst": ["*"], "proto": ` + many(MaxProtos+1, "tcp")), "rules[0].proto: 9 entries, at most 8 allowed"},
		{rule(`"src": ["*"], "dst": ["*"], "ports": ["22"], "proto": ["tcp", "icmp"]`), "rules[0].proto[1]: icmp has no ports"},
		{`{"rules": [{"src": ["*"], "dst": ["*"]}, {"src": ["group:x"], "dst": ["*"]}]}`, `rules[1].src[0]: "group:x" is not defined`},
		{rule(`"src": ["*"], "dst": ["group:x"]`), `rules[0].dst[0]: "group:x" is not defined`},
	} {
		if _, err := Parse([]byte(tc.doc)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("Parse(%.70s): %v, want %q", tc.doc, err, tc.want)
		}
	}
	big := []byte(`{"rules": [], "groups": {}` + strings.Repeat(" ", MaxSize) + `}`)
	if _, err := Parse(big); err == nil || !strings.Contains(err.Error(), "at most 1048576 allowed") {
		t.Errorf("oversized policy: %v", err)
	}
	groups := map[string][]string{}
	for i := range MaxGroups + 1 {
		groups[fmt.Sprintf("group:g%d", i)] = nil
	}
	if err := (&Policy{Groups: groups}).Validate(); err == nil || !strings.Contains(err.Error(), "groups: 257 groups") {
		t.Errorf("too many groups: %v", err)
	}
	if err := (&Policy{Rules: make([]Rule, MaxRules+1)}).Validate(); err == nil || !strings.Contains(err.Error(), "rules: 1025 rules") {
		t.Errorf("too many rules: %v", err)
	}
	// At each limit: accepted.
	delete(groups, "group:g0")
	if err := (&Policy{Groups: groups}).Validate(); err != nil {
		t.Errorf("MaxGroups groups: %v", err)
	}
	ok := rule(`"src": ` + many(MaxSelectors, "node:1") + `, "dst": ["*"], "ports": ` + many(MaxPorts, "65535") + `, "proto": ["tcp", "udp", "sctp", "tcp", "tcp", "udp", "udp", "sctp"]`)
	if _, err := Parse([]byte(ok)); err != nil {
		t.Errorf("rule at its limits: %v", err)
	}
	if _, err := Parse([]byte(rule(`"src": ["*"], "dst": ["*"], "ports": ["1-65535", "*"]`))); err != nil {
		t.Errorf("ports with *: %v", err)
	}
}

// "*" among the ports means every port (and so, without proto, any
// protocol); proto without ports keeps the listed protocols.
func TestPortsAndProto(t *testing.T) {
	nodes := []Node{node(1), node(2)}
	for _, tc := range []struct {
		body  string
		ports []wire.PortRange
		proto []int
	}{
		{`"ports": ["22", "*"]`, nil, nil},
		{`"proto": ["sctp", "udp"]`, nil, []int{ProtoUDP, ProtoSCTP}},
		{`"ports": ["1-65535"], "proto": ["sctp"]`, []wire.PortRange{{First: 1, Last: 65535}}, []int{ProtoSCTP}},
		{`"ports": ["53"]`, []wire.PortRange{{First: 53, Last: 53}}, []int{ProtoTCP, ProtoUDP}},
	} {
		p := mustParse(t, `{"rules": [{"src": ["node:1"], "dst": ["node:2"], `+tc.body+`}]}`)
		got, err := Compile(p, nodes, Tailnet{})
		if err != nil {
			t.Fatal(err)
		}
		want := []wire.FilterRule{{SrcPrefixes: nodes[0].Addresses, Dsts: dsts(nodes[1].Addresses, tc.ports...), Proto: tc.proto}}
		if !sameFilter(got[2].Filter, want) {
			t.Errorf("%s:\n got %+v\nwant %+v", tc.body, got[2].Filter, want)
		}
	}
}

// CheckTags sorts, removes duplicates and refuses bad tags.
func TestCheckTags(t *testing.T) {
	got, err := CheckTags([]string{"tag:b", "tag:a", "tag:b"})
	if err != nil || !slices.Equal(got, []string{"tag:a", "tag:b"}) {
		t.Fatalf("%v %v", got, err)
	}
	if got, err := CheckTags(nil); got != nil || err != nil {
		t.Fatalf("none: %v %v", got, err)
	}
	var many []string
	for i := range MaxTags + 1 {
		many = append(many, fmt.Sprintf("tag:t%d", i))
	}
	for _, tc := range []struct {
		tags []string
		want string
	}{
		{[]string{"web"}, `tag "web" does not start with tag:`},
		{[]string{"tag:Web"}, `tag "tag:Web": want a DNS label`},
		{many, "17 tags, at most 16 allowed"},
	} {
		if _, err := CheckTags(tc.tags); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: %v, want %q", tc.tags, err, tc.want)
		}
	}
	if _, err := CheckTags(many[:MaxTags]); err != nil {
		t.Errorf("MaxTags tags: %v", err)
	}
}

// The policy limits keep every compiled filter inside kernel/wire's
// limits: one wire rule per policy rule. Destinations and source
// prefixes are bounded by the compiler's netmap-wide budgets
// (TestFilterBudgetWorstCase, TestP3P6F_4_SourceBudgetWorstCase), which a
// single rule may use up whole; the allow-all rule (a node's addresses
// and routes, from "*") always fits both, and so does a rule from a
// list of literal prefixes and one node.
func TestLimitsFitTheWire(t *testing.T) {
	if MaxRules > wire.MaxFilterRules || wire.MaxFilterDsts < wire.MaxNetmapFilterDsts ||
		wire.MaxAddresses+wire.MaxAdvertiseRoutes > wire.MaxNetmapFilterDsts ||
		wire.MaxAddresses+wire.MaxAdvertiseRoutes > wire.MaxAllowedIPs ||
		wire.MaxFilterSrcPrefixes < wire.MaxNetmapFilterSrcs || MaxSelectors+wire.MaxAddresses > wire.MaxNetmapFilterSrcs ||
		MaxProtos*2 > wire.MaxFilterProtos || MaxSSHUsers > wire.MaxSSHUsers {
		t.Fatal("a policy within its limits can compile to a filter the wire refuses")
	}
}

// DW-3.3: the parser never panics; whatever it accepts compiles to
// netmaps that pass the node's wire check.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		`{}`,
		`{"rules": [{"src": ["*"], "dst": ["*"]}]}`,
		`{"groups": {"group:a": ["node:1", "tag:x"]}, "rules": [{"src": ["group:a"], "dst": ["tag:x", "100.64.0.0/10"], "ports": ["22", "1-9", "*"], "proto": ["tcp"], "comment": "c"}]}`,
		`{"rules": [{"src": ["fd00::/8"], "dst": ["node:2"], "proto": ["icmp", "udp"]}]}`,
		`{"rules": [{"src": ["group:x"], "dst": ["*"]}]}`,
		`{"rules": [{"src": ["*"], "dst": ["*"], "comments": 1}]}`,
		`{"groups": {"group:a": ["node:1"]}, "ssh": [{"src": ["group:a", "tag:y"], "dst": ["tag:x", "node:3"], "users": ["root", "a.b"], "sftp": true}]}`,
		`{"ssh": [{"src": ["*"], "dst": ["tag:x"], "users": ["*"]}]}`,
	} {
		f.Add([]byte(s))
	}
	nodes := []Node{node(1, "tag:x"), node(2), node(3, "tag:y")}
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := Parse(data)
		if err != nil {
			return
		}
		got, err := Compile(p, nodes, Tailnet{})
		if err != nil {
			t.Fatalf("Compile of a parsed policy: %v", err)
		}
		for _, c := range got {
			validNetmap(t, c)
		}
	})
}

// sameFilter compares filter rule lists by content.
func sameFilter(a, b []wire.FilterRule) bool {
	return slices.EqualFunc(a, b, func(x, y wire.FilterRule) bool {
		return slices.Equal(x.SrcPrefixes, y.SrcPrefixes) && slices.Equal(x.Dsts, y.Dsts) && slices.Equal(x.Proto, y.Proto)
	})
}

// Review fix 4: Sees is false for an ID outside the resolved set (unknown
// or expired), even under a "*" rule or no policy.
func TestP3_SeesUnknownPeer(t *testing.T) {
	nodes := []Node{node(1), node(2)}
	for _, p := range []*Policy{nil, mustParse(t, `{"rules": [{"src": ["*"], "dst": ["*"]}]}`)} {
		got, err := Compile(p, nodes, Tailnet{})
		if err != nil {
			t.Fatal(err)
		}
		if !got[1].Sees(2) || got[1].Sees(3) || got[1].Sees(1) {
			t.Fatalf("policy %v: sees 2 %v, 3 %v, self %v", p != nil, got[1].Sees(2), got[1].Sees(3), got[1].Sees(1))
		}
	}
}

// Review fix 5: a document that is not valid UTF-8 is refused (json would
// read it as U+FFFD, so the stored bytes would differ from what was
// checked).
func TestP3_ParseRefusesInvalidUTF8(t *testing.T) {
	if _, err := Parse([]byte("{\"rules\": [{\"src\": [\"*\"], \"dst\": [\"*\"], \"comment\": \"\xff\"}]}")); err == nil || err.Error() != "policy is not valid UTF-8" {
		t.Fatalf("invalid UTF-8: %v", err)
	}
}

// AllowsNothing: no rules, or rules that match no node, allow nothing; a
// rule giving any node a filter rule allows something.
func TestP3_AllowsNothing(t *testing.T) {
	nodes := []Node{node(1, "tag:a"), node(2)}
	for doc, want := range map[string]bool{
		`{}`: true,
		`{"rules": [{"src": ["tag:nobody"], "dst": ["*"]}]}`:                         true,
		`{"rules": [{"src": ["*"], "dst": ["node:9"]}]}`:                             true,
		`{"rules": [{"src": ["tag:a"], "dst": ["node:2"]}]}`:                         false,
		`{"rules": [{"src": ["10.0.0.0/8"], "dst": ["node:1"]}]}`:                    false,
		`{"groups": {"group:g": []}, "rules": [{"src": ["group:g"], "dst": ["*"]}]}`: true,
	} {
		r, err := Resolve(mustParse(t, doc), nodes, Tailnet{})
		if err != nil || r.AllowsNothing() != want {
			t.Errorf("%s: AllowsNothing %v, want %v (%v)", doc, r.AllowsNothing(), want, err)
		}
	}
	if r, _ := Resolve(nil, nodes, Tailnet{}); r.AllowsNothing() {
		t.Error("no policy allows nothing")
	}
	// No nodes yet: only a policy without rules is known to allow nothing.
	if r, _ := Resolve(mustParse(t, `{"rules": [{"src": ["tag:a"], "dst": ["*"]}]}`), nil, Tailnet{}); r.AllowsNothing() {
		t.Error("rules judged without nodes")
	}
	if r, _ := Resolve(mustParse(t, `{"rules": []}`), nil, Tailnet{}); !r.AllowsNothing() {
		t.Error("no rules, no nodes")
	}
}
