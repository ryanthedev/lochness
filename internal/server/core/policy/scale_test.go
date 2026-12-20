package policy

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// worstDoc is a policy just under MaxSize built to amplify: groups of
// MaxGroupMembers node IDs, every rule naming every group in src and dst,
// and each group named again MaxSelectors times over in one rule.
func worstDoc(t testing.TB) (doc []byte, groups, rules int) {
	t.Helper()
	var members []string
	for i := 1; i <= MaxGroupMembers; i++ {
		members = append(members, fmt.Sprintf(`"node:%d"`, i))
	}
	groups = 40
	var b strings.Builder
	b.WriteString(`{"groups": {`)
	var refs []string
	for g := range groups {
		if g > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, `"group:g%d": [%s]`, g, strings.Join(members, ","))
		refs = append(refs, fmt.Sprintf(`"group:g%d"`, g))
	}
	b.WriteString(`}, "rules": [`)
	same := strings.Repeat(`"group:g0",`, MaxSelectors-1) + `"group:g0"`
	fmt.Fprintf(&b, `{"src": [%s], "dst": [%s]}`, same, same)
	rule := fmt.Sprintf(`, {"src": [%s], "dst": [%s]}`, strings.Join(refs, ","), strings.Join(refs, ","))
	rules = 1
	for b.Len()+len(rule)+2 < MaxSize && rules < MaxRules {
		b.WriteString(rule)
		rules++
	}
	b.WriteString(`]}`)
	return []byte(b.String()), groups, rules
}

// bigNode is node i for any i below 65536.
func bigNode(i int) Node {
	return Node{ID: uint64(i), Addresses: pfx(fmt.Sprintf("100.64.%d.%d/32", i/256, i%256), fmt.Sprintf("fd00::%x/128", i))}
}

// allocated is the bytes one call of f allocates (runtime is not
// importable here: testing.Benchmark measures it).
func allocated(f func()) uint64 {
	return uint64(testing.Benchmark(func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			f()
		}
	}).AllocedBytesPerOp())
}

// Review fix 1: a policy that names big groups many times is bounded by
// its own size: group references stay references and selector lists are
// deduplicated, so Parse keeps at most one selector per string in the
// document and allocates a small multiple of it; Resolve works per
// selector, not per group member per use.
func TestP3_PolicyAmplificationBounded(t *testing.T) {
	doc, groups, rules := worstDoc(t)
	t.Logf("worst-case document: %d bytes, %d groups of %d, %d rules", len(doc), groups, MaxGroupMembers, rules)
	var p *Policy
	var err error
	parseBytes := allocated(func() { p, err = Parse(doc) })
	if err != nil {
		t.Fatal(err)
	}
	sels := 0
	for _, m := range p.c.groups {
		sels += len(m)
	}
	for _, r := range p.c.rules {
		sels += len(r.src) + len(r.dst)
	}
	if strs := strings.Count(string(doc), `"`) / 2; sels > strs {
		t.Fatalf("%d selectors kept for %d strings in the document", sels, strs)
	}
	if len(p.c.rules[0].src) != 1 {
		t.Fatalf("a group named %d times kept %d times", MaxSelectors, len(p.c.rules[0].src))
	}
	if limit := uint64(64 * len(doc)); parseBytes > limit {
		t.Fatalf("Parse allocated %d bytes for a %d-byte document (limit %d)", parseBytes, len(doc), limit)
	}
	var nodes []Node
	for i := 1; i <= MaxGroupMembers; i++ {
		nodes = append(nodes, bigNode(i))
	}
	resolveBytes := allocated(func() { _, err = Resolve(p, nodes, Tailnet{}) })
	start := time.Now()
	r, err := Resolve(p, nodes, Tailnet{})
	took := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	// Bitsets: 4 per rule and 1 per group, nodes/64 words each, plus the
	// node index: far below the members times their uses (~10^8).
	if limit := uint64((4*rules+groups+64)*len(nodes)/8*2 + 1<<20); resolveBytes > limit {
		t.Fatalf("Resolve allocated %d bytes (limit %d)", resolveBytes, limit)
	}
	// Each rule's sources are every node's 2 addresses: the netmap-wide
	// source budget keeps as many rules as fit and drops the rest
	// (denied), where each rule repeated all 2048 before (1.27M source
	// prefixes in one netmap).
	c := r.For(1)
	fit := wire.MaxNetmapFilterSrcs / (2 * len(nodes))
	if !c.Sees(2) || len(c.Filter) != fit || c.Dropped != rules-fit || c.SrcDropped != c.Dropped {
		t.Fatalf("node 1: sees 2 %v, %d rules, %d dropped (%d for sources)", c.Sees(2), len(c.Filter), c.Dropped, c.SrcDropped)
	}
	t.Logf("Parse %d bytes allocated; Resolve %d bytes, %v", parseBytes, resolveBytes, took)
}

// Review fix 2: For's cost is O(rules) bit tests and bitset ORs, and Sees
// is a lookup: For allocates a constant number of objects per rule that
// names the node as a destination, nothing per peer.
func TestP3_SeesIsConstantTime(t *testing.T) {
	nodes, p := scaleSet(t, 1000, 1000)
	r, err := Resolve(p, nodes, Tailnet{})
	if err != nil {
		t.Fatal(err)
	}
	c := r.For(5)
	if n := testing.AllocsPerRun(100, func() { c.Sees(999) }); n != 0 {
		t.Fatalf("Sees allocates %v times", n)
	}
	// Node 5 is a destination of rule 5 only (tag:t5): one bitset, one
	// filter rule, its destination list, the filter slice.
	r.For(5) // the shared source list is made once
	if n := testing.AllocsPerRun(20, func() { r.For(5) }); n > 6 {
		t.Fatalf("For allocates %v times", n)
	}
}

// scaleSet is n nodes, node i tagged t<i%r>, and r rules: tag t<k> to
// tag t<(k+1)%r> on port 22, plus one "*" source to node:1.
func scaleSet(t testing.TB, n, r int) ([]Node, *Policy) {
	t.Helper()
	var nodes []Node
	for i := 1; i <= n; i++ {
		nd := bigNode(i)
		nd.Tags = []string{fmt.Sprintf("tag:t%d", i%r)}
		nodes = append(nodes, nd)
	}
	var rules []string
	for k := range r - 1 {
		rules = append(rules, fmt.Sprintf(`{"src": ["tag:t%d"], "dst": ["tag:t%d"], "ports": ["22"]}`, k, (k+1)%r))
	}
	rules = append(rules, `{"src": ["*"], "dst": ["node:1"]}`)
	p, err := Parse([]byte(`{"rules": [` + strings.Join(rules, ",") + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	return nodes, p
}

// BenchmarkFlush is a hub flush's policy work: one Resolve, then every
// node's part and its Sees for every other node (1000 nodes, 1000 rules).
func BenchmarkFlush(b *testing.B) {
	nodes, p := scaleSet(b, 1000, 1000)
	for b.Loop() {
		r, err := Resolve(p, nodes, Tailnet{})
		if err != nil {
			b.Fatal(err)
		}
		for _, n := range nodes {
			c := r.For(n.ID)
			for _, peer := range nodes {
				c.Sees(peer.ID)
			}
		}
	}
}
