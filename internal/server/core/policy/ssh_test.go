package policy

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// sameGrants compares grant lists by content.
func sameGrants(a, b []wire.SSHGrant) bool {
	return slices.EqualFunc(a, b, func(x, y wire.SSHGrant) bool {
		return x.PeerID == y.PeerID && slices.Equal(x.Users, y.Users) && x.SFTP == y.SFTP
	})
}

// DW-2.1: an ssh section of node, tag and group selectors with explicit
// users parses (a policy may have nothing else); users are deduplicated;
// a root user is warned about.
func TestP8_DW_2_1_ParseSSH(t *testing.T) {
	p := mustParse(t, `{
		"groups": {"group:admins": ["node:1", "tag:ops"]},
		"ssh": [
			{"src": ["group:admins", "node:7"], "dst": ["tag:web", "node:2"], "users": ["alice", "Bob.Smith", "alice", "_svc"], "sftp": true, "comment": "admins to the web servers"},
			{"src": ["tag:dev"], "dst": ["tag:dev"], "users": ["root"]}
		]
	}`)
	if len(p.SSH) != 2 || !p.SSH[0].SFTP || p.SSH[0].Comment == "" || p.Rules != nil {
		t.Fatalf("parsed %+v", p)
	}
	if got := p.c.ssh[0].users; !slices.Equal(got, []string{"alice", "Bob.Smith", "_svc"}) {
		t.Fatalf("users %v", got)
	}
	if w := p.Warnings(); len(w) != 1 || !strings.HasPrefix(w[0], `ssh[1].users: "root" gets a session only where the target node also allows root locally`) {
		t.Fatalf("warnings %q", w)
	}
	// Without root, no warning; at the limits, accepted.
	users := make([]string, MaxSSHUsers)
	for i := range users {
		users[i] = fmt.Sprintf("u%d", i)
	}
	ok := &Policy{SSH: slices.Repeat([]SSHRule{{Src: []string{"tag:a"}, Dst: []string{"tag:b"}, Users: users, Comment: strings.Repeat("c", MaxComment)}}, MaxSSHRules)}
	if err := ok.Validate(); err != nil || len(ok.Warnings()) != 0 {
		t.Fatalf("ssh rules at their limits: %v, %q", err, ok.Warnings())
	}
}

// DW-2.1: ssh rules refuse "*", "internet", addresses, prefixes and
// link:NAME as sources and destinations, patterns as users, and broken
// limits, every error naming the field.
func TestP8_DW_2_1_ParseSSHRefusals(t *testing.T) {
	ssh := func(body string) string { return `{"ssh": [{` + body + `}]}` }
	const notSel = `: ssh rules name node:ID, tag:NAME and group:NAME only (not "*", "internet", an address or prefix, or link:NAME)`
	for _, tc := range []struct{ doc, want string }{
		{ssh(`"src": ["*"], "dst": ["tag:a"], "users": ["a"]`), `ssh[0].src[0]: "*"` + notSel},
		{ssh(`"src": ["tag:a"], "dst": ["*"], "users": ["a"]`), `ssh[0].dst[0]: "*"` + notSel},
		{ssh(`"src": ["tag:a"], "dst": ["internet"], "users": ["a"]`), `ssh[0].dst[0]: "internet"` + notSel},
		{ssh(`"src": ["internet"], "dst": ["tag:a"], "users": ["a"]`), `ssh[0].src[0]: "internet"` + notSel},
		{ssh(`"src": ["100.64.0.1"], "dst": ["tag:a"], "users": ["a"]`), `ssh[0].src[0]: "100.64.0.1"` + notSel},
		{ssh(`"src": ["tag:a"], "dst": ["tag:b", "10.0.0.0/8"], "users": ["a"]`), `ssh[0].dst[1]: "10.0.0.0/8"` + notSel},
		{ssh(`"src": ["fd00::/48"], "dst": ["tag:a"], "users": ["a"]`), `ssh[0].src[0]: "fd00::/48"` + notSel},
		{ssh(`"src": ["link:bob"], "dst": ["tag:a"], "users": ["a"]`), `ssh[0].src[0]: "link:bob"` + notSel},
		{ssh(`"src": ["tag:a"], "dst": ["link:bob"], "users": ["a"]`), `ssh[0].dst[0]: "link:bob"` + notSel},
		{ssh(`"src": ["laptop"], "dst": ["tag:a"], "users": ["a"]`), `ssh[0].src[0]: "laptop"` + notSel},
		{ssh(`"src": ["group:x"], "dst": ["tag:a"], "users": ["a"]`), `ssh[0].src[0]: "group:x" is not defined in groups`},
		{ssh(`"src": ["node:0"], "dst": ["tag:a"], "users": ["a"]`), `ssh[0].src[0]: "node:0": the node ID must be a positive decimal number`},
		{ssh(`"src": ["node:4611686018427387904"], "dst": ["tag:a"], "users": ["a"]`), `ssh[0].src[0]: "node:4611686018427387904": IDs from`},
		{ssh(`"src": ["tag:A"], "dst": ["tag:a"], "users": ["a"]`), `ssh[0].src[0]: "tag:A": want a DNS label`},
		{ssh(`"dst": ["tag:a"], "users": ["a"]`), `ssh[0].src: empty`},
		{ssh(`"src": ["tag:a"], "users": ["a"]`), `ssh[0].dst: empty`},
		{ssh(`"src": ["tag:a"], "dst": ["tag:a"]`), `ssh[0].users: empty; give at least one local user name`},
		{ssh(`"src": ["tag:a"], "dst": ["tag:a"], "users": []`), `ssh[0].users: empty`},
		{ssh(`"src": ["tag:a"], "dst": ["tag:a"], "users": ["*"]`), `ssh[0].users[0]: user name "*": want A-Z`},
		{ssh(`"src": ["tag:a"], "dst": ["tag:a"], "users": ["a", "="]`), `ssh[0].users[1]: user name "="`},
		{ssh(`"src": ["tag:a"], "dst": ["tag:a"], "users": ["a=b"]`), `ssh[0].users[0]`},
		{ssh(`"src": ["tag:a"], "dst": ["tag:a"], "users": ["-oProxyCommand"]`), `ssh[0].users[0]: user name "-oProxyCommand" starts with '-'`},
		{ssh(`"src": ["tag:a"], "dst": ["tag:a"], "users": ["0"]`), `ssh[0].users[0]: user name "0" is all digits`},
		{ssh(`"src": ["tag:a"], "dst": ["tag:a"], "users": [""]`), `ssh[0].users[0]: user name is 0 bytes`},
		{ssh(`"src": ["tag:a"], "dst": ["tag:a"], "users": ["a"], "comment": "` + strings.Repeat("c", MaxComment+1) + `"`), `ssh[0].comment: 257 bytes`},
		{ssh(`"src": ["tag:a"], "dst": ["tag:a"], "users": ["a"], "action": "accept"`), `unknown field "action"`},
		{ssh(`"src": ["tag:a"], "dst": ["tag:a"], "users": "a"`), `json: cannot unmarshal`},
		{`{"ssh": [{"src": ["tag:a"], "dst": ["tag:a"], "users": ["a"]}, {"src": ["*"], "dst": ["tag:a"], "users": ["a"]}]}`, `ssh[1].src[0]: "*"`},
	} {
		if _, err := Parse([]byte(tc.doc)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("Parse(%.90s): %v, want %q", tc.doc, err, tc.want)
		}
	}
	users := make([]string, MaxSSHUsers+1)
	for i := range users {
		users[i] = fmt.Sprintf("u%d", i)
	}
	for _, tc := range []struct {
		p    *Policy
		want string
	}{
		{&Policy{SSH: make([]SSHRule, MaxSSHRules+1)}, "ssh: 257 rules, at most 256 allowed"},
		{&Policy{SSH: []SSHRule{{Src: []string{"tag:a"}, Dst: []string{"tag:a"}, Users: users}}}, "ssh[0].users: 33 users, at most 32 allowed"},
		{&Policy{SSH: []SSHRule{{Src: slices.Repeat([]string{"tag:a"}, MaxSelectors+1), Dst: []string{"tag:a"}, Users: []string{"a"}}}}, "ssh[0].src: 257 selectors"},
	} {
		if err := tc.p.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("Validate: %v, want %q", err, tc.want)
		}
	}
}

// sshNodes: 1 tag:dev, 2 and 3 tag:web, 4 untagged, 5 both tags.
func sshNodes() []Node {
	return []Node{node(1, "tag:dev"), node(2, "tag:web"), node(3, "tag:web"), node(4), node(5, "tag:dev", "tag:web")}
}

// DW-2.2: a grant is in its target's netmap only, for the listed sources
// only, one per peer from the first rule covering the pair (a later
// rule's users or sftp never add to it), in peer ID order and never for
// the node itself; a grant makes the two see each other and nothing
// else; no filter rule comes of it.
func TestP8_DW_2_2_Grants(t *testing.T) {
	p := mustParse(t, `{"ssh": [
		{"src": ["node:4"], "dst": ["node:2"], "users": ["bob"]},
		{"src": ["tag:dev"], "dst": ["tag:web"], "users": ["alice"], "sftp": true},
		{"src": ["tag:dev", "node:4"], "dst": ["tag:web"], "users": ["root", "carol"], "sftp": true}
	]}`)
	nodes := sshNodes()
	got := compileFor(t, p, nodes)
	alice := []string{"alice"}
	for id, want := range map[uint64]struct {
		grants []wire.SSHGrant
		sees   []uint64
	}{
		1: {nil, []uint64{2, 3, 5}},
		2: {[]wire.SSHGrant{{PeerID: 1, Users: alice, SFTP: true}, {PeerID: 4, Users: []string{"bob"}}, {PeerID: 5, Users: alice, SFTP: true}}, []uint64{1, 4, 5}},
		3: {[]wire.SSHGrant{{PeerID: 1, Users: alice, SFTP: true}, {PeerID: 4, Users: []string{"root", "carol"}, SFTP: true}, {PeerID: 5, Users: alice, SFTP: true}}, []uint64{1, 4, 5}},
		4: {nil, []uint64{2, 3, 5}},
		5: {[]wire.SSHGrant{{PeerID: 1, Users: alice, SFTP: true}, {PeerID: 4, Users: []string{"root", "carol"}, SFTP: true}}, []uint64{1, 2, 3, 4}},
	} {
		c := got[id]
		if !sameGrants(c.SSH, want.grants) {
			t.Errorf("node %d: grants %+v, want %+v", id, c.SSH, want.grants)
		}
		if s := seen(c, nodes); !slices.Equal(s, want.sees) {
			t.Errorf("node %d: sees %v, want %v", id, s, want.sees)
		}
		if len(c.Filter) != 0 || c.Dropped != 0 {
			t.Errorf("node %d: filter %+v, %d dropped; an ssh rule opens nothing", id, c.Filter, c.Dropped)
		}
		validNetmap(t, c)
	}
	// Grants keep peer ID order whatever order the nodes come in.
	rev := slices.Clone(nodes)
	slices.Reverse(rev)
	if c := compileFor(t, p, rev)[2]; !sameGrants(c.SSH, []wire.SSHGrant{{PeerID: 1, Users: alice, SFTP: true}, {PeerID: 4, Users: []string{"bob"}}, {PeerID: 5, Users: alice, SFTP: true}}) {
		t.Errorf("node 2 from reversed nodes: %+v", c.SSH)
	}
	// A duplicate rule changes nothing.
	dup := mustParse(t, `{"ssh": [{"src": ["tag:dev"], "dst": ["node:2"], "users": ["a"]}, {"src": ["tag:dev"], "dst": ["node:2"], "users": ["a"]}]}`)
	if c := compileFor(t, dup, nodes)[2]; !sameGrants(c.SSH, []wire.SSHGrant{{PeerID: 1, Users: []string{"a"}}, {PeerID: 5, Users: []string{"a"}}}) {
		t.Errorf("duplicate rules: %+v", c.SSH)
	}
}

// DW-2.2: next to packet rules, ssh rules add grants and visibility but
// not a single filter rule: every node's filter is what the rules alone
// compile to.
func TestP8_DW_2_2_NoFilterRule(t *testing.T) {
	const rules = `"rules": [{"src": ["tag:dev"], "dst": ["tag:web"], "ports": ["443"]}]`
	with := mustParse(t, `{`+rules+`, "ssh": [{"src": ["tag:dev", "node:4"], "dst": ["tag:web"], "users": ["alice"]}]}`)
	without := mustParse(t, `{`+rules+`}`)
	nodes := sshNodes()
	a, b := compileFor(t, with, nodes), compileFor(t, without, nodes)
	for _, n := range nodes {
		if !sameFilter(a[n.ID].Filter, b[n.ID].Filter) {
			t.Errorf("node %d: filter with ssh %+v, without %+v", n.ID, a[n.ID].Filter, b[n.ID].Filter)
		}
		for _, r := range a[n.ID].Filter {
			for _, d := range r.Dsts {
				if d.Ports.First <= 22 && 22 <= d.Ports.Last {
					t.Errorf("node %d: a filter rule opens port 22: %+v", n.ID, r)
				}
			}
		}
	}
	if !a[2].Sees(4) || b[2].Sees(4) {
		t.Error("the ssh rule should add node 4 to node 2's view, and only it")
	}
}

// DW-2.2 (M1): a packet rule opening tcp/22, no policy, and a policy that
// denies everything grant no SSH.
func TestP8_DW_2_2_Tcp22RuleNoGrant(t *testing.T) {
	nodes := sshNodes()
	for name, p := range map[string]*Policy{
		"tcp/22 rule": mustParse(t, `{"rules": [{"src": ["*"], "dst": ["*"], "ports": ["22"], "proto": ["tcp"]}]}`),
		"allow all":   mustParse(t, `{"rules": [{"src": ["*"], "dst": ["*"]}]}`),
		"no policy":   nil,
		"deny all":    {},
	} {
		for id, c := range compileFor(t, p, nodes) {
			if c.SSH != nil || c.SSHDropped != 0 {
				t.Errorf("%s: node %d has grants %+v", name, id, c.SSH)
			}
		}
	}
}

// DW-2.3: removing the rule removes the grant (and the visibility only it
// gave) in the next compile.
func TestP8_DW_2_3_RuleRemoved(t *testing.T) {
	nodes := sshNodes()
	before := compileFor(t, mustParse(t, `{"ssh": [{"src": ["node:4"], "dst": ["node:2"], "users": ["bob"]}]}`), nodes)[2]
	after := compileFor(t, mustParse(t, `{"ssh": []}`), nodes)[2]
	if len(before.SSH) != 1 || !before.Sees(4) || after.SSH != nil || after.Sees(4) {
		t.Fatalf("before %+v (sees 4: %v), after %+v (sees 4: %v)", before.SSH, before.Sees(4), after.SSH, after.Sees(4))
	}
}

// DW-2.5 (M2, M10): no grant ever names an imported node: ssh rules
// cannot name link:NAME (TestP8_DW_2_1_ParseSSHRefusals), a link rule
// that lets a linked network reach everything grants nothing, and a node
// with an imported node's ID, were one ever in the node set, is never
// granted SSH, even by a tag.
func TestP8_DW_2_5_NoImportedGrants(t *testing.T) {
	nodes := append(sshNodes(), Node{ID: ImportedIDBase + 7, Tags: []string{"tag:dev"}, Addresses: pfx(bobNode.String() + "/128")})
	p := mustParse(t, `{"ssh": [{"src": ["tag:dev"], "dst": ["tag:web"], "users": ["alice"]}]}`)
	link := bob(t, []string{"tag:web"}, Rule{Src: []string{"link:bob"}, Dst: []string{"*"}})
	for id, c := range compileFor(t, p, nodes, link) {
		for _, g := range c.SSH {
			if uint64(g.PeerID) >= ImportedIDBase {
				t.Errorf("node %d grants SSH to imported ID %d", id, g.PeerID)
			}
		}
		if id >= ImportedIDBase && c.SSH != nil {
			t.Errorf("imported node %d has grants", id)
		}
	}
	if c := compileFor(t, p, nodes, link)[2]; !sameGrants(c.SSH, []wire.SSHGrant{{PeerID: 1, Users: []string{"alice"}}, {PeerID: 5, Users: []string{"alice"}}}) {
		t.Errorf("node 2 grants %+v", c.SSH)
	}
}

// The netmap budget: grants past wire.MaxNetmapSSHUsers users are left
// out in peer ID order (denied), counted in SSHDropped and Dropped, so
// Overflow names the node and DroppedText says why; what is kept passes
// the wire check.
func TestP8_SSHBudget(t *testing.T) {
	users := make([]string, MaxSSHUsers)
	for i := range users {
		users[i] = fmt.Sprintf("u%d", i)
	}
	fit := wire.MaxNetmapSSHUsers / MaxSSHUsers
	nodes := []Node{node(1, "tag:t")}
	for i := range fit + 2 {
		nodes = append(nodes, Node{ID: uint64(i + 2), Tags: []string{"tag:s"}})
	}
	p := &Policy{SSH: []SSHRule{{Src: []string{"tag:s"}, Dst: []string{"tag:t"}, Users: users}}}
	r, err := Resolve(p, nodes, Tailnet{})
	if err != nil {
		t.Fatal(err)
	}
	c := r.For(1)
	if len(c.SSH) != fit || c.SSHDropped != 2 || c.Dropped != 2 || c.SSH[fit-1].PeerID != int64(fit+1) {
		t.Fatalf("%d grants (last %d), %d dropped (%d SSH); want %d and 2", len(c.SSH), c.SSH[len(c.SSH)-1].PeerID, c.Dropped, c.SSHDropped, fit)
	}
	validNetmap(t, c)
	if id, oc, ok := r.Overflow(); !ok || id != 1 || oc.SSHDropped != 2 {
		t.Fatalf("Overflow: %d %v %v", id, oc.SSHDropped, ok)
	}
	if got, want := c.DroppedText(), fmt.Sprintf("2 SSH grants left out, over the budget of %d users in all its grants", wire.MaxNetmapSSHUsers); got != want {
		t.Fatalf("DroppedText %q, want %q", got, want)
	}
	both := Compiled{Dropped: 3, RuleDropped: 2, SSHDropped: 1}
	if got := both.DroppedText(); !strings.HasPrefix(got, "2 policy rules left out of its packet filter: 2 over the budget of 1024 packet filter rules") ||
		!strings.HasSuffix(got, "; 1 SSH grants left out, over the budget of 65536 users in all its grants") {
		t.Fatalf("DroppedText of both %q", got)
	}
}

// An ssh-only policy allows traffic (the target's own filter admits SSH
// from granted peers) when it grants something; one whose rules match no
// node allows nothing; with no nodes it gets the benefit of the doubt.
func TestP8_AllowsNothingWithSSH(t *testing.T) {
	nodes := sshNodes()
	for doc, want := range map[string]bool{
		`{"ssh": [{"src": ["tag:dev"], "dst": ["tag:web"], "users": ["a"]}]}`:  false,
		`{"ssh": [{"src": ["tag:none"], "dst": ["tag:web"], "users": ["a"]}]}`: true,
		`{"ssh": [{"src": ["node:1"], "dst": ["node:1"], "users": ["a"]}]}`:    true, // self only
		`{"ssh": []}`: true,
	} {
		r, err := Resolve(mustParse(t, doc), nodes, Tailnet{})
		if err != nil || r.AllowsNothing() != want {
			t.Errorf("%s: AllowsNothing %v, want %v (%v)", doc, r.AllowsNothing(), want, err)
		}
	}
	r, _ := Resolve(mustParse(t, `{"ssh": [{"src": ["tag:none"], "dst": ["tag:web"], "users": ["a"]}]}`), nil, Tailnet{}) // drop: parsed
	if r.AllowsNothing() {
		t.Error("an ssh-only policy with no nodes to judge by allows nothing")
	}
}
