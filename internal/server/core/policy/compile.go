package policy

import (
	"cmp"
	"fmt"
	"maps"
	"math/bits"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// Node is what the compiler needs of a node: its server-assigned ID, its
// tags, its overlay addresses, the subnet routes it serves (its approved
// primary routes, never a default route) and whether it serves an
// approved exit offer (Exit: 0.0.0.0/0 and ::/0).
type Node struct {
	ID        uint64
	Tags      []string
	Addresses []netip.Prefix
	Routes    []netip.Prefix
	Exit      bool
}

// Tailnet is what the "internet" destination leaves out besides the
// fixed lists: the overlay prefixes (the IPv4 pool and the IPv6 /48) and
// the MagicDNS address (zero = none).
type Tailnet struct {
	Overlay []netip.Prefix
	DNSAddr netip.Addr
	// Links are the linked networks (plan 7): their rules compile next to
	// the policy's, and once there is one, a "*" source, no policy and a
	// literal source prefix never cover a linked /48 (anySrc).
	Links []Link
}

// Compiled is one node's part of a policy: the inbound filter rules its
// netmap carries (destinations are its own addresses and routes; an
// empty list denies all inbound) and the peers it may see (Sees). The zero Compiled
// denies everything.
//
// Dropped counts the rules left out because they did not fit what was
// left of the netmap's filter budgets: their destinations (the node's
// matched addresses and routes times the rule's port entries) against
// wire.MaxNetmapFilterDsts, or their source prefixes (repeated in every
// rule on the wire) against wire.MaxNetmapFilterSrcs. The filter then
// denies what they would allow (it fails closed). Rules are taken in
// policy order, so the same policy and nodes drop the same rules; a
// rule is charged to a budget only when it fits all three. SrcDropped is
// how many of Dropped did not fit the source budget, RuleDropped how many
// did not fit wire.MaxFilterRules wire rules (an "internet" grant at an
// exit node is two: the internet and its DNS endpoint).
//
// SSH are the node's SSH grants (plan 8), by peer ID: for each other
// node the first ssh rule with that node in its sources and this one in
// its destinations, if any (no policy grants none). They are left out
// in peer ID order once their users would pass wire.MaxNetmapSSHUsers;
// SSHDropped counts those (denied, never allowed), and Dropped includes
// them.
type Compiled struct {
	Filter      []wire.FilterRule
	SSH         []wire.SSHGrant
	Dropped     int
	SrcDropped  int
	RuleDropped int
	SSHDropped  int
	r           *Resolved
	idx         int    // the node's index in r
	sees        bitset // the nodes it sees, by index
	seesLinks   bitset // the links whose nodes it sees, by index in r.links
}

// Sees reports whether the node may see peer in its netmap: some rule
// allows traffic between them, in either direction. A node never sees
// itself, nor a node outside the resolved set (an unknown or expired
// ID). It is a map lookup and a bit test.
func (c Compiled) Sees(peer uint64) bool {
	if c.r == nil {
		return false
	}
	i, ok := c.r.index[peer]
	return ok && i != c.idx && c.sees.has(i)
}

// bitset is a set of node indexes.
type bitset []uint64

func newBitset(n int) bitset    { return make(bitset, (n+63)/64) }
func (b bitset) set(i int)      { b[i/64] |= 1 << (i % 64) }
func (b bitset) has(i int) bool { return b[i/64]&(1<<(i%64)) != 0 }
func (b bitset) or(o bitset) {
	for i := range b {
		b[i] |= o[i]
	}
}

// each calls f with every index in b, in increasing order.
func (b bitset) each(f func(i int)) {
	for w, word := range b {
		for word != 0 {
			f(w*64 + bits.TrailingZeros64(word))
			word &= word - 1
		}
	}
}

// Resolved is a policy resolved against a node set: every group and every
// rule's source and destination list as a node bitset, each built once,
// so For gives a node its part with O(rules) bit tests and at most
// 2*rules bitset ORs (nodes/64 words each).
type Resolved struct {
	allowAll bool
	tailnet  Tailnet
	nodes    []Node
	index    map[uint64]int // node ID -> index in nodes
	full     bitset         // every node
	rules    []resolvedRule
	ssh      []resolvedSSH
	sshNever bitset         // nodes never granted SSH: any with an imported node's ID
	anySrc   []netip.Prefix // what a "*" source admits, and an exit node's default routes as destinations (anySrc)
	links    []resolvedLink
}

// resolvedSSH is an ssh rule with its (whole) source and destination
// nodes.
type resolvedSSH struct {
	src, dst bitset
	users    []string
	sftp     bool
}

type resolvedRule struct {
	rule
	srcAll bool   // a "*" source: any address
	srcAny bitset // every source node (whole or through a prefix)
	srcWh  bitset // the whole source nodes (all their addresses)
	dstAll bool   // a "*" destination: every node's addresses and routes (and an exit node's default routes)
	dstNet bool   // an "internet" destination: the internet at exit nodes
	dstAny bitset // every destination node (through an address or a route)
	dstWh  bitset // the whole destination nodes
	dstPfx []netip.Prefix

	once        sync.Once
	srcPrefixes []netip.Prefix // made on first use, shared by every node's netmap
}

var anyAddr = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}

// allPorts is every port.
var allPorts = []wire.PortRange{{First: 0, Last: 65535}}

// Resolve resolves p against nodes of the tailnet t. A nil p is no
// policy: every node sees every other and accepts everything from
// anywhere (through an exit node too). An error means p
// breaks its limits or references (Validate); nothing is resolved then.
// The work is the document's selectors times nodes/64 words, plus each
// node's addresses times the prefix lengths (an address lies in at most
// 129 distinct prefixes): never the group sizes times their uses.
func Resolve(p *Policy, nodes []Node, t Tailnet) (*Resolved, error) {
	r := &Resolved{tailnet: t, nodes: nodes, index: make(map[uint64]int, len(nodes)), full: newBitset(len(nodes)), anySrc: anySrc(t, nodes)}
	for i, n := range nodes {
		r.index[n.ID] = i
		r.full.set(i)
	}
	r.resolveLinks()
	if p == nil {
		r.allowAll = true
		return r, nil
	}
	c, err := p.checked()
	if err != nil {
		return nil, err
	}
	m := r.matcher(c)
	r.rules = make([]resolvedRule, len(c.rules))
	for i, ru := range c.rules {
		rr := &r.rules[i]
		rr.rule = ru
		rr.srcAll, rr.srcAny, rr.srcWh, _ = m.match(ru.src)
		rr.dstAll, rr.dstAny, rr.dstWh, rr.dstPfx = m.match(ru.dst)
		if rr.dstNet = slices.ContainsFunc(ru.dst, func(s selector) bool { return s.kind == selInternet }); rr.dstNet {
			rr.dstAny.or(m.exit) // the exit nodes are its destinations (and seen by its sources)
		}
	}
	r.ssh = make([]resolvedSSH, len(c.ssh))
	r.sshNever = newBitset(len(nodes))
	for i, n := range nodes {
		if n.ID >= ImportedIDBase {
			r.sshNever.set(i)
		}
	}
	for i, ru := range c.ssh {
		_, _, src, _ := m.match(ru.src) // node, tag and group selectors only: whole nodes
		_, _, dst, _ := m.match(ru.dst)
		r.ssh[i] = resolvedSSH{src: src, dst: dst, users: ru.users, sftp: ru.sftp}
	}
	return r, nil
}

// matcher turns selector lists into node bitsets.
type matcher struct {
	r      *Resolved
	byTag  map[string]bitset
	byPfx  map[netip.Prefix]bitset // the policy's literal prefixes -> nodes with an address inside, or a route overlapping
	groups map[string]bitset       // every group, resolved once
	exit   bitset                  // the exit nodes
}

func (r *Resolved) matcher(c checked) *matcher {
	n := len(r.nodes)
	m := &matcher{r: r, byTag: map[string]bitset{}, byPfx: map[netip.Prefix]bitset{}, groups: make(map[string]bitset, len(c.groups)), exit: newBitset(n)}
	var sorted []netip.Prefix // byPfx's keys in comparePrefix order (markOverlapping)
	for _, ru := range c.rules {
		for _, sels := range [][]selector{ru.src, ru.dst} {
			for _, s := range sels {
				if s.kind == selPrefix && m.byPfx[s.pfx] == nil {
					m.byPfx[s.pfx] = newBitset(n)
					sorted = append(sorted, s.pfx)
				}
			}
		}
	}
	slices.SortFunc(sorted, comparePrefix)
	for i, nd := range r.nodes {
		for _, t := range nd.Tags {
			if m.byTag[t] == nil {
				m.byTag[t] = newBitset(n)
			}
			m.byTag[t].set(i)
		}
		for _, a := range nd.Addresses {
			m.markContaining(a, i)
		}
		for _, rt := range nd.Routes {
			m.markOverlapping(sorted, rt, i)
		}
		if nd.Exit {
			m.exit.set(i)
		}
	}
	for name, members := range c.groups {
		b := newBitset(n)
		for _, s := range members {
			m.whole(b, s)
		}
		m.groups[name] = b
	}
	return m
}

// markContaining marks node i in every literal prefix that contains p
// (p's own length included): at most p's bit length map lookups.
func (m *matcher) markContaining(p netip.Prefix, i int) {
	for l := 0; len(m.byPfx) > 0 && l <= p.Bits(); l++ {
		pf, _ := p.Addr().Prefix(l) // drop: l is within the prefix's length
		if b := m.byPfx[pf]; b != nil {
			b.set(i)
		}
	}
}

// markOverlapping marks node i, which serves route rt, in every literal
// prefix overlapping rt: those containing it, and those inside it, which
// sit together in sorted (every prefix inside rt has an address in rt,
// and sorted orders by address first).
func (m *matcher) markOverlapping(sorted []netip.Prefix, rt netip.Prefix, i int) {
	m.markContaining(rt, i)
	k, _ := slices.BinarySearchFunc(sorted, rt, comparePrefix)
	for ; k < len(sorted) && rt.Contains(sorted[k].Addr()); k++ {
		if sorted[k].Bits() > rt.Bits() {
			m.byPfx[sorted[k]].set(i)
		}
	}
}

// whole adds the nodes s matches with all their addresses (any selector
// but a prefix) to b.
func (m *matcher) whole(b bitset, s selector) {
	switch s.kind {
	case selAll:
		b.or(m.r.full)
	case selTag:
		if t := m.byTag[s.name]; t != nil {
			b.or(t)
		}
	case selNode:
		if i, ok := m.r.index[s.id]; ok {
			b.set(i)
		}
	case selGroup:
		b.or(m.groups[s.name])
	}
}

// match resolves one selector list: whether it has "*", every member,
// the whole members, and the literal prefixes.
func (m *matcher) match(sels []selector) (all bool, members, whole bitset, pfx []netip.Prefix) {
	n := len(m.r.nodes)
	members, whole = newBitset(n), newBitset(n)
	for _, s := range sels {
		if s.kind == selPrefix {
			pfx = append(pfx, s.pfx)
			members.or(m.byPfx[s.pfx])
			continue
		}
		all = all || s.kind == selAll
		m.whole(whole, s)
	}
	members.or(whole)
	return all, members, whole, pfx
}

// sourcePrefixes is the rule's sorted, duplicate-free source address
// list: anySrc for "*", else the literal prefixes (minus the linked
// /48s) and every whole source node's addresses. Made once per Resolved.
func (r *Resolved) sourcePrefixes(ru *resolvedRule) []netip.Prefix {
	ru.once.Do(func() {
		if ru.srcAll {
			ru.srcPrefixes = r.anySrc
			return
		}
		var out []netip.Prefix
		linked := r.tailnet.linked()
		for _, s := range ru.rule.src {
			if s.kind == selPrefix {
				out = subtract(out, s.pfx, linked)
			}
		}
		ru.srcWh.each(func(i int) { out = append(out, r.nodes[i].Addresses...) })
		slices.SortFunc(out, comparePrefix)
		ru.srcPrefixes = slices.Compact(out)
	})
	return ru.srcPrefixes
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

// dstAddrs is what of node i the rule's destinations match, sorted and
// without repeats: all its addresses for a whole member (and all its
// routes too for "*"), else those addresses inside one of its prefixes;
// plus, for each of its routes and each literal prefix overlapping it,
// the narrower of the two (their intersection). A tag, node or group
// destination covers a node's own addresses only, never its routes.
//
// At an exit node, "*" and a literal 0.0.0.0/0 or ::/0 also cover that
// default route (every destination, its LAN included; once a link
// exists, anySrc's shape: the linked /48s, and the rest of fc00::/7
// outside the local overlay and routes, are left out, so the exit node
// is no transit into a linked network), and "internet" covers the
// internet prefixes (Resolved.internet): never because of the exit
// offer does a narrower literal prefix compile there.
func (r *Resolved) dstAddrs(ru *resolvedRule, i int, n *Node) []netip.Prefix {
	var out []netip.Prefix
	if n.Exit && ru.dstNet {
		out = r.internet(n)
	}
	switch {
	case ru.dstAll:
		// Every route whole: a literal prefix's part of one is inside it.
		out = slices.Concat(out, n.Addresses, n.Routes)
		if n.Exit {
			out = append(out, r.anySrc...)
		}
		slices.SortFunc(out, comparePrefix)
		return slices.Compact(out)
	case ru.dstWh.has(i):
		out = append(out, n.Addresses...) // after the internet prefixes of a rule naming both
	default:
		for _, a := range n.Addresses {
			if slices.ContainsFunc(ru.dstPfx, func(p netip.Prefix) bool { return p.Contains(a.Addr()) }) {
				out = append(out, a)
			}
		}
	}
	for _, rt := range n.Routes {
		for _, p := range ru.dstPfx {
			if p.Overlaps(rt) {
				out = append(out, narrower(p, rt))
			}
		}
	}
	if n.Exit {
		for _, p := range ru.dstPfx {
			if p.Bits() == 0 {
				out = append(out, r.defaultRoute(p)...)
			}
		}
	}
	slices.SortFunc(out, comparePrefix)
	return slices.Compact(out)
}

// defaultRoute is what the literal default route p (0.0.0.0/0 or ::/0)
// covers at an exit node: anySrc's part of p's family (p itself without
// links).
func (r *Resolved) defaultRoute(p netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range r.anySrc {
		if a.Addr().Is4() == p.Addr().Is4() {
			out = append(out, a)
		}
	}
	return out
}

// narrower is the longer of two overlapping prefixes: their intersection.
func narrower(a, b netip.Prefix) netip.Prefix {
	if a.Bits() >= b.Bits() {
		return a
	}
	return b
}

// For returns node id's part of the policy (the zero Compiled, which
// denies everything, for a node not in the set), its link rules
// included. Safe for concurrent use.
func (r *Resolved) For(id uint64) Compiled {
	i, ok := r.index[id]
	if !ok {
		return Compiled{}
	}
	n := &r.nodes[i]
	c := Compiled{r: r, idx: i, seesLinks: newBitset(len(r.links))}
	b := &budget{dsts: wire.MaxNetmapFilterDsts, srcs: wire.MaxNetmapFilterSrcs}
	if r.allowAll {
		c.sees = r.full
		all := slices.Concat(n.Addresses, n.Routes)
		if n.Exit {
			all = append(all, r.anySrc...) // never a linked /48 (dstAddrs)
		}
		if len(all) > 0 {
			c.add(b, r.anySrc, all, nil, nil, nil)
		}
		r.addLinkRules(&c, b, i, n)
		return c
	}
	c.sees = newBitset(len(r.nodes))
	for k := range r.rules {
		ru := &r.rules[k]
		if ru.srcAny.has(i) {
			c.sees.or(ru.dstAny)
		}
		if !ru.dstAny.has(i) {
			continue
		}
		c.sees.or(ru.srcAny)
		// A rule with no source address, or a node without addresses,
		// accepts nothing: no wire rule (Validate refuses empty lists).
		src, addrs := r.sourcePrefixes(ru), r.dstAddrs(ru, i, n)
		if len(src) == 0 || len(addrs) == 0 {
			continue
		}
		// An "internet" grant also opens the exit node's DNS endpoint
		// (UDP 53 on its IPv4 overlay address) to its sources: their
		// queries leave through the exit node too.
		var dns []wire.NetPortRange
		if ru.dstNet && n.Exit {
			dns = exitDNS(n)
		}
		c.add(b, src, addrs, ru.ports, ru.proto, dns)
	}
	r.addSSH(&c, i)
	r.addLinkRules(&c, b, i, n)
	return c
}

// addSSH gives c, node i's part, its SSH grants and the visibility they
// imply: i sees every node an ssh rule pairs it with, either way. The
// first rule with peer j in its sources and i in its destinations
// decides j's grant; i never gets one for itself, and no node with an
// imported node's ID ever gets one (Resolve is never given one; this
// keeps it so). Grants are in peer ID order, those past
// wire.MaxNetmapSSHUsers users left out (SSHDropped).
func (r *Resolved) addSSH(c *Compiled, i int) {
	if len(r.ssh) == 0 {
		return
	}
	granted := slices.Clone(r.sshNever)
	granted.set(i)
	rule := make(map[int]*resolvedSSH)
	for k := range r.ssh {
		ru := &r.ssh[k]
		if ru.src.has(i) {
			c.sees.or(ru.dst)
		}
		if !ru.dst.has(i) {
			continue
		}
		c.sees.or(ru.src)
		ru.src.each(func(j int) {
			if !granted.has(j) {
				granted.set(j)
				rule[j] = ru
			}
		})
	}
	peers := slices.SortedFunc(maps.Keys(rule), func(a, b int) int { return cmp.Compare(r.nodes[a].ID, r.nodes[b].ID) })
	users := 0
	for _, j := range peers {
		ru := rule[j]
		if users+len(ru.users) > wire.MaxNetmapSSHUsers {
			c.SSHDropped++
			continue
		}
		users += len(ru.users)
		c.SSH = append(c.SSH, wire.SSHGrant{PeerID: int64(r.nodes[j].ID), Users: ru.users, SFTP: ru.sftp}) // IDs are below ImportedIDBase (2^62)
	}
	c.Dropped += c.SSHDropped
}

// budget is what is left of a netmap's filter budgets.
type budget struct{ dsts, srcs int }

// add appends the wire rule from src to addrs on ports with proto (and,
// with dns, a second rule from src to the exit node's DNS endpoint) when
// it fits what is left of b and of wire.MaxFilterRules; otherwise it
// counts the rule as dropped (see Compiled.Dropped).
func (c *Compiled) add(b *budget, src, addrs []netip.Prefix, ports []wire.PortRange, proto []int, dns []wire.NetPortRange) {
	srcCost := len(src)
	if len(dns) > 0 {
		srcCost *= 2
	}
	// Counted before the product is built, so an oversized rule
	// costs its address list, never addresses times ports.
	cost := len(addrs)*max(len(ports), 1) + len(dns)
	wireRules := 1
	if len(dns) > 0 {
		wireRules = 2
	}
	if cost > b.dsts || srcCost > b.srcs || len(c.Filter)+wireRules > wire.MaxFilterRules {
		c.Dropped++
		switch {
		case srcCost > b.srcs:
			c.SrcDropped++
		case cost <= b.dsts:
			c.RuleDropped++
		}
		return
	}
	b.dsts, b.srcs = b.dsts-cost, b.srcs-srcCost
	c.Filter = append(c.Filter, wire.FilterRule{SrcPrefixes: src, Dsts: netPorts(addrs, ports), Proto: proto})
	if len(dns) > 0 {
		c.Filter = append(c.Filter, wire.FilterRule{SrcPrefixes: src, Dsts: dns, Proto: []int{protoUDP}})
	}
}

const protoUDP = 17

// exitDNS is exit node n's DNS endpoint: UDP port 53 on its IPv4
// overlay address (none without one).
func exitDNS(n *Node) []wire.NetPortRange {
	for _, a := range n.Addresses {
		if a.Addr().Is4() {
			return []wire.NetPortRange{{Net: netip.PrefixFrom(a.Addr(), 32), Ports: wire.PortRange{First: 53, Last: 53}}}
		}
	}
	return nil
}

// Overflow returns the first node (in the order Resolve was given)
// whose part of the policy drops rules for the filter budgets (see
// Compiled.Dropped) and that part; ok is false when no node drops any.
// O(nodes * rules).
func (r *Resolved) Overflow() (id uint64, c Compiled, ok bool) {
	for _, n := range r.nodes {
		if c := r.For(n.ID); c.Dropped > 0 {
			return n.ID, c, true
		}
	}
	return 0, Compiled{}, false
}

// DroppedText says, for log lines and refusals, how many rules c leaves
// out and for which budget, and how many SSH grants ("" when none).
func (c Compiled) DroppedText() string {
	var out []string
	if f := c.Dropped - c.SSHDropped; f > 0 {
		out = append(out, c.filterDroppedText(f))
	}
	if c.SSHDropped > 0 {
		out = append(out, fmt.Sprintf("%d SSH grants left out, over the budget of %d users in all its grants", c.SSHDropped, wire.MaxNetmapSSHUsers))
	}
	return strings.Join(out, "; ")
}

// filterDroppedText is DroppedText's part for the f filter rules left
// out.
func (c Compiled) filterDroppedText(f int) string {
	var why []string
	if n := f - c.SrcDropped - c.RuleDropped; n > 0 {
		why = append(why, fmt.Sprintf("%d over the budget of %d destinations (matched addresses and routes times each rule's ports)", n, wire.MaxNetmapFilterDsts))
	}
	if c.SrcDropped > 0 {
		why = append(why, fmt.Sprintf("%d over the budget of %d source prefixes (each rule's source addresses, repeated per rule)", c.SrcDropped, wire.MaxNetmapFilterSrcs))
	}
	if c.RuleDropped > 0 {
		why = append(why, fmt.Sprintf("%d over the budget of %d packet filter rules (an \"internet\" grant at an exit node takes two)", c.RuleDropped, wire.MaxFilterRules))
	}
	return fmt.Sprintf("%d policy rules left out of its packet filter: %s", f, strings.Join(why, ", "))
}

// AllowsNothing reports whether the policy accepts no packet at any
// node: it has no rules and no ssh rules, or (with nodes to judge by) no
// node gets a filter rule or an SSH grant because its rules match no
// node. An ssh grant counts as traffic: the target's own filter admits
// SSH from the granted peers. With no nodes, a policy with rules is
// given the benefit of the doubt. O(nodes * rules).
func (r *Resolved) AllowsNothing() bool {
	switch {
	case r.allowAll:
		return false
	case len(r.rules) == 0 && len(r.ssh) == 0:
		return true
	case len(r.nodes) == 0:
		return false
	}
	return !slices.ContainsFunc(r.nodes, func(n Node) bool { c := r.For(n.ID); return len(c.Filter) > 0 || len(c.SSH) > 0 })
}

// netPorts is every address with every port range (nil = all ports).
func netPorts(addrs []netip.Prefix, ports []wire.PortRange) []wire.NetPortRange {
	if ports == nil {
		ports = allPorts
	}
	out := make([]wire.NetPortRange, 0, len(addrs)*len(ports))
	for _, a := range addrs {
		for _, p := range ports {
			out = append(out, wire.NetPortRange{Net: a, Ports: p})
		}
	}
	return out
}

// Compile resolves p against nodes and returns every node's part, by ID
// (Resolve's rules; nil p = no policy).
func Compile(p *Policy, nodes []Node, t Tailnet) (map[uint64]Compiled, error) {
	r, err := Resolve(p, nodes, t)
	if err != nil {
		return nil, err
	}
	out := make(map[uint64]Compiled, len(nodes))
	for _, n := range nodes {
		out[n.ID] = r.For(n.ID)
	}
	return out, nil
}
