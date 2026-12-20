package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// LinkPrefix is the selector prefix naming a linked network's imported
// nodes ("link:NAME"). It is valid in link rules only, never in the
// policy document.
const LinkPrefix = "link:"

// ImportedIDBase is the first ID of the range imported nodes get (plan
// 7): no stored node has one, so a policy's node:ID may not name one.
const ImportedIDBase = 1 << 62

// Link is a linked network as the compiler sees it (plan 7): its name,
// the peer's overlay IPv6 /48 (what "link:NAME" compiles to as a
// source), the tags of the local nodes exported to it (only they match
// its rules) and its rules (ParseLinkRule). Imported nodes are never in
// the resolved node set: "*", tags, groups, node IDs and literal prefixes
// never match them, and a literal or "*" source never covers a linked
// /48 (Tailnet.Links).
type Link struct {
	Name   string
	Prefix netip.Prefix
	Export []string
	Rules  []LinkRule
}

// LinkRule is a checked link rule: traffic between the link's imported
// nodes and local nodes. In (source "link:NAME") is compiled into the
// local destinations' inbound filters, from the link's /48; out
// (destination "link:NAME") only lets the local sources see the link's
// nodes, since the peer's server compiles the filters of its own nodes.
type LinkRule struct {
	in    bool
	local []selector // selAll, selTag or selNode
	ports []wire.PortRange
	proto []int
}

// CheckLinkName requires a link name: a DNS label other than the
// reserved "internet".
func CheckLinkName(name string) error {
	if err := checkLabel(name); err != nil {
		return fmt.Errorf("link name %s: %w", short(name), err)
	}
	return nil
}

// CheckNewLinkName is CheckLinkName for a link being made (add-static,
// invite, accept): it also refuses a name that is, or may be, a
// top-level domain (any name of two letters, as every country code is
// one, and the common generic and special-use ones in tlds). A link's name
// is the last label before the MagicDNS suffix of every name it
// imports, so with a resolver that searches the suffix first a link
// named "com" would let the peer's node "github" answer for github.com.
// Links stored before keep their names (CheckLinkName).
func CheckNewLinkName(name string) error {
	if err := CheckLinkName(name); err != nil {
		return err
	}
	if len(name) == 2 && name[0] >= 'a' && name[1] >= 'a' || tlds[name] {
		return fmt.Errorf("link name %s: a top-level domain (or two letters, as every country code is): names under it would shadow public names on a resolver that searches the MagicDNS suffix first; pick another", short(name))
	}
	return nil
}

// tlds are the generic top-level domains most in use, and special-use
// names, that CheckNewLinkName refuses (names of two letters are
// refused whatever they are).
var tlds = map[string]bool{}

func init() {
	for _, t := range strings.Fields(`com net org edu gov mil int arpa info biz name pro aero asia cat coop jobs mobi museum
		post tel travel xxx app dev page blog cloud online site store shop tech xyz top club live news wiki art design
		agency digital email link network systems zone space website host services solutions world today life
		local localhost internal home lan corp test example invalid onion alt`) {
		tlds[t] = true
	}
}

// ParseLinkRule checks a rule of link name: one side is exactly
// "link:NAME", the other 1 to MaxSelectors local selectors ("*",
// "tag:NAME", "node:ID"); ports and proto as in a policy rule, on an
// inbound rule (src "link:NAME") only; no comment. Errors name the
// field.
func ParseLinkRule(name string, r Rule) (LinkRule, error) {
	if err := CheckLinkName(name); err != nil {
		return LinkRule{}, err
	}
	self := LinkPrefix + name
	isSelf := func(list []string) bool { return len(list) == 1 && list[0] == self }
	var out LinkRule
	var local []string
	field := ""
	switch {
	case isSelf(r.Src) && isSelf(r.Dst):
		return LinkRule{}, fmt.Errorf("src and dst: both are %s; one side must be local nodes", self)
	case isSelf(r.Src):
		out.in, local, field = true, r.Dst, "dst"
	case isSelf(r.Dst):
		local, field = r.Src, "src"
	default:
		return LinkRule{}, fmt.Errorf("src or dst must be exactly %q (one selector), the other side local nodes", self)
	}
	switch {
	case r.Comment != "":
		return LinkRule{}, errors.New("comment: not stored with link rules")
	case len(local) == 0:
		return LinkRule{}, fmt.Errorf("%s: empty; give at least one selector", field)
	case len(local) > MaxSelectors:
		return LinkRule{}, fmt.Errorf("%s: %d selectors, at most %d allowed", field, len(local), MaxSelectors)
	}
	for i, s := range local {
		if strings.HasPrefix(s, LinkPrefix) {
			return LinkRule{}, fmt.Errorf("%s[%d]: %s: one side of a link rule is local nodes", field, i, short(s))
		}
		sel, err := parseSelector(s)
		switch {
		case err != nil:
			return LinkRule{}, fmt.Errorf("%s[%d]: %w", field, i, err)
		case sel.kind != selAll && sel.kind != selTag && sel.kind != selNode:
			return LinkRule{}, fmt.Errorf("%s[%d]: %s: the local side of a link rule takes *, tag:NAME and node:ID", field, i, short(s))
		}
		out.local = append(out.local, sel)
	}
	out.local = dedupe(out.local)
	if !out.in && (len(r.Ports) > 0 || len(r.Proto) > 0) {
		return LinkRule{}, fmt.Errorf("ports and proto: filters are inbound only, so a rule with dst %s cannot restrict them; "+
			"it only lets its sources see the link's nodes, and %s's server decides which of its ports and protocols they reach", self, name)
	}
	ports, err := checkPorts(r.Ports)
	if err != nil {
		return LinkRule{}, err
	}
	out.ports = ports
	out.proto, err = checkProto(r.Proto, ports != nil)
	return out, err
}

// ulaSpace holds every server's random ULA /48, so every linked network.
var ulaSpace = netip.MustParsePrefix("fc00::/7")

// anySrc is what a "*" source and no policy admit in t: every address
// (anyAddr) without links; with links, 0.0.0.0/0, ::/0 minus fc00::/7,
// the tailnet's own IPv6 overlay and every local route inside fc00::/7,
// each minus the linked /48s (the Phase 0 decision: about 9 prefixes
// however many links). It is exact for traffic from local peers, whose
// WireGuard AllowedIPs are their overlay addresses and primary routes,
// and never covers an imported node (a /128 inside a linked /48).
func anySrc(t Tailnet, nodes []Node) []netip.Prefix {
	linked := t.linked()
	if len(linked) == 0 {
		return anyAddr
	}
	out := subtract([]netip.Prefix{anyAddr[0]}, anyAddr[1], []netip.Prefix{ulaSpace})
	for _, o := range t.Overlay {
		if o.Addr().Is6() && ulaSpace.Overlaps(o) {
			out = subtract(out, o, linked)
		}
	}
	for _, n := range nodes {
		for _, rt := range n.Routes {
			if ulaSpace.Overlaps(rt) {
				out = subtract(out, rt, linked) // a route covering a linked /48 must not re-admit it
			}
		}
	}
	slices.SortFunc(out, comparePrefix)
	return slices.Compact(out)
}

// linked is every link's /48.
func (t Tailnet) linked() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(t.Links))
	for _, l := range t.Links {
		out = append(out, l.Prefix)
	}
	return out
}

// resolvedLink is a link resolved against the node set: who is exported
// to it, and each rule's local nodes among them.
type resolvedLink struct {
	Link
	rules []resolvedLinkRule
}

type resolvedLinkRule struct {
	LinkRule
	members bitset // the exported nodes its local side matches
}

// resolveLinks resolves t's links against r's nodes.
func (r *Resolved) resolveLinks() {
	for _, l := range r.tailnet.Links {
		exported := newBitset(len(r.nodes))
		for i, n := range r.nodes {
			if slices.ContainsFunc(n.Tags, func(t string) bool { return slices.Contains(l.Export, t) }) {
				exported.set(i)
			}
		}
		rl := resolvedLink{Link: l}
		for _, ru := range l.Rules {
			m := newBitset(len(r.nodes))
			exported.each(func(i int) {
				if slices.ContainsFunc(ru.local, func(s selector) bool { return matchesLocal(s, r.nodes[i]) }) {
					m.set(i)
				}
			})
			rl.rules = append(rl.rules, resolvedLinkRule{ru, m})
		}
		r.links = append(r.links, rl)
	}
}

// matchesLocal reports whether n matches s (selAll, selTag or selNode).
func matchesLocal(s selector, n Node) bool {
	switch s.kind {
	case selTag:
		return slices.Contains(n.Tags, s.name)
	case selNode:
		return s.id == n.ID
	}
	return true // selAll
}

// SeesLink reports whether the node may see the nodes imported over the
// link name: it is exported to the link and one of the link's rules
// matches it, in either direction.
func (c Compiled) SeesLink(name string) bool {
	if c.r == nil {
		return false
	}
	for k, l := range c.r.links {
		if l.Name == name {
			return c.seesLinks.has(k)
		}
	}
	return false
}

// LinkMembers returns the IDs of the nodes that see the nodes imported
// over link name (as Compiled.SeesLink: exported to the link and matched
// by one of its rules, in either direction), in node order; none for a
// link the tailnet does not hold. It compiles nothing.
func (r *Resolved) LinkMembers(name string) []uint64 {
	var out []uint64
	for _, l := range r.links {
		if l.Name != name {
			continue
		}
		m := newBitset(len(r.nodes))
		for _, ru := range l.rules {
			m.or(ru.members)
		}
		m.each(func(i int) { out = append(out, r.nodes[i].ID) })
	}
	return out
}

// addLinkRules adds node i's part of every link rule to c: a link rule
// with the node as a member lets it see the link's nodes, and an
// inbound one (source "link:NAME") admits the link's /48 to the node's
// IPv6 addresses on the rule's ports and protocols, under the same
// budgets as the policy's rules.
func (r *Resolved) addLinkRules(c *Compiled, b *budget, i int, n *Node) {
	var v6 []netip.Prefix
	for _, a := range n.Addresses {
		if a.Addr().Is6() {
			v6 = append(v6, a)
		}
	}
	for k, l := range r.links {
		for _, ru := range l.rules {
			if !ru.members.has(i) {
				continue
			}
			c.seesLinks.set(k)
			if ru.in && len(v6) > 0 {
				c.add(b, []netip.Prefix{l.Prefix}, v6, ru.ports, ru.proto, nil)
			}
		}
	}
}

// LinkWarnings are what a valid policy p may not mean next to links
// (policy check and set print them; plan 7 Phase 5): a literal prefix
// overlapping a linked /48, of which a filter never holds that part (a
// literal never matches a linked network's nodes; only link rules do).
// A default route (::/0, 0.0.0.0/0) is no such overlap: it means "any
// address", which already leaves linked networks out.
func (p *Policy) LinkWarnings(links []Link) []string {
	c, err := p.checked()
	if err != nil {
		return nil
	}
	var out []string
	for i, r := range c.rules {
		for _, side := range []struct {
			name string
			sels []selector
		}{{"src", r.src}, {"dst", r.dst}} {
			for _, s := range side.sels {
				if s.kind != selPrefix || s.pfx.Bits() == 0 {
					continue
				}
				for _, l := range links {
					if s.pfx.Overlaps(l.Prefix) {
						out = append(out, fmt.Sprintf("rules[%d].%s: %s overlaps link %s's %s, which a literal prefix never reaches "+
							"(linked networks are cut out of it); traffic across a link needs a link rule (link allow %s)", i, side.name, s.pfx, l.Name, l.Prefix, l.Name))
					}
				}
			}
		}
	}
	return out
}

// Warnings are what link l (as Tailnet holds it: rules parsed) may not
// mean next to the local nodes (link export, link allow and link list
// print them; plan 7 Phase 5): exports but no rules or rules but no
// exports (nothing crosses either way), and a rule whose local side
// names nodes that are not exported to l (they take no part: a local
// node sees or is seen by l's nodes only if it is exported and a rule
// names it). "*" names no node in particular, so it never warns.
func (l Link) Warnings(nodes []Node) []string {
	var out []string
	switch {
	case len(l.Export) > 0 && len(l.Rules) == 0:
		out = append(out, fmt.Sprintf("link %s exports %s but has no rules: nothing crosses it (link allow %s)", l.Name, strings.Join(l.Export, ","), l.Name))
	case len(l.Export) == 0 && len(l.Rules) > 0:
		out = append(out, fmt.Sprintf("link %s has rules but exports nothing: no local node takes part, so nothing crosses it (link export %s TAGS)", l.Name, l.Name))
	}
	exported := func(n Node) bool {
		return slices.ContainsFunc(n.Tags, func(t string) bool { return slices.Contains(l.Export, t) })
	}
	for i, r := range l.Rules {
		for _, s := range r.local {
			var left []string
			for _, n := range nodes {
				if (s.kind == selTag && slices.Contains(n.Tags, s.name) || s.kind == selNode && n.ID == s.id) && !exported(n) {
					left = append(left, "node:"+strconv.FormatUint(n.ID, 10))
				}
			}
			if len(left) > 0 && len(l.Export) > 0 {
				out = append(out, fmt.Sprintf("link %s rule %d: %s names %s, not exported to %s, so not taking part (export one of its tags: link export %s)",
					l.Name, i+1, selText(s), listed(left), l.Name, l.Name))
			}
		}
	}
	return out
}

// selText is a local selector of a link rule as written.
func selText(s selector) string {
	if s.kind == selNode {
		return "node:" + strconv.FormatUint(s.id, 10)
	}
	return s.name
}

// listed is ids, the first 3 then a count.
func listed(ids []string) string {
	if len(ids) <= 3 {
		return strings.Join(ids, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(ids[:3], ", "), len(ids)-3)
}
