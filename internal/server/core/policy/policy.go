package policy

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/ryanthedev/lochness/internal/kernel/strictjson"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// Limits of a policy document, checked by Parse and Validate. With them
// every compiled netmap stays inside kernel/wire's filter limits.
const (
	MaxSize         = 1 << 20 // bytes of policy text
	MaxRules        = wire.MaxFilterRules
	MaxGroups       = 256
	MaxGroupMembers = 1024
	MaxSelectors    = 256 // per src or dst list
	MaxPorts        = 64  // port entries per rule
	MaxProtos       = 8   // proto entries per rule
	MaxComment      = 256 // bytes
	MaxTags         = 16  // tags per node or pre-auth key
	MaxSSHRules     = 256
	MaxSSHUsers     = wire.MaxSSHUsers // per ssh rule
	maxLabel        = 63
)

// Policy is a policy document. A Policy made by hand (not by Parse) is
// checked again by Resolve and Compile; one returned by Parse must not be
// modified.
type Policy struct {
	// Groups maps "group:NAME" to its members: node:ID and tag:NAME
	// selectors.
	Groups map[string][]string `json:"groups,omitempty"`
	Rules  []Rule              `json:"rules"`
	// SSH are the mesh SSH rules (plan 8); none grants no SSH.
	SSH []SSHRule `json:"ssh,omitempty"`

	ready bool    // set by Parse: c holds the checked document
	c     checked // the checked document
}

// checked is a checked document: groups and rules with their selector
// lists deduplicated and group references kept as references, so its size
// is bounded by the document's (Resolve resolves each group once).
type checked struct {
	groups   map[string][]selector
	rules    []rule
	ssh      []sshRule
	warnings []string
}

// Rule allows traffic from any of Src to any of Dst on Ports with Proto.
// Comment is the admin's note, kept with the stored policy and ignored by
// the compiler.
type Rule struct {
	Src     []string `json:"src"`
	Dst     []string `json:"dst"`
	Ports   []string `json:"ports,omitempty"`
	Proto   []string `json:"proto,omitempty"`
	Comment string   `json:"comment,omitempty"`
}

// SSHRule lets the nodes of Src open SSH sessions to the nodes of Dst
// as any of Users (and run sftp with SFTP), where root enabled SSH and
// allows those users locally. Src and Dst name node:ID, tag:NAME and
// group:NAME only; Users are explicit local user names. For a source and
// a destination the first rule covering both decides. Comment is the
// admin's note.
type SSHRule struct {
	Src     []string `json:"src"`
	Dst     []string `json:"dst"`
	Users   []string `json:"users"`
	SFTP    bool     `json:"sftp,omitempty"`
	Comment string   `json:"comment,omitempty"`
}

// sshRule is a checked SSHRule: deduplicated selectors and users.
type sshRule struct {
	src, dst []selector
	users    []string
	sftp     bool
}

// rule is a checked Rule: deduplicated selectors (group:NAME kept as a
// reference to a defined group), ports (nil = every port) and IP
// protocol numbers (nil = any).
type rule struct {
	src, dst []selector
	ports    []wire.PortRange
	proto    []int
}

type selKind int

const (
	selAll      selKind = iota // "*"
	selTag                     // tag:NAME
	selNode                    // node:ID
	selPrefix                  // an IP address or prefix
	selGroup                   // group:NAME, defined in groups
	selInternet                // "internet": a dst only, the internet behind exit nodes (plan 3 phase 7)
)

type selector struct {
	kind selKind
	name string // selTag, selGroup: the whole "tag:NAME" or "group:NAME"
	id   uint64 // selNode
	pfx  netip.Prefix
}

// dedupe drops repeated selectors, keeping the first of each.
func dedupe(sels []selector) []selector {
	seen := make(map[selector]bool, len(sels))
	out := sels[:0]
	for _, s := range sels {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// Parse decodes and checks a policy document: one JSON object of at most
// MaxSize bytes, with no unknown fields and nothing after it. Every error
// names the field at fault.
func Parse(data []byte) (*Policy, error) {
	if len(data) > MaxSize {
		return nil, fmt.Errorf("policy is %d bytes, at most %d allowed", len(data), MaxSize)
	}
	if !utf8.Valid(data) { // json would turn it into U+FFFD, and the stored text would differ from what was checked
		return nil, errors.New("policy is not valid UTF-8")
	}
	if t := bytes.TrimLeft(data, " \t\r\n"); len(t) == 0 || t[0] != '{' {
		return nil, errors.New("policy is not a JSON object")
	}
	var p Policy
	if err := strictjson.Decode(data, &p); err != nil {
		return nil, err // encoding/json's text names the field
	}
	c, err := p.check()
	if err != nil {
		return nil, err
	}
	p.ready, p.c = true, c
	return &p, nil
}

// Warnings are what a valid policy may not mean (for policy check and
// set to print): a literal default route destination, which also opens
// an exit node's own addresses, its LAN and other nodes through it.
func (p *Policy) Warnings() []string {
	c, err := p.checked()
	if err != nil {
		return nil
	}
	return c.warnings
}

// Validate checks p's limits and references, as Parse does.
func (p *Policy) Validate() error {
	_, err := p.check()
	return err
}

// checked returns p's checked document.
func (p *Policy) checked() (checked, error) {
	if p.ready {
		return p.c, nil
	}
	return p.check()
}

func (p *Policy) check() (checked, error) {
	if len(p.Groups) > MaxGroups {
		return checked{}, fmt.Errorf("groups: %d groups, at most %d allowed", len(p.Groups), MaxGroups)
	}
	if len(p.Rules) > MaxRules {
		return checked{}, fmt.Errorf("rules: %d rules, at most %d allowed", len(p.Rules), MaxRules)
	}
	if len(p.SSH) > MaxSSHRules {
		return checked{}, fmt.Errorf("ssh: %d rules, at most %d allowed", len(p.SSH), MaxSSHRules)
	}
	c := checked{groups: make(map[string][]selector, len(p.Groups)), rules: make([]rule, len(p.Rules)), ssh: make([]sshRule, len(p.SSH))}
	for _, name := range slices.Sorted(maps.Keys(p.Groups)) {
		members, err := checkGroup(name, p.Groups[name])
		if err != nil {
			return checked{}, err
		}
		c.groups[name] = members
	}
	for i, r := range p.Rules {
		var err error
		if c.rules[i], err = checkRule(r, c.groups); err != nil {
			return checked{}, fmt.Errorf("rules[%d].%w", i, err)
		}
		for _, s := range c.rules[i].dst {
			if s.kind == selPrefix && s.pfx.Bits() == 0 {
				c.warnings = append(c.warnings, fmt.Sprintf(`rules[%d].dst: %s is every destination, an exit node's own addresses, its LAN and other nodes through it included; for the internet through exit nodes use %q`, i, s.pfx, Internet))
			}
		}
	}
	for i, r := range p.SSH {
		var err error
		if c.ssh[i], err = checkSSHRule(r, c.groups); err != nil {
			return checked{}, fmt.Errorf("ssh[%d].%w", i, err)
		}
		if slices.Contains(c.ssh[i].users, "root") {
			c.warnings = append(c.warnings, fmt.Sprintf(`ssh[%d].users: "root" gets a session only where the target node also allows root locally (lochness up --ssh-allow-root)`, i))
		}
	}
	return c, nil
}

// checkSSHRule checks an ssh rule. Its selectors are node:ID, tag:NAME
// and group:NAME only (never "*", "internet", an address or prefix, or
// link:NAME: linked networks get no SSH), so a grant only ever names
// nodes of this server, by ID.
func checkSSHRule(r SSHRule, groups map[string][]selector) (sshRule, error) {
	var out sshRule
	var err error
	if out.src, err = checkSSHSelectors("src", r.Src, groups); err != nil {
		return sshRule{}, err
	}
	if out.dst, err = checkSSHSelectors("dst", r.Dst, groups); err != nil {
		return sshRule{}, err
	}
	switch {
	case len(r.Users) == 0:
		return sshRule{}, errors.New("users: empty; give at least one local user name")
	case len(r.Users) > MaxSSHUsers:
		return sshRule{}, fmt.Errorf("users: %d users, at most %d allowed", len(r.Users), MaxSSHUsers)
	case len(r.Comment) > MaxComment:
		return sshRule{}, fmt.Errorf("comment: %d bytes, at most %d allowed", len(r.Comment), MaxComment)
	}
	for i, u := range r.Users {
		if err := wire.CheckSSHUser(u); err != nil {
			return sshRule{}, fmt.Errorf("users[%d]: %w (users are explicit local names, no patterns)", i, err)
		}
		if !slices.Contains(out.users, u) {
			out.users = append(out.users, u)
		}
	}
	out.sftp = r.SFTP
	return out, nil
}

// checkSSHSelectors is checkSelectors for an ssh rule: node:ID, tag:NAME
// and group:NAME only.
func checkSSHSelectors(field string, list []string, groups map[string][]selector) ([]selector, error) {
	for i, s := range list {
		if !strings.HasPrefix(s, "node:") && !strings.HasPrefix(s, "tag:") && !strings.HasPrefix(s, "group:") {
			return nil, fmt.Errorf(`%s[%d]: %s: ssh rules name node:ID, tag:NAME and group:NAME only (not "*", "internet", an address or prefix, or link:NAME)`, field, i, short(s))
		}
	}
	return checkSelectors(field, list, groups)
}

func checkGroup(name string, members []string) ([]selector, error) {
	label, ok := strings.CutPrefix(name, "group:")
	if !ok || checkLabel(label) != nil {
		return nil, fmt.Errorf("groups: %s is not a group name (group:NAME, NAME a DNS label: a-z, 0-9 and '-')", short(name))
	}
	if len(members) > MaxGroupMembers {
		return nil, fmt.Errorf("groups.%s: %d members, at most %d allowed", name, len(members), MaxGroupMembers)
	}
	out := make([]selector, 0, len(members))
	for i, m := range members {
		if strings.HasPrefix(m, "group:") {
			return nil, fmt.Errorf("groups.%s[%d]: %s: a group cannot contain a group", name, i, short(m))
		}
		s, err := parseSelector(m)
		switch {
		case err != nil:
			return nil, fmt.Errorf("groups.%s[%d]: %w", name, i, err)
		case s.kind != selTag && s.kind != selNode:
			return nil, fmt.Errorf("groups.%s[%d]: %s: group members are node:ID and tag:NAME", name, i, short(m))
		}
		out = append(out, s)
	}
	return dedupe(out), nil
}

func checkRule(r Rule, groups map[string][]selector) (rule, error) {
	var out rule
	var err error
	if out.src, err = checkSelectors("src", r.Src, groups); err != nil {
		return rule{}, err
	}
	if out.dst, err = checkSelectors("dst", r.Dst, groups); err != nil {
		return rule{}, err
	}
	if len(r.Comment) > MaxComment {
		return rule{}, fmt.Errorf("comment: %d bytes, at most %d allowed", len(r.Comment), MaxComment)
	}
	if out.ports, err = checkPorts(r.Ports); err != nil {
		return rule{}, err
	}
	out.proto, err = checkProto(r.Proto, out.ports != nil)
	return out, err
}

func checkSelectors(field string, list []string, groups map[string][]selector) ([]selector, error) {
	switch {
	case len(list) == 0:
		return nil, fmt.Errorf("%s: empty; give at least one selector", field)
	case len(list) > MaxSelectors:
		return nil, fmt.Errorf("%s: %d selectors, at most %d allowed", field, len(list), MaxSelectors)
	}
	out := make([]selector, 0, len(list))
	for i, s := range list {
		if strings.HasPrefix(s, "group:") {
			if _, ok := groups[s]; !ok {
				return nil, fmt.Errorf("%s[%d]: %s is not defined in groups", field, i, short(s))
			}
			out = append(out, selector{kind: selGroup, name: s})
			continue
		}
		sel, err := parseSelector(s)
		switch {
		case err != nil:
			return nil, fmt.Errorf("%s[%d]: %w", field, i, err)
		case sel.kind == selInternet && field != "dst":
			return nil, fmt.Errorf(`%s[%d]: "internet" is a destination only (the internet through an exit node)`, field, i)
		}
		out = append(out, sel)
	}
	return dedupe(out), nil
}

// parseSelector parses every selector but group:NAME, which the caller
// handles.
func parseSelector(s string) (selector, error) {
	if s == "*" {
		return selector{kind: selAll}, nil
	}
	if s == Internet {
		return selector{kind: selInternet}, nil
	}
	if tag, ok := strings.CutPrefix(s, "tag:"); ok {
		if err := checkLabel(tag); err != nil {
			return selector{}, fmt.Errorf("%s: %w", short(s), err)
		}
		return selector{kind: selTag, name: s}, nil
	}
	if strings.HasPrefix(s, LinkPrefix) {
		return selector{}, fmt.Errorf("%s: link:NAME selectors go in link rules (lochness-server link allow), not in the policy", short(s))
	}
	if id, ok := strings.CutPrefix(s, "node:"); ok {
		n, err := strconv.ParseUint(id, 10, 64)
		switch {
		case err != nil || n == 0 || id[0] == '0':
			return selector{}, fmt.Errorf("%s: the node ID must be a positive decimal number", short(s))
		case n >= ImportedIDBase:
			return selector{}, fmt.Errorf("%s: IDs from %d up are imported nodes' (select them with link rules); no stored node has one", short(s), uint64(ImportedIDBase))
		}
		return selector{kind: selNode, id: n}, nil
	}
	p, err := parsePrefix(s)
	if err != nil {
		return selector{}, fmt.Errorf("%s is not a selector (want *, group:NAME, tag:NAME, node:ID, or an IP address or prefix): %w", short(s), err)
	}
	return selector{kind: selPrefix, pfx: p}, nil
}

// parsePrefix parses an IP address (a single-address prefix) or a prefix
// written as its network address. Zones and IPv4-mapped IPv6 are refused.
func parsePrefix(s string) (netip.Prefix, error) {
	if len(s) > maxQuoted { // longer than any prefix; keeps the parse error short too
		return netip.Prefix{}, errors.New("too long for an IP address or prefix")
	}
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		if a.Zone() != "" {
			return netip.Prefix{}, errors.New("an address with a zone")
		}
		s = netip.PrefixFrom(a, a.BitLen()).String()
	}
	p, err := netip.ParsePrefix(s)
	switch {
	case err != nil:
		return netip.Prefix{}, err
	case p.Addr().Is4In6():
		return netip.Prefix{}, errors.New("an IPv4-mapped IPv6 prefix; write the IPv4 prefix")
	case p.Masked() != p:
		return netip.Prefix{}, fmt.Errorf("not a network address (did you mean %s?)", p.Masked())
	}
	return p, nil
}

func checkPorts(list []string) ([]wire.PortRange, error) {
	if len(list) > MaxPorts {
		return nil, fmt.Errorf("ports: %d entries, at most %d allowed", len(list), MaxPorts)
	}
	var out []wire.PortRange
	all := false
	for i, s := range list {
		if s == "*" {
			all = true
			continue
		}
		lo, hi, isRange := strings.Cut(s, "-")
		if !isRange {
			hi = lo
		}
		first, err1 := parsePort(lo)
		last, err2 := parsePort(hi)
		switch {
		case err1 != nil || err2 != nil:
			return nil, fmt.Errorf("ports[%d]: %s: want *, PORT or FIRST-LAST, ports 1 to 65535", i, short(s))
		case first > last:
			return nil, fmt.Errorf("ports[%d]: %s: the first port is above the last", i, short(s))
		}
		out = append(out, wire.PortRange{First: first, Last: last})
	}
	if all {
		return nil, nil
	}
	return out, nil
}

func parsePort(s string) (uint16, error) {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 {
		return 0, errors.New("bad port")
	}
	return uint16(n), nil
}

// IP protocol numbers.
const (
	ProtoICMP   = 1
	ProtoTCP    = 6
	ProtoUDP    = 17
	ProtoICMPv6 = 58
	ProtoSCTP   = 132
)

var protoNumbers = map[string][]int{"tcp": {ProtoTCP}, "udp": {ProtoUDP}, "sctp": {ProtoSCTP}, "icmp": {ProtoICMP, ProtoICMPv6}}

// checkProto turns the proto names into sorted protocol numbers: none =
// any protocol, or TCP and UDP when the rule has ports (which only TCP,
// UDP and SCTP carry, so icmp with ports is refused).
func checkProto(list []string, hasPorts bool) ([]int, error) {
	if len(list) > MaxProtos {
		return nil, fmt.Errorf("proto: %d entries, at most %d allowed", len(list), MaxProtos)
	}
	if len(list) == 0 && hasPorts {
		return []int{ProtoTCP, ProtoUDP}, nil
	}
	var out []int
	for i, name := range list {
		nums, ok := protoNumbers[name]
		switch {
		case !ok:
			return nil, fmt.Errorf("proto[%d]: %s: want tcp, udp, sctp or icmp", i, short(name))
		case name == "icmp" && hasPorts:
			return nil, fmt.Errorf("proto[%d]: icmp has no ports; put it in a rule without ports", i)
		}
		out = append(out, nums...)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// maxQuoted bounds the policy text an error quotes.
const maxQuoted = 64

// short is s for an error message: at most maxQuoted bytes, quoted.
func short(s string) string {
	if len(s) > maxQuoted {
		return strconv.Quote(s[:maxQuoted]) + "..."
	}
	return strconv.Quote(s)
}

// Internet is the reserved destination selector for the internet through
// exit nodes; no group or tag may be named after it.
const Internet = "internet"

// checkLabel requires a DNS label: 1 to 63 of a-z, 0-9 and '-', not
// starting or ending with '-', other than the reserved Internet.
func checkLabel(s string) error {
	if s == Internet {
		return errors.New(`"internet" is reserved (the destination for the internet through exit nodes)`)
	}
	if s == "" || len(s) > maxLabel || s[0] == '-' || s[len(s)-1] == '-' {
		return errors.New("want a DNS label: 1 to 63 of a-z, 0-9 and '-', not starting or ending with '-'")
	}
	for _, c := range []byte(s) {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return errors.New("want a DNS label: 1 to 63 of a-z, 0-9 and '-', not starting or ending with '-'")
		}
	}
	return nil
}

// CheckTags checks a node's or pre-auth key's tags (each "tag:NAME", at
// most MaxTags) and returns them sorted without duplicates (nil for
// none).
func CheckTags(tags []string) ([]string, error) {
	out := slices.Clone(tags)
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) > MaxTags {
		return nil, fmt.Errorf("%d tags, at most %d allowed", len(out), MaxTags)
	}
	for _, t := range out {
		label, ok := strings.CutPrefix(t, "tag:")
		if !ok {
			return nil, fmt.Errorf("tag %s does not start with tag:", short(t))
		}
		if err := checkLabel(label); err != nil {
			return nil, fmt.Errorf("tag %s: %w", short(t), err)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}
