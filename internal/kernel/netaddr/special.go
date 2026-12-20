package netaddr

import "net/netip"

// Range is a named IPv4 or IPv6 range.
type Range struct {
	Prefix netip.Prefix
	Name   string
}

func (r Range) String() string { return r.Prefix.String() + " (" + r.Name + ")" }

// SpecialIPv4 are the IPv4 ranges that cannot carry an overlay: an
// address pool, the MagicDNS service address and (plan 3 phase 6)
// advertised routes are refused when they overlap one. Private, shared,
// documentation and benchmarking ranges are not here: they work.
var SpecialIPv4 = []Range{
	{netip.MustParsePrefix("0.0.0.0/8"), "this network"},
	{netip.MustParsePrefix("127.0.0.0/8"), "loopback"},
	{netip.MustParsePrefix("169.254.0.0/16"), "link-local"},
	{netip.MustParsePrefix("224.0.0.0/4"), "multicast"},
	{netip.MustParsePrefix("240.0.0.0/4"), "reserved"},
}

// NonPublicIPv4 are the IPv4 ranges outside public unicast space that
// work as an overlay; a pool in none of them takes internet addresses.
var NonPublicIPv4 = []Range{
	{netip.MustParsePrefix("10.0.0.0/8"), "private"},
	{netip.MustParsePrefix("172.16.0.0/12"), "private"},
	{netip.MustParsePrefix("192.168.0.0/16"), "private"},
	{netip.MustParsePrefix("100.64.0.0/10"), "shared address space"},
	{netip.MustParsePrefix("192.0.2.0/24"), "documentation"},
	{netip.MustParsePrefix("198.51.100.0/24"), "documentation"},
	{netip.MustParsePrefix("203.0.113.0/24"), "documentation"},
	{netip.MustParsePrefix("198.18.0.0/15"), "benchmarking"},
}

// Overlapping returns the first range of rs that overlaps p (contains it
// or lies inside it).
func Overlapping(rs []Range, p netip.Prefix) (Range, bool) {
	for _, r := range rs {
		if r.Prefix.Overlaps(p) {
			return r, true
		}
	}
	return Range{}, false
}

// Within reports whether p lies inside one of rs.
func Within(rs []Range, p netip.Prefix) bool {
	for _, r := range rs {
		if r.Prefix.Bits() <= p.Bits() && r.Prefix.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// LANRanges are the ranges a host's own LAN may be in: private IPv4,
// link-local and ULA space. An exit node's client keeps only prefixes
// inside them local (plan 3 row 132), never one that merely starts in
// them (192.168.1.5/12 is 192.160.0.0/12, public space).
var LANRanges = []Range{
	{netip.MustParsePrefix("10.0.0.0/8"), "private"},
	{netip.MustParsePrefix("172.16.0.0/12"), "private"},
	{netip.MustParsePrefix("192.168.0.0/16"), "private"},
	{netip.MustParsePrefix("169.254.0.0/16"), "link-local"},
	{netip.MustParsePrefix("fc00::/7"), "unique local"},
	{netip.MustParsePrefix("fe80::/10"), "link-local"},
}

// IsLANPrefix reports whether p, masked, lies inside one of LANRanges
// and is a network, not a single host.
func IsLANPrefix(p netip.Prefix) bool {
	return p.IsValid() && p.Bits() < p.Addr().BitLen() && Within(LANRanges, p.Masked())
}

var (
	nat64WellKnown = netip.MustParsePrefix("64:ff9b::/96")
	nat64LocalUse  = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFour      = netip.MustParsePrefix("2002::/16")
	ipv4Compatible = netip.MustParsePrefix("::/96")
)

// rfc6052 are the byte positions of the IPv4 address in an IPv4-embedded
// IPv6 address (RFC 6052 section 2.2), for the prefix lengths a /48 may
// hold: /48, /56, /64 and /96 (byte 8, the "u" octet, is skipped).
var rfc6052 = [][4]int{{6, 7, 9, 10}, {7, 9, 10, 11}, {9, 10, 11, 12}, {12, 13, 14, 15}}

// EmbeddedIPv4 returns the IPv4 addresses that IPv6 address a may stand
// for: the last 32 bits of a well-known NAT64 (64:ff9b::/96) or
// IPv4-compatible (::/96) address, bits 16 to 47 of a 6to4 address
// (2002::/16), and, for a local-use NAT64 address (64:ff9b:1::/48, whose
// operator picks the prefix length), the address in each RFC 6052 layout
// a /48 may hold. Nil for an IPv4 or any other address. A dial guard that
// refuses an IPv4 address must refuse these too: the network turns them
// into it.
func EmbeddedIPv4(a netip.Addr) []netip.Addr {
	if !a.Is6() || a.Is4In6() {
		return nil
	}
	b := a.As16()
	at := func(i [4]int) netip.Addr { return netip.AddrFrom4([4]byte{b[i[0]], b[i[1]], b[i[2]], b[i[3]]}) }
	switch {
	case nat64WellKnown.Contains(a) || ipv4Compatible.Contains(a):
		return []netip.Addr{at(rfc6052[3])}
	case sixToFour.Contains(a):
		return []netip.Addr{at([4]int{2, 3, 4, 5})}
	case nat64LocalUse.Contains(a):
		out := make([]netip.Addr, len(rfc6052))
		for i, l := range rfc6052 {
			out[i] = at(l)
		}
		return out
	}
	return nil
}
