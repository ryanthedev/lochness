package policy

import (
	"net/netip"

	"github.com/ryanthedev/lochness/internal/kernel/netaddr"
)

// notInternet are the ranges the "internet" destination never covers
// besides the tailnet's own and an exit node's routes: the special
// purpose lists (shared with pools and routes) and the private and shared
// ranges, so an exit-node grant opens neither the exit node's LAN nor
// carrier-grade NAT space.
var notInternet = func() []netip.Prefix {
	var out []netip.Prefix
	for _, r := range append(append([]netaddr.Range{}, netaddr.SpecialIPv4...), netaddr.SpecialIPv6...) {
		out = append(out, r.Prefix)
	}
	for _, s := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// internet is what "internet" covers at exit node n: 0.0.0.0/0 and ::/0
// minus the tailnet (overlay prefixes, DNS address), notInternet and n's
// own subnet routes, as the shortest prefix list (sorted). Each left-out
// prefix of length L costs at most L prefixes, so the list is bounded by
// the sum of the left-out lengths (TestP3_DW_7_8_WorstCaseFitsTheWire).
func (r *Resolved) internet(n *Node) []netip.Prefix {
	ex := append(append([]netip.Prefix{}, notInternet...), r.tailnet.Overlay...)
	ex = append(ex, n.Routes...)
	if r.tailnet.DNSAddr.IsValid() {
		ex = append(ex, netip.PrefixFrom(r.tailnet.DNSAddr, r.tailnet.DNSAddr.BitLen()))
	}
	var out []netip.Prefix
	for _, u := range anyAddr {
		out = subtract(out, u, ex)
	}
	return out
}

// subtract appends to out the shortest list of prefixes covering p minus
// every prefix of ex, in address order. A prefix of ex not of p's family
// never overlaps it.
func subtract(out []netip.Prefix, p netip.Prefix, ex []netip.Prefix) []netip.Prefix {
	var inside []netip.Prefix
	for _, e := range ex {
		switch {
		case !e.IsValid() || !e.Overlaps(p):
		case e.Bits() <= p.Bits():
			return out // p is left out whole
		default:
			inside = append(inside, e)
		}
	}
	if len(inside) == 0 {
		return append(out, p)
	}
	lo, hi := halves(p)
	return subtract(subtract(out, lo, inside), hi, inside)
}

// halves splits p (shorter than its address) into its two halves.
func halves(p netip.Prefix) (lo, hi netip.Prefix) {
	bits := p.Bits()
	b := p.Addr().AsSlice()
	lo = netip.PrefixFrom(p.Addr(), bits+1)
	b[bits/8] |= 0x80 >> (bits % 8)
	a, _ := netip.AddrFromSlice(b) // b is an address's own bytes
	return lo, netip.PrefixFrom(a, bits+1)
}
