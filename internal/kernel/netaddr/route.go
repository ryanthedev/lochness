package netaddr

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

// SpecialIPv6 are the IPv6 ranges an advertised route may not overlap,
// the counterparts of SpecialIPv4. IPv4-mapped addresses are here because
// a route among them would alias the IPv4 rules. ULA space outside the
// overlay, 64:ff9b::/96 and documentation space work, as their IPv4
// counterparts do.
var SpecialIPv6 = []Range{
	{netip.MustParsePrefix("::/128"), "unspecified"},
	{netip.MustParsePrefix("::1/128"), "loopback"},
	{netip.MustParsePrefix("::ffff:0:0/96"), "IPv4-mapped"},
	{netip.MustParsePrefix("fe80::/10"), "link-local"},
	{netip.MustParsePrefix("ff00::/8"), "multicast"},
}

// Default routes: as subnet routes they overlap everything, so they are
// refused here; an exit node offers them (plan 3 phase 7).
var (
	DefaultRouteV4 = netip.MustParsePrefix("0.0.0.0/0")
	DefaultRouteV6 = netip.MustParsePrefix("::/0")
)

// IsDefaultRoute reports whether p is exactly 0.0.0.0/0 or ::/0.
func IsDefaultRoute(p netip.Prefix) bool { return p == DefaultRouteV4 || p == DefaultRouteV6 }

// HasExitOffer reports whether routes hold both default routes,
// 0.0.0.0/0 and ::/0: a node's exit-node offer (plan 3 phase 7). One of
// them alone is no offer.
func HasExitOffer(routes []netip.Prefix) bool {
	return slices.Contains(routes, DefaultRouteV4) && slices.Contains(routes, DefaultRouteV6)
}

// ValidateOfferedRoute is ValidateAdvertisedRoute for one prefix of a
// node's whole advertisement routes, as the server judges it: a default
// route is accepted when routes hold both (the exit offer), and refused
// alone (ErrDefaultRoute, naming the pair).
func ValidateOfferedRoute(p netip.Prefix, routes, overlay []netip.Prefix, dns netip.Addr) error {
	if IsDefaultRoute(p) {
		if HasExitOffer(routes) {
			return nil
		}
		return fmt.Errorf("route %s alone: %w (an exit node offers 0.0.0.0/0 and ::/0 together)", p, ErrDefaultRoute)
	}
	return ValidateAdvertisedRoute(p, overlay, dns)
}

// ErrDefaultRoute is matched by ValidateAdvertisedRoute's error for a
// default route.
var ErrDefaultRoute = errors.New("a default route is not a subnet route; offer an exit node with --advertise-exit-node instead")

// ValidateAdvertisedRoute reports why p cannot be a subnet route: it must
// be a valid prefix written as its network address and overlap (contain
// or lie inside) none of the overlay prefixes, the MagicDNS address dns,
// SpecialIPv4 or SpecialIPv6. Exactly 0.0.0.0/0 and ::/0 are refused
// with ErrDefaultRoute. overlay may be empty and dns zero (a node before
// its first netmap checks only the fixed lists). The error text names
// the prefix and the reason, for routes list and lochness up.
func ValidateAdvertisedRoute(p netip.Prefix, overlay []netip.Prefix, dns netip.Addr) error {
	switch {
	case !p.IsValid():
		return errors.New("route is not a valid prefix")
	case IsDefaultRoute(p):
		return fmt.Errorf("route %s: %w", p, ErrDefaultRoute)
	case p.Masked() != p:
		return fmt.Errorf("route %s is not a network address (did you mean %s?)", p, p.Masked())
	}
	for _, o := range overlay {
		if o.IsValid() && o.Overlaps(p) {
			return fmt.Errorf("route %s overlaps the overlay range %s", p, o)
		}
	}
	if dns.IsValid() && p.Contains(dns) {
		return fmt.Errorf("route %s holds the MagicDNS address %s", p, dns)
	}
	special := SpecialIPv4
	if p.Addr().Is6() {
		special = SpecialIPv6
	}
	if r, bad := Overlapping(special, p); bad {
		return fmt.Errorf("route %s overlaps %s, which cannot be routed", p, r)
	}
	return nil
}
