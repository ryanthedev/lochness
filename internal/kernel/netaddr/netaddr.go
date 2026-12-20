package netaddr

import "net/netip"

// UnmapAddrPort returns ap with an IPv4-mapped IPv6 address (::ffff:a.b.c.d)
// turned into plain IPv4; any other address, and the port, are unchanged.
func UnmapAddrPort(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}
