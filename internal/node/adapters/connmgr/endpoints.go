package connmgr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// The OS interface list; tests replace them.
var (
	listInterfaces = net.Interfaces
	interfaceAddrs = (*net.Interface).Addrs
)

// LocalEndpoints implements core.EndpointSource: the public addresses
// STUN found for the bound socket (IPv4, then IPv6; usableEndpoint
// without loopback), then this host's interface addresses with the bound
// UDP port, best first. It skips addresses inside the overlay
// (SetOverlay: the tailnet's prefixes and the node's own TUN addresses),
// link-local, unspecified and multicast addresses; it lists non-loopback IPv4, then non-loopback IPv6, each in
// interface order, and loopback only when nothing else is left. At most
// wire.MaxEndpoints are returned. It fails while the Conn is not open.
func (c *Conn) LocalEndpoints(ctx context.Context) ([]netip.AddrPort, error) {
	eps, err := c.endpoints(c.cur.Load())
	if err != nil {
		return nil, fmt.Errorf("connmgr: %w", err)
	}
	return eps, nil
}

// endpoints is LocalEndpoints for the Open s (nil: closed). Its errors
// have no "connmgr: " prefix: each caller adds it once.
func (c *Conn) endpoints(s *sockets) ([]netip.AddrPort, error) {
	if s == nil {
		return nil, errors.New("no local endpoints: the UDP socket is not bound yet")
	}
	ifaces, err := listInterfaces()
	if err != nil {
		return nil, fmt.Errorf("listing interfaces: %w", err)
	}
	cf := c.conf.Load()
	mapped := s.mappedEndpoints()
	var v4, v6, loop []netip.AddrPort
	for i := range ifaces {
		if ignoreInterface(ifaces[i].Name) {
			continue
		}
		addrs, err := interfaceAddrs(&ifaces[i])
		if err != nil {
			return nil, fmt.Errorf("addresses of %s: %w", ifaces[i].Name, err)
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, _ := netip.AddrFromSlice(ipnet.IP) // an *net.IPNet holds 4 or 16 bytes
			ep := netip.AddrPortFrom(ip.Unmap(), uint16(s.port.Load()))
			if !cf.usableEndpoint(ep, true) {
				continue
			}
			switch {
			case slices.Contains(mapped, ep) || slices.Contains(v4, ep) || slices.Contains(v6, ep) || slices.Contains(loop, ep):
			case ep.Addr().IsLoopback():
				loop = append(loop, ep)
			case ep.Addr().Is4():
				v4 = append(v4, ep)
			default:
				v6 = append(v6, ep)
			}
		}
	}
	out := append(append(mapped, v4...), v6...)
	if len(out) == 0 {
		out = loop
	}
	return out[:min(len(out), wire.MaxEndpoints)], nil
}

// ignoreInterface reports Apple-internal virtual interfaces whose ephemeral
// ULA addresses (Terminus/Watch ipsec, AirDrop awdl, Continuity llw,
// CoreDevice anpi) are not routable WAN/LAN endpoints.
func ignoreInterface(name string) bool {
	for _, prefix := range []string{"ipsec", "awdl", "llw", "anpi"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}
