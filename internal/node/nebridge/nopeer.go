package nebridge

import (
	"net/netip"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/ryanthedev/lochness/internal/node/core"
)

// peerRoutes is what the data plane routes to a peer (the AllowedIPs of
// the last successful Apply) and the count of packets from the OS whose
// destination no peer covers: wireguard-go drops those without a word
// (device/send.go), which is how an exit node that is chosen but missing
// fails closed (bridge.no_peer_dropped; DW-9.2, M-9.3).
type peerRoutes struct {
	table   atomic.Pointer[peerTable] // nil before the first Apply: no peer at all
	dropped atomic.Uint64
}

// peerTable is one Apply's AllowedIPs: single addresses in a map, wider
// prefixes (subnet routes, the default routes) in a short list.
type peerTable struct {
	hosts map[netip.Addr]struct{}
	nets  []netip.Prefix
}

// set publishes peers' AllowedIPs (after a successful Apply).
func (r *peerRoutes) set(peers []core.PeerConfig) {
	t := &peerTable{hosts: map[netip.Addr]struct{}{}}
	for _, p := range peers {
		for _, a := range p.AllowedIPs {
			if a.IsSingleIP() {
				t.hosts[a.Addr()] = struct{}{}
			} else {
				t.nets = append(t.nets, a.Masked())
			}
		}
	}
	r.table.Store(t)
}

// covers reports whether a peer's AllowedIPs hold dst.
func (t *peerTable) covers(dst netip.Addr) bool {
	if t == nil {
		return false
	}
	if _, ok := t.hosts[dst]; ok {
		return true
	}
	for _, p := range t.nets {
		if p.Contains(dst) {
			return true
		}
	}
	return false
}

// wrap returns dev counting the packets it reads that no peer takes.
func (r *peerRoutes) wrap(dev tun.Device) tun.Device { return &countingTUN{Device: dev, r: r} }

type countingTUN struct {
	tun.Device
	r *peerRoutes
}

// Read reads as dev does and counts each packet (sizes[i] > 0: one the
// filter's local service took is 0) whose destination no peer covers.
func (c *countingTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := c.Device.Read(bufs, sizes, offset)
	t := c.r.table.Load()
	for i := range n {
		if dst, ok := destination(bufs[i], sizes[i], offset); ok && !t.covers(dst) {
			c.r.dropped.Add(1)
		}
	}
	return n, err
}

// destination is the destination address of the IP packet at
// buf[offset:offset+size]; ok false for an empty or short one.
func destination(buf []byte, size, offset int) (netip.Addr, bool) {
	if size <= 0 || offset < 0 || offset+size > len(buf) {
		return netip.Addr{}, false
	}
	p := buf[offset : offset+size]
	switch {
	case p[0]>>4 == 4 && len(p) >= 20:
		return netip.AddrFrom4([4]byte(p[16:20])), true
	case p[0]>>4 == 6 && len(p) >= 40:
		return netip.AddrFrom16([16]byte(p[24:40])), true
	}
	return netip.Addr{}, false
}
