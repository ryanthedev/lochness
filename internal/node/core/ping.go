package core

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
)

// Ping's errors.
var (
	// ErrPingUnsupported: the Backend's Paths cannot ping (no Paths, or
	// one that is no Pinger).
	ErrPingUnsupported = errors.New("this node's connection manager cannot ping peers")
	// ErrNoSuchPeer: the target names no peer of the last netmap.
	ErrNoSuchPeer = errors.New("no such peer")
)

// Ping sends one disco ping to the peer target names (its name, its
// MagicDNS name name.suffix, either with a trailing dot, or one of its
// overlay addresses) and waits for the pong, through the Paths' Pinger.
// The result's PeerName and PeerIP are set once target named a peer, even
// when the ping then fails; the error is ErrNoSuchPeer (wrapped) when it
// named none or several, ErrPingUnsupported without a Pinger, or the
// Pinger's (ctx's when no pong came in time).
func (b *Backend) Ping(ctx context.Context, target string) (localapi.PingResult, error) {
	b.mu.Lock()
	peers := slices.Clone(b.status.Peers)
	suffix := ""
	if b.nm != nil && b.nm.DNS != nil {
		suffix = b.nm.DNS.Suffix
	}
	b.mu.Unlock()
	p, ip, err := pingTarget(peers, suffix, target)
	if err != nil {
		return localapi.PingResult{}, err
	}
	res := localapi.PingResult{PeerName: p.Name, PeerIP: ip}
	pinger, ok := b.d.Paths.(Pinger)
	if !ok {
		return res, ErrPingUnsupported
	}
	pong, err := pinger.Ping(ctx, p.NodeKey)
	if err != nil {
		return res, err
	}
	res.Kind, res.Addr, res.Region, res.LatencyMS = pong.Kind, pong.Addr, pong.Region, localapi.Millis(pong.Latency)
	return res, nil
}

// pingTarget is the one peer target names (see Ping) and the overlay
// address to show for it: target itself when it is an address, else the
// peer's first IPv4 address, else its first address.
func pingTarget(peers []localapi.PeerStatus, suffix, target string) (localapi.PeerStatus, netip.Addr, error) {
	ip, ipErr := netip.ParseAddr(target)
	ip = ip.Unmap()
	name := strings.TrimSuffix(target, ".")
	if suffix != "" {
		if short, ok := strings.CutSuffix(strings.ToLower(name), "."+strings.ToLower(suffix)); ok {
			name = short
		}
	}
	var found []localapi.PeerStatus
	for _, p := range peers {
		if ipErr == nil && slices.ContainsFunc(p.Addresses, func(a netip.Prefix) bool { return a.Addr() == ip }) ||
			ipErr != nil && name != "" && strings.EqualFold(p.Name, name) {
			found = append(found, p)
		}
	}
	switch len(found) {
	case 0:
		return localapi.PeerStatus{}, netip.Addr{}, fmt.Errorf("%q: %w (lochness status lists the peers)", target, ErrNoSuchPeer)
	case 1:
	default:
		return localapi.PeerStatus{}, netip.Addr{}, fmt.Errorf("%q names %d peers: give one's overlay address: %w", target, len(found), ErrNoSuchPeer)
	}
	p := found[0]
	if ipErr == nil {
		return p, ip, nil
	}
	if i := slices.IndexFunc(p.Addresses, func(a netip.Prefix) bool { return a.Addr().Is4() }); i >= 0 {
		return p, p.Addresses[i].Addr(), nil
	}
	if len(p.Addresses) > 0 {
		return p, p.Addresses[0].Addr(), nil
	}
	return p, netip.Addr{}, nil
}
