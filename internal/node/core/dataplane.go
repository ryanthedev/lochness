package core

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/netaddr"
)

// DataPlane is the WireGuard device port. Apply makes the device match cfg:
// it creates the device on the first config that has addresses, keeps
// sessions of peers whose config is unchanged, and returns nil without
// doing anything while cfg has no addresses and no device exists yet. A
// ListenPort it cannot bind (EADDRINUSE) is returned as its error, with
// the device still bound (to its old port, else any port) and its peers'
// sessions kept.
type DataPlane interface {
	Apply(ctx context.Context, cfg DataPlaneConfig) error
}

// DataPlaneConfig is the whole desired WireGuard state.
type DataPlaneConfig struct {
	// NodeKey is the node key the device must hold (its private half
	// comes from the identity adapter); a change makes the data plane
	// take the key the identity now holds, keeping its peers. Zero = keep
	// whatever key the device holds (static peers).
	NodeKey    keys.NodePublic
	Addresses  []netip.Prefix // the node's own overlay addresses
	ListenPort uint16         // UDP port; 0 = any free port
	Peers      []PeerConfig
}

// PeerConfig is one WireGuard peer: a key plus candidate endpoints. The
// order of Endpoints matters: the stock bind dials only the first one, and
// the connection manager sends to the first one outside the overlay until
// disco picks a path. DiscoKey and HomeDERP are for the connection manager
// (Paths); the data plane ignores them.
type PeerConfig struct {
	NodeKey    keys.NodePublic
	AllowedIPs []netip.Prefix
	Endpoints  []netip.AddrPort
	DiscoKey   keys.DiscoPublic
	HomeDERP   int // DERP region; 0 = unknown
}

// Router is the OS routing port: it puts Addresses on the tunnel interface
// and routes Routes through it, removing what an earlier Set installed
// and cfg no longer lists. A Set that fails only in setting up cfg.Forward
// (a missing iptables or conntrack match, an OS that cannot forward)
// returns an error matching ErrForwarding, with the failed command and
// its output in the text, and a *ForwardingError when it knows which
// address family failed; the Reconciler then serves that family's
// routes no more rather than fail the netmap (it sets cfg with Forward
// cut to the other family, else without Forward, which must remove
// whatever forwarding the failed Set left).
type Router interface {
	Set(ctx context.Context, cfg RouterConfig) error
}

// ErrForwarding is matched by a Router.Set error whose cause is the
// forwarding alone (RouterConfig.Forward).
var ErrForwarding = errors.New("setting up forwarding for the tailnet failed")

// ForwardingError is a Router.Set failure in setting up one address
// family's forwarding (IPv6 false: IPv4), such as a missing ip6tables.
// It matches ErrForwarding and Err. A Router that cannot tell the family
// returns a plain ErrForwarding error, which fails every family asked.
type ForwardingError struct {
	IPv6 bool
	Err  error
}

func (e *ForwardingError) Error() string {
	return fmt.Sprintf("%v (%s): %v", ErrForwarding, family(e.IPv6), e.Err)
}

func (e *ForwardingError) Unwrap() []error { return []error{ErrForwarding, e.Err} }

// family names an address family.
func family(v6 bool) string {
	if v6 {
		return "IPv6"
	}
	return "IPv4"
}

// fwdFailure is, per address family, why its forwarding is not set up
// (nil: it is, or it was not asked for).
type fwdFailure struct{ v4, v6 error }

func (f fwdFailure) any() bool { return f.v4 != nil || f.v6 != nil }

// add is f with err, the failure of a Set asking for fwd: the family a
// *ForwardingError names, else every family fwd asks for.
func (f fwdFailure) add(fwd Forwarding, err error) fwdFailure {
	var fe *ForwardingError
	switch {
	case errors.As(err, &fe) && fe.IPv6 && fwd.IPv6:
		f.v6 = err
	case errors.As(err, &fe) && !fe.IPv6 && fwd.IPv4:
		f.v4 = err
	default:
		if fwd.IPv4 {
			f.v4 = err
		}
		if fwd.IPv6 {
			f.v6 = err
		}
	}
	return f
}

// merge is f with g's failures for the families f has none for.
func (f fwdFailure) merge(g fwdFailure) fwdFailure {
	if f.v4 == nil {
		f.v4 = g.v4
	}
	if f.v6 == nil {
		f.v6 = g.v6
	}
	return f
}

// failed reports whether the family of p failed in f; a default route
// (the exit offer, which needs both families) fails with either.
func (f fwdFailure) failed(p netip.Prefix) bool {
	if netaddr.IsDefaultRoute(p) {
		return f.any()
	}
	if p.Addr().Is4() {
		return f.v4 != nil
	}
	return f.v6 != nil
}

// RouterConfig is the desired OS state of the tunnel interface.
type RouterConfig struct {
	Addresses []netip.Prefix
	Routes    []netip.Prefix // masked, sorted, without duplicates
	// Forward is the forwarding the node does for the tailnet (a subnet
	// router); zero = none. Only a Linux router installs it.
	Forward Forwarding
	// LAN are the host's own LAN prefixes while an exit node is chosen
	// (the default routes are in Routes), and AllowLAN whether they stay
	// on the LAN (--exit-node-allow-lan) or go through the exit node like
	// everything else: each OS router does what its routing needs for
	// that (plan 3 row 132).
	LAN      []netip.Prefix
	AllowLAN bool
}

// Forwarding is what a node that forwards for the tailnet needs from the
// OS (a subnet router, and plan 3 phase 7's exit node): packets from the
// tunnel forwarded to the node's other interfaces, and their replies
// back. The zero value forwards nothing.
type Forwarding struct {
	// IPv4 and IPv6 turn on forwarding of that family: the OS forwarding
	// switch, and FORWARD accept rules for the tunnel (hosts whose FORWARD
	// policy drops, such as Docker hosts): from the tunnel only to Routes,
	// into the tunnel only replies (connection tracking), so no other
	// interface of the host can start traffic into the tailnet.
	IPv4, IPv6 bool
	// Routes are the destinations forwarded from the tunnel (the served
	// subnet routes).
	Routes []netip.Prefix
	// SNAT masquerades forwarded packets from Sources (the overlay
	// prefixes) that leave through another interface, so hosts there need
	// no route back to the overlay.
	SNAT    bool
	Sources []netip.Prefix
}

// IsZero reports whether f forwards nothing.
func (f Forwarding) IsZero() bool { return !f.IPv4 && !f.IPv6 }

// without is f without the routes of the families that failed in fail,
// and without the default routes (the exit offer) when either did: what
// the router can still forward. SNAT and Sources stay.
func (f Forwarding) without(fail fwdFailure) Forwarding {
	if !fail.any() {
		return f
	}
	var out Forwarding
	for _, r := range f.Routes {
		if !fail.failed(r) {
			out.IPv4 = out.IPv4 || r.Addr().Is4()
			out.IPv6 = out.IPv6 || r.Addr().Is6()
			out.Routes = append(out.Routes, r)
		}
	}
	if !out.IsZero() {
		out.SNAT, out.Sources = f.SNAT, f.Sources
	}
	return out
}

func (f Forwarding) equal(g Forwarding) bool {
	return f.IPv4 == g.IPv4 && f.IPv6 == g.IPv6 && f.SNAT == g.SNAT && slices.Equal(f.Sources, g.Sources) && slices.Equal(f.Routes, g.Routes)
}
