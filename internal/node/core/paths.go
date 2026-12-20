package core

import (
	"context"
	"net/netip"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// Paths is the connection manager port: it carries WireGuard packets to
// each peer (packets never pass through the core) and is told who the
// peers are and which addresses belong to the overlay.
type Paths interface {
	// SetOverlay names the prefixes inside the tailnet (the netmap's
	// overlay prefixes plus the node's own addresses). No UDP is sent to,
	// and no local endpoint is reported from, an address inside them.
	SetOverlay(prefixes []netip.Prefix)
	// SetPeers replaces the peer list: keys, candidate endpoints, disco
	// keys and home DERP regions.
	SetPeers(peers []PeerConfig)
	// Status is the current path of every peer, in SetPeers order.
	Status() []PeerPath
	// SetDERPMap replaces the DERP relay map. The home region is chosen
	// synchronously, so HomeDERP reports it as soon as SetDERPMap returns.
	SetDERPMap(m wire.DERPMap)
	// HomeDERP is the home DERP region's ID; 0 = none yet.
	HomeDERP() int
	// Rebind follows a local network change; addrs are the host's
	// interface addresses now (LinkChange.Addrs). It replaces the UDP
	// sockets in place (WireGuard keeps running), re-probes every path,
	// and redials DERP connections whose local address is not among
	// addrs (pinging the others); new endpoints are signalled through
	// EndpointSource.Changes, not returned. An error means no socket
	// could be bound; the implementation keeps retrying on its own (the
	// core only logs it).
	Rebind(ctx context.Context, addrs []netip.Prefix) error
	// Rekey takes the node key the identity now holds, after a rotation:
	// disco pings carry the new public key at once, and an open DERP
	// connection is replaced by one under the new key (the server evicted
	// the old one). An error means the connection manager is not open; it
	// takes the key when it opens.
	Rekey(ctx context.Context) error
	// SetTLSRoots sets the CA certificates (PEM) an https DERP relay must
	// chain to; nil = the system roots. An open relay connection under
	// other roots is replaced; equal roots change nothing. A PEM with no
	// certificate is an error and changes nothing.
	SetTLSRoots(pem []byte) error
}

// LinkMonitor reports local network changes (interface addresses, the
// default route). Changes delivers the current state first (the baseline
// later states are compared with), then the state after each change; a
// slow reader sees only the newest. A nil channel means no events. The node core never constructs one: cmd/lochnessd (or a
// platform's app) injects it.
type LinkMonitor interface {
	Changes() <-chan LinkChange
}

// LinkChange is the host's network state after a change.
type LinkChange struct {
	DefaultInterface string         // the default route's interface; "" = none
	Addrs            []netip.Prefix // every address of every up interface, loopback included
	Seq              uint64         // optional monotonic sequence from the monitor (0 = unused)
}

// PeerPath kinds.
const (
	PathDirect = "direct"
	PathDERP   = "derp"
	PathNone   = "none"
)

// PeerPath is how packets to one peer travel right now. A Paths may send
// a direct peer's packets through DERP as well, as connmgr does for a
// peer without a disco key.
type PeerPath struct {
	NodeKey  keys.NodePublic
	Kind     string         // PathDirect, PathDERP or PathNone
	Addr     netip.AddrPort // the UDP address (direct)
	Region   int            // the DERP region (derp)
	LastPong time.Time      // zero until disco has confirmed the path
	Latency  time.Duration  // that pong's round trip; 0 = unknown
}

// Pinger is the optional active-ping capability of a Paths (connmgr has
// it): Backend.Ping uses it when its Paths implements it.
type Pinger interface {
	// Ping sends a fresh disco ping to the peer with node key k, over its
	// direct path when it has one, else through the relay, and nudges
	// path discovery (a CallMeMaybe and candidate probes) so a later ping
	// may find a direct path. It returns when the matching pong arrives,
	// or with ctx's error.
	Ping(ctx context.Context, k keys.NodePublic) (PingResult, error)
}

// PingResult is the pong that answered a Pinger's ping: Kind is PathDirect
// (Addr the UDP address it came from) or PathDERP (Region the relay's),
// Latency the round trip.
type PingResult struct {
	Kind    string
	Addr    netip.AddrPort
	Region  int
	Latency time.Duration
}
