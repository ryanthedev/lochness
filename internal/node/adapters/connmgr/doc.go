// Package connmgr is lochness's connection manager, the driven adapter
// that owns the node's UDP sockets. It implements wireguard-go's
// conn.Bind (handed to wgdevice by cmd/lochnessd), the node core's Paths
// port and its EndpointSource.
//
// Peers are named by node key: wgdevice writes endpoint=lk:<key hex> and
// ParseEndpoint returns that peer's one endpoint, while connmgr alone
// decides where its packets go (wireguard-go's roaming is disabled).
//
// A peer with a disco key gets disco pings (tailscale.com/disco, sealed
// with the shared disco key) to all of its candidates, over UDP and
// through the home DERP region (derpclient, our own HTTP-upgrade dialer
// on tailscale.com/derp); path selection (pathsel) takes the
// lowest-latency address a pong verified as its direct path. Until one
// is verified its packets go through the relay only (or, with no relay,
// to its first candidate); then over UDP only, so a packet never travels
// two paths. Attribution of a UDP source to a peer comes only from such
// pongs; a peer's accepted sources are its candidates plus the sources
// its pongs and first-seen pings came from (bounded by
// Options.MaxLearnedSources), and WireGuard datagrams from any other
// address are dropped and counted. A peer without a disco key (static
// peers) keeps the earlier rule: its claimed candidates are attributed,
// its direct path is confirmed by its packets (within 6.5 s), and every
// packet also goes through the relay.
//
// Hole punching: while a peer has no direct path, the probe loop also
// sends it, through the relay, a CallMeMaybe listing up to 16 of this
// node's endpoints; a CallMeMaybe is accepted only through the relay from
// that peer's key, with at most 16 entries none of which is unspecified,
// loopback, multicast, link-local, port 0 or inside the overlay, and at
// most one per 2 s per peer. Its entries become ping targets and
// accepted sources at once (each still pinged at most once per 5 s), so
// both sides ping each other together and both NATs open. Path
// health: the direct path of an active peer (a packet sent to it within
// 45 s) is pinged every 2 s and trusted 6.5 s after its last pong (12 s
// idle); when it expires the peer falls back to the relay, and a lost
// path must answer two pings in a row to be taken again; another path
// replaces the current one only when it is over 10% faster. Learned
// sources expire (ping-only after 15 s without a ping, pong-verified
// after 2 min without a pong). Path changes are logged ("connmgr: peer
// X path ...").
//
// Rebind (after a local network change) replaces the UDP sockets in
// place, on the same port when it can, without device.BindUpdate: the
// receive functions park while a family has no socket and resume on the
// new one; when no socket can be bound, binding is retried after 1 s,
// then twice as long each time (at most every minute), until it works
// or the next Rebind. Path selection starts over, STUN runs again, and
// the home DERP connection is redialed when its local address is gone
// (or pinged, and redialed when no pong comes within
// Options.DERPRebindPingTimeout).
//
// The probe loop of each Open also asks the home region's STUN server
// (on the same socket) for this node's public address, which
// LocalEndpoints lists first (an answer that is loopback, multicast,
// link-local, unspecified, port 0 or inside the overlay is not used);
// Changes signals when the endpoints or the home region change, so the
// node core reports them. Each datagram goes through the demux in order:
// STUN answer to an outstanding probe, disco (handled inline, never
// delivered), WireGuard. An address several peers accept is delivered
// with a fixed-address endpoint so no peer adopts it. Relayed packets are
// attributed by their DERP source key.
//
// The receive path allocates nothing: wireguard-go owns the buffers,
// connmgr preallocates the message headers and endpoints, and the demux
// table is an immutable snapshot behind an atomic pointer. Sockets come
// from Options.ListenConfig through the batchconn seam (recvmmsg on
// Linux).
//
// Layer: node adapter. Imports: node/core/**, kernel/**, platform/tskey,
// platform/clock, stdlib, golang.zx2c4.com/wireguard/...,
// tailscale.com/types/key, tailscale.com/derp, tailscale.com/disco,
// tailscale.com/net/stun, go4.org/mem, its own subpackages. It never
// imports another adapter.
package connmgr
