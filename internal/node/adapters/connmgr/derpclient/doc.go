// Package derpclient is the node's DERP client: one Client per DERP
// region keeps a connection to one of the region's relays and relays
// WireGuard packets both ways. It dials through an injected Dial (plan
// 3's tunnel bypass), upgrades GET /derp with "Upgrade: DERP" itself and
// runs tailscale.com/derp's client on the connection; it does not use
// derphttp or netmon.
//
// A connect attempt (dial, TLS for https, upgrade, DERP handshake and the
// relay's first ServerInfo) is bounded by ConnectTimeout. The relay's key
// from the netmap is pinned: the ServerInfo box opens only with the
// pinned key's private half, so a relay that merely echoes the public key
// is refused. Failed or broken connections are retried with jittered
// backoff (1 s doubling to 30 s), reset once a relay admitted the client.
// Sends go through a bounded drop-oldest Queue drained by one writer per
// connection, every write bounded by WriteTimeout, so Send never blocks;
// liveness after the handshake is derp.Client.Recv's own 120 s read
// deadline. After a local network change the connection manager calls
// Redial (drop the connection, or cut a connect attempt or backoff short,
// and dial the same relay again at once) or CheckAlive (a DERP ping sent
// through the writer, so Recv keeps one caller, and a redial when no pong
// comes in time); LocalAddr tells it which address the connection uses.
// Queue is also the connection manager's receive hand-off.
//
// Layer: node adapter subpackage of connmgr. Imports: kernel/**,
// platform/httpx, platform/tskey, stdlib, tailscale.com/derp,
// tailscale.com/types/key.
package derpclient
