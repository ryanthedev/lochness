// Package stunserver is lochness-server's STUN responder (a driving
// adapter on its own UDP socket, wired by cmd/lochness-server): it answers
// every STUN binding request with the address the request came from, so
// nodes learn their public endpoints on the socket WireGuard uses. Its
// port travels in the DERP map (DERPNode.STUNPort).
//
// Layer: server adapter. Imports: stdlib, tailscale.com/net/stun.
package stunserver
