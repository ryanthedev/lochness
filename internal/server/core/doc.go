// Package core is the lochness-server core: domain types, use cases
// (register, map and map streams fanned out by the hub, pre-auth keys,
// nodes, the generation poll that notices other processes' admin writes)
// and the ports it needs (Store, Random; Notifier for change pushes). The authenticated machine key is an argument of every call:
// the driving adapter has completed the control channel's handshake.
//
// Layer: server core (pure). Imports: the pure stdlib set, kernel/**,
// server/core/**. No I/O, no wall clock.
package core
