// Package wire defines the control-protocol messages exchanged between
// lochnessd and lochness-server (RegisterRequest, MapRequest, MapResponse,
// Node, ...), and the link messages between linked servers (LinkMsg), with
// JSON tags and Validate methods for their field limits.
//
// Layer: shared kernel (pure). Imports: the pure stdlib set and kernel/**.
package wire
