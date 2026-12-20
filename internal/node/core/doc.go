// Package core is the lochnessd node core: domain types, use cases and the
// ports it drives. Ports: Identity (keys), DataPlane (WireGuard device),
// Router (OS addresses and routes), ControlConnector/ControlClient (the
// coordination server), StateStore (pin, node ID, addresses),
// EndpointSource (local UDP endpoints), Random, and the mesh SSH ports
// (SSHDeps: SSHStore, SSHService, HostKeyProvider). Use cases: Reconciler
// (desired state to port calls) and Backend (pin, register, the netmap
// stream and its reconnects; SSHAuthorizer for the SSH service).
//
// Layer: node core (pure). Imports: the pure stdlib set, kernel/**,
// node/core/**. No I/O, no wall clock, never private keys.
package core
