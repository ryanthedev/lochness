// Package cli is the driving adapter for the lochness-server subcommands
// (init, key, preauthkey, nodes, serve). Store opener and serve function are
// injected by cmd/lochness-server.
//
// Layer: server adapter. Imports: server/core/**, kernel/**, platform/**,
// stdlib, tailscale.com/types/key.
package cli
