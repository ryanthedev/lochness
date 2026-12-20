//go:build !ios

// Command lochnessd is the lochness node daemon for macOS and Linux (not
// iOS, whose node runs in the Network Extension: every file is !ios, as
// linkmon is). It is a composition root:
// it constructs the node adapters (keystore, statestore, wgdevice,
// osrouter, control, ipc, staticpeers) and wires them into the node core. Its logic lives in
// run(args, stdout, stderr).
//
// Imports: internal/node/**, kernel/**, platform/**, stdlib,
// tailscale.com/types/key, go4.org/mem. Never internal/server/** or cli/**.
package main
