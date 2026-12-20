// Command lochness-server is the lochness coordination server. It is a
// composition root: it constructs the server adapters and wires them into
// the server core. Its logic lives in run(args, stdout, stderr).
//
// Imports: internal/server/**, kernel/**, platform/**, stdlib,
// tailscale.com/types/key, go4.org/mem. Never internal/node/** or cli/**.
package main
