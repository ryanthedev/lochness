// Command lochness is the lochness CLI; it talks to lochnessd over the
// local API and wires internal/cli. Its logic lives in run(args, stdout,
// stderr).
//
// Imports: internal/cli/**, kernel/**, platform/**, stdlib. Never
// internal/server/** or internal/node/**.
package main
