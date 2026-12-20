// Package statestore is the driven adapter implementing the node core
// StateStore port: the server URL, pinned server key, node ID, addresses,
// hostname and want-running flag in a 0600 JSON file in the state
// directory, replaced atomically; and the SSHStore port: the SSH settings
// (plan 8) in their own 0600 file, ssh.json, which only the root daemon
// writes. The store holds an exclusive lock on the directory while open.
//
// Layer: node adapter. Imports: node/core/**, kernel/**, platform/**, stdlib.
package statestore
