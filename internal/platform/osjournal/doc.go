// Package osjournal records the OS state a node adapter installed
// (addresses and routes from osrouter now; resolver files, policy rules
// and forwarding rules in later phases), so that the next start of
// lochnessd removes what a crashed run left behind, and a clean stop
// removes all of it. Each owner (an adapter) has its own file in the state
// directory, os-state-<owner>.json, written with platform/atomicfs (mode
// 0600). The node core never reads it: on iOS the OS removes the
// extension's utun with it, and no journal is kept.
//
// The file format: {"v":1,"entries":[{"kind":...,"dev":...,"prefix":...}]},
// decoded strictly (unknown fields refused), so a later phase that adds a
// field also bumps v.
//
// Layer: platform. Imports: kernel/strictjson, platform/atomicfs, stdlib.
package osjournal
