// Package linkmon is the node's own link monitor (no tailscale.com
// netmon): it implements the node core's LinkMonitor for macOS and
// Linux. Any message on a route socket (Linux rtnetlink link, address
// and route groups; macOS PF_ROUTE) wakes it, and a slow poll catches
// what a lost event would miss; it then reads the state through
// net.Interfaces and the route table (rtnetlink dump, or the PF_ROUTE
// RIB via golang.org/x/net/route), never os/exec, and delivers a
// LinkChange when the addresses or the default interface differ from the
// last ones. iOS supplies its own LinkMonitor from the Swift side.
//
// Layer: node adapter. Imports: node/core, kernel/logf, stdlib,
// golang.org/x/sys/unix, golang.org/x/net/route (darwin). It never imports
// another adapter. On iOS (where _darwin.go files are selected too) the
// package is empty: every file but this one is !ios, and the Network
// Extension gets its link changes from the system (plan 4's pathmon).
package linkmon
