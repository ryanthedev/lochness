// Package osrouter is the driven adapter implementing the node core Router
// port: it puts the overlay addresses on the TUN interface and routes peer
// prefixes through it, with `ip` on Linux and `ifconfig`/`route` on macOS,
// or does nothing for the userspace netstack. Commands run through a
// runner seam and the command set is chosen from a GOOS value, so both
// tables are tested on any host.
//
// Layer: node adapter. Imports: node/core/**, kernel/**, platform/**,
// stdlib, golang.org/x/sys/....
package osrouter
