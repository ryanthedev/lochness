// Package instancelock keeps lochnessd to one daemon per host and per
// state directory (plan 3 row 192: v1 runs one lochnessd per host, since
// the Linux policy rule and table 5270 and the iptables rules are
// host-wide, and a state directory's journals belong to one daemon). A
// lock is an exclusive flock on a file, which the kernel drops when the
// process dies (kill -9 included), so a stale lock never needs cleaning
// up. The holder writes its pid into the file, and a refused daemon names
// it. Not in the iOS graph: nebridge refuses a second live handle itself.
//
// Layer: node adapter. Imports: stdlib.
package instancelock
