// Package keyfile stores typed private keys (machine, node) in 0600 files
// on top of atomicfs. The envelope {"v":1,"type":"machine"|"node","key":...}
// keeps machine and node keys, which share the "privkey:" text prefix, from
// being swapped.
//
// Layer: platform. Imports: platform/atomicfs, stdlib,
// tailscale.com/types/key.
package keyfile
