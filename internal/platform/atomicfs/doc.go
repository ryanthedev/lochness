// Package atomicfs writes files without partial states: CreateExclusive
// creates a file only if it does not exist yet (temp file + fsync + hard
// link, so concurrent creators agree on one winner), and Replace swaps a
// file atomically (temp file + fsync + rename). Read returns an existing
// file under the same checks CreateExclusive applies to one. ReadPrivate
// reads a root-only file (a daemon's secret or settings) through one
// descriptor, checking its owner, mode and directory on it.
//
// Layer: platform. Imports: stdlib and golang.org/x/sys/unix (openat).
package atomicfs
