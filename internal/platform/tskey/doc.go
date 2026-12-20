// Package tskey converts between the kernel public-key types (kernel/keys)
// and tailscale.com/types/key.
//
// Layer: platform (adapter helper; never imported by a core).
// Imports: kernel/**, stdlib, tailscale.com/types/key, go4.org/mem.
package tskey
