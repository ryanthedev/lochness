// Package keystore is the driven adapter implementing the node core Identity
// port: machine and node keys persisted as typed key files, a disco key
// generated per start.
//
// Layer: node adapter. Imports: node/core/**, kernel/**, platform/**,
// stdlib, tailscale.com/types/key. Never another node adapter.
package keystore
