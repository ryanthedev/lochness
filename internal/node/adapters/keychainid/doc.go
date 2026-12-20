// Package keychainid is the driven adapter implementing the node core's
// Identity port on iOS: the machine and node private keys live in the
// shared Keychain, reached through a SecretStore (nebridge's, over the C
// ABI's secret_get, secret_put, secret_replace and secret_delete), a
// disco key is generated per start. It also implements core.KeyRotator: a
// rotation stages the new key as lochness.node.next and commits it by
// replacing lochness.node, then deleting the staged item.
// Items hold the same typed envelope as plan 1's key files,
// {"v":1,"type":"machine"|"node","key":"privkey:<hex>"}; the codec is
// this package's own, since platform/keyfile keeps its codec unexported.
// Store has keystore.Store's method set, so the wiring treats both alike.
//
// Layer: node adapter. Imports: node/core, kernel/**, platform/**,
// stdlib, tailscale.com/types/key. Never another node adapter. No build
// tag.
package keychainid
