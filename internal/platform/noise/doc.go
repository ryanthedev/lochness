// Package noise implements Noise_IK_25519_ChaChaPoly_BLAKE2s (Noise spec
// rev 34) for the control channel: Initiate/Respond run the handshake and
// Conn is the encrypted, ordered transport (2-byte big-endian length before
// every message after msg1, little-endian nonce counters, no rekey).
// flynn/noise interop tests live in the separate interop module.
//
// Layer: platform. Imports: stdlib, tailscale.com/types/key, go4.org/mem,
// golang.org/x/crypto/{curve25519,chacha20poly1305,blake2s,hkdf}.
package noise
