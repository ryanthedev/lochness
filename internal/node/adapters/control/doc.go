// Package control is the driven adapter implementing the node core
// ControlConnector/ControlClient ports over the Noise control channel:
// GET /key for trust on first use, and one HTTP-upgraded Noise connection
// per call (a raw request write plus http.ReadResponse on the dialled
// conn). It canonicalizes server URLs, waits out 429 answers, and tells a
// changed server key (core.ServerKeyChangedError) from a transient
// handshake failure.
//
// Layer: node adapter. Imports: node/core/**, kernel/**, platform/**,
// stdlib, tailscale.com/types/key.
package control
