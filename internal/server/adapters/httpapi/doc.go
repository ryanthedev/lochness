// Package httpapi is the driving adapter exposing the server core over HTTP:
// GET /key (the server's public machine key) and POST /control, an HTTP
// upgrade to the Noise IK control channel carrying one request envelope and
// one response envelope per connection (kernel/wire). It adds per-source
// rate limiting, a connection cap and read/write deadlines; who is served
// is decided by the core alone, from the machine key the handshake
// authenticated.
//
// Layer: server adapter. Imports: server/core/**, kernel/**, platform/**,
// stdlib, tailscale.com/types/key, golang.org/x/time/rate.
package httpapi
