// Package adminapi is the driving adapter for administration over HTTP:
// /api/v1/nodes (list, delete, expire, set expiry) and /api/v1/preauthkeys
// (list, create), each request authorized by "Authorization: Bearer <API
// key>" (keys made by lochness-server apikey create, stored hashed by the
// core). Until TLS lands (plan 3 phase 2) it listens only on a unix
// socket or a loopback address: ParseAddr and Listen refuse anything else
// before binding.
//
// Layer: server adapter. Imports: server/core/**, kernel/**, stdlib.
package adminapi
