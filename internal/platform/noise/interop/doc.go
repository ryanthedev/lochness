// Package interop checks lochness's Noise IK (internal/platform/noise)
// against github.com/flynn/noise in both directions. It is a separate,
// test-only Go module so that flynn/noise never enters the main module's
// graph; `make test` runs it.
package interop
