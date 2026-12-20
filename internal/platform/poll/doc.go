// Package poll waits in tests for a condition that another goroutine
// makes true. It takes a minimal testing.TB-shaped interface rather than
// importing testing, so it can be faked.
//
// Layer: platform. Imports: stdlib.
package poll
