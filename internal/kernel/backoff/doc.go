// Package backoff is the shared retry delay: Backoff doubles from Base up
// to Max, and Jitter adds up to a quarter of a delay from caller-supplied
// randomness (math/rand is not in the pure set, and callers decide what a
// randomness failure means).
//
// Layer: shared kernel (pure). Imports: the pure stdlib set. Never calls
// the wall clock.
package backoff
