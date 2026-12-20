//go:build lochness_never

package a

// Sub never builds here, so no profile holds it.
func Sub(x, y int) int { return x - y }
