//go:build linux

// Package a has only a Linux-only file and no tests of its own: lab/run.sh
// cover must show it covered by package b's test (-coverpkg=./...).
package a

// Double is exercised only from package b's test.
func Double(n int) int {
	if n < 0 {
		return 0
	}
	return 2 * n
}
