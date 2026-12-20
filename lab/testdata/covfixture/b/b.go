// Package b calls the Linux-only package a.
package b

import "example.com/covfixture/a"

// Quad is Double twice.
func Quad(n int) int { return a.Double(a.Double(n)) }
