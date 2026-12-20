// Package sub is in a subdirectory: its sites are reported by path.
package sub

import "os"

func Bad() { os.Remove("x") } // bad

// G is a generic func with two type parameters.
func G[A, B any]() error { return nil }
