// Command lochness-ios is the cgo shim of the iOS framework LochnessKit:
// built with -buildmode c-archive, it exports the C ABI of lochness.h
// (cabi.go) over internal/node/nebridge. It holds no logic beyond
// converting C values. Without cgo it builds to an empty program, so
// go list, go vet and the license check work on every platform.
//
// Layer: cmd (cmd/lochness-ios). Imports: internal/node/nebridge,
// kernel/**, platform/**, stdlib and "C" (the only package that may).
package main

func main() {}
