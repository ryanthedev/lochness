// Package e2e is the in-process test harness: a real server plus N
// userspace-netstack nodes (e2e.Start arrives in plan 1 Phase 7). Its
// tests run adapters together that may not import each other, e.g.
// httpapi + sqlite + control (Phase 6).
//
// Layer: test harness. May import anything in the module; importable only
// from _test.go files.
package e2e
