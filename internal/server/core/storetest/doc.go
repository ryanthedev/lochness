// Package storetest is the contract suite every core.Store implementation
// must pass (Run), plus
// NewMem, an in-memory Store for core tests, and the shared fixtures
// (NewSeqRand, MachineKey, NodeKey, DiscoKey) of the server's tests.
//
// Layer: core test-support package. Imports: core rules plus testing.
// Importable only from _test.go files.
package storetest
