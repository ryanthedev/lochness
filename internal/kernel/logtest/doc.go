// Package logtest records log lines for tests: a Recorder's Logf satisfies
// logf.Func and keeps each formatted line.
//
// Layer: shared kernel test support (buildcheck supportPkgs). Imports: the
// pure stdlib set plus testing; importable only from _test.go files.
package logtest
