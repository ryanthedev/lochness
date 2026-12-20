// Package logf is the shared logging func type and its helpers: the
// printf-style Func every component takes (nil means discard), Or to
// default a nil one, With to prefix every line, the count-based throttles
// Failures and Changed for failures that repeat, and Writer to hand a Func
// to a log.Logger. See docs/errors-and-logging.md.
//
// Import it as lf: locals, parameters and funcs named logf are common.
//
// Layer: shared kernel (pure). Imports: the pure stdlib set.
package logf
