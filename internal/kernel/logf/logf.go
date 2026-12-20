package logf

import (
	"io"
	"strings"
)

// Func is a printf-style logging func. It is an alias, not a defined type,
// so a Func is assignable to tailscale's named logger.Logf (which
// derpserver.New and derp.NewClient take) and to any other named func
// type of the same shape.
type Func = func(format string, args ...any)

// Discard logs nothing.
func Discard(string, ...any) {}

// Or returns f, or Discard when f is nil.
func Or(f Func) Func {
	if f == nil {
		return Discard
	}
	return f
}

// With returns a Func that logs through f with prefix before every line.
// The prefix is literal text: a % in it is escaped. Build a dynamic prefix
// with fmt.Sprintf first. An empty prefix returns f as is (a nil f stays
// nil, which already means discard); otherwise a nil f discards.
func With(f Func, prefix string) Func {
	if prefix == "" {
		return f
	}
	f, prefix = Or(f), strings.ReplaceAll(prefix, "%", "%%")
	return func(format string, args ...any) { f(prefix+format, args...) }
}

// Close closes c and logs a failure through f (nil discards), naming
// what was closed: "closing <what>: <err>".
func Close(f Func, what string, c io.Closer) {
	if err := c.Close(); err != nil {
		Or(f)("closing %s: %v", what, err)
	}
}

// ThrottledWriter is Writer through fails: each Write is one failure,
// logged only when fails.Fail says so (runs 1, 2, 4, ...), with its text
// kept and " (line N)" appended. It is for an http.Server.ErrorLog that
// clients drive: a TLS handshake error per scanner connection would
// otherwise be a log line per connection.
func ThrottledWriter(f Func, fails *Failures) io.Writer { return throttledWriter{Or(f), fails} }

type throttledWriter struct {
	f     Func
	fails *Failures
}

func (w throttledWriter) Write(p []byte) (int, error) {
	if n, ok := w.fails.Fail(); ok {
		w.f("%s (line %d)", strings.TrimSuffix(string(p), "\n"), n)
	}
	return len(p), nil
}
