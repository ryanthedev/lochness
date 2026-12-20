package logf

import (
	"io"
	"strings"
	"sync"
	"sync/atomic"
)

// Failures throttles the log lines of a failure that repeats, by count
// (the kernel has no wall clock): Fail says to log at runs 1, 2, 4, 8, ...,
// so n failures make about log2(n) lines. The zero value is ready to use,
// and its methods are safe for concurrent use.
//
// Two ways to use it (docs/errors-and-logging.md, section 5):
//   - A self-healing site (the store, a mesh link, a socket) calls Recover
//     on its first success (for a link that can connect and then die at
//     once: once it has stayed up a while), logs "recovered after N
//     failures" when N > 0, and so starts the next outage's lines at 1
//     again.
//   - An attacker-driven site (handshake failures, capacity refusals,
//     control refusals and broken control connections, STUN answers, uid
//     denials, pool exhaustion, Register refusals) never calls Recover, so
//     interleaved good traffic cannot reset the throttle.
type Failures struct {
	run, total atomic.Uint64
}

// Fail counts one failure. run is the failures since the last Recover,
// including this one; log is true when run is a power of two.
func (f *Failures) Fail() (run uint64, log bool) {
	f.total.Add(1)
	run = f.run.Add(1)
	return run, run&(run-1) == 0
}

// Recover ends the current run and returns its length (0 when nothing
// failed since the last Recover). A Fail racing it lands in either run, so
// the count it returns may be one off; nothing is lost from Total.
func (f *Failures) Recover() (run uint64) { return f.run.Swap(0) }

// Total is every failure counted since the zero value, across Recovers.
func (f *Failures) Total() uint64 { return f.total.Load() }

// Changed logs a persistent error when its text changes, not on every
// check. The zero value is ready to use, and its methods are safe for
// concurrent use.
type Changed struct {
	mu      sync.Mutex
	failing bool
	last    string // the text last logged, while failing
	repeats uint64 // failures not logged since the last logged one
}

// Fail records a failure. log is true when err's text differs from the
// last failure's, or when it is the first failure since Recover (or ever).
// repeats counts the failures not logged since the last logged one: on a
// logged call, how often the previous text repeated, so the line can say
// so; on an unlogged call, including this one. Fail panics on a nil err:
// nil is not a failure, call Recover.
func (c *Changed) Fail(err error) (log bool, repeats uint64) {
	if err == nil {
		panic("logf: Changed.Fail(nil)")
	}
	text := err.Error()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failing && text == c.last {
		c.repeats++
		return false, c.repeats
	}
	repeats, c.repeats = c.repeats, 0
	c.failing, c.last = true, text
	return true, repeats
}

// Recover ends the failure, so the next Fail logs whatever its text.
// wasFailing reports whether a failure was in progress, so the caller logs
// its recovery line once.
func (c *Changed) Recover() (wasFailing bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	wasFailing = c.failing
	c.failing, c.last, c.repeats = false, "", 0
	return wasFailing
}

// Writer returns an io.Writer that logs each Write as one line through f
// (nil discards), with one trailing newline trimmed: for a log.Logger
// (http.Server.ErrorLog), which writes one message per Write. It never
// fails and keeps no reference to the written bytes.
func Writer(f Func) io.Writer { return writer{Or(f)} }

type writer struct{ f Func }

func (w writer) Write(p []byte) (int, error) {
	w.f("%s", strings.TrimSuffix(string(p), "\n"))
	return len(p), nil
}
