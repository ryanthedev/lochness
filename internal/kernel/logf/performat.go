package logf

import (
	"sync"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
)

// PerFormat returns a Func that logs through f at most once every period
// per format string: the first line of a format goes through, later ones
// within period of the last logged one are counted and dropped, and the
// next logged line of that format ends with " (N similar lines
// suppressed)". It tracks at most maxFormats formats (a format string is
// the caller's code, not data, so there are few); past that every new
// format shares one budget. It is for a library's logger that a peer can
// make chatty (upstream derpserver on a flapping mesh link). Safe for
// concurrent use.
func PerFormat(f Func, clk clock.Clock, period time.Duration, maxFormats int) Func {
	p := &perFormat{f: Or(f), clk: clk, period: period, max: maxFormats, seen: map[string]*formatState{}}
	return p.logf
}

type perFormat struct {
	f      Func
	clk    clock.Clock
	period time.Duration
	max    int

	mu       sync.Mutex
	seen     map[string]*formatState
	overflow formatState // the shared budget of formats past max
}

type formatState struct {
	last       time.Time // when a line was last logged; zero: never
	suppressed uint64
}

func (p *perFormat) logf(format string, args ...any) {
	now := p.clk.Now()
	p.mu.Lock()
	st, ok := p.seen[format]
	switch {
	case ok:
	case len(p.seen) < p.max:
		st = &formatState{}
		p.seen[format] = st
	default:
		st = &p.overflow
	}
	if !st.last.IsZero() && now.Sub(st.last) < p.period {
		st.suppressed++
		p.mu.Unlock()
		return
	}
	st.last = now
	n := st.suppressed
	st.suppressed = 0
	p.mu.Unlock()
	if n == 0 {
		p.f(format, args...)
		return
	}
	p.f(format+" (%d similar lines suppressed)", append(args, n)...)
}
