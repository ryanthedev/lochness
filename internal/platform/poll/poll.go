package poll

import "time"

// interval is how often Until checks cond.
const interval = 5 * time.Millisecond

// Until checks cond every 5 ms until it holds, and returns how long that
// took, clamped to [0, limit] so a caller can subtract it from a later
// limit (a sleep or a slow cond can overshoot limit). The time counts
// every cond call, the last one included. If limit passes first,
// it fails tb with "<what> not within <limit>; state: <state()>" (no
// "; state:" part when state is nil) and returns the time waited.
func Until(tb interface {
	Helper()
	Fatalf(string, ...any)
}, limit time.Duration, what string, cond func() bool, state func() string) time.Duration {
	tb.Helper()
	start := time.Now()
	for {
		ok := cond()
		took := time.Since(start) // after cond, so its own time counts
		if ok {
			return min(took, max(limit, 0))
		}
		if took > limit {
			if state == nil {
				tb.Fatalf("%s not within %v", what, limit)
			} else {
				tb.Fatalf("%s not within %v; state: %s", what, limit, state())
			}
			return took
		}
		time.Sleep(interval)
	}
}
