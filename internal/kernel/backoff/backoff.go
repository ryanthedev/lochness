package backoff

import (
	"math"
	"time"
)

// Backoff yields retry delays that double from Base up to Max. The zero
// value of the unexported state starts at Base; set Base and Max before the
// first Next and do not change them after.
type Backoff struct {
	Base, Max time.Duration

	cur time.Duration // the last delay; 0 = none yet
	n   int           // Next calls since the last Reset
}

// Next returns the next delay: Base first, then twice the last one, never
// above Max (Max wins when it is below Base). It never overflows, however
// large Max is or however long retries go on. With Base 0 every delay is 0.
func (b *Backoff) Next() time.Duration {
	b.n++
	if b.cur > b.Max/2 { // doubling would pass Max (or overflow)
		b.cur = b.Max
	} else {
		b.cur = min(max(2*b.cur, b.Base), b.Max)
	}
	return b.cur
}

// Reset makes the next delay Base again.
func (b *Backoff) Reset() { b.cur, b.n = 0, 0 }

// Attempts is the number of Next calls since the last Reset.
func (b *Backoff) Attempts() int { return b.n }

// Jitter returns d plus r % (d/4 + 1), a draw from [0, d/4] when r is
// uniform. A d at or below 0 is returned as is, and the sum saturates at
// the largest Duration rather than wrapping.
func Jitter(d time.Duration, r uint64) time.Duration {
	if d <= 0 {
		return d
	}
	j := time.Duration(r % (uint64(d/4) + 1))
	if d > math.MaxInt64-j {
		return math.MaxInt64
	}
	return d + j
}
