package sshserver

import "time"

// bucket is a token bucket: burst tokens, one more every every.
type bucket struct {
	tokens float64
	burst  float64
	every  time.Duration
	last   time.Time
}

func newBucket(burst int, every time.Duration, now time.Time) *bucket {
	return &bucket{tokens: float64(burst), burst: float64(burst), every: every, last: now}
}

// take spends a token at now, reporting whether there was one.
func (b *bucket) take(now time.Time) bool {
	if d := now.Sub(b.last); d > 0 {
		b.tokens = min(b.burst, b.tokens+float64(d)/float64(b.every))
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// full reports whether the bucket holds its whole burst at now (it is
// then the same as a new one).
func (b *bucket) full(now time.Time) bool {
	return b.tokens+float64(now.Sub(b.last))/float64(b.every) >= b.burst
}
