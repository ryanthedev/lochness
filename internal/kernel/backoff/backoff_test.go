package backoff

import (
	"math"
	"slices"
	"testing"
	"time"
)

const s, m = time.Second, time.Minute

// seq returns the first n delays of b.
func seq(b *Backoff, n int) []time.Duration {
	out := make([]time.Duration, n)
	for i := range out {
		out[i] = b.Next()
	}
	return out
}

func TestP5_DW_2_2_Next(t *testing.T) {
	for _, tc := range []struct {
		name      string
		base, max time.Duration
		want      []time.Duration
	}{
		// The three sequences the tree uses today.
		{"node core retry (1 s to 1 m)", s, m, []time.Duration{s, 2 * s, 4 * s, 8 * s, 16 * s, 32 * s, m, m}},
		{"node core key retry (1 m to 5 m)", m, 5 * m, []time.Duration{m, 2 * m, 4 * m, 5 * m, 5 * m}},
		{"derpclient (1 s to 30 s)", s, 30 * s, []time.Duration{s, 2 * s, 4 * s, 8 * s, 16 * s, 30 * s, 30 * s}},
		{"base 0 stays 0", 0, m, []time.Duration{0, 0, 0}},
		{"max below base: max wins", 10 * s, 3 * s, []time.Duration{3 * s, 3 * s, 3 * s}},
		{"max equals base", 5 * s, 5 * s, []time.Duration{5 * s, 5 * s}},
		{"max 0", s, 0, []time.Duration{0, 0}},
		{"odd max", 1, 3, []time.Duration{1, 2, 3, 3}},
	} {
		b := Backoff{Base: tc.base, Max: tc.max}
		if got := seq(&b, len(tc.want)); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestP5_DW_2_2_NextNeverOverflows(t *testing.T) {
	for _, max := range []time.Duration{math.MaxInt64, math.MaxInt64 - 1, math.MaxInt64/2 + 1} {
		b := Backoff{Base: s, Max: max}
		prev := time.Duration(0)
		for i := range 200 {
			d := b.Next()
			if d <= 0 || d > max || d < prev {
				t.Fatalf("max %v: delay %d = %v after %v", max, i, d, prev)
			}
			prev = d
		}
		if prev != max {
			t.Fatalf("max %v: settled at %v", max, prev)
		}
	}
}

func TestP5_DW_2_2_Reset(t *testing.T) {
	b := Backoff{Base: s, Max: m}
	seq(&b, 10)
	b.Reset()
	if d := b.Next(); d != s {
		t.Fatalf("Next after Reset = %v, want Base %v", d, s)
	}
	if d := b.Next(); d != 2*s {
		t.Fatalf("second Next after Reset = %v, want %v", d, 2*s)
	}
}

func TestP5_DW_2_2_Attempts(t *testing.T) {
	var b Backoff
	if b.Attempts() != 0 {
		t.Fatalf("zero Backoff Attempts = %d", b.Attempts())
	}
	b = Backoff{Base: s, Max: m}
	seq(&b, 3)
	if b.Attempts() != 3 {
		t.Fatalf("Attempts = %d after 3 Next, want 3", b.Attempts())
	}
	seq(&b, 20) // past the cap, still counted
	if b.Attempts() != 23 {
		t.Fatalf("Attempts = %d, want 23", b.Attempts())
	}
	b.Reset()
	if b.Attempts() != 0 {
		t.Fatalf("Attempts = %d after Reset, want 0", b.Attempts())
	}
}

func TestP5_DW_2_2_Jitter(t *testing.T) {
	for _, tc := range []struct {
		name string
		d    time.Duration
		r    uint64
		want time.Duration
	}{
		{"r 0 adds nothing", 8 * s, 0, 8 * s},
		{"upper bound d/4 is reachable", 8 * s, uint64(2 * s), 10 * s},
		{"r wraps at d/4+1", 8 * s, uint64(2*s) + 1, 8 * s},
		{"middle", 8 * s, 12345, 8*s + 12345},
		{"max r", 8 * s, math.MaxUint64, 8*s + time.Duration(math.MaxUint64%uint64(2*s+1))},
		{"d below 4: only 0 can be added", 3, math.MaxUint64, 3},
		{"d 4: 0 or 1", 4, 1, 5},
		{"d 0", 0, 99, 0},
		{"negative d", -s, 99, -s},
		{"saturates at the largest Duration", math.MaxInt64, math.MaxUint64, math.MaxInt64},
		{"near the top, no wrap", math.MaxInt64 - 10, 11, math.MaxInt64},
		{"near the top, fits", math.MaxInt64 - 10, 10, math.MaxInt64},
	} {
		if got := Jitter(tc.d, tc.r); got != tc.want {
			t.Errorf("%s: Jitter(%v, %d) = %v, want %v", tc.name, tc.d, tc.r, got, tc.want)
		}
	}
	// Every r lands in [d, d + d/4].
	d := 100 * time.Millisecond
	for r := uint64(0); r < 1e5; r += 997 {
		if j := Jitter(d, r*1e6+r); j < d || j > d+d/4 {
			t.Fatalf("Jitter(%v, %d) = %v outside [d, d+d/4]", d, r, j)
		}
	}
}
