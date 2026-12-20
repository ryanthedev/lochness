package logf

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
)

type lines struct {
	mu sync.Mutex
	l  []string
}

func (r *lines) logf(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.l = append(r.l, fmt.Sprintf(format, args...))
}

// fixedClock is a clock.Clock whose Now is set by the test; it makes no
// timers.
type fixedClock struct {
	clock.Clock
	now time.Time
}

func (c *fixedClock) Now() time.Time { return c.now }

// DW-2.8: one line per format per period after the first; the next logged
// line counts what was held back; formats are apart; formats past the cap
// share one budget.
func TestP3_DW_2_8_PerFormat(t *testing.T) {
	var r lines
	clk := &fixedClock{now: time.Unix(1e9, 0)}
	f := PerFormat(r.logf, clk, 10*time.Second, 2)
	// A flap 10 times a second for 60 s, two formats.
	for i := range 600 {
		f("mesh: lost %s", "peer")
		f("mesh: connected to %d", i)
		clk.now = clk.now.Add(100 * time.Millisecond)
	}
	if len(r.l) != 12 { // 6 periods x 2 formats
		t.Fatalf("%d lines, want 12: %q", len(r.l), r.l)
	}
	if r.l[0] != "mesh: lost peer" || r.l[1] != "mesh: connected to 0" || r.l[2] != "mesh: lost peer (99 similar lines suppressed)" {
		t.Fatalf("lines %q", r.l[:3])
	}
	// Formats past the cap (2) share one budget.
	r.l = nil
	f("third %d", 1)
	f("fourth %d", 2)
	if len(r.l) != 1 || r.l[0] != "third 1" {
		t.Fatalf("overflow lines %q", r.l)
	}
	clk.now = clk.now.Add(10 * time.Second)
	f("fourth %d", 3)
	if len(r.l) != 2 || !strings.HasSuffix(r.l[1], "(1 similar lines suppressed)") {
		t.Fatalf("overflow lines %q", r.l)
	}
}

func TestPerFormatNilDiscards(t *testing.T) {
	PerFormat(nil, &fixedClock{}, time.Second, 1)("x")
}

// DW-2.8: ThrottledWriter logs Writes 1, 2, 4, ... with their running
// count and the text kept.
func TestP3_DW_2_8_ThrottledWriter(t *testing.T) {
	var r lines
	var fails Failures
	w := ThrottledWriter(r.logf, &fails)
	for range 1000 {
		if n, err := w.Write([]byte("http: TLS handshake error from 192.0.2.1:1: EOF\n")); n != 48 || err != nil {
			t.Fatal(n, err)
		}
	}
	if len(r.l) != 10 || r.l[0] != "http: TLS handshake error from 192.0.2.1:1: EOF (line 1)" || !strings.HasSuffix(r.l[9], "(line 512)") {
		t.Fatalf("%d lines: %q", len(r.l), r.l)
	}
}
