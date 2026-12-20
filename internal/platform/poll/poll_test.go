package poll

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// fakeTB records Fatalf instead of stopping the goroutine.
type fakeTB struct {
	helpers int
	fatals  []string
}

func (f *fakeTB) Helper() { f.helpers++ }
func (f *fakeTB) Fatalf(format string, a ...any) {
	f.fatals = append(f.fatals, fmt.Sprintf(format, a...))
}

// after returns a cond that holds from its nth call on.
func after(n int) (func() bool, *int) {
	calls := 0
	return func() bool { calls++; return calls >= n }, &calls
}

func TestP5_DW_2_5_Success(t *testing.T) {
	var tb fakeTB
	cond, calls := after(3)
	limit := time.Minute
	took := Until(&tb, limit, "three calls", cond, func() string { return "unused" })
	if len(tb.fatals) != 0 || *calls != 3 || tb.helpers != 1 {
		t.Fatalf("fatals %q, calls %d, helpers %d", tb.fatals, *calls, tb.helpers)
	}
	if took < 2*interval || took > limit {
		t.Fatalf("took %v, want at least two polls and at most %v", took, limit)
	}
}

func TestP5_DW_2_5_SuccessAtOnce(t *testing.T) {
	var tb fakeTB
	cond, calls := after(1)
	if took := Until(&tb, time.Minute, "x", cond, nil); took < 0 || took > time.Minute || *calls != 1 || len(tb.fatals) != 0 {
		t.Fatalf("took %v, calls %d, fatals %q", took, *calls, tb.fatals)
	}
	// The return is clamped to [0, limit] even when cond is checked after limit.
	if took := Until(&tb, -time.Second, "x", func() bool { return true }, nil); took != 0 {
		t.Fatalf("negative limit: took %v, want 0", took)
	}
	if took := Until(&tb, 0, "x", func() bool { return true }, nil); took != 0 || len(tb.fatals) != 0 {
		t.Fatalf("limit 0: took %v, fatals %q", took, tb.fatals)
	}
}

func TestP5_DW_2_5_TimeoutMessage(t *testing.T) {
	var tb fakeTB
	cond, calls := after(1 << 30)
	took := Until(&tb, -time.Nanosecond, "peer listed", cond, func() string { return "peers=[] state=Starting" })
	if len(tb.fatals) != 1 || tb.fatals[0] != "peer listed not within -1ns; state: peers=[] state=Starting" {
		t.Fatalf("fatals = %q", tb.fatals)
	}
	if *calls != 1 || took < 0 {
		t.Fatalf("calls %d, took %v: want one check, then the failure", *calls, took)
	}
}

func TestP5_DW_2_5_NilState(t *testing.T) {
	var tb fakeTB
	Until(&tb, -time.Nanosecond, "relay up", func() bool { return false }, nil)
	if len(tb.fatals) != 1 || tb.fatals[0] != "relay up not within -1ns" || strings.Contains(tb.fatals[0], "state") {
		t.Fatalf("fatals = %q", tb.fatals)
	}
}

func TestP5_DW_2_5_TimeoutAfterPolling(t *testing.T) {
	var tb fakeTB
	cond, calls := after(1 << 30)
	limit := 3 * interval
	took := Until(&tb, limit, "never", cond, nil)
	if len(tb.fatals) != 1 || took <= limit || *calls < 2 {
		t.Fatalf("fatals %q, took %v, calls %d", tb.fatals, took, *calls)
	}
}

// *testing.T satisfies the tb interface.
func TestP5_DW_2_5_RealT(t *testing.T) {
	Until(t, time.Minute, "true", func() bool { return true }, nil)
}

// A slow cond's own time counts: the success return includes the last
// call, and a failed call that runs past limit ends the wait at once.
func TestSlowCondTimeCounts(t *testing.T) {
	const slow = 20 * time.Millisecond
	var tb fakeTB
	took := Until(&tb, time.Minute, "slow", func() bool { time.Sleep(slow); return true }, nil)
	if took < slow || len(tb.fatals) != 0 {
		t.Fatalf("took %v, want at least %v (the successful call); fatals %q", took, slow, tb.fatals)
	}
	calls := 0
	took = Until(&tb, slow/2, "slow never", func() bool { calls++; time.Sleep(slow); return false }, nil)
	if calls != 1 || len(tb.fatals) != 1 || took < slow {
		t.Fatalf("calls %d, took %v, fatals %q: want one call past the %v limit, then the failure", calls, took, tb.fatals, slow/2)
	}
}
