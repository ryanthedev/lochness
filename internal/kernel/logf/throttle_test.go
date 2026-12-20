package logf

import (
	"errors"
	"io"
	"slices"
	"sync"
	"testing"
)

// Fail logs at runs 1, 2, 4, 8, ... and counts every failure.
func TestP5_DW_7_1_FailuresPowersOfTwo(t *testing.T) {
	var f Failures
	var logged []uint64
	for i := uint64(1); i <= 100; i++ {
		run, log := f.Fail()
		if run != i {
			t.Fatalf("Fail %d: run = %d", i, run)
		}
		if log {
			logged = append(logged, run)
		}
	}
	if want := []uint64{1, 2, 4, 8, 16, 32, 64}; !slices.Equal(logged, want) {
		t.Fatalf("logged at %v, want %v", logged, want)
	}
	if f.Total() != 100 {
		t.Fatalf("Total = %d, want 100", f.Total())
	}
}

// Recover returns the run and resets it: the next outage logs from 1
// again. Total keeps counting across runs.
func TestP5_DW_7_1_FailuresRecover(t *testing.T) {
	var f Failures
	if f.Recover() != 0 || f.Total() != 0 {
		t.Fatal("zero Failures: Recover or Total not 0")
	}
	for range 5 {
		f.Fail()
	}
	if got := f.Recover(); got != 5 {
		t.Fatalf("Recover = %d, want 5", got)
	}
	if got := f.Recover(); got != 0 {
		t.Fatalf("second Recover = %d, want 0", got)
	}
	run, log := f.Fail()
	if run != 1 || !log {
		t.Fatalf("Fail after Recover = %d, %v, want 1, true", run, log)
	}
	if f.Total() != 6 {
		t.Fatalf("Total = %d, want 6", f.Total())
	}
}

// Without Recover the count is cumulative (attacker-driven sites).
func TestP5_DW_7_1_FailuresCumulative(t *testing.T) {
	var f Failures
	lines := 0
	for range 1000 {
		if _, log := f.Fail(); log {
			lines++
		}
	}
	if lines != 10 { // 1, 2, 4, ..., 512
		t.Fatalf("1000 failures logged %d lines, want 10", lines)
	}
}

// Run under -race: Fail racing Recover loses no failure from the runs
// Recover reports plus the run left over, and none from Total.
func TestP5_DW_7_1_FailuresConcurrent(t *testing.T) {
	var f Failures
	var wg sync.WaitGroup
	var mu sync.Mutex
	var recovered uint64
	const workers, each = 8, 500
	for range workers {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range each {
				f.Fail()
			}
		}()
		go func() {
			defer wg.Done()
			for range each / 10 {
				n := f.Recover()
				mu.Lock()
				recovered += n
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if got := recovered + f.Recover(); got != workers*each {
		t.Fatalf("runs add up to %d, want %d", got, workers*each)
	}
	if f.Total() != workers*each {
		t.Fatalf("Total = %d, want %d", f.Total(), workers*each)
	}
}

// Changed logs the first failure and each change of text, and counts the
// repeats it did not log.
func TestP5_DW_7_1_ChangedOnChange(t *testing.T) {
	var c Changed
	type step struct {
		err     string
		log     bool
		repeats uint64
	}
	for i, s := range []step{
		{"a", true, 0},
		{"a", false, 1},
		{"a", false, 2},
		{"b", true, 2}, // a repeated twice after it was logged
		{"a", true, 0}, // back to a: a change, logged again
		{"a", false, 1},
	} {
		log, repeats := c.Fail(errors.New(s.err))
		if log != s.log || repeats != s.repeats {
			t.Fatalf("step %d (%s): Fail = %v, %d, want %v, %d", i, s.err, log, repeats, s.log, s.repeats)
		}
	}
}

// Recover reports a failure in progress once, and the next failure logs
// even with the same text: fail, recover, fail again starts over.
func TestP5_DW_7_1_ChangedRecover(t *testing.T) {
	var c Changed
	if c.Recover() {
		t.Fatal("zero Changed: Recover reports a failure")
	}
	boom := errors.New("boom")
	c.Fail(boom)
	c.Fail(boom)
	if !c.Recover() {
		t.Fatal("Recover after a failure = false")
	}
	if c.Recover() {
		t.Fatal("second Recover = true")
	}
	if log, repeats := c.Fail(boom); !log || repeats != 0 {
		t.Fatalf("same text after Recover: Fail = %v, %d, want true, 0", log, repeats)
	}
}

// Errors are compared by text, not identity.
func TestP5_DW_7_1_ChangedComparesText(t *testing.T) {
	var c Changed
	c.Fail(errors.New("same"))
	if log, _ := c.Fail(errors.New("same")); log {
		t.Fatal("a new error value with the same text was logged")
	}
}

// Fail(nil) panics: nil is not a failure.
func TestP5_DW_7_1_ChangedFailNilPanics(t *testing.T) {
	defer func() {
		if r := recover(); r != "logf: Changed.Fail(nil)" {
			t.Fatalf("recover() = %v", r)
		}
	}()
	var c Changed
	c.Fail(nil)
	t.Fatal("Fail(nil) returned")
}

// Run under -race.
func TestP5_DW_7_1_ChangedConcurrent(t *testing.T) {
	var c Changed
	var wg sync.WaitGroup
	var mu sync.Mutex
	logged := 0
	boom := errors.New("boom")
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				if log, _ := c.Fail(boom); log {
					mu.Lock()
					logged++
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	if logged != 1 {
		t.Fatalf("one persistent error logged %d times", logged)
	}
}

// Writer logs one line per Write, trims one trailing newline, keeps a %
// literal, and reports the whole write as done.
func TestP5_DW_7_1_Writer(t *testing.T) {
	f, lines := capture()
	w := Writer(f)
	for _, p := range []string{"http: TLS handshake error\n", "no newline", "100% done\n", "two\nlines\n", "\n", ""} {
		n, err := w.Write([]byte(p))
		if n != len(p) || err != nil {
			t.Fatalf("Write(%q) = %d, %v", p, n, err)
		}
	}
	want := []string{"http: TLS handshake error", "no newline", "100% done", "two\nlines", "", ""}
	if !slices.Equal(*lines, want) {
		t.Fatalf("lines = %q, want %q", *lines, want)
	}
}

// Writer keeps no reference to the bytes written.
func TestP5_DW_7_1_WriterCopies(t *testing.T) {
	f, lines := capture()
	p := []byte("before\n")
	Writer(f).Write(p)
	copy(p, "AFTER!")
	if (*lines)[0] != "before" {
		t.Fatalf("line = %q", (*lines)[0])
	}
}

// A nil Func discards, and Writer is an io.Writer for log.New.
func TestP5_DW_7_1_WriterNil(t *testing.T) {
	var w io.Writer = Writer(nil)
	if n, err := w.Write([]byte("dropped\n")); n != 8 || err != nil {
		t.Fatalf("Write = %d, %v", n, err)
	}
}
