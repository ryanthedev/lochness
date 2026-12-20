package clock

import (
	"slices"
	"sync"
	"time"
)

// Clock is the time port shared by both cores. The real implementation is
// platform/clock.Real; tests use Fake.
type Clock interface {
	Now() time.Time
	// NewTimer returns a timer that sends the time on C after d.
	NewTimer(d time.Duration) Timer
	// AfterFunc returns a timer that calls f after d. Its C is nil.
	AfterFunc(d time.Duration, f func()) Timer
}

// Timer is a stoppable, resettable timer, with the semantics of
// *time.Timer since Go 1.23: after Stop or Reset returns, no value from the
// earlier arming is received from C.
type Timer interface {
	C() <-chan time.Time
	// Stop prevents the timer from firing. It reports whether the timer
	// was active.
	Stop() bool
	// Reset re-arms the timer to fire after d. It reports whether the
	// timer was active.
	Reset(d time.Duration) bool
}

// Fake is a deterministic Clock: time moves only through Advance. Safe for
// concurrent use.
type Fake struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer // armed timers
}

// NewFake returns a Fake clock reading start.
func NewFake(start time.Time) *Fake { return &Fake{now: start} }

// Now returns the fake time.
func (f *Fake) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

// NewTimer returns a timer whose channel (buffered, size 1) receives the
// fake time when Advance reaches its deadline.
func (f *Fake) NewTimer(d time.Duration) Timer {
	t := &fakeTimer{clock: f, c: make(chan time.Time, 1)}
	t.Reset(d)
	return t
}

// AfterFunc returns a timer that calls fn when Advance reaches its
// deadline. fn runs synchronously inside Advance, on Advance's goroutine,
// with no lock held, so it may use the clock.
func (f *Fake) AfterFunc(d time.Duration, fn func()) Timer {
	t := &fakeTimer{clock: f, fn: fn}
	t.Reset(d)
	return t
}

// Advance moves the fake time forward by d and fires every timer whose
// deadline is reached, in deadline order (ties in arming order), including
// timers armed by callbacks during the advance. Each fires with the clock
// reading its deadline; afterwards the clock reads start+d.
func (f *Fake) Advance(d time.Duration) {
	f.mu.Lock()
	end := f.now.Add(d)
	f.mu.Unlock()
	for {
		f.mu.Lock()
		i := f.next(end)
		if i < 0 {
			f.now = end
			f.mu.Unlock()
			return
		}
		t := f.timers[i]
		f.timers = slices.Delete(f.timers, i, i+1)
		if t.when.After(f.now) { // a timer armed with d <= 0 fires at now
			f.now = t.when
		}
		if t.fn == nil {
			// Sent under the lock, so a concurrent Stop or Reset either
			// precedes the send or drains it. Never blocks: arming drained
			// the buffer.
			t.c <- f.now
			f.mu.Unlock()
			continue
		}
		f.mu.Unlock()
		t.fn()
	}
}

// next returns the index of the earliest armed timer due by end, or -1.
// The caller holds f.mu.
func (f *Fake) next(end time.Time) int {
	best := -1
	for i, t := range f.timers {
		if !t.when.After(end) && (best < 0 || t.when.Before(f.timers[best].when)) {
			best = i
		}
	}
	return best
}

// fakeTimer is a Fake's timer: a channel timer (c set) or a func timer
// (fn set).
type fakeTimer struct {
	clock *Fake
	c     chan time.Time
	fn    func()
	when  time.Time // deadline while armed
}

func (t *fakeTimer) C() <-chan time.Time { return t.c }

func (t *fakeTimer) Stop() bool {
	t.clock.mu.Lock()
	defer t.clock.mu.Unlock()
	return t.disarm()
}

func (t *fakeTimer) Reset(d time.Duration) bool {
	f := t.clock
	f.mu.Lock()
	defer f.mu.Unlock()
	active := t.disarm()
	t.when = f.now.Add(d)
	f.timers = append(f.timers, t)
	return active
}

// disarm removes t from the armed set and drops a value already sent but
// not received. The caller holds the clock's mutex.
func (t *fakeTimer) disarm() bool {
	if t.c != nil {
		select {
		case <-t.c:
		default:
		}
	}
	f := t.clock
	i := slices.Index(f.timers, t)
	if i < 0 {
		return false
	}
	f.timers = slices.Delete(f.timers, i, i+1)
	return true
}
