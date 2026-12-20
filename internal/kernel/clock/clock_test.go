package clock

import (
	"sync"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 22, 0, 0, 0, 0, time.UTC)

func received(c <-chan time.Time) (time.Time, bool) {
	select {
	case v := <-c:
		return v, true
	default:
		return time.Time{}, false
	}
}

func TestFakeNowAndAdvance(t *testing.T) {
	f := NewFake(t0)
	if !f.Now().Equal(t0) {
		t.Fatalf("Now = %v, want %v", f.Now(), t0)
	}
	f.Advance(time.Minute)
	if want := t0.Add(time.Minute); !f.Now().Equal(want) {
		t.Fatalf("Now = %v, want %v", f.Now(), want)
	}
}

func TestFakeTimerFiresAtDeadline(t *testing.T) {
	f := NewFake(t0)
	tm := f.NewTimer(10 * time.Second)
	f.Advance(9 * time.Second)
	if _, ok := received(tm.C()); ok {
		t.Fatal("timer fired early")
	}
	f.Advance(5 * time.Second)
	v, ok := received(tm.C())
	if !ok || !v.Equal(t0.Add(10*time.Second)) {
		t.Fatalf("got %v %v, want the deadline", v, ok)
	}
	if !f.Now().Equal(t0.Add(14 * time.Second)) {
		t.Fatalf("Now = %v after Advance", f.Now())
	}
	if tm.Stop() {
		t.Fatal("Stop of a fired timer reported active")
	}
}

func TestFakeStopAndResetDropStaleValue(t *testing.T) {
	f := NewFake(t0)
	tm := f.NewTimer(time.Second)
	if !tm.Stop() {
		t.Fatal("Stop of an armed timer reported inactive")
	}
	f.Advance(2 * time.Second)
	if _, ok := received(tm.C()); ok {
		t.Fatal("stopped timer fired")
	}
	if tm.Reset(time.Second) {
		t.Fatal("Reset of a stopped timer reported active")
	}
	f.Advance(time.Second) // fires; value left unreceived
	if tm.Reset(time.Second) {
		t.Fatal("Reset of a fired timer reported active")
	}
	if _, ok := received(tm.C()); ok {
		t.Fatal("stale value received after Reset")
	}
	if !tm.Reset(3 * time.Second) {
		t.Fatal("Reset of an armed timer reported inactive")
	}
	f.Advance(2 * time.Second)
	if _, ok := received(tm.C()); ok {
		t.Fatal("re-armed timer fired at the old deadline")
	}
	f.Advance(time.Second)
	if _, ok := received(tm.C()); !ok {
		t.Fatal("re-armed timer did not fire")
	}
}

func TestFakeFiresInDeadlineOrder(t *testing.T) {
	f := NewFake(t0)
	var order []string
	var at []time.Time
	rec := func(name string) func() {
		return func() { order = append(order, name); at = append(at, f.Now()) }
	}
	f.AfterFunc(3*time.Second, rec("c"))
	f.AfterFunc(time.Second, rec("a"))
	f.AfterFunc(2*time.Second, rec("b1"))
	f.AfterFunc(2*time.Second, rec("b2")) // tie: arming order
	f.AfterFunc(time.Hour, rec("late"))
	f.Advance(3 * time.Second)
	want := []string{"a", "b1", "b2", "c"}
	if len(order) != len(want) {
		t.Fatalf("order = %v, want %v", order, want)
	}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("order = %v, want %v", order, want)
		}
	}
	if !at[0].Equal(t0.Add(time.Second)) || !at[3].Equal(t0.Add(3*time.Second)) {
		t.Fatalf("callbacks saw times %v", at)
	}
}

func TestFakeCallbackRearmsWithinAdvance(t *testing.T) {
	f := NewFake(t0)
	n := 0
	var tm Timer
	tm = f.AfterFunc(time.Second, func() {
		n++
		tm.Reset(time.Second) // uses the clock: no lock is held
	})
	if tm.C() != nil {
		t.Fatal("AfterFunc timer has a channel")
	}
	f.Advance(5 * time.Second)
	if n != 5 {
		t.Fatalf("callback ran %d times over 5 s with a 1 s period, want 5", n)
	}
}

func TestFakeNonPositiveDurationFiresAtNow(t *testing.T) {
	f := NewFake(t0)
	f.Advance(time.Minute)
	tm := f.NewTimer(-time.Second)
	f.Advance(0)
	v, ok := received(tm.C())
	if !ok || !v.Equal(t0.Add(time.Minute)) {
		t.Fatalf("got %v %v, want a fire at the current time", v, ok)
	}
	if !f.Now().Equal(t0.Add(time.Minute)) {
		t.Fatalf("clock moved back to %v", f.Now())
	}
}

func TestFakeConcurrentUse(t *testing.T) {
	f := NewFake(t0)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				tm := f.NewTimer(time.Millisecond)
				f.Advance(time.Millisecond)
				tm.Stop()
				_ = f.Now()
			}
		}()
	}
	wg.Wait()
}
