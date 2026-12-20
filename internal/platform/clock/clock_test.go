package clock

import (
	"testing"
	"time"
)

func TestRealNow(t *testing.T) {
	before := time.Now()
	got := Real{}.Now()
	if got.Before(before) || got.After(time.Now()) {
		t.Fatalf("Now() = %v, not between the surrounding time.Now calls", got)
	}
}

func TestRealNewTimer(t *testing.T) {
	tm := Real{}.NewTimer(time.Millisecond)
	select {
	case <-tm.C():
	case <-time.After(5 * time.Second):
		t.Fatal("timer did not fire")
	}
	if tm.Stop() {
		t.Fatal("Stop after firing reported an active timer")
	}
	if tm.Reset(time.Hour) {
		t.Fatal("Reset of a fired timer reported an active timer")
	}
	if !tm.Stop() {
		t.Fatal("Stop of an armed timer reported an inactive timer")
	}
}

func TestRealAfterFunc(t *testing.T) {
	done := make(chan struct{})
	tm := Real{}.AfterFunc(time.Millisecond, func() { close(done) })
	if tm.C() != nil {
		t.Fatal("AfterFunc timer has a channel")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("func did not run")
	}
}
