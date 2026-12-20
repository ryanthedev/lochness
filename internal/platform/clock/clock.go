package clock

import (
	"time"

	kclock "github.com/ryanthedev/lochness/internal/kernel/clock"
)

// Real is the wall clock. The zero value is ready to use.
type Real struct{}

var _ kclock.Clock = Real{}

// Now returns time.Now().
func (Real) Now() time.Time { return time.Now() }

// NewTimer wraps time.NewTimer.
func (Real) NewTimer(d time.Duration) kclock.Timer { return realTimer{time.NewTimer(d)} }

// AfterFunc wraps time.AfterFunc; the timer's C is nil.
func (Real) AfterFunc(d time.Duration, f func()) kclock.Timer {
	return realTimer{time.AfterFunc(d, f)}
}

type realTimer struct{ t *time.Timer }

func (r realTimer) C() <-chan time.Time        { return r.t.C }
func (r realTimer) Stop() bool                 { return r.t.Stop() }
func (r realTimer) Reset(d time.Duration) bool { return r.t.Reset(d) }
