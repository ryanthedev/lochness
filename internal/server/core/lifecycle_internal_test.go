package core

import (
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// The ephemeral GC's guards that no public call order reaches on demand:
// a re-armed timer replaces the old one, a timer pending at Run's end is
// stopped and nothing is armed after it, and a GC that finds a stream
// (attached between the timer and the GC's lock) deletes nothing.
func TestEphemeralTimerGuards(t *testing.T) {
	c := clock.NewFake(time.Unix(1e9, 0))
	s := New(Deps{Clock: c, Random: zeroRand{}, Logf: lf.Discard, EphemeralGrace: time.Minute})
	s.armEphemeral(1)
	s.armEphemeral(1) // re-armed
	if len(s.eph) != 1 {
		t.Fatalf("%d timers after a re-arm", len(s.eph))
	}
	s.armEphemeral(2)
	s.hub.attach(2, newSinkN(false), &wire.MapResponse{}, s.hub.epochNow())
	s.gcEphemeral(2, s.eph[2]) // has a stream: returns before touching the (nil) store
	s.stopEphemeral()
	s.armEphemeral(3)
	if len(s.eph) != 0 {
		t.Fatalf("%d timers after stopEphemeral", len(s.eph))
	}
	s.hub.stop()
	c.Advance(time.Hour) // the stopped timers never fire (they would hit the nil store)
}

// Review M2b: a timer that fired but is stale (re-armed meanwhile: the
// node came back and dropped again) neither removes the newer timer nor
// runs a GC; Review M2a: no GC runs once stopEphemeral has run.
func TestEphemeralStaleTimer(t *testing.T) {
	c := clock.NewFake(time.Unix(1e9, 0))
	s := New(Deps{Clock: c, Random: zeroRand{}, Logf: lf.Discard, EphemeralGrace: time.Minute})
	s.armEphemeral(1)
	old := s.eph[1]
	s.armEphemeral(1)
	s.gcEphemeral(1, old) // stale: returns before touching the (nil) store
	if s.eph[1] == nil || s.eph[1] == old {
		t.Fatal("a stale timer removed the newer one")
	}
	cur := s.eph[1]
	s.stopEphemeral()
	s.gcEphemeral(1, cur) // stopped: returns before touching the (nil) store
	s.hub.stop()
}

// Review M2c: no GC timer is armed for a node that has a stream (one
// attached after the store read that decided to arm).
func TestEphemeralNotArmedWhileStreaming(t *testing.T) {
	c := clock.NewFake(time.Unix(1e9, 0))
	s := New(Deps{Clock: c, Random: zeroRand{}, Logf: lf.Discard, EphemeralGrace: time.Minute})
	s.hub.attach(2, newSinkN(false), &wire.MapResponse{}, s.hub.epochNow())
	s.armEphemeral(2)
	if len(s.eph) != 0 {
		t.Fatal("a GC timer was armed for a streaming node")
	}
	s.stopEphemeral()
	s.hub.stop()
}
