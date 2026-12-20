package core

import (
	"context"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
)

// A commit tick that was replaced by an earlier one while it was already
// firing (a real clock's Stop is too late then) does nothing: the
// generation tells it it is stale, and the feeds stay due for the tick
// that replaced it.
func TestP7_3_StaleCommitTick(t *testing.T) {
	c := clock.NewFake(time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC))
	s := New(Deps{Clock: c})
	f := &LinkImporter{s: s}
	s.feedDue(f, LinkPersistInterval)
	stale := s.feedGen
	s.feedDue(f, LinkCommitInterval) // earlier: replaces the tick
	s.feedTicked(stale)
	if s.feedTick == nil || !s.feeds[f] {
		t.Fatal("a stale tick took the feeds")
	}
}

// A commit tick that collected a feed before its Close, and runs after
// it, does not make the closed feed due again (its Close stored it).
func TestP7_3_ClosedFeedNotRearmed(t *testing.T) {
	c := clock.NewFake(time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC))
	s := New(Deps{Clock: c})
	f := &LinkImporter{s: s, unsaved: true, persisted: c.Now(), closed: true}
	s.commitFeeds(context.Background(), []*LinkImporter{f}, false)
	if s.feeds[f] || s.feedTick != nil {
		t.Fatal("a closed feed was made due again")
	}
	f.closed = false
	if _, ok, wait := f.take(c.Now(), false); ok || wait != LinkPersistInterval {
		t.Fatalf("an open feed: %v, wait %v", ok, wait)
	}
}
