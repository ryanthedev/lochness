package core

import (
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// nopSink accepts everything; block makes Send wait until Close.
type nopSink struct {
	block bool
	done  chan struct{}
}

func (k *nopSink) Send(*wire.MapResponse) error {
	if k.block {
		<-k.done
	}
	return nil
}

func (k *nopSink) Close() {
	select {
	case <-k.done:
	default:
		close(k.done)
	}
}

func newSinkN(block bool) *nopSink { return &nopSink{block: block, done: make(chan struct{})} }

type zeroRand struct{}

func (zeroRand) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func testHub(build func([]uint64, map[uint64]bool) (map[uint64]*wire.MapResponse, error)) (*hub, *clock.Fake) {
	c := clock.NewFake(time.Unix(1e9, 0))
	h := newHub(HubConfig{}, c, zeroRand{}, lf.Discard)
	h.build = build
	return h, c
}

func oneMap(ids []uint64, _ map[uint64]bool) (map[uint64]*wire.MapResponse, error) {
	out := map[uint64]*wire.MapResponse{}
	for _, id := range ids {
		out[id] = &wire.MapResponse{}
	}
	return out, nil
}

// The hub's guards for races a fake clock cannot interleave: a tick with
// nothing dirty, a session that ended during a build, timer callbacks
// that arrive after their session closed or the hub stopped.
func TestHubGuards(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var h *hub
		var s1 *session
		h, c := testHub(func(ids []uint64, on map[uint64]bool) (map[uint64]*wire.MapResponse, error) {
			if s1 != nil {
				s1.end() // ends while its netmap is being built
			}
			return oneMap(ids, on)
		})
		s1, _ = h.attach(1, newSinkN(false), &wire.MapResponse{}, h.epochNow())
		synctest.Wait()
		h.flush() // nothing dirty
		h.NotifyAll()
		c.Advance(time.Second)
		synctest.Wait()
		if len(h.sessions) != 0 {
			t.Fatal("session survived its end")
		}
		s1.keepAlive()  // after close: no-op
		s1.checkStall() // no stall armed: no-op

		// A session closed with its stall timer armed, a node deleted
		// during its grace period, a stop with a tick armed.
		s1 = nil
		blocked := newSinkN(true)
		s2, _ := h.attach(2, blocked, &wire.MapResponse{}, h.epochNow())
		synctest.Wait()
		h.mu.Lock()
		s2.offerLocked(&wire.MapResponse{}) // waits behind the blocked write: stall armed
		h.mu.Unlock()
		if s2.stall == nil {
			t.Fatal("no stall timer")
		}
		s2.end() // grace starts; the stall timer is stopped
		h.closeNode(2)
		if _, ok := h.grace[2]; ok {
			t.Fatal("deleted node kept its grace period")
		}
		blocked.Close()
		synctest.Wait()
		s3, _ := h.attach(3, newSinkN(false), &wire.MapResponse{}, h.epochNow())
		synctest.Wait()
		h.NotifyAll() // arms the tick
		h.stop()
		if h.tick != nil {
			t.Fatal("tick armed after stop")
		}
		s3.keepAlive() // stopped hub: no-op
		h.wentOffline(9)
	})
}

// withDefaults fills only zero fields (cmp.Or), keeping any set value,
// negative ones included, as the hand-written zero check did.
func TestP5_DW_3_3_WithDefaults(t *testing.T) {
	got := HubConfig{}.withDefaults()
	want := HubConfig{BatchTick: DefaultBatchTick, SendWait: DefaultSendWait, StallTimeout: DefaultStallTimeout,
		KeepAlive: DefaultKeepAlive, KeepAliveJitter: DefaultKeepAliveJitter, OfflineGrace: DefaultOfflineGrace}
	if got != want {
		t.Fatalf("zero config: %+v, want %+v", got, want)
	}
	set := HubConfig{BatchTick: 1, SendWait: 2, StallTimeout: 3, KeepAlive: 4, KeepAliveJitter: -5, OfflineGrace: 6, MaxStreams: 7}
	if got := set.withDefaults(); got != set {
		t.Fatalf("set config: %+v, want %+v", got, set)
	}
}

// recSink records what it is sent.
type recSink struct {
	mu   sync.Mutex
	sent []*wire.MapResponse
}

func (k *recSink) Send(e *wire.MapResponse) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.sent = append(k.sent, e)
	return nil
}

func (k *recSink) Close() {}

func (k *recSink) got() []*wire.MapResponse {
	k.mu.Lock()
	defer k.mu.Unlock()
	return slices.Clone(k.sent)
}

// A newer netmap offered while the session's writer goroutine has not yet
// reached its Send (a new stream whose writer is not scheduled yet, or an
// idle one whose new writer is not) is no stall and no backpressure: there
// is no Send to wait on, and since is zero or an old Send's start, so a
// stall timer armed from it fired at once and evicted a healthy stream
// before its first netmap (the node saw EOF). The writer takes the newest
// netmap when it runs, and the stream stays.
func TestOfferBeforeWriterSendsIsNoStall(t *testing.T) {
	for _, idle := range []bool{false, true} {
		name := map[bool]string{false: "new stream", true: "idle stream"}[idle]
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h, c := testHub(oneMap)
				k := &recSink{}
				var s *session
				wrote := 0
				if idle {
					s, _ = h.attach(1, k, &wire.MapResponse{}, h.epochNow())
					synctest.Wait() // the first netmap is written; the writer exits
					c.Advance(2 * h.cfg.StallTimeout)
					wrote = 1
				}
				older, newest := &wire.MapResponse{}, &wire.MapResponse{}
				h.mu.Lock() // the writer started by the first offer cannot run until Unlock
				if !idle {
					s = &session{h: h, id: 1, sink: k}
					h.sessions[1] = s
					s.keep = h.clock.AfterFunc(h.keepAliveDelay(), s.keepAlive)
				}
				s.offerLocked(older)  // starts a writer
				s.offerLocked(newest) // replaces older before the writer sends
				armed, bp := s.stall != nil, h.stats.Backpressure
				h.mu.Unlock()
				if armed || bp != 0 {
					t.Fatalf("offer before the writer's Send: stall armed %v, backpressure %d; want neither", armed, bp)
				}
				synctest.Wait()
				c.Advance(2 * h.cfg.StallTimeout)
				synctest.Wait()
				st := h.snapshotStats()
				if !h.hasStream(1) || st.Evictions != 0 {
					t.Fatalf("stream evicted: open %v, stats %+v", h.hasStream(1), st)
				}
				if ms := k.got(); len(ms) != wrote+1 || ms[len(ms)-1] != newest {
					t.Fatalf("wrote %d envelopes (newest last: %v), want %d ending with the newest", len(ms), len(ms) > 0 && ms[len(ms)-1] == newest, wrote+1)
				}
			})
		})
	}
}
