package core

import (
	"cmp"
	"encoding/binary"
	"errors"
	"io"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// ErrStreamLimit: the hub already holds HubConfig.MaxStreams streams. It
// is retryable; register and non-streaming map calls are never refused by
// this cap.
var ErrStreamLimit = errors.New("stream limit")

// Notifier is told when a node's part of the netmap changes; it pushes a
// fresh netmap to every node that sees the change. The Service is one
// (its hub); later phases and plan 3 call it when endpoints, DERP home,
// ACLs or expiry change.
type Notifier interface {
	// NotifyNodeChanged: node id changed (joined, left, went online or
	// offline, new endpoints) or was deleted.
	NotifyNodeChanged(id uint64)
	// NotifyAll: something every netmap shows changed.
	NotifyAll()
}

// HubConfig tunes the netmap stream hub. Zero fields take the default
// named in each comment.
type HubConfig struct {
	// BatchTick: changes are coalesced and pushed once per tick (250 ms).
	// Negative: no batching, every change is pushed at once (benchmarks).
	BatchTick time.Duration
	// SendWait: a push that finds the previous one still being written
	// after this long counts as backpressure (50 ms).
	SendWait time.Duration
	// StallTimeout: a stream whose write has made no progress for this
	// long while a newer envelope waits is evicted (5 s).
	StallTimeout time.Duration
	// KeepAlive and KeepAliveJitter: a keepalive envelope is queued every
	// KeepAlive plus a random [0, KeepAliveJitter] (50 s, 9 s; a negative
	// jitter means none).
	KeepAlive, KeepAliveJitter time.Duration
	// OfflineGrace: a node whose stream ended shows offline this long
	// later, unless it opened a new one meanwhile (10 s).
	OfflineGrace time.Duration
	// MaxStreams caps concurrent streams (0 = no cap); a node's second
	// stream replaces its first and does not count. It must be below the
	// control API's connection cap.
	MaxStreams int
}

// Hub defaults (HubConfig zero values).
const (
	DefaultBatchTick       = 250 * time.Millisecond
	DefaultSendWait        = 50 * time.Millisecond
	DefaultStallTimeout    = 5 * time.Second
	DefaultKeepAlive       = 50 * time.Second
	DefaultKeepAliveJitter = 9 * time.Second
	DefaultOfflineGrace    = 10 * time.Second
)

func (c HubConfig) withDefaults() HubConfig {
	c.BatchTick = cmp.Or(c.BatchTick, DefaultBatchTick)
	c.SendWait = cmp.Or(c.SendWait, DefaultSendWait)
	c.StallTimeout = cmp.Or(c.StallTimeout, DefaultStallTimeout)
	c.KeepAlive = cmp.Or(c.KeepAlive, DefaultKeepAlive)
	c.KeepAliveJitter = cmp.Or(c.KeepAliveJitter, DefaultKeepAliveJitter)
	c.OfflineGrace = cmp.Or(c.OfflineGrace, DefaultOfflineGrace)
	return c
}

// StreamSink is where a stream's envelopes go; the driving adapter
// implements it on its connection. Send writes one envelope, bounded by
// the adapter's write deadline; the hub calls it from one goroutine at a
// time. Close ends the connection, making a blocked Send return; it may be
// called more than once.
type StreamSink interface {
	Send(*wire.MapResponse) error
	Close()
}

// HubStats are the hub's counters since the Service started.
type HubStats struct {
	Streams      int    // open now
	Builds       uint64 // netmaps built for pushes
	Pushes       uint64 // netmaps written
	KeepAlives   uint64 // keepalives written
	Backpressure uint64 // pushes that found a write in progress for SendWait or longer
	Evictions    uint64 // streams evicted as stalled
	// StreamsRefused counts new streams refused with ErrStreamLimit.
	StreamsRefused uint64
}

// keepAlive is the envelope queued between netmaps.
var keepAlive = &wire.MapResponse{KeepAlive: true}

// hub fans netmaps out to streams. Each session holds at most one
// envelope waiting to be written (a newer netmap replaces it), and a
// writer goroutine exists only while something is being written. Changes
// mark sessions dirty; a tick builds every dirty session's netmap from one
// store snapshot.
type hub struct {
	cfg    HubConfig
	clock  clock.Clock
	random Random
	logf   func(format string, args ...any)
	// build returns the netmap of each id from one snapshot, given the
	// online set; an id missing from the result is a deleted node.
	build func(ids []uint64, online map[uint64]bool) (map[uint64]*wire.MapResponse, error)
	// ended is told (without hub locks) that node id's stream ended on its
	// own (the connection closed), so the node is in its offline grace; nil
	// = nobody listens.
	ended func(id uint64)

	flushMu    sync.Mutex  // one flush at a time, so pushes are never older than the previous ones
	buildFails lf.Failures // failed builds, a self-healing site: logged at 1, 2, 4, ...

	mu       sync.Mutex
	sessions map[uint64]*session
	grace    map[uint64]clock.Timer // ended streams still shown online
	tick     clock.Timer            // armed while a flush is due
	epoch    uint64                 // counts notifications
	stopped  bool                   // Run ended: arm no timers, push nothing
	stats    HubStats
}

type session struct {
	h       *hub
	id      uint64
	sink    StreamSink
	dirty   bool              // needs a fresh netmap at the next flush
	next    *wire.MapResponse // waiting to be written
	writing bool
	sending bool        // a Send is in progress (writing alone also covers a writer not yet sending)
	since   time.Time   // start of the Send in progress, while sending
	keep    clock.Timer // keepalive
	stall   clock.Timer // armed while a Send is in progress and next waits; nil otherwise
	closed  bool
}

func newHub(cfg HubConfig, c clock.Clock, r Random, logf func(string, ...any)) *hub {
	return &hub{cfg: cfg.withDefaults(), clock: c, random: r, logf: logf,
		sessions: map[uint64]*session{}, grace: map[uint64]clock.Timer{}}
}

func (h *hub) NotifyNodeChanged(uint64) { h.NotifyAll() } // every netmap lists every node

// NotifyAll marks every session dirty and schedules a flush.
func (h *hub) NotifyAll() {
	h.mu.Lock()
	h.epoch++
	for _, s := range h.sessions {
		s.dirty = true
	}
	now := h.scheduleLocked()
	h.mu.Unlock()
	if now {
		h.flush()
	}
}

// scheduleLocked arms the tick, or reports that the caller must flush
// now (BatchTick < 0).
func (h *hub) scheduleLocked() (flushNow bool) {
	switch {
	case h.stopped || len(h.sessions) == 0:
		return false
	case h.cfg.BatchTick < 0:
		return true
	case h.tick == nil:
		h.tick = h.clock.AfterFunc(h.cfg.BatchTick, h.flush)
	}
	return false
}

// flush builds the netmap of every dirty session and queues it.
func (h *hub) flush() {
	h.flushMu.Lock()
	defer h.flushMu.Unlock()
	h.mu.Lock()
	h.tick = nil
	var ids []uint64
	for id, s := range h.sessions {
		if s.dirty {
			s.dirty = false
			ids = append(ids, id)
		}
	}
	online := h.onlineLocked()
	h.mu.Unlock()
	if len(ids) == 0 {
		return
	}
	nms, err := h.build(ids, online)
	var gone []*session
	h.mu.Lock()
	if err != nil {
		if n, log := h.buildFails.Fail(); log {
			h.logf("hub: building %d netmaps: %v; retrying at the next tick (failure %d)", len(ids), err, n)
		}
		for _, id := range ids {
			if s := h.sessions[id]; s != nil {
				s.dirty = true
			}
		}
		if h.cfg.BatchTick > 0 && !h.stopped && h.tick == nil {
			h.tick = h.clock.AfterFunc(h.cfg.BatchTick, h.flush)
		}
	} else {
		if n := h.buildFails.Recover(); n > 0 {
			h.logf("hub: building netmaps: recovered after %d failures", n)
		}
		h.stats.Builds += uint64(len(ids))
		for _, id := range ids {
			s := h.sessions[id]
			switch nm := nms[id]; {
			case s == nil: // ended meanwhile
			case nm == nil: // deleted: the deletion's own notification follows
				h.removeLocked(s, false)
				gone = append(gone, s)
			default:
				s.offerLocked(nm)
			}
		}
	}
	h.mu.Unlock()
	for _, s := range gone {
		s.sink.Close()
	}
}

// onlineLocked is the set of nodes shown online: an open stream, or one
// that ended less than OfflineGrace ago.
func (h *hub) onlineLocked() map[uint64]bool {
	on := make(map[uint64]bool, len(h.sessions)+len(h.grace))
	for id := range h.sessions {
		on[id] = true
	}
	for id := range h.grace {
		on[id] = true
	}
	return on
}

func (h *hub) online() map[uint64]bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.onlineLocked()
}

// admit reports whether node id may open a stream now.
func (h *hub) admit(id uint64) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cfg.MaxStreams > 0 && h.sessions[id] == nil && len(h.sessions) >= h.cfg.MaxStreams {
		h.stats.StreamsRefused++
		return ErrStreamLimit
	}
	return nil
}

// attach adds a stream for node id that starts with netmap first, built
// when the hub's epoch was epoch (a later notification marks it dirty).
// It replaces the node's earlier stream, which it closes. cameOnline
// reports whether the node was offline before. The caller checked admit
// under the Service's heldMu, which every attach holds, so the cap still
// holds.
func (h *hub) attach(id uint64, sink StreamSink, first *wire.MapResponse, epoch uint64) (s *session, cameOnline bool) {
	h.mu.Lock()
	old := h.sessions[id]
	if old != nil {
		h.removeLocked(old, false)
	}
	t, waiting := h.grace[id]
	if waiting {
		t.Stop()
		delete(h.grace, id)
	}
	s = &session{h: h, id: id, sink: sink}
	h.sessions[id] = s
	s.keep = h.clock.AfterFunc(h.keepAliveDelay(), s.keepAlive)
	s.offerLocked(first)
	if h.epoch != epoch {
		s.dirty = true
		h.scheduleLockedNoFlush()
	}
	h.stats.Streams = len(h.sessions)
	h.mu.Unlock()
	if old != nil {
		old.sink.Close()
	}
	return s, old == nil && !waiting
}

// scheduleLockedNoFlush is scheduleLocked for a caller that holds locks a
// flush needs: with BatchTick < 0 it arms a zero-length tick instead.
func (h *hub) scheduleLockedNoFlush() {
	if h.scheduleLocked() && h.tick == nil {
		h.tick = h.clock.AfterFunc(0, h.flush)
	}
}

// keepAliveDelay is KeepAlive plus a random [0, KeepAliveJitter]; without
// randomness, no jitter.
func (h *hub) keepAliveDelay() time.Duration {
	var b [8]byte
	if h.cfg.KeepAliveJitter < 0 {
		return h.cfg.KeepAlive
	}
	if _, err := io.ReadFull(h.random, b[:]); err != nil {
		return h.cfg.KeepAlive
	}
	return h.cfg.KeepAlive + time.Duration(binary.BigEndian.Uint64(b[:])%uint64(h.cfg.KeepAliveJitter+1))
}

// removeLocked takes s out of the hub and stops its timers. A stream that
// ended (rather than its node being deleted) leaves the node online for
// OfflineGrace.
func (h *hub) removeLocked(s *session, grace bool) (graced bool) {
	if s.closed {
		return false
	}
	s.closed = true
	s.keep.Stop()
	if s.stall != nil {
		s.stall.Stop()
	}
	if h.sessions[s.id] == s {
		delete(h.sessions, s.id)
		if grace && !h.stopped {
			h.grace[s.id] = h.clock.AfterFunc(h.cfg.OfflineGrace, func() { h.wentOffline(s.id) })
			graced = true
		}
	}
	h.stats.Streams = len(h.sessions)
	return graced
}

// wentOffline ends node id's grace period.
func (h *hub) wentOffline(id uint64) {
	h.mu.Lock()
	_, ok := h.grace[id]
	delete(h.grace, id)
	h.mu.Unlock()
	if ok {
		h.NotifyNodeChanged(id)
	}
}

// end is a stream's own end (the connection closed): the node goes
// offline after the grace period.
func (s *session) end() {
	s.h.mu.Lock()
	graced := s.h.removeLocked(s, true)
	s.h.mu.Unlock()
	s.h.endedIf(graced, s.id)
}

// endedIf tells ended that node id's stream ended, when graced (the
// stream's removal started its offline grace). No hub lock may be held.
func (h *hub) endedIf(graced bool, id uint64) {
	if graced && h.ended != nil {
		h.ended(id)
	}
}

// hasStream reports whether node id has an open stream.
func (h *hub) hasStream(id uint64) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.sessions[id] != nil
}

// closeNode ends node id's stream at once, without a grace period (the
// node was deleted).
func (h *hub) closeNode(id uint64) {
	h.mu.Lock()
	s := h.sessions[id]
	if s != nil {
		h.removeLocked(s, false)
	}
	if t, ok := h.grace[id]; ok {
		t.Stop()
		delete(h.grace, id)
	}
	h.mu.Unlock()
	if s != nil {
		s.sink.Close()
	}
}

// stop ends the hub's background work: pending timers are stopped and no
// new ones are armed. Open streams stay until their connections close.
func (h *hub) stop() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.stopped = true
	if h.tick != nil {
		h.tick.Stop()
		h.tick = nil
	}
	for id, t := range h.grace {
		t.Stop()
		delete(h.grace, id)
	}
	for _, s := range h.sessions {
		s.keep.Stop()
	}
}

// MaxStreams is the stream cap in force (HubConfig.MaxStreams; 0 = no
// cap), for an adapter's ErrStreamLimit line. It is not in HubStats, which
// holds what changes.
func (s *Service) MaxStreams() int { return s.hub.cfg.MaxStreams }

func (h *hub) snapshotStats() HubStats {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.stats
}

// streamIDs lists the nodes with an open stream, in ID order.
func (h *hub) streamIDs() []uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Sorted(maps.Keys(h.sessions))
}

// offerLocked queues e: a netmap replaces whatever waits, a keepalive
// never replaces a netmap. Without a writer one starts. With a Send in
// progress, the stall timer is armed for what is left of StallTimeout
// since that Send began. A writer that has not reached its Send yet (not
// scheduled, or between envelopes) has made no write to stall on: it takes
// e when it runs, so nothing is armed or counted as backpressure (since
// would be zero or an old Send's start, and the stall would fire at once).
func (s *session) offerLocked(e *wire.MapResponse) {
	h := s.h
	if s.closed || e == keepAlive && s.next != nil {
		return
	}
	s.next = e
	if !s.writing {
		s.writing = true
		go s.write()
		return
	}
	if !s.sending {
		return
	}
	waited := h.clock.Now().Sub(s.since)
	if waited >= h.cfg.SendWait {
		h.stats.Backpressure++
	}
	if s.stall == nil {
		s.stall = h.clock.AfterFunc(h.cfg.StallTimeout-waited, s.checkStall)
	}
}

// write writes queued envelopes until none waits.
func (s *session) write() {
	h := s.h
	for {
		h.mu.Lock()
		e := s.next
		s.next = nil
		if s.stall != nil {
			s.stall.Stop()
			s.stall = nil
		}
		if e == nil || s.closed {
			s.writing = false
			h.mu.Unlock()
			return
		}
		s.since, s.sending = h.clock.Now(), true
		h.mu.Unlock()
		if err := s.sink.Send(e); err != nil {
			h.logf("hub: node %d: stream write failed: %v", s.id, err)
			h.mu.Lock()
			graced := h.removeLocked(s, true)
			s.writing, s.sending = false, false
			h.mu.Unlock()
			s.sink.Close()
			h.endedIf(graced, s.id)
			return
		}
		h.mu.Lock()
		s.sending = false
		if e == keepAlive {
			h.stats.KeepAlives++
		} else {
			h.stats.Pushes++
		}
		h.mu.Unlock()
	}
}

// checkStall evicts s if its Send still has not finished while an
// envelope waits.
func (s *session) checkStall() {
	h := s.h
	h.mu.Lock()
	// The time check also catches a callback of an earlier write's timer
	// that was already running when that write finished.
	stalled := h.clock.Now().Sub(s.since)
	if s.stall == nil || s.closed || !s.sending || s.next == nil || stalled < h.cfg.StallTimeout {
		h.mu.Unlock()
		return
	}
	s.stall = nil
	h.stats.Evictions++
	h.logf("hub: node %d: stream write stalled for %v (limit %v) with a newer envelope waiting, evicting it", s.id, stalled.Round(time.Millisecond), h.cfg.StallTimeout)
	graced := h.removeLocked(s, true)
	h.mu.Unlock()
	s.sink.Close()
	h.endedIf(graced, s.id)
}

// keepAlive queues a keepalive and re-arms the timer.
func (s *session) keepAlive() {
	h := s.h
	h.mu.Lock()
	defer h.mu.Unlock()
	if s.closed || h.stopped {
		return
	}
	s.offerLocked(keepAlive)
	s.keep.Reset(h.keepAliveDelay())
}

func (h *hub) epochNow() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.epoch
}
