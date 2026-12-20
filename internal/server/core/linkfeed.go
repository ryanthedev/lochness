package core

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// The link feed (wire.LinkVersion 2): a session is a snapshot, then one
// Upsert or Remove per changed node, keepalives in between, ordered by the
// session's random epoch and a sequence number. The exporter
// (ServeLinkFeed) looks at what it exports every LinkPollInterval and
// sends the difference from what the peer holds; the importer
// (LinkImporter) checks each message's place in the session, swaps a
// snapshot in whole at its End, and folds deltas into the set the peer
// exports, which the Service validates and publishes at most once per
// LinkCommitInterval for every link together and stores at most once per
// LinkPersistInterval per link.

// Link feed limits and timing (protocol-threats §2.8).
const (
	// LinkMaxDeltas: a look that finds more changed nodes than this sends
	// a fresh snapshot instead of one Upsert or Remove each, so a look
	// sends at most this many frames (a snapshot of wire.MaxLinkNodes is
	// six).
	LinkMaxDeltas = 32
	// LinkStallTimeout: a feed whose frame is not written within this
	// long is closed (ErrLinkStalled), on the Service's clock.
	LinkStallTimeout = 5 * time.Second
	// LinkCommitInterval: the deltas feeds received are validated and
	// published at most once per interval, for every link together, so
	// they push at most one netmap rebuild per interval however fast peers
	// send.
	LinkCommitInterval = 250 * time.Millisecond
	// LinkPersistInterval: what deltas changed is written to the store at
	// most once per interval per link (a snapshot, and a feed's end, are
	// written at once).
	LinkPersistInterval = 5 * time.Second
	// LinkOfflineGrace: once a link's feed ends, its nodes show offline
	// this long later unless a new feed delivered them first.
	LinkOfflineGrace = DefaultOfflineGrace
	// LinkContactRetry: a keepalive's contact write that failed is tried
	// again this long after the attempt at the earliest (never per frame).
	LinkContactRetry = time.Second
	// LinkContactGiveUp: contact writes failing this long end the feed
	// (ErrLinkContact).
	LinkContactGiveUp = 6 * LinkPersistInterval
)

var (
	// ErrLinkStalled: the peer read nothing for LinkStallTimeout; its feed
	// was closed.
	ErrLinkStalled = errors.New("link feed stalled")
	// ErrLinkResync: a feed message out of place (a gap, a regression,
	// another epoch, a delta before the first snapshot, a broken snapshot,
	// or a node over the import cap). The importer closes the feed; the
	// redial gets a fresh snapshot.
	ErrLinkResync = errors.New("link feed out of step")
	// ErrLinkContact: the store refused a feed's contact writes for
	// LinkContactGiveUp; the feed is ended.
	ErrLinkContact = errors.New("link contact writes keep failing")
)

// LinkSink is where a feed's frames go; the adapter implements it on its
// connection. Send writes one frame. Close ends the connection, making a
// blocked Send return; it may be called more than once.
type LinkSink interface {
	Send(wire.LinkMsg) error
	Close()
}

// ServeLinkFeed serves the feed of the linked server authenticated as
// peer, which holds incarnation inc: a snapshot of what ExportTo gives it
// at once, then every LinkPollInterval the difference from what was sent
// (one Upsert per new or changed node, one Remove per node gone; more
// than LinkMaxDeltas: a fresh snapshot), a keepalive after LinkKeepAlive
// without a send, and Unlink once no active link with that peer key and
// incarnation is left. The looks of the peer's feeds share one read
// (exportLook). What waits to be sent is the difference between the
// latest look and what the peer holds, computed after each send: a node
// that changed twice meanwhile is sent once, as it is now, so a slow
// reader holds nothing back but the export itself. A frame not written
// within LinkStallTimeout closes sink (ErrLinkStalled). A peer holding a
// link this server removed (ErrUnlinked at the start) gets Unlink at
// once. It returns ErrNotAuthorized (having sent nothing) when no link
// (and no tombstone) has that peer key at the start or the link is
// pending, send's first error, nil after Unlink, or ctx's error. A store
// failure skips one look (logged through a throttle).
func (s *Service) ServeLinkFeed(ctx context.Context, peer keys.MachinePublic, inc uint64, sink LinkSink) error {
	link, look, err := s.exportFor(ctx, peer)
	if err == nil {
		err = feedGate(link, inc)
	}
	switch {
	case errors.Is(err, ErrUnlinked):
		if c, log := s.unlinkedFeeds.Fail(); log { // its every redial
			s.logf("link: %s asked for a feed of a link this server removed; telling it (failure %d)", peer, c)
		}
		return s.sendFrame(sink, wire.LinkMsg{V: wire.LinkVersion, Unlink: true})
	case err != nil:
		return err
	}
	f := &feedOut{s: s, sink: sink, rids: map[uint64]uint64{}}
	if f.epoch, err = s.feedEpoch(); err != nil {
		return fmt.Errorf("core: link %s: feed epoch: %w", link.Name, err)
	}
	s.logf("link %s: feed to the peer opened (%d nodes exported)", link.Name, len(look))
	if err := f.snapshot(look); err != nil {
		return err
	}
	t := s.clock.NewTimer(LinkPollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C():
		}
		t.Reset(LinkPollInterval)
		look, err := s.exportLook(ctx, peer, inc)
		switch {
		case errors.Is(err, ErrNotAuthorized) || errors.Is(err, ErrUnlinked):
			s.logf("link %s: removed; telling the peer", link.Name)
			return s.sendFrame(sink, wire.LinkMsg{V: wire.LinkVersion, Unlink: true})
		case err != nil && ctx.Err() != nil: // the feed is closing: no failure
			return ctx.Err()
		case err != nil:
			if c, log := s.exportFails.Fail(); log {
				s.logf("core: link %s: export: %v (failure %d)", link.Name, err, c)
			}
			continue
		}
		if n := s.exportFails.Recover(); n > 0 {
			s.logf("core: link %s: export recovered after %d failures", link.Name, n)
		}
		if err := f.update(look); err != nil {
			return err
		}
	}
}

// feedEpoch is a random, non-zero feed session epoch.
func (s *Service) feedEpoch() (uint64, error) {
	var b [8]byte
	if _, err := io.ReadFull(s.random, b[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(b[:]) | 1, nil
}

// sendFrame sends m through sink, closing sink when the send takes
// LinkStallTimeout (ErrLinkStalled).
func (s *Service) sendFrame(sink LinkSink, m wire.LinkMsg) error {
	var stalled atomic.Bool
	t := s.clock.AfterFunc(LinkStallTimeout, func() {
		stalled.Store(true)
		sink.Close()
	})
	err := sink.Send(m)
	t.Stop()
	if stalled.Load() {
		return fmt.Errorf("%w: a frame was not written within %v", ErrLinkStalled, LinkStallTimeout)
	}
	return err
}

// feedOut is the exporting side of one feed session.
type feedOut struct {
	s          *Service
	sink       LinkSink
	epoch, seq uint64
	rids       map[uint64]uint64        // local ID -> RID, for the nodes the peer holds
	lastRID    uint64                   // the last RID given
	sent       map[uint64]wire.LinkNode // local ID -> the node as the peer holds it
	at         time.Time                // the last send
}

// rid is local node id's RID, a new one for a node the peer does not hold.
func (f *feedOut) rid(id uint64) uint64 {
	if r, ok := f.rids[id]; ok {
		return r
	}
	f.lastRID++
	f.rids[id] = f.lastRID
	return f.lastRID
}

// snapshot sends look whole: Begin, Chunks of at most wire.MaxLinkChunk
// nodes, End.
func (f *feedOut) snapshot(look []exported) error {
	rids := f.rids
	f.rids, f.sent = map[uint64]uint64{}, map[uint64]wire.LinkNode{}
	nodes := make([]wire.LinkNode, len(look))
	for i, e := range look {
		if r, ok := rids[e.id]; ok {
			f.rids[e.id] = r
		}
		nodes[i] = e.node
		nodes[i].RID = f.rid(e.id)
		f.sent[e.id] = e.node
	}
	msgs := []wire.LinkMsg{{Begin: &wire.LinkBegin{Count: len(nodes)}}}
	for c := range slices.Chunk(nodes, wire.MaxLinkChunk) {
		msgs = append(msgs, wire.LinkMsg{Chunk: &wire.LinkChunk{Nodes: c}})
	}
	return f.send(append(msgs, wire.LinkMsg{End: true})...)
}

// update sends what changed between what the peer holds and look: a
// Remove per node gone, then an Upsert per node new or changed (in ID
// order), or a snapshot when that is over LinkMaxDeltas; a keepalive when
// nothing changed and nothing was sent for LinkKeepAlive.
func (f *feedOut) update(look []exported) error {
	var msgs []wire.LinkMsg
	have := make(map[uint64]bool, len(look))
	for _, e := range look {
		have[e.id] = true
	}
	for _, id := range slices.Sorted(maps.Keys(f.sent)) {
		if !have[id] {
			msgs = append(msgs, wire.LinkMsg{Remove: f.rids[id]})
		}
	}
	var ups []exported
	for _, e := range look {
		if old, ok := f.sent[e.id]; !ok || !sameLinkNode(old, e.node) {
			ups = append(ups, e)
		}
	}
	switch {
	case len(msgs)+len(ups) > LinkMaxDeltas:
		return f.snapshot(look)
	case len(msgs)+len(ups) == 0:
		if f.s.clock.Now().Sub(f.at) < LinkKeepAlive {
			return nil
		}
		return f.send(wire.LinkMsg{KeepAlive: true})
	}
	for id := range f.sent {
		if !have[id] {
			delete(f.sent, id)
			delete(f.rids, id)
		}
	}
	for _, e := range ups {
		n := e.node
		n.RID = f.rid(e.id)
		f.sent[e.id] = e.node
		msgs = append(msgs, wire.LinkMsg{Upsert: &n})
	}
	return f.send(msgs...)
}

// send sends msgs in order, each with the session's epoch and the next
// sequence number (given at the send, so nothing skipped leaves a gap).
func (f *feedOut) send(msgs ...wire.LinkMsg) error {
	for _, m := range msgs {
		f.seq++
		m.V, m.Epoch, m.Seq = wire.LinkVersion, f.epoch, f.seq
		if err := f.s.sendFrame(f.sink, m); err != nil {
			return err
		}
		f.at = f.s.clock.Now()
	}
	return nil
}

// LinkImporter is the importing side of one feed session of a link
// (OpenLinkFeed). Apply and Close are called from the feed's goroutine;
// the Service's commit tick reads the set it holds.
type LinkImporter struct {
	s          *Service
	ctx        context.Context
	lk         Link
	epoch, seq uint64
	snap       *snapIn   // between a Begin and its End
	contactAt  time.Time // the last keepalive's store write (Contact)
	contactTry time.Time // the last attempt at one
	failingAt  time.Time // the first of the attempts failing since (zero: none)

	mu        sync.Mutex
	set       map[uint64]wire.LinkNode // by RID: what the peer exports, as it sent it
	dirty     bool                     // set changed since it was last published
	unsaved   bool                     // set changed since it was last stored
	contact   time.Time                // the last message
	persisted time.Time                // the last store write
	imported  bool                     // a snapshot of this session was imported
	refused   error                    // the set was refused: Apply returns it
	dropped   bool                     // refused or discarded: never published or stored again
	closed    bool                     // Close ran: a failed commit leaves the set clean
}

// snapIn is a snapshot being received.
type snapIn struct {
	count int
	nodes []wire.LinkNode
	rids  map[uint64]bool
}

// OpenLinkFeed returns the importer of a new feed session of link lk
// (as Run's dialer holds it); ctx bounds its store calls. Close it when
// the feed ends.
func (s *Service) OpenLinkFeed(ctx context.Context, lk Link) *LinkImporter {
	return &LinkImporter{s: s, ctx: ctx, lk: lk, set: map[uint64]wire.LinkNode{}}
}

// Apply takes the next message of the session (wire-validated; Unlink
// and Refused are the caller's). Out of place (a first message that is
// not a Begin, another epoch, a seq that is not the last one plus one, a
// Chunk or End outside a snapshot or anything else inside one, a chunk
// past the Begin's count or repeating a RID, an End short of the count,
// an Upsert of a new node with the import cap reached): ErrLinkResync.
// A Begin over the import cap is refused at once, as its End would be
// (ErrImportRefused). An End imports the snapshot whole (ImportLink:
// validated, stored, published; the session's set becomes the snapshot
// only then) and returns its report. Once a set is refused, every
// message returns the refusal. An Upsert replaces (or adds) one node, a Remove takes one out
// (a RID the peer does not export is no error); both are published by
// the next commit tick. A KeepAlive records nothing here (the caller
// calls LinkContact). Every message is contact.
func (f *LinkImporter) Apply(m wire.LinkMsg) (*ImportReport, error) {
	if err := f.step(m); err != nil {
		return nil, err
	}
	now := f.s.clock.Now()
	f.mu.Lock()
	f.contact = now
	refused := f.refused
	f.mu.Unlock()
	if refused != nil {
		return nil, refused
	}
	switch {
	case m.Begin != nil && m.Begin.Count > f.s.linkMaxImports:
		// Refused now, as its End would be: nothing of it is buffered.
		_, err := f.s.importLink(f.ctx, f.lk, m.Begin.Count, nil, now, f)
		return nil, err
	case m.Begin != nil:
		f.snap = &snapIn{count: m.Begin.Count, rids: map[uint64]bool{}}
	case m.Chunk != nil:
		for _, n := range m.Chunk.Nodes {
			switch {
			case len(f.snap.nodes) == f.snap.count:
				return nil, f.resync("the snapshot has more than the %d nodes it announced", f.snap.count)
			case f.snap.rids[n.RID]:
				return nil, f.resync("the snapshot repeats RID %d", n.RID)
			}
			f.snap.rids[n.RID] = true
			f.snap.nodes = append(f.snap.nodes, n)
		}
	case m.End:
		return f.end(now)
	case m.Upsert != nil:
		return nil, f.upsert(*m.Upsert)
	case m.Remove != 0:
		f.change(func() bool {
			_, ok := f.set[m.Remove]
			delete(f.set, m.Remove)
			return ok
		})
	}
	return nil, nil
}

// step checks m's place in the session and takes its seq.
func (f *LinkImporter) step(m wire.LinkMsg) error {
	if f.epoch == 0 {
		if m.Begin == nil {
			return f.resync("the session did not start with a snapshot")
		}
		f.epoch = m.Epoch
	}
	inSnap := f.snap != nil
	switch {
	case m.Epoch != f.epoch:
		return f.resync("a message of epoch %d in session %d", m.Epoch, f.epoch)
	case m.Seq <= f.seq:
		return f.resync("seq %d after %d (a regression)", m.Seq, f.seq)
	case m.Seq != f.seq+1:
		return f.resync("seq %d after %d (a gap)", m.Seq, f.seq)
	case inSnap != (m.Chunk != nil || m.End):
		// Deltas never come before the first End: the first message is a
		// Begin, and nothing but a Chunk or its End follows that.
		return f.resync("seq %d out of place (inside a snapshot: %t)", m.Seq, inSnap)
	}
	f.seq = m.Seq
	return nil
}

func (f *LinkImporter) resync(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrLinkResync, fmt.Sprintf(format, args...))
}

// end imports the snapshot received whole.
func (f *LinkImporter) end(now time.Time) (*ImportReport, error) {
	snap := f.snap
	f.snap = nil
	if len(snap.nodes) != snap.count {
		return nil, f.resync("the snapshot ended with %d of the %d nodes it announced", len(snap.nodes), snap.count)
	}
	// In RID order, as every commit of the set validates it, so label
	// suffixes and first-holder-wins come out the same either way.
	slices.SortFunc(snap.nodes, func(a, b wire.LinkNode) int { return cmp.Compare(a.RID, b.RID) })
	rep, err := f.s.importLink(f.ctx, f.lk, len(snap.nodes), snap.nodes, now, f)
	if err != nil {
		return nil, err
	}
	return &rep, nil
}

// upsert adds or replaces node n (by its RID).
func (f *LinkImporter) upsert(n wire.LinkNode) error {
	f.mu.Lock()
	_, ok := f.set[n.RID]
	full := !ok && len(f.set) >= f.s.linkMaxImports
	f.mu.Unlock()
	if full {
		return f.resync("a node over the import cap of %d", f.s.linkMaxImports)
	}
	f.change(func() bool { f.set[n.RID] = n; return true })
	return nil
}

// change runs fn on the set; when it reports a change, the set is due
// for the next commit tick.
func (f *LinkImporter) change(fn func() bool) {
	f.mu.Lock()
	changed := fn()
	if changed {
		f.dirty, f.unsaved = true, true
	}
	f.mu.Unlock()
	if changed {
		f.s.feedDue(f, LinkCommitInterval)
	}
}

// published makes nodes (a snapshot, in RID order) the session's set,
// published and stored at now. importMu.
func (f *LinkImporter) published(now time.Time, nodes []wire.LinkNode) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.set = make(map[uint64]wire.LinkNode, len(nodes))
	for _, n := range nodes {
		f.set[n.RID] = n
	}
	f.dirty, f.unsaved, f.persisted, f.imported = false, false, now, true
}

// refuse records that the session's set was refused whole (err): Apply
// returns err from now on, and the set is dropped. importMu.
func (f *LinkImporter) refuse(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refused = err
	f.dropLocked()
}

// Discard drops the session's set from every later commit, Close's
// included: its peer unlinked, so what its deltas changed is neither
// published nor stored (the caller drops the link's imports).
func (f *LinkImporter) Discard() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dropLocked()
}

func (f *LinkImporter) dropLocked() {
	f.dropped, f.dirty, f.unsaved, f.imported = true, false, false, false
}

// Contact records a keepalive's contact in the store (LinkContact), at
// most once per LinkPersistInterval: a peer may send keepalives as fast
// as the adapter's frame bucket lets it, and none of them may cost more
// than a map write. A failed write is tried again LinkContactRetry after
// the attempt (at the next keepalive then), and writes failing for
// LinkContactGiveUp return ErrLinkContact: the caller ends the feed. In
// memory every message is contact, and the feed's end (Close) stores the
// last one.
func (f *LinkImporter) Contact() error {
	now := f.s.clock.Now()
	if !f.contactAt.IsZero() && now.Sub(f.contactAt) < LinkPersistInterval ||
		!f.contactTry.IsZero() && now.Sub(f.contactTry) < LinkContactRetry {
		return nil
	}
	f.contactTry = now
	err := f.s.LinkContact(f.ctx, f.lk)
	switch {
	case err == nil:
		f.contactAt, f.failingAt = now, time.Time{}
	case f.failingAt.IsZero():
		f.failingAt = now
	case now.Sub(f.failingAt) >= LinkContactGiveUp:
		return fmt.Errorf("%w for %v: %w", ErrLinkContact, now.Sub(f.failingAt), err)
	}
	return err
}

// Close ends the session: what its deltas changed is published and
// stored at once, with the last message's time as the contact, once a
// snapshot of the session was imported (the feed's end is a store
// write, as §2.8 asks; the stale TTL counts from that contact).
func (f *LinkImporter) Close() {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
	f.s.feedMu.Lock()
	delete(f.s.feeds, f)
	f.s.feedMu.Unlock()
	f.s.commitFeeds(context.WithoutCancel(f.ctx), []*LinkImporter{f}, true)
}

// feedWork is what one commit takes from a feed.
type feedWork struct {
	f       *LinkImporter
	nodes   []wire.LinkNode // the set in RID order
	contact time.Time
	save    bool
	raw     []wire.LinkNode // what validation kept, to store
}

// take returns the feed's set for a commit at now when it changed since
// it was last published, or it is due to be stored: unsaved and
// LinkPersistInterval after the last write, or by force (Close) once a
// snapshot of the session was imported (so a session that imported none
// never overwrites what the store holds). A dropped set (refused or
// discarded) is never taken. wait is how long until an unsaved set is
// due (0: nothing waits; never for a closed feed). A closed feed's set is
// clean (its Close took it, and a failure does not make it due again), so
// a tick that collected the feed before its Close takes nothing.
func (f *LinkImporter) take(now time.Time, force bool) (w feedWork, ok bool, wait time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.dropped {
		return feedWork{}, false, 0
	}
	due := f.persisted.Add(LinkPersistInterval)
	save := f.unsaved && !now.Before(due) || force && f.imported
	if f.unsaved && !save && !f.closed {
		wait = due.Sub(now)
	}
	if !f.dirty && !save {
		return feedWork{}, false, wait
	}
	w = feedWork{f: f, contact: f.contact, save: save, nodes: make([]wire.LinkNode, 0, len(f.set))}
	for _, rid := range slices.Sorted(maps.Keys(f.set)) {
		w.nodes = append(w.nodes, f.set[rid])
	}
	f.dirty = false
	if save {
		f.unsaved, f.persisted = false, now
	}
	return w, true, wait
}

// feedDue makes f part of the commit tick at most d from now (an earlier
// tick stays).
func (s *Service) feedDue(f *LinkImporter, d time.Duration) {
	s.feedMu.Lock()
	defer s.feedMu.Unlock()
	s.feeds[f] = true
	at := s.clock.Now().Add(d)
	if s.feedTick != nil {
		if !at.Before(s.feedAt) {
			return
		}
		s.feedTick.Stop()
	}
	// A tick replaced here may be running already: its generation tells it
	// it is stale.
	s.feedGen++
	gen := s.feedGen
	s.feedTick, s.feedAt = s.clock.AfterFunc(d, func() { s.feedTicked(gen) }), at
}

// feedTicked is the commit tick armed as generation gen: it commits
// every feed due.
func (s *Service) feedTicked(gen uint64) {
	s.feedMu.Lock()
	if gen != s.feedGen {
		s.feedMu.Unlock()
		return
	}
	feeds := slices.Collect(maps.Keys(s.feeds))
	clear(s.feeds)
	s.feedTick = nil
	s.feedMu.Unlock()
	s.commitFeeds(context.Background(), feeds, false)
}

// commitFeeds publishes, from one store read, what the deltas of feeds
// changed (each set validated whole, as a snapshot is: validateImports,
// refuseSnapshot), with one netmap push for all of them, and stores the
// sets that are due (force: all) in one transaction. A set whose link is
// no longer stored as its feed holds it is left alone (the feed ends at
// its Unlink, or Run stops its dialer). A set refused whole drops the
// link's imports, in memory and in the store (as ImportLink's refusal
// does), is never taken again, and ends its feed (at its next message).
// A store failure leaves the sets due for the next tick (logged through
// a throttle; a refused set's clear is not retried: the store's copy is
// validated again when it is loaded). Sets not due to be stored yet get
// a tick when they are.
func (s *Service) commitFeeds(ctx context.Context, feeds []*LinkImporter, force bool) {
	s.importMu.Lock()
	defer s.importMu.Unlock()
	now := s.clock.Now()
	var work []feedWork
	for _, f := range feeds {
		w, ok, wait := f.take(now, force)
		if ok {
			work = append(work, w)
		}
		if wait > 0 {
			s.feedDue(f, wait)
		}
	}
	if len(work) == 0 {
		return
	}
	// In link name order: a node or disco key two links' sets hold goes
	// to the first, as in linkPeers, not to whichever the map gave first.
	slices.SortFunc(work, func(a, b feedWork) int { return cmp.Compare(a.f.lk.Name, b.f.lk.Name) })
	var v linkView
	err := s.store.View(ctx, func(tx Tx) (err error) {
		v, err = readLinkView(tx)
		return err
	})
	if err != nil {
		s.commitFailed(work, err)
		return
	}
	changed := false
	var saves, clears []feedWork
	for _, w := range work {
		link, others, ok := v.find(w.f.lk)
		if !ok {
			continue
		}
		if why := s.refuseSnapshot(link, others, v.pool, len(w.nodes)); why != "" {
			s.logf("link %s: the imports are refused: %s; they are dropped", link.Name, why)
			w.f.refuse(fmt.Errorf("core: import over link %q: %w: %s", link.Name, ErrImportRefused, why))
			changed = s.setImportsLocked(link.Name, nil) || changed
			clears = append(clears, w)
			continue
		}
		rep, raw, im := s.validateImports(link, others, v.pool, v.local, w.nodes)
		im.contact, im.live = w.contact, true
		changed = s.setImportsLocked(link.Name, im) || changed
		if len(rep.Dropped) > 0 {
			if c, log := s.deltaDrops.Fail(); log {
				s.logf("link %s: %s (failure %d)", link.Name, rep, c)
			}
		}
		if w.save {
			w.raw = raw
			saves = append(saves, w)
		}
	}
	if changed {
		s.notify.NotifyAll()
	}
	if len(saves)+len(clears) == 0 {
		return
	}
	err = s.store.Update(ctx, func(tx Tx) error {
		for _, w := range append(saves, clears...) {
			if _, _, _, _, err := s.importView(tx, w.f.lk); errors.Is(err, ErrNotAuthorized) {
				continue
			} else if err != nil {
				return err
			}
			if err := persistImports(tx, w.f.lk.Name, w.raw, w.contact); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		s.commitFailed(saves, err)
		return
	}
	if n := s.commitFails.Recover(); n > 0 {
		s.logf("core: link imports: storing recovered after %d failures", n)
	}
}

// commitFailed logs a commit's store failure through a throttle and
// leaves the sets of work due again (to be published and stored), but
// for a closed feed's (its next feed's snapshot replaces them). importMu.
func (s *Service) commitFailed(work []feedWork, err error) {
	if c, log := s.commitFails.Fail(); log {
		s.logf("core: link imports: %v; retrying (failure %d)", err, c)
	}
	for _, w := range work {
		w.f.mu.Lock()
		closed := w.f.closed
		if !closed {
			w.f.dirty = true
			if w.save {
				w.f.unsaved, w.f.persisted = true, time.Time{}
			}
		}
		w.f.mu.Unlock()
		if !closed {
			s.feedDue(w.f, LinkCommitInterval)
		}
	}
}

// feedState is the Service's commit tick (feedDue).
type feedState struct {
	feedMu   sync.Mutex
	feeds    map[*LinkImporter]bool // due at the next tick
	feedTick clock.Timer            // armed while feeds wait
	feedAt   time.Time              // when it fires
	feedGen  uint64                 // the armed tick's generation
}
