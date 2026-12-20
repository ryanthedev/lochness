package derprelay

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/derp"
	"tailscale.com/types/key"

	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
	"github.com/ryanthedev/lochness/internal/server/core"
)

// Link relay forwarding (plan 7 Phase 4; core.LinkRelay). A device sends
// to an imported node through this relay, as to any peer. While a link's
// relay connection is attached (AttachLinkOut), the relay registers a
// derpserver PacketForwarder for each of that link's online imports a
// local node sees (core.RelayView.Forwards); derpserver calls it on the
// sending client's read loop, so it only copies the packet into the
// link's bounded queue (dropping and counting when full) and a goroutine
// per link writes the queue to the link. A local client with the same
// key always wins (derpserver's lookupDest), and removing a forwarder
// tells every local client that heard from the key that it is gone
// (derpserver's peer-gone watchers): that is how a sender learns that a
// foreign node went offline, or that its link's relay connection went
// down.
//
// Frames from a link (FromLink) are admitted one by one against the view
// (core.RelayView.Check: the link known, no transit, the source one of
// its imports, the destination a local node exported to it and paired
// with it by a link rule), then against the link's packet and byte
// budgets, and only then queued for the injector (and checked against
// the view again when injected: a frame may wait there while its link
// goes): a second in-process mesh client (the first carries evictions,
// which bulk frames must not queue ahead of), whose key the admission
// recheck skips. Everything refused is counted by reason (LinkStats).
// The injected frame reaches only a local client: derpserver never
// forwards a forwarded packet again, so nothing from a link leaves
// through another (no transit). On a relay-only link
// (core.RelayView.RelayOnly) the relay carries no disco either way: a
// disco frame (its clear prefix, discoMagic) is dropped and counted
// coming in, again at injection, and going out.

// Defaults of a link's inbound budget (Options.LinkPackets and
// LinkBytes), each with a burst of linkBurst seconds' worth. Relayed disco
// alone is about 0.2 frames a second each way per awake pair (plan 7
// Phase 0), so 5000 frames a second leaves room for some 25,000 awake
// pairs before any data; 20 Mbit/s is the relayed data a link may push
// into this server (relaying is the fallback path: pairs that can go
// direct do).
const (
	DefaultLinkPackets = 5000
	DefaultLinkBytes   = 20e6 / 8
	linkBurst          = 2 // seconds
)

// Queue bounds (vars so tests can shrink them): each link's outbound
// queue, and the injector's (shared by every link).
var (
	linkOutFrames, linkOutBytes = 1024, 1 << 20
	injectFrames, injectBytes   = 4096, 4 << 20
	// newInjectPipe makes the injector's connection: client end, server
	// end (newPipe's twin, so mesh tests count only the mesh client's).
	newInjectPipe = func() (net.Conn, net.Conn, error) {
		c, s := net.Pipe()
		return c, s, nil
	}
)

// LinkStats are the link forwarding counters since New.
type LinkStats struct {
	Out, OutBytes  uint64 // frames (and payload bytes) written to a link
	OutQueueFull   uint64 // dropped: the link's outbound queue was full
	OutWriteFailed uint64 // dropped: the link's write failed
	// Dropped before the queue (core.RelayView.CheckOut): the sender is
	// not exported to the link, or not paired with it; or the view no
	// longer forwards the destination over this link.
	OutSrcNotExported, OutPairDenied, OutNoLink uint64
	// OutDisco: dropped before the queue, a disco frame on a relay-only
	// link.
	OutDisco        uint64
	In, InBytes     uint64 // frames (and payload bytes) injected
	NoLink          uint64 // dropped: the view holds no such link
	Transit         uint64 // dropped: from a local node, or to any link's node
	SrcNotImported  uint64 // dropped: the source is not the link's
	DstNotExported  uint64 // dropped: the destination is not exported to the link
	PairDenied      uint64 // dropped: no link rule pairs the destination with the link
	Disco           uint64 // dropped: a disco frame on a relay-only link
	OverBudget      uint64 // dropped: the link's packet or byte budget was spent
	InjectDropped   uint64 // dropped: the injector's queue was full, or it failed
	InjectReconnect uint64 // injector connections after the first
}

type linkCounters struct {
	out, outBytes, outQueueFull, outWriteFailed, outSrcNotExported, outPairDenied, outNoLink, outDisco, in, inBytes, noLink, transit, srcNotImported, dstNotExported, pairDenied,
	disco, overBudget, injectDropped, injectReconnect atomic.Uint64
}

// LinkStats returns the link forwarding counters.
func (r *Relay) LinkStats() LinkStats {
	n := &r.ln
	return LinkStats{Out: n.out.Load(), OutBytes: n.outBytes.Load(), OutQueueFull: n.outQueueFull.Load(), OutWriteFailed: n.outWriteFailed.Load(),
		OutSrcNotExported: n.outSrcNotExported.Load(), OutPairDenied: n.outPairDenied.Load(), OutNoLink: n.outNoLink.Load(), OutDisco: n.outDisco.Load(),
		In: n.in.Load(), InBytes: n.inBytes.Load(), NoLink: n.noLink.Load(), Transit: n.transit.Load(), SrcNotImported: n.srcNotImported.Load(),
		DstNotExported: n.dstNotExported.Load(), PairDenied: n.pairDenied.Load(), Disco: n.disco.Load(), OverBudget: n.overBudget.Load(), InjectDropped: n.injectDropped.Load(),
		InjectReconnect: n.injectReconnect.Load()}
}

// linkState is the Relay's link forwarding state.
type linkState struct {
	view atomic.Pointer[core.RelayView]

	mu      sync.Mutex // guards the fields below; taken before derpserver's lock (Add/RemovePacketForwarder), never after
	fwds    map[key.NodePublic]*linkFwd
	outs    map[string]*linkOut    // by link name
	ins     map[*linkConn]struct{} // receiving connections
	budgets map[string]*budget
}

// linkConn is one attached relay connection: the link identity it was
// authorized for, and how to close it.
type linkConn struct {
	id   core.LinkID
	gone func()
	// seen: a view held id (once one does, a view without the link ends
	// the connection; before, the view may just lag a new link). link.mu.
	seen bool
	// ended: gone was called (set under link.mu; read without it).
	ended atomic.Bool
	// bud is the link's inbound budget (a receiving connection's), set at
	// the attach and by every view, so admitting a frame takes no
	// relay-wide lock.
	bud atomic.Pointer[budget]
	// unseen counts the views handed over since the attach that did not
	// hold the link: a link removed before any view held it ends its
	// connection after unseenViews of them. link.mu.
	unseen int
}

// unseenViews: views (one per core.LinkPollInterval, or sooner) a
// connection may wait for its link to show up before it is ended.
const unseenViews = 3

// holds reports whether v holds c's link under its identity, and marks
// c seen if so. link.mu.
func (c *linkConn) holds(v *core.RelayView) bool {
	if cur, ok := v.Link(c.id.Name); ok && cur == c.id {
		c.seen = true
		return true
	}
	return false
}

// stale reports whether view v, handed over after c was attached, ends
// c (marking it seen when v holds it): a view held c's identity and v
// does not (the link went, or its name now has another peer key or
// incarnation), or unseenViews views have not held it. A connection no
// view held yet is only waited for, also when v holds its name under
// another identity: v may predate the store change (a link removed and
// added again) that authorized c. A connection ends once. link.mu.
func (c *linkConn) stale(v *core.RelayView) bool {
	if c.holds(v) {
		return false
	}
	if !c.seen {
		c.unseen++
	}
	return !c.ended.Load() && (c.seen || c.unseen >= unseenViews)
}

// SetRelayView makes v the view frames are admitted against and the
// forwarders follow (core.LinkRelay). A link the view no longer holds
// loses its budget, and every connection v ends (linkConn.stale) is
// closed through its gone (after the lock is released) and, if it
// sends, stops being forwarded to at once.
func (r *Relay) SetRelayView(v *core.RelayView) {
	r.link.view.Store(v)
	r.link.mu.Lock()
	for name := range r.link.budgets {
		if _, ok := v.Link(name); !ok {
			delete(r.link.budgets, name)
		}
	}
	var gone []func()
	end := func(c *linkConn) {
		c.ended.Store(true)
		gone = append(gone, c.gone)
	}
	for name, o := range r.link.outs {
		if o.stale(v) {
			end(&o.linkConn)
			delete(r.link.outs, name)
		}
	}
	for c := range r.link.ins {
		if c.stale(v) {
			end(c)
		} else if c.holds(v) {
			c.bud.Store(r.budgetLocked(c.id.Name)) // made anew if a view dropped it: one budget per link
		}
	}
	r.syncForwardsLocked()
	r.link.mu.Unlock()
	for _, f := range gone {
		f()
	}
}

// endLinks ends every attached link connection (Close) that no view
// ended already (gone is called once): a relay that replaces this one
// gets them attached anew.
func (r *Relay) endLinks() {
	r.link.mu.Lock()
	var gone []func()
	for _, o := range r.link.outs {
		if !o.ended.Swap(true) {
			gone = append(gone, o.gone)
		}
	}
	for c := range r.link.ins {
		if !c.ended.Swap(true) {
			gone = append(gone, c.gone)
		}
	}
	r.link.mu.Unlock()
	for _, f := range gone {
		f()
	}
}

// syncForwardsLocked registers a forwarder for each key the view
// forwards over a link attached under the view's identity of it, and
// removes every other. A key that moves to another connection (a
// replaced sender) gets its new forwarder before the old one goes:
// derpserver then swaps them without telling the local clients that
// heard from the key that it is gone. link.mu.
func (r *Relay) syncForwardsLocked() {
	want := map[key.NodePublic]*linkOut{}
	for k, id := range r.link.view.Load().Forwards() {
		if o := r.link.outs[id.Name]; o != nil && o.id == id {
			want[tskey.ToNode(k)] = o
		}
	}
	for k, o := range want {
		if f := r.link.fwds[k]; f == nil || f.out != o {
			nf := &linkFwd{out: o}
			r.srv.AddPacketForwarder(k, nf)
			if f != nil {
				r.srv.RemovePacketForwarder(k, f)
			}
			r.link.fwds[k] = nf
		}
	}
	for k, f := range r.link.fwds {
		if want[k] == nil {
			r.srv.RemovePacketForwarder(k, f)
			delete(r.link.fwds, k)
		}
	}
}

// linkFwd is the PacketForwarder of one imported key: it queues to its
// link's outbound queue.
type linkFwd struct{ out *linkOut }

func (f *linkFwd) String() string { return "link " + f.out.id.Name }

// ForwardPacket runs on the sending client's read loop: it checks the
// sender against the view as the peer would (core.RelayView.CheckOut: a
// local node not exported to the link, or not paired with it, sends
// nothing there, so it neither spends the link's budget at the peer nor
// discloses its key), then copies the packet into the link's queue
// (unless it is disco on a relay-only link), or counts its drop. It
// never blocks (nor fails: derpserver would count the drop again).
func (f *linkFwd) ForwardPacket(src, dst key.NodePublic, p derp.LoanedBytes) error {
	o := f.out
	fr := core.RelayFrame{Src: tskey.FromNode(src), Dst: tskey.FromNode(dst)}
	v := o.view.Load()
	switch v.CheckOut(o.id, fr.Src, fr.Dst) {
	case core.RelayOK:
		fr.Payload = p.Clone()
		if discoOver(v, o.id, fr.Payload) {
			o.n.outDisco.Add(1)
			return nil
		}
		o.push(fr)
	case core.RelayOutSrcNotExported:
		o.n.outSrcNotExported.Add(1)
	case core.RelayOutPairDenied:
		o.n.outPairDenied.Add(1)
	default: // core.RelayNoLink, core.RelayOutDstNotImported: the view moved on
		o.n.outNoLink.Add(1)
	}
	return nil
}

// linkOut is one attached link's outbound queue and its writer.
type linkOut struct {
	linkConn
	view  *atomic.Pointer[core.RelayView]
	n     *linkCounters
	write func([]core.RelayFrame) error
	kick  chan struct{} // capacity 1: frames are queued
	stop  chan struct{} // closed by detach
	done  chan struct{} // closed when run returns

	mu     sync.Mutex
	q      []core.RelayFrame
	bytes  int
	closed bool
}

// push queues f, or counts its drop when the queue holds linkOutFrames
// frames or linkOutBytes bytes already, or is detached.
func (o *linkOut) push(f core.RelayFrame) {
	o.mu.Lock()
	full := o.closed || len(o.q) >= linkOutFrames || o.bytes+len(f.Payload) > linkOutBytes
	if !full {
		o.q = append(o.q, f)
		o.bytes += len(f.Payload)
	}
	o.mu.Unlock()
	if full {
		o.n.outQueueFull.Add(1)
		return
	}
	select {
	case o.kick <- struct{}{}:
	default:
	}
}

// take empties the queue and returns what it held.
func (o *linkOut) take() []core.RelayFrame {
	o.mu.Lock()
	defer o.mu.Unlock()
	q := o.q
	o.q, o.bytes = nil, 0
	return q
}

// run writes the queue to the link, in batches, until detached.
func (o *linkOut) run() {
	defer close(o.done)
	for {
		select {
		case <-o.stop:
			return
		case <-o.kick:
		}
		batch := o.take()
		if err := o.write(batch); err != nil {
			o.n.outWriteFailed.Add(uint64(len(batch)))
			continue
		}
		o.n.out.Add(uint64(len(batch)))
		for _, f := range batch {
			o.n.outBytes.Add(uint64(len(f.Payload)))
		}
	}
}

// AttachLinkOut makes write the way frames go to the peer of link id
// (core.LinkRelay) and registers its forwarders; write gets batches in
// order from one goroutine (it may block: only this link's queue waits,
// and drops once full), and a failed batch is counted dropped. A second
// attach of a link's name replaces the first, which it ends (its gone,
// as a view would). detach removes the
// forwarders, waits for a write in flight and drops what is queued.
func (r *Relay) AttachLinkOut(id core.LinkID, write func([]core.RelayFrame) error, gone func()) (detach func()) {
	o := &linkOut{linkConn: linkConn{id: id, gone: gone}, view: &r.link.view, n: &r.ln, write: write, kick: make(chan struct{}, 1), stop: make(chan struct{}), done: make(chan struct{})}
	link := id.Name
	r.link.mu.Lock()
	o.holds(r.link.view.Load()) // the view may predate the link: only a later one ends the connection
	old := r.link.outs[link]
	if old != nil && !old.ended.Load() {
		old.ended.Store(true)
	} else {
		old = nil
	}
	r.link.outs[link] = o
	r.syncForwardsLocked()
	r.link.mu.Unlock()
	if old != nil {
		old.gone()
	}
	go o.run()
	var once sync.Once
	return func() {
		once.Do(func() {
			r.link.mu.Lock()
			if r.link.outs[link] == o {
				delete(r.link.outs, link)
				r.syncForwardsLocked()
			}
			r.link.mu.Unlock()
			o.mu.Lock()
			o.closed = true
			o.mu.Unlock()
			close(o.stop)
			<-o.done
			o.take()
		})
	}
}

// AttachLinkIn attaches a receiving connection of link id
// (core.LinkRelay) and returns its deliver, which admits one frame from
// the peer (fromLink), and detach.
func (r *Relay) AttachLinkIn(id core.LinkID, gone func()) (deliver func(core.RelayFrame) error, detach func()) {
	c := &linkConn{id: id, gone: gone}
	r.link.mu.Lock()
	c.holds(r.link.view.Load()) // the view may predate the link: only a later one ends the connection
	c.bud.Store(r.budgetLocked(id.Name))
	r.link.ins[c] = struct{}{}
	r.link.mu.Unlock()
	return func(f core.RelayFrame) error { return r.fromLink(c, f) }, func() {
		r.link.mu.Lock()
		delete(r.link.ins, c)
		r.link.mu.Unlock()
	}
}

// fromLink admits frame f from c's peer: the view's Check, then the
// link's budgets, then the injector's queue; each drop is counted by
// reason. It returns core.ErrRelayNoLink once a view ended c
// (SetRelayView; a link the view does not hold yet only drops the
// frame). The payload is copied: f's may be reused once it returns.
func (r *Relay) fromLink(c *linkConn, f core.RelayFrame) error {
	n := &r.ln
	v := r.link.view.Load()
	if verdict := v.Check(c.id, f.Src, f.Dst); verdict != core.RelayOK {
		n.refused(verdict)
		if verdict == core.RelayNoLink && c.ended.Load() {
			return core.ErrRelayNoLink
		}
		return nil
	}
	if discoOver(v, c.id, f.Payload) {
		n.disco.Add(1)
		return nil
	}
	if !c.bud.Load().take(r.clock.Now(), len(f.Payload)) {
		n.overBudget.Add(1)
		return nil
	}
	f.Payload = append([]byte(nil), f.Payload...)
	r.inj.push(injFrame{id: c.id, f: f}, n)
	return nil
}

// discoMagic is the clear prefix of every disco message
// (tailscale.com/disco.Magic: "TS" and the speech balloon emoji). This
// package may not import disco, so the e2e test pins the value against
// what real nodes send. A node takes any relayed packet that starts with
// it for disco, never for WireGuard.
const discoMagic = "TS\xf0\x9f\x92\xac"

// discoOver reports whether payload is disco over link, a relay-only
// link in view v: dropped, in either direction.
func discoOver(v *core.RelayView, link core.LinkID, payload []byte) bool {
	return len(payload) >= len(discoMagic) && string(payload[:len(discoMagic)]) == discoMagic && v.RelayOnly(link)
}

// refused counts a frame from a link that the view's Check refused, by
// its reason v.
func (n *linkCounters) refused(v core.RelayVerdict) {
	switch v {
	case core.RelayNoLink:
		n.noLink.Add(1)
	case core.RelayTransit:
		n.transit.Add(1)
	case core.RelaySrcNotImported:
		n.srcNotImported.Add(1)
	case core.RelayDstNotExported:
		n.dstNotExported.Add(1)
	default: // core.RelayPairDenied
		n.pairDenied.Add(1)
	}
}

// budgetLocked is link's inbound budget, made on first use. link.mu.
func (r *Relay) budgetLocked(link string) *budget {
	b := r.link.budgets[link]
	if b == nil {
		now := r.clock.Now()
		b = &budget{pkts: tokens{n: r.linkPackets * linkBurst, burst: r.linkPackets * linkBurst, rate: r.linkPackets, at: now},
			bytes: tokens{n: r.linkBytes * linkBurst, burst: r.linkBytes * linkBurst, rate: r.linkBytes, at: now}}
		r.link.budgets[link] = b
	}
	return b
}

// budget is one link's inbound packet and byte buckets.
type budget struct {
	mu          sync.Mutex
	pkts, bytes tokens
}

// take takes one packet and n bytes at now; false (taking nothing) when
// either bucket has too few.
func (b *budget) take(now time.Time, n int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pkts.fill(now)
	b.bytes.fill(now)
	if b.pkts.n < 1 || b.bytes.n < float64(n) {
		return false
	}
	b.pkts.n--
	b.bytes.n -= float64(n)
	return true
}

// tokens is a token bucket of burst tokens, refilled rate per second.
type tokens struct {
	n, burst, rate float64
	at             time.Time
}

func (t *tokens) fill(now time.Time) {
	t.n = min(t.burst, t.n+now.Sub(t.at).Seconds()*t.rate)
	t.at = now
}

// injFrame is a frame waiting to be injected, with the link identity
// it came over (it is checked against the view again at injection).
type injFrame struct {
	id core.LinkID
	f  core.RelayFrame
}

// injector is the queue in front of the injecting mesh client.
type injector struct {
	kick chan struct{} // capacity 1: frames are queued

	mu    sync.Mutex
	q     []injFrame
	bytes int
	conn  net.Conn // the client end of the current pipe; nil between connections
}

// push queues f for injection, or counts its drop when the queue holds
// injectFrames frames or injectBytes bytes already.
func (j *injector) push(f injFrame, n *linkCounters) {
	j.mu.Lock()
	full := len(j.q) >= injectFrames || j.bytes+len(f.f.Payload) > injectBytes
	if !full {
		j.q = append(j.q, f)
		j.bytes += len(f.f.Payload)
	}
	j.mu.Unlock()
	if full {
		n.injectDropped.Add(1)
		return
	}
	select {
	case j.kick <- struct{}{}:
	default:
	}
}

func (j *injector) take() []injFrame {
	j.mu.Lock()
	defer j.mu.Unlock()
	q := j.q
	j.q, j.bytes = nil, 0
	return q
}

// runInjector keeps the injecting mesh client connected for the relay's
// life, reconnecting after meshRetry, and injects what is queued.
// Failures are logged through a throttle (recovered once a connection
// injects again).
func (r *Relay) runInjector() {
	defer close(r.injDone)
	var fails lf.Failures
	for first := true; ; first = false {
		if !first {
			r.ln.injectReconnect.Add(1)
		}
		err := r.inject(&fails)
		if r.ctx.Err() != nil {
			return
		}
		if n, log := fails.Fail(); log {
			r.logf("derprelay: link injector: %v; reconnecting (failure %d)", err, n)
		}
		retry := r.clock.NewTimer(meshRetry)
		select {
		case <-r.ctx.Done():
			retry.Stop()
			return
		case <-retry.C():
		}
	}
}

// inject connects the injecting client and injects the queue until the
// connection fails (the error returned) or the relay closes (nil). Each
// frame is checked against the view again first (it may have waited
// behind a reconnect or a slow client while its link went or its pair
// was denied): one the view refuses now is counted by reason and left
// out. A batch that fails is counted dropped.
func (r *Relay) inject(fails *lf.Failures) error {
	c, dead, err := r.connectInjector()
	if err != nil {
		return fmt.Errorf("connecting: %w", err)
	}
	defer func() {
		r.inj.mu.Lock()
		conn := r.inj.conn
		r.inj.conn = nil
		r.inj.mu.Unlock()
		conn.Close()
		<-dead
	}()
	for {
		select {
		case err := <-dead:
			return err
		case <-r.ctx.Done():
			return nil
		case <-r.inj.kick:
		}
		batch := r.inj.take()
		for i, it := range batch {
			f := it.f
			v := r.link.view.Load()
			if verdict := v.Check(it.id, f.Src, f.Dst); verdict != core.RelayOK {
				r.ln.refused(verdict)
				continue
			}
			if discoOver(v, it.id, f.Payload) {
				r.ln.disco.Add(1)
				continue
			}
			if err := c.ForwardPacket(tskey.ToNode(f.Src), tskey.ToNode(f.Dst), derp.LoanBytes(f.Payload)); err != nil {
				r.ln.injectDropped.Add(uint64(len(batch) - i))
				return err
			}
			r.ln.in.Add(1)
			r.ln.inBytes.Add(uint64(len(f.Payload)))
		}
		if n := fails.Recover(); n > 0 {
			r.logf("derprelay: link injector: recovered after %d failures", n)
		}
	}
}

// connectInjector connects the injecting mesh client over a new pipe and
// starts its drain loop (the pipe is synchronous: the server's frames,
// ServerInfo first, would block it otherwise), which sends the Recv
// error on dead when the connection fails.
func (r *Relay) connectInjector() (*derp.Client, <-chan error, error) {
	cc, sc, err := newInjectPipe()
	if err != nil {
		return nil, nil, err
	}
	// Checked and set under inj.mu, which Close takes after marking the
	// relay closed: either this sees closed, or Close closes cc.
	r.inj.mu.Lock()
	closed := r.isClosed()
	r.inj.conn = cc
	r.inj.mu.Unlock()
	if closed {
		cc.Close()
		sc.Close()
		return nil, nil, errClosed
	}
	go r.srv.Accept(context.Background(), sc, bufio.NewReadWriter(bufio.NewReader(sc), nil), "link-inject")
	c, err := derp.NewClient(r.injPriv, cc, bufio.NewReadWriter(bufio.NewReader(cc), bufio.NewWriter(cc)), r.logf, derp.MeshKey(r.meshKey))
	if err != nil {
		cc.Close()
		return nil, nil, err
	}
	dead := make(chan error, 1)
	go func() {
		defer close(dead)
		for {
			if _, err := c.Recv(); err != nil {
				dead <- err
				return
			}
		}
	}()
	return c, dead, nil
}

// checkPayloadLimit: the link frame's payload bound is derp's.
var _ = [1]struct{}{}[wire.MaxRelayPayload-derp.MaxPacketSize]
