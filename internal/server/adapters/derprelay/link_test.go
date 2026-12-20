package derprelay

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/derp"
	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
	"github.com/ryanthedev/lochness/internal/server/adapters/derprelay/derptest"
	"github.com/ryanthedev/lochness/internal/server/core"
)

// linkEnv is a relay with local nodes x (exported to bob and paired),
// z (exported, not paired) and w (not exported), and bob's imports y
// (online) and v (offline); bob is id. Every local node is connected.
type linkEnv struct {
	*env
	id                core.LinkID
	x, z, w, y, v     key.NodePrivate
	cx, cz, cw        *derptest.Client
	pub               func(key.NodePrivate) keys.NodePublic
	online            map[keys.NodePublic]bool
	exported, members []keys.NodePublic
	relayOnly         bool
}

func newLinkEnv(t *testing.T, o Options) *linkEnv {
	t.Helper()
	o.Key = key.NewNode()
	e := &linkEnv{env: newEnvOpts(t, o), id: core.LinkID{Name: "bob", PeerKey: keys.MachinePublicFromRaw32([32]byte{7}), Incarnation: 3},
		x: key.NewNode(), z: key.NewNode(), w: key.NewNode(), y: key.NewNode(), v: key.NewNode(),
		pub: func(k key.NodePrivate) keys.NodePublic { return tskey.FromNode(k.Public()) }}
	e.cx, e.cz, e.cw = e.mustDial(t, e.x), e.mustDial(t, e.z), e.mustDial(t, e.w)
	e.online = map[keys.NodePublic]bool{e.pub(e.y): true, e.pub(e.v): false}
	e.exported, e.members = []keys.NodePublic{e.pub(e.x), e.pub(e.z)}, []keys.NodePublic{e.pub(e.x)}
	e.setView()
	return e
}

// setView hands the relay a view of bob as e holds it, under e.id.
func (e *linkEnv) setView() { e.setViewID(e.id) }

func (e *linkEnv) setViewID(id core.LinkID) {
	local := []keys.NodePublic{e.pub(e.x), e.pub(e.z), e.pub(e.w)}
	e.relay.SetRelayView(core.NewRelayView(local, []core.RelayLinkView{{ID: id, Imports: e.online, Exported: e.exported, Members: e.members, RelayOnly: e.relayOnly}}))
}

// frame is a frame from src to dst carrying data.
func (e *linkEnv) frame(src, dst key.NodePrivate, data string) core.RelayFrame {
	return core.RelayFrame{Src: e.pub(src), Dst: e.pub(dst), Payload: []byte(data)}
}

// out is an attached writer that records what it is handed; while held,
// a write waits for release.
type out struct {
	mu      sync.Mutex
	frames  []core.RelayFrame
	writes  chan struct{} // a value per write
	hold    chan struct{} // nil = writes pass
	fail    error
	goneN   atomic.Int32
	attachd func()
}

func newOut() *out { return &out{writes: make(chan struct{}, 1024)} }

func (o *out) write(b []core.RelayFrame) error {
	o.mu.Lock()
	hold, fail := o.hold, o.fail
	o.mu.Unlock()
	if hold != nil {
		<-hold
	}
	o.mu.Lock()
	o.frames = append(o.frames, b...)
	o.mu.Unlock()
	o.writes <- struct{}{}
	return fail
}

func (o *out) gone() { o.goneN.Add(1) }

func (o *out) got() []core.RelayFrame {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]core.RelayFrame(nil), o.frames...)
}

func (e *linkEnv) attachOut(t *testing.T, o *out) {
	t.Helper()
	detach := e.relay.AttachLinkOut(e.id, o.write, o.gone)
	o.attachd = detach
	t.Cleanup(detach)
}

// recvGone reads c's frames until a peer-gone notice for k, for at most
// d.
func recvGone(t *testing.T, c *derptest.Client, k key.NodePublic, d time.Duration) {
	t.Helper()
	got := make(chan error, 1)
	go func() {
		for {
			m, err := c.Recv()
			if err != nil {
				got <- err
				return
			}
			if g, ok := m.(derp.PeerGoneMessage); ok && g.Peer == k {
				got <- nil
				return
			}
		}
	}()
	select {
	case err := <-got:
		if err != nil {
			t.Fatalf("waiting for peer gone: %v", err)
		}
	case <-time.After(d):
		t.Fatalf("no peer-gone notice for %s within %v", k.ShortString(), d)
	}
}

// A frame from one of bob's imports to a paired local node reaches its
// client, from the import's key; nothing else does, and each drop is
// counted by its reason.
func TestP7_4_FromLinkAdmission(t *testing.T) {
	e := newLinkEnv(t, Options{})
	deliver, detach := e.relay.AttachLinkIn(e.id, func() { t.Error("gone called") })
	defer detach()
	if err := deliver(e.frame(e.y, e.x, "hello x")); err != nil {
		t.Fatal(err)
	}
	if src, data, err := e.cx.RecvPacket(); err != nil || src != e.y.Public() || string(data) != "hello x" {
		t.Fatalf("x received %v %q %v", src, data, err)
	}
	if err := deliver(e.frame(e.v, e.x, "from offline v")); err != nil { // offline: still bob's
		t.Fatal(err)
	}
	if src, _, err := e.cx.RecvPacket(); err != nil || src != e.v.Public() {
		t.Fatalf("x received %v %v", src, err)
	}
	stranger := key.NewNode()
	for _, f := range []core.RelayFrame{
		e.frame(stranger, e.x, "src not imported"),
		e.frame(e.y, e.w, "dst not exported"), e.frame(e.y, stranger, "dst unknown"),
		e.frame(e.y, e.z, "pair denied"),
		e.frame(e.y, e.v, "A to A: both bob's"), e.frame(e.x, e.z, "both ours"), e.frame(e.x, e.y, "ours to bob's"),
	} {
		if err := deliver(f); err != nil {
			t.Fatalf("%s: %v", f.Payload, err)
		}
	}
	// A frame to z sent afterwards through the relay itself proves the
	// refused ones never arrived (one connection delivers in order).
	if err := e.cx.Send(e.z.Public(), []byte("marker")); err != nil {
		t.Fatal(err)
	}
	if _, data, err := e.cz.RecvPacket(); err != nil || string(data) != "marker" {
		t.Fatalf("z received %q %v before the marker", data, err)
	}
	want := LinkStats{In: 2, InBytes: uint64(len("hello x") + len("from offline v")), SrcNotImported: 1, DstNotExported: 2, PairDenied: 1, Transit: 3}
	waitUntil(t, "the counters", func() bool { return e.relay.LinkStats() == want })
}

// The packet and byte budgets: past a burst of two seconds' worth, a
// link's frames are dropped and counted until the buckets refill.
func TestP7_4_FromLinkOverBudget(t *testing.T) {
	c := useMeshClock(t)
	e := newLinkEnv(t, Options{LinkPackets: 2, LinkBytes: 100})
	deliver, detach := e.relay.AttachLinkIn(e.id, func() {})
	defer detach()
	for i := range 6 {
		if err := deliver(e.frame(e.y, e.x, "0123456789")); err != nil {
			t.Fatal(err)
		}
		if i < 4 {
			if _, _, err := e.cx.RecvPacket(); err != nil {
				t.Fatal(err)
			}
		}
	}
	waitUntil(t, "4 frames of a 2/s budget in, 2 over", func() bool { s := e.relay.LinkStats(); return s.In == 4 && s.OverBudget == 2 })
	c.Advance(time.Second) // two more packets; 200 bytes
	deliver(e.frame(e.y, e.x, string(make([]byte, 150))))
	deliver(e.frame(e.y, e.x, string(make([]byte, 60)))) // the bytes ran out first
	deliver(e.frame(e.y, e.x, "x"))
	waitUntil(t, "after a second, 2 in and 1 over", func() bool { s := e.relay.LinkStats(); return s.In == 6 && s.OverBudget == 3 })
	// A view without bob drops its budget (and a link only drops frames
	// while the view has never held it under this identity: no gone).
	e.relay.SetRelayView(core.NewRelayView(nil, nil))
	if len(e.relay.link.budgets) != 0 {
		t.Fatal("bob's budget outlived bob")
	}
}

// Forwarders: what a local node sends to an online, seen import goes to
// the attached writer in order (no forwarder before the attach, nor for
// an offline import), and a local client with the same key wins.
func TestP7_4_ForwardToLink(t *testing.T) {
	e := newLinkEnv(t, Options{})
	if len(e.relay.link.fwds) != 0 {
		t.Fatal("a forwarder with no writer attached")
	}
	o := newOut()
	e.attachOut(t, o)
	for _, s := range []string{"one", "two", "three"} {
		if err := e.cx.Send(e.y.Public(), []byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.cx.Send(e.v.Public(), []byte("to offline v")); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "three frames out", func() bool { return len(o.got()) == 3 })
	for i, f := range o.got() {
		if f.Src != e.pub(e.x) || f.Dst != e.pub(e.y) || string(f.Payload) != []string{"one", "two", "three"}[i] {
			t.Fatalf("frame %d: %+v", i, f)
		}
	}
	if s := e.relay.LinkStats(); s.Out != 3 || s.OutBytes != 11 {
		t.Fatalf("stats %+v", s)
	}
	// The sender is checked as the peer would: w (not exported) and z
	// (exported, not paired) send nothing over the link, and a view that
	// stopped forwarding y over this link drops what was in flight.
	if err := e.cw.Send(e.y.Public(), []byte("from w")); err != nil {
		t.Fatal(err)
	}
	if err := e.cz.Send(e.y.Public(), []byte("from z")); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the sender drops", func() bool { s := e.relay.LinkStats(); return s.OutSrcNotExported == 1 && s.OutPairDenied == 1 })
	f := e.relay.link.fwds[e.y.Public()]
	f.ForwardPacket(e.x.Public(), key.NewNode().Public(), derp.LoanBytes([]byte("to no import of bob")))
	if s := e.relay.LinkStats(); s.OutNoLink != 1 || len(o.got()) != 3 {
		t.Fatalf("stats %+v, frames %v", s, o.got())
	}
	// y connects here too (a key collision import validation refuses):
	// it gets the packet, the link does not.
	e.allow(e.y, true)
	cy := e.mustDial(t, e.y)
	if err := e.cx.Send(e.y.Public(), []byte("local wins")); err != nil {
		t.Fatal(err)
	}
	if _, data, err := cy.RecvPacket(); err != nil || string(data) != "local wins" {
		t.Fatalf("local y received %q %v", data, err)
	}
	if len(o.got()) != 3 {
		t.Fatalf("the forwarder got a frame a local client holds the key of: %v", o.got())
	}
	// A failed write counts its batch dropped.
	cy.Close()
	waitUntil(t, "y gone from the relay", func() bool { return !e.relay.srv.IsClientConnectedForTest(e.y.Public()) })
	o.mu.Lock()
	o.fail = errors.New("write fault")
	o.mu.Unlock()
	if err := e.cx.Send(e.y.Public(), []byte("lost")); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the failed write counted", func() bool { return e.relay.LinkStats().OutWriteFailed == 1 })
}

// The forwarder runs on the sender's read loop: with the link's writer
// stuck, frames past the queue's bound are dropped and counted, and the
// sender's other traffic keeps flowing.
func TestP7_4_QueueFullNeverStalls(t *testing.T) {
	saved, savedB := linkOutFrames, linkOutBytes
	linkOutFrames, linkOutBytes = 4, 1<<20
	t.Cleanup(func() { linkOutFrames, linkOutBytes = saved, savedB })
	e := newLinkEnv(t, Options{})
	o := newOut()
	hold := make(chan struct{})
	o.hold = hold
	e.attachOut(t, o)
	for range 200 {
		if err := e.cx.Send(e.y.Public(), make([]byte, 1000)); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	if err := e.cx.Send(e.z.Public(), []byte("still flowing")); err != nil {
		t.Fatal(err)
	}
	if _, data, err := e.cz.RecvPacket(); err != nil || string(data) != "still flowing" {
		t.Fatalf("z received %q %v", data, err)
	}
	// At most the queue plus the batch held in the writer are kept.
	if took, s := time.Since(start), e.relay.LinkStats(); took > time.Second || s.OutQueueFull < 200-4-4 {
		t.Fatalf("the sender waited %v; %d dropped", took, s.OutQueueFull)
	}
	o.mu.Lock()
	o.hold = nil
	o.mu.Unlock()
	close(hold)
	waitUntil(t, "the queue drained", func() bool { s := e.relay.LinkStats(); return s.Out+s.OutQueueFull == 200 })
	// The byte bound: a frame over it is dropped too.
	linkOutBytes = 10
	before := e.relay.LinkStats().OutQueueFull
	if err := e.cx.Send(e.y.Public(), make([]byte, 11)); err != nil {
		t.Fatal(err)
	}
	if err := e.cx.Send(e.z.Public(), []byte("marker")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.cz.RecvPacket(); err != nil {
		t.Fatal(err)
	}
	if got := e.relay.LinkStats().OutQueueFull; got != before+1 {
		t.Fatalf("an 11-byte frame against a 10-byte bound: %d drops, want %d", got, before+1)
	}
}

// A sender learns that a foreign node is gone: once the view shows it
// offline, or its link's relay connection detaches, the forwarder goes,
// and a local client that heard from the node gets a peer-gone notice.
func TestP7_4_PeerGoneReachesSender(t *testing.T) {
	for _, how := range []string{"offline", "detached"} {
		t.Run(how, func(t *testing.T) {
			e := newLinkEnv(t, Options{})
			o := newOut()
			e.attachOut(t, o)
			deliver, detach := e.relay.AttachLinkIn(e.id, func() {})
			defer detach()
			if err := deliver(e.frame(e.y, e.x, "hi from y")); err != nil {
				t.Fatal(err)
			}
			if _, _, err := e.cx.RecvPacket(); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			if how == "offline" {
				e.online[e.pub(e.y)] = false
				e.setView()
			} else {
				o.attachd()
			}
			recvGone(t, e.cx, e.y.Public(), 2*time.Second)
			t.Logf("peer gone after %v", time.Since(start))
		})
	}
}

// A connection belongs to the link identity it was authorized for: a
// view holding the name under another peer key or incarnation (the link
// removed and added again), or no longer holding a link it held, ends
// it at once (gone), its frames are dropped as no-link (ErrRelayNoLink)
// and nothing is forwarded to it; a view that has not held the link yet
// only drops frames.
func TestP7_4_StaleLinkConnection(t *testing.T) {
	for _, change := range []string{"peer key", "incarnation", "removed"} {
		t.Run(change, func(t *testing.T) {
			e := newLinkEnv(t, Options{})
			var inGone atomic.Int32
			deliver, detach := e.relay.AttachLinkIn(e.id, func() { inGone.Add(1) })
			defer detach()
			o := newOut()
			e.attachOut(t, o)
			if err := deliver(e.frame(e.y, e.x, "ok")); err != nil {
				t.Fatal(err)
			}
			waitUntil(t, "the first frame injected", func() bool { return e.relay.LinkStats().In == 1 })
			next := e.id
			switch change {
			case "peer key":
				next.PeerKey = keys.MachinePublicFromRaw32([32]byte{8})
				e.setViewID(next)
			case "incarnation":
				next.Incarnation++
				e.setViewID(next)
			default:
				e.relay.SetRelayView(core.NewRelayView(nil, nil))
			}
			if inGone.Load() != 1 || o.goneN.Load() != 1 {
				t.Fatalf("gone: in %d, out %d", inGone.Load(), o.goneN.Load())
			}
			if err := deliver(e.frame(e.y, e.x, "late")); !errors.Is(err, core.ErrRelayNoLink) {
				t.Fatalf("a frame on the old connection: %v", err)
			}
			if s := e.relay.LinkStats(); s.NoLink != 1 || s.In != 1 {
				t.Fatalf("stats %+v", s)
			}
			if err := e.cx.Send(e.y.Public(), []byte("to the new bob")); err != nil {
				t.Fatal(err)
			}
			e.setViewID(next) // gone is called once
			if inGone.Load() != 1 || o.goneN.Load() != 1 || len(o.got()) != 0 {
				t.Fatalf("gone again, or forwarded to a stale link: %d %d %v", inGone.Load(), o.goneN.Load(), o.got())
			}
		})
	}
	// A connection the view has not held yet (a new link, the view
	// lagging): frames dropped, the connection kept; once held, frames
	// pass.
	e := newLinkEnv(t, Options{})
	newer := e.id
	newer.Incarnation = 9
	deliver, detach := e.relay.AttachLinkIn(newer, func() { t.Error("gone for a link the view never held") })
	defer detach()
	if err := deliver(e.frame(e.y, e.x, "early")); err != nil {
		t.Fatal(err)
	}
	e.setViewID(newer)
	if err := deliver(e.frame(e.y, e.x, "held")); err != nil {
		t.Fatal(err)
	}
	if _, data, err := e.cx.RecvPacket(); err != nil || string(data) != "held" {
		t.Fatalf("x received %q %v", data, err)
	}
	// A connection whose link no view ever holds (removed before the
	// views caught up) ends after unseenViews of them.
	var ended atomic.Int32
	carol := core.LinkID{Name: "carol"}
	_, detachC := e.relay.AttachLinkIn(carol, func() { ended.Add(1) })
	defer detachC()
	for i := range unseenViews {
		if ended.Load() != 0 {
			t.Fatalf("ended after %d views", i)
		}
		e.setViewID(newer)
	}
	if ended.Load() != 1 {
		t.Fatal("a connection no view held outlived unseenViews views")
	}
	// A second attach of bob's sender replaces the first; the first's
	// detach then leaves the second alone.
	o1, o2 := newOut(), newOut()
	d1 := e.relay.AttachLinkOut(newer, o1.write, o1.gone)
	d2 := e.relay.AttachLinkOut(newer, o2.write, o2.gone)
	defer d2()
	d1()
	if err := e.cx.Send(e.y.Public(), []byte("to o2")); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "o2's frame", func() bool { return len(o2.got()) == 1 })
}

// injectPipes replaces newInjectPipe for one test, as usePipes does
// newPipe.
func injectPipes(t *testing.T, next func(n int) (closed bool, err error)) *pipes {
	p := &pipes{next: next}
	saved := newInjectPipe
	newInjectPipe = func() (net.Conn, net.Conn, error) {
		p.mu.Lock()
		p.n++
		n := p.n
		p.mu.Unlock()
		closed, err := p.next(n)
		if err != nil {
			return nil, nil, err
		}
		c, s := net.Pipe()
		if closed {
			c.Close()
		}
		fc := &faultConn{Conn: c}
		p.mu.Lock()
		p.clients = append(p.clients, fc)
		p.mu.Unlock()
		return fc, s, nil
	}
	t.Cleanup(func() { newInjectPipe = saved })
	return p
}

// deliverUntil delivers frames from y to x until cond holds.
func (e *linkEnv) deliverUntil(t *testing.T, what string, deliver func(core.RelayFrame) error, cond func() bool) {
	t.Helper()
	waitUntil(t, what, func() bool {
		if err := deliver(e.frame(e.y, e.x, "again")); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond)
		return cond()
	})
}

// The injector reconnects after every failure (a pipe that cannot be
// made, a handshake on a dead pipe, a connection lost, a write failing),
// logging through a throttle, counting the frames it lost, and recovers.
func TestP7_4_InjectorReconnects(t *testing.T) {
	p := injectPipes(t, func(n int) (bool, error) {
		switch n {
		case 1:
			return false, errors.New("no pipe")
		case 2:
			return true, nil // NewClient fails
		}
		return false, nil
	})
	e := newLinkEnv(t, Options{})
	deliver, detach := e.relay.AttachLinkIn(e.id, func() {})
	defer detach()
	e.deliverUntil(t, "a frame in", deliver, func() bool { return e.relay.LinkStats().In > 0 })
	if !e.logged("derprelay: link injector: connecting: no pipe; reconnecting (failure 1)") || !e.logged("(failure 2)") ||
		!e.logged("derprelay: link injector: recovered after 2 failures") || e.relay.LinkStats().InjectReconnect != 2 {
		t.Fatalf("logs %s, stats %+v", e.logs.String(), e.relay.LinkStats())
	}
	// The connection lost: the injector reconnects, here to a pipe made
	// only once 100 frames are queued, whose writes fail after the
	// handshake's: the batch meets the failed write's error inside it
	// (the client's forward buffer holds 16 KiB) and counts the rest lost.
	gate := make(chan struct{})
	var writes atomic.Int32
	writes.Store(handshakeWrites)
	saved := newInjectPipe
	newInjectPipe = func() (net.Conn, net.Conn, error) {
		<-gate
		c, s := net.Pipe()
		return &budgetConn{Conn: c, left: &writes}, s, nil
	}
	defer func() { newInjectPipe = saved }()
	p.last().Close()
	waitUntil(t, "the injector down", func() bool { e.relay.inj.mu.Lock(); defer e.relay.inj.mu.Unlock(); return e.relay.inj.conn == nil })
	for range 100 {
		if err := deliver(e.frame(e.y, e.x, string(make([]byte, 1000)))); err != nil {
			t.Fatal(err)
		}
	}
	close(gate)
	waitUntil(t, "frames lost", func() bool { return e.relay.LinkStats().InjectDropped > 0 })
}

// handshakeWrites is how many writes derp.NewClient makes.
const handshakeWrites = 1

// budgetConn fails every write once left reaches 0.
type budgetConn struct {
	net.Conn
	left *atomic.Int32
}

func (c *budgetConn) Write(p []byte) (int, error) {
	if c.left.Add(-1) < 0 {
		return 0, errors.New("write fault")
	}
	return c.Conn.Write(p)
}

// A full injector queue drops and counts; an injector waiting to
// reconnect stops with the relay, and one connecting after Close is
// refused.
func TestP7_4_InjectorQueueAndClose(t *testing.T) {
	saved := injectFrames
	injectFrames = 0
	t.Cleanup(func() { injectFrames = saved })
	e := newLinkEnv(t, Options{})
	deliver, detach := e.relay.AttachLinkIn(e.id, func() {})
	defer detach()
	if err := deliver(e.frame(e.y, e.x, "dropped")); err != nil || e.relay.LinkStats().InjectDropped != 1 {
		t.Fatalf("%v %+v", err, e.relay.LinkStats())
	}
	if (&linkFwd{out: &linkOut{linkConn: linkConn{id: e.id}}}).String() != "link bob" {
		t.Fatal("forwarder name")
	}

	injectPipes(t, func(int) (bool, error) { return false, errors.New("no pipe") })
	e2 := newLinkEnv(t, Options{})
	waitUntil(t, "a failure", func() bool { return e2.logged("link injector: connecting: no pipe") })
	e2.relay.Close() // during the retry wait
	if _, _, err := e2.relay.connectInjector(); err == nil {
		t.Fatal("no pipe, no error")
	}
	newInjectPipe = func() (net.Conn, net.Conn, error) { c, s := net.Pipe(); return c, s, nil }
	if _, _, err := e2.relay.connectInjector(); !errors.Is(err, errClosed) {
		t.Fatalf("after Close: %v", err)
	}
}

// Close ends every attached link connection.
func TestP7_4_CloseEndsLinks(t *testing.T) {
	e := newLinkEnv(t, Options{})
	var ended atomic.Int32
	_, detach := e.relay.AttachLinkIn(e.id, func() { ended.Add(1) })
	defer detach()
	d := e.relay.AttachLinkOut(e.id, newOut().write, func() { ended.Add(1) })
	defer d()
	// A receiving connection a view ended already (it stays attached
	// until its reader detaches) is not ended again (final review nit:
	// gone is called once).
	var once atomic.Int32
	other := e.id
	other.Name = "carol"
	_, detach2 := e.relay.AttachLinkIn(other, func() { once.Add(1) })
	defer detach2()
	for range unseenViews {
		e.setView()
	}
	if once.Load() != 1 {
		t.Fatalf("the view ended carol's connection %d times", once.Load())
	}
	e.relay.Close()
	if ended.Load() != 2 || once.Load() != 1 {
		t.Fatalf("%d connections ended, want 2; carol's ended %d times, want 1", ended.Load(), once.Load())
	}
}

// Plan 7 Phase 4 review 2: a connection attached for bob's new identity
// (re-added: a new incarnation) while the view still holds the old one
// is not ended by a view computed before the store changed: never seen,
// it waits up to unseenViews views as for a link the view lags on, and
// passes frames once a view holds it. One that no view holds by then is
// ended.
func TestP7_4_NewIdentityNotEndedByLaggingView(t *testing.T) {
	e := newLinkEnv(t, Options{})
	newer := e.id
	newer.Incarnation++
	var gone atomic.Int32
	deliver, detach := e.relay.AttachLinkIn(newer, func() { gone.Add(1) })
	defer detach()
	o := newOut()
	dOut := e.relay.AttachLinkOut(newer, o.write, o.gone)
	defer dOut()
	e.setView() // computed before the store held the new incarnation
	if gone.Load() != 0 || o.goneN.Load() != 0 {
		t.Fatalf("a lagging view ended the new connections: in %d, out %d", gone.Load(), o.goneN.Load())
	}
	if err := deliver(e.frame(e.y, e.x, "early")); err != nil {
		t.Fatalf("a frame before the view caught up: %v", err)
	}
	e.setViewID(newer)
	if err := deliver(e.frame(e.y, e.x, "held")); err != nil {
		t.Fatal(err)
	}
	if _, data, err := e.cx.RecvPacket(); err != nil || string(data) != "held" {
		t.Fatalf("x received %q %v", data, err)
	}
	// Never held: ended after unseenViews views of the old identity.
	other := e.id
	other.Incarnation += 7
	var ended atomic.Int32
	_, d := e.relay.AttachLinkIn(other, func() { ended.Add(1) })
	defer d()
	for i := range unseenViews {
		if ended.Load() != 0 {
			t.Fatalf("ended after %d views", i)
		}
		e.setViewID(newer)
	}
	if ended.Load() != 1 || gone.Load() != 0 {
		t.Fatalf("ended %d, newer gone %d", ended.Load(), gone.Load())
	}
}

// Plan 7 Phase 4 review 3: frames admitted, then waiting in the
// injector's queue (here while it reconnects), are checked again at
// injection: once the view no longer holds their link, or no longer
// pairs the destination with it, they are dropped and counted by reason,
// never injected.
func TestP7_4_InjectRechecks(t *testing.T) {
	for _, change := range []string{"link removed", "pair denied"} {
		t.Run(change, func(t *testing.T) {
			p := injectPipes(t, func(int) (bool, error) { return false, nil })
			e := newLinkEnv(t, Options{})
			deliver, detach := e.relay.AttachLinkIn(e.id, func() {})
			defer detach()
			if err := deliver(e.frame(e.y, e.x, "first")); err != nil {
				t.Fatal(err)
			}
			if _, _, err := e.cx.RecvPacket(); err != nil {
				t.Fatal(err)
			}
			gate := make(chan struct{})
			saved := newInjectPipe
			newInjectPipe = func() (net.Conn, net.Conn, error) { <-gate; c, s := net.Pipe(); return c, s, nil }
			defer func() { newInjectPipe = saved }()
			p.last().Close()
			waitUntil(t, "the injector down", func() bool { e.relay.inj.mu.Lock(); defer e.relay.inj.mu.Unlock(); return e.relay.inj.conn == nil })
			for range 3 {
				if err := deliver(e.frame(e.y, e.x, "queued")); err != nil {
					t.Fatal(err)
				}
			}
			want := LinkStats{In: 1, InBytes: uint64(len("first"))}
			if change == "link removed" {
				e.relay.SetRelayView(core.NewRelayView(nil, nil))
				want.NoLink = 3
			} else {
				e.members = nil
				e.setView()
				want.PairDenied = 3
			}
			close(gate)
			waitUntil(t, "the queue checked again", func() bool {
				s := e.relay.LinkStats()
				s.InjectReconnect = 0
				return s == want
			})
			// The injector is up again: a frame the view admits gets in.
			if change == "pair denied" {
				e.members = e.exported
				e.setView()
				if err := deliver(e.frame(e.y, e.x, "after")); err != nil {
					t.Fatal(err)
				}
				if _, data, err := e.cx.RecvPacket(); err != nil || string(data) != "after" {
					t.Fatalf("x received %q %v", data, err)
				}
			}
		})
	}
}

// Plan 7 Phase 4 review nits: a second attach of a link's sender
// replaces the first without telling the local clients the imports are
// gone (the new forwarder is added before the old one goes), carries
// their packets, and ends the replaced connection.
func TestP7_4_ReplaceSender(t *testing.T) {
	e := newLinkEnv(t, Options{})
	deliver, detach := e.relay.AttachLinkIn(e.id, func() {})
	defer detach()
	o1, o2 := newOut(), newOut()
	d1 := e.relay.AttachLinkOut(e.id, o1.write, o1.gone)
	defer d1()
	if err := deliver(e.frame(e.y, e.x, "x hears from y")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.cx.RecvPacket(); err != nil {
		t.Fatal(err)
	}
	d2 := e.relay.AttachLinkOut(e.id, o2.write, o2.gone)
	defer d2()
	if o1.goneN.Load() != 1 || o2.goneN.Load() != 0 {
		t.Fatalf("gone: replaced %d, new %d", o1.goneN.Load(), o2.goneN.Load())
	}
	if err := deliver(e.frame(e.y, e.x, "after")); err != nil {
		t.Fatal(err)
	}
	got := make(chan error, 1)
	go func() {
		for {
			m, err := e.cx.Recv()
			if err != nil {
				got <- err
				return
			}
			if g, ok := m.(derp.PeerGoneMessage); ok && g.Peer == e.y.Public() {
				got <- errors.New("x was told y is gone when its link's sender was replaced")
				return
			}
			if p, ok := m.(derp.ReceivedPacket); ok && string(p.Data) == "after" {
				got <- nil
				return
			}
		}
	}()
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("x did not receive the packet sent after the replacement")
	}
	if err := e.cx.Send(e.y.Public(), []byte("to o2")); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "o2's frame", func() bool { return len(o2.got()) == 1 })
	if len(o1.got()) != 0 {
		t.Fatalf("the replaced sender got %v", o1.got())
	}
}

// Plan 7 Phase 4 review nit: admitting a frame takes no relay-wide lock
// (the link's budget is cached on the connection; ended is atomic), so
// a view sync holding link.mu does not stall a link's reader; the cached
// budget follows the views, one per link.
func TestP7_4_FromLinkTakesNoRelayLock(t *testing.T) {
	e := newLinkEnv(t, Options{})
	deliver, detach := e.relay.AttachLinkIn(e.id, func() {})
	defer detach()
	other := core.LinkID{Name: "carol"}
	deliverC, detachC := e.relay.AttachLinkIn(other, func() {})
	defer detachC()
	e.relay.link.mu.Lock()
	done := make(chan error, 2)
	go func() { done <- deliver(e.frame(e.y, e.x, "admitted")) }()
	go func() { done <- deliverC(e.frame(e.y, e.x, "no link")) }()
	for range 2 {
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(2 * time.Second):
			e.relay.link.mu.Unlock()
			t.Fatal("a frame from a link waited for link.mu")
		}
	}
	e.relay.link.mu.Unlock()
	if _, data, err := e.cx.RecvPacket(); err != nil || string(data) != "admitted" {
		t.Fatalf("x received %q %v", data, err)
	}
	// carol's connection waits for its link while the views drop the
	// budget its attach made; once a view holds carol, the connection
	// spends the budget the relay keeps for carol, as a second one does.
	e.setView()
	e.relay.link.mu.Lock()
	carol := e.relay.link.budgets["carol"]
	e.relay.link.mu.Unlock()
	if carol != nil {
		t.Fatal("a budget for a link the view does not hold")
	}
	_, detachC2 := e.relay.AttachLinkIn(other, func() {})
	defer detachC2()
	e.relay.SetRelayView(core.NewRelayView(nil, []core.RelayLinkView{{ID: e.id}, {ID: other}}))
	e.relay.link.mu.Lock()
	defer e.relay.link.mu.Unlock()
	for c := range e.relay.link.ins {
		if b := c.bud.Load(); b != e.relay.link.budgets[c.id.Name] || b == nil {
			t.Fatalf("connection of %s spends %p, the relay keeps %p", c.id.Name, b, e.relay.link.budgets[c.id.Name])
		}
	}
}

// Plan 7 final review 1: on a relay-only link the relay carries no
// disco, either way. A frame from the peer that starts with the disco
// magic is dropped and counted (Disco), as is one a local node sends
// over the link (OutDisco); anything else (WireGuard) passes. A disco
// frame admitted while the link was not relay-only is dropped at
// injection once it is. Without relay-only, disco passes both ways.
func TestP7_5_RelayOnlyDropsDisco(t *testing.T) {
	p := injectPipes(t, func(int) (bool, error) { return false, nil })
	e := newLinkEnv(t, Options{})
	deliver, detach := e.relay.AttachLinkIn(e.id, func() {})
	defer detach()
	o := newOut()
	e.attachOut(t, o)
	disco := discoMagic + "sealed CallMeMaybe"
	recv := func(want string) {
		t.Helper()
		if _, data, err := e.cx.RecvPacket(); err != nil || string(data) != want {
			t.Fatalf("x received %q %v, want %q", data, err, want)
		}
	}
	// Not relay-only: disco crosses both ways.
	check(t, deliver(e.frame(e.y, e.x, disco)))
	recv(disco)
	check(t, e.cx.Send(e.y.Public(), []byte(disco)))
	waitUntil(t, "disco out", func() bool { return len(o.got()) == 1 })

	e.relayOnly = true
	e.setView()
	for _, f := range []string{disco, discoMagic, "wireguard"} {
		check(t, deliver(e.frame(e.y, e.x, f)))
		check(t, e.cx.Send(e.y.Public(), []byte(f)))
	}
	recv("wireguard") // the only frame in: the disco ones never reached x
	waitUntil(t, "wireguard out", func() bool { return len(o.got()) == 2 })
	if got := o.got(); string(got[1].Payload) != "wireguard" {
		t.Fatalf("written %q", got[1].Payload)
	}
	if s := e.relay.LinkStats(); s.Disco != 2 || s.OutDisco != 2 {
		t.Fatalf("stats %+v, want 2 disco dropped each way", s)
	}

	// Queued while not relay-only, injected after it was turned on.
	e.relayOnly = false
	e.setView()
	gate := make(chan struct{})
	saved := newInjectPipe
	newInjectPipe = func() (net.Conn, net.Conn, error) { <-gate; c, s := net.Pipe(); return c, s, nil }
	defer func() { newInjectPipe = saved }()
	p.last().Close()
	waitUntil(t, "the injector down", func() bool { e.relay.inj.mu.Lock(); defer e.relay.inj.mu.Unlock(); return e.relay.inj.conn == nil })
	check(t, deliver(e.frame(e.y, e.x, disco)))
	check(t, deliver(e.frame(e.y, e.x, "after")))
	e.relayOnly = true
	e.setView()
	close(gate)
	recv("after")
	if s := e.relay.LinkStats(); s.Disco != 3 {
		t.Fatalf("stats %+v, want the queued disco dropped at injection", s)
	}
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
