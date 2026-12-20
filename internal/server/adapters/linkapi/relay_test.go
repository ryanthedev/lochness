package linkapi

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/types/key"

	kclock "github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/clock"
	"github.com/ryanthedev/lochness/internal/platform/noise"
	"github.com/ryanthedev/lochness/internal/platform/poll"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

// fakeRelay is a core.LinkRelay that records attaches and delivered
// frames; deliver returns deliverErr.
type fakeRelay struct {
	mu         sync.Mutex
	outs       map[core.LinkID]func([]core.RelayFrame) error
	outGone    map[core.LinkID]func()
	inGone     map[core.LinkID]func()
	frames     []core.RelayFrame
	deliverErr error
}

func newFakeRelay() *fakeRelay {
	return &fakeRelay{outs: map[core.LinkID]func([]core.RelayFrame) error{}, outGone: map[core.LinkID]func(){}, inGone: map[core.LinkID]func(){}}
}

func (r *fakeRelay) SetRelayView(*core.RelayView) {}

func (r *fakeRelay) AttachLinkOut(id core.LinkID, write func([]core.RelayFrame) error, gone func()) func() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.outs[id], r.outGone[id] = write, gone
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		delete(r.outs, id)
	}
}

func (r *fakeRelay) AttachLinkIn(id core.LinkID, gone func()) (func(core.RelayFrame) error, func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.inGone[id] = gone
	return func(f core.RelayFrame) error {
			r.mu.Lock()
			defer r.mu.Unlock()
			f.Payload = append([]byte(nil), f.Payload...)
			r.frames = append(r.frames, f)
			return r.deliverErr
		}, func() {
			r.mu.Lock()
			defer r.mu.Unlock()
			delete(r.inGone, id)
		}
}

func (r *fakeRelay) out(id core.LinkID) func([]core.RelayFrame) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.outs[id]
}

func (r *fakeRelay) gotIn(id core.LinkID) func() {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.inGone[id]
}

func (r *fakeRelay) got() []core.RelayFrame {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]core.RelayFrame(nil), r.frames...)
}

func withRelay(r core.LinkRelay) func(*Options) { return func(o *Options) { o.Relay = r } }

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	poll.Until(t, 5*time.Second, what, cond, nil)
}

var (
	nk1, nk2 = keys.NodePublicFromRaw32([32]byte{1}), keys.NodePublicFromRaw32([32]byte{2})
)

// a's relay connection to b: what a's relay writes reaches b's relay,
// attached under b's link to a; b's relay ending it (gone) ends a's
// connection, as does a frame b's relay refuses as no longer linked.
func TestP7_4_RelayConnection(t *testing.T) {
	fa, fb := newFakeRelay(), newFakeRelay()
	a, b := newSide(t, 1, withRelay(fa)), newSide(t, 2, withRelay(fb))
	la, lb := a.linkTo(t, "b", b), b.linkTo(t, "a", a)
	for round := range 2 {
		done := make(chan error, 1)
		go func() { done <- a.link.relayOnce(t.Context(), la) }()
		waitFor(t, "both ends attached", func() bool { return fa.out(la.ID()) != nil && fb.gotIn(lb.ID()) != nil })
		frames := []core.RelayFrame{{Src: nk1, Dst: nk2, Payload: []byte("one")}, {Src: nk2, Dst: nk1, Payload: []byte("two")},
			{Src: nk1, Dst: nk2, Payload: make([]byte, wire.MaxRelayPayload+1)}} // never carried by DERP: skipped
		if err := fa.out(la.ID())(frames); err != nil {
			t.Fatal(err)
		}
		if round == 0 {
			waitFor(t, "two frames delivered", func() bool { return len(fb.got()) == 2 })
			if g := fb.got(); g[0].Src != nk1 || g[0].Dst != nk2 || string(g[0].Payload) != "one" || string(g[1].Payload) != "two" {
				t.Fatalf("delivered %+v", g)
			}
			fb.gotIn(lb.ID())() // b's relay ends it
		} else {
			waitFor(t, "the refusal logged", func() bool { return b.logs.Has("link a: relay from ") && b.logs.Has("no such link") })
		}
		if err := <-done; err == nil {
			t.Fatal("a's relay connection ended without an error")
		}
		fb.mu.Lock()
		fb.deliverErr = core.ErrRelayNoLink
		fb.mu.Unlock()
	}
	if n := a.link.Counters(); n["relay_dials"] != 2 || n["relay_dial_failed"] != 0 {
		t.Fatalf("a's counters %v", n)
	}
	if n := b.link.Counters(); n["relay_served"] != 2 {
		t.Fatalf("b's counters %v", n)
	}
}

// What the responder refuses: a relay request listing no relay version,
// a malformed body, one for a link b does not hold (or another
// incarnation), and any relay request when b forwards nothing.
func TestP7_4_RelayRefusals(t *testing.T) {
	a := newSide(t, 1)
	fb := newFakeRelay()
	b := newSide(t, 2, withRelay(fb))
	b.linkTo(t, "a", a)
	for _, c := range []struct {
		body any
		want string
	}{
		{wire.LinkFeedRequest{Versions: []int{wire.LinkVersion}}, "relay request: relay versions [2], this server speaks 1"},
		{map[string]string{"incarnation": "x"}, "relay request: wire: malformed"},
		{wire.LinkFeedRequest{Incarnation: 9, Versions: []int{wire.LinkRelayVersion}}, "relay refused: unlinked"},
	} {
		pipeRequest(t, b, a.key, &deadlineConn{}, wire.RouteLinkRelay, c.body, false)
		if !b.logs.Has(c.want) {
			t.Errorf("want %q in %v", c.want, b.logs.Lines())
		}
	}
	if n := b.link.Counters(); n["relay_refused"] != 1 || n["bad_request"] != 2 {
		t.Fatalf("counters %v", n)
	}
	// A dialer b does not link: closed before its request (Phase 1).
	// A server without a relay refuses the route like any unknown one.
	c := newSide(t, 3)
	c.linkTo(t, "a", a)
	pipeRequest(t, c, a.key, &deadlineConn{}, wire.RouteLinkRelay, wire.LinkFeedRequest{Versions: []int{wire.LinkRelayVersion}}, false)
	if !c.logs.Has(`refused version 1 route "relay"`) {
		t.Fatalf("logs %v", c.logs.Lines())
	}
}

// relayPipe runs b's responder on a pipe (wrapped by c) for a dialer with
// key k that asks for b's relay, and returns the dialer's transport and
// a channel closed once the responder is done.
func relayPipe(t *testing.T, ctx context.Context, b *side, k key.MachinePrivate, c *deadlineConn) (*noise.Conn, net.Conn, <-chan struct{}) {
	t.Helper()
	msg1, finish, err := noise.Initiate(noise.ClientOptions{Machine: k, Server: b.key.Public(), Prologue: []byte(wire.LinkPrologue)})
	if err != nil {
		t.Fatal(err)
	}
	server, client := net.Pipe()
	c.Conn = server
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer server.Close()
		b.link.respond(ctx, c, msg1, "pipe", func() {})
	}()
	t.Cleanup(func() { client.Close(); <-done })
	br := bufio.NewReader(client)
	if _, err := http.ReadResponse(br, nil); err != nil {
		t.Fatal(err)
	}
	nc, err := finish(t.Context(), bufConn{client, br})
	if err != nil {
		t.Fatal(err)
	}
	if err := wire.WriteLinkRequest(nc, wire.RouteLinkRelay, wire.LinkFeedRequest{Versions: []int{wire.LinkRelayVersion}}); err != nil {
		t.Fatal(err)
	}
	return nc, client, done
}

// The responder answers each keepalive with one; a failed deadline or
// write, or the dialer's close, ends it, logged; a cancelled ctx ends it
// without a line.
func TestP7_4_RelayResponder(t *testing.T) {
	a := newSide(t, 1)
	ka, _ := wire.AppendLinkRelayFrame(nil, wire.LinkRelayFrame{KeepAlive: true})
	for _, c := range []struct {
		name string
		c    *deadlineConn
		want string
	}{
		{"answers, then the dialer closes", &deadlineConn{}, "link a: relay from pipe: "},
		{"read deadline", &deadlineConn{failRead: 2}, "link a: relay from pipe: read deadline fault"},
		{"write deadline", &deadlineConn{failWrite: 2}, "link a: relay from pipe: write deadline fault"},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newSide(t, 2, withRelay(newFakeRelay()))
			b.linkTo(t, "a", a)
			nc, client, done := relayPipe(t, t.Context(), b, a.key, c.c)
			if _, err := nc.Write(ka); err != nil && c.c.failRead == 0 {
				t.Fatal(err)
			}
			if c.c.failRead == 0 && c.c.failWrite == 0 {
				f, err := wire.ReadLinkRelayFrame(nc, make([]byte, wire.MaxRelayFrame))
				if err != nil || !f.KeepAlive {
					t.Fatalf("answer %+v %v", f, err)
				}
				client.Close()
			}
			<-done
			if !b.logs.Has(c.want) {
				t.Fatalf("want %q in %v", c.want, b.logs.Lines())
			}
		})
	}
	b := newSide(t, 2, withRelay(newFakeRelay()))
	b.linkTo(t, "a", a)
	ctx, cancel := context.WithCancel(t.Context())
	_, _, done := relayPipe(t, ctx, b, a.key, &deadlineConn{})
	waitFor(t, "the relay served", func() bool { return b.link.Counters()["relay_served"] == 1 })
	cancel()
	<-done
	if b.logs.Has("relay from") {
		t.Fatalf("a cancelled relay logged: %v", b.logs.Lines())
	}
}

// relayPeer answers a relay dial as a server with key k would, then runs
// script on the transport.
func relayPeer(t *testing.T, k key.MachinePrivate, script func(nc *noise.Conn)) string {
	return fakePeer(t, k, func(w *fw) { script(w.nc) }).URL
}

// What the dialer makes of its peer: a close before any frame is a
// refusal, after a keepalive an end; a packet frame is malformed; every
// keepalive it sends is answered; failed dials, deadlines and writes end
// it with their error.
func TestP7_4_RelayDialer(t *testing.T) {
	k := key.NewMachine()
	ka, _ := wire.AppendLinkRelayFrame(nil, wire.LinkRelayFrame{KeepAlive: true})
	pkt, _ := wire.AppendLinkRelayFrame(nil, wire.LinkRelayFrame{Src: nk1, Dst: nk2, Payload: []byte("x")})
	kaSeen := make(chan struct{}, 1)
	clk := kclock.NewFake(time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC))
	for _, c := range []struct {
		name   string
		script func(nc *noise.Conn)
		mods   []func(*Options)
		want   string
	}{
		{"closed at once", func(*noise.Conn) {}, nil, "closed the relay connection before sending anything"},
		{"closed after a keepalive", func(nc *noise.Conn) { nc.Write(ka) }, nil, "reading the relay: EOF"},
		{"a packet", func(nc *noise.Conn) { nc.Write(pkt) }, nil, "a packet from the receiving side"},
		{"keepalives", func(nc *noise.Conn) {
			// The dialer's keepalive (on its clock), answered, then the close.
			if f, err := wire.ReadLinkRelayFrame(nc, make([]byte, wire.MaxRelayFrame)); err == nil && f.KeepAlive {
				kaSeen <- struct{}{}
				nc.Write(ka)
			}
		}, []func(*Options){func(o *Options) { o.Clock = clk }}, "reading the relay: EOF"},
		{"request write deadline", func(*noise.Conn) {}, []func(*Options){dialWrap(func(c net.Conn) net.Conn { return &faultConn{Conn: c, failWrite2: true} })}, "write deadline fault"},
		{"request write", func(*noise.Conn) {}, []func(*Options){dialWrap(func(c net.Conn) net.Conn { return &faultConn{Conn: c, failWrite: 2} })}, "sending the request"},
		{"read deadline", func(*noise.Conn) {}, []func(*Options){dialWrap(func(c net.Conn) net.Conn { return &faultConn{Conn: c, failRead2: true} })}, "read deadline fault"},
		{"dial", func(*noise.Conn) {}, []func(*Options){func(o *Options) {
			o.Dial = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("no route") }
		}}, "no route"},
	} {
		t.Run(c.name, func(t *testing.T) {
			url := relayPeer(t, k, c.script)
			fa := newFakeRelay()
			a := newSide(t, 1, append(c.mods, withRelay(fa))...)
			lk := core.Link{Name: "f", PeerKey: tskey.FromMachine(k.Public()), URL: url, Prefix: fakePrefix}
			done := make(chan error, 1)
			go func() { done <- a.link.relayOnce(t.Context(), lk) }()
			if c.name == "keepalives" {
				waitFor(t, "the keepalive", func() bool {
					clk.Advance(core.LinkKeepAlive)
					select {
					case <-kaSeen:
						return true
					default:
						return false
					}
				})
			}
			if err := <-done; err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err %v, want %q", err, c.want)
			}
		})
	}
	// A handshake with the wrong key.
	a := newSide(t, 1, withRelay(newFakeRelay()))
	err := a.link.relayOnce(t.Context(), core.Link{Name: "f", PeerKey: tskey.FromMachine(key.NewMachine().Public()), URL: relayPeer(t, k, func(*noise.Conn) {}), Prefix: fakePrefix})
	if err == nil || !strings.Contains(err.Error(), "handshake with") || a.link.Counters()["relay_dial_failed"] != 1 {
		t.Fatalf("wrong key: %v %v", err, a.link.Counters())
	}
}

func dialWrap(wrap func(net.Conn) net.Conn) func(*Options) {
	return func(o *Options) {
		o.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return wrap(c), nil
		}
	}
}

// A failed write of the relay's batch closes the connection and is the
// write's error.
func TestP7_4_RelayWriteFails(t *testing.T) {
	k := key.NewMachine()
	hold := make(chan struct{})
	url := relayPeer(t, k, func(*noise.Conn) { <-hold })
	defer close(hold)
	fa := newFakeRelay()
	a := newSide(t, 1, withRelay(fa), dialWrap(func(c net.Conn) net.Conn { return &faultConn{Conn: c, failWrite: 3} }))
	lk := core.Link{Name: "f", PeerKey: tskey.FromMachine(k.Public()), URL: url, Prefix: fakePrefix}
	done := make(chan error, 1)
	go func() { done <- a.link.relayOnce(t.Context(), lk) }()
	waitFor(t, "attached", func() bool { return fa.out(lk.ID()) != nil })
	if err := fa.out(lk.ID())([]core.RelayFrame{{Src: nk1, Dst: nk2, Payload: []byte("x")}}); err == nil {
		t.Fatal("a failed write returned nil")
	}
	if err := <-done; err == nil {
		t.Fatal("the connection outlived its failed write")
	}
	// The relay ending the connection (its link went) closes it.
	b := newSide(t, 2, withRelay(fa))
	go func() { done <- b.link.relayOnce(t.Context(), lk) }()
	waitFor(t, "attached", func() bool { return fa.out(lk.ID()) != nil })
	fa.mu.Lock()
	gone := fa.outGone[lk.ID()]
	fa.mu.Unlock()
	gone()
	if err := <-done; err == nil {
		t.Fatal("the connection outlived its link")
	}
}

// keepRelay redials with backoff (a dial that fails, logged through the
// throttle), and a connection that stayed up healthyFeed resets it; Run
// keeps one per active link when a relay is set.
func TestP7_4_KeepRelay(t *testing.T) {
	clk := kclock.NewFake(time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC))
	k := key.NewMachine()
	release := make(chan struct{})
	url := relayPeer(t, k, func(*noise.Conn) { <-release })
	fa := newFakeRelay()
	var dials sync.Mutex
	n := 0
	a := newSide(t, 1, withRelay(fa), func(o *Options) {
		o.Clock = clk
		o.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials.Lock()
			n++
			first := n == 1
			dials.Unlock()
			if first {
				return nil, errors.New("no route")
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
	})
	lk := core.Link{Name: "f", PeerKey: tskey.FromMachine(k.Public()), URL: url, Prefix: fakePrefix}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); a.link.keepRelay(ctx, lk) }()
	waitFor(t, "the failure logged", func() bool { return a.logs.Has("linkapi: link f: relay: dial") && a.logs.Has("(failure 1)") })
	waitFor(t, "a second dial, attached", func() bool { clk.Advance(minRedial); return fa.out(lk.ID()) != nil })
	clk.Advance(healthyFeed)
	close(release) // the peer closes after a healthy connection
	waitFor(t, "detached", func() bool { return fa.out(lk.ID()) == nil })
	waitFor(t, "a third dial", func() bool { clk.Advance(minRedial); dials.Lock(); defer dials.Unlock(); return n >= 3 })
	cancel()
	<-done

	// Run: a's link to b gets a relay connection besides its feed.
	fb := newFakeRelay()
	b := newSide(t, 2, withRelay(fb))
	fr := newFakeRelay()
	r := newSide(t, 3, withRelay(fr))
	r.linkTo(t, "b", b)
	lb := b.linkTo(t, "r", r)
	rctx, rcancel := context.WithCancel(t.Context())
	ran := make(chan struct{})
	go func() { defer close(ran); r.link.Run(rctx) }()
	waitFor(t, "r's relay served at b", func() bool { return fb.gotIn(lb.ID()) != nil })
	rcancel()
	<-ran
}

// Plan 7 Phase 4 review 1: a peer packing 13,000 keepalives into one
// Noise message gets one answer, not 13,000 (each its own seal and
// write); the next keepalive is answered once keepAliveAnswerGap has
// passed on the Link's clock.
func TestP7_4_KeepAliveAnswersBounded(t *testing.T) {
	a := newSide(t, 1)
	clk := kclock.NewFake(time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC))
	fb := newFakeRelay()
	b := newSide(t, 2, withRelay(fb), func(o *Options) { o.Clock = clk })
	b.linkTo(t, "a", a)
	nc, client, done := relayPipe(t, t.Context(), b, a.key, &deadlineConn{})
	answers := make(chan int, 1)
	go func() {
		n := 0
		buf := make([]byte, wire.MaxRelayFrame)
		for {
			f, err := wire.ReadLinkRelayFrame(nc, buf)
			if err != nil {
				answers <- n
				return
			}
			if f.KeepAlive {
				n++
			}
		}
	}()
	ka, _ := wire.AppendLinkRelayFrame(nil, wire.LinkRelayFrame{KeepAlive: true})
	marker, _ := wire.AppendLinkRelayFrame(nil, wire.LinkRelayFrame{Src: nk1, Dst: nk2, Payload: []byte("marker")})
	burst := append(bytes.Repeat(ka, 13000), marker...)
	if _, err := nc.Write(burst); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the marker after the burst", func() bool { return len(fb.got()) == 1 })
	clk.Advance(keepAliveAnswerGap)
	marker2, _ := wire.AppendLinkRelayFrame(nil, wire.LinkRelayFrame{Src: nk1, Dst: nk2, Payload: []byte("marker 2")})
	if _, err := nc.Write(append(append(slices.Clone(ka), ka...), marker2...)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the second marker", func() bool { return len(fb.got()) == 2 })
	client.Close()
	<-done
	if n := <-answers; n != 2 {
		t.Fatalf("%d keepalive answers to 13,002 keepalives over %v, want 2", n, keepAliveAnswerGap)
	}
}

// stuckRelay is a core.LinkRelay whose sender writes one large batch as
// soon as it is attached (closing writing first); its detach waits for
// that write to return, as derprelay's waits for a write in flight.
type stuckRelay struct {
	fakeRelay
	writing chan struct{}
}

func (r *stuckRelay) AttachLinkOut(_ core.LinkID, write func([]core.RelayFrame) error, _ func()) func() {
	done := make(chan struct{})
	go func() {
		defer close(done)
		close(r.writing)
		write([]core.RelayFrame{{Payload: make([]byte, wire.MaxRelayPayload)}}) // drop: it fails once the connection closes
	}()
	return func() { <-done }
}

// Plan 7 final review nit: a sending relay connection that ends while a
// write to a peer that stopped reading is in flight closes the
// connection before detaching (which waits for that write), so it ends
// at once instead of after the write timeout.
func TestP7_5_RelayEndsDuringStuckWrite(t *testing.T) {
	svc := core.New(core.Deps{Store: storetest.NewMem(), Clock: clock.Real{}, Random: storetest.NewSeqRand(0)})
	k := key.NewMachine()
	r := &stuckRelay{fakeRelay: *newFakeRelay(), writing: make(chan struct{})}
	release := make(chan struct{})
	defer close(release)
	l := New(Options{Core: svc, Key: key.NewMachine(), Relay: r, WriteTimeout: time.Minute, Dial: func(context.Context, string, string) (net.Conn, error) {
		return pipePeer(k, func(w *fw) {
			<-r.writing
			pkt, _ := wire.AppendLinkRelayFrame(nil, wire.LinkRelayFrame{Payload: []byte("from the receiving side")}) // drop: it encodes
			w.nc.Write(pkt)                                                                                           // drop: as above
			<-release                                                                                                 // reads nothing more
		}), nil
	}})
	lk := core.Link{Name: "f", PeerKey: tskey.FromMachine(k.Public()), URL: "http://f:1", Prefix: fakePrefix}
	ended := make(chan error, 1)
	go func() { ended <- l.relayOnce(t.Context(), lk) }()
	select {
	case err := <-ended:
		if !errors.Is(err, wire.ErrMalformed) {
			t.Fatalf("relayOnce: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("relayOnce still waiting for a stuck write 5 s after the peer ended the connection")
	}
}
