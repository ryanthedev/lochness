package linkapi

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/types/key"

	kclock "github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/noise"
	"github.com/ryanthedev/lochness/internal/platform/poll"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

// invite creates an invite for link name on a, whose code names a's URL
// and key.
func (s *side) invite(t *testing.T, name string) wire.LinkInvite {
	t.Helper()
	code, _, err := s.svc.CreateLinkInvite(t.Context(), core.LinkInviteOptions{Name: name, URL: s.srv.URL, ServerKey: s.pub()})
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// acceptReq is s's accept of code.
func (s *side) acceptReq(code wire.LinkInvite) wire.LinkAcceptRequest {
	return wire.LinkAcceptRequest{InviteID: code.IDText(), Secret: code.Secret[:], URL: s.srv.URL, Prefix: s.pool.IPv6}
}

func allowPrivate(d *core.Deps) { d.LinkAllowPrivate = true }

// An accept over the channel: b dials the URL in a's code, handshakes to
// the key in it and gets the incarnation and a's /48; a holds the link
// pending with b's key. The code then is used; a wrong secret gets the
// fixed text; a wrong key in the code fails the handshake and writes
// nothing at a.
func TestP7_2_AcceptOverTheChannel(t *testing.T) {
	a := newSideDeps(t, 1, allowPrivate)
	b := newSide(t, 2)
	code := a.invite(t, "bob")
	resp, err := b.link.Accept(t.Context(), code, b.acceptReq(code))
	if err != nil || !resp.Pending || resp.Prefix != a.pool.IPv6 || resp.Incarnation == 0 {
		t.Fatalf("accept: %+v %v", resp, err)
	}
	links, _ := a.svc.Links(t.Context())
	if len(links) != 1 || links[0].Name != "bob" || links[0].PeerKey != b.pub() || !links[0].Pending || links[0].Incarnation != resp.Incarnation ||
		a.link.Counters()["accepted"] != 1 {
		t.Fatalf("a's links %+v, counters %v", links, a.link.Counters())
	}
	if _, err := b.link.Accept(t.Context(), code, b.acceptReq(code)); !errors.Is(err, ErrAcceptRefused) || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("second accept: %v", err)
	}
	code = a.invite(t, "carol")
	bad := b.acceptReq(code)
	bad.Secret = make([]byte, 32)
	if _, err := b.link.Accept(t.Context(), code, bad); !errors.Is(err, ErrAcceptRefused) || !strings.HasSuffix(err.Error(), ": "+core.InviteRefused) {
		t.Fatalf("wrong secret: %v", err)
	}
	wrong := code
	wrong.ServerKey = tskey.FromMachine(key.NewMachine().Public())
	if _, err := b.link.Accept(t.Context(), wrong, b.acceptReq(code)); err == nil || !strings.Contains(err.Error(), "does not hold the code's key") {
		t.Fatalf("wrong key in the code: %v", err)
	}
	if is, _ := a.svc.ListLinkInvites(t.Context()); is[1].Used {
		t.Fatal("a failed handshake used the invite")
	}
	if links, _ := a.svc.Links(t.Context()); len(links) != 1 || a.link.Counters()["accept_refused"] != 2 {
		t.Fatalf("links %+v, counters %v", links, a.link.Counters())
	}
}

// The accepter's failures: no server, an answer that is not one, and a
// request too large to send.
func TestP7_2_AcceptFailures(t *testing.T) {
	b := newSide(t, 2)
	k := key.NewMachine()
	code := wire.LinkInvite{ServerKey: tskey.FromMachine(k.Public()), URL: "http://127.0.0.1:1"}
	if _, err := b.link.Accept(t.Context(), code, wire.LinkAcceptRequest{}); err == nil || !strings.Contains(err.Error(), "dial") {
		t.Fatalf("no server: %v", err)
	}
	for name, c := range map[string]struct {
		script func(w *fw)
		want   string
	}{
		"closes": {func(*fw) {}, "reading the answer"},
		"bad body": {func(w *fw) {
			wire.WriteLinkResponse(w.nc, wire.RouteLinkAccept, map[string]int{"incarnation": 0}, "")
		}, "the answer from"},
	} {
		srv := fakePeer(t, k, c.script)
		code.URL = srv.URL
		if _, err := b.link.Accept(t.Context(), code, b.acceptReq(code)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Canceled while the inviter does not answer.
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold) })
	srv := fakePeer(t, k, func(*fw) { <-hold })
	code.URL = srv.URL
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := b.link.Accept(ctx, code, b.acceptReq(code)); err == nil || !strings.Contains(err.Error(), "reading the answer") {
		t.Fatalf("canceled: %v", err)
	}
	big := b.acceptReq(code)
	big.URL = strings.Repeat("u", wire.MaxLinkRequestSize)
	if _, err := b.link.Accept(t.Context(), code, big); err == nil || !strings.Contains(err.Error(), "sending the accept") {
		t.Fatalf("oversized request: %v", err)
	}
}

// pipeRequest runs b's responder on a pipe for a dialer with key k that
// sends route with body (closing at once when closeAfter), and returns
// the answer read.
func pipeRequest(t *testing.T, b *side, k key.MachinePrivate, c *deadlineConn, route string, body any, closeAfter bool) (wire.Response, error) {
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
		b.link.respond(t.Context(), c, msg1, "pipe", func() {})
	}()
	defer func() { client.Close(); <-done }()
	br := bufio.NewReader(client)
	if _, err := http.ReadResponse(br, nil); err != nil {
		t.Fatal(err)
	}
	nc, err := finish(t.Context(), bufConn{client, br})
	if err != nil {
		return wire.Response{}, err
	}
	if err := wire.WriteLinkRequest(nc, route, body); err != nil {
		return wire.Response{}, err
	}
	if closeAfter {
		client.Close()
		<-done
		return wire.Response{}, io.EOF
	}
	return wire.ReadLinkResponse(nc)
}

// What the responder refuses around accepts: a feed from a stranger while
// an invite is open, a malformed accept body (the fixed text), a store
// failure (internal error), a malformed feed body, and the deadline and
// write failures of the answer.
func TestP7_2_ResponderAcceptPaths(t *testing.T) {
	a := newSide(t, 1)
	stranger := key.NewMachine()
	a.invite(t, "bob")
	if _, err := pipeRequest(t, a, stranger, &deadlineConn{}, wire.RouteLinkFeed, nil, false); err == nil || !a.logs.Has(`refused version 1 route "feed"`) {
		t.Fatalf("stranger's feed: %v, logs %v", err, a.logs.Lines())
	}
	resp, err := pipeRequest(t, a, stranger, &deadlineConn{}, wire.RouteLinkAccept, map[string]string{"invite_id": "x"}, false)
	if err != nil || resp.Error != core.InviteRefused {
		t.Fatalf("malformed accept: %+v %v", resp, err)
	}
	// Fresh sides: the failure throttle logs the first failures only.
	a = newSide(t, 1)
	code := a.invite(t, "carol")
	req := wire.LinkAcceptRequest{InviteID: code.IDText(), Secret: code.Secret[:], URL: "https://c.example", Prefix: fakePrefix}
	if _, err := pipeRequest(t, a, stranger, &deadlineConn{failWrite: 2}, wire.RouteLinkAccept, req, false); err == nil ||
		!a.logs.Has("setting the write deadline: write deadline fault") {
		t.Fatalf("answer deadline: %v, logs %v", err, a.logs.Lines())
	}
	a = newSide(t, 1)
	code = a.invite(t, "dave")
	req = wire.LinkAcceptRequest{InviteID: code.IDText(), Secret: code.Secret[:], URL: "https://d.example", Prefix: fakePrefix}
	pipeRequest(t, a, key.NewMachine(), &deadlineConn{noWrite: true}, wire.RouteLinkAccept, req, true)
	if !a.logs.Has("answering the accept") {
		t.Fatalf("answer to a closed dialer: logs %v", a.logs.Lines())
	}
	// The store failing in the accept: internal error.
	fr := &flipRand{}
	f := newSideDeps(t, 4, func(d *core.Deps) { d.Random = fr })
	code = f.invite(t, "bob")
	fr.fail.Store(true)
	resp, err = pipeRequest(t, f, stranger, &deadlineConn{}, wire.RouteLinkAccept,
		wire.LinkAcceptRequest{InviteID: code.IDText(), Secret: code.Secret[:], URL: "https://b.example", Prefix: fakePrefix}, false)
	if err != nil || resp.Error != "internal error" || !f.logs.Has("accept: core: accept link invite") {
		t.Fatalf("store failure: %+v %v, logs %v", resp, err, f.logs.Lines())
	}
}

// flipRand reads crypto randomness until fail is set.
type flipRand struct{ fail atomic.Bool }

func (r *flipRand) Read(p []byte) (int, error) {
	if r.fail.Load() {
		return 0, errors.New("no randomness")
	}
	return storetest.NewSeqRand(byte(time.Now().UnixNano())).Read(p)
}

// A pinned dialer's feed request with a body that is not one is refused.
func TestP7_2_MalformedFeedBody(t *testing.T) {
	a, b := newSide(t, 1), newSide(t, 2)
	a.linkTo(t, "b", b)
	if _, err := pipeRequest(t, a, b.key, &deadlineConn{}, wire.RouteLinkFeed, map[string]string{"incarnation": "x"}, false); err == nil ||
		!a.logs.Has("feed request: wire: malformed") {
		t.Fatalf("%v, logs %v", err, a.logs.Lines())
	}
}

// The dial guard (T18): with AllowPrivate off, a host name that resolves
// to a loopback address is refused at dial time, for a feed and for an
// accept; with it on, the same dial goes through. The guard also refuses
// an address it cannot parse.
func TestP7_2_DialGuard(t *testing.T) {
	k := key.NewMachine()
	srv := fakePeer(t, k, func(w *fw) { w.snapshot(fakeNode(1)) })
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	byName := "http://localhost:" + port
	for _, allow := range []bool{false, true} {
		a := newSide(t, 1, func(o *Options) { o.AllowPrivate = allow })
		lk := linkFake(t, a, k, byName)
		imported, err := a.link.feed(t.Context(), lk)
		refused := err != nil && strings.Contains(err.Error(), "not a public address")
		if refused == allow || imported != allow {
			t.Errorf("allow %v: imported %v, %v", allow, imported, err)
		}
		_, err = a.link.Accept(t.Context(), wire.LinkInvite{ServerKey: tskey.FromMachine(k.Public()), URL: byName}, wire.LinkAcceptRequest{})
		if refused := err != nil && strings.Contains(err.Error(), "not a public address"); refused == allow {
			t.Errorf("allow %v: accept %v", allow, err)
		}
	}
	if err := newSide(t, 1).link.guard("tcp", "nowhere", nil); err == nil {
		t.Fatal("an unparsable address passed")
	}
}

// A keepalive whose contact cannot be recorded (the store fails) is
// logged, and the feed goes on; the second, right after, is not tried
// (a failed write is tried again core.LinkContactRetry later, never per
// frame). Contact writes failing for core.LinkContactGiveUp end the feed.
func TestP7_2_KeepaliveContactFailure(t *testing.T) {
	k := key.NewMachine()
	fs := &updateFailStore{Store: storetest.NewMem()}
	failed := make(chan struct{})
	srv := fakePeer(t, k, func(w *fw) {
		w.snapshot(fakeNode(1))
		<-failed
		w.keepAlive()
		w.keepAlive()
	})
	a := newSideDeps(t, 1, func(d *core.Deps) { d.Store = fs })
	lk := linkFake(t, a, k, srv.URL)
	go func() {
		poll.Until(t, 5*time.Second, "the import", func() bool { return a.svc.Imported("f") != nil }, nil)
		fs.fail.Store(true)
		close(failed)
	}()
	_, err := a.link.feed(t.Context(), lk)
	if !strings.Contains(fmt.Sprint(err), "EOF") || !a.logs.Has("link f: core: link \"f\": contact: store down (failure 1)") || a.logs.Has("contact: store down (failure 2)") {
		t.Fatalf("%v, logs %v", err, a.logs.Lines())
	}
	// Failing for LinkContactGiveUp (the core's clock): the feed ends.
	clk := kclock.NewFake(time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC))
	fs = &updateFailStore{Store: storetest.NewMem()}
	var b *side
	srv = fakePeer(t, k, func(w *fw) {
		w.snapshot(fakeNode(1))
		poll.Until(t, 5*time.Second, "the import", func() bool { return b.svc.Imported("f") != nil }, nil)
		fs.fail.Store(true)
		// One keepalive per retry, each handled (its write tried) before
		// the clock moves on; the last, LinkContactGiveUp after the first
		// failure, ends the feed.
		for i := range int64(core.LinkContactGiveUp/core.LinkContactRetry) + 1 {
			if w.keepAlive() != nil {
				return
			}
			poll.Until(t, 5*time.Second, "the contact write", func() bool { return fs.failed.Load() >= i+1 }, nil)
			clk.Advance(core.LinkContactRetry)
		}
	})
	b = newSideDeps(t, 1, func(d *core.Deps) { d.Store, d.Clock = fs, clk })
	if _, err := b.link.feed(t.Context(), linkFake(t, b, k, srv.URL)); !errors.Is(err, core.ErrLinkContact) {
		t.Fatalf("contact failing: %v, logs %v", err, b.logs.Lines())
	}
}

// updateFailStore fails Updates while fail is set, and counts them.
type updateFailStore struct {
	core.Store
	fail   atomic.Bool
	failed atomic.Int64
}

func (f *updateFailStore) Update(ctx context.Context, fn func(core.Tx) error) error {
	if f.fail.Load() {
		f.failed.Add(1)
		return errors.New("store down")
	}
	return f.Store.Update(ctx, fn)
}

// An unlink from the peer drops the imports at once; a store failure
// while recording it is logged.
func TestP7_2_KeepUnlinked(t *testing.T) {
	k := key.NewMachine()
	srv := fakePeer(t, k, func(w *fw) {
		w.snapshot(fakeNode(1))
		w.unlink()
	})
	fs := &updateFailStore{Store: storetest.NewMem()}
	a := newSideDeps(t, 1, func(d *core.Deps) { d.Store = fs })
	l := linkFake(t, a, k, srv.URL)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); a.link.keep(ctx, l) }()
	poll.Until(t, 5*time.Second, "the unlink", func() bool { return a.logs.Has("the peer removed the link; its nodes are dropped") },
		func() string { return fmt.Sprint(a.logs.Lines()) })
	if a.svc.Imported("f") != nil {
		t.Fatal("imports kept after an unlink")
	}
	cancel()
	<-done
	srv2 := fakePeer(t, k, func(w *fw) { w.unlink() })
	l.URL = srv2.URL
	fs.fail.Store(true)
	ctx, cancel = context.WithCancel(t.Context())
	done = make(chan struct{})
	go func() { defer close(done); a.link.keep(ctx, l) }()
	poll.Until(t, 5*time.Second, "the failure", func() bool { return a.logs.Has("unlinked: store down") }, func() string { return fmt.Sprint(a.logs.Lines()) })
	cancel()
	<-done
}

// A wake-up cuts the redial wait short, but the next dial starts
// minRedial after the last one at the earliest (a peer opening feeds
// here cannot make this server redial it faster); a second wake-up while
// one is pending is dropped.
func TestP7_2_WakeCutsTheRedialWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := kclock.NewFake(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
		var mu sync.Mutex
		var dials int
		svc := core.New(core.Deps{Store: storetest.NewMem(), Clock: clk, Random: storetest.NewSeqRand(0)})
		if _, err := svc.Init(t.Context()); err != nil {
			t.Fatal(err)
		}
		l := New(Options{Core: svc, Key: key.NewMachine(), Clock: clk, Dial: func(context.Context, string, string) (net.Conn, error) {
			mu.Lock()
			defer mu.Unlock()
			dials++
			return nil, errors.New("unreachable")
		}})
		count := func() int { mu.Lock(); defer mu.Unlock(); return dials }
		lk := core.Link{Name: "f", PeerKey: storetest.MachineKey(1), URL: "http://f:1", Prefix: fakePrefix}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); l.keep(ctx, lk) }()
		defer func() { cancel(); <-done }()
		advance := func(d time.Duration) { clk.Advance(d); synctest.Wait() }
		advance(0)
		advance(minRedial)     // the second dial, then a 2*minRedial wait
		advance(2 * minRedial) // the third, then 4*minRedial
		if count() != 3 {
			t.Fatalf("%d dials before the wake-up", count())
		}
		l.wake(lk.PeerKey)
		synctest.Wait()
		if count() != 3 {
			t.Fatal("a wake-up redialed sooner than minRedial after the last dial")
		}
		advance(minRedial)
		if count() != 4 {
			t.Fatalf("the woken redial did not come minRedial after the last dial (%d dials)", count())
		}
		// minRedial after the last dial a wake-up redials at once.
		advance(minRedial)
		l.wake(lk.PeerKey)
		synctest.Wait()
		if count() != 5 {
			t.Fatalf("a wake-up minRedial after the last dial did not redial at once (%d dials)", count())
		}
		l.wake(lk.PeerKey) // stopped while it waits out minRedial
		synctest.Wait()
		_, stop := l.wakeup(l.wakes, lk.PeerKey)
		l.wake(lk.PeerKey)
		l.wake(lk.PeerKey) // pending already: dropped
		stop()
		stop() // a replaced or removed wake-up is left alone
	})
}

// Only a feed that was authorized and sent its first snapshot wakes the
// dialer to its peer: a feed request of a pending link or of a removed
// incarnation (any peer with a known key can send one) wakes nothing.
func TestP7_2_WakeOnlyAfterAuthorizedFeed(t *testing.T) {
	a, b := newSide(t, 1), newSide(t, 2)
	if _, err := a.svc.AddAcceptedLink(t.Context(), core.LinkOptions{Name: "b", PeerKey: b.pub(), URL: b.srv.URL, Prefix: b.pool.IPv6}, 5, false); err != nil {
		t.Fatal(err)
	}
	wake, stop := a.link.wakeup(a.link.wakes, b.pub())
	defer stop()
	bl, err := b.svc.AddAcceptedLink(t.Context(), core.LinkOptions{Name: "a", PeerKey: a.pub(), URL: a.srv.URL, Prefix: a.pool.IPv6}, 5, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.link.feed(t.Context(), bl); err == nil {
		t.Fatal("a pending link's feed did not fail")
	}
	stale := bl
	stale.Incarnation = 6
	if _, err := b.link.feed(t.Context(), stale); !errors.Is(err, errUnlinked) {
		t.Fatalf("another incarnation's feed: %v", err)
	}
	if len(wake) != 0 || a.link.Counters()["feeds_served"] != 0 {
		t.Fatalf("a feed refused before authorization woke the dialer or was counted served: %v", a.link.Counters())
	}
	if err := a.svc.ConfirmLink(t.Context(), "b", b.pub()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := b.feedAsync(ctx, bl)
	poll.Until(t, 5*time.Second, "the wake-up", func() bool { return len(wake) == 1 }, nil)
	cancel()
	<-done
}

// Run dials no pending link; once confirmed it does; a link re-made with
// another incarnation is redialed.
func TestP7_2_RunSkipsPending(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := kclock.NewFake(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
		var mu sync.Mutex
		var dials int
		svc := core.New(core.Deps{Store: storetest.NewMem(), Clock: clk, Random: storetest.NewSeqRand(0), LinkAllowPrivate: true})
		if _, err := svc.Init(t.Context()); err != nil {
			t.Fatal(err)
		}
		l := New(Options{Core: svc, Key: key.NewMachine(), Clock: clk, Dial: func(context.Context, string, string) (net.Conn, error) {
			mu.Lock()
			defer mu.Unlock()
			dials++
			return nil, errors.New("unreachable")
		}})
		count := func() int { mu.Lock(); defer mu.Unlock(); return dials }
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); l.Run(ctx) }()
		advance := func(d time.Duration) { clk.Advance(d); synctest.Wait() }
		code, _, err := svc.CreateLinkInvite(t.Context(), core.LinkInviteOptions{Name: "b", URL: "http://a:1", ServerKey: storetest.MachineKey(9)})
		if err != nil {
			t.Fatal(err)
		}
		if _, why, err := svc.AcceptLinkInvite(t.Context(), storetest.MachineKey(1), wire.LinkAcceptRequest{InviteID: code.IDText(), Secret: code.Secret[:],
			URL: "http://b:1", Prefix: fakePrefix}); err != nil || why != "" {
			t.Fatal(why, err)
		}
		advance(core.LinkPollInterval)
		advance(core.LinkPollInterval)
		if count() != 0 {
			t.Fatal("a pending link was dialed")
		}
		if err := svc.ConfirmLink(t.Context(), "b", storetest.MachineKey(1)); err != nil {
			t.Fatal(err)
		}
		advance(core.LinkPollInterval)
		if count() != 1 {
			t.Fatalf("the confirmed link: %d dials", count())
		}
		// Removed and re-made under the same name, key and URL: a new
		// incarnation, a new dialer.
		if err := svc.RemoveLink(t.Context(), "b"); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.AddAcceptedLink(t.Context(), core.LinkOptions{Name: "b", PeerKey: storetest.MachineKey(1), URL: "http://b:1", Prefix: fakePrefix}, 99, true); err != nil {
			t.Fatal(err)
		}
		n := count()
		advance(core.LinkPollInterval)
		if count() <= n {
			t.Fatalf("the re-made link was not redialed: %d -> %d", n, count())
		}
		cancel()
		<-done
	})
}
