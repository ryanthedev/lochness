package linkapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/types/key"

	kclock "github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/noise"
	"github.com/ryanthedev/lochness/internal/platform/poll"
	"github.com/ryanthedev/lochness/internal/platform/tlstest"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

var fakePrefix = netip.MustParsePrefix("fd55:1:2::/48")

// fakeNode is node i of the fake peer's export.
func fakeNode(i int) wire.LinkNode {
	return wire.LinkNode{Name: fmt.Sprintf("f%d", i), NodeKey: storetest.NodeKey(500 + i), DiscoKey: storetest.DiscoKey(500 + i),
		Addr: netip.AddrFrom16([16]byte{0xfd, 0x55, 0, 1, 0, 2, 15: byte(i)})}
}

// feedReq is a version 2 feed request of a static link.
var feedReq = wire.LinkFeedRequest{Versions: []int{wire.LinkVersion}}

// fw writes a fake peer's feed: messages of epoch 7, seq from 1.
type fw struct {
	nc  *noise.Conn
	seq uint64
}

func (w *fw) send(m wire.LinkMsg) error {
	w.seq++
	m.V, m.Epoch, m.Seq = wire.LinkVersion, 7, w.seq
	return wire.WriteLinkMsg(w.nc, m)
}

// snapshot sends nodes as one snapshot, node i with RID i+1.
func (w *fw) snapshot(nodes ...wire.LinkNode) error {
	if err := w.send(wire.LinkMsg{Begin: &wire.LinkBegin{Count: len(nodes)}}); err != nil {
		return err
	}
	if len(nodes) > 0 {
		c := slices.Clone(nodes)
		for i := range c {
			c[i].RID = uint64(i + 1)
		}
		if err := w.send(wire.LinkMsg{Chunk: &wire.LinkChunk{Nodes: c}}); err != nil {
			return err
		}
	}
	return w.send(wire.LinkMsg{End: true})
}

func (w *fw) keepAlive() error { return w.send(wire.LinkMsg{KeepAlive: true}) }
func (w *fw) unlink() error {
	return wire.WriteLinkMsg(w.nc, wire.LinkMsg{V: wire.LinkVersion, Unlink: true})
}

// fakePeer answers /link as a server with key k would, up to reading the
// dialer's request, then runs script on the transport and closes.
func fakePeer(t *testing.T, k key.MachinePrivate, script func(w *fw)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		msg1, _ := base64.StdEncoding.DecodeString(r.Header.Get(wire.HandshakeHeader))
		io.WriteString(conn, upgradeReply)
		nc, err := noise.Respond(context.Background(), conn, msg1, noise.ServerOptions{Key: k, Prologue: []byte(wire.LinkPrologue)})
		if err != nil {
			return
		}
		if _, err := wire.ReadLinkRequest(nc); err != nil {
			return
		}
		script(&fw{nc: nc})
	}))
	t.Cleanup(srv.Close)
	return srv
}

// linkFake stores link "f" on a to a fake peer with key k at url.
func linkFake(t *testing.T, a *side, k key.MachinePrivate, url string) core.Link {
	t.Helper()
	l, err := a.svc.AddStaticLink(t.Context(), core.LinkOptions{Name: "f", PeerKey: tskey.FromMachine(k.Public()), URL: url, Prefix: fakePrefix})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// A feed: a snapshot, a keepalive, a snapshot with a node the importer drops (logged
// through the throttle), then the peer closes.
func TestP7_1_FeedFrames(t *testing.T) {
	a := newSide(t, 1)
	k := key.NewMachine()
	bad := fakeNode(2)
	bad.Addr = netip.MustParseAddr("fd55:9::1")
	srv := fakePeer(t, k, func(w *fw) {
		w.snapshot(fakeNode(1))
		w.keepAlive()
		w.snapshot(fakeNode(1), bad)
		w.keepAlive()
	})
	got, err := a.link.feed(t.Context(), linkFake(t, a, k, srv.URL))
	if !got || err == nil || !strings.Contains(err.Error(), "reading the feed: EOF") {
		t.Fatalf("feed: %v %v", got, err)
	}
	if !a.logs.Has("link f: connected to") || !a.logs.Has("1 dropped (address outside") {
		t.Fatalf("logs %v", a.logs.Lines())
	}
}

// An unlink drops the session: what its deltas changed is neither
// published nor stored by the feed's end (keep then drops the imports).
func TestP7_3_UnlinkDiscardsDeltas(t *testing.T) {
	a := newSide(t, 1)
	k := key.NewMachine()
	srv := fakePeer(t, k, func(w *fw) {
		w.snapshot(fakeNode(1))
		n := fakeNode(2)
		n.RID = 2
		w.send(wire.LinkMsg{Upsert: &n})
		w.unlink()
	})
	if _, err := a.link.feed(t.Context(), linkFake(t, a, k, srv.URL)); !errors.Is(err, errUnlinked) {
		t.Fatalf("feed: %v", err)
	}
	if got := a.svc.Imported("f"); len(got) != 1 {
		t.Fatalf("imported %v after an unlink", got)
	}
}

// Frames over wire.MaxLinkFrame are refused from the length alone; a
// refused import, an import for a link no longer stored and a peer gone
// quiet end the feed.
func TestP7_1_FeedRefusals(t *testing.T) {
	k := key.NewMachine()
	t.Run("oversized frame", func(t *testing.T) {
		a := newSide(t, 1)
		srv := fakePeer(t, k, func(w *fw) { w.nc.Write(binary.BigEndian.AppendUint32(nil, wire.MaxLinkFrame+1)) })
		_, err := a.link.feed(t.Context(), linkFake(t, a, k, srv.URL))
		if !errors.Is(err, wire.ErrTooLarge) {
			t.Fatalf("oversized frame: %v", err)
		}
	})
	t.Run("over the import cap", func(t *testing.T) {
		a := newSideDeps(t, 1, func(d *core.Deps) { d.LinkMaxImports = 1 })
		srv := fakePeer(t, k, func(w *fw) { w.snapshot(fakeNode(1), fakeNode(2)) })
		_, err := a.link.feed(t.Context(), linkFake(t, a, k, srv.URL))
		if !errors.Is(err, core.ErrImportRefused) || a.link.Counters()["import_refused"] != 1 {
			t.Fatalf("over the cap: %v", err)
		}
	})
	t.Run("link gone", func(t *testing.T) {
		a := newSide(t, 1)
		srv := fakePeer(t, k, func(w *fw) { w.snapshot(fakeNode(1)) })
		l := linkFake(t, a, k, srv.URL)
		l.Name = "ghost"
		if _, err := a.link.feed(t.Context(), l); !errors.Is(err, core.ErrNotAuthorized) {
			t.Fatalf("link gone: %v", err)
		}
	})
	t.Run("idle", func(t *testing.T) {
		a := newSide(t, 1, func(o *Options) { o.IdleTimeout = 50 * time.Millisecond })
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })
		srv := fakePeer(t, k, func(w *fw) { <-release })
		if _, err := a.link.feed(t.Context(), linkFake(t, a, k, srv.URL)); err == nil || !strings.Contains(err.Error(), "timeout") {
			t.Fatalf("idle: %v", err)
		}
	})
}

// faultConn fails the Nth write or a deadline call, wrapping a real
// connection.
type faultConn struct {
	net.Conn
	writes                atomic.Int32
	failWrite             int32
	failWrite2, failRead2 bool
}

func (c *faultConn) Write(p []byte) (int, error) {
	if c.writes.Add(1) == c.failWrite {
		return 0, errors.New("write fault")
	}
	return c.Conn.Write(p)
}

func (c *faultConn) SetWriteDeadline(t time.Time) error {
	if c.failWrite2 {
		return errors.New("write deadline fault")
	}
	return c.Conn.SetWriteDeadline(t)
}

func (c *faultConn) SetReadDeadline(t time.Time) error {
	if c.failRead2 {
		return errors.New("read deadline fault")
	}
	return c.Conn.SetReadDeadline(t)
}

type deadlineFail struct{ net.Conn }

func (deadlineFail) SetDeadline(time.Time) error { return errors.New("deadline fault") }

// Every way a dial can fail before the feed starts.
func TestP7_1_DialFailures(t *testing.T) {
	k := key.NewMachine()
	live := fakePeer(t, k, func(w *fw) { w.snapshot() })
	notFound := httptest.NewServer(http.NotFoundHandler())
	defer notFound.Close()
	hijacked := func(reply string) *httptest.Server {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, _, _ := w.(http.Hijacker).Hijack()
			io.WriteString(conn, reply)
			conn.Close()
		}))
		t.Cleanup(s.Close)
		return s
	}
	wrongUpgrade := hijacked("HTTP/1.1 101 Switching Protocols\r\nUpgrade: lochness-control/1\r\nConnection: Upgrade\r\n\r\n")
	hangUp := hijacked("")
	dialTo := func(wrap func(net.Conn) net.Conn) func(*Options) {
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
	for _, tc := range []struct {
		name string
		url  string
		key  keys.MachinePublic
		mod  func(*Options)
		want string
	}{
		{"bad URL", "http://[::1", tskey.FromMachine(k.Public()), nil, "URL"},
		{"zero peer key", live.URL, keys.MachinePublic{}, nil, "zero machine or server key"},
		{"dial", live.URL, tskey.FromMachine(k.Public()), func(o *Options) {
			o.Dial = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("no route") }
		}, "dial 127.0.0.1"},
		{"deadline", live.URL, tskey.FromMachine(k.Public()), dialTo(func(c net.Conn) net.Conn { return deadlineFail{c} }), "deadline fault"},
		{"not 101", notFound.URL, tskey.FromMachine(k.Public()), nil, "404 Not Found"},
		{"wrong upgrade", wrongUpgrade.URL, tskey.FromMachine(k.Public()), nil, `upgraded to "lochness-control/1"`},
		{"hang up", hangUp.URL, tskey.FromMachine(k.Public()), nil, "upgrading at"},
		{"request write deadline", live.URL, tskey.FromMachine(k.Public()), dialTo(func(c net.Conn) net.Conn { return &faultConn{Conn: c, failWrite2: true} }), "write deadline fault"},
		{"request write", live.URL, tskey.FromMachine(k.Public()), dialTo(func(c net.Conn) net.Conn { return &faultConn{Conn: c, failWrite: 2} }), "sending the request"},
		{"read deadline", live.URL, tskey.FromMachine(k.Public()), dialTo(func(c net.Conn) net.Conn { return &faultConn{Conn: c, failRead2: true} }), "read deadline fault"},
		{"https, unknown CA", strings.Replace(newTLSPeer(t, k, nil).URL, "http:", "https:", 1), tskey.FromMachine(k.Public()), nil, "TLS with"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mods []func(*Options)
			if tc.mod != nil {
				mods = append(mods, tc.mod)
			}
			a := newSide(t, 1, mods...)
			got, err := a.link.feed(t.Context(), core.Link{Name: "f", PeerKey: tc.key, URL: tc.url, Prefix: fakePrefix})
			if got || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, err %v, want %q", got, err, tc.want)
			}
		})
	}
}

// newTLSPeer is fakePeer over TLS with a certificate for 127.0.0.1 from
// a new CA (returned in ca, if non-nil).
func newTLSPeer(t *testing.T, k key.MachinePrivate, ca **tlstest.CA) *httptest.Server {
	t.Helper()
	c := tlstest.NewCA(t, "link")
	plain := fakePeer(t, k, func(w *fw) { w.snapshot(fakeNode(1)) })
	srv := httptest.NewUnstartedServer(plain.Config.Handler)
	srv.TLS = c.ServerConfig("127.0.0.1")
	srv.StartTLS()
	t.Cleanup(srv.Close)
	if ca != nil {
		*ca = c
	}
	srv.URL = strings.Replace(srv.URL, "https:", "http:", 1) // callers pick the scheme
	return srv
}

// An https link verifies the peer's certificate against Options.TLS.
func TestP7_1_FeedOverTLS(t *testing.T) {
	k := key.NewMachine()
	var ca *tlstest.CA
	srv := newTLSPeer(t, k, &ca)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	a := newSide(t, 1, func(o *Options) { o.TLS = &tls.Config{RootCAs: roots} })
	l := linkFake(t, a, k, strings.Replace(srv.URL, "http:", "https:", 1))
	got, err := a.link.feed(t.Context(), l)
	if !got || err == nil || !strings.Contains(err.Error(), "EOF") || !a.logs.Has("1 imported") {
		t.Fatalf("feed over TLS: %v %v, logs %v", got, err, a.logs.Lines())
	}
}

// A URL without a port dials the scheme's.
func TestP7_1_DefaultPorts(t *testing.T) {
	var mu sync.Mutex
	var addrs []string
	a := newSide(t, 1, func(o *Options) {
		o.Dial = func(_ context.Context, _, addr string) (net.Conn, error) {
			mu.Lock()
			defer mu.Unlock()
			addrs = append(addrs, addr)
			return nil, errors.New("no")
		}
	})
	for _, u := range []string{"http://peer.example", "https://peer.example/"} {
		a.link.feed(t.Context(), core.Link{Name: "f", PeerKey: storetest.MachineKey(1), URL: u, Prefix: fakePrefix})
	}
	if fmt.Sprint(addrs) != "[peer.example:80 peer.example:443]" {
		t.Fatalf("dialed %v", addrs)
	}
}

// Close ends the responder's open feeds and waits for them.
func TestP7_1_CloseEndsFeeds(t *testing.T) {
	a, b := newSide(t, 1), newSide(t, 2)
	la := a.linkTo(t, "b", b)
	b.linkTo(t, "a", a)
	done := a.feedAsync(t.Context(), la)
	waitImported(t, a, "b", 1)
	b.link.Close()
	if err := <-done; err == nil {
		t.Fatal("the feed outlived the responder's Close")
	}
}

// keep redials with backoff and keeps the link's imports between feeds
// (the stale TTL drops them, in the core); a feed that ends at once resets neither the backoff nor the failure
// throttle (TestP7_1_KeepBackoff has the waits).
func TestP7_1_KeepRedials(t *testing.T) {
	k := key.NewMachine()
	srv := fakePeer(t, k, func(w *fw) { w.snapshot(fakeNode(1)) })
	a := newSide(t, 1)
	l := linkFake(t, a, k, srv.URL)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); a.link.keep(ctx, l) }()
	poll.Until(t, 5*time.Second, "a redial", func() bool { return a.logs.Has("redialing (failure 2)") }, func() string { return fmt.Sprint(a.logs.Lines()) })
	cancel()
	<-done
	if len(a.svc.Imported("f")) != 1 || !a.logs.Has("redialing (failure 1)") || !a.logs.Has("redialing (failure 2)") {
		t.Fatalf("imports %v, logs %v", a.svc.Imported("f"), a.logs.Lines())
	}
}

// failingStore fails Views while fail is set.
type failingStore struct {
	core.Store
	fail atomic.Bool
}

func (f *failingStore) View(ctx context.Context, fn func(core.Tx) error) error {
	if f.fail.Load() {
		return errors.New("store down")
	}
	return f.Store.View(ctx, fn)
}

// Run keeps one dialer per stored link: it starts one for a new link,
// redials with backoff, restarts it when the URL changes, stops it when
// the link goes, and stops them all with its ctx; a failing link list
// is logged and its recovery too.
func TestP7_1_Run(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := kclock.NewFake(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
		var mu sync.Mutex
		var dials []string
		fs := &failingStore{Store: storetest.NewMem()}
		svc := core.New(core.Deps{Store: fs, Clock: clk, Random: storetest.NewSeqRand(0)})
		if _, err := svc.Init(t.Context()); err != nil {
			t.Fatal(err)
		}
		var logs strings.Builder
		var lmu sync.Mutex
		logf := func(format string, args ...any) {
			lmu.Lock()
			defer lmu.Unlock()
			fmt.Fprintf(&logs, format+"\n", args...)
		}
		has := func(s string) bool { lmu.Lock(); defer lmu.Unlock(); return strings.Contains(logs.String(), s) }
		l := New(Options{Core: svc, Key: key.NewMachine(), Clock: clk, Logf: logf, Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			mu.Lock()
			defer mu.Unlock()
			dials = append(dials, addr)
			return nil, errors.New("unreachable")
		}})
		count := func() int { mu.Lock(); defer mu.Unlock(); return len(dials) }
		last := func() string { mu.Lock(); defer mu.Unlock(); return dials[len(dials)-1] }
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); l.Run(ctx) }()
		advance := func(d time.Duration) { clk.Advance(d); synctest.Wait() }
		synctest.Wait()
		if count() != 0 {
			t.Fatal("dialed with no link")
		}
		add := func(url string) {
			if _, err := svc.AddStaticLink(t.Context(), core.LinkOptions{Name: "f", PeerKey: storetest.MachineKey(1), URL: url, Prefix: fakePrefix}); err != nil {
				t.Fatal(err)
			}
		}
		add("http://one:1")
		advance(core.LinkPollInterval)
		if count() != 1 || last() != "one:1" || !has("link f: dial one:1: unreachable; redialing (failure 1)") {
			t.Fatalf("dials %v (%d), logs %s", last(), count(), logs.String())
		}
		advance(minRedial) // the backoff's first wait, and a poll
		if count() != 2 {
			t.Fatalf("no redial: %v", dials)
		}
		if err := svc.RemoveLink(t.Context(), "f"); err != nil {
			t.Fatal(err)
		}
		add("http://two:2")
		advance(core.LinkPollInterval)
		if last() != "two:2" {
			t.Fatalf("the changed URL was not dialed: %v", dials)
		}
		fs.fail.Store(true)
		advance(core.LinkPollInterval)
		fs.fail.Store(false)
		advance(core.LinkPollInterval)
		if !has("list links: store down (failure 1)") || !has("listing the links: recovered after 1 failures") {
			t.Fatalf("logs %s", logs.String())
		}
		if err := svc.RemoveLink(t.Context(), "f"); err != nil {
			t.Fatal(err)
		}
		advance(core.LinkPollInterval)
		n := count()
		advance(maxRedial)
		if count() != n {
			t.Fatalf("a removed link is still dialed: %v", dials)
		}
		add("http://three:3")
		advance(core.LinkPollInterval)
		cancel()
		<-done
	})
}

// Feed versions (wire.LinkVersion 2): a dialer listing no version this
// server speaks (a version 1 dialer lists none) gets one Refused frame,
// counted and logged; a version 1 responder's frames, and a refusal, end
// the dialer's feed with the reason.
func TestP7_3_FeedVersions(t *testing.T) {
	a, b := newSide(t, 1), newSide(t, 2)
	b.linkTo(t, "a", a)
	nc := handshake(t, b, a.key)
	if err := wire.WriteLinkRequest(nc, wire.RouteLinkFeed, wire.LinkFeedRequest{Versions: []int{1}}); err != nil {
		t.Fatal(err)
	}
	m, err := wire.ReadLinkMsg(nc)
	if err != nil || m.Refused != "unsupported link version" || b.link.Counters()["version_refused"] != 1 || !b.logs.Has("refused feed versions [1] (this server speaks 2)") {
		t.Fatalf("got %+v %v, counters %v, logs %v", m, err, b.link.Counters(), b.logs.Lines())
	}
	// The refusal cannot be written (a fresh side: the throttle logs
	// failures 1, 2, 4, ...).
	b = newSide(t, 2)
	b.linkTo(t, "a", a)
	pipeRequest(t, b, a.key, &deadlineConn{failWrite: 2}, wire.RouteLinkFeed, nil, false)
	if !b.logs.Has("refusing the feed: write deadline fault") {
		t.Fatalf("logs %v", b.logs.Lines())
	}

	k := key.NewMachine()
	for name, tc := range map[string]struct {
		script func(w *fw)
		want   string
	}{
		"version 1 responder": {func(w *fw) { w.nc.Write(frame(`{"v":1,"snapshot":{"nodes":[]}}`)) }, "version 1, want 2"},
		"refused": {func(w *fw) {
			wire.WriteLinkMsg(w.nc, wire.LinkMsg{V: wire.LinkVersion, Refused: "unsupported \u202elink version"})
		}, "the peer refused the feed: unsupported link version"},
	} {
		c := newSide(t, 3)
		srv := fakePeer(t, k, tc.script)
		if _, err := c.link.feed(t.Context(), linkFake(t, c, k, srv.URL)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A message out of step (a seq gap, a regression, another epoch) ends
// the feed, counted (resyncs); the imports stay for the redial's
// snapshot.
func TestP7_3_FeedResync(t *testing.T) {
	k := key.NewMachine()
	for name, script := range map[string]func(w *fw){
		"gap":        func(w *fw) { w.snapshot(fakeNode(1)); w.seq++; w.keepAlive() },
		"regression": func(w *fw) { w.snapshot(fakeNode(1)); w.seq -= 2; w.keepAlive() },
		"epoch": func(w *fw) {
			w.snapshot(fakeNode(1))
			wire.WriteLinkMsg(w.nc, wire.LinkMsg{V: wire.LinkVersion, Epoch: 8, Seq: w.seq + 1, KeepAlive: true})
		},
	} {
		a := newSide(t, 1)
		srv := fakePeer(t, k, script)
		got, err := a.link.feed(t.Context(), linkFake(t, a, k, srv.URL))
		if !got || !errors.Is(err, core.ErrLinkResync) || a.link.Counters()["resyncs"] != 1 || len(a.svc.Imported("f")) != 1 {
			t.Errorf("%s: %v %v, counters %v", name, got, err, a.link.Counters())
		}
	}
}

// A served feed's sink: Close closes the connection (what the core does
// to a stalled reader), and a Send after it fails.
func TestP7_3_FeedSinkClose(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()
	k := &feedSink{conn: server, timeout: time.Second}
	k.Close()
	if err := k.Send(wire.LinkMsg{V: wire.LinkVersion, Unlink: true}); err == nil {
		t.Fatal("a send after Close")
	}
}
