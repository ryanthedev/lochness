package linkapi

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/clock"
	"github.com/ryanthedev/lochness/internal/platform/noise"
	"github.com/ryanthedev/lochness/internal/platform/poll"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

// side is one server: a core on the in-memory store with one exported
// node (tag:x), and its Link served on a loopback httptest server.
type side struct {
	store core.Store
	svc   *core.Service
	key   key.MachinePrivate
	link  *Link
	srv   *httptest.Server
	pool  core.Pool
	logs  *logtest.Recorder
}

func (s *side) pub() keys.MachinePublic { return tskey.FromMachine(s.key.Public()) }

func newSide(t *testing.T, i int, mods ...func(*Options)) *side {
	t.Helper()
	return newSideDeps(t, i, nil, mods...)
}

// newSideDeps is newSide with the core's Deps adjusted by dm (nil =
// none).
func newSideDeps(t *testing.T, i int, dm func(*core.Deps), mods ...func(*Options)) *side {
	t.Helper()
	s := &side{store: storetest.NewMem(), key: key.NewMachine(), logs: &logtest.Recorder{}}
	d := core.Deps{Store: s.store, Clock: clock.Real{}, Random: rand.Reader, Logf: s.logs.Logf, LinkLocalEndpoints: true}
	if dm != nil {
		dm(&d)
	}
	s.svc = core.New(d)
	var err error
	if s.pool, err = s.svc.Init(t.Context()); err != nil {
		t.Fatal(err)
	}
	a := s.pool.IPv6.Addr().As16()
	a[15] = 1
	if err := s.store.Update(t.Context(), func(tx core.Tx) error {
		_, err := tx.InsertNode(core.Node{Machine: storetest.MachineKey(i), NodeKey: storetest.NodeKey(i), DiscoKey: storetest.DiscoKey(i), Name: "n",
			Tags: []string{"tag:x"}, Addresses: []netip.Prefix{netip.PrefixFrom(netip.AddrFrom16(a), 128)}})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// Every side is on loopback: the dial guard is off unless a test
	// turns it back on.
	o := Options{Core: s.svc, Key: s.key, Logf: s.logs.Logf, AllowPrivate: true}
	for _, m := range mods {
		m(&o)
	}
	s.link = New(o)
	mux := http.NewServeMux()
	mux.Handle("POST "+wire.LinkPath, s.link)
	s.srv = httptest.NewServer(mux)
	t.Cleanup(func() {
		s.srv.Close()
		s.link.Close()
	})
	return s
}

// linkTo stores a link named name on s to other, exporting tag:x.
func (s *side) linkTo(t *testing.T, name string, other *side) core.Link {
	t.Helper()
	l, err := s.svc.AddStaticLink(t.Context(), core.LinkOptions{Name: name, PeerKey: other.pub(), URL: other.srv.URL, Prefix: other.pool.IPv6})
	if err == nil {
		err = s.svc.SetLinkExports(t.Context(), name, []string{"tag:x"})
	}
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// feedAsync runs s's dialer for one feed of lk in the background.
func (s *side) feedAsync(ctx context.Context, lk core.Link) <-chan error {
	done := make(chan error, 1)
	go func() {
		_, err := s.link.feed(ctx, lk)
		done <- err
	}()
	return done
}

func waitImported(t *testing.T, s *side, name string, n int) {
	t.Helper()
	poll.Until(t, 5*time.Second, fmt.Sprintf("%d nodes imported over %s", n, name), func() bool { return len(s.svc.Imported(name)) == n },
		func() string { return fmt.Sprint(s.svc.Imported(name), s.logs.Lines()) })
}

// Two linked servers: each pulls the other's export; an unlink from one
// side drops the import on the other and ends its feed.
func TestP7_1_FeedBothWays(t *testing.T) {
	a, b := newSide(t, 1), newSide(t, 2)
	la, lb := a.linkTo(t, "b", b), b.linkTo(t, "a", a)
	da := a.feedAsync(t.Context(), la)
	db := b.feedAsync(t.Context(), lb)
	waitImported(t, a, "b", 1)
	waitImported(t, b, "a", 1)
	if got := a.svc.Imported("b")[0]; got.Name != "n.b" || !b.pool.IPv6.Contains(got.Addresses[0].Addr()) {
		t.Fatalf("a imported %+v", got)
	}
	if err := b.svc.RemoveLink(t.Context(), "a"); err != nil {
		t.Fatal(err)
	}
	if err := <-da; !errors.Is(err, errUnlinked) {
		t.Fatalf("a's feed after b unlinked: %v", err)
	}
	// b's own feed from a goes on until cancelled; a still links b.
	if err := a.svc.RemoveLink(t.Context(), "b"); err != nil {
		t.Fatal(err)
	}
	if err := <-db; !errors.Is(err, errUnlinked) {
		t.Fatalf("b's feed after a unlinked: %v", err)
	}
	if c := b.link.Counters(); c["feeds_served"] == 0 || c["dials"] != 1 {
		t.Fatalf("counters %v", c)
	}
}

// The dialer pins the peer key: a link naming another key never
// completes a handshake (the responder cannot open msg1).
func TestP7_1_WrongPeerKey(t *testing.T) {
	a, b := newSide(t, 1), newSide(t, 2)
	b.linkTo(t, "a", a)
	other := key.NewMachine()
	l, err := a.svc.AddStaticLink(t.Context(), core.LinkOptions{Name: "b", PeerKey: tskey.FromMachine(other.Public()), URL: b.srv.URL, Prefix: b.pool.IPv6})
	if err != nil {
		t.Fatal(err)
	}
	got, err := a.link.feed(t.Context(), l)
	if got || err == nil || !strings.Contains(err.Error(), "handshake with") {
		t.Fatalf("feed with the wrong key: %v %v", got, err)
	}
	poll.Until(t, 5*time.Second, "the responder's handshake failure", func() bool { return b.link.Counters()["handshake_failed"] == 1 },
		func() string { return fmt.Sprint(b.link.Counters()) })
	if a.svc.Imported("b") != nil {
		t.Fatal("imported without a handshake")
	}
}

// A server no link pins completes the handshake (any key can) and gets
// the connection closed with nothing sent.
func TestP7_1_UnknownPeerRefused(t *testing.T) {
	a, b := newSide(t, 1), newSide(t, 2)
	l := a.linkTo(t, "b", b) // b has no link to a
	got, err := a.link.feed(t.Context(), l)
	if got || err == nil || !strings.Contains(err.Error(), "closed the link before sending anything") {
		t.Fatalf("feed to a server that does not link back: %v %v", got, err)
	}
	poll.Until(t, 5*time.Second, "the refusal", func() bool { return b.link.Counters()["unknown_peer"] == 1 && b.logs.Has("no link has its key") },
		func() string { return fmt.Sprint(b.link.Counters(), b.logs.Lines()) })
}

// upgradeConn posts an upgrade to s's /link with msg1 and returns the
// connection after the 101 (with its reader).
func upgradeConn(t *testing.T, s *side, msg1 []byte) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(s.srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	req, _ := http.NewRequest("POST", s.srv.URL+wire.LinkPath, nil)
	req.Header.Set("Upgrade", wire.LinkUpgradeProtocol)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set(wire.HandshakeHeader, base64.StdEncoding.EncodeToString(msg1))
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade: %v %v", resp, err)
	}
	return conn, br
}

// A control-channel handshake (its prologue) replayed to /link fails:
// the transcripts are domain-separated.
func TestP7_1_ControlHandshakeReplayedToLink(t *testing.T) {
	b := newSide(t, 2)
	msg1, finish, err := noise.Initiate(noise.ClientOptions{Machine: key.NewMachine(), Server: b.key.Public(), Prologue: []byte(wire.NoisePrologue)})
	if err != nil {
		t.Fatal(err)
	}
	conn, br := upgradeConn(t, b, msg1)
	if _, err := finish(t.Context(), bufConn{conn, br}); err == nil {
		t.Fatal("a control handshake completed on /link")
	}
	poll.Until(t, 5*time.Second, "the handshake failure", func() bool { return b.link.Counters()["handshake_failed"] == 1 },
		func() string { return fmt.Sprint(b.link.Counters()) })
}

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// handshake upgrades to s's /link as a client with key k and returns the
// Noise transport.
func handshake(t *testing.T, s *side, k key.MachinePrivate) *noise.Conn {
	t.Helper()
	msg1, finish, err := noise.Initiate(noise.ClientOptions{Machine: k, Server: s.key.Public(), Prologue: []byte(wire.LinkPrologue)})
	if err != nil {
		t.Fatal(err)
	}
	conn, br := upgradeConn(t, s, msg1)
	nc, err := finish(t.Context(), bufConn{conn, br})
	if err != nil {
		t.Fatal(err)
	}
	return nc
}

// The responder takes one small, valid request: an oversized one, a
// malformed one, another route or version, and a dialer that sends data
// after it all end the connection.
func TestP7_1_ResponderRequests(t *testing.T) {
	a, b := newSide(t, 1), newSide(t, 2)
	b.linkTo(t, "a", a)
	big := binary.BigEndian.AppendUint32(nil, wire.MaxLinkRequestSize+1)
	for i, req := range [][]byte{big, frame(`{"v":1,"route":"\u0000"}`), frame(`{"v":1,"route":"relay"}`), frame(`{"v":2,"route":"feed"}`)} {
		nc := handshake(t, b, a.key)
		nc.Write(req)
		if _, err := io.ReadAll(nc); err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Logf("request %d: %v", i, err)
		}
		if got := b.link.Counters()["bad_request"]; got != uint64(i+1) {
			t.Fatalf("request %d: bad_request %d", i, got)
		}
	}
	// A valid request, then data: the feed ends.
	nc := handshake(t, b, a.key)
	if err := wire.WriteLinkRequest(nc, wire.RouteLinkFeed, feedReq); err != nil {
		t.Fatal(err)
	}
	if m, err := wire.ReadLinkMsg(nc); err != nil || m.Begin == nil {
		t.Fatalf("first frame %+v %v", m, err)
	}
	nc.Write([]byte("x"))
	for i := 0; ; i++ { // the rest of the snapshot may be on its way
		if _, err := wire.ReadLinkMsg(nc); err != nil {
			break
		}
		if i == 2 {
			t.Fatal("the feed went on after the dialer sent data")
		}
	}
	// A request that stalls hits the read deadline.
	b2 := newSide(t, 3, func(o *Options) { o.ReadTimeout = 50 * time.Millisecond })
	b2.linkTo(t, "a", a)
	nc = handshake(t, b2, a.key)
	if _, err := io.ReadAll(nc); err == nil {
		t.Logf("closed cleanly")
	}
	poll.Until(t, 5*time.Second, "the stalled request", func() bool { return b2.link.Counters()["bad_request"] == 1 },
		func() string { return fmt.Sprint(b2.link.Counters()) })
}

func frame(body string) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
}

// What ServeHTTP answers before any upgrade.
func TestP7_1_ResponderRefusals(t *testing.T) {
	a, b := newSide(t, 1), newSide(t, 2, func(o *Options) { o.MaxConns = 1 })
	b.linkTo(t, "a", a)
	post := func(h map[string]string) int {
		req, _ := http.NewRequest("POST", b.srv.URL+wire.LinkPath, nil)
		for k, v := range h {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	msg1 := base64.StdEncoding.EncodeToString(make([]byte, msg1Len))
	if c := post(map[string]string{}); c != http.StatusUpgradeRequired {
		t.Fatalf("no upgrade: %d", c)
	}
	if c := post(map[string]string{"Upgrade": wire.LinkUpgradeProtocol, "Connection": "keep-alive, Upgrade", wire.HandshakeHeader: "AAAA"}); c != http.StatusBadRequest {
		t.Fatalf("short msg1: %d", c)
	}
	// One slot, held by a linked peer that has not sent its request
	// (a stranger is closed at once): the next gets 503.
	conn, err := net.Dial("tcp", strings.TrimPrefix(b.srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	valid, _, err := noise.Initiate(noise.ClientOptions{Machine: a.key, Server: b.key.Public(), Prologue: []byte(wire.LinkPrologue)})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: x\r\nUpgrade: %s\r\nConnection: Upgrade\r\n%s: %s\r\n\r\n", wire.LinkPath, wire.LinkUpgradeProtocol,
		wire.HandshakeHeader, base64.StdEncoding.EncodeToString(valid))
	poll.Until(t, 5*time.Second, "the slot taken", func() bool { return len(b.link.slots) == 1 }, func() string { return "" })
	if c := post(map[string]string{"Upgrade": wire.LinkUpgradeProtocol, "Connection": "Upgrade", wire.HandshakeHeader: msg1}); c != http.StatusServiceUnavailable {
		t.Fatalf("over the cap: %d", c)
	}
	if b.link.Counters()["refused"] != 3 {
		t.Fatalf("counters %v", b.link.Counters())
	}
	// A ResponseWriter that cannot hijack (HTTP/2, a recorder).
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("POST", wire.LinkPath, nil)
	r.Header.Set("Upgrade", wire.LinkUpgradeProtocol)
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set(wire.HandshakeHeader, msg1)
	conn.Close()
	poll.Until(t, 5*time.Second, "the slot freed", func() bool { return len(b.link.slots) == 0 }, func() string { return "" })
	b.link.ServeHTTP(rec, r)
	if rec.Code != http.StatusInternalServerError || !b.logs.Has("cannot hijack") {
		t.Fatalf("recorder: %d, logs %v", rec.Code, b.logs.Lines())
	}
	// After Close, upgrades are refused.
	b.link.Close()
	c := newHijackRecorder()
	b.link.ServeHTTP(c, r)
	if !c.closed {
		t.Fatal("an upgrade after Close was not closed")
	}
}

// hijackRecorder hijacks to a pipe whose other end is dropped.
type hijackRecorder struct {
	*httptest.ResponseRecorder
	closed bool
	conn   net.Conn
	fail   error
}

func newHijackRecorder() *hijackRecorder {
	return &hijackRecorder{ResponseRecorder: httptest.NewRecorder()}
}

func (h *hijackRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h.fail != nil {
		return nil, nil, h.fail
	}
	c, other := net.Pipe()
	go io.Copy(io.Discard, other)
	h.conn = &closeConn{Conn: c, h: h}
	return h.conn, bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c)), nil
}

type closeConn struct {
	net.Conn
	h *hijackRecorder
}

func (c *closeConn) Close() error { c.h.closed = true; return c.Conn.Close() }

// A failing Hijack, a failing 101 write, and a failing deadline are
// logged through the throttle and end the connection.
func TestP7_1_ResponderUpgradeFailures(t *testing.T) {
	b := newSide(t, 2)
	msg1 := base64.StdEncoding.EncodeToString(make([]byte, msg1Len))
	r := httptest.NewRequest("POST", wire.LinkPath, nil)
	r.Header.Set("Upgrade", wire.LinkUpgradeProtocol)
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set(wire.HandshakeHeader, msg1)
	h := newHijackRecorder()
	h.fail = errors.New("no")
	b.link.ServeHTTP(h, r)
	if !b.logs.Has("hijack: no") {
		t.Fatalf("logs %v", b.logs.Lines())
	}
	b.link.respond(t.Context(), failConn{deadline: errors.New("deadline")}, nil, "x", func() {})
	b2 := newSide(t, 3)
	b2.link.respond(t.Context(), failConn{write: errors.New("write")}, nil, "x", func() {})
	if !b.logs.Has("setting the write deadline: deadline") || !b2.logs.Has("writing the 101: write") {
		t.Fatalf("logs %v %v", b.logs.Lines(), b2.logs.Lines())
	}
}

// failConn fails its deadlines or writes.
type failConn struct {
	net.Conn
	deadline, write error
}

func (f failConn) SetWriteDeadline(time.Time) error { return f.deadline }
func (f failConn) Write([]byte) (int, error)        { return 0, f.write }

// deadlineConn fails the nth SetReadDeadline or SetWriteDeadline call
// (1-based; 0 = never) of a pipe end.
type deadlineConn struct {
	net.Conn
	reads, writes       int
	failRead, failWrite int
	// noWrite: SetWriteDeadline succeeds without touching the pipe (so
	// the write after it fails on a closed pipe instead).
	noWrite   bool
	lastWrite time.Time // the last write deadline set
}

func (c *deadlineConn) SetReadDeadline(t time.Time) error {
	if c.reads++; c.reads == c.failRead {
		return errors.New("read deadline fault")
	}
	return c.Conn.SetReadDeadline(t)
}

func (c *deadlineConn) SetWriteDeadline(t time.Time) error {
	if c.writes++; c.writes == c.failWrite {
		return errors.New("write deadline fault")
	}
	c.lastWrite = t
	if c.noWrite {
		return nil
	}
	return c.Conn.SetWriteDeadline(t)
}

// respondPipe runs b's responder on one end of a pipe (wrapped by wrap)
// as client key k, completing the handshake and, with send, the request;
// it returns once the responder is done.
func respondPipe(t *testing.T, b *side, k key.MachinePrivate, c *deadlineConn, send bool) {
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
	br := bufio.NewReader(client)
	if _, err := http.ReadResponse(br, nil); err != nil {
		t.Fatal(err)
	}
	nc, err := finish(t.Context(), bufConn{client, br})
	if err == nil && send {
		if err = wire.WriteLinkRequest(nc, wire.RouteLinkFeed, feedReq); err == nil {
			io.Copy(io.Discard, nc)
		}
	}
	client.Close()
	<-done
}

// Deadline failures on the responder's connection end it, logged.
func TestP7_1_ResponderDeadlineFailures(t *testing.T) {
	a := newSide(t, 1)
	for _, tc := range []struct {
		c    *deadlineConn
		send bool
		want string
	}{
		{&deadlineConn{failRead: 1}, false, "setting the read deadline: read deadline fault"},
		{&deadlineConn{failRead: 2}, true, "clearing the read deadline: read deadline fault"},
		{&deadlineConn{failWrite: 2}, true, "feed: write deadline fault"},
	} {
		b := newSide(t, 2)
		b.linkTo(t, "a", a)
		respondPipe(t, b, a.key, tc.c, tc.send)
		if !b.logs.Has(tc.want) {
			t.Errorf("want %q in %v", tc.want, b.logs.Lines())
		}
	}
}

// A Connection header without the upgrade token is refused; a dialer
// whose ctx ends mid-feed closes its connection.
func TestP7_1_UpgradeTokenAndCancel(t *testing.T) {
	a, b := newSide(t, 1), newSide(t, 2)
	req, _ := http.NewRequest("POST", b.srv.URL+wire.LinkPath, nil)
	req.Header.Set("Upgrade", wire.LinkUpgradeProtocol)
	req.Header.Set("Connection", "keep-alive")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUpgradeRequired {
		t.Fatalf("no upgrade token: %d", resp.StatusCode)
	}
	la := a.linkTo(t, "b", b)
	b.linkTo(t, "a", a)
	ctx, cancel := context.WithCancel(t.Context())
	done := a.feedAsync(ctx, la)
	waitImported(t, a, "b", 1)
	cancel()
	if err := <-done; err == nil {
		t.Fatal("a cancelled feed ended without an error")
	}
}
