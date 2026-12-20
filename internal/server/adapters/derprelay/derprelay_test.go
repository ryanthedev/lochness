package derprelay

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go4.org/mem"
	"tailscale.com/derp"
	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
	"github.com/ryanthedev/lochness/internal/server/adapters/derprelay/derptest"
)

// env is a relay served over HTTP on loopback, admitting the keys in
// allowed like a store would: Admit reads the row, then (with a hold
// hook) may block before it answers with what it read.
type env struct {
	relay   *Relay
	url     string
	mu      sync.Mutex
	allowed map[keys.NodePublic]bool
	asked   map[keys.NodePublic]int // Admit calls per key
	hold    func(ctx context.Context, k keys.NodePublic)
	logs    strings.Builder
	admits  atomic.Int32
}

func newEnv(t *testing.T) *env { return newEnvKey(t, key.NewNode()) }

func newEnvKey(t *testing.T, k key.NodePrivate) *env { return newEnvOpts(t, Options{Key: k}) }

// newEnvOpts starts a relay with o, its Admit and Logf filled in.
func newEnvOpts(t *testing.T, o Options) *env {
	t.Helper()
	e := &env{allowed: map[keys.NodePublic]bool{}, asked: map[keys.NodePublic]int{}}
	o.Admit = e.admit
	o.Logf = func(format string, args ...any) {
		t.Logf(format, args...)
		e.mu.Lock()
		fmt.Fprintf(&e.logs, format+"\n", args...)
		e.mu.Unlock()
	}
	r, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	e.relay = r
	mux := http.NewServeMux()
	mux.Handle("/derp", r.Handler())
	srv := httptest.NewServer(mux)
	e.url = srv.URL + "/derp"
	t.Cleanup(func() { r.Close(); srv.Close() })
	return e
}

func (e *env) admit(ctx context.Context, k keys.NodePublic) bool {
	e.admits.Add(1)
	e.mu.Lock()
	e.asked[k]++
	ok, hold := e.allowed[k], e.hold
	e.mu.Unlock()
	if hold != nil {
		hold(ctx, k)
	}
	return ok
}

func (e *env) setHold(f func(context.Context, keys.NodePublic)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.hold = f
}

func (e *env) askedFor(k keys.NodePublic) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.asked[k]
}

func (e *env) logged(s string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return strings.Contains(e.logs.String(), s)
}

func (e *env) allow(k key.NodePrivate, ok bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.allowed[tskey.FromNode(k.Public())] = ok
}

// dial connects as k and waits for the admission verdict.
func (e *env) dial(t *testing.T, k key.NodePrivate, opts ...derp.ClientOpt) (*derptest.Client, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c, err := derptest.Dial(ctx, e.url, k, opts...)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c, c.Admitted()
}

func (e *env) mustDial(t *testing.T, k key.NodePrivate) *derptest.Client {
	t.Helper()
	e.allow(k, true)
	c, err := e.dial(t, k)
	if err != nil {
		t.Fatalf("registered key refused: %v", err)
	}
	return c
}

func TestDW_3_1_AdmitAndExchange(t *testing.T) {
	e := newEnv(t)
	a, b := key.NewNode(), key.NewNode()
	ca, cb := e.mustDial(t, a), e.mustDial(t, b)
	if err := ca.Send(b.Public(), []byte("hello b")); err != nil {
		t.Fatal(err)
	}
	src, data, err := cb.RecvPacket()
	if err != nil || src != a.Public() || string(data) != "hello b" {
		t.Fatalf("b received %v %q %v", src, data, err)
	}
	if err := cb.Send(a.Public(), []byte("hello a")); err != nil {
		t.Fatal(err)
	}
	if src, data, err := ca.RecvPacket(); err != nil || src != b.Public() || string(data) != "hello a" {
		t.Fatalf("a received %v %q %v", src, data, err)
	}
	if e.relay.PublicKey() != tskey.FromNode(e.relay.srv.PublicKey()) || e.relay.PublicKey().IsZero() {
		t.Fatal("PublicKey")
	}
}

func TestDW_3_1_UnregisteredRefused(t *testing.T) {
	e := newEnv(t)
	if _, err := e.dial(t, key.NewNode()); err == nil {
		t.Fatal("unregistered key admitted")
	}
	if e.admits.Load() != 1 {
		t.Fatalf("Admit asked %d times", e.admits.Load())
	}
}

// An admission callback that fails (here: answers after derpserver's 5 s
// admission timeout) refuses; a slow answer within it admits.
func TestDW_3_1_AdmitErrorRefuses(t *testing.T) {
	t.Parallel()
	k := key.NewNode()
	r, err := New(Options{Key: k, Admit: func(ctx context.Context, _ keys.NodePublic) bool {
		<-ctx.Done() // the callback fails: its context ends first
		return true
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	srv := httptest.NewServer(r.Handler())
	defer srv.Close()
	c, err := derptest.Dial(t.Context(), srv.URL+"/derp", key.NewNode())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Admitted(); err == nil {
		t.Fatal("admitted although the admission callback failed")
	}

	slow := newEnv(t)
	slow.relay.admit = func(ctx context.Context, k keys.NodePublic) bool {
		time.Sleep(300 * time.Millisecond)
		return slow.admit(ctx, k)
	}
	slow.mustDial(t, key.NewNode())
}

// A client presenting a mesh key it does not have gets normal admission
// and no mesh rights.
func TestWrongMeshKeyGetsNormalAdmission(t *testing.T) {
	e := newEnv(t)
	var mk [32]byte
	mk[0] = 1
	wrong := derp.MeshKey(key.DERPMeshFromRaw32(mem.B(mk[:])))
	if _, err := e.dial(t, key.NewNode(), wrong); err == nil {
		t.Fatal("unregistered client with a mesh key admitted")
	}
	victim := e.mustDial(t, key.NewNode())
	k := key.NewNode()
	e.allow(k, true)
	c, err := e.dial(t, k, wrong)
	if err != nil {
		t.Fatalf("registered client with a wrong mesh key refused: %v", err)
	}
	// Its ClosePeer is refused: the server drops the sender, not the target.
	if err := c.ClosePeer(victim.PublicKey()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.WaitClosed(5 * time.Second); err != nil {
		t.Fatalf("non-mesh ClosePeer sender kept: %v", err)
	}
	if _, err := victim.WaitClosed(300 * time.Millisecond); !errors.Is(err, derptest.ErrStillOpen) {
		t.Fatal("non-mesh ClosePeer closed its target")
	}
}

func TestDW_3_2_EvictRightAfterStart(t *testing.T) {
	start := time.Now()
	e := newEnv(t)
	k := key.NewNode()
	c := e.mustDial(t, k)
	if since := time.Since(start); since > time.Second {
		t.Fatalf("Evict issued %v after the relay started; want within 1 s", since)
	}
	e.relay.Evict(tskey.FromNode(k.Public()))
	took, err := c.WaitClosed(time.Second)
	if err != nil {
		t.Fatalf("not evicted within 1 s: %v", err)
	}
	t.Logf("Evict issued %v after the relay started; closed %v later", time.Since(start)-took, took)
	e.allow(k, false) // deleted: a reconnect is refused
	if _, err := e.dial(t, k); err == nil {
		t.Fatal("evicted key reconnected")
	}
}

// Evicting closes every connection of the key and no other.
func TestEvictClosesEveryConnectionOfKey(t *testing.T) {
	e := newEnv(t)
	k, other := key.NewNode(), key.NewNode()
	c1, c2, keep := e.mustDial(t, k), e.mustDial(t, k), e.mustDial(t, other)
	e.relay.Evict(tskey.FromNode(k.Public()))
	for _, c := range []*derptest.Client{c1, c2} {
		if _, err := c.WaitClosed(time.Second); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := keep.WaitClosed(200 * time.Millisecond); !errors.Is(err, derptest.ErrStillOpen) {
		t.Fatal("another key's connection was closed")
	}
}

func TestDW_3_3_TwoInstances(t *testing.T) {
	e1, e2 := newEnv(t), newEnv(t)
	a, b := key.NewNode(), key.NewNode()
	e1.allow(a, true)
	e2.allow(b, true)
	for _, tc := range []struct {
		e    *env
		k    key.NodePrivate
		want bool
	}{{e1, a, true}, {e1, b, false}, {e2, b, true}, {e2, a, false}} {
		_, err := tc.e.dial(t, tc.k)
		if (err == nil) != tc.want {
			t.Errorf("admitted=%v, want %v", err == nil, tc.want)
		}
	}
}

// settleGoroutines waits up to 2 s for the goroutine count to fall to n.
func settleGoroutines(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > n && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if g := runtime.NumGoroutine(); g > n {
		buf := make([]byte, 1<<20)
		t.Fatalf("%d goroutines, want at most %d:\n%s", g, n, buf[:runtime.Stack(buf, true)])
	}
}

func TestDW_3_3_Close(t *testing.T) {
	var pipesMade atomic.Int32
	saved := newPipe
	newPipe = func() (net.Conn, net.Conn, error) { pipesMade.Add(1); return saved() }
	defer func() { newPipe = saved }()
	http.DefaultClient.CloseIdleConnections()
	before := runtime.NumGoroutine()
	k := key.NewNode()
	allowed := map[keys.NodePublic]bool{}
	var mu sync.Mutex
	admit := func(_ context.Context, n keys.NodePublic) bool { mu.Lock(); defer mu.Unlock(); return allowed[n] }
	r, err := New(Options{Key: k, Admit: admit})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(Options{Key: k, Admit: admit}); err == nil || !strings.Contains(err.Error(), "already open") {
		t.Fatalf("New with an open relay's key: %v", err)
	}
	srv := httptest.NewServer(r.Handler())
	var clients []*derptest.Client
	for range 3 {
		ck := key.NewNode()
		mu.Lock()
		allowed[tskey.FromNode(ck.Public())] = true
		mu.Unlock()
		c, err := derptest.Dial(t.Context(), srv.URL+"/derp", ck)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Admitted(); err != nil {
			t.Fatal(err)
		}
		clients = append(clients, c)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	for _, c := range clients {
		if _, err := c.WaitClosed(time.Second); err != nil {
			t.Fatalf("client kept after Close: %v", err)
		}
	}
	if err := r.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	r.Evict(tskey.FromNode(clients[0].PublicKey())) // no-op, no panic
	resp, err := http.Get(srv.URL + "/derp")
	if err != nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("request after Close: %v %v", resp, err)
	}
	resp.Body.Close()
	srv.Close()
	http.DefaultClient.CloseIdleConnections()
	settleGoroutines(t, before)
	time.Sleep(2 * meshRetry)          // a reconnect would have happened by now
	if n := pipesMade.Load(); n != 1 { // the refused second New made none
		t.Fatalf("%d mesh pipes made; the closed relay reconnected", n)
	}

	// The same key registers again and admits its nodes.
	e := newEnvKey(t, k)
	e.mustDial(t, key.NewNode())
}

func TestHandlerRefusesOtherUpgrades(t *testing.T) {
	e := newEnv(t)
	for _, up := range []string{"", "websocket"} {
		req, _ := http.NewRequest("GET", e.url, nil)
		if up != "" {
			req.Header.Set("Upgrade", up)
			req.Header.Set("Connection", "Upgrade")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUpgradeRequired {
			t.Errorf("Upgrade %q: %s", up, resp.Status)
		}
	}
	// A writer that cannot hijack gets derpserver's 500.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/derp", nil)
	req.Header.Set("Upgrade", "DERP")
	e.relay.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("unhijackable writer: %d", rec.Code)
	}
}

// fakeHijacker hands out one end of a pipe.
type fakeHijacker struct {
	http.ResponseWriter
	conn net.Conn
	err  error
}

func (f fakeHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return f.conn, nil, f.err
}

func TestTrackingWriter(t *testing.T) {
	e := newEnv(t)
	w := &trackingWriter{fakeHijacker{err: errors.New("boom")}, e.relay}
	if _, _, err := w.Hijack(); err == nil {
		t.Fatal("hijack error lost")
	}
	a, b := net.Pipe()
	defer b.Close()
	w = &trackingWriter{fakeHijacker{conn: a}, e.relay}
	c, _, err := w.Hijack()
	if err != nil {
		t.Fatal(err)
	}
	if c.(interface{ NetConn() net.Conn }).NetConn() != a {
		t.Fatal("NetConn")
	}
	e.relay.Close() // closes the tracked connection
	if _, err := b.Write([]byte{1}); err == nil {
		t.Fatal("tracked connection open after Close")
	}
	a2, b2 := net.Pipe()
	defer b2.Close()
	w = &trackingWriter{fakeHijacker{conn: a2}, e.relay}
	if _, _, err := w.Hijack(); !errors.Is(err, errClosed) {
		t.Fatalf("hijack after Close: %v", err)
	}
	if _, err := b2.Write([]byte{1}); err == nil {
		t.Fatal("connection hijacked after Close left open")
	}
}

// answerWith makes relay r's admission answer f's response.
func answerWith(t *testing.T, r *Relay, f func(*http.Request) (*http.Response, error)) {
	t.Helper()
	tableMu.Lock()
	table[r.host] = f
	tableMu.Unlock()
}

func response(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Status: http.StatusText(status), Body: io.NopCloser(strings.NewReader(body))}
}

func TestDW_3_4_AdmissionAnswersRefuse(t *testing.T) {
	e := newEnv(t)
	k := key.NewNode()
	e.allow(k, true)
	for name, f := range map[string]func(*http.Request) (*http.Response, error){
		"non-200": func(*http.Request) (*http.Response, error) { return response(500, `{"Allow":true}`), nil },
		"error":   func(*http.Request) (*http.Response, error) { return nil, errors.New("down") },
		"oversized": func(*http.Request) (*http.Response, error) {
			return response(200, `{"Allow":true`+strings.Repeat(" ", 5<<10)+`}`), nil
		},
		"not JSON": func(*http.Request) (*http.Response, error) { return response(200, `allow`), nil },
		"deny":     func(*http.Request) (*http.Response, error) { return response(200, `{"Allow":false}`), nil },
	} {
		answerWith(t, e.relay, f)
		if _, err := e.dial(t, k); err == nil {
			t.Errorf("%s: admitted", name)
		}
	}
	// The real answer admits again; an unknown host refuses.
	answerWith(t, e.relay, e.relay.answer)
	e.mustDial(t, k)
	unregister(e.relay.host)
	if _, err := e.dial(t, k); err == nil {
		t.Error("admitted with the relay missing from the dispatch table")
	}
	answerWith(t, e.relay, e.relay.answer)
}

func TestAnswerRefusesBadRequests(t *testing.T) {
	e := newEnv(t)
	k := key.NewNode()
	e.allow(k, true)
	if _, err := e.relay.answer(&http.Request{}); err == nil {
		t.Fatal("request without a body answered")
	}
	req := httptest.NewRequest("POST", "/", strings.NewReader("{"))
	if _, err := e.relay.answer(req); err == nil {
		t.Fatal("bad JSON answered")
	}
	// A zero key is never admitted, without asking Admit.
	req = httptest.NewRequest("POST", "/", strings.NewReader(`{"NodePublic":"nodekey:`+strings.Repeat("0", 64)+`"}`))
	resp, err := e.relay.answer(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if !bytes.Contains(body, []byte(`"Allow":false`)) || e.admits.Load() != 0 {
		t.Fatalf("zero key: %s, Admit asked %d times", body, e.admits.Load())
	}
	// The mirrored request decodes what derpserver sends.
	req = httptest.NewRequest("POST", "/", strings.NewReader(`{"NodePublic":"`+mustText(k.Public())+`","Source":"192.0.2.1"}`))
	resp, _ = e.relay.answer(req)
	body, _ = io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !bytes.Contains(body, []byte(`"Allow":true`)) {
		t.Fatalf("registered key: %d %s", resp.StatusCode, body)
	}
}

func mustText(k key.NodePublic) string {
	b, _ := k.MarshalText()
	return string(b)
}

func TestNewRefusals(t *testing.T) {
	if _, err := New(Options{Key: key.NewNode()}); err == nil {
		t.Fatal("nil Admit accepted")
	}
	if _, err := New(Options{Admit: func(context.Context, keys.NodePublic) bool { return true }}); err == nil {
		t.Fatal("zero key accepted")
	}
}

type notTransport struct{ http.RoundTripper }

func TestRegisterNeedsHTTPTransport(t *testing.T) {
	tableMu.Lock()
	saved := registered
	registered = false
	tableMu.Unlock()
	defaultTransport = func() http.RoundTripper { return notTransport{} }
	defer func() {
		defaultTransport = func() http.RoundTripper { return http.DefaultTransport }
		tableMu.Lock()
		registered = saved
		tableMu.Unlock()
	}()
	if _, err := New(Options{Key: key.NewNode(), Admit: func(context.Context, keys.NodePublic) bool { return true }}); err == nil ||
		!strings.Contains(err.Error(), "not an *http.Transport") {
		t.Fatalf("New with a replaced DefaultTransport: %v", err)
	}
}

func TestAdmitTransportUnknownHost(t *testing.T) {
	req, _ := http.NewRequest("POST", admitScheme+"://nobody/admit", strings.NewReader("{}"))
	if _, err := (admitTransport{}).RoundTrip(req); err == nil {
		t.Fatal("unknown host answered")
	}
	req.Body = nil
	if _, err := (admitTransport{}).RoundTrip(req); err == nil {
		t.Fatal("unknown host answered")
	}
}
