package httpapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/poll"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

func TestKey(t *testing.T) {
	e := newEnv(t, Options{})
	ts := httptest.NewServer(e.s.Handler())
	defer ts.Close()
	resp, err := http.Get(ts.URL + wire.KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var sk wire.ServerKey
	if err := json.NewDecoder(resp.Body).Decode(&sk); err != nil || sk.MachineKey != machineOf(e.key) ||
		resp.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("GET /key: %+v %v %v", sk, err, resp.Header)
	}
	resp, err = http.Post(ts.URL+wire.KeyPath, "text/plain", nil)
	if err != nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /key: %v %v", resp.Status, err)
	}
	resp.Body.Close()
}

// failingWriter is a ResponseWriter whose body writes fail.
type failingWriter struct{ *httptest.ResponseRecorder }

func (failingWriter) Write([]byte) (int, error) { return 0, errFault }

func TestKeyWriteErrorIsLogged(t *testing.T) {
	e := newEnv(t, Options{})
	e.s.Handler().ServeHTTP(failingWriter{httptest.NewRecorder()}, httptest.NewRequest(http.MethodGet, wire.KeyPath, nil))
	if !e.logs.Has("/key: " + errFault.Error()) {
		t.Fatalf("logs %q", e.logs.Lines())
	}
}

func TestHandleMountsExtraHandler(t *testing.T) {
	e := newEnv(t, Options{})
	e.s.Handle("/derp", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "derp") }))
	rec := httptest.NewRecorder()
	e.s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/derp", nil))
	if rec.Body.String() != "derp" {
		t.Fatalf("got %q", rec.Body.String())
	}
}

// The control channel end to end over a real listener: register with
// the pre-auth key, then map; the core recorded the machine key the
// handshake authenticated.
func TestRegisterAndMap(t *testing.T) {
	e := newEnv(t, Options{})
	ts := httptest.NewServer(e.s.Handler())
	defer ts.Close()
	machine := key.NewMachine()
	nc, err := dialUpgrade(t, ts.Listener.Addr().String(), machine, e.key.Public())
	if err != nil {
		t.Fatal(err)
	}
	if nc.Peer() != e.key.Public() {
		t.Fatal("handshake with the wrong server key")
	}
	req := registerReq(1, e.authKey)
	resp := call(t, nc, wire.RouteRegister, req)
	var rr wire.RegisterResponse
	if err := json.Unmarshal(resp.Body, &rr); err != nil || resp.Route != wire.RouteRegister || resp.V != wire.Version || !rr.Authorized || len(rr.Addresses) != 2 {
		t.Fatalf("register: %+v %+v %v", resp, rr, err)
	}
	ns, _ := e.core.ListNodes(context.Background())
	if len(ns) != 1 || ns[0].Machine != machineOf(machine) {
		t.Fatalf("nodes %+v, want machine %s", ns, machineOf(machine))
	}

	nc, err = dialUpgrade(t, ts.Listener.Addr().String(), machine, e.key.Public())
	if err != nil {
		t.Fatal(err)
	}
	ep := mustAddrPort("192.0.2.1:41641")
	resp = call(t, nc, wire.RouteMap, wire.MapRequest{DiscoKey: testDisco, NodeKey: req.NodeKey, Endpoints: []netip.AddrPort{ep}})
	var mr wire.MapResponse
	if err := json.Unmarshal(resp.Body, &mr); err != nil || resp.Error != "" || mr.Self.NodeKey != req.NodeKey ||
		len(mr.Self.Endpoints) != 1 || mr.Self.Endpoints[0] != ep || len(mr.OverlayPrefixes) == 0 {
		t.Fatalf("map: %+v %+v %v", resp, mr, err)
	}
	// One call per connection: the server closes after the response.
	if _, err := nc.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection still open after the response")
	}
}

// DW-6.2: an unknown route, a version mismatch, an oversized or malformed
// request and bad bodies are answered with an error and change nothing;
// a machine that never registered gets wire.ErrNotAuthorized on "map".
func TestDW_6_2_RejectedRequests(t *testing.T) {
	e := newEnv(t, Options{})
	ts := httptest.NewServer(e.s.Handler())
	defer ts.Close()
	addr := ts.Listener.Addr().String()
	registered := key.NewMachine()
	nc, err := dialUpgrade(t, addr, registered, e.key.Public())
	if err != nil {
		t.Fatal(err)
	}
	if r := call(t, nc, wire.RouteRegister, registerReq(1, e.authKey)); r.Error != "" {
		t.Fatal(r.Error)
	}
	before := e.snapshot(t)

	raw := func(frame []byte) wire.Response {
		nc, err := dialUpgrade(t, addr, registered, e.key.Public())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := nc.Write(frame); err != nil {
			t.Fatal(err)
		}
		resp, err := wire.ReadResponse(nc)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	frame := func(body string) []byte {
		return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
	}
	cases := map[string]struct {
		frame     []byte
		route, in string // in: substring of Error
	}{
		"unknown route":    {frame(`{"v":1,"route":"dump","body":{}}`), "dump", "unknown route"},
		"version mismatch": {frame(`{"v":2,"route":"map","body":{}}`), "map", "unsupported protocol version 2 (this server speaks 1)"},
		"oversized":        {binary.BigEndian.AppendUint32(nil, wire.MaxRequestSize+1), "", "request too large"},
		"malformed":        {frame(`{"v":1,"route":`), "", "malformed request"},
		"register body":    {frame(`{"v":1,"route":"register","body":[1]}`), "register", "malformed register request"},
		"map body":         {frame(`{"v":1,"route":"map"}`), "map", "malformed map request"},
		"invalid register": {frame(`{"v":1,"route":"register","body":{}}`), "register", "invalid request"},
		// Plan 2 serves streams; a stream naming another machine's node key
		// is refused like a one-shot map (DW-1.11).
		"foreign stream":   {frame(`{"v":1,"route":"map","body":{"node_key":"` + registerReq(9, "").NodeKey.String() + `","disco_key":"` + testDisco.String() + `","stream":true}}`), "map", wire.ErrNotAuthorized},
		"foreign node key": {frame(`{"v":1,"route":"map","body":{"node_key":"` + registerReq(9, "").NodeKey.String() + `","disco_key":"` + testDisco.String() + `"}}`), "map", wire.ErrNotAuthorized},
		"refused auth key": {frame(`{"v":1,"route":"register","body":{"node_key":"` + registerReq(7, "").NodeKey.String() + `","disco_key":"` + testDisco.String() + `","auth_key":"lnauth-x"}}`), "register", ""},
		"zero disco key":   {frame(`{"v":1,"route":"map","body":{"node_key":"` + registerReq(9, "").NodeKey.String() + `"}}`), "map", "a disco key is required"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			resp := raw(tc.frame)
			if resp.Route != tc.route || !strings.Contains(resp.Error, tc.in) || resp.Error != "" && resp.Body != nil {
				t.Fatalf("got %+v", resp)
			}
			if tc.in == "" { // a refused registration is a body, not an error
				var rr wire.RegisterResponse
				if json.Unmarshal(resp.Body, &rr) != nil || rr.Authorized || rr.Error == "" {
					t.Fatalf("register refusal %+v", rr)
				}
			}
			if after := e.snapshot(t); after != before {
				t.Fatalf("store changed:\n%s\n%s", before, after)
			}
		})
	}

	// A fresh machine key that never registered.
	nc, err = dialUpgrade(t, addr, key.NewMachine(), e.key.Public())
	if err != nil {
		t.Fatal(err)
	}
	if r := call(t, nc, wire.RouteMap, wire.MapRequest{DiscoKey: testDisco, NodeKey: registerReq(1, "").NodeKey}); r.Error != wire.ErrNotAuthorized || r.Body != nil {
		t.Fatalf("unregistered map: %+v", r)
	}
	if after := e.snapshot(t); after != before {
		t.Fatal("unregistered map changed the store")
	}
	// DW-1.11: the same machine asking for a stream gets the envelope,
	// never enters the hub, and the store stays as it was.
	nc, err = dialUpgrade(t, addr, key.NewMachine(), e.key.Public())
	if err != nil {
		t.Fatal(err)
	}
	if r := call(t, nc, wire.RouteMap, wire.MapRequest{DiscoKey: testDisco, NodeKey: registerReq(1, "").NodeKey, Stream: true}); r.Error != wire.ErrNotAuthorized || r.Body != nil {
		t.Fatalf("unregistered stream: %+v", r)
	}
	if after := e.snapshot(t); after != before || len(e.core.Streams()) != 0 {
		t.Fatalf("unregistered stream changed the store or entered the hub: %v", e.core.Streams())
	}
}

// failStore fails every transaction.
type failStore struct{ core.Store }

func (failStore) Update(context.Context, func(core.Tx) error) error { return errFault }

func TestCoreErrorsOnTheWire(t *testing.T) {
	t.Run("pool exhausted", func(t *testing.T) {
		e := newEnv(t, Options{}, func(d *core.Deps) { d.IPv4Pool = netip.MustParsePrefix("100.64.0.0/30") })
		ts := httptest.NewServer(e.s.Handler())
		defer ts.Close()
		var last wire.Response
		for i := range byte(3) {
			nc, err := dialUpgrade(t, ts.Listener.Addr().String(), key.NewMachine(), e.key.Public())
			if err != nil {
				t.Fatal(err)
			}
			last = call(t, nc, wire.RouteRegister, registerReq(i, e.authKey))
		}
		if last.Error != "the server's address pool is exhausted" {
			t.Fatalf("third registration in a /30: %+v", last)
		}
	})
	t.Run("store failure", func(t *testing.T) {
		e := newEnv(t, Options{}, func(d *core.Deps) { d.Store = failStore{storetest.NewMem()} })
		ts := httptest.NewServer(e.s.Handler())
		defer ts.Close()
		nc, err := dialUpgrade(t, ts.Listener.Addr().String(), key.NewMachine(), e.key.Public())
		if err != nil {
			t.Fatal(err)
		}
		if r := call(t, nc, wire.RouteMap, wire.MapRequest{DiscoKey: testDisco, NodeKey: registerReq(1, "").NodeKey}); r.Error != "internal server error" {
			t.Fatalf("got %+v", r)
		}
		// The line is logged after the reply is written (it names a
		// failed write too), so wait for the handler to close the
		// connection: it closes only after logging.
		waitServerClose(t, nc)
		if !e.logs.Has("map: core: map: " + errFault.Error()) {
			t.Fatalf("store error not logged: %q", e.logs.Lines())
		}
	})
}

// Requests refused before the upgrade are answered through the
// ResponseWriter, including a request placed where the handshake belongs.
func TestUpgradeRefusals(t *testing.T) {
	e := newEnv(t, Options{})
	msg1, _ := initiate(t, key.NewMachine(), e.key.Public())
	var reqJSON bytes.Buffer
	wire.WriteRequest(&reqJSON, wire.RouteMap, wire.MapRequest{DiscoKey: testDisco, NodeKey: registerReq(1, "").NodeKey})
	cases := map[string]struct {
		mod    func(http.Header)
		status int
	}{
		"no upgrade":          {func(h http.Header) { h.Del("Upgrade") }, http.StatusUpgradeRequired},
		"other protocol":      {func(h http.Header) { h.Set("Upgrade", "websocket") }, http.StatusUpgradeRequired},
		"no connection":       {func(h http.Header) { h.Del("Connection") }, http.StatusUpgradeRequired},
		"connection list":     {func(h http.Header) { h.Set("Connection", "keep-alive, Upgrade") }, http.StatusInternalServerError},
		"no handshake":        {func(h http.Header) { h.Del(wire.HandshakeHeader) }, http.StatusBadRequest},
		"not base64":          {func(h http.Header) { h.Set(wire.HandshakeHeader, "!!") }, http.StatusBadRequest},
		"short handshake":     {func(h http.Header) { h.Set(wire.HandshakeHeader, base64.StdEncoding.EncodeToString(msg1[:95])) }, http.StatusBadRequest},
		"request instead":     {func(h http.Header) { h.Set(wire.HandshakeHeader, base64.StdEncoding.EncodeToString(reqJSON.Bytes())) }, http.StatusBadRequest},
		"recorder: no hijack": {func(http.Header) {}, http.StatusInternalServerError},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, wire.ControlPath, nil)
			r.Header = upgradeHeader(msg1)
			tc.mod(r.Header)
			rec := httptest.NewRecorder() // no Hijacker: a valid request gets 500
			e.s.Handler().ServeHTTP(rec, r)
			if rec.Code != tc.status {
				t.Fatalf("status %d, want %d: %s", rec.Code, tc.status, rec.Body)
			}
			if tc.status == http.StatusUpgradeRequired && rec.Header().Get("Upgrade") != wire.UpgradeProtocol {
				t.Fatal("426 without an Upgrade header")
			}
		})
	}
	if !e.logs.Has("cannot hijack") {
		t.Fatalf("no hijack not logged: %q", e.logs.Lines())
	}
}

func TestHijackFailures(t *testing.T) {
	e := newEnv(t, Options{})
	msg1, _ := initiate(t, key.NewMachine(), e.key.Public())
	serve := func(w http.ResponseWriter) {
		r := httptest.NewRequest(http.MethodPost, wire.ControlPath, nil)
		r.Header = upgradeHeader(msg1)
		e.s.Handler().ServeHTTP(w, r)
	}
	h := newHijacker(nil)
	h.err = errFault
	serve(h)
	if !e.logs.Has("hijack: " + errFault.Error()) {
		t.Fatalf("hijack error not logged: %q", e.logs.Lines())
	}

	// Something left in the write buffer that cannot be flushed.
	srv, cli := net.Pipe()
	cli.Close()
	h = newHijacker(srv)
	h.brw.Writer = bufio.NewWriter(failingConn{srv})
	h.brw.WriteString("x")
	serve(h)
	if !e.logs.Has("flushing before the upgrade") {
		t.Fatalf("flush error not logged: %q", e.logs.Lines())
	}
	if _, err := srv.Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("conn not closed after the flush error: %v", err)
	}
	if len(e.s.slots) != 0 || len(e.s.conns) != 0 {
		t.Fatal("state left behind")
	}
}

type failingConn struct{ net.Conn }

// lenientDeadline ignores SetReadDeadline errors.
type lenientDeadline struct{ net.Conn }

func (c lenientDeadline) SetReadDeadline(t time.Time) error { c.Conn.SetReadDeadline(t); return nil }

func (failingConn) Write([]byte) (int, error) { return 0, errFault }

// DW-6.2: the drain wrapper returns what net/http had buffered on its
// first Read without reading the raw conn, then reads the raw conn.
func TestDW_6_2_DrainWrapper(t *testing.T) {
	raw := &countingConn{data: []byte("raw")}
	h := newHijacker(raw)
	h.brw.Reader = bufio.NewReader(strings.NewReader("buffered")) // a different source than raw
	h.brw.Reader.Peek(1)                                          // fill: everything is now buffered
	conn, err := hijack(h)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 64)
	n, err := conn.Read(b)
	if err != nil || string(b[:n]) != "buffered" || raw.reads != 0 {
		t.Fatalf("first read %q, %v, raw reads %d", b[:n], err, raw.reads)
	}
	n, err = conn.Read(b)
	if err != nil || string(b[:n]) != "raw" || raw.reads != 1 {
		t.Fatalf("second read %q, %v, raw reads %d", b[:n], err, raw.reads)
	}
}

// countingConn serves data once and counts reads.
type countingConn struct {
	net.Conn
	data  []byte
	reads int
}

func (c *countingConn) Read(p []byte) (int, error) {
	c.reads++
	n := copy(p, c.data)
	c.data = c.data[n:]
	return n, nil
}

// Faults on the upgraded connection end the call, are logged (one line,
// with the step; after the handshake with the machine and the route;
// %m in log is the machine's ShortString) and free the connection slot.
func TestCallFaults(t *testing.T) {
	cases := map[string]struct {
		wrap func(net.Conn) net.Conn
		run  func(t *testing.T, cli net.Conn, finish finishFunc)
		log  string
	}{
		"write deadline": {
			func(c net.Conn) net.Conn { return &faultConn{Conn: c, failWriteDeadline: true} },
			func(*testing.T, net.Conn, finishFunc) {}, "setting the write deadline: injected fault (failure 1)"},
		"101 write": {
			func(c net.Conn) net.Conn { return &faultConn{Conn: c, failWrite: true} },
			func(*testing.T, net.Conn, finishFunc) {}, "writing the 101: injected fault (failure 1)"},
		"msg2 write": {
			func(c net.Conn) net.Conn { return &faultConn{Conn: c, failWrite: true, writes: 1} },
			func(t *testing.T, cli net.Conn, _ finishFunc) { http.ReadResponse(bufio.NewReader(cli), nil) },
			"noise: handshake failed: writing message 2: injected fault (failure 1)"},
		"read deadline": {
			func(c net.Conn) net.Conn { return &faultConn{Conn: c, failReadDeadline: true} },
			func(t *testing.T, cli net.Conn, finish finishFunc) { handshake(cli, finish) },
			"machine %m: setting the request deadline: injected fault"},
		"client gone before the request": {
			// The read deadline is set while the client may already have
			// closed; ignore that error so the request read sees the EOF.
			func(c net.Conn) net.Conn { return lenientDeadline{c} },
			func(t *testing.T, cli net.Conn, finish finishFunc) {
				if _, err := handshake(cli, finish); err != nil {
					t.Error(err)
				}
				cli.Close()
			}, "machine %m: reading the request: EOF (failure 1)"},
		"response write deadline": {
			func(c net.Conn) net.Conn { return &faultConn{Conn: c, failWriteDeadline: true, writeDeadlines: 1} },
			func(t *testing.T, cli net.Conn, finish finishFunc) {
				nc, err := handshake(cli, finish)
				if err != nil {
					t.Error(err)
					return
				}
				wire.WriteRequest(nc, "dump", nil)
			}, `machine %m: route "dump": refused: unknown route; then setting the response write deadline: injected fault (refusal 1)`},
		"response write": {
			func(c net.Conn) net.Conn { return &faultConn{Conn: c, failWrite: true, writes: 2} }, // 101, msg2
			func(t *testing.T, cli net.Conn, finish finishFunc) {
				nc, err := handshake(cli, finish)
				if err != nil {
					t.Error(err)
					return
				}
				wire.WriteRequest(nc, "dump", nil)
			}, `machine %m: route "dump": refused: unknown route; then writing the "dump" response: injected fault (refusal 1)`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, Options{MaxConns: 1})
			srv, cli := net.Pipe()
			defer cli.Close()
			m := key.NewMachine()
			msg1, finish := initiate(t, m, e.key.Public())
			r := httptest.NewRequest(http.MethodPost, wire.ControlPath, nil)
			r.Header = upgradeHeader(msg1)
			done := make(chan struct{})
			go func() {
				defer close(done)
				e.s.Handler().ServeHTTP(newHijacker(tc.wrap(srv)), r)
			}()
			tc.run(t, cli, finish)
			waitDone(t, done, 5*time.Second, "handler")
			want := "httpapi: control from 192.0.2.1:1234: " + strings.ReplaceAll(tc.log, "%m", m.Public().ShortString())
			if !slices.Equal(e.logs.Lines(), []string{want}) || len(e.s.slots) != 0 || len(e.s.conns) != 0 {
				t.Fatalf("logs %q, slots %d, conns %d", e.logs.Lines(), len(e.s.slots), len(e.s.conns))
			}
		})
	}
}

func TestRespondRefusesBadMsg1(t *testing.T) {
	e := newEnv(t, Options{})
	srv, cli := net.Pipe()
	defer cli.Close()
	msg1, _ := initiate(t, key.NewMachine(), key.NewMachine().Public()) // for another server
	r := httptest.NewRequest(http.MethodPost, wire.ControlPath, nil)
	r.Header = upgradeHeader(msg1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.s.Handler().ServeHTTP(newHijacker(srv), r)
	}()
	br := bufio.NewReader(cli)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("%v %v", resp, err)
	}
	if _, err := br.ReadByte(); err != io.EOF { // no msg2: closed
		t.Fatalf("after a refused msg1: %v", err)
	}
	waitDone(t, done, 5*time.Second, "handler")
	if !e.logs.Has("noise: handshake failed") {
		t.Fatalf("logs %q", e.logs.Lines())
	}
}

// DW-6.4: request headers slower than ReadTimeout (ReadHeaderTimeout) get
// the connection closed.
func TestDW_6_4_SlowHeaders(t *testing.T) {
	e := newEnv(t, Options{ReadTimeout: 200 * time.Millisecond})
	addr, stop := serveOn(t, e)
	defer stop()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "GET /key HTTP/1.1\r\nHost: x\r\n") // and never the blank line
	start := time.Now()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = io.ReadAll(conn)
	if err != nil || time.Since(start) > 3*time.Second {
		t.Fatalf("slow headers: %v after %v", err, time.Since(start))
	}
}

// serveOn runs e.s.Serve on a loopback listener; stop cancels it and
// waits for Serve to return nil.
func serveOn(t *testing.T, e *env) (addr string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- e.s.Serve(ctx, ln) }()
	return ln.Addr().String(), func() {
		cancel()
		if err := <-errc; err != nil {
			t.Errorf("Serve: %v", err)
		}
	}
}

// DW-6.4: a client that completes the handshake but never sends its
// request is disconnected after ReadTimeout, and its slot is freed. (msg1
// travels in the header, so the server's handshake itself reads nothing:
// the request read is where a stalled handshake shows.)
func TestDW_6_4_StalledHandshake(t *testing.T) {
	e := newEnv(t, Options{ReadTimeout: 200 * time.Millisecond, MaxConns: 1})
	addr, stop := serveOn(t, e)
	defer stop()
	nc, err := dialUpgrade(t, addr, key.NewMachine(), e.key.Public())
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	nc.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := nc.Read(make([]byte, 1)); err == nil || time.Since(start) > 3*time.Second {
		t.Fatalf("stalled client: %v after %v", err, time.Since(start))
	}
	// The slot is free again: a new connection at the cap is served.
	var dialErr error
	poll.Until(t, 5*time.Second, "the slot to be freed", func() bool {
		nc, err := dialUpgrade(t, addr, key.NewMachine(), e.key.Public())
		if err == nil {
			nc.Close()
		}
		dialErr = err
		return err == nil
	}, func() string { return fmt.Sprintf("last dial: %v", dialErr) })
}

// DW-6.4: a client that sends its request and never reads the response
// is disconnected after WriteTimeout and its MaxConns slot is freed. The
// fake Hijacker's net.Pipe has no buffer, so the response write blocks
// until its deadline, like a full socket send buffer.
func TestDW_6_4_WriteTimeoutFreesSlot(t *testing.T) {
	e := newEnv(t, Options{WriteTimeout: 200 * time.Millisecond, MaxConns: 1})
	cli, finish, done := e.pipeCall(t, key.NewMachine())
	nc, err := handshake(cli, finish)
	if err != nil {
		t.Fatal(err)
	}
	if err := wire.WriteRequest(nc, wire.RouteMap, wire.MapRequest{DiscoKey: testDisco, NodeKey: registerReq(1, "").NodeKey}); err != nil {
		t.Fatal(err)
	}
	// Never read. The cap is reached meanwhile:
	r := httptest.NewRequest(http.MethodPost, wire.ControlPath, nil)
	msg1, _ := initiate(t, key.NewMachine(), e.key.Public())
	r.Header = upgradeHeader(msg1)
	rec := httptest.NewRecorder()
	e.s.Handler().ServeHTTP(rec, r)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("at the cap: %d", rec.Code)
	}
	waitDone(t, done, 5*time.Second, "stalled reader")
	if !e.logs.Has("i/o timeout") {
		t.Fatalf("logs %q", e.logs.Lines())
	}
	cli2, finish2, done2 := e.pipeCall(t, key.NewMachine())
	nc2, err := handshake(cli2, finish2)
	if err != nil {
		t.Fatalf("a new connection at the cap: %v", err)
	}
	if r := call(t, nc2, wire.RouteMap, wire.MapRequest{DiscoKey: testDisco, NodeKey: registerReq(1, "").NodeKey}); r.Error != wire.ErrNotAuthorized {
		t.Fatalf("got %+v", r)
	}
	waitDone(t, done2, 5*time.Second, "second call")
}

// DW-6.4: connections above MaxConns are refused, an upgraded connection
// holds its slot until it closes, and MaxConns 0 has no cap.
func TestDW_6_4_MaxConns(t *testing.T) {
	e := newEnv(t, Options{MaxConns: 2})
	var held []net.Conn
	var dones []chan struct{}
	for range 2 {
		cli, finish, done := e.pipeCall(t, key.NewMachine())
		if _, err := handshake(cli, finish); err != nil {
			t.Fatal(err)
		}
		held, dones = append(held, cli), append(dones, done)
	}
	refused := func() bool {
		msg1, _ := initiate(t, key.NewMachine(), e.key.Public())
		r := httptest.NewRequest(http.MethodPost, wire.ControlPath, nil)
		r.Header = upgradeHeader(msg1)
		rec := httptest.NewRecorder()
		e.s.Handler().ServeHTTP(rec, r)
		return rec.Code == http.StatusServiceUnavailable
	}
	if !refused() {
		t.Fatal("third connection over a cap of 2 was not refused")
	}
	held[0].Close() // the upgraded connection closes: its slot is freed
	waitDone(t, dones[0], 5*time.Second, "closed connection")
	cli, finish, done := e.pipeCall(t, key.NewMachine())
	if _, err := handshake(cli, finish); err != nil {
		t.Fatalf("after a slot was freed: %v", err)
	}
	cli.Close()
	held[1].Close()
	waitDone(t, done, 5*time.Second, "third")
	waitDone(t, dones[1], 5*time.Second, "second")

	e = newEnv(t, Options{}) // no cap
	for range 5 {
		cli, finish, _ := e.pipeCall(t, key.NewMachine())
		if _, err := handshake(cli, finish); err != nil {
			t.Fatalf("MaxConns 0: %v", err)
		}
	}
	if len(e.s.conns) != 5 {
		t.Fatalf("%d upgraded connections, want 5", len(e.s.conns))
	}
}

// DW-6.4: above PerIPRate a source gets 429 with Retry-After, on /key and
// on upgrades; the token comes back with (fake) time.
func TestDW_6_4_RateLimit(t *testing.T) {
	e := newEnv(t, Options{PerIPRate: 0.5}) // burst 1, a token every 2 s
	get := func(path, remote string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		if path == wire.ControlPath {
			r.Method = http.MethodPost
		}
		r.RemoteAddr = remote
		rec := httptest.NewRecorder()
		e.s.Handler().ServeHTTP(rec, r)
		return rec
	}
	if rec := get(wire.KeyPath, "192.0.2.1:1"); rec.Code != http.StatusOK {
		t.Fatalf("first: %d", rec.Code)
	}
	for _, path := range []string{wire.KeyPath, wire.ControlPath} {
		if rec := get(path, "192.0.2.1:2"); rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "2" {
			t.Fatalf("%s over the limit: %d Retry-After %q", path, rec.Code, rec.Header().Get("Retry-After"))
		}
	}
	if rec := get(wire.KeyPath, "192.0.2.2:1"); rec.Code != http.StatusOK {
		t.Fatalf("another source: %d", rec.Code)
	}
	e.clk.Advance(1500 * time.Millisecond)
	if rec := get(wire.KeyPath, "192.0.2.1:1"); rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "1" {
		t.Fatalf("0.5 s early: %d %q", rec.Code, rec.Header().Get("Retry-After"))
	}
	e.clk.Advance(500 * time.Millisecond)
	if rec := get(wire.KeyPath, "192.0.2.1:1"); rec.Code != http.StatusOK {
		t.Fatalf("after 2 s: %d", rec.Code)
	}
}

// DW-6.4: PerIPRate 0 (and NaN or negative) applies no limit.
func TestDW_6_4_RateLimitOff(t *testing.T) {
	for _, rate := range []float64{0, -1, nanRate()} {
		e := newEnv(t, Options{PerIPRate: rate})
		if e.s.limit != nil {
			t.Fatalf("rate %v: limiter on", rate)
		}
		for range 50 {
			rec := httptest.NewRecorder()
			e.s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, wire.KeyPath, nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("rate %v: %d", rate, rec.Code)
			}
		}
	}
}

func nanRate() float64 { var z float64; return z / z }

// DW-6.4: MaxTrackedIPs+1 sources never grow the table past
// MaxTrackedIPs (the extra one uses the overflow limiter), two IPv6
// addresses in one /64 share an entry, and an entry idle for
// LimiterIdleTTL is evicted.
func TestDW_6_4_LimiterTable(t *testing.T) {
	e := newEnv(t, Options{})
	l := newLimiters(1, 3, time.Minute, e.clk)
	for i, src := range []string{"192.0.2.1:1", "192.0.2.2:1", "[2001:db8:1:1::1]:1"} {
		if ok, _ := l.allow(src); !ok {
			t.Fatalf("source %d refused", i)
		}
	}
	if ok, _ := l.allow("[2001:db8:1:1::2]:9"); ok { // same /64, burst used
		t.Fatal("second address in a /64 got its own entry")
	}
	if ok, _ := l.allow("192.0.2.4:1"); !ok || len(l.table) != 3 { // overflow limiter
		t.Fatalf("fourth source: ok %v, table %d", ok, len(l.table))
	}
	for _, src := range []string{"192.0.2.5:1", "bogus", "[::ffff:192.0.2.6]:1"} { // all share overflow now
		if ok, _ := l.allow(src); ok || len(l.table) != 3 {
			t.Fatalf("%s: ok %v, table %d", src, ok, len(l.table))
		}
	}
	e.clk.Advance(30 * time.Second)
	l.allow("192.0.2.1:1") // keeps 192.0.2.1 fresh
	e.clk.Advance(30 * time.Second)
	if ok, _ := l.allow("[fe80::1%en0]:1"); !ok { // the sweep evicted the idle entries: room again
		t.Fatal("new source after eviction refused")
	}
	if _, kept := l.table[netip.MustParsePrefix("192.0.2.1/32")]; !kept || len(l.table) != 2 {
		t.Fatalf("after the sweep: %v", l.table)
	}
	if _, ok := l.table[netip.MustParsePrefix("fe80::/64")]; !ok {
		t.Fatalf("zoned address not keyed by its /64: %v", l.table)
	}
}

func TestSourceKey(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1:80":          "192.0.2.1/32",
		"[::ffff:192.0.2.1]:80": "192.0.2.1/32",
		"[2001:db8::1:2:3:4]:1": "2001:db8::/64",
		"[fe80::1%en0]:1":       "fe80::/64",
	} {
		k, ok := sourceKey(in)
		if !ok || k.String() != want {
			t.Fatalf("%s: %v %v, want %s", in, k, ok, want)
		}
	}
	if _, ok := sourceKey("@"); ok {
		t.Fatal("unparseable address keyed")
	}
}

func TestBurst(t *testing.T) {
	for r, want := range map[float64]int{0.1: 1, 1: 1, 2.5: 3, 10: 10, 1e300: 1<<31 - 1} {
		if got := max1(r); got != want {
			t.Fatalf("max1(%v) = %d, want %d", r, got, want)
		}
	}
}

func TestDefaults(t *testing.T) {
	e := newEnv(t, Options{PerIPRate: 1, Clock: nil})
	if e.s.readTimeout != DefaultTimeout || e.s.writeTimeout != DefaultTimeout || e.s.slots != nil ||
		e.s.limit.max != DefaultMaxTrackedIPs || e.s.limit.ttl != DefaultLimiterIdleTTL {
		t.Fatalf("defaults: %+v %+v", e.s, e.s.limit)
	}
	s := New(Options{PerIPRate: 1}) // nil Clock and Logf
	if s.limit == nil || s.logf == nil {
		t.Fatal("nil Clock or Logf not defaulted")
	}
	s.logf("discarded")
	s.limit.allow("192.0.2.1:1")
}

// Serve stops on ctx: upgraded connections are closed and Serve waits
// for their calls; it returns a listener error; a call that arrives
// after shutdown is closed at once.
func TestServeShutdown(t *testing.T) {
	e := newEnv(t, Options{})
	addr, stop := serveOn(t, e)
	nc, err := dialUpgrade(t, addr, key.NewMachine(), e.key.Public())
	if err != nil {
		t.Fatal(err)
	}
	stop() // returns only after the upgraded call ended
	nc.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := nc.Read(make([]byte, 1)); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("upgraded connection after shutdown: %v", err)
	}
	if len(e.s.conns) != 0 {
		t.Fatal("conns left")
	}
	// After shutdown a late handler cannot register its connection.
	srv, cli := net.Pipe()
	defer cli.Close()
	msg1, _ := initiate(t, key.NewMachine(), e.key.Public())
	r := httptest.NewRequest(http.MethodPost, wire.ControlPath, nil)
	r.Header = upgradeHeader(msg1)
	e.s.Handler().ServeHTTP(newHijacker(srv), r)
	if _, err := srv.Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("late connection not closed: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	if err := newEnv(t, Options{}).s.Serve(context.Background(), ln); err == nil || errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("Serve on a closed listener: %v", err)
	}
}

func TestPeerKeyIsTheHandshakeKey(t *testing.T) {
	// tskey round trip used by dispatch.
	k := key.NewMachine()
	if tskey.ToMachine(machineOf(k)) != k.Public() {
		t.Fatal("tskey round trip")
	}
}

// A handler mounted with Handle (the DERP relay at /derp) is under the
// same per-source rate limit as /key and /control, sharing each
// source's bucket with them.
func TestHandleIsRateLimited(t *testing.T) {
	e := newEnv(t, Options{PerIPRate: 0.5}) // burst 1
	e.s.Handle("/derp", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "derp") }))
	get := func(path, src string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.RemoteAddr = src
		e.s.Handler().ServeHTTP(rec, r)
		return rec
	}
	if rec := get("/derp", "192.0.2.7:1"); rec.Body.String() != "derp" {
		t.Fatalf("first /derp request: %d %q", rec.Code, rec.Body.String())
	}
	if rec := get("/derp", "192.0.2.7:2"); rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("second /derp request from the source: %d", rec.Code)
	}
	if rec := get(wire.KeyPath, "192.0.2.7:3"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("/key after /derp spent the bucket: %d", rec.Code)
	}
	if rec := get("/derp", "192.0.2.8:1"); rec.Body.String() != "derp" {
		t.Fatalf("another source limited: %d", rec.Code)
	}
}
