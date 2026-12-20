package control

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/noise"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
)

var (
	nodeKey  = keys.NodePublicFromRaw32([32]byte{2, 1})
	selfNode = wire.Node{ID: 1, Name: "a", NodeKey: nodeKey, Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}}
)

// fakeServer is a control server written against platform/noise and
// kernel/wire only (an adapter test cannot import httpapi).
type fakeServer struct {
	noiseKey  key.MachinePrivate // the key the handshake uses
	advertise key.MachinePublic  // what /key says

	mu         sync.Mutex
	keyStatus  int    // non-200: /key answers this
	keyBody    string // replaces the /key JSON when set
	limit      int    // this many 429s first (on either route)
	retryAfter string
	status     int    // non-zero: /control answers this instead of 101
	upgradeTo  string // the 101's Upgrade header ("" = the right one)
	oneWrite   bool   // 101 and msg2 in one Write
	hang       bool   // after the handshake, never answer
	raw        []byte // written instead of a response envelope
	answer     func(req wire.Request) (route string, body any, errText string)
	stream     func(nc *noise.Conn, req wire.Request) // serves the call instead of answer when set
	peers      []keys.MachinePublic                   // machine keys seen in handshakes
	keyFetches int
}

func newFakeServer(t *testing.T) (*fakeServer, string) {
	k := key.NewMachine()
	f := &fakeServer{noiseKey: k, advertise: k.Public()}
	ts := httptest.NewServer(f)
	t.Cleanup(ts.Close)
	return f, ts.URL
}

func (f *fakeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	limited := f.limit > 0
	if limited {
		f.limit--
	}
	f.mu.Unlock()
	if limited {
		if f.retryAfter != "" {
			w.Header().Set("Retry-After", f.retryAfter)
		}
		http.Error(w, "slow down", http.StatusTooManyRequests)
		return
	}
	switch r.URL.Path {
	case wire.KeyPath:
		f.mu.Lock()
		f.keyFetches++
		f.mu.Unlock()
		if f.keyStatus != 0 {
			http.Error(w, "no key here", f.keyStatus)
			return
		}
		if f.keyBody != "" {
			io.WriteString(w, f.keyBody)
			return
		}
		json.NewEncoder(w).Encode(wire.ServerKey{MachineKey: tskey.FromMachine(f.advertise)})
	case wire.ControlPath:
		f.serveControl(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeServer) serveControl(w http.ResponseWriter, r *http.Request) {
	if f.status != 0 {
		http.Error(w, "  busy right now  ", f.status)
		return
	}
	msg1, _ := base64.StdEncoding.DecodeString(r.Header.Get(wire.HandshakeHeader))
	raw, brw, _ := w.(http.Hijacker).Hijack()
	defer raw.Close()
	var conn net.Conn = &drain{raw, brw.Reader}
	if f.oneWrite {
		conn = &corked{Conn: conn}
	}
	up := f.upgradeTo
	if up == "" {
		up = wire.UpgradeProtocol
	}
	fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: %s\r\nConnection: Upgrade\r\n\r\n", up)
	nc, err := noise.Respond(r.Context(), conn, msg1, noise.ServerOptions{Key: f.noiseKey, Prologue: []byte(wire.NoisePrologue)})
	if err != nil {
		return
	}
	f.mu.Lock()
	f.peers = append(f.peers, tskey.FromMachine(nc.Peer()))
	f.mu.Unlock()
	req, err := wire.ReadRequest(nc)
	if err != nil {
		return
	}
	switch {
	case f.stream != nil:
		f.stream(nc, req)
	case f.hang:
		io.Copy(io.Discard, nc)
	case f.raw != nil:
		nc.Write(f.raw)
	default:
		route, body, errText := f.answer(req)
		wire.WriteResponse(nc, route, body, errText)
	}
}

// drain reads through r.
type drain struct {
	net.Conn
	r *bufio.Reader
}

func (d *drain) Read(p []byte) (int, error) { return d.r.Read(p) }

// corked holds the first Write and sends it with the second in one Write.
type corked struct {
	net.Conn
	held []byte
	done bool
}

func (c *corked) Write(b []byte) (int, error) {
	if c.done {
		return c.Conn.Write(b)
	}
	if c.held == nil {
		c.held = append([]byte{}, b...)
		return len(b), nil
	}
	c.done = true
	if _, err := c.Conn.Write(append(c.held, b...)); err != nil {
		return 0, err
	}
	return len(b), nil
}

// okAnswer answers register and map like a server that knows the node.
func okAnswer(req wire.Request) (string, any, string) {
	if req.Route == wire.RouteRegister {
		var rr wire.RegisterRequest
		json.Unmarshal(req.Body, &rr)
		return req.Route, wire.RegisterResponse{NodeID: 1, Addresses: selfNode.Addresses, Authorized: rr.AuthKey == "good"}, ""
	}
	return req.Route, wire.MapResponse{Self: selfNode}, ""
}

func newClient(t *testing.T, f *fakeServer, url string, o Options) (*Connector, core.ControlClient) {
	t.Helper()
	if o.Machine.IsZero() {
		o.Machine = key.NewMachine()
	}
	c := New(o)
	return c, c.Client(url, tskey.FromMachine(f.advertise))
}

// recordSleep replaces sleep for the test and records the waits.
func recordSleep(t *testing.T) *[]time.Duration {
	var waits []time.Duration
	old := sleep
	sleep = func(ctx context.Context, d time.Duration) error {
		waits = append(waits, d)
		return ctx.Err()
	}
	t.Cleanup(func() { sleep = old })
	return &waits
}

// DW-6.2: HTTP://Host:80/ and http://host are one server; other schemes
// and a missing host are refused. Plan 3 DW-2.6: https is accepted, kept
// distinct from http, its default port 443 dropped like 80 for http.
func TestDW_6_2_CanonicalURL(t *testing.T) {
	c := New(Options{Machine: key.NewMachine()})
	same := map[string]string{
		"HTTP://Host:80/":           "http://host",
		"http://host":               "http://host",
		"http://HOST:8080/":         "http://host:8080",
		"http://host:08080":         "http://host:8080",
		"http://[2001:DB8::1]:80/":  "http://[2001:db8::1]",
		"http://[2001:db8::1]:9000": "http://[2001:db8::1]:9000",
		"http://192.0.2.1:":         "http://192.0.2.1",
		"https://host":              "https://host",
		"HTTPS://Host:443/":         "https://host",
		"https://host:80":           "https://host:80",
		"http://host:443":           "http://host:443",
		"https://[2001:db8::1]:443": "https://[2001:db8::1]",
		"https://host:8443":         "https://host:8443",
	}
	for in, want := range same {
		if got, err := c.CanonicalURL(in); err != nil || got != want {
			t.Errorf("CanonicalURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := map[string]string{
		"ftp://host":        "the scheme must be http or https",
		"host:80":           "the scheme must be http or https",
		"https://host/x":    "only scheme, host and port",
		"https://host:0":    "invalid port",
		"http://":           "missing host",
		"http:///path":      "missing host",
		"http://u:p@host":   "user info",
		"http://host/x":     "only scheme, host and port",
		"http://host/?q":    "only scheme, host and port",
		"http://host?":      "only scheme, host and port",
		"http://host#f":     "only scheme, host and port",
		"http://host:0":     "invalid port",
		"http://host:65536": "invalid port",
		"http://host:x":     "server URL",
		"http://a b":        "server URL",
	}
	if _, err := c.CanonicalURL("http://u:secret@host"); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("password echoed: %v", err)
	}
	for in, want := range bad {
		if got, err := c.CanonicalURL(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("CanonicalURL(%q) = %q, %v; want error containing %q", in, got, err, want)
		}
	}
}

func TestRegisterAndMap(t *testing.T) {
	f, url := newFakeServer(t)
	f.answer = okAnswer
	machine := key.NewMachine()
	c, cl := newClient(t, f, url, Options{Machine: machine})
	k, err := c.FetchServerKey(context.Background(), url)
	if err != nil || k != tskey.FromMachine(f.advertise) {
		t.Fatalf("FetchServerKey: %v %v", k, err)
	}
	resp, err := cl.Register(context.Background(), wire.RegisterRequest{NodeKey: nodeKey, AuthKey: "good"})
	if err != nil || !resp.Authorized || resp.NodeID != 1 {
		t.Fatalf("Register: %+v %v", resp, err)
	}
	var got *wire.MapResponse
	err = cl.Map(context.Background(), wire.MapRequest{NodeKey: nodeKey}, func(m *wire.MapResponse) error { got = m; return nil })
	if err != nil || got == nil || got.Self.NodeKey != nodeKey {
		t.Fatalf("Map: %+v %v", got, err)
	}
	if len(f.peers) != 2 || f.peers[0] != tskey.FromMachine(machine.Public()) {
		t.Fatalf("server saw %v", f.peers)
	}
	stop := errors.New("stop")
	if err := cl.Map(context.Background(), wire.MapRequest{NodeKey: nodeKey}, func(*wire.MapResponse) error { return stop }); err != stop {
		t.Fatalf("onNetmap error: %v", err)
	}
}

// DW-6.2: a server that writes the 101 and msg2 in one Write (msg2 then
// sits in the client's bufio.Reader) still completes the handshake.
func TestDW_6_2_OneWrite101AndMsg2(t *testing.T) {
	f, url := newFakeServer(t)
	f.answer, f.oneWrite = okAnswer, true
	_, cl := newClient(t, f, url, Options{})
	if _, err := cl.Register(context.Background(), wire.RegisterRequest{NodeKey: nodeKey}); err != nil {
		t.Fatal(err)
	}
}

// DW-6.2: a pin that does not match the server's /key: the handshake
// fails, /key is re-fetched and offers another well-formed key.
func TestDW_6_2_ServerKeyChanged(t *testing.T) {
	f, url := newFakeServer(t)
	f.answer = okAnswer
	pinned := tskey.FromMachine(key.NewMachine().Public())
	cl := New(Options{Machine: key.NewMachine()}).Client(url, pinned)
	_, err := cl.Register(context.Background(), wire.RegisterRequest{NodeKey: nodeKey})
	var e core.ServerKeyChangedError
	if !errors.Is(err, core.ErrServerKeyChanged) || !errors.As(err, &e) ||
		e.Pinned != pinned || e.Offered != tskey.FromMachine(f.advertise) {
		t.Fatalf("got %v (%+v)", err, e)
	}
}

// DW-6.2: a rejected handshake while /key still offers the pin is a
// retryable error, not a key change; so is one whose /key check fails or
// offers a key that is not well-formed.
func TestDW_6_2_HandshakeRejectedKeyUnchanged(t *testing.T) {
	f, url := newFakeServer(t)
	f.answer = okAnswer
	f.noiseKey = key.NewMachine() // the handshake fails, /key still says advertise
	_, cl := newClient(t, f, url, Options{})
	_, err := cl.Register(context.Background(), wire.RegisterRequest{NodeKey: nodeKey})
	if err == nil || errors.Is(err, core.ErrServerKeyChanged) || errors.Is(err, core.ErrNotAuthorized) ||
		!errors.Is(err, noise.ErrHandshake) || !strings.Contains(err.Error(), "still offers the pinned key") || f.keyFetches != 1 {
		t.Fatalf("got %v after %d /key fetches", err, f.keyFetches)
	}
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"key check fails", http.StatusInternalServerError, ""},
		{"zero key", 0, `{"machine_key":"mkey:` + strings.Repeat("0", 64) + `"}`},
		{"not a key", 0, `{"machine_key":"nodekey:00"}`},
	} {
		f.keyStatus, f.keyBody = tc.status, tc.body
		_, err := cl.Register(context.Background(), wire.RegisterRequest{NodeKey: nodeKey})
		if err == nil || errors.Is(err, core.ErrServerKeyChanged) || !strings.Contains(err.Error(), "checking /key for a key change failed too") {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
}

// DW-6.2 (route mismatch) and the other checks on a response envelope.
func TestDW_6_2_ResponseChecks(t *testing.T) {
	var big bytes.Buffer
	wire.WriteResponse(&big, wire.RouteMap, nil, "")
	cases := map[string]struct {
		answer func(wire.Request) (string, any, string)
		raw    []byte
		want   string
		is     error
	}{
		// DW-6.2: a response whose route does not match is rejected.
		"route mismatch": {answer: func(wire.Request) (string, any, string) { return wire.RouteRegister, nil, "" },
			want: `answered route "register" (error "") to a "map" request`},
		"not authorized": {answer: func(r wire.Request) (string, any, string) { return r.Route, nil, wire.ErrNotAuthorized },
			is: core.ErrNotAuthorized},
		"refused": {answer: func(r wire.Request) (string, any, string) { return r.Route, nil, "unknown route" },
			want: `the server refused the map request: "unknown route"`},
		"malformed body": {answer: func(r wire.Request) (string, any, string) { return r.Route, []int{1}, "" },
			want: "malformed map response"},
		"invalid body": {answer: func(r wire.Request) (string, any, string) { return r.Route, wire.MapResponse{}, "" },
			want: "map response: wire: map response: self: zero node key"},
		"version": {raw: frame(`{"v":2,"route":"map"}`), want: "protocol version 2, want 1"},
		"garbage": {raw: frame(`nope`), want: "reading the map response"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f, url := newFakeServer(t)
			f.answer, f.raw = tc.answer, tc.raw
			_, cl := newClient(t, f, url, Options{})
			err := cl.Map(context.Background(), wire.MapRequest{NodeKey: nodeKey}, func(*wire.MapResponse) error {
				t.Fatal("onNetmap called")
				return nil
			})
			if tc.is != nil && !errors.Is(err, tc.is) || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func frame(body string) []byte {
	var b bytes.Buffer
	b.Write([]byte{0, 0, 0, byte(len(body))})
	b.WriteString(body)
	return b.Bytes()
}

func TestUpgradeAnswers(t *testing.T) {
	t.Run("non-101", func(t *testing.T) {
		f, url := newFakeServer(t)
		f.status = http.StatusServiceUnavailable
		_, cl := newClient(t, f, url, Options{})
		_, err := cl.Register(context.Background(), wire.RegisterRequest{NodeKey: nodeKey})
		if err == nil || !strings.Contains(err.Error(), `server answered "503 Service Unavailable": "busy right now"`) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("wrong upgrade", func(t *testing.T) {
		f, url := newFakeServer(t)
		f.upgradeTo = "websocket"
		_, cl := newClient(t, f, url, Options{})
		_, err := cl.Register(context.Background(), wire.RegisterRequest{NodeKey: nodeKey})
		if err == nil || !strings.Contains(err.Error(), `upgraded to "websocket"`) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("endless header", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nX-Pad: ")
			pad := bytes.Repeat([]byte("a"), 4096)
			for range 64 { // 256 KiB, past the 64 KiB bound
				if _, err := c.Write(pad); err != nil {
					return
				}
			}
		}()
		cl := New(Options{Machine: key.NewMachine()}).Client("http://"+ln.Addr().String(), tskey.FromMachine(key.NewMachine().Public()))
		_, err = cl.Register(context.Background(), wire.RegisterRequest{NodeKey: nodeKey})
		if err == nil || !strings.Contains(err.Error(), "reading the upgrade answer") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("not http", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			c, err := ln.Accept()
			if err == nil {
				io.WriteString(c, "SSH-2.0-nope\r\n")
				c.Close()
			}
		}()
		cl := New(Options{Machine: key.NewMachine()}).Client("http://"+ln.Addr().String(), tskey.FromMachine(key.NewMachine().Public()))
		_, err = cl.Register(context.Background(), wire.RegisterRequest{NodeKey: nodeKey})
		if err == nil || !strings.Contains(err.Error(), "reading the upgrade answer") {
			t.Fatalf("got %v", err)
		}
	})
}

// failConn fails writes, or SetDeadline.
type failConn struct {
	net.Conn
	failDeadline bool
	okWrites     int // writes that succeed before the failures start
}

var errFault = errors.New("injected fault")

func (c *failConn) Write(b []byte) (int, error) {
	if c.failDeadline || c.okWrites > 0 {
		c.okWrites--
		return c.Conn.Write(b)
	}
	return 0, errFault
}

func (c *failConn) SetDeadline(t time.Time) error {
	if c.failDeadline {
		return errFault
	}
	return c.Conn.SetDeadline(t)
}

func TestTransportFaults(t *testing.T) {
	f, url := newFakeServer(t)
	f.answer = okAnswer
	dialWith := func(wrap func(net.Conn) net.Conn) func(ctx context.Context, n, a string) (net.Conn, error) {
		return func(ctx context.Context, n, a string) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, n, a)
			if err != nil {
				return nil, err
			}
			return wrap(c), nil
		}
	}
	short, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cases := map[string]struct {
		o    Options
		ctx  context.Context
		pin  keys.MachinePublic
		want string
	}{
		"dial": {o: Options{Dial: func(context.Context, string, string) (net.Conn, error) { return nil, errFault }},
			want: "control: dial 127.0.0.1"},
		"upgrade write": {o: Options{Dial: dialWith(func(c net.Conn) net.Conn { return &failConn{Conn: c} })},
			want: "sending the upgrade request"},
		"set deadline": {o: Options{Dial: dialWith(func(c net.Conn) net.Conn { return &failConn{Conn: c, failDeadline: true} })},
			ctx: short, want: errFault.Error()},
		"request write": {o: Options{Dial: dialWith(func(c net.Conn) net.Conn { return &failConn{Conn: c, okWrites: 1} })},
			want: "sending the register request"},
		"zero pin": {pin: keys.MachinePublic{}, want: "control: noise: handshake failed: zero machine or server key"},
		"rand":     {o: Options{Rand: errReader{}}, want: "ephemeral key"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if tc.ctx == nil {
				tc.ctx = context.Background()
			}
			pin := tskey.FromMachine(f.advertise)
			if name == "zero pin" {
				pin = tc.pin
			}
			if tc.o.Machine.IsZero() {
				tc.o.Machine = key.NewMachine()
			}
			_, err := New(tc.o).Client(url, pin).Register(tc.ctx, wire.RegisterRequest{NodeKey: nodeKey})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v", err)
			}
		})
	}
	// A ctx deadline reaches the conn and is honoured end to end.
	if _, err := New(Options{Machine: key.NewMachine()}).Client(url, tskey.FromMachine(f.advertise)).Register(short, wire.RegisterRequest{NodeKey: nodeKey}); err != nil {
		t.Fatal(err)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errFault }

// Cancelling ctx aborts a call blocked on a server that never answers,
// and the error says so.
func TestCancel(t *testing.T) {
	f, url := newFakeServer(t)
	f.hang = true
	_, cl := newClient(t, f, url, Options{})
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	_, err := cl.Register(ctx, wire.RegisterRequest{NodeKey: nodeKey})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if f.keyFetches != 0 {
		t.Fatal("re-fetched /key after a cancelled call")
	}
}

func TestBadServerURL(t *testing.T) {
	cl := New(Options{Machine: key.NewMachine()}).Client("ftp://host", keys.MachinePublic{})
	if _, err := cl.Register(context.Background(), wire.RegisterRequest{}); err == nil || !strings.Contains(err.Error(), "the scheme must be http or https") {
		t.Fatalf("Register: %v", err)
	}
	if err := cl.Map(context.Background(), wire.MapRequest{}, nil); err == nil {
		t.Fatal("Map with a bad URL")
	}
	if _, err := New(Options{Machine: key.NewMachine()}).FetchServerKey(context.Background(), "ftp://host"); err == nil {
		t.Fatal("FetchServerKey with a bad URL")
	}
}

func TestFetchServerKeyErrors(t *testing.T) {
	f, url := newFakeServer(t)
	c := New(Options{Machine: key.NewMachine()})
	for name, tc := range map[string]struct {
		status int
		body   string
		want   string
	}{
		"status":   {http.StatusNotFound, "", `server answered "404 Not Found": "no key here"`},
		"not json": {0, "nope", "malformed server key answer"},
		"zero":     {0, `{"machine_key":"mkey:` + strings.Repeat("0", 64) + `"}`, "zero key"},
	} {
		f.keyStatus, f.keyBody = tc.status, tc.body
		if _, err := c.FetchServerKey(context.Background(), url); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	c = New(Options{Machine: key.NewMachine(), Dial: func(context.Context, string, string) (net.Conn, error) { return nil, errFault }})
	if _, err := c.FetchServerKey(context.Background(), url); !errors.Is(err, errFault) {
		t.Fatalf("dial: %v", err)
	}
}

// DW-6.4: on 429 the adapter waits Retry-After plus jitter (from Rand)
// and retries, on /key and on calls, at most maxRateRetries times.
func TestDW_6_4_RetryAfter(t *testing.T) {
	waits := recordSleep(t)
	f, url := newFakeServer(t)
	f.answer = okAnswer
	f.limit, f.retryAfter = 2, "1"
	var logs []string
	c, cl := newClient(t, f, url, Options{Rand: bytes.NewReader(bytes.Repeat([]byte{0x80, 0}, 1000)),
		Logf: func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }})
	if _, err := cl.Register(context.Background(), wire.RegisterRequest{NodeKey: nodeKey}); err != nil {
		t.Fatal(err)
	}
	want := time.Second + maxJitter/2 // jitter 0x8000/0x10000 of maxJitter
	if len(*waits) != 2 || (*waits)[0] != want || (*waits)[1] != want || len(logs) != 2 {
		t.Fatalf("waits %v (want 2 x %v), logs %q", *waits, want, logs)
	}

	*waits = nil
	f.limit, f.retryAfter = 2, "" // no Retry-After: a second
	if _, err := c.FetchServerKey(context.Background(), url); err != nil || len(*waits) != 2 || (*waits)[0] != want {
		t.Fatalf("FetchServerKey: %v, waits %v", err, *waits)
	}

	*waits = nil
	f.limit, f.retryAfter = maxRateRetries+1, "0"
	if _, err := c.FetchServerKey(context.Background(), url); err == nil || !strings.Contains(err.Error(), "rate limited") || len(*waits) != maxRateRetries {
		t.Fatalf("too many 429s: %v, waits %v", err, *waits)
	}

	*waits = nil
	f.limit, f.retryAfter = 1, "3600"
	if _, err := c.FetchServerKey(context.Background(), url); err == nil || !strings.Contains(err.Error(), "not waiting longer than 1m0s") || len(*waits) != 0 {
		t.Fatalf("long Retry-After: %v, waits %v", err, *waits)
	}

	f.limit, f.retryAfter = 1, "1"
	if _, err := New(Options{Machine: key.NewMachine(), Rand: errReader{}}).FetchServerKey(context.Background(), url); !errors.Is(err, errFault) {
		t.Fatalf("jitter Rand failure: %v", err)
	}

	f.limit = 1
	sleep = func(context.Context, time.Duration) error { return context.Canceled }
	if _, err := c.FetchServerKey(context.Background(), url); !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "waiting to retry") {
		t.Fatalf("cancelled wait: %v", err)
	}
}

// The dial address of a URL without a port is port 80, and redirects
// are not followed (a /key redirect is an error).
func TestDialAddressAndRedirect(t *testing.T) {
	var addrs []string
	c := New(Options{Machine: key.NewMachine(), Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
		addrs = append(addrs, addr)
		return nil, errFault
	}})
	c.Client("http://Example.invalid:80/", tskey.FromMachine(key.NewMachine().Public())).Register(context.Background(), wire.RegisterRequest{})
	if len(addrs) != 1 || addrs[0] != "example.invalid:80" {
		t.Fatalf("dialled %v", addrs)
	}
	ts := httptest.NewServer(http.RedirectHandler("http://elsewhere.invalid/key", http.StatusFound))
	defer ts.Close()
	if _, err := New(Options{}).FetchServerKey(context.Background(), ts.URL); err == nil || !strings.Contains(err.Error(), "302 Found") {
		t.Fatalf("redirect: %v", err)
	}
}

func TestSleep(t *testing.T) {
	if err := sleep(context.Background(), time.Millisecond); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sleep(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestStatusErrorRetryAfter(t *testing.T) {
	for in, want := range map[string]time.Duration{"": time.Second, "-3": time.Second, "Wed, 21 Oct 2026 07:28:00 GMT": time.Second,
		"0": 0, "7": 7 * time.Second, "99999999999": (1 << 20) * time.Second} {
		resp := &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": {in}}}
		var rl *rateLimitedError
		if err := statusError(resp, http.StatusOK); !errors.As(err, &rl) || rl.after != want {
			t.Fatalf("Retry-After %q: %v", in, err)
		}
	}
}
