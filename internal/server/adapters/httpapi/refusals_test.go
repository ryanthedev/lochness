package httpapi

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/noise"
	"github.com/ryanthedev/lochness/internal/platform/poll"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

// remote is the RemoteAddr httptest.NewRequest gives every pipeCall.
const remote = "192.0.2.1:1234"

// frame is a request envelope frame around body.
func frame(body string) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
}

// rawCall serves one control call for m over a pipe, sends raw (a whole
// frame) and returns the response; the handler has returned, so its log
// line is written.
func (e *env) rawCall(t *testing.T, m key.MachinePrivate, raw []byte) wire.Response {
	t.Helper()
	cli, finish, done := e.pipeCall(t, m)
	nc, err := handshake(cli, finish)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nc.Write(raw); err != nil {
		t.Fatal(err)
	}
	resp, err := wire.ReadResponse(nc)
	if err != nil {
		t.Fatal(err)
	}
	waitDone(t, done, 5*time.Second, "handler")
	return resp
}

// serveReq serves r through the handler and returns the status.
func (e *env) serveReq(r *http.Request) int {
	rec := httptest.NewRecorder()
	e.s.Handler().ServeHTTP(rec, r)
	return rec.Code
}

func controlReq(t *testing.T, e *env, mod func(http.Header)) *http.Request {
	t.Helper()
	msg1, _ := initiate(t, key.NewMachine(), e.key.Public())
	r := httptest.NewRequest(http.MethodPost, wire.ControlPath, nil)
	r.Header = upgradeHeader(msg1)
	mod(r.Header)
	return r
}

// holdConn upgrades a connection for a new machine over a pipe and keeps
// it open (it holds a MaxConns slot) until the test ends.
func (e *env) holdConn(t *testing.T) {
	t.Helper()
	cli, finish, _ := e.pipeCall(t, key.NewMachine())
	if _, err := handshake(cli, finish); err != nil {
		t.Fatal(err)
	}
}

// holdStream opens node n's map stream (n registered as m) over a pipe and
// keeps it open until the test ends.
func (e *env) holdStream(t *testing.T, m key.MachinePrivate, n byte) {
	t.Helper()
	cli, finish, _ := e.pipeCall(t, m)
	nc, err := handshake(cli, finish)
	if err != nil {
		t.Fatal(err)
	}
	if r := call(t, nc, wire.RouteMap, streamReq(n)); r.Error != "" {
		t.Fatalf("stream: %+v", r)
	}
}

// badHandshake sends msg1 made for another server key: the server writes
// the 101, fails the handshake and closes.
func (e *env) badHandshake(t *testing.T) {
	t.Helper()
	srv, cli := net.Pipe()
	t.Cleanup(func() { cli.Close() })
	msg1, _ := initiate(t, key.NewMachine(), key.NewMachine().Public())
	r := httptest.NewRequest(http.MethodPost, wire.ControlPath, nil)
	r.Header = upgradeHeader(msg1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.s.Handler().ServeHTTP(newHijacker(srv), r)
	}()
	if resp, err := http.ReadResponse(bufio.NewReader(cli), nil); err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("%v %v", resp, err)
	}
	waitDone(t, done, 5*time.Second, "handler")
}

// registerAs registers machine m as node n.
func (e *env) registerAs(t *testing.T, m key.MachinePrivate, n byte) {
	t.Helper()
	if r, err := e.core.Register(t.Context(), machineOf(m), registerReq(n, e.authKey)); err != nil || !r.Authorized {
		t.Fatalf("register %d: %+v %v", n, r, err)
	}
}

func mapBody(n byte, extra string) string {
	return `{"node_key":"` + registerReq(n, "").NodeKey.String() + `","disco_key":"` + testDisco.String() + `"` + extra + `}`
}

// refusalCase is one refusal path: run drives it on a fresh env (setup
// adjusts the options and the core); want is the whole Stats after it,
// and log the exact lines httpapi logs ("%m" is the machine's
// ShortString, "%r" the remote address).
type refusalCase struct {
	name  string
	opts  Options
	deps  []func(*core.Deps)
	run   func(t *testing.T, e *env, m key.MachinePrivate)
	want  Stats
	log   []string
	dw8_2 bool // a post-handshake refusal DW-8.2 names
}

func callFrame(body string) func(*testing.T, *env, key.MachinePrivate) {
	return func(t *testing.T, e *env, m key.MachinePrivate) { e.rawCall(t, m, frame(body)) }
}

func refusalCases() []refusalCase {
	ctl := "httpapi: control from %r: machine %m: "
	return []refusalCase{
		{name: "rate limited", opts: Options{PerIPRate: 0.5},
			run: func(t *testing.T, e *env, _ key.MachinePrivate) {
				for _, want := range []int{http.StatusOK, http.StatusTooManyRequests} {
					if got := e.serveReq(httptest.NewRequest(http.MethodGet, wire.KeyPath, nil)); got != want {
						t.Fatalf("status %d, want %d", got, want)
					}
				}
			}, want: Stats{RateLimited: 1}},
		{name: "bad upgrade", run: func(t *testing.T, e *env, _ key.MachinePrivate) {
			if code := e.serveReq(controlReq(t, e, func(h http.Header) { h.Del("Upgrade") })); code != http.StatusUpgradeRequired {
				t.Fatal(code)
			}
		}, want: Stats{BadUpgrade: 1}},
		{name: "bad handshake header", run: func(t *testing.T, e *env, _ key.MachinePrivate) {
			if code := e.serveReq(controlReq(t, e, func(h http.Header) { h.Set(wire.HandshakeHeader, "!!") })); code != http.StatusBadRequest {
				t.Fatal(code)
			}
		}, want: Stats{BadHandshake: 1}},
		{name: "conn cap", opts: Options{MaxConns: 1}, run: func(t *testing.T, e *env, _ key.MachinePrivate) {
			e.holdConn(t)
			if code := e.serveReq(controlReq(t, e, func(http.Header) {})); code != http.StatusServiceUnavailable {
				t.Fatal(code)
			}
		}, want: Stats{ConnCapRefused: 1}, log: []string{"httpapi: refused a control connection from %r: 1 open, the cap (refusal 1)"}},
		{name: "handshake failed", run: func(t *testing.T, e *env, _ key.MachinePrivate) { e.badHandshake(t) },
			want: Stats{HandshakeFailed: 1}, log: []string{"httpapi: control from %r: noise: handshake failed: message 1: chacha20poly1305: message authentication failed (failure 1)"}},
		{name: "malformed request", run: func(t *testing.T, e *env, m key.MachinePrivate) { e.rawCall(t, m, frame(`{"v":1,"route":`)) },
			want: Stats{BadRequest: 1}, log: []string{"httpapi: control from %r: machine %m: refused: malformed request (refusal 1)"}, dw8_2: true},
		{name: "oversized request", run: func(t *testing.T, e *env, m key.MachinePrivate) {
			e.rawCall(t, m, binary.BigEndian.AppendUint32(nil, wire.MaxRequestSize+1))
		}, want: Stats{BadRequest: 1}, log: []string{fmt.Sprintf("httpapi: control from %%r: machine %%m: refused: request too large (at most %d bytes) (refusal 1)", wire.MaxRequestSize)}},
		{name: "malformed register body", run: callFrame(`{"v":1,"route":"register","body":[1]}`),
			want: Stats{BadRequest: 1}, log: []string{ctl + "register: refused: malformed register request (refusal 1)"}},
		{name: "malformed map body", run: callFrame(`{"v":1,"route":"map","body":[1]}`),
			want: Stats{BadRequest: 1}, log: []string{ctl + "map: refused: malformed map request (refusal 1)"}, dw8_2: true},
		{name: "invalid register", run: callFrame(`{"v":1,"route":"register","body":{}}`),
			want: Stats{BadRequest: 1}, log: []string{ctl + "register: refused: invalid request (refusal 1)"}},
		{name: "bad version", run: callFrame(`{"v":2,"route":"map","body":{}}`),
			want: Stats{BadVersion: 1}, log: []string{ctl + "map: refused: unsupported protocol version 2 (this server speaks 1) (refusal 1)"}, dw8_2: true},
		{name: "unknown route", run: callFrame(`{"v":1,"route":"dump","body":{}}`),
			want: Stats{UnknownRoute: 1}, log: []string{ctl + `route "dump": refused: unknown route (refusal 1)`}, dw8_2: true},
		{name: "map not authorized", run: callFrame(`{"v":1,"route":"map","body":` + mapBody(1, "") + `}`),
			want: Stats{NotAuthorized: 1}, log: []string{ctl + "map: refused: not authorized (refusal 1)"}, dw8_2: true},
		{name: "stream not authorized", run: callFrame(`{"v":1,"route":"map","body":` + mapBody(1, `,"stream":true`) + `}`),
			want: Stats{NotAuthorized: 1}, log: []string{ctl + "map: refused: not authorized (refusal 1)"}},
		{name: "register refused", run: callFrame(`{"v":1,"route":"register","body":{"node_key":"` + registerReq(7, "").NodeKey.String() + `","disco_key":"` + testDisco.String() + `","auth_key":"lnauth-x"}}`),
			want: Stats{NotAuthorized: 1}},
		{name: "pool exhausted", deps: []func(*core.Deps){func(d *core.Deps) { d.IPv4Pool = netip.MustParsePrefix("100.64.0.0/30") }},
			run: func(t *testing.T, e *env, _ key.MachinePrivate) {
				var last wire.Response
				for i := range byte(3) {
					last = e.rawCall(t, key.NewMachine(), frame(`{"v":1,"route":"register","body":`+mustJSON(registerReq(i, e.authKey))+`}`))
				}
				if last.Error == "" {
					t.Fatalf("third registration in a /30: %+v", last)
				}
			}, want: Stats{PoolExhausted: 1}},
		{name: "no disco key", run: callFrame(`{"v":1,"route":"map","body":{"node_key":"` + registerReq(1, "").NodeKey.String() + `"}}`),
			want: Stats{NoDiscoKey: 1}, log: []string{ctl + "map: refused: invalid request: a disco key is required (the node sent a zero one; update it) (refusal 1)"}},
		{name: "stream limit", deps: []func(*core.Deps){hub(core.HubConfig{MaxStreams: 1})},
			run: func(t *testing.T, e *env, m key.MachinePrivate) {
				e.holdStream(t, e.machineNode(t, 1), 1)
				e.registerAs(t, m, 2)
				if r := e.rawCall(t, m, frame(`{"v":1,"route":"map","body":`+mapBody(2, `,"stream":true`)+`}`)); r.Error != wire.ErrStreamLimit {
					t.Fatalf("got %+v", r)
				}
			}, want: Stats{StreamLimited: 1}, log: []string{ctl + "map: stream limit: the cap is 1 streams (refusal 1)"}},
	}
}

// expand fills in %r and %m.
func expand(lines []string, m key.MachinePrivate) []string {
	out := []string{}
	for _, l := range lines {
		out = append(out, strings.NewReplacer("%r", remote, "%m", m.Public().ShortString()).Replace(l))
	}
	return out
}

func runRefusal(t *testing.T, tc refusalCase) {
	t.Helper()
	e := newEnv(t, tc.opts, tc.deps...)
	m := key.NewMachine()
	tc.run(t, e, m)
	if got := e.s.Stats(); got != tc.want {
		t.Errorf("stats %+v, want %+v", got, tc.want)
	}
	if got, want := e.logs.Lines(), expand(tc.log, m); !slices.Equal(got, want) {
		t.Errorf("logs %q, want %q", got, want)
	}
}

// DW-8.1: each refusal path increments its counter and no other;
// refusals before the handshake (429, 426, 400) log nothing; capacity
// refusals log the cap and the remote address.
func TestP5_DW_8_1_RefusalCounters(t *testing.T) {
	for _, tc := range refusalCases() {
		t.Run(tc.name, func(t *testing.T) { runRefusal(t, tc) })
	}
}

// DW-8.1: the stream-limit refusal is logged throttled, with the cap,
// the remote address and the machine, and counted in both layers.
func TestP5_DW_8_1_StreamCapThrottled(t *testing.T) {
	e := newEnv(t, Options{}, hub(core.HubConfig{MaxStreams: 1}))
	e.holdStream(t, e.machineNode(t, 1), 1)
	m := e.machineNode(t, 2)
	for range 5 {
		if r := e.rawCall(t, m, frame(`{"v":1,"route":"map","body":`+mapBody(2, `,"stream":true`)+`}`)); r.Error != wire.ErrStreamLimit {
			t.Fatalf("got %+v", r)
		}
	}
	var want []string
	for _, n := range []int{1, 2, 4} {
		want = append(want, fmt.Sprintf("httpapi: control from %s: machine %s: map: stream limit: the cap is 1 streams (refusal %d)", remote, m.Public().ShortString(), n))
	}
	if got := e.logs.Lines(); !slices.Equal(got, want) {
		t.Fatalf("logs %q, want %q", got, want)
	}
	if e.s.Stats() != (Stats{StreamLimited: 5}) || e.core.HubStats().StreamsRefused != 5 {
		t.Fatalf("stats %+v, hub %+v", e.s.Stats(), e.core.HubStats())
	}
}

// DW-8.1: conn-cap refusals are throttled (cumulative: a served
// connection in between does not reset it), with rate limiting off.
func TestP5_DW_8_1_ConnCapThrottled(t *testing.T) {
	e := newEnv(t, Options{MaxConns: 1})
	cli, finish, done := e.pipeCall(t, key.NewMachine())
	if _, err := handshake(cli, finish); err != nil {
		t.Fatal(err)
	}
	refuse := func() {
		if code := e.serveReq(controlReq(t, e, func(http.Header) {})); code != http.StatusServiceUnavailable {
			t.Fatal(code)
		}
	}
	for range 3 {
		refuse()
	}
	cli.Close()
	waitDone(t, done, 5*time.Second, "held connection")
	e.holdConn(t) // a served connection in between
	for range 2 {
		refuse()
	}
	var capLines []string
	for _, l := range e.logs.Lines() {
		if strings.Contains(l, "refused a control connection") {
			capLines = append(capLines, l)
		}
	}
	want := []string{
		"httpapi: refused a control connection from " + remote + ": 1 open, the cap (refusal 1)",
		"httpapi: refused a control connection from " + remote + ": 1 open, the cap (refusal 2)",
		"httpapi: refused a control connection from " + remote + ": 1 open, the cap (refusal 4)",
	}
	if !slices.Equal(capLines, want) || e.s.Stats().ConnCapRefused != 5 {
		t.Fatalf("lines %q, stats %+v", capLines, e.s.Stats())
	}
}

// DW-8.1: every counter reads zero before any traffic.
func TestP5_DW_8_1_ZeroBeforeTraffic(t *testing.T) {
	e := newEnv(t, Options{PerIPRate: 1, MaxConns: 1})
	if e.s.Stats() != (Stats{}) || e.core.HubStats().StreamsRefused != 0 {
		t.Fatalf("stats %+v, hub %+v", e.s.Stats(), e.core.HubStats())
	}
}

// DW-8.2: a malformed request (an envelope that does not decode, which
// has no route, and a malformed body), a bad version, an unknown route
// and a Map not authorized each log one line, with the remote address,
// the machine and the route: the first refusal of its class on a fresh
// Server (each case gets its own), which its class's throttle always
// logs. A flood of them is TestRefusalFloodThrottledPerClass.
func TestP5_DW_8_2_OneLinePerConnection(t *testing.T) {
	n := 0
	for _, tc := range refusalCases() {
		if tc.dw8_2 {
			n++
			t.Run(tc.name, func(t *testing.T) { runRefusal(t, tc) })
		}
	}
	if n != 5 {
		t.Fatalf("%d cases", n)
	}
}

// DW-8.2: a refused Register and pool exhaustion add no httpapi line:
// the core logs them (once each).
func TestP5_DW_8_2_QuietRefusals(t *testing.T) {
	coreLogs := &logtest.Recorder{}
	e := newEnv(t, Options{}, func(d *core.Deps) {
		d.IPv4Pool = netip.MustParsePrefix("100.64.0.0/30")
		d.Logf = coreLogs.Logf
	})
	e.rawCall(t, key.NewMachine(), frame(`{"v":1,"route":"register","body":`+mustJSON(registerReq(7, "lnauth-x"))+`}`))
	for i := range byte(3) {
		e.rawCall(t, key.NewMachine(), frame(`{"v":1,"route":"register","body":`+mustJSON(registerReq(i, e.authKey))+`}`))
	}
	if len(e.logs.Lines()) != 0 || e.s.Stats() != (Stats{NotAuthorized: 1, PoolExhausted: 1}) {
		t.Fatalf("httpapi logs %q, stats %+v", e.logs.Lines(), e.s.Stats())
	}
	var refusals []string
	for _, l := range coreLogs.Lines() {
		if strings.Contains(l, "register: refused") {
			refusals = append(refusals, l)
		}
	}
	if len(refusals) != 2 || !strings.HasSuffix(refusals[0], ": invalid auth key (refusal 1)") || !strings.Contains(refusals[1], "100.64.0.0/30 is exhausted") {
		t.Fatalf("core logs %q", coreLogs.Lines())
	}
}

// DW-8.2: an auth key is never logged by either layer, whether the
// request is malformed, fails validation or is refused. Each request gets
// a fresh Server, so the refusal throttle cannot hide one of the lines.
func TestP5_DW_8_2_AuthKeyNeverLogged(t *testing.T) {
	const marker = "SECRETMARKER"
	var all []string
	sums := map[string]uint64{}
	httpLines := 0
	nk, dk := registerReq(1, "").NodeKey.String(), testDisco.String()
	for _, body := range []string{
		`{"node_key":"` + nk + `","disco_key":"` + dk + `","auth_key":"lnauth-` + marker + `","hostname":7}`,        // malformed
		`{"node_key":"` + nk + `","disco_key":"` + dk + `","auth_key":"lnauth-` + marker + `\u0001"}`,               // control character
		`{"node_key":"` + nk + `","disco_key":"` + dk + `","auth_key":"lnauth-` + strings.Repeat(marker, 50) + `"}`, // too long
		`{"node_key":"` + nk + `","auth_key":"lnauth-` + marker + `"}`,                                              // no disco key
		`{"node_key":"` + nk + `","disco_key":"` + dk + `","auth_key":"lnauth-` + marker + `"}`,                     // refused
	} {
		coreLogs := &logtest.Recorder{}
		e := newEnv(t, Options{}, func(d *core.Deps) { d.Logf = coreLogs.Logf })
		e.rawCall(t, key.NewMachine(), frame(`{"v":1,"route":"register","body":`+body+`}`))
		httpLines += len(e.logs.Lines())
		all = append(append(all, e.logs.Lines()...), coreLogs.Lines()...)
		for k, v := range e.s.Counters() {
			sums[k] += v
		}
	}
	if httpLines != 4 || !slices.ContainsFunc(all, func(l string) bool { return strings.Contains(l, "invalid auth key") }) ||
		slices.ContainsFunc(all, func(l string) bool { return strings.Contains(l, marker) }) {
		t.Fatalf("logs %q", all)
	}
	want := (&Server{}).Counters()
	want["BadRequest"], want["NoDiscoKey"], want["NotAuthorized"] = 3, 1, 1
	if !maps.Equal(sums, want) {
		t.Fatalf("stats %v, want %v", sums, want)
	}
}

// DW-8.2: a request that fails validation is logged by a fixed text,
// never by the value that failed: an endpoint's IPv6 zone is free text the
// sender chooses, and wire's check quotes the endpoint. The machine need
// not be registered, since validation runs before authorization.
func TestP5_DW_8_2_ValidationValueNeverLogged(t *testing.T) {
	const marker = "SECRETMARKER"
	coreLogs := &logtest.Recorder{}
	e := newEnv(t, Options{}, func(d *core.Deps) { d.Logf = coreLogs.Logf })
	m := key.NewMachine()
	zone := strings.Repeat(marker, 16)
	r := e.rawCall(t, m, frame(`{"v":1,"route":"map","body":`+mapBody(1, `,"endpoints":["[fe80::1%`+zone+`]:0"]`)+`}`))
	if r.Error != "invalid request" {
		t.Fatalf("response %+v", r)
	}
	want := expand([]string{"httpapi: control from %r: machine %m: map: refused: invalid request (refusal 1)"}, m)
	if got := e.logs.Lines(); !slices.Equal(got, want) {
		t.Fatalf("logs %q, want %q", got, want)
	}
	if all := append(e.logs.Lines(), coreLogs.Lines()...); slices.ContainsFunc(all, func(l string) bool { return strings.Contains(l, marker) }) {
		t.Fatalf("a validation value was logged: %q", all)
	}
	if want := (Stats{BadRequest: 1}); e.s.Stats() != want {
		t.Fatalf("stats %+v, want %+v", e.s.Stats(), want)
	}
}

// DW-8.3: a failed 101 write logs `writing the 101:`, and a store failure
// behind Register names the machine and the route.
func TestP5_DW_8_3_Wraps(t *testing.T) {
	e := newEnv(t, Options{})
	srv, cli := net.Pipe()
	defer cli.Close()
	e.s.Handler().ServeHTTP(newHijacker(&faultConn{Conn: srv, failWrite: true}), controlReq(t, e, func(http.Header) {}))
	if want := []string{"httpapi: control from " + remote + ": writing the 101: injected fault (failure 1)"}; !slices.Equal(e.logs.Lines(), want) {
		t.Fatalf("logs %q", e.logs.Lines())
	}

	e = newEnv(t, Options{}, func(d *core.Deps) { d.Store = failStore{storetest.NewMem()} })
	m := key.NewMachine()
	if r := e.rawCall(t, m, frame(`{"v":1,"route":"register","body":`+mustJSON(registerReq(1, "lnauth-x"))+`}`)); r.Error != "internal server error" {
		t.Fatalf("got %+v", r)
	}
	want := []string{"httpapi: control from " + remote + ": machine " + m.Public().ShortString() + ": register: core: register: injected fault"}
	if !slices.Equal(e.logs.Lines(), want) {
		t.Fatalf("logs %q, want %q", e.logs.Lines(), want)
	}
}

// DW-8.3: a served call whose response write fails logs that write
// alone, with the machine and the route (through the write throttle: it
// is the first failure on a fresh Server).
func TestP5_DW_8_3_ServedResponseWriteFails(t *testing.T) {
	e := newEnv(t, Options{})
	m := key.NewMachine()
	srv, cli := net.Pipe()
	defer cli.Close()
	done := e.serveWrapped(t, m, &faultConn{Conn: srv, failWrite: true, writes: 2}, cli, func(nc *noise.Conn) { // 101, msg2
		wire.WriteRequest(nc, wire.RouteRegister, registerReq(1, e.authKey))
	})
	waitDone(t, done, 5*time.Second, "handler")
	want := []string{"httpapi: control from " + remote + ": machine " + m.Public().ShortString() + `: register: writing the "register" response: injected fault (failure 1)`}
	if !slices.Equal(e.logs.Lines(), want) || e.s.Stats() != (Stats{}) {
		t.Fatalf("logs %q, want %q; stats %+v", e.logs.Lines(), want, e.s.Stats())
	}
}

// DW-8.3 and the --per-ip-rate 0 edge case: failures before the
// handshake (here the 101 write), which a client can force, share one
// cumulative throttle: five log failures 1, 2 and 4 only.
func TestP5_DW_8_3_PreHandshakeThrottled(t *testing.T) {
	e := newEnv(t, Options{})
	for range 5 {
		srv, cli := net.Pipe()
		e.s.Handler().ServeHTTP(newHijacker(&faultConn{Conn: srv, failWrite: true}), controlReq(t, e, func(http.Header) {}))
		cli.Close()
	}
	var want []string
	for _, n := range []int{1, 2, 4} {
		want = append(want, fmt.Sprintf("httpapi: control from %s: writing the 101: injected fault (failure %d)", remote, n))
	}
	if !slices.Equal(e.logs.Lines(), want) || len(e.s.slots) != 0 || len(e.s.conns) != 0 {
		t.Fatalf("logs %q, want %q", e.logs.Lines(), want)
	}
}

// DW-8.4: 100 bad handshakes interleaved with 100 good ones log at most 8
// handshake lines (cumulative: 1, 2, 4, ..., 64), and all 100 are counted.
func TestP5_DW_8_4_HandshakeThrottled(t *testing.T) {
	e := newEnv(t, Options{})
	for range 100 {
		e.badHandshake(t)
		cli, finish, done := e.pipeCall(t, key.NewMachine())
		if _, err := handshake(cli, finish); err != nil {
			t.Fatal(err)
		}
		cli.Close()
		waitDone(t, done, 5*time.Second, "good handshake")
	}
	var lines []string
	for _, l := range e.logs.Lines() {
		if strings.Contains(l, "handshake") {
			lines = append(lines, l)
		}
	}
	if len(lines) != 7 || !strings.HasSuffix(lines[6], "(failure 64)") || e.s.Stats().HandshakeFailed != 100 {
		t.Fatalf("%d lines %q, stats %+v", len(lines), lines, e.s.Stats())
	}
}

// DW-8.4: net/http's own errors (here a handler panic) reach Logf with
// the httpapi: prefix.
func TestP5_DW_8_4_ErrorLog(t *testing.T) {
	e := newEnv(t, Options{})
	e.s.Handle("/panic", http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") }))
	addr, stop := serveOn(t, e)
	defer stop()
	if resp, err := http.Get("http://" + addr + "/panic"); err == nil {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	poll.Until(t, 5*time.Second, "the panic in the log", func() bool { return e.logs.Has("httpapi: http: panic serving") },
		func() string { return fmt.Sprintf("logs %q", e.logs.Lines()) })
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}
