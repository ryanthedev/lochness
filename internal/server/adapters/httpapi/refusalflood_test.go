package httpapi

import (
	"fmt"
	"maps"
	"net"
	"slices"
	"testing"
	"time"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/noise"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

// throttledAt is the refusal counts a cumulative logf.Failures logs for n
// failures: 1, 2, 4, ... up to n.
func throttledAt(n int) []int {
	var at []int
	for i := 1; i <= n; i *= 2 {
		at = append(at, i)
	}
	return at
}

// onlyCounter is Counters with name at n and every other counter zero.
func onlyCounter(name string, n uint64) map[string]uint64 {
	want := (&Server{}).Counters()
	want[name] = n
	return want
}

// Each post-handshake refusal class, flooded by one machine key with rate
// limiting off, logs at refusals 1, 2, 4, ..., 64 (7 lines for 100), each
// line with the remote address, the machine, the route and the cause,
// while its counter counts all 100.
func TestRefusalFloodThrottledPerClass(t *testing.T) {
	const n = 100
	for _, tc := range []struct {
		name, counter, body, line string
	}{
		{"malformed request", "BadRequest", `{"v":1,"route":`, "refused: malformed request"},
		{"malformed register body", "BadRequest", `{"v":1,"route":"register","body":[1]}`, "register: refused: malformed register request"},
		{"malformed map body", "BadRequest", `{"v":1,"route":"map","body":[1]}`, "map: refused: malformed map request"},
		{"invalid map", "BadRequest", `{"v":1,"route":"map","body":{}}`, "map: refused: invalid request"},
		{"bad version", "BadVersion", `{"v":2,"route":"map","body":{}}`, "map: refused: unsupported protocol version 2 (this server speaks 1)"},
		{"unknown route", "UnknownRoute", `{"v":1,"route":"dump","body":{}}`, `route "dump": refused: unknown route`},
		{"map not authorized", "NotAuthorized", `{"v":1,"route":"map","body":` + mapBody(1, "") + `}`, "map: refused: not authorized"},
		{"stream not authorized", "NotAuthorized", `{"v":1,"route":"map","body":` + mapBody(1, `,"stream":true`) + `}`, "map: refused: not authorized"},
		{"no disco key", "NoDiscoKey", `{"v":1,"route":"map","body":{"node_key":"` + registerReq(1, "").NodeKey.String() + `"}}`,
			"map: refused: invalid request: a disco key is required (the node sent a zero one; update it)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, Options{PerIPRate: 0})
			m := key.NewMachine()
			for range n {
				if r := e.rawCall(t, m, frame(tc.body)); r.Error == "" {
					t.Fatalf("not refused: %+v", r)
				}
			}
			var want []string
			for _, i := range throttledAt(n) {
				want = append(want, fmt.Sprintf("httpapi: control from %s: machine %s: %s (refusal %d)", remote, m.Public().ShortString(), tc.line, i))
			}
			if got := e.logs.Lines(); len(want) != 7 || !slices.Equal(got, want) {
				t.Errorf("logs %q, want %q", got, want)
			}
			if got := e.s.Counters(); !maps.Equal(got, onlyCounter(tc.counter, n)) {
				t.Errorf("counters %v, want %s=%d only", got, tc.counter, n)
			}
		})
	}
}

// The throttles are cumulative and per class: served calls in between do
// not reset them, and one class's flood does not hide another class's
// first line.
func TestRefusalThrottleCumulativeAndPerClass(t *testing.T) {
	e := newEnv(t, Options{})
	m := e.machineNode(t, 1)
	ms := m.Public().ShortString()
	unknown := frame(`{"v":1,"route":"dump","body":{}}`)
	served := frame(`{"v":1,"route":"map","body":` + mapBody(1, "") + `}`)
	for range 5 {
		e.rawCall(t, m, unknown)
		if r := e.rawCall(t, m, served); r.Error != "" {
			t.Fatalf("served call refused: %+v", r)
		}
	}
	other := key.NewMachine() // not registered
	e.rawCall(t, other, frame(`{"v":1,"route":"map","body":`+mapBody(2, "")+`}`))
	ctl := "httpapi: control from " + remote + ": machine "
	want := []string{
		ctl + ms + `: route "dump": refused: unknown route (refusal 1)`,
		ctl + ms + `: route "dump": refused: unknown route (refusal 2)`,
		ctl + ms + `: route "dump": refused: unknown route (refusal 4)`,
		ctl + other.Public().ShortString() + ": map: refused: not authorized (refusal 1)",
	}
	if got := e.logs.Lines(); !slices.Equal(got, want) {
		t.Fatalf("logs %q, want %q", got, want)
	}
	if want := (Stats{UnknownRoute: 5, NotAuthorized: 1}); e.s.Stats() != want {
		t.Fatalf("stats %+v, want %+v", e.s.Stats(), want)
	}
}

// A refusal whose answer then fails to write (the client hung up first)
// is still throttled by its class, and the line keeps both causes.
func TestRefusalThenWriteFailureThrottled(t *testing.T) {
	const n = 5
	e := newEnv(t, Options{})
	m := key.NewMachine()
	for range n {
		srv, cli := net.Pipe()
		done := e.serveWrapped(t, m, &faultConn{Conn: srv, failWrite: true, writes: 2}, cli, func(nc *noise.Conn) { // 101, msg2
			wire.WriteRequest(nc, "dump", nil)
		})
		waitDone(t, done, 5*time.Second, "handler")
		cli.Close()
	}
	var want []string
	for _, i := range throttledAt(n) {
		want = append(want, fmt.Sprintf(`httpapi: control from %s: machine %s: route "dump": refused: unknown route; then writing the "dump" response: injected fault (refusal %d)`,
			remote, m.Public().ShortString(), i))
	}
	if got := e.logs.Lines(); !slices.Equal(got, want) {
		t.Fatalf("logs %q, want %q", got, want)
	}
	if want := (Stats{UnknownRoute: n}); e.s.Stats() != want {
		t.Fatalf("stats %+v, want %+v", e.s.Stats(), want)
	}
}

// An unexpected server-side error (a store failure) is not a refusal: it
// logs on every call, unthrottled.
func TestStoreFailureLogsEveryTime(t *testing.T) {
	const n = 5
	e := newEnv(t, Options{}, func(d *core.Deps) { d.Store = failStore{storetest.NewMem()} })
	m := key.NewMachine()
	for range n {
		if r := e.rawCall(t, m, frame(`{"v":1,"route":"register","body":`+mustJSON(registerReq(1, "lnauth-x"))+`}`)); r.Error != "internal server error" {
			t.Fatalf("got %+v", r)
		}
	}
	line := "httpapi: control from " + remote + ": machine " + m.Public().ShortString() + ": register: core: register: injected fault"
	if got, want := e.logs.Lines(), slices.Repeat([]string{line}, n); !slices.Equal(got, want) {
		t.Fatalf("logs %q, want %q", got, want)
	}
	if e.s.Stats() != (Stats{}) {
		t.Fatalf("stats %+v", e.s.Stats())
	}
}

// floodLines is the lines a cumulative throttle logs for n failures of
// line: line (failure 1), line (failure 2), line (failure 4), ...
func floodLines(m key.MachinePrivate, line string, n int) []string {
	var want []string
	for _, i := range throttledAt(n) {
		want = append(want, fmt.Sprintf("httpapi: control from %s: machine %s: %s (failure %d)", remote, m.Public().ShortString(), line, i))
	}
	return want
}

// A client that finishes the handshake and then hangs up, stalls past
// ReadTimeout or sends a truncated frame (any machine key, rate limiting
// off) logs through one cumulative throttle: O(log n) lines, each with the
// remote address, the machine and the cause. Nothing was refused, so no
// counter moves.
func TestRequestReadFailureFloodThrottled(t *testing.T) {
	const n = 20
	for _, tc := range []struct {
		name, line string
		client     func(cli net.Conn, nc *noise.Conn)
	}{
		{"hang up", "reading the request: EOF", func(cli net.Conn, _ *noise.Conn) { cli.Close() }},
		{"stall", "reading the request: read pipe: i/o timeout", func(net.Conn, *noise.Conn) {}},
		{"truncated frame", "reading the request: unexpected EOF", func(cli net.Conn, nc *noise.Conn) {
			nc.Write(frame(`{"v":1,"route":"map","body":{}}`)[:10])
			cli.Close()
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, Options{PerIPRate: 0, ReadTimeout: 20 * time.Millisecond})
			m := key.NewMachine()
			for range n {
				srv, cli := net.Pipe()
				// The read deadline is set while the client may already
				// have closed; ignore that so the read sees the close.
				done := e.serveWrapped(t, m, lenientDeadline{srv}, cli, func(nc *noise.Conn) { tc.client(cli, nc) })
				waitDone(t, done, 5*time.Second, "handler")
				cli.Close()
			}
			if got, want := e.logs.Lines(), floodLines(m, tc.line, n); !slices.Equal(got, want) {
				t.Errorf("logs %q, want %q", got, want)
			}
			if e.s.Stats() != (Stats{}) {
				t.Errorf("stats %+v", e.s.Stats())
			}
		})
	}
}

// A response write that fails after a call with nothing else to log (a
// Register the core refused and logs itself, or a served call) is the
// client's doing (it reset the connection): one cumulative throttle,
// while the refusal counter still counts every refusal.
func TestResponseWriteFailureFloodThrottled(t *testing.T) {
	const n = 20
	for _, tc := range []struct {
		name, route, body string
		served            bool
		want              Stats
	}{
		{"register refused by the core", "register", `{"node_key":"` + registerReq(7, "").NodeKey.String() + `","disco_key":"` + testDisco.String() + `","auth_key":"lnauth-x"}`,
			false, Stats{NotAuthorized: n}},
		{"served map", "map", mapBody(1, ""), true, Stats{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, Options{PerIPRate: 0})
			m := key.NewMachine()
			if tc.served {
				m = e.machineNode(t, 1)
			}
			for range n {
				srv, cli := net.Pipe()
				done := e.serveWrapped(t, m, &faultConn{Conn: srv, failWrite: true, writes: 2}, cli, func(nc *noise.Conn) { // 101, msg2
					nc.Write(frame(`{"v":1,"route":"` + tc.route + `","body":` + tc.body + `}`))
				})
				waitDone(t, done, 5*time.Second, "handler")
				cli.Close()
			}
			line := fmt.Sprintf("%s: writing the %q response: injected fault", tc.route, tc.route)
			if got, want := e.logs.Lines(), floodLines(m, line, n); !slices.Equal(got, want) {
				t.Errorf("logs %q, want %q", got, want)
			}
			if e.s.Stats() != tc.want {
				t.Errorf("stats %+v, want %+v", e.s.Stats(), tc.want)
			}
		})
	}
}

// A store failure whose answer then fails to write is still an
// unexpected server-side error: it logs on every call, unthrottled, with
// both causes.
func TestStoreFailureThenWriteFailureLogsEveryTime(t *testing.T) {
	const n = 5
	e := newEnv(t, Options{}, func(d *core.Deps) { d.Store = failStore{storetest.NewMem()} })
	m := key.NewMachine()
	for range n {
		srv, cli := net.Pipe()
		done := e.serveWrapped(t, m, &faultConn{Conn: srv, failWrite: true, writes: 2}, cli, func(nc *noise.Conn) { // 101, msg2
			nc.Write(frame(`{"v":1,"route":"register","body":` + mustJSON(registerReq(1, "lnauth-x")) + `}`))
		})
		waitDone(t, done, 5*time.Second, "handler")
		cli.Close()
	}
	line := "httpapi: control from " + remote + ": machine " + m.Public().ShortString() +
		`: register: core: register: injected fault; then writing the "register" response: injected fault`
	if got, want := e.logs.Lines(), slices.Repeat([]string{line}, n); !slices.Equal(got, want) {
		t.Fatalf("logs %q, want %q", got, want)
	}
}

// The refusal throttles are per Stats counter, not per cause: the causes
// counted in BadRequest share one, so after two malformed register bodies
// a first invalid request is refusal 3 of its class and is not logged.
func TestRefusalCausesShareTheirCounterThrottle(t *testing.T) {
	e := newEnv(t, Options{})
	m := key.NewMachine()
	for range 2 {
		e.rawCall(t, m, frame(`{"v":1,"route":"register","body":[1]}`))
	}
	e.rawCall(t, m, frame(`{"v":1,"route":"map","body":{}}`))
	ctl := "httpapi: control from " + remote + ": machine " + m.Public().ShortString() + ": register: refused: malformed register request"
	if got, want := e.logs.Lines(), []string{ctl + " (refusal 1)", ctl + " (refusal 2)"}; !slices.Equal(got, want) {
		t.Fatalf("logs %q, want %q", got, want)
	}
	if want := (Stats{BadRequest: 3}); e.s.Stats() != want {
		t.Fatalf("stats %+v, want %+v", e.s.Stats(), want)
	}
}
