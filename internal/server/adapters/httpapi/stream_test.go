package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/noise"
	"github.com/ryanthedev/lochness/internal/platform/poll"
	"github.com/ryanthedev/lochness/internal/server/core"
)

// hub tunes the core's stream hub; BatchTick -1 pushes at once, so tests
// need no clock.
func hub(cfg core.HubConfig) func(*core.Deps) {
	return func(d *core.Deps) {
		if cfg.BatchTick == 0 {
			cfg.BatchTick = -1
		}
		d.Hub = cfg
	}
}

// machineNode registers a new machine as node n and returns its key.
func (e *env) machineNode(t *testing.T, n byte) key.MachinePrivate {
	t.Helper()
	m := key.NewMachine()
	r, err := e.core.Register(context.Background(), machineOf(m), registerReq(n, e.authKey))
	if err != nil || !r.Authorized {
		t.Fatalf("register %d: %+v %v", n, r, err)
	}
	return m
}

func streamReq(n byte) wire.MapRequest {
	return wire.MapRequest{DiscoKey: testDisco, NodeKey: registerReq(n, "").NodeKey, Stream: true}
}

// openStream upgrades a TCP connection as m, asks for a stream and reads
// the first envelope.
func openStream(t *testing.T, addr string, e *env, m key.MachinePrivate, n byte) (*noise.Conn, wire.Response) {
	t.Helper()
	nc, err := dialUpgrade(t, addr, m, e.key.Public())
	if err != nil {
		t.Fatal(err)
	}
	return nc, call(t, nc, wire.RouteMap, streamReq(n))
}

func netmapOf(t *testing.T, r wire.Response) wire.MapResponse {
	t.Helper()
	if r.Error != "" || r.Route != wire.RouteMap {
		t.Fatalf("envelope %+v", r)
	}
	var nm wire.MapResponse
	if err := decodeBody(r.Body, &nm); err != nil {
		t.Fatal(err)
	}
	return nm
}

// waitStreams waits until the core holds want streams.
func waitStreams(t *testing.T, e *env, want int) {
	t.Helper()
	poll.Until(t, 5*time.Second, fmt.Sprintf("%d streams", want), func() bool { return len(e.core.Streams()) == want },
		func() string { return fmt.Sprintf("streams %v", e.core.Streams()) })
}

// A map stream over the real listener: the first netmap, then a push for
// every change (a join, a peer coming online) on the same connection;
// closing it ends the stream.
func TestStreamPushes(t *testing.T) {
	e := newEnv(t, Options{}, hub(core.HubConfig{}))
	addr, stop := serveOn(t, e)
	defer stop()
	a, b := e.machineNode(t, 1), e.machineNode(t, 2)
	nc, first := openStream(t, addr, e, a, 1)
	if nm := netmapOf(t, first); nm.Self.NodeKey != registerReq(1, "").NodeKey || len(nm.Peers) != 1 {
		t.Fatalf("first netmap %+v", nm)
	}
	e.machineNode(t, 3)
	// until reads pushes until one satisfies ok (the stream's own
	// online push may come first).
	until := func(what string, ok func(wire.MapResponse) bool) {
		t.Helper()
		nc.SetReadDeadline(time.Now().Add(5 * time.Second))
		for {
			r, err := wire.ReadResponse(nc)
			if err != nil {
				t.Fatalf("waiting for %s: %v", what, err)
			}
			if ok(netmapOf(t, r)) {
				return
			}
		}
	}
	until("the join", func(nm wire.MapResponse) bool { return len(nm.Peers) == 2 })
	nb, _ := openStream(t, addr, e, b, 2)
	until("B online", func(nm wire.MapResponse) bool {
		return slices.ContainsFunc(nm.Peers, func(p wire.Node) bool { return p.Name == "node2" && p.Online })
	})
	waitStreams(t, e, 2)
	nb.Close()
	nc.Close()
	waitStreams(t, e, 0)
}

// DW-1.5: a stream whose node stops reading fails at its per-write
// deadline (WriteTimeout), and its connection and slot are freed.
func TestDW_1_5_StalledStreamWrite(t *testing.T) {
	coreLogs := &logtest.Recorder{}
	e := newEnv(t, Options{WriteTimeout: 200 * time.Millisecond, MaxConns: 1}, hub(core.HubConfig{StallTimeout: time.Hour}),
		func(d *core.Deps) { d.Logf = coreLogs.Logf })
	m := e.machineNode(t, 1)
	cli, finish, done := e.pipeCall(t, m)
	nc, err := handshake(cli, finish)
	if err != nil {
		t.Fatal(err)
	}
	if err := wire.WriteRequest(nc, wire.RouteMap, streamReq(1)); err != nil {
		t.Fatal(err)
	}
	start := time.Now() // never read: the first netmap's write blocks on the pipe
	waitDone(t, done, 5*time.Second, "stalled stream")
	if took := time.Since(start); took < 150*time.Millisecond || !coreLogs.Has("i/o timeout") || len(e.s.slots) != 0 {
		t.Fatalf("after %v: logs %q, slots %d", took, coreLogs.Lines(), len(e.s.slots))
	}
	waitStreams(t, e, 0)
}

// DW-1.5: at MaxStreams a further stream gets the stream-limit envelope
// after the handshake and its connection closes, while register and
// non-streaming map calls are still served; a node's second stream
// replaces its first (which closes) and does not count.
func TestDW_1_5_StreamLimitAndReplace(t *testing.T) {
	e := newEnv(t, Options{MaxConns: 3}, hub(core.HubConfig{MaxStreams: 1}))
	addr, stop := serveOn(t, e)
	defer stop()
	a, b := e.machineNode(t, 1), e.machineNode(t, 2)
	nc1, _ := openStream(t, addr, e, a, 1)
	ncB, r := openStream(t, addr, e, b, 2)
	if r.Error != wire.ErrStreamLimit || r.Body != nil {
		t.Fatalf("beyond the cap: %+v", r)
	}
	if _, err := wire.ReadResponse(ncB); !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("refused stream's conn not closed: %v", err)
	}
	nc, err := dialUpgrade(t, addr, b, e.key.Public())
	if err != nil {
		t.Fatal(err)
	}
	if r := call(t, nc, wire.RouteMap, wire.MapRequest{DiscoKey: testDisco, NodeKey: registerReq(2, "").NodeKey}); r.Error != "" {
		t.Fatalf("one-shot map at the stream cap: %+v", r)
	}
	nc, err = dialUpgrade(t, addr, key.NewMachine(), e.key.Public())
	if err != nil {
		t.Fatal(err)
	}
	if r := call(t, nc, wire.RouteRegister, registerReq(3, e.authKey)); r.Error != "" {
		t.Fatalf("register at the stream cap: %+v", r)
	}
	nc2, r := openStream(t, addr, e, a, 1) // same node, at the cap
	if r.Error != "" {
		t.Fatalf("replacement refused: %+v", r)
	}
	nc1.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		if _, err := wire.ReadResponse(nc1); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
			t.Fatalf("first stream: %v, want closed", err)
		}
	}
	waitStreams(t, e, 1)
	nc2.Close()
}

// The stream's own failure paths: clearing the read deadline fails; the
// node sends data on its stream; its bytes are not a valid Noise message.
func TestStreamFaults(t *testing.T) {
	t.Run("read deadline", func(t *testing.T) {
		e := newEnv(t, Options{}, hub(core.HubConfig{}))
		m := e.machineNode(t, 1)
		srv, cli := net.Pipe()
		defer cli.Close()
		done := e.serveWrapped(t, m, &faultConn{Conn: srv, failReadDeadline: true, readDeadlines: 1}, cli, func(nc *noise.Conn) {
			wire.WriteRequest(nc, wire.RouteMap, streamReq(1))
		})
		waitDone(t, done, 5*time.Second, "handler")
		if !e.logs.Has(errFault.Error()) || len(e.core.Streams()) != 0 {
			t.Fatalf("logs %q", e.logs.Lines())
		}
	})
	t.Run("write deadline", func(t *testing.T) {
		e := newEnv(t, Options{}, hub(core.HubConfig{}))
		m := e.machineNode(t, 1)
		srv, cli := net.Pipe()
		defer cli.Close()
		done := e.serveWrapped(t, m, &faultConn{Conn: srv, failWriteDeadline: true, writeDeadlines: 1}, cli, func(nc *noise.Conn) {
			wire.WriteRequest(nc, wire.RouteMap, streamReq(1))
		})
		waitDone(t, done, 5*time.Second, "handler")
		waitStreams(t, e, 0)
	})
	for name, tc := range map[string]struct {
		send func(nc *noise.Conn, raw net.Conn)
		log  string
	}{
		"data on the stream": {func(nc *noise.Conn, _ net.Conn) { nc.Write([]byte("x")) }, "sent data on its map stream"},
		"garbage":            {func(_ *noise.Conn, raw net.Conn) { raw.Write(append([]byte{0, 20}, make([]byte, 20)...)) }, "map stream: "},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, Options{}, hub(core.HubConfig{}))
			addr, stop := serveOn(t, e)
			defer stop()
			m := e.machineNode(t, 1)
			raw, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			nc := upgradeOn(t, raw, m, e.key.Public())
			call(t, nc, wire.RouteMap, streamReq(1))
			tc.send(nc, raw)
			waitStreams(t, e, 0)
			poll.Until(t, 5*time.Second, fmt.Sprintf("a log line with %q", tc.log), func() bool { return e.logs.Has(tc.log) },
				func() string { return fmt.Sprintf("logs %q", e.logs.Lines()) })
		})
	}
}

func decodeBody(b []byte, v any) error { return json.Unmarshal(b, v) }

// upgradeOn upgrades conn as machine.
func upgradeOn(t *testing.T, conn net.Conn, machine key.MachinePrivate, server key.MachinePublic) *noise.Conn {
	t.Helper()
	msg1, finish := initiate(t, machine, server)
	req := &http.Request{Method: http.MethodPost, URL: &urlControl, Host: "lochness", ProtoMajor: 1, ProtoMinor: 1, Header: upgradeHeader(msg1)}
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	nc, err := handshake(conn, finish)
	if err != nil {
		t.Fatal(err)
	}
	return nc
}

// serveWrapped serves one control call for machine on srv (a wrapped pipe
// end) and runs client on the handshaked other end cli; the channel
// closes when the handler returns.
func (e *env) serveWrapped(t *testing.T, machine key.MachinePrivate, srv, cli net.Conn, client func(*noise.Conn)) chan struct{} {
	t.Helper()
	msg1, finish := initiate(t, machine, e.key.Public())
	r := httptest.NewRequest(http.MethodPost, "/control", nil)
	r.Header = upgradeHeader(msg1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.s.Handler().ServeHTTP(newHijacker(srv), r)
	}()
	nc, err := handshake(cli, finish)
	if err != nil {
		t.Fatal(err)
	}
	client(nc)
	return done
}
