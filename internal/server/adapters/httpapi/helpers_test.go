package httpapi

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/httpx"
	"github.com/ryanthedev/lochness/internal/platform/noise"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

// testDisco is the disco key test requests carry: the server refuses a
// zero one.
var testDisco = keys.DiscoPublicFromRaw32([32]byte{0xd1})

var (
	t0         = time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	urlControl = url.URL{Path: wire.ControlPath}
)

// env is a Server over an in-memory core.
type env struct {
	s       *Server
	core    *core.Service
	key     key.MachinePrivate
	clk     *clock.Fake
	logs    *logtest.Recorder
	authKey string // reusable
}

// newEnv builds a Server; deps may adjust the core's Deps (store, pool).
func newEnv(t *testing.T, o Options, deps ...func(*core.Deps)) *env {
	t.Helper()
	d := core.Deps{Store: storetest.NewMem(), Clock: clock.NewFake(t0), Random: storetest.NewSeqRand(0)}
	for _, f := range deps {
		f(&d)
	}
	e := &env{core: core.New(d), key: key.NewMachine(), clk: clock.NewFake(t0), logs: &logtest.Recorder{}}
	text, _, err := e.core.CreatePreAuthKey(context.Background(), core.PreAuthKeyOptions{Reusable: true, Expiry: time.Hour})
	if err == nil {
		e.authKey = text
	}
	o.Core, o.Key, o.Logf = e.core, e.key, e.logs.Logf
	if o.Clock == nil {
		o.Clock = e.clk
	}
	e.s = New(o)
	return e
}

// snapshot renders every node and pre-auth key, to compare store states.
func (e *env) snapshot(t *testing.T) string {
	t.Helper()
	ns, err := e.core.ListNodes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ks, err := e.core.ListPreAuthKeys(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%+v\n%+v", ns, ks)
}

// upgradeHeader returns the client upgrade headers for msg1.
func upgradeHeader(msg1 []byte) http.Header {
	return http.Header{
		"Upgrade":            {wire.UpgradeProtocol},
		"Connection":         {"Upgrade"},
		wire.HandshakeHeader: {base64.StdEncoding.EncodeToString(msg1)},
	}
}

type finishFunc = func(context.Context, net.Conn) (*noise.Conn, error)

func initiate(t *testing.T, machine key.MachinePrivate, server key.MachinePublic) ([]byte, finishFunc) {
	t.Helper()
	msg1, finish, err := noise.Initiate(noise.ClientOptions{Machine: machine, Server: server, Prologue: []byte(wire.NoisePrologue)})
	if err != nil {
		t.Fatal(err)
	}
	return msg1, finish
}

// errStatus is a non-101 answer to an upgrade.
type errStatus struct{ resp *http.Response }

func (e errStatus) Error() string { return e.resp.Status }

// handshake reads the 101 from conn and completes the Noise handshake.
func handshake(conn net.Conn, finish finishFunc) (*noise.Conn, error) {
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return nil, errStatus{resp}
	}
	return finish(context.Background(), httpx.BufferedConn{Conn: conn, R: br})
}

// dialUpgrade upgrades a new TCP connection to addr as machine.
func dialUpgrade(t *testing.T, addr string, machine key.MachinePrivate, server key.MachinePublic) (*noise.Conn, error) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	msg1, finish := initiate(t, machine, server)
	req := &http.Request{Method: http.MethodPost, URL: &urlControl, Host: "lochness", ProtoMajor: 1, ProtoMinor: 1, Header: upgradeHeader(msg1)}
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	return handshake(conn, finish)
}

// call makes one call on an upgraded conn and returns the response.
func call(t *testing.T, nc *noise.Conn, route string, body any) wire.Response {
	t.Helper()
	if err := wire.WriteRequest(nc, route, body); err != nil {
		t.Fatal(err)
	}
	resp, err := wire.ReadResponse(nc)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// waitServerClose fails t unless the server closes nc within 5 s with
// nothing more sent, at a message boundary. serveControl runs call, which
// logs the call, and only then closes the connection (untrack), so after
// this returns the call's log line is recorded.
func waitServerClose(t *testing.T, nc *noise.Conn) {
	t.Helper()
	if err := nc.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if n, err := nc.Read(b[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("waiting for the server to close: read %d bytes, %v", n, err)
	}
}

// hijacker is a ResponseWriter whose Hijack hands out conn and brw.
type hijacker struct {
	*httptest.ResponseRecorder
	conn net.Conn
	brw  *bufio.ReadWriter
	err  error
}

func newHijacker(conn net.Conn) *hijacker {
	return &hijacker{ResponseRecorder: httptest.NewRecorder(), conn: conn,
		brw: bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))}
}

func (h *hijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h.err != nil {
		return nil, nil, h.err
	}
	return h.conn, h.brw, nil
}

// pipeCall runs serveControl for machine on one end of a net.Pipe (via a
// fake Hijacker) in the background and returns the client end, the
// finish function and a channel closed when the handler returns.
func (e *env) pipeCall(t *testing.T, machine key.MachinePrivate) (net.Conn, finishFunc, chan struct{}) {
	t.Helper()
	srv, cli := net.Pipe()
	t.Cleanup(func() { cli.Close(); srv.Close() })
	msg1, finish := initiate(t, machine, e.key.Public())
	r := httptest.NewRequest(http.MethodPost, wire.ControlPath, nil)
	r.Header = upgradeHeader(msg1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.s.Handler().ServeHTTP(newHijacker(srv), r)
	}()
	return cli, finish, done
}

// waitDone fails t unless done closes within d.
func waitDone(t *testing.T, done <-chan struct{}, d time.Duration, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s: still running after %v", what, d)
	}
}

// faultConn wraps a net.Conn and fails the named methods.
type faultConn struct {
	net.Conn
	failWrite, failReadDeadline, failWriteDeadline bool
	writes                                         int // successful writes before failWrite applies
	writeDeadlines                                 int // successful SetWriteDeadline calls before failWriteDeadline applies
	readDeadlines                                  int // successful SetReadDeadline calls before failReadDeadline applies
}

var errFault = errors.New("injected fault")

func (f *faultConn) Write(b []byte) (int, error) {
	if f.failWrite {
		if f.writes == 0 {
			return 0, errFault
		}
		f.writes--
	}
	return f.Conn.Write(b)
}

func (f *faultConn) SetReadDeadline(t time.Time) error {
	if f.failReadDeadline {
		if f.readDeadlines == 0 {
			return errFault
		}
		f.readDeadlines--
	}
	return f.Conn.SetReadDeadline(t)
}

func (f *faultConn) SetWriteDeadline(t time.Time) error {
	if f.failWriteDeadline {
		if f.writeDeadlines == 0 {
			return errFault
		}
		f.writeDeadlines--
	}
	return f.Conn.SetWriteDeadline(t)
}

func machineOf(k key.MachinePrivate) keys.MachinePublic { return tskey.FromMachine(k.Public()) }

func registerReq(n byte, authKey string) wire.RegisterRequest {
	return wire.RegisterRequest{DiscoKey: testDisco, NodeKey: keys.NodePublicFromRaw32([32]byte{2, n}), AuthKey: authKey, Hostname: fmt.Sprint("node", n)}
}

func mustAddrPort(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }
