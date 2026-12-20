package nebridge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/batchconn"
	"github.com/ryanthedev/lochness/internal/node/adapters/control"
	"github.com/ryanthedev/lochness/internal/node/adapters/keychainid"
	"github.com/ryanthedev/lochness/internal/node/adapters/statestore"
	"github.com/ryanthedev/lochness/internal/node/adapters/wgdevice"
	"github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/poll"
)

// The node tests below run the real adapters (Keychain identity over the
// host, statestore in t.TempDir, connmgr on real UDP, wgdevice on a
// channel TUN) against a fake control server (newControl), unless a test
// says otherwise.

// testHost is a fake Swift side. Its apply_settings answers at once with
// fd (through the Bridge in b), or, with hold set, keeps the request in
// pending for the test to answer.
type testHost struct {
	b       atomic.Pointer[Bridge]
	hold    atomic.Bool
	fd      atomic.Int32
	getErr  error
	mu      sync.Mutex
	logs    []string
	secrets map[string][]byte
	pending []applyReq
	applied []string // every settings JSON asked for
}

type applyReq struct {
	h  int32
	id int64
	js string
}

func (h *testHost) Log(level int, msg string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.logs = append(h.logs, fmt.Sprint(level, " ", msg))
}

func (h *testHost) ApplySettings(t int32, id int64, js []byte) {
	h.mu.Lock()
	h.applied = append(h.applied, string(js))
	h.mu.Unlock()
	if h.hold.Load() {
		h.mu.Lock()
		h.pending = append(h.pending, applyReq{t, id, string(js)})
		h.mu.Unlock()
		return
	}
	if err := h.b.Load().SettingsDone(t, id, int(h.fd.Load()), ""); err != nil {
		h.Log(LogError, "test host: "+err.Error())
	}
}

func (h *testHost) SecretGet(name string) ([]byte, bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.getErr != nil {
		return nil, false, h.getErr
	}
	v, ok := h.secrets[name]
	return bytes.Clone(v), ok, nil
}

func (h *testHost) SecretPut(name string, value []byte) (bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.secrets[name]; ok {
		return true, nil
	}
	h.secrets[name] = bytes.Clone(value)
	return false, nil
}

func (h *testHost) SecretReplace(name string, value []byte) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.secrets[name] = bytes.Clone(value)
	return nil
}

func (h *testHost) SecretDelete(name string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.secrets, name)
	return nil
}

func (h *testHost) has(sub string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, l := range h.logs {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}

func (h *testHost) lines() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.logs...)
}

// takePending waits for an outstanding apply_settings request.
func (h *testHost) takePending(t *testing.T) applyReq {
	t.Helper()
	var r applyReq
	poll.Until(t, 10*time.Second, "an apply_settings request", func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		if len(h.pending) == 0 {
			return false
		}
		r, h.pending = h.pending[0], h.pending[1:]
		return true
	}, nil)
	return r
}

// noAuthKeyInLogs fails t when a log line carries the test auth key.
func (h *testHost) noAuthKeyInLogs(t *testing.T) {
	t.Helper()
	for _, l := range h.lines() {
		if strings.Contains(l, testAuthKey) {
			t.Errorf("log line carries the auth key: %q", l)
		}
	}
}

// chanTUN is Options.NewTUN over a tuntest channel TUN; attach records
// the fds and fails with attachErr when set.
type chanTUN struct {
	mu        sync.Mutex
	fds       []int
	attachErr error
}

func (c *chanTUN) newTUN(int) (tun.Device, func(int) error, error) {
	return tuntest.NewChannelTUN().TUN(), func(fd int) error {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.fds = append(c.fds, fd)
		return c.attachErr
	}, nil
}

func (c *chanTUN) attached() []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]int(nil), c.fds...)
}

// testBridge is a Bridge over a testHost answering with fd 7 and channel
// TUNs, plus o's other fields.
func testBridge(t *testing.T, o Options) (*Bridge, *testHost, *chanTUN) {
	host := &testHost{secrets: map[string][]byte{}}
	host.fd.Store(7)
	tuns := &chanTUN{}
	if o.NewTUN == nil {
		o.NewTUN = tuns.newTUN
	}
	o.Logf = t.Logf
	b := New(host, o)
	host.b.Store(b)
	t.Cleanup(func() { host.noAuthKeyInLogs(t) })
	return b, host, tuns
}

// startT starts a tunnel and stops it when the test ends.
func startT(t *testing.T, b *Bridge, url, dir, extra string) int32 {
	t.Helper()
	h, err := b.Start(fmt.Appendf(nil, `{"v":1,"server_url":%q,"state_dir":%q%s}`, url, dir, extra))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Stop(h) })
	return h
}

func waitStatus(t *testing.T, b *Bridge, h int32, what string, cond func(status) bool) status {
	t.Helper()
	var st status
	poll.Until(t, 10*time.Second, what, func() bool { st = statusOf(t, b, h); return cond(st) },
		func() string { raw, _ := b.Status(h); return string(raw) })
	return st
}

func running(st status) bool { return st.BackendState == localapi.StateRunning }

func mkey(b byte) keys.MachinePublic {
	var k keys.MachinePublic
	if err := k.UnmarshalText([]byte("mkey:" + strings.Repeat(fmt.Sprintf("%02x", b), 32))); err != nil {
		panic(err)
	}
	return k
}

const fakeURL = "http://ctl.test:8443"

// fakeServer is a control server behind newControl. It holds key; it
// registers every node as nodeID with addrs unless refuse is set.
type fakeServer struct {
	mu        sync.Mutex
	key       keys.MachinePublic
	refuse    bool
	down      bool // Register fails as an unreachable server would
	nodeID    uint64
	addrs     []netip.Prefix
	registers int
	reqs      []wire.RegisterRequest
	fetches   int
	peers     []wire.Node     // the netmap's peers
	dns       *wire.DNSConfig // the netmap's MagicDNS; nil = off
	derpMap   wire.DERPMap    // the netmap's relays; zero = none
	roots     [][]byte        // every SetTLSRoots
	push      chan struct{}   // pushNetmap: the live stream sends the current netmap again
}

func newFakeServer(t *testing.T) *fakeServer {
	f := &fakeServer{key: mkey(1), nodeID: 5, addrs: []netip.Prefix{netip.MustParsePrefix("100.64.0.5/32"), netip.MustParsePrefix("fd7a:115c:a1e0::5/128")},
		push: make(chan struct{})}
	saved := newControl
	newControl = func(control.Options) core.ControlConnector { return f }
	t.Cleanup(func() { newControl = saved })
	return f
}

func (f *fakeServer) set(fn func(*fakeServer)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func (f *fakeServer) counts() (registers, fetches int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.registers, f.fetches
}

func (f *fakeServer) SetTLSRoots(pem []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.roots = append(f.roots, pem)
	return nil
}

// CanonicalURL takes http and https.
func (f *fakeServer) CanonicalURL(raw string) (string, error) {
	if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
		return "", fmt.Errorf("fake: server URL %q: the scheme must be http or https", raw)
	}
	return strings.TrimSuffix(raw, "/"), nil
}

func (f *fakeServer) FetchServerKey(context.Context, string) (keys.MachinePublic, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fetches++
	return f.key, nil
}

func (f *fakeServer) Client(_ string, pin keys.MachinePublic) core.ControlClient {
	return &fakeClient{f: f, pin: pin}
}

type fakeClient struct {
	f   *fakeServer
	pin keys.MachinePublic
}

func (c *fakeClient) Register(_ context.Context, req wire.RegisterRequest) (wire.RegisterResponse, error) {
	f := c.f
	f.mu.Lock()
	defer f.mu.Unlock()
	f.registers++
	f.reqs = append(f.reqs, req)
	switch {
	case c.pin != f.key:
		return wire.RegisterResponse{}, core.ServerKeyChangedError{Pinned: c.pin, Offered: f.key}
	case f.refuse:
		return wire.RegisterResponse{Error: "invalid auth key"}, nil
	case f.down:
		return wire.RegisterResponse{}, errors.New("fake: server unreachable")
	}
	return wire.RegisterResponse{NodeID: f.nodeID, Addresses: f.addrs, Authorized: true}, nil
}

func (c *fakeClient) Map(ctx context.Context, req wire.MapRequest, on func(*wire.MapResponse) error) error {
	netmap := func() *wire.MapResponse {
		c.f.mu.Lock()
		defer c.f.mu.Unlock()
		return &wire.MapResponse{Self: wire.Node{ID: c.f.nodeID, NodeKey: req.NodeKey, Addresses: c.f.addrs}, Peers: c.f.peers, DNS: c.f.dns, DERPMap: c.f.derpMap}
	}
	if err := on(netmap()); err != nil || !req.Stream {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-c.f.push:
			if err := on(netmap()); err != nil {
				return err
			}
		}
	}
}

// pushNetmap has the live map stream send the current netmap again; it
// waits for a stream to take it.
func (f *fakeServer) pushNetmap() { f.push <- struct{}{} }

func (*fakeClient) StreamLocalAddr() (netip.AddrPort, bool) { return netip.AddrPort{}, false }

// loadState reads the state in dir (no tunnel may run on it).
func loadState(t *testing.T, dir string) core.State {
	t.Helper()
	s, err := statestore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	st, err := s.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// DW-4.4: a refused auth key ends in the need-auth state after one
// register attempt, recorded as start_error; the key is never logged.
func TestP4_DW_4_4_RejectedAuthKeyOneRegister(t *testing.T) {
	f := newFakeServer(t)
	f.set(func(f *fakeServer) { f.refuse = true })
	b, _, _ := testBridge(t, Options{})
	h := startT(t, b, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)
	st := waitStatus(t, b, h, "start_error", func(st status) bool { return st.Bridge.StartError != nil })
	if st.BackendState != localapi.StateNeedsAuthKey || st.Bridge.StartError.Kind != StartNeedsAuthKey {
		t.Fatalf("status %+v, start_error %+v", st, st.Bridge.StartError)
	}
	check(t, b.Stop(h))
	if reg, _ := f.counts(); reg != 1 {
		t.Fatalf("%d register attempts, want 1", reg)
	}
}

// DW-4.4: Stop while the control loop backs off from an unreachable
// server returns within 1 s; a transient failure is last_error, not
// start_error.
func TestP4_DW_4_4_StopDuringBackoff(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	url := "http://" + ln.Addr().String()
	check(t, ln.Close()) // nobody listens there now: connection refused
	b, host, _ := testBridge(t, Options{})
	h := startT(t, b, url, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)
	st := waitStatus(t, b, h, "a retried failure", func(st status) bool { return st.LastError != "" })
	if st.BackendState != localapi.StateStarting || st.Bridge.StartError != nil {
		t.Fatalf("status %+v, start_error %+v", st, st.Bridge.StartError)
	}
	start := time.Now()
	check(t, b.Stop(h))
	if took := time.Since(start); took > time.Second {
		t.Fatalf("Stop during backoff took %v", took)
	}
	if !host.has("nebridge: tunnel 1: stopped") {
		t.Fatalf("no stop line: %q", host.lines())
	}
}

// retryWait matches the core's key-change retry line.
var retryWait = regexp.MustCompile(`retrying the pinned key in ([^ ]+) \(attempt (\d+)\)`)

// DW-4.8 (fake ports): with a stored pin, a server that offers another key
// sets warning and offered_server_key; the pinned key is retried on a
// capped backoff (1, 2, 4, 5, 5 min plus jitter, fake clock); once the
// server holds the pinned key again the node runs and both are cleared;
// the offered key is never saved.
func TestP4_DW_4_8_KeyChangeBackoff(t *testing.T) {
	f := newFakeServer(t)
	clk := clock.NewFake(time.Unix(1_700_000_000, 0))
	b, host, _ := testBridge(t, Options{Clock: clk})
	dir := t.TempDir()
	h := startT(t, b, fakeURL, dir, `,"auth_key":"`+testAuthKey+`"`)
	waitStatus(t, b, h, "Running", running)
	check(t, b.Stop(h))

	f.set(func(f *fakeServer) { f.key = mkey(2) })
	h = startT(t, b, fakeURL, dir, "")
	st := waitStatus(t, b, h, "the key change", func(st status) bool { return st.OfferedServerKey == mkey(2) })
	if st.Warning == "" || st.ServerKey != mkey(1) || st.Bridge.StartError != nil || st.BackendState != localapi.StateStarting {
		t.Fatalf("status %+v, start_error %+v", st, st.Bridge.StartError)
	}
	wants := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute}
	for i, want := range wants {
		var wait time.Duration
		poll.Until(t, 10*time.Second, fmt.Sprintf("retry line %d", i+1), func() bool {
			for _, l := range host.lines() {
				if m := retryWait.FindStringSubmatch(l); m != nil && m[2] == fmt.Sprint(i+1) {
					wait, _ = time.ParseDuration(m[1])
					return true
				}
			}
			return false
		}, nil)
		if wait != want {
			t.Fatalf("retry %d waits %v, want %v", i+1, wait, want)
		}
		if i == len(wants)-1 {
			f.set(func(f *fakeServer) { f.key = mkey(1) }) // the server holds the pinned key again
		}
		reg, _ := f.counts()
		budget := wait * 5 / 4 // the most one jittered wait can last
		clk.Advance(budget)
		// budget now also caps the extra seconds below, so fake time never
		// runs more than one more jittered wait past the first advance.
		// The core logs the retry line before it arms the retry's timer, so
		// that Advance may have run first and left the timer unfired; then
		// time moves on a second at a time (never past the next retry,
		// which waits at least a minute longer).
		poll.Until(t, 10*time.Second, "the retry", func() bool {
			if r, _ := f.counts(); r > reg {
				return true
			}
			if budget < time.Second { // never run fake time past one jittered wait
				return false
			}
			budget -= time.Second
			clk.Advance(time.Second)
			return false
		}, nil)
	}
	st = waitStatus(t, b, h, "Running again", running)
	if st.Warning != "" || !st.OfferedServerKey.IsZero() || st.ServerKey != mkey(1) {
		t.Fatalf("after the pinned key worked: %+v", st)
	}
	check(t, b.Stop(h))
	if s := loadState(t, dir); s.ServerKey != mkey(1) {
		t.Fatalf("saved pin %v, want %v", s.ServerKey, mkey(1))
	}
}

// DW-4.9 (fake ports): http to https on the same host and port, with the
// same key, keeps the pin, node ID and IP and fetches no key again.
func TestP4_DW_4_9_HTTPToHTTPSKeepsState(t *testing.T) {
	f := newFakeServer(t)
	b, _, _ := testBridge(t, Options{})
	dir := t.TempDir()
	h := startT(t, b, fakeURL, dir, `,"auth_key":"`+testAuthKey+`"`)
	waitStatus(t, b, h, "Running", running)
	check(t, b.Stop(h))
	before := loadState(t, dir)
	h = startT(t, b, "https://ctl.test:8443", dir, "")
	st := waitStatus(t, b, h, "Running on https", running)
	check(t, b.Stop(h))
	after := loadState(t, dir)
	if _, fetches := f.counts(); fetches != 1 || st.Bridge.StartError != nil || after.ServerURL != "https://ctl.test:8443" ||
		after.ServerKey != before.ServerKey || after.NodeID != before.NodeID || after.Addresses[0] != before.Addresses[0] {
		t.Fatalf("fetches %d, state %+v, was %+v", fetches, after, before)
	}
}

// failingStates is a state store whose Load, Save or Close fails.
type failingStates struct {
	stateStore
	load, save, close error
}

func (s failingStates) Load(ctx context.Context) (core.State, error) {
	if s.load != nil {
		return core.State{}, s.load
	}
	return s.stateStore.Load(ctx)
}

func (s failingStates) Save(ctx context.Context, st core.State) error {
	if s.save != nil {
		return s.save
	}
	return s.stateStore.Save(ctx, st)
}

func (s failingStates) Close() error {
	return errors.Join(s.stateStore.Close(), s.close)
}

func useStates(t *testing.T, wrap func(stateStore) stateStore) {
	saved := openStates
	openStates = func(dir string) (stateStore, error) {
		s, err := saved(dir)
		if err != nil {
			return nil, err
		}
		return wrap(s), nil
	}
	t.Cleanup(func() { openStates = saved })
}

// DW-4.9: a forget step whose Load or Save fails is start_error "state":
// no Up (no key fetched, no register), forget_done false; the state store
// is closed again (its lock released, so the dir opens).
func TestP4_DW_4_9_ForgetFailures(t *testing.T) {
	for name, fs := range map[string]failingStates{
		"load": {load: errors.New("disk on fire")},
		"save": {save: errors.New("disk full")},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeServer(t)
			useStates(t, func(s stateStore) stateStore { fs.stateStore = s; return fs })
			b, _, _ := testBridge(t, Options{})
			dir := t.TempDir()
			h := startT(t, b, fakeURL, dir, `,"forget_server":true,"auth_key":"`+testAuthKey+`"`)
			st := statusOf(t, b, h)
			if st.Bridge.StartError == nil || st.Bridge.StartError.Kind != StartState || !strings.Contains(st.Bridge.StartError.Message, "forget the server: disk") || st.Bridge.ForgetDone {
				t.Fatalf("status %+v, start_error %+v", st, st.Bridge.StartError)
			}
			if reg, fetches := f.counts(); reg+fetches != 0 {
				t.Fatalf("Up ran after a failed forget: %d registers, %d fetches", reg, fetches)
			}
			loadState(t, dir)
		})
	}
	t.Run("success", func(t *testing.T) {
		newFakeServer(t)
		b, _, _ := testBridge(t, Options{})
		dir := t.TempDir()
		h := startT(t, b, fakeURL, dir, `,"forget_server":true,"auth_key":"`+testAuthKey+`"`)
		st := waitStatus(t, b, h, "Running after forget", running)
		if !st.Bridge.ForgetDone {
			t.Fatalf("ForgetDone = false, want true: %+v", st.Bridge)
		}
	})
}

// Failures building the node are start_error with the kind of the step;
// the node is Stopped and everything opened is closed again.
func TestStartBuildFailures(t *testing.T) {
	newFakeServer(t)
	t.Run("keychain", func(t *testing.T) {
		b, host, _ := testBridge(t, Options{})
		host.getErr = errors.New("errSecInteractionNotAllowed")
		h := startT(t, b, fakeURL, t.TempDir(), "")
		if st := statusOf(t, b, h); st.BackendState != localapi.StateStopped || st.Bridge.StartError == nil || st.Bridge.StartError.Kind != StartIdentity ||
			!strings.Contains(st.Bridge.StartError.Message, "errSecInteractionNotAllowed") {
			t.Fatalf("status %+v, start_error %+v", st, st.Bridge.StartError)
		}
	})
	t.Run("state dir", func(t *testing.T) {
		b, _, _ := testBridge(t, Options{})
		h := startT(t, b, fakeURL, t.TempDir()+"/missing", "")
		if st := statusOf(t, b, h); st.Bridge.StartError == nil || st.Bridge.StartError.Kind != StartState {
			t.Fatalf("status %+v", st)
		}
	})
	t.Run("connmgr", func(t *testing.T) {
		saved := newConnmgr
		newConnmgr = func(connmgr.Options) (*connmgr.Conn, error) { return nil, errors.New("connmgr: no sockets today") }
		t.Cleanup(func() { newConnmgr = saved })
		b, _, _ := testBridge(t, Options{})
		dir := t.TempDir()
		h := startT(t, b, fakeURL, dir, "")
		if st := statusOf(t, b, h); st.Bridge.StartError == nil || st.Bridge.StartError.Kind != StartFailed || st.Bridge.StartError.Message != "connmgr: no sockets today" {
			t.Fatalf("status %+v", st)
		}
		loadState(t, dir) // the state store was closed
	})
	t.Run("wgdevice", func(t *testing.T) {
		saved := newDevice
		newDevice = func(wgdevice.Options) (*wgdevice.Device, error) { return nil, errors.New("wgdevice: no") }
		t.Cleanup(func() { newDevice = saved })
		b, _, _ := testBridge(t, Options{})
		dir := t.TempDir()
		h := startT(t, b, fakeURL, dir, "")
		if st := statusOf(t, b, h); st.Bridge.StartError == nil || st.Bridge.StartError.Kind != StartFailed {
			t.Fatalf("status %+v", st)
		}
		loadState(t, dir)
	})
	t.Run("up refused", func(t *testing.T) {
		b, _, _ := testBridge(t, Options{})
		h := startT(t, b, "ftp://ctl.test", t.TempDir(), "")
		st := waitStatus(t, b, h, "start_error", func(st status) bool { return st.Bridge.StartError != nil })
		if st.Bridge.StartError.Kind != StartFailed || st.BackendState != localapi.StateStopped || !strings.Contains(st.Bridge.StartError.Message, "scheme") {
			t.Fatalf("status %+v, start_error %+v", st, st.Bridge.StartError)
		}
	})
}

// A state store that fails to close is logged, naming it.
func TestCloseFailureLogged(t *testing.T) {
	newFakeServer(t)
	useStates(t, func(s stateStore) stateStore { return failingStates{stateStore: s, close: errors.New("EIO")} })
	b, host, _ := testBridge(t, Options{})
	h := startT(t, b, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)
	waitStatus(t, b, h, "Running", running)
	check(t, b.Stop(h))
	if !host.has("closing the state store: EIO") {
		t.Fatalf("logs %q", host.lines())
	}
}

// DW-1.9: force_reauth reaches Prefs.ForceReauth: the restarted tunnel
// rotates its node key with the auth key (OldNodeKey the first key),
// replaces lochness.node and deletes lochness.node.next.
func TestP3_DW_1_9_ForceReauthRotates(t *testing.T) {
	f := newFakeServer(t)
	b, host, _ := testBridge(t, Options{})
	dir := t.TempDir()
	h := startT(t, b, fakeURL, dir, `,"auth_key":"`+testAuthKey+`"`)
	waitStatus(t, b, h, "Running", running)
	check(t, b.Stop(h))
	host.mu.Lock()
	first := bytes.Clone(host.secrets[keychainid.NodeKeyItem])
	host.mu.Unlock()
	h = startT(t, b, fakeURL, dir, `,"force_reauth":true,"auth_key":"`+testAuthKey+`"`)
	waitStatus(t, b, h, "Running", running)
	check(t, b.Stop(h))
	f.mu.Lock()
	reqs := slices.Clone(f.reqs)
	f.mu.Unlock()
	last := reqs[len(reqs)-1]
	if len(reqs) != 2 || last.OldNodeKey != reqs[0].NodeKey || last.NodeKey == reqs[0].NodeKey || last.AuthKey != testAuthKey {
		t.Fatalf("register requests %+v", reqs)
	}
	host.mu.Lock()
	defer host.mu.Unlock()
	if _, staged := host.secrets[keychainid.NodeNextItem]; staged || bytes.Equal(host.secrets[keychainid.NodeKeyItem], first) {
		t.Fatal("the rotation was not committed to the Keychain")
	}
	for _, l := range host.logs {
		if strings.Contains(l, "ignored") || strings.Contains(l, testAuthKey) {
			t.Fatalf("log line %q", l)
		}
	}
}

// lc_settings_done's outcomes: applied, unconfirmed with an fd (attached,
// settings_unconfirmed), a failure (its text reaches the router), an
// unknown or already answered request (ErrInvalid); an apply that timed
// out is no longer outstanding.
func TestSettingsDoneOutcomes(t *testing.T) {
	newFakeServer(t)
	clk := clock.NewFake(time.Unix(1_700_000_000, 0))
	b, host, tuns := testBridge(t, Options{Clock: clk})
	host.hold.Store(true)
	h := startT(t, b, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)
	r := host.takePending(t)
	if r.h != h || !strings.Contains(r.js, `"addresses":["100.64.0.5/32","fd7a:115c:a1e0::5/128"]`) {
		t.Fatalf("apply %+v", r)
	}
	check(t, b.SettingsDone(h, r.id, 9, Unconfirmed))
	st := waitStatus(t, b, h, "unconfirmed", func(st status) bool { return st.Bridge.SettingsUnconfirmed && st.Bridge.TUNAttached })
	if st.Bridge.SettingsApplied || tuns.attached()[0] != 9 {
		t.Fatalf("status %+v, fds %v", st.Bridge, tuns.attached())
	}
	if err := b.SettingsDone(h, r.id, 9, ""); Code(err) != CodeInvalid {
		t.Fatalf("a second answer = %v, want ErrInvalid", err)
	}
	// The fake clock runs a timer's func inside Advance, and the router's
	// retry blocks there until its apply is answered: advance on a
	// goroutine and wait for it once the apply is answered.
	advance := func(d time.Duration) func() {
		done := make(chan struct{})
		go func() { defer close(done); clk.Advance(d) }()
		return func() {
			t.Helper()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("Advance did not return")
			}
		}
	}
	wait := advance(2 * time.Second) // the router's first retry (1 s)
	r = host.takePending(t)
	check(t, b.SettingsDone(h, r.id, -5, "the system said no"))
	wait()
	if !host.has(`Swift: "the system said no"`) {
		t.Fatalf("the failure is not logged: %q", host.lines())
	}
	wait = advance(3 * time.Second) // the second retry (2 s)
	r = host.takePending(t)
	timeout := advance(nesettingsTimeout) // the apply times out
	timeout()
	wait()
	if !host.has("applying settings: timed out after 10s") {
		t.Fatalf("the timeout is not logged: %q", host.lines())
	}
	if err := b.SettingsDone(h, r.id, 9, ""); Code(err) != CodeInvalid {
		t.Fatalf("an answer after the timeout = %v, want ErrInvalid", err)
	}
	host.hold.Store(false) // answered at once from here on
	poll.Until(t, 10*time.Second, "applied and Running", func() bool {
		clk.Advance(time.Second) // the core retries its failed attempts on the fake clock
		st := statusOf(t, b, h)
		return st.Bridge.SettingsApplied && !st.Bridge.SettingsUnconfirmed && running(st)
	}, func() string { raw, _ := b.Status(h); return string(raw) })
	check(t, b.Stop(h))
	if err := b.SettingsDone(h, r.id+1, 9, ""); Code(err) != CodeNoHandle {
		t.Fatalf("SettingsDone after Stop = %v, want ErrNoHandle", err)
	}
}

// nesettingsTimeout is the settings router's apply timeout (its default).
const nesettingsTimeout = 10 * time.Second

// A failed attach is logged with its cause and leaves tun_attached false.
func TestAttachFailureLogged(t *testing.T) {
	newFakeServer(t)
	tuns := &chanTUN{attachErr: errors.New("not a utun")}
	b, host, _ := testBridge(t, Options{NewTUN: tuns.newTUN})
	h := startT(t, b, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)
	st := waitStatus(t, b, h, "Running", running)
	if st.Bridge.TUNAttached || !host.has("attach the utun fd 7: not a utun") {
		t.Fatalf("status %+v, logs %q", st.Bridge, host.lines())
	}
}

// Without Options.NewTUN the TUN is fdtun: an fd that is no utun (a pipe)
// is refused by its Attach, logged, and the packets the device writes are
// counted as dropped.
func TestDefaultTUNIsFdtun(t *testing.T) {
	newFakeServer(t)
	r, w, err := os.Pipe()
	check(t, err)
	t.Cleanup(func() { r.Close(); w.Close() })
	b, host, _ := testBridge(t, Options{NewTUN: nil})
	b.opts.NewTUN = nil // testBridge put the channel TUN in
	host.fd.Store(int32(r.Fd()))
	h := startT(t, b, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)
	st := waitStatus(t, b, h, "Running", running)
	if st.Bridge.TUNAttached || !host.has(fmt.Sprintf("attach the utun fd %d: ", r.Fd())) {
		t.Fatalf("status %+v, logs %q", st.Bridge, host.lines())
	}
}

// A TUN made after the router reported an fd gets that fd at once; a
// failing NewTUN is wgdevice's error.
func TestTUNMadeAfterFD(t *testing.T) {
	tuns := &chanTUN{}
	tn := newTunnel(&testHost{}, Options{NewTUN: tuns.newTUN}, poolTuning{}, 1, Config{})
	tn.onTUN(5)
	dev, err := tn.newTUN("utun", 1280)
	check(t, err)
	defer dev.Close()
	if got := tuns.attached(); len(got) != 1 || got[0] != 5 {
		t.Fatalf("attached %v, want [5]", got)
	}
	tn.opts.NewTUN = func(int) (tun.Device, func(int) error, error) { return nil, nil, errors.New("no TUN") }
	if _, err := tn.newTUN("utun", 1280); err == nil || err.Error() != "no TUN" {
		t.Fatalf("newTUN = %v", err)
	}
}

// Wake before any link update does nothing; on an unchanged network it
// rebinds once itself; a failed rebind is logged.
func TestWakeRebind(t *testing.T) {
	newFakeServer(t)
	var fail atomic.Bool
	saved := newConnmgr
	newConnmgr = func(o connmgr.Options) (*connmgr.Conn, error) {
		o.Listen = func(network string, port uint16) (batchconn.Conn, error) {
			if fail.Load() {
				return nil, errors.New("listen refused")
			}
			return batchconn.Listen(context.Background(), nil, network, port, batchconn.Options{BatchSize: 1, Readers: 1})
		}
		return saved(o)
	}
	t.Cleanup(func() { newConnmgr = saved })
	b, host, _ := testBridge(t, Options{})
	h := startT(t, b, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)
	waitStatus(t, b, h, "Running", running)
	check(t, b.Sleep(h))
	check(t, b.Wake(h))
	if st := statusOf(t, b, h); st.Bridge.Rebinds != 0 || st.Bridge.Sleeping {
		t.Fatalf("wake before any link update: %+v", st.Bridge)
	}
	check(t, b.LinkChanged(h, []byte(`{"v":1,"status":"unsatisfied"}`)))
	fail.Store(true)
	check(t, b.Wake(h))
	if st := statusOf(t, b, h); st.Bridge.Rebinds != 1 || !host.has("wake: rebind: ") {
		t.Fatalf("status %+v, logs %q", st.Bridge, host.lines())
	}
	fail.Store(false)
}

// The status of a running node carries the core's status and the bridge
// counters; a failed node's is Stopped with its start_error.
func TestStatusOfRunningNode(t *testing.T) {
	newFakeServer(t)
	b, _, _ := testBridge(t, Options{})
	h := startT(t, b, fakeURL+"/", t.TempDir(), `,"auth_key":"`+testAuthKey+`","hostname":"phone"`)
	st := waitStatus(t, b, h, "Running", running)
	if st.Self.ID != 5 || st.ServerKey != mkey(1) || !st.Bridge.SettingsApplied || !st.Bridge.TUNAttached || st.Bridge.Goroutines == 0 || st.Bridge.HeapBytes == 0 ||
		st.Bridge.ServerURL != fakeURL+"/" || st.ServerURL != fakeURL {
		t.Fatalf("status %+v", st)
	}
	raw, _ := b.Status(h)
	if bytes.Contains(raw, []byte(testAuthKey)) {
		t.Fatalf("status carries the auth key: %s", raw)
	}
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

var _ io.Closer = failingStates{}

// Stop right after Start (the Up goroutine may not have started its
// control loop yet) leaves no loop behind: no register attempt after the
// Stops, and the goroutines come back.
func TestStopRightAfterStart(t *testing.T) {
	f := newFakeServer(t)
	b, _, _ := testBridge(t, Options{})
	base := runtime.NumGoroutine()
	dir := t.TempDir()
	for range 50 {
		h := startT(t, b, fakeURL, dir, `,"auth_key":"`+testAuthKey+`"`)
		check(t, b.Stop(h))
	}
	reg, _ := f.counts()
	poll.Until(t, 10*time.Second, "goroutines back", func() bool { return runtime.NumGoroutine() <= base+2 },
		func() string { return fmt.Sprint(runtime.NumGoroutine(), " goroutines, baseline ", base) })
	if r, _ := f.counts(); r != reg {
		t.Fatalf("%d register attempts after every Stop returned", r-reg)
	}
}

// Row 33: one tunnel at a time. Every tunnel uses the host's one Keychain
// identity, so a second live one would register as the same node and
// fight over its endpoints; Start refuses it (ErrState, "already
// running") and leaves the live one running. After Stop a Start works.
func TestSecondStartRefusedWhileLive(t *testing.T) {
	newFakeServer(t)
	b, _, _ := testBridge(t, Options{})
	h1 := startT(t, b, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)
	waitStatus(t, b, h1, "tunnel 1 Running", running)
	h, err := b.Start(fmt.Appendf(nil, `{"v":1,"server_url":%q,"state_dir":%q}`, fakeURL, t.TempDir()))
	if h != 0 || Code(err) != CodeState || !strings.Contains(err.Error(), fmt.Sprintf("already running: tunnel %d is live", h1)) {
		t.Fatalf("second Start = %d, %v", h, err)
	}
	if st := statusOf(t, b, h1); !running(st) {
		t.Fatalf("tunnel 1 after the refused Start: %+v", st)
	}
	check(t, b.Stop(h1))
	h2 := startT(t, b, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)
	if st := waitStatus(t, b, h2, "tunnel 2 Running", running); h2 != h1+1 || st.Bridge.Handle != h2 {
		t.Fatalf("handle %d after the stop, status %+v", h2, st.Bridge)
	}
}

// blockingSecrets holds SecretGet until release is closed, so a Start
// stays in its build.
type blockingSecrets struct {
	*testHost
	entered chan struct{}
	release chan struct{}
}

func (h blockingSecrets) SecretGet(name string) ([]byte, bool, error) {
	select {
	case h.entered <- struct{}{}:
	default:
	}
	<-h.release
	return h.testHost.SecretGet(name)
}

// A tunnel is live until its Stop returns: while Stop waits for a Start
// still building, another Start is refused.
func TestStartRefusedUntilStopReturns(t *testing.T) {
	newFakeServer(t)
	host := blockingSecrets{testHost: &testHost{secrets: map[string][]byte{}}, entered: make(chan struct{}, 1), release: make(chan struct{})}
	b := New(host, Options{NewTUN: (&chanTUN{}).newTUN, Logf: t.Logf})
	host.b.Store(b)
	cfg := fmt.Appendf(nil, `{"v":1,"server_url":%q,"state_dir":%q,"auth_key":%q}`, fakeURL, t.TempDir(), testAuthKey)
	started := make(chan error, 1)
	go func() { _, err := b.Start(cfg); started <- err }()
	<-host.entered
	stopped := make(chan error, 1)
	go func() { stopped <- b.Stop(1) }()
	poll.Until(t, 10*time.Second, "Stop took tunnel 1 out of the table", func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		_, ok := b.tunnels[1]
		return !ok
	}, func() string { return "tunnel 1 still in the table" })
	if h, err := b.Start(cfg); h != 0 || Code(err) != CodeState {
		t.Fatalf("Start during Stop = %d, %v", h, err)
	}
	close(host.release)
	check(t, <-started)
	check(t, <-stopped)
	h := startT(t, b, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)
	waitStatus(t, b, h, "tunnel 2 Running", running)
}

// A Start that panics (the shim recovers it) never returned its handle,
// so the handle is not left live: the next Start works.
func TestStartPanicLeavesNothingLive(t *testing.T) {
	newFakeServer(t)
	b, _, _ := testBridge(t, Options{})
	saved := openStates // the first adapter that opens anything: a panic there leaves nothing open
	openStates = func(string) (stateStore, error) { panic("boom states") }
	func() {
		defer func() {
			if r := recover(); r != "boom states" {
				t.Fatalf("recovered %v", r)
			}
		}()
		b.Start(fmt.Appendf(nil, `{"v":1,"server_url":%q,"state_dir":%q}`, fakeURL, t.TempDir()))
	}()
	openStates = saved
	if b.live != 0 || len(b.tunnels) != 0 {
		t.Fatalf("live %d, %d tunnels after a panicking Start", b.live, len(b.tunnels))
	}
	h := startT(t, b, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)
	waitStatus(t, b, h, "tunnel 2 Running", running)
}

// A Start that panics while a Stop of its handle waits on it leaves the
// handle to that Stop: it stays live until the Stop returns, and that
// Stop clears only its own handle. Before the fix the panic cleared live,
// a second Start was admitted, and the late Stop cleared that tunnel's
// liveness, so a third Start ran alongside the second.
func TestStartPanicDuringStopKeepsOneLive(t *testing.T) {
	newFakeServer(t)
	host := &testHost{secrets: map[string][]byte{}}
	host.fd.Store(7)
	inStop, release := make(chan struct{}), make(chan struct{})
	logf := func(format string, args ...any) {
		msg := fmt.Sprintf(format, args...)
		t.Log(msg)
		if strings.HasSuffix(msg, "tunnel 1: stopped") {
			close(inStop)
			<-release // hold Stop(1) after it ran stop, before it clears live
		}
	}
	var once sync.Once
	unhold := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unhold) // a failed check must not leave Stop(1) held
	b := New(host, Options{NewTUN: (&chanTUN{}).newTUN, Logf: logf})
	host.b.Store(b)
	t.Cleanup(func() { host.noAuthKeyInLogs(t) })
	cfg := func() []byte {
		return fmt.Appendf(nil, `{"v":1,"server_url":%q,"state_dir":%q,"auth_key":%q}`, fakeURL, t.TempDir(), testAuthKey)
	}

	saved := openStates
	entered, boom := make(chan struct{}), make(chan struct{})
	var boomOnce sync.Once
	explode := func() { boomOnce.Do(func() { close(boom) }) }
	openStates = func(string) (stateStore, error) { close(entered); <-boom; panic("boom states") }
	t.Cleanup(func() { explode(); openStates = saved }) // a failed check must not leave Start(1) blocked or the seam replaced
	panicked := make(chan any, 1)
	go func() {
		defer func() { panicked <- recover() }()
		b.Start(cfg())
	}()
	<-entered
	stopped := make(chan error, 1)
	go func() { stopped <- b.Stop(1) }()
	poll.Until(t, 10*time.Second, "Stop took tunnel 1 out of the table", func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		_, ok := b.tunnels[1]
		return !ok
	}, func() string { return "tunnel 1 still in the table" })
	explode()
	if r := <-panicked; r != "boom states" {
		t.Fatalf("recovered %v", r)
	}
	openStates = saved
	<-inStop
	if h, err := b.Start(cfg()); h != 0 || Code(err) != CodeState {
		t.Fatalf("Start while Stop(1) has not returned = %d, %v; want ErrState", h, err)
	}
	unhold()
	check(t, <-stopped)
	h := startT(t, b, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)
	if h != 2 {
		t.Fatalf("handle %d, want 2", h)
	}
	if h3, err := b.Start(cfg()); h3 != 0 || Code(err) != CodeState {
		t.Fatalf("third Start alongside tunnel 2 = %d, %v; want ErrState", h3, err)
	}
	waitStatus(t, b, h, "tunnel 2 Running", running)
}

// Row 34: Stop while the settings router's retry waits on Swift (which
// never answers) and the control loop has entered Router.Set with a
// changed config returns at once and leaves no goroutines. Before the
// fix, Backend.Close waited for the loop, the loop's Set for the retry's
// apply lock, and the retry for Router.Close, which Stop ran only after
// Backend.Close: on the fake clock that never ended.
func TestStopDuringRetryApplyAndChangedSet(t *testing.T) {
	f := newFakeServer(t)
	clk := clock.NewFake(time.Unix(1_700_000_000, 0))
	b, host, _ := testBridge(t, Options{Clock: clk})
	base := runtime.NumGoroutine()
	host.hold.Store(true)
	h := startT(t, b, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)
	r := host.takePending(t) // the registered addresses' apply
	// It fails: the router arms its 1 s retry, the attempt fails and the
	// core backs off (1 to 1.25 s).
	check(t, b.SettingsDone(h, r.id, -1, "the system said no"))
	// The core logs the failed attempt after Set returned, so the retry
	// is armed by then.
	poll.Until(t, 10*time.Second, "the failed attempt", func() bool { return host.has("attempt 1 failed") }, nil)
	retried := make(chan struct{})
	go func() { defer close(retried); clk.Advance(time.Second) }() // the retry fires and blocks in Apply
	host.takePending(t)                                            // the retry's request: never answered
	f.set(func(f *fakeServer) { f.addrs = []netip.Prefix{netip.MustParsePrefix("100.64.0.6/32")} })
	// Advance through the core's backoff (staying well inside the retry's
	// 10 s apply timeout) until its new attempt queues a Set of the
	// changed addresses behind the retry.
	limit := clk.Now().Add(5 * time.Second)
	poll.Until(t, 10*time.Second, "the loop's Set queued behind the retry", func() bool {
		if setBlocked() {
			return true
		}
		if clk.Now().Before(limit) {
			clk.Advance(100 * time.Millisecond)
		}
		return false
	}, func() string { return fmt.Sprint("fake time ", clk.Now(), ", logs ", host.lines()) })
	before := len(host.lines())
	stopped := make(chan error, 1)
	go func() { stopped <- b.Stop(h) }()
	select {
	case err := <-stopped:
		check(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("Stop stalled behind the settings retry")
	}
	select {
	case <-retried:
	case <-time.After(10 * time.Second):
		t.Fatal("the retry's Advance did not return after Stop")
	}
	poll.Until(t, 10*time.Second, "goroutines back", func() bool { return runtime.NumGoroutine() <= base+2 },
		func() string { return fmt.Sprint(runtime.NumGoroutine(), " goroutines, baseline ", base) })
	for _, l := range host.lines()[before:] {
		if strings.Contains(l, "failed") || strings.Contains(l, "router closed") {
			t.Errorf("Stop logged a failure: %q", l)
		}
	}
}

// setBlocked reports whether a goroutine waits in nesettings' Router.Set
// for the apply lock: in Set's own select (a Set in Apply has Apply on
// top), or, before row 34, on its mutex.
func setBlocked() bool {
	buf := make([]byte, 1<<20)
	for _, g := range strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
		if lines := strings.SplitN(g, "\n", 3); len(lines) > 1 && (strings.Contains(lines[0], "[select") && strings.Contains(lines[1], "nesettings.(*Router).set(") ||
			strings.Contains(lines[0], "[sync.Mutex.Lock") && strings.Contains(g, "nesettings.(*Router).Set(")) {
			return true
		}
	}
	return false
}

// tun_attached says whether a utun is attached: a later fd that fails to
// attach leaves the earlier one (fdtun keeps it, or swapped to the new
// one and only closing the old failed); a new TUN starts unattached.
func TestAttachedFlagAfterFailedReattach(t *testing.T) {
	tuns := &chanTUN{}
	tn := newTunnel(&testHost{}, Options{NewTUN: tuns.newTUN}, poolTuning{}, 1, Config{})
	dev, err := tn.newTUN("utun", 1280)
	check(t, err)
	defer dev.Close()
	attached := func() bool { tn.mu.Lock(); defer tn.mu.Unlock(); return tn.attached }
	tn.onTUN(5)
	if !attached() {
		t.Fatal("fd 5 attached, but the flag is false")
	}
	tuns.mu.Lock()
	tuns.attachErr = errors.New("fdtun: dup of fd 6: bad file descriptor")
	tuns.mu.Unlock()
	tn.onTUN(6)
	if !attached() {
		t.Fatal("a failed attach of fd 6 cleared the flag; fd 5 is still attached")
	}
	dev2, err := tn.newTUN("utun", 1280) // attaches fd 6 again, and fails
	check(t, err)
	defer dev2.Close()
	if attached() {
		t.Fatal("a new TUN whose attach failed counts as attached")
	}
	if got := tuns.attached(); fmt.Sprint(got) != "[5 6 6]" {
		t.Fatalf("attach calls %v", got)
	}
}

// failClose fails its Close.
type failClose struct{}

func (failClose) Close() error { return errors.New("boom") }

// closeLogged logs a failed Close with what was closed, and nothing on
// success (node.close closes the WireGuard device through it).
func TestCloseLogged(t *testing.T) {
	var lines []string
	logf := func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	closeLogged(logf, "WireGuard device", io.NopCloser(nil))
	closeLogged(logf, "WireGuard device", failClose{})
	if len(lines) != 1 || lines[0] != "closing the WireGuard device: boom" {
		t.Fatalf("lines = %q", lines)
	}
}
