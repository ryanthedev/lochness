package core

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/backoff"
	"github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// Backend tests run inside a synctest bubble with a fake clock: the
// control loop runs on its own goroutine, and synctest.Wait returns once
// it is blocked (on a timer, or on a scripted port call).

var (
	pinP     = keys.MachinePublicFromRaw32([32]byte{0xa1})
	pinQ     = keys.MachinePublicFromRaw32([32]byte{0xb2})
	selfKey  = nodeKey(1)
	selfDisc = keys.DiscoPublicFromRaw32([32]byte{0xd1})
	selfAddr = pfxs("100.64.0.1/32", "fd00::1/128")
)

// recClock is a Fake clock that records every NewTimer duration (the
// loop's waits; attempt timeouts use AfterFunc).
type recClock struct {
	*clock.Fake
	mu   sync.Mutex
	durs []time.Duration
}

func (c *recClock) NewTimer(d time.Duration) clock.Timer {
	c.mu.Lock()
	c.durs = append(c.durs, d)
	c.mu.Unlock()
	return c.Fake.NewTimer(d)
}

func (c *recClock) waits() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.durs)
}

// xorshift is a deterministic Random.
type xorshift struct{ s uint64 }

func (x *xorshift) Read(p []byte) (int, error) {
	for i := range p {
		x.s ^= x.s << 13
		x.s ^= x.s >> 7
		x.s ^= x.s << 17
		p[i] = byte(x.s)
	}
	return len(p), nil
}

type failingRandom struct{}

func (failingRandom) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

// harness is every port of the Backend in one scripted fake. It records
// the port calls in order in events.
type harness struct {
	t   *testing.T
	clk *recClock
	b   *Backend

	mu        sync.Mutex
	events    []string
	logs      logtest.Recorder
	st        State
	loadErr   error
	saveErr   error
	saves     []State
	clients   []keys.MachinePublic
	registers []wire.RegisterRequest
	maps      int
	dpCalls   []DataPlaneConfig
	dpErr     error
	eps       []netip.AddrPort
	epsErr    error
	serverKey keys.MachinePublic // what FetchServerKey returns
	fetchErr  error
	urlErr    error
	roots     [][]byte // every SetTLSRoots, in order (not in events)
	rootsErr  error
	register  func(ctx context.Context, req wire.RegisterRequest) (wire.RegisterResponse, error)
	mapFn     func(ctx context.Context) (*wire.MapResponse, error)
	peers     []wire.Node // the default netmap's peers
	reqs      []wire.MapRequest
	push      chan push                                    // envelopes for the open stream, or its end
	onceErr   func(context.Context, wire.MapRequest) error // fails one-shot map calls when it returns an error
	changes   chan struct{}                                // EndpointSource.Changes; nil = never signals
	streamAt  netip.AddrPort                               // the local address the next stream opens with; invalid = unknown
	openAt    netip.AddrPort                               // the open stream's (StreamLocalAddr)
	streaming bool
	order     []string     // data plane applies and filter sets, in order (not in events)
	filters   []FilterSpec // every SetRules spec
}

// push is one scripted stream event: a netmap or keepalive, or (err set,
// or clean) the end of the stream.
type push struct {
	nm    *wire.MapResponse
	err   error
	clean bool // Map returns nil, as a server closing without error would
}

func newHarness(t *testing.T, seed uint64) *harness {
	h := &harness{t: t, clk: &recClock{Fake: clock.NewFake(time.Unix(1e9, 0))}, serverKey: pinP,
		eps: []netip.AddrPort{ap("192.0.2.1:41641")}, push: make(chan push)}
	h.register = func(context.Context, wire.RegisterRequest) (wire.RegisterResponse, error) {
		return wire.RegisterResponse{NodeID: 7, Addresses: selfAddr, Authorized: true}, nil
	}
	h.mapFn = func(context.Context) (*wire.MapResponse, error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		return &wire.MapResponse{Self: wire.Node{ID: 7, Name: "self", NodeKey: selfKey, Addresses: selfAddr}, Peers: slices.Clone(h.peers)}, nil
	}
	var rnd Random = &xorshift{seed}
	if seed == 0 {
		rnd = failingRandom{}
	}
	h.b = NewBackend(BackendDeps{
		Identity: h, Control: h, State: h, Endpoints: h, Reconciler: NewReconciler(ReconcilerDeps{DataPlane: h, Router: h, Filter: h}),
		Clock: h.clk, Random: rnd, Logf: h.logs.Logf,
	})
	return h
}

// SetRules records the filter spec apart from events, so the event
// sequences the tests compare stay as they were before the filter.
func (h *harness) SetRules(spec FilterSpec, _ []netip.Prefix) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.filters = append(h.filters, spec)
	h.order = append(h.order, fmt.Sprintf("filter enforce=%v rules=%d", spec.Enforce, len(spec.Rules)))
}

func (h *harness) event(format string, args ...any) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.events = append(h.events, fmt.Sprintf(format, args...))
}

func (h *harness) MachinePublic() keys.MachinePublic {
	return keys.MachinePublicFromRaw32([32]byte{0xe1})
}
func (h *harness) NodePublic() keys.NodePublic   { return selfKey }
func (h *harness) DiscoPublic() keys.DiscoPublic { return selfDisc }

// CanonicalURL lowercases and drops ":80" and a trailing "/".
func (h *harness) CanonicalURL(raw string) (string, error) {
	if h.urlErr != nil {
		return "", h.urlErr
	}
	return strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(raw), "/"), ":80"), nil
}

func (h *harness) FetchServerKey(_ context.Context, url string) (keys.MachinePublic, error) {
	h.event("fetch %s", url)
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.serverKey, h.fetchErr
}

// SetTLSRoots records pem apart from events, so the event sequences the
// tests compare stay as they were before TLS.
func (h *harness) SetTLSRoots(pem []byte) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.rootsErr != nil {
		return h.rootsErr
	}
	h.roots = append(h.roots, pem)
	return nil
}

func (h *harness) Client(url string, k keys.MachinePublic) ControlClient {
	h.event("client %s %s", url, k)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.clients = append(h.clients, k)
	return h
}

func (h *harness) Register(ctx context.Context, req wire.RegisterRequest) (wire.RegisterResponse, error) {
	h.event("register")
	h.mu.Lock()
	h.registers = append(h.registers, req)
	fn := h.register
	h.mu.Unlock()
	return fn(ctx, req)
}

// Map answers with mapFn's netmap. A stream (req.Stream) then stays open
// and delivers what the test pushes until ctx ends or a push ends it; a
// one-shot call ("map-once") only answers.
func (h *harness) Map(ctx context.Context, req wire.MapRequest, onNetmap func(*wire.MapResponse) error) error {
	if req.Stream {
		h.event("map %v", req.Endpoints)
	} else {
		h.event("map-once %v", req.Endpoints)
	}
	h.mu.Lock()
	h.maps++
	h.reqs = append(h.reqs, req)
	fn, onceErr := h.mapFn, h.onceErr
	h.mu.Unlock()
	if req.NodeKey != h.b.d.Identity.NodePublic() || req.DiscoKey != selfDisc {
		return fmt.Errorf("map request %+v", req)
	}
	if !req.Stream && onceErr != nil {
		if err := onceErr(ctx, req); err != nil {
			return err
		}
	}
	nm, err := fn(ctx)
	if err != nil {
		return err
	}
	if req.Stream {
		h.mu.Lock()
		h.streaming, h.openAt = true, h.streamAt
		h.mu.Unlock()
		defer func() {
			h.mu.Lock()
			h.streaming = false
			h.mu.Unlock()
		}()
	}
	if err := onNetmap(nm); err != nil || !req.Stream {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("stream: %w", ctx.Err())
		case p := <-h.push:
			if p.err != nil || p.clean {
				return p.err
			}
			if err := onNetmap(p.nm); err != nil {
				return err
			}
		}
	}
}

// StreamLocalAddr is the open stream's address (streamAt when it opened).
func (h *harness) StreamLocalAddr() (netip.AddrPort, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.openAt, h.streaming && h.openAt.IsValid()
}

// send hands p to the open stream and lets the loop run.
func (h *harness) send(p push) {
	h.t.Helper()
	select {
	case h.push <- p:
	default:
		synctest.Wait()
		select {
		case h.push <- p:
		default:
			h.t.Fatal("no stream is open to take the push")
		}
	}
	synctest.Wait()
}

// netmap is the default netmap with peers ps.
func netmap(ps ...wire.Node) *wire.MapResponse {
	return &wire.MapResponse{Self: wire.Node{ID: 7, Name: "self", NodeKey: selfKey, Addresses: selfAddr}, Peers: ps}
}

func (h *harness) Load(context.Context) (State, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.st, h.loadErr
}

func (h *harness) Save(_ context.Context, s State) error {
	h.event("save")
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.saveErr != nil {
		return h.saveErr
	}
	h.st = s
	h.saves = append(h.saves, s)
	return nil
}

func (h *harness) LocalEndpoints(context.Context) ([]netip.AddrPort, error) {
	h.event("endpoints")
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.eps, h.epsErr
}

func (h *harness) Changes() <-chan struct{} { return h.changes }

func (h *harness) Apply(_ context.Context, cfg DataPlaneConfig) error {
	h.event("apply %d addr %d peer", len(cfg.Addresses), len(cfg.Peers))
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dpErr != nil {
		return h.dpErr
	}
	h.order = append(h.order, fmt.Sprintf("apply %d peer", len(cfg.Peers)))
	h.dpCalls = append(h.dpCalls, cfg)
	return nil
}

func (h *harness) Set(context.Context, RouterConfig) error { return nil }

// deletedOnProbe makes Register refuse a request without an auth key, as
// the server does for a machine it no longer knows: the Backend's expiry
// probe after ErrNotAuthorized then reports a deleted node.
func (h *harness) deletedOnProbe() {
	h.set(func() {
		h.register = func(_ context.Context, req wire.RegisterRequest) (wire.RegisterResponse, error) {
			if req.AuthKey == "" {
				return wire.RegisterResponse{Error: "an auth key is required"}, nil
			}
			return wire.RegisterResponse{NodeID: 7, Addresses: selfAddr, Authorized: true}, nil
		}
	})
}

// get reads harness fields under its lock.
func get[T any](h *harness, f func() T) T {
	h.mu.Lock()
	defer h.mu.Unlock()
	return f()
}

func (h *harness) mapCount() int      { return get(h, func() int { return h.maps }) }
func (h *harness) registerCount() int { return get(h, func() int { return len(h.registers) }) }
func (h *harness) lastDP() DataPlaneConfig {
	return get(h, func() DataPlaneConfig { return h.dpCalls[len(h.dpCalls)-1] })
}
func (h *harness) dpCount() int { return get(h, func() int { return len(h.dpCalls) }) }
func (h *harness) state() State { return get(h, func() State { return h.st }) }
func (h *harness) clientKeys() []keys.MachinePublic {
	return get(h, func() []keys.MachinePublic { return slices.Clone(h.clients) })
}
func (h *harness) eventList() []string {
	return get(h, func() []string { return slices.Clone(h.events) })
}
func (h *harness) logText() string {
	return strings.Join(h.logs.Lines(), "\n")
}

func (h *harness) set(f func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	f()
}

// lastWait is the loop's latest wait; advanceWait moves the clock past it
// and lets the loop run.
func (h *harness) lastWait() time.Duration {
	h.t.Helper()
	w := h.clk.waits()
	if len(w) == 0 {
		h.t.Fatal("the loop is not waiting")
	}
	return w[len(w)-1]
}

func (h *harness) advanceWait() time.Duration {
	h.t.Helper()
	d := h.lastWait()
	h.clk.Advance(d)
	synctest.Wait()
	return d
}

func (h *harness) advance(d time.Duration) {
	h.clk.Advance(d)
	synctest.Wait()
}

func (h *harness) up(p Prefs) error {
	h.t.Helper()
	err := h.b.Up(context.Background(), p)
	synctest.Wait()
	return err
}

// downAtEnd stops the loop so the bubble can end.
func (h *harness) downAtEnd() {
	h.t.Helper()
	if err := h.b.Down(context.Background()); err != nil {
		h.t.Fatal(err)
	}
}

func bubble(t *testing.T, seed uint64, f func(t *testing.T, h *harness)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, seed)
		defer h.downAtEnd() // also after a t.Fatal, so the bubble can end
		f(t, h)
	})
}

func peer(b byte) wire.Node {
	return wire.Node{ID: uint64(b), Name: fmt.Sprintf("p%d", b), NodeKey: nodeKey(b),
		Addresses: pfxs(fmt.Sprintf("100.64.0.%d/32", b)), AllowedIPs: pfxs(fmt.Sprintf("100.64.0.%d/32", b)),
		Endpoints: []netip.AddrPort{ap(fmt.Sprintf("192.0.2.%d:41641", b))}}
}

// DW-7.3: first contact fetches the server key, pins it and logs it as
// trusted on first use; the order is Register, Save, Apply(self, no
// peers), LocalEndpoints, Map, Apply(netmap).
func TestDW_7_3_FirstContactPinsAndOrder(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		h.peers = []wire.Node{peer(2)}
		if err := h.up(Prefs{ServerURL: "HTTP://Server:80/", AuthKey: "lnauth-x", Hostname: "box"}); err != nil {
			t.Fatal(err)
		}
		want := []string{
			"fetch http://server",
			"client http://server " + pinP.String(),
			"register", "save",
			"apply 2 addr 0 peer",
			"endpoints",
			"map [192.0.2.1:41641]",
			"apply 2 addr 1 peer",
		}
		if got := h.eventList(); !slices.Equal(got, want) {
			t.Fatalf("calls:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		reg := h.registers[0]
		if reg.AuthKey != "lnauth-x" || reg.Hostname != "box" || reg.NodeKey != selfKey || reg.DiscoKey != selfDisc {
			t.Fatalf("register request %+v", reg)
		}
		st := h.state()
		if st.ServerURL != "http://server" || st.ServerKey != pinP || st.NodeID != 7 || !slices.Equal(st.Addresses, selfAddr) ||
			st.Hostname != "box" || !st.WantRunning {
			t.Fatalf("saved state %+v", st)
		}
		if !strings.Contains(h.logText(), "trusting server key "+pinP.String()) {
			t.Fatalf("no TOFU log in %q", h.logText())
		}
		s := h.b.Status()
		if s.BackendState != localapi.StateRunning || s.ServerKey != pinP || s.ServerURL != "http://server" ||
			s.Self.ID != 7 || len(s.Peers) != 1 || s.Peers[0].NodeKey != nodeKey(2) || s.Warning != "" || s.LastError != "" {
			t.Fatalf("status %+v", s)
		}
		if p := h.lastDP().Peers[0]; p.NodeKey != nodeKey(2) || p.Endpoints[0] != ap("192.0.2.2:41641") {
			t.Fatalf("applied peer %+v", p)
		}
	})
}

// DW-7.3 (user decision 2026-11-22): a server key change is refused with
// a warning naming both fingerprints; the node never re-pins and retries
// only the pinned key, at a capped interval of 5 min; the warning clears
// once the pinned key works again.
func TestDW_7_3_KeyChangeRefusedRetriesPinnedOnly(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		h.st = State{ServerURL: "http://server", ServerKey: pinP, NodeID: 7, Addresses: selfAddr, WantRunning: true}
		changed := ServerKeyChangedError{Pinned: pinP, Offered: pinQ}
		h.register = func(context.Context, wire.RegisterRequest) (wire.RegisterResponse, error) {
			return wire.RegisterResponse{}, changed
		}
		err := h.up(Prefs{ServerURL: "http://server"})
		var kc ServerKeyChangedError
		if !errors.Is(err, ErrServerKeyChanged) || !errors.As(err, &kc) || kc != changed {
			t.Fatalf("Up = %v", err)
		}
		s := h.b.Status()
		if s.BackendState != localapi.StateStarting || s.OfferedServerKey != pinQ || s.ServerKey != pinP ||
			!strings.Contains(s.Warning, pinP.String()) || !strings.Contains(s.Warning, pinQ.String()) {
			t.Fatalf("status %+v", s)
		}
		if strings.Contains(s.Warning, "--server-key") {
			t.Fatalf("core warning names a CLI flag: %q", s.Warning)
		}
		first := h.lastWait()
		h.advance(59 * time.Second) // no retry before 1 min
		if n := h.registerCount(); n != 1 {
			t.Fatalf("%d registrations within the first minute", n)
		}
		h.advance(first - 59*time.Second)
		waits := []time.Duration{first}
		for range 4 {
			waits = append(waits, h.advanceWait())
		}
		for i, base := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute} {
			if waits[i] < base || waits[i] > base+base/4 {
				t.Fatalf("wait %d = %v, want %v plus at most a quarter", i, waits[i], base)
			}
		}
		if n := h.registerCount(); n != 6 {
			t.Fatalf("%d registrations, want 6", n)
		}
		for range 40 { // hours of retries: the delay stays capped and positive
			if w := h.advanceWait(); w < keyRetryMax || w > keyRetryMax+keyRetryMax/4 {
				t.Fatalf("later wait %v", w)
			}
		}
		for _, k := range h.clientKeys() {
			if k != pinP {
				t.Fatalf("a client used key %s, not the pin", k)
			}
		}
		if len(h.saves) != 0 {
			t.Fatalf("state saved during a key change: %+v", h.saves)
		}
		// The pinned key works again: the warning clears.
		h.set(func() {
			h.register = func(context.Context, wire.RegisterRequest) (wire.RegisterResponse, error) {
				return wire.RegisterResponse{NodeID: 7, Addresses: selfAddr, Authorized: true}, nil
			}
		})
		h.advanceWait()
		s = h.b.Status()
		if s.BackendState != localapi.StateRunning || s.Warning != "" || !s.OfferedServerKey.IsZero() || h.state().ServerKey != pinP || h.registerCount() != 47 {
			t.Fatalf("after recovery: status %+v, state %+v", s, h.state())
		}
		// Recovered, the loop holds the stream again (plan 2: no poll
		// wait): a push is applied and no wait is scheduled.
		nwaits := len(h.clk.waits())
		h.send(push{nm: netmap(peer(3))})
		if len(h.clk.waits()) != nwaits || len(h.b.Status().Peers) != 1 {
			t.Fatalf("after recovery: %d new waits, status %+v", len(h.clk.waits())-nwaits, h.b.Status())
		}
	})
}

// DW-7.3 and DW-1.11 (plan 1 row 72's retry, kept by plan 2; see
// Decided During Build): a key change on a stream reconnect stops the
// normal reconnect backoff, keeps the last applied netmap, refuses the
// new key and retries the pinned key on the slow schedule; recovery
// reopens the stream.
func TestDW_1_11_KeyChangeOnReconnect(t *testing.T) {
	bubble(t, 2, func(t *testing.T, h *harness) {
		h.peers = []wire.Node{peer(2)}
		if err := h.up(Prefs{ServerURL: "http://server", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		applied := h.dpCount()
		h.set(func() {
			h.mapFn = func(context.Context) (*wire.MapResponse, error) {
				return nil, ServerKeyChangedError{Pinned: pinP, Offered: pinQ}
			}
		})
		h.send(push{err: errors.New("server restarted")})
		h.advanceWait()
		s := h.b.Status()
		if s.BackendState != localapi.StateRunning || s.OfferedServerKey != pinQ || len(s.Peers) != 1 || h.dpCount() != applied ||
			!strings.Contains(s.Warning, pinP.String()) || !strings.Contains(s.Warning, pinQ.String()) {
			t.Fatalf("status %+v, %d applies (want %d: netmap kept)", s, h.dpCount(), applied)
		}
		if w := h.lastWait(); w < time.Minute {
			t.Fatalf("retry after %v, want the slow key-change schedule", w)
		}
		maps := h.mapCount()
		h.advance(30 * time.Second) // well past the normal backoff: no Map
		if h.mapCount() != maps {
			t.Fatal("reconnected on the normal backoff during a key change")
		}
		h.set(func() {
			h.mapFn = func(context.Context) (*wire.MapResponse, error) {
				return &wire.MapResponse{Self: wire.Node{NodeKey: selfKey, Addresses: selfAddr}, Peers: []wire.Node{peer(2), peer(3)}}, nil
			}
		})
		h.advanceWait()
		if s := h.b.Status(); s.Warning != "" || len(s.Peers) != 2 || len(h.lastDP().Peers) != 2 {
			t.Fatalf("after recovery: %+v", s)
		}
	})
}

// DW-7.3: a retryable handshake failure backs off and retries.
func TestDW_7_3_RetryableHandshakeFailure(t *testing.T) {
	bubble(t, 3, func(t *testing.T, h *harness) {
		h.st = State{ServerURL: "http://server", ServerKey: pinP, NodeID: 7, Addresses: selfAddr}
		fail := errors.New("control: noise handshake with the server failed; the server still offers the pinned key")
		h.register = func(context.Context, wire.RegisterRequest) (wire.RegisterResponse, error) {
			return wire.RegisterResponse{}, fail
		}
		if err := h.up(Prefs{}); !errors.Is(err, fail) {
			t.Fatalf("Up = %v", err)
		}
		s := h.b.Status()
		if s.BackendState != localapi.StateStarting || !strings.Contains(s.LastError, "handshake") || s.Warning != "" {
			t.Fatalf("status %+v", s)
		}
		if w := h.lastWait(); w < time.Second || w > 1250*time.Millisecond {
			t.Fatalf("first retry after %v", w)
		}
		h.set(func() {
			h.register = func(context.Context, wire.RegisterRequest) (wire.RegisterResponse, error) {
				return wire.RegisterResponse{NodeID: 7, Addresses: selfAddr, Authorized: true}, nil
			}
		})
		h.advanceWait()
		if s := h.b.Status(); s.BackendState != localapi.StateRunning || s.LastError != "" || h.registerCount() != 2 {
			t.Fatalf("after retry: %+v (%d registrations)", s, h.registerCount())
		}
	})
}

// DW-7.3: --server-key replaces a stored pin (logged); no /key fetch.
func TestDW_7_3_ServerKeyReplacesPin(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		h.st = State{ServerURL: "http://server", ServerKey: pinP, NodeID: 7, Addresses: selfAddr}
		if err := h.up(Prefs{ServerKey: pinQ}); err != nil {
			t.Fatal(err)
		}
		if ks := h.clientKeys(); !slices.Equal(ks, []keys.MachinePublic{pinQ}) {
			t.Fatalf("client keys %v", ks)
		}
		if h.state().ServerKey != pinQ || h.b.Status().ServerKey != pinQ {
			t.Fatalf("pin not replaced: %+v", h.state())
		}
		if slices.ContainsFunc(h.eventList(), func(e string) bool { return strings.HasPrefix(e, "fetch") }) {
			t.Fatal("fetched /key despite an explicit key")
		}
		if !strings.Contains(h.logText(), "replacing the pinned server key "+pinP.String()+" with "+pinQ.String()) {
			t.Fatalf("logs %q", h.logText())
		}
	})
}

// DW-7.3: a rejected auth key shows the reason and makes exactly one
// attempt.
func TestDW_7_3_RejectedAuthKeyOneAttempt(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		h.register = func(context.Context, wire.RegisterRequest) (wire.RegisterResponse, error) {
			return wire.RegisterResponse{Error: "invalid auth key"}, nil
		}
		err := h.up(Prefs{ServerURL: "http://server", AuthKey: "bad"})
		if !errors.Is(err, ErrNeedAuthKey) || !strings.Contains(err.Error(), "invalid auth key") {
			t.Fatalf("Up = %v", err)
		}
		s := h.b.Status()
		if s.BackendState != localapi.StateNeedsAuthKey || !strings.Contains(s.Warning, "invalid auth key") ||
			!strings.Contains(s.Warning, "auth key is required") {
			t.Fatalf("status %+v", s)
		}
		h.advance(time.Hour)
		if n := h.registerCount(); n != 1 {
			t.Fatalf("%d registrations, want exactly 1", n)
		}
		if len(h.saves) != 0 || h.dpCount() != 0 {
			t.Fatalf("a refused registration saved state or applied: %v %v", h.saves, h.dpCalls)
		}
	})
}

// DW-7.3: an unreachable server is retried with increasing, jittered
// backoff, capped at 1 min; two seeds give different delays.
func TestDW_7_3_UnreachableBackoff(t *testing.T) {
	delays := func(seed uint64) []time.Duration {
		var got []time.Duration
		synctest.Test(t, func(t *testing.T) {
			h := newHarness(t, seed)
			h.fetchErr = errors.New("dial tcp: connection refused")
			if err := h.up(Prefs{ServerURL: "http://server"}); err == nil {
				t.Fatal("Up succeeded")
			}
			if s := h.b.Status(); s.BackendState != localapi.StateStarting || !strings.Contains(s.LastError, "connection refused") {
				t.Fatalf("status %+v", s)
			}
			for range 8 {
				got = append(got, h.advanceWait())
			}
			if n := len(slices.DeleteFunc(h.eventList(), func(e string) bool { return !strings.HasPrefix(e, "fetch") })); n != 9 {
				t.Fatalf("%d fetches, want 9", n)
			}
			h.downAtEnd()
		})
		return got
	}
	a, b := delays(1), delays(99)
	for i, d := range a {
		base := min(time.Second<<i, time.Minute)
		if d < base || d > base+base/4 {
			t.Fatalf("seed 1: delay %d = %v, want %v plus at most a quarter", i, d, base)
		}
		if i > 0 && base < time.Minute && d <= a[i-1] {
			t.Fatalf("delays not increasing: %v", a)
		}
	}
	if slices.Equal(a, b) {
		t.Fatalf("two seeds gave the same delays %v", a)
	}
}

// DW-7.3: a restart (a new Backend on the same state) needs no auth key
// and keeps the pin, node ID and addresses.
func TestDW_7_3_RestartWithoutAuthKey(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		if err := h.up(Prefs{ServerURL: "http://server", AuthKey: "k", Hostname: "box"}); err != nil {
			t.Fatal(err)
		}
		saved := h.state()
		h.downAtEnd()
		// "Restart": a fresh Backend over the same state store.
		h.b = NewBackend(BackendDeps{Identity: h, Control: h, State: h, Endpoints: h, Reconciler: NewReconciler(ReconcilerDeps{DataPlane: h, Router: h}),
			Clock: h.clk, Random: &xorshift{5}})
		h.register = func(_ context.Context, req wire.RegisterRequest) (wire.RegisterResponse, error) {
			if req.AuthKey != "" || req.Hostname != "box" {
				return wire.RegisterResponse{}, fmt.Errorf("re-register sent %+v", req)
			}
			return wire.RegisterResponse{NodeID: saved.NodeID, Addresses: saved.Addresses, Authorized: true}, nil
		}
		if err := h.up(Prefs{}); err != nil {
			t.Fatal(err)
		}
		if st := h.state(); st.NodeID != saved.NodeID || !slices.Equal(st.Addresses, saved.Addresses) || st.ServerKey != saved.ServerKey {
			t.Fatalf("state after restart %+v, before %+v", st, saved)
		}
		if n := len(slices.DeleteFunc(h.eventList(), func(e string) bool { return !strings.HasPrefix(e, "fetch") })); n != 1 {
			t.Fatalf("%d /key fetches, want only the first contact", n)
		}
	})
}

// DW-1.11 (replaces plan 1's poll test): one stream delivers every push
// (no further Map, no wait); a stream that breaks while the server is
// unreachable keeps the netmap and Running, shows the error and retries on
// the jittered backoff from 1 s; Down stops it for good.
func TestDW_1_11_StreamAppliesReconnectsAndStops(t *testing.T) {
	bubble(t, 4, func(t *testing.T, h *harness) {
		if err := h.up(Prefs{ServerURL: "http://server", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		if h.mapCount() != 1 || len(h.lastDP().Peers) != 0 || h.reqs[0].Stream != true {
			t.Fatalf("after Up: %d maps, peers %v, request %+v", h.mapCount(), h.lastDP().Peers, h.reqs[0])
		}
		waits := len(h.clk.waits())
		h.send(push{nm: netmap(peer(2), peer(3))})
		if h.mapCount() != 1 || len(h.lastDP().Peers) != 2 || len(h.b.Status().Peers) != 2 || len(h.clk.waits()) != waits {
			t.Fatalf("after a push: %d maps, peers %v", h.mapCount(), h.lastDP().Peers)
		}
		applied := h.dpCount()
		h.set(func() {
			h.mapFn = func(context.Context) (*wire.MapResponse, error) { return nil, errors.New("server unreachable") }
		})
		h.send(push{err: errors.New("connection reset")})
		s := h.b.Status()
		if h.dpCount() != applied || s.BackendState != localapi.StateRunning || len(s.Peers) != 2 || !strings.Contains(s.LastError, "connection reset") {
			t.Fatalf("broken stream: %d applies (want %d), status %+v", h.dpCount(), applied, s)
		}
		if w := h.lastWait(); w < retryBase || w > retryBase+retryBase/4 {
			t.Fatalf("after a broken stream the next wait is %v, want the 1 s backoff", w)
		}
		h.advanceWait()
		if w := h.lastWait(); w < 2*retryBase || w > 2*retryBase+retryBase/2 || !strings.Contains(h.b.Status().LastError, "unreachable") {
			t.Fatalf("second wait %v (want 2 s plus jitter), status %+v", w, h.b.Status())
		}
		if err := h.b.Down(context.Background()); err != nil {
			t.Fatal(err)
		}
		maps := h.mapCount()
		h.advance(time.Hour)
		if h.mapCount() != maps {
			t.Fatal("reconnected after Down")
		}
		if d := h.lastDP(); len(d.Peers) != 0 || !slices.Equal(d.Addresses, selfAddr) {
			t.Fatalf("Down applied %+v, want own addresses and no peers", d)
		}
		if h.state().WantRunning || h.b.Status().BackendState != localapi.StateStopped {
			t.Fatalf("after Down: state %+v status %+v", h.state(), h.b.Status())
		}
	})
}

// DW-1.11 (replaces plan 1's poll test): a reconnect answered
// not-authorized (node deleted on the server while its stream was down)
// stops reconnecting, keeps the last netmap and asks for an auth key, the
// same state as a rejected auth key; no further Map is made.
func TestDW_1_11_ReconnectNotAuthorizedStops(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		h.deletedOnProbe() // the node was deleted: the expiry probe is refused
		h.peers = []wire.Node{peer(2)}
		if err := h.up(Prefs{ServerURL: "http://server", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		applied := h.dpCount()
		h.set(func() {
			h.mapFn = func(context.Context) (*wire.MapResponse, error) {
				return nil, fmt.Errorf("control: map: %w", ErrNotAuthorized)
			}
		})
		h.send(push{err: errors.New("stream closed by the server")})
		h.advanceWait()
		s := h.b.Status()
		if s.BackendState != localapi.StateNeedsAuthKey || !strings.Contains(s.Warning, "auth key is required") || len(s.Peers) != 1 || h.dpCount() != applied {
			t.Fatalf("status %+v, %d applies", s, h.dpCount())
		}
		maps, waits := h.mapCount(), len(h.clk.waits())
		h.advance(time.Hour)
		if h.mapCount() != maps || len(h.clk.waits()) != waits {
			t.Fatal("Map or backoff after not authorized")
		}
	})
}

// DW-7.3: the first Map in Up answered not-authorized does the same.
func TestDW_7_3_FirstMapNotAuthorized(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		h.deletedOnProbe() // the node was deleted: the expiry probe is refused
		h.mapFn = func(context.Context) (*wire.MapResponse, error) { return nil, ErrNotAuthorized }
		err := h.up(Prefs{ServerURL: "http://server", AuthKey: "k"})
		if !errors.Is(err, ErrNeedAuthKey) || h.b.Status().BackendState != localapi.StateNeedsAuthKey {
			t.Fatalf("Up = %v, status %+v", err, h.b.Status())
		}
		h.advance(time.Hour)
		if h.mapCount() != 1 {
			t.Fatalf("%d maps", h.mapCount())
		}
	})
}

// DW-7.3: an Up naming another server without a key is refused naming
// the stored server and changes nothing; with a key it drops the old node
// ID and addresses and registers again.
func TestDW_7_3_ServerURLChange(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		old := State{ServerURL: "http://a:8080", ServerKey: pinP, NodeID: 7, Addresses: selfAddr, Hostname: "box", WantRunning: true}
		h.st = old
		err := h.up(Prefs{ServerURL: "http://b:8080", AuthKey: "k"})
		if !errors.Is(err, ErrServerChanged) || !strings.Contains(err.Error(), "http://a:8080") || !strings.Contains(err.Error(), "http://b:8080") {
			t.Fatalf("Up = %v", err)
		}
		if len(h.eventList()) != 0 || len(h.saves) != 0 || h.b.Status().BackendState != localapi.StateStopped {
			t.Fatalf("a refused Up acted: %v %v %+v", h.eventList(), h.saves, h.b.Status())
		}
		newAddr := pfxs("100.64.0.9/32")
		h.register = func(_ context.Context, req wire.RegisterRequest) (wire.RegisterResponse, error) {
			return wire.RegisterResponse{NodeID: 9, Addresses: newAddr, Authorized: true}, nil
		}
		if err := h.up(Prefs{ServerURL: "http://b:8080", ServerKey: pinQ, AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		st := h.state()
		if st.ServerURL != "http://b:8080" || st.ServerKey != pinQ || st.NodeID != 9 || !slices.Equal(st.Addresses, newAddr) || st.Hostname != "" {
			t.Fatalf("state %+v", st)
		}
		if h.registers[0].AuthKey != "k" || !strings.Contains(h.logText(), "dropping node ID 7") {
			t.Fatalf("register %+v, logs %q", h.registers[0], h.logText())
		}
	})
}

// DW-7.3: the same server spelled differently is not refused.
func TestDW_7_3_SameURLSpelledDifferently(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		h.st = State{ServerURL: "http://host", ServerKey: pinP, NodeID: 7, Addresses: selfAddr}
		if err := h.up(Prefs{ServerURL: "HTTP://Host:80/"}); err != nil {
			t.Fatal(err)
		}
		if st := h.state(); st.NodeID != 7 || st.ServerKey != pinP {
			t.Fatalf("state %+v", st)
		}
	})
}

// User decision 2026-11-22: http -> https on the same host and port with
// the pinned key is no server change (dormant until plan 3 accepts https).
func TestHTTPToHTTPSKeepsIdentity(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		h.st = State{ServerURL: "http://host:8443", ServerKey: pinP, NodeID: 7, Addresses: selfAddr}
		if err := h.up(Prefs{ServerURL: "https://host:8443"}); err != nil {
			t.Fatal(err)
		}
		if st := h.state(); st.ServerURL != "https://host:8443" || st.NodeID != 7 || st.ServerKey != pinP {
			t.Fatalf("state %+v", st)
		}
		if ks := h.clientKeys(); !slices.Equal(ks, []keys.MachinePublic{pinP}) {
			t.Fatalf("client keys %v", ks)
		}
	})
}

func TestSameServer(t *testing.T) {
	cases := []struct {
		stored, next string
		same         bool
	}{
		{"http://h", "http://h", true},
		{"http://h:8080", "https://h:8080", true},
		{"http://h:443", "https://h", true},
		{"http://[fd00::1]:8443", "https://[fd00::1]:8443", true},
		{"http://h", "https://h", false},                 // port 80 -> 443
		{"http://[fd00::1]", "https://[fd00::1]", false}, // port 80 -> 443
		{"https://h:8080", "http://h:8080", false},       // a downgrade is a change
		{"http://h:8080", "https://h:8443", false},
		{"http://h", "https://g", false},
		{"http://h", "http://g", false},
	}
	for _, c := range cases {
		if got := SameServer(c.stored, c.next); got != c.same {
			t.Errorf("SameServer(%q, %q) = %v", c.stored, c.next, got)
		}
	}
}

// Results of an attempt superseded by Down are discarded: a netmap that
// arrives after Down is not applied and the status stays Stopped.
func TestSupersededAttemptDiscarded(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		if err := h.up(Prefs{ServerURL: "http://server", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		release := make(chan struct{})
		h.set(func() {
			h.mapFn = func(context.Context) (*wire.MapResponse, error) {
				<-release // ignores ctx: a call that returns late
				return &wire.MapResponse{Self: wire.Node{NodeKey: selfKey}, Peers: []wire.Node{peer(5)}}, nil
			}
		})
		h.send(push{err: errors.New("dropped")})
		h.advanceWait() // the reconnect is now blocked in Map
		downed := make(chan error)
		go func() { downed <- h.b.Down(context.Background()) }()
		synctest.Wait() // Down has cancelled the loop and waits for it
		close(release)
		if err := <-downed; err != nil {
			t.Fatal(err)
		}
		for _, c := range get(h, func() []DataPlaneConfig { return slices.Clone(h.dpCalls) }) {
			if len(c.Peers) > 0 {
				t.Fatalf("late netmap applied: %+v", c)
			}
		}
		if s := h.b.Status(); s.BackendState != localapi.StateStopped || len(s.Peers) != 0 {
			t.Fatalf("status %+v", s)
		}
	})
}

// An attempt that hangs is given up after attemptTimeout and retried.
func TestAttemptTimeout(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		h.register = func(ctx context.Context, _ wire.RegisterRequest) (wire.RegisterResponse, error) {
			<-ctx.Done()
			return wire.RegisterResponse{}, ctx.Err()
		}
		done := make(chan error)
		go func() { done <- h.b.Up(context.Background(), Prefs{ServerURL: "http://server"}) }()
		synctest.Wait()
		h.clk.Advance(attemptTimeout)
		err := <-done
		if err == nil || !strings.Contains(err.Error(), "gave up after 2m0s") || !errors.Is(err, context.Canceled) {
			t.Fatalf("Up = %v", err)
		}
		synctest.Wait()
		if s := h.b.Status(); s.BackendState != localapi.StateStarting || s.LastError == "" {
			t.Fatalf("status %+v", s)
		}
	})
}

// Up returns when its own ctx ends; the loop keeps going.
func TestUpContextEnds(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		release := make(chan struct{})
		h.register = func(context.Context, wire.RegisterRequest) (wire.RegisterResponse, error) {
			<-release
			return wire.RegisterResponse{NodeID: 7, Addresses: selfAddr, Authorized: true}, nil
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := h.b.Up(ctx, Prefs{ServerURL: "http://server"}); !errors.Is(err, context.Canceled) {
			t.Fatalf("Up = %v", err)
		}
		close(release)
		synctest.Wait()
		if s := h.b.Status(); s.BackendState != localapi.StateRunning {
			t.Fatalf("status %+v", s)
		}
	})
}

// A second Up reruns the sequence at once: it ends the stream, registers
// and maps again.
func TestSecondUpReruns(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		for i := 1; i <= 2; i++ {
			if err := h.up(Prefs{ServerURL: "http://server", AuthKey: "k"}); err != nil {
				t.Fatal(err)
			}
			if h.registerCount() != i || h.mapCount() != i {
				t.Fatalf("Up %d: %d registrations, %d maps", i, h.registerCount(), h.mapCount())
			}
		}
		if h.registers[1].AuthKey != "k" {
			t.Fatal("second Up dropped its auth key")
		}
	})
}

func TestUpErrors(t *testing.T) {
	boom := errors.New("boom")
	cases := map[string]struct {
		setup func(h *harness)
		prefs Prefs
		want  string
	}{
		"no server URL":    {func(*harness) {}, Prefs{}, "no server URL given and none stored"},
		"bad server URL":   {func(h *harness) { h.urlErr = boom }, Prefs{ServerURL: "x"}, "boom"},
		"state unreadable": {func(h *harness) { h.loadErr = boom }, Prefs{ServerURL: "http://s"}, "loading the state: boom"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			bubble(t, 1, func(t *testing.T, h *harness) {
				c.setup(h)
				if err := h.up(c.prefs); err == nil || !strings.Contains(err.Error(), c.want) {
					t.Fatalf("Up = %v, want %q", err, c.want)
				}
				if len(h.eventList()) != 0 {
					t.Fatalf("calls %v", h.eventList())
				}
				h.set(func() { h.loadErr = nil })
			})
		})
	}
}

// Retryable failures at each step of connecting are reported and retried.
func TestConnectStepFailures(t *testing.T) {
	boom := errors.New("boom")
	cases := map[string]struct {
		setup func(h *harness)
		want  string
	}{
		"save": {func(h *harness) { h.saveErr = boom }, "saving the state: boom"},
		"no addresses": {func(h *harness) {
			h.register = func(context.Context, wire.RegisterRequest) (wire.RegisterResponse, error) {
				return wire.RegisterResponse{NodeID: 1, Authorized: true}, nil
			}
		}, "assigned no addresses"},
		"apply":     {func(h *harness) { h.dpErr = boom }, "data plane: boom"},
		"endpoints": {func(h *harness) { h.epsErr = boom }, "listing local endpoints: boom"},
		"netmap":    {func(h *harness) { h.mapFn = func(context.Context) (*wire.MapResponse, error) { return nil, boom } }, "map stream: boom"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			bubble(t, 1, func(t *testing.T, h *harness) {
				c.setup(h)
				if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err == nil || !strings.Contains(err.Error(), c.want) {
					t.Fatalf("Up = %v, want %q", err, c.want)
				}
				if s := h.b.Status(); s.BackendState != localapi.StateStarting || !strings.Contains(s.LastError, c.want) {
					t.Fatalf("status %+v", s)
				}
				if w := h.lastWait(); w < time.Second || w > 1250*time.Millisecond {
					t.Fatalf("retry after %v", w)
				}
				h.set(func() { h.dpErr, h.epsErr = nil, nil }) // Down must be able to apply
			})
		})
	}
}

// A netmap that lists the node itself as a peer does not make it its own
// WireGuard peer; a netmap without own addresses keeps the registered ones.
func TestDesiredFrom(t *testing.T) {
	nm := &wire.MapResponse{Self: wire.Node{NodeKey: selfKey}, Peers: []wire.Node{peer(2), {NodeKey: selfKey}}}
	d := Desired{ListenPort: 4242, Peers: []PeerConfig{{NodeKey: nodeKey(9)}}}
	desiredFrom(&d, nm, selfAddr, selfKey, routing{})
	if len(d.Peers) != 1 || d.Peers[0].NodeKey != nodeKey(2) || !slices.Equal(d.Addresses, selfAddr) || d.ListenPort != 4242 {
		t.Fatalf("desired %+v (the listen port is kept, old peers replaced)", d)
	}
	nm.Self.Addresses = pfxs("100.64.0.5/32")
	if desiredFrom(&d, nm, selfAddr, selfKey, routing{}); !slices.Equal(d.Addresses, nm.Self.Addresses) {
		t.Fatalf("addresses %v, want the netmap's", d.Addresses)
	}
}

// Without randomness the loop waits the plain delay (and logs it).
func TestNoJitterWithoutRandom(t *testing.T) {
	bubble(t, 0, func(t *testing.T, h *harness) {
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		h.send(push{err: errors.New("stream broke")})
		if h.lastWait() != retryBase || !strings.Contains(h.logText(), "no jitter: no entropy") {
			t.Fatalf("wait %v, logs %q", h.lastWait(), h.logText())
		}
	})
}

func TestDownErrors(t *testing.T) {
	boom := errors.New("boom")
	t.Run("never up", func(t *testing.T) {
		bubble(t, 1, func(t *testing.T, h *harness) {
			if err := h.b.Down(context.Background()); err != nil || h.dpCount() != 0 || len(h.saves) != 0 {
				t.Fatalf("Down = %v, applies %d, saves %d", err, h.dpCount(), len(h.saves))
			}
		})
	})
	for name, setup := range map[string]func(h *harness){
		"apply": func(h *harness) { h.dpErr = boom },
		"load":  func(h *harness) { h.loadErr = boom },
		"save":  func(h *harness) { h.saveErr = boom },
	} {
		t.Run(name, func(t *testing.T) {
			bubble(t, 1, func(t *testing.T, h *harness) {
				h.peers = []wire.Node{peer(2)} // so Down's apply is a change
				if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP}); err != nil {
					t.Fatal(err)
				}
				h.set(func() { setup(h) })
				if err := h.b.Down(context.Background()); err == nil || !strings.Contains(err.Error(), "boom") {
					t.Fatalf("Down = %v", err)
				}
				if h.b.Status().BackendState != localapi.StateStopped {
					t.Fatal("not stopped")
				}
				h.set(func() { h.dpErr, h.loadErr, h.saveErr = nil, nil, nil })
			})
		})
	}
}

func TestNewBackendDefaults(t *testing.T) {
	b := NewBackend(BackendDeps{})
	if b.Status().BackendState != localapi.StateStopped {
		t.Fatalf("defaults %+v", b.d)
	}
	b.d.Logf("discarded %d", 1)
}

// However long the retries go on, every delay stays in (0, max]: the
// key-change schedule runs for as long as the key differs.
func TestBackoffNeverOverflows(t *testing.T) {
	for _, bo := range []backoff.Backoff{{Base: keyRetryBase, Max: keyRetryMax}, {Base: retryBase, Max: retryMax}} {
		want := []time.Duration{bo.Base, 2 * bo.Base, 4 * bo.Base}
		for i := range 1000 {
			d := bo.Next()
			if d <= 0 || d > bo.Max || i < 3 && min(want[i], bo.Max) != d {
				t.Fatalf("delay %d = %v (base %v, max %v)", i, d, bo.Base, bo.Max)
			}
		}
		if bo.Reset(); bo.Next() != bo.Base {
			t.Fatal("reset did not restart at base")
		}
	}
}

// A netmap the data plane refuses fails the poll; it is retried at the
// next interval.
// A pushed netmap the data plane refuses ends the stream; the reconnect
// gets a fresh netmap and applies it.
func TestStreamApplyFailure(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		h.set(func() { h.peers, h.dpErr = []wire.Node{peer(2)}, errors.New("boom") })
		h.send(push{nm: netmap(peer(2))})
		if s := h.b.Status(); !strings.Contains(s.LastError, "data plane: boom") || len(s.Peers) != 0 {
			t.Fatalf("status %+v", s)
		}
		h.set(func() { h.dpErr = nil })
		h.advanceWait()
		if s := h.b.Status(); s.LastError != "" || len(s.Peers) != 1 {
			t.Fatalf("status %+v", s)
		}
	})
}

// Close stops the stream like a daemon shutdown: no Apply, no Save, and the
// stored state still says the node wants to run.
func TestCloseKeepsState(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		h.peers = []wire.Node{peer(2)}
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		applies, saves, maps := h.dpCount(), len(h.saves), h.mapCount()
		h.b.Close()
		h.advance(time.Hour)
		if h.dpCount() != applies || len(h.saves) != saves || h.mapCount() != maps || !h.state().WantRunning {
			t.Fatalf("Close acted: %d applies, %d saves, %d maps, state %+v", h.dpCount(), len(h.saves), h.mapCount(), h.state())
		}
		if s := h.b.Status(); s.BackendState != localapi.StateStopped || len(s.Peers) != 1 {
			t.Fatalf("status %+v", s)
		}
	})
}

// A key change on a reconnect followed by not-authorized: the pinned key
// worked, so the key-change warning and offered key are gone.
func TestKeyChangeThenNotAuthorized(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		h.deletedOnProbe() // the node was deleted: the expiry probe is refused
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		h.set(func() {
			h.mapFn = func(context.Context) (*wire.MapResponse, error) {
				return nil, ServerKeyChangedError{Pinned: pinP, Offered: pinQ}
			}
		})
		h.send(push{err: errors.New("dropped")})
		h.advanceWait()
		h.set(func() { h.mapFn = func(context.Context) (*wire.MapResponse, error) { return nil, ErrNotAuthorized } })
		h.advanceWait()
		if s := h.b.Status(); s.BackendState != localapi.StateNeedsAuthKey || !s.OfferedServerKey.IsZero() || strings.Contains(s.Warning, pinQ.String()) {
			t.Fatalf("status %+v", s)
		}
	})
}

// Up does not hold Up/Down's lock while it waits for its first attempt:
// Down during an Up whose Register hangs stops it at once.
func TestDownDuringUp(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		h.register = func(ctx context.Context, _ wire.RegisterRequest) (wire.RegisterResponse, error) {
			<-ctx.Done()
			return wire.RegisterResponse{}, ctx.Err()
		}
		upDone := make(chan error)
		go func() { upDone <- h.b.Up(context.Background(), Prefs{ServerURL: "http://s"}) }()
		synctest.Wait() // Up waits; Register hangs
		if err := h.b.Down(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := <-upDone; !errors.Is(err, context.Canceled) {
			t.Fatalf("Up = %v", err)
		}
		if s := h.b.Status(); s.BackendState != localapi.StateStopped {
			t.Fatalf("status %+v", s)
		}
	})
}
