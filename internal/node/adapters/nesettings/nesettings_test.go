package nesettings

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/node/core"
)

const wait = 5 * time.Second

var t0 = time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC)

// reply is one scripted Apply result; block makes Apply wait for its
// ctx, hold makes it wait for the channel to close (or its ctx) and then
// return fd and err.
type reply struct {
	fd    int
	err   error
	block bool
	hold  chan struct{}
}

// applier is a scripted Applier. Without a script left it succeeds with
// fd 3.
type applier struct {
	mu     sync.Mutex
	script []reply
	calls  [][]byte
	called chan struct{} // one value per Apply entry
}

func newApplier(rs ...reply) *applier {
	return &applier{script: rs, called: make(chan struct{}, 64)}
}

func (a *applier) Apply(ctx context.Context, js []byte) (int, error) {
	a.mu.Lock()
	a.calls = append(a.calls, slices.Clone(js))
	rp := reply{fd: 3}
	if len(a.script) > 0 {
		rp, a.script = a.script[0], a.script[1:]
	}
	a.mu.Unlock()
	a.called <- struct{}{}
	if rp.block {
		<-ctx.Done()
		return -1, ctx.Err()
	}
	if rp.hold != nil {
		select {
		case <-rp.hold:
		case <-ctx.Done():
			return -1, ctx.Err()
		}
	}
	return rp.fd, rp.err
}

func (a *applier) n() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.calls)
}

func (a *applier) last() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return string(a.calls[len(a.calls)-1])
}

// reset replaces what is left of the script.
func (a *applier) reset(rs ...reply) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.script = rs
}

type tuns struct {
	mu  sync.Mutex
	fds []int
}

func (t *tuns) on(fd int) { t.mu.Lock(); defer t.mu.Unlock(); t.fds = append(t.fds, fd) }
func (t *tuns) got() []int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return slices.Clone(t.fds)
}

type rig struct {
	r   *Router
	a   *applier
	clk *clock.Fake
	tun *tuns
	log *logtest.Recorder
}

func newRig(t *testing.T, rs ...reply) *rig {
	t.Helper()
	g := &rig{a: newApplier(rs...), clk: clock.NewFake(t0), tun: &tuns{}, log: &logtest.Recorder{}}
	g.r = New(Options{Applier: g.a, Clock: g.clk, OnTUN: g.tun.on, Logf: g.log.Logf})
	t.Cleanup(g.r.Close)
	return g
}

func pfx(ss ...string) []netip.Prefix {
	var ps []netip.Prefix
	for _, s := range ss {
		ps = append(ps, netip.MustParsePrefix(s))
	}
	return ps
}

var (
	cfgA = core.RouterConfig{
		Addresses: pfx("100.64.0.5/32", "fd7a:115c:a1e0::5/128"),
		Routes:    pfx("100.64.0.0/10", "fd7a:115c:a1e0::/48"),
	}
	cfgB = core.RouterConfig{Addresses: cfgA.Addresses, Routes: pfx("100.64.0.0/10")}
)

func recv[T any](t *testing.T, c <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(wait):
		t.Fatalf("timed out waiting for %s", what)
		panic("unreachable")
	}
}

func setAsync(r *Router, ctx context.Context, cfg core.RouterConfig) <-chan error {
	ch := make(chan error, 1)
	go func() { ch <- r.Set(ctx, cfg) }()
	return ch
}

func TestP4_DW_3_1_GoldenSettingsJSON(t *testing.T) {
	g := newRig(t)
	if err := g.r.Set(context.Background(), cfgA); err != nil {
		t.Fatal(err)
	}
	const want = `{"v":1,"addresses":["100.64.0.5/32","fd7a:115c:a1e0::5/128"],` +
		`"included_routes":["100.64.0.0/10","fd7a:115c:a1e0::/48"],"excluded_routes":[],"mtu":1280,"dns":null}`
	if got := g.a.last(); got != want {
		t.Fatalf("settings JSON\n got %s\nwant %s", got, want)
	}
	if st := g.r.State(); !st.Applied || st.Unconfirmed {
		t.Fatalf("State = %+v", st)
	}
}

func TestSingleFamilyAndMTU(t *testing.T) {
	a := newApplier()
	r := New(Options{Applier: a, MTU: 1400})
	defer r.Close()
	if err := r.Set(context.Background(), core.RouterConfig{Addresses: pfx("fd7a:115c:a1e0::5/128")}); err != nil {
		t.Fatal(err)
	}
	const want = `{"v":1,"addresses":["fd7a:115c:a1e0::5/128"],"included_routes":[],"excluded_routes":[],"mtu":1400,"dns":null}`
	if got := a.last(); got != want {
		t.Fatalf("got %s", got)
	}
}

func TestIPv4Only(t *testing.T) {
	g := newRig(t)
	if err := g.r.Set(context.Background(), core.RouterConfig{Addresses: pfx("100.64.0.5/32"), Routes: pfx("100.64.0.0/10")}); err != nil {
		t.Fatal(err)
	}
	const want = `{"v":1,"addresses":["100.64.0.5/32"],"included_routes":["100.64.0.0/10"],"excluded_routes":[],"mtu":1280,"dns":null}`
	if got := g.a.last(); got != want {
		t.Fatalf("got %s", got)
	}
}

func TestEmptyConfigBeforeAnyApplyIsNotSent(t *testing.T) {
	g := newRig(t)
	if err := g.r.Set(context.Background(), core.RouterConfig{}); err != nil {
		t.Fatal(err)
	}
	if g.a.n() != 0 || g.r.State().Applied {
		t.Fatalf("applies %d, State %+v", g.a.n(), g.r.State())
	}
	// Once settings are applied, an empty config is a change like any other.
	if err := g.r.Set(context.Background(), cfgA); err != nil {
		t.Fatal(err)
	}
	if err := g.r.Set(context.Background(), core.RouterConfig{}); err != nil {
		t.Fatal(err)
	}
	if g.a.n() != 2 || !strings.Contains(g.a.last(), `"addresses":[]`) {
		t.Fatalf("applies %d, last %s", g.a.n(), g.a.last())
	}
}

func TestP4_DW_3_1_IdenticalSkippedChangedApplied(t *testing.T) {
	g := newRig(t)
	ctx := context.Background()
	for range 3 {
		if err := g.r.Set(ctx, cfgA); err != nil {
			t.Fatal(err)
		}
	}
	if g.a.n() != 1 {
		t.Fatalf("applies = %d, want 1", g.a.n())
	}
	if err := g.r.Set(ctx, cfgB); err != nil {
		t.Fatal(err)
	}
	if g.a.n() != 2 {
		t.Fatalf("applies = %d after a changed route, want 2", g.a.n())
	}
}

func TestP4_DW_3_1_TimeoutAndSwiftErrorCallNoOnTUN(t *testing.T) {
	g := newRig(t, reply{block: true})
	res := setAsync(g.r, context.Background(), cfgA)
	recv(t, g.a.called, "Apply")
	g.clk.Advance(DefaultApplyTimeout)
	err := recv(t, res, "Set")
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "timed out after 10s") {
		t.Fatalf("Set = %v, want a timeout", err)
	}

	h := newRig(t, reply{fd: 5, err: errors.New("swift: NEVPNError 1")})
	if err := h.r.Set(context.Background(), cfgA); err == nil || !strings.Contains(err.Error(), "NEVPNError 1") {
		t.Fatalf("Set = %v, want the Swift error", err)
	}
	if len(g.tun.got())+len(h.tun.got()) != 0 {
		t.Fatalf("OnTUN called: %v %v", g.tun.got(), h.tun.got())
	}
	if g.r.State().Applied || h.r.State().Applied {
		t.Fatal("a failed apply reported applied")
	}
}

func TestP4_DW_3_1_NoFDIsAnError(t *testing.T) {
	g := newRig(t, reply{fd: -1})
	if err := g.r.Set(context.Background(), cfgA); !errors.Is(err, errNoFD) {
		t.Fatalf("Set = %v, want %v", err, errNoFD)
	}
	if len(g.tun.got()) != 0 {
		t.Fatal("OnTUN called without an fd")
	}
}

func TestP4_DW_3_1_OnTUNFirstFDAndChanges(t *testing.T) {
	g := newRig(t, reply{fd: 4}, reply{fd: 4}, reply{fd: 6})
	ctx := context.Background()
	for _, c := range []core.RouterConfig{cfgA, cfgB, cfgA} {
		if err := g.r.Set(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	if got := g.tun.got(); !slices.Equal(got, []int{4, 6}) {
		t.Fatalf("OnTUN calls %v, want [4 6]", got)
	}
}

func TestP4_DW_3_1_RetryScheduleUntilSuccess(t *testing.T) {
	fail := reply{fd: -1, err: fmt.Errorf("apply: %w", context.DeadlineExceeded)}
	g := newRig(t, fail, fail, fail, fail, fail, fail, fail, fail)
	if err := g.r.Set(context.Background(), cfgA); err == nil {
		t.Fatal("Set succeeded")
	}
	// The first Set uses one failure, retries 1-7 the rest; retry 8
	// succeeds. The delays double from 1 s and stop at 30 s.
	for i, d := range []time.Duration{1, 2, 4, 8, 16, 30, 30, 30} {
		d *= time.Second
		before := g.a.n()
		g.clk.Advance(d - time.Millisecond)
		if g.a.n() != before {
			t.Fatalf("retry %d came before %v", i+1, d)
		}
		g.clk.Advance(time.Millisecond)
		if g.a.n() != before+1 {
			t.Fatalf("retry %d did not come at %v (applies %d)", i+1, d, g.a.n())
		}
	}
	if !g.r.State().Applied || !slices.Equal(g.tun.got(), []int{3}) {
		t.Fatalf("State %+v, OnTUN %v after the successful retry", g.r.State(), g.tun.got())
	}
	if !g.log.Has("settings applied after 8 retries") {
		t.Fatalf("log: %q", g.log.Lines())
	}
	g.clk.Advance(time.Hour)
	if err := g.r.Set(context.Background(), cfgA); err != nil || g.a.n() != 9 {
		t.Fatalf("Set after success = %v, applies %d, want nil and 9", err, g.a.n())
	}
}

func TestSameSetDuringBackoffDoesNotApply(t *testing.T) {
	boom := errors.New("swift says no")
	g := newRig(t, reply{fd: -1, err: boom})
	if err := g.r.Set(context.Background(), cfgA); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	err := g.r.Set(context.Background(), cfgA)
	if !errors.Is(err, boom) || !strings.Contains(err.Error(), "not applied yet") || g.a.n() != 1 {
		t.Fatalf("Set = %v, applies %d", err, g.a.n())
	}
	g.clk.Advance(time.Second) // the timer's retry succeeds
	if !g.r.State().Applied || g.a.n() != 2 {
		t.Fatalf("State %+v, applies %d", g.r.State(), g.a.n())
	}
}

func TestP4_DW_3_1_UnconfirmedRetriedAtMostFive(t *testing.T) {
	unconf := reply{fd: 7, err: fmt.Errorf("swift: 5 s wait ran out: %w", ErrUnconfirmed)}
	script := make([]reply, 10)
	for i := range script {
		script[i] = unconf
	}
	g := newRig(t, script...)
	if err := g.r.Set(context.Background(), cfgA); !errors.Is(err, ErrUnconfirmed) {
		t.Fatalf("Set = %v", err)
	}
	if !slices.Equal(g.tun.got(), []int{7}) {
		t.Fatalf("OnTUN %v, want [7]", g.tun.got())
	}
	g.clk.Advance(time.Hour)
	if g.a.n() != 1+MaxUnconfirmedRetries {
		t.Fatalf("applies = %d, want %d", g.a.n(), 1+MaxUnconfirmedRetries)
	}
	if st := g.r.State(); st.Applied || !st.Unconfirmed {
		t.Fatalf("State = %+v", st)
	}
	if !slices.Equal(g.tun.got(), []int{7}) {
		t.Fatalf("OnTUN %v, want one call", g.tun.got())
	}
	if !g.log.Has("still unconfirmed after 5 retries") {
		t.Fatalf("log: %q", g.log.Lines())
	}
	if err := g.r.Set(context.Background(), cfgA); !errors.Is(err, ErrUnconfirmed) || g.a.n() != 6 {
		t.Fatalf("same Set after the cap = %v, applies %d", err, g.a.n())
	}
	g.a.reset(reply{fd: 7})
	if err := g.r.Set(context.Background(), cfgB); err != nil || g.a.n() != 7 {
		t.Fatalf("changed Set = %v, applies %d", err, g.a.n())
	}
	if st := g.r.State(); !st.Applied || st.Unconfirmed {
		t.Fatalf("State = %+v", st)
	}
}

func TestUnconfirmedWithoutFDIsAPlainFailure(t *testing.T) {
	g := newRig(t, reply{fd: -1, err: ErrUnconfirmed})
	if err := g.r.Set(context.Background(), cfgA); !errors.Is(err, ErrUnconfirmed) {
		t.Fatal(err)
	}
	if g.r.State().Unconfirmed || len(g.tun.got()) != 0 {
		t.Fatalf("State %+v, OnTUN %v", g.r.State(), g.tun.got())
	}
	g.clk.Advance(time.Second)
	if !g.r.State().Applied {
		t.Fatal("the retry did not apply")
	}
}

func TestP4_DW_3_1_SetDuringBackoffReplacesRetriedConfig(t *testing.T) {
	boom := errors.New("no")
	g := newRig(t, reply{fd: -1, err: boom}, reply{fd: -1, err: boom})
	if err := g.r.Set(context.Background(), cfgA); err == nil {
		t.Fatal("Set A succeeded")
	}
	if err := g.r.Set(context.Background(), cfgB); err == nil {
		t.Fatal("Set B succeeded")
	}
	g.clk.Advance(time.Second) // B's retry (fresh backoff), not A's
	want := string(g.r.render(cfgB, nil))
	if g.a.n() != 3 || g.a.last() != want {
		t.Fatalf("applies %d, last %s", g.a.n(), g.a.last())
	}
	g.clk.Advance(time.Hour)
	if g.a.n() != 3 {
		t.Fatalf("applies %d after success", g.a.n())
	}
}

func TestP4_DW_3_1_CloseStopsTimer(t *testing.T) {
	base := runtime.NumGoroutine()
	a := newApplier(reply{fd: -1, err: errors.New("no")})
	clk := clock.NewFake(t0)
	r := New(Options{Applier: a, Clock: clk})
	if err := r.Set(context.Background(), cfgA); err == nil {
		t.Fatal("Set succeeded")
	}
	r.Close()
	r.Close()
	clk.Advance(time.Hour)
	if a.n() != 1 {
		t.Fatalf("applies %d after Close", a.n())
	}
	if err := r.Set(context.Background(), cfgB); !errors.Is(err, ErrClosed) {
		t.Fatalf("Set after Close = %v", err)
	}
	settle(t, base)
}

func TestCloseEndsApplyInFlight(t *testing.T) {
	g := newRig(t, reply{block: true})
	res := setAsync(g.r, context.Background(), cfgA)
	recv(t, g.a.called, "Apply")
	g.r.Close()
	if err := recv(t, res, "Set"); !errors.Is(err, ErrClosed) {
		t.Fatalf("Set = %v, want ErrClosed", err)
	}
}

func TestSetWaitingBehindCloseIsRefused(t *testing.T) {
	g := newRig(t, reply{block: true})
	first := setAsync(g.r, context.Background(), cfgA)
	recv(t, g.a.called, "Apply A")
	second := setAsync(g.r, context.Background(), cfgB)
	want := g.r.render(cfgB, nil)
	for deadline := time.Now().Add(wait); ; time.Sleep(time.Millisecond) {
		g.r.mu.Lock()
		queued := string(g.r.want) == string(want)
		g.r.mu.Unlock()
		if queued {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("second Set never queued")
		}
	}
	g.r.Close()
	if err := recv(t, first, "Set A"); !errors.Is(err, ErrClosed) {
		t.Fatalf("Set A = %v", err)
	}
	if err := recv(t, second, "Set B"); !errors.Is(err, ErrClosed) {
		t.Fatalf("Set B = %v", err)
	}
	if g.a.n() != 1 {
		t.Fatalf("applies %d", g.a.n())
	}
}

func TestSupersededApplyArmsNoRetry(t *testing.T) {
	g := newRig(t, reply{block: true})
	ctx, cancel := context.WithCancel(context.Background())
	first := setAsync(g.r, ctx, cfgA)
	recv(t, g.a.called, "Apply A")
	second := setAsync(g.r, context.Background(), cfgB)
	for deadline := time.Now().Add(wait); ; time.Sleep(time.Millisecond) {
		g.r.mu.Lock()
		queued := string(g.r.want) == string(g.r.render(cfgB, nil))
		g.r.mu.Unlock()
		if queued {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("second Set never queued")
		}
	}
	cancel()
	if err := recv(t, first, "Set A"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Set A = %v, want its ctx's error", err)
	}
	if err := recv(t, second, "Set B"); err != nil {
		t.Fatal(err)
	}
	g.clk.Advance(time.Hour)
	if g.a.n() != 2 {
		t.Fatalf("applies %d: A's failure armed a retry", g.a.n())
	}
}

// manualClock arms nothing: its timers report "already fired" on Stop and
// the test runs their callbacks itself.
type manualClock struct {
	mu  sync.Mutex
	fns []func()
}

func (m *manualClock) Now() time.Time                     { return t0 }
func (m *manualClock) NewTimer(time.Duration) clock.Timer { panic("not used") }
func (m *manualClock) AfterFunc(_ time.Duration, f func()) clock.Timer {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fns = append(m.fns, f)
	return manualTimer{}
}

type manualTimer struct{}

func (manualTimer) C() <-chan time.Time      { return nil }
func (manualTimer) Stop() bool               { return false }
func (manualTimer) Reset(time.Duration) bool { return false }

func TestRetryDisarmedAfterFiring(t *testing.T) {
	clk := &manualClock{}
	a := newApplier(reply{fd: -1, err: errors.New("no")})
	r := New(Options{Applier: a, Clock: clk})
	if err := r.Set(context.Background(), cfgA); err == nil {
		t.Fatal("Set succeeded")
	}
	// fns: [apply timeout, retry]. B disarms the retry, whose Stop says
	// it already fired; the late callback must do nothing.
	if err := r.Set(context.Background(), cfgB); err != nil {
		t.Fatal(err)
	}
	clk.mu.Lock()
	retry := clk.fns[1]
	clk.mu.Unlock()
	retry()
	r.Close() // waits for the callback's accounting
	if a.n() != 2 {
		t.Fatalf("applies %d", a.n())
	}
}

func TestRealClockDefault(t *testing.T) {
	a := newApplier()
	r := New(Options{Applier: a})
	if err := r.Set(context.Background(), cfgA); err != nil {
		t.Fatal(err)
	}
	r.Close()
}

// settle waits until no more than base goroutines run.
func settle(t *testing.T, base int) {
	t.Helper()
	deadline := time.Now().Add(wait)
	for runtime.NumGoroutine() > base && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if g := runtime.NumGoroutine(); g > base {
		buf := make([]byte, 1<<20)
		t.Fatalf("%d goroutines, want at most %d:\n%s", g, base, buf[:runtime.Stack(buf, true)])
	}
}

// waitWant waits until r's latest config is cfg's (a Set has taken it).
func waitWant(t *testing.T, r *Router, cfg core.RouterConfig) {
	t.Helper()
	want := string(r.render(cfg, nil))
	for deadline := time.Now().Add(wait); ; time.Sleep(time.Millisecond) {
		r.mu.Lock()
		got := string(r.want)
		r.mu.Unlock()
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("Set never took its config")
		}
	}
}

// advanceAsync runs clk.Advance(d) on its own goroutine (a retry it fires
// may block in Apply); the returned channel closes when Advance returns.
func advanceAsync(clk *clock.Fake, d time.Duration) <-chan struct{} {
	done := make(chan struct{})
	go func() { defer close(done); clk.Advance(d) }()
	return done
}

func TestSameSetDuringRetryInFlightIsRefused(t *testing.T) {
	boom := errors.New("swift says no")
	hold := make(chan struct{})
	g := newRig(t, reply{fd: -1, err: boom}, reply{fd: -1, err: boom, hold: hold})
	if err := g.r.Set(context.Background(), cfgA); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	advanced := advanceAsync(g.clk, time.Second) // retry 1 fires and blocks in Apply
	recv(t, g.a.called, "Apply (first Set)")
	recv(t, g.a.called, "Apply (retry 1)")
	// The retry owns cfgA: the same Set neither waits for it nor applies
	// again once it fails.
	err := recv(t, setAsync(g.r, context.Background(), cfgA), "Set during the retry")
	if !errors.Is(err, boom) || !strings.Contains(err.Error(), "not applied yet") {
		t.Fatalf("Set during the retry = %v", err)
	}
	close(hold)
	recv(t, advanced, "Advance")
	if g.a.n() != 2 {
		t.Fatalf("applies %d, want 2 (the Set must not apply behind the retry)", g.a.n())
	}
	g.clk.Advance(2*time.Second - time.Millisecond) // retry 2 waits its full backoff
	if g.a.n() != 2 {
		t.Fatalf("applies %d before retry 2's backoff ended", g.a.n())
	}
	g.clk.Advance(time.Millisecond) // retry 2 succeeds
	if g.a.n() != 3 || !g.r.State().Applied {
		t.Fatalf("applies %d, State %+v", g.a.n(), g.r.State())
	}
	if err := g.r.Set(context.Background(), cfgA); err != nil {
		t.Fatalf("Set after the retry succeeded = %v", err)
	}
	g.clk.Advance(time.Hour)
	if g.a.n() != 3 {
		t.Fatalf("applies %d after success", g.a.n())
	}
}

func TestConcurrentSameSetsAfterFailureApplyOnce(t *testing.T) {
	boom := errors.New("swift says no")
	hold := make(chan struct{})
	g := newRig(t, reply{fd: -1, err: boom, hold: hold})
	first := setAsync(g.r, context.Background(), cfgA)
	recv(t, g.a.called, "Apply")
	second := setAsync(g.r, context.Background(), cfgA) // queues behind the first apply
	waitQueued(t)
	close(hold)
	if err := recv(t, first, "first Set"); !errors.Is(err, boom) {
		t.Fatalf("first Set = %v", err)
	}
	if err := recv(t, second, "second Set"); !errors.Is(err, boom) || !strings.Contains(err.Error(), "not applied yet") {
		t.Fatalf("second Set = %v, want the first's error", err)
	}
	if g.a.n() != 1 {
		t.Fatalf("applies %d, want 1: the queued Set applied past the armed retry", g.a.n())
	}
}

func TestSuccessDisarmsArmedRetry(t *testing.T) {
	// Not reachable through Set once a retry owns its config; driven
	// directly so the invariant holds should a path ever reach it.
	g := newRig(t, reply{fd: -1, err: errors.New("no")})
	if err := g.r.Set(context.Background(), cfgA); err == nil {
		t.Fatal("Set succeeded")
	}
	g.r.mu.Lock()
	armed := g.r.pending != nil
	if err := g.r.outcomeLocked(g.r.want, 3, nil); err != nil {
		t.Error(err)
	}
	stale := g.r.pending != nil
	g.r.mu.Unlock()
	if !armed || stale {
		t.Fatalf("armed before %v, pending after success %v", armed, stale)
	}
	if err := g.r.Set(context.Background(), cfgA); err != nil {
		t.Fatalf("Set of the applied config = %v", err)
	}
	g.clk.Advance(time.Hour)
	if g.a.n() != 1 {
		t.Fatalf("applies %d: a disarmed retry fired", g.a.n())
	}
}

func TestUnconfirmedCapHoldsUnderConcurrentSets(t *testing.T) {
	unconf := reply{fd: 7, err: fmt.Errorf("swift: %w", ErrUnconfirmed)}
	script := make([]reply, 20)
	for i := range script {
		script[i] = unconf
	}
	g := newRig(t, script...)
	if err := g.r.Set(context.Background(), cfgA); !errors.Is(err, ErrUnconfirmed) {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 200 {
				if err := g.r.Set(context.Background(), cfgA); !errors.Is(err, ErrUnconfirmed) {
					t.Errorf("Set = %v", err)
					return
				}
				runtime.Gosched()
			}
		})
	}
	for range 2 * MaxUnconfirmedRetries {
		g.clk.Advance(RetryMax)
		runtime.Gosched()
	}
	wg.Wait()
	g.clk.Advance(time.Hour)
	if g.a.n() != 1+MaxUnconfirmedRetries {
		t.Fatalf("applies %d, want exactly %d", g.a.n(), 1+MaxUnconfirmedRetries)
	}
}

func TestSupersededUnconfirmedDoesNotCountForNewerConfig(t *testing.T) {
	hold := make(chan struct{})
	unconf := reply{fd: 7, err: fmt.Errorf("swift: %w", ErrUnconfirmed)}
	script := []reply{{fd: 7, err: unconf.err, hold: hold}}
	for range 10 {
		script = append(script, unconf)
	}
	g := newRig(t, script...)
	first := setAsync(g.r, context.Background(), cfgA)
	recv(t, g.a.called, "Apply A")
	second := setAsync(g.r, context.Background(), cfgB)
	waitWant(t, g.r, cfgB)
	close(hold) // A comes back unconfirmed after B replaced it
	if err := recv(t, first, "Set A"); !errors.Is(err, ErrUnconfirmed) {
		t.Fatalf("Set A = %v", err)
	}
	if err := recv(t, second, "Set B"); !errors.Is(err, ErrUnconfirmed) {
		t.Fatalf("Set B = %v", err)
	}
	g.clk.Advance(time.Hour)
	// One apply of A, then B's full budget: its first apply and 5 retries.
	if got, want := g.a.n(), 1+1+MaxUnconfirmedRetries; got != want {
		t.Fatalf("applies %d, want %d (A's outcome counted against B)", got, want)
	}
	if !g.log.Has("still unconfirmed after 5 retries") {
		t.Fatalf("log: %q", g.log.Lines())
	}
}

func TestSupersededSuccessKeepsNewerRetryState(t *testing.T) {
	hold := make(chan struct{})
	boom := errors.New("no")
	g := newRig(t, reply{fd: 3, hold: hold}, reply{fd: -1, err: boom})
	first := setAsync(g.r, context.Background(), cfgA)
	recv(t, g.a.called, "Apply A")
	second := setAsync(g.r, context.Background(), cfgB)
	waitWant(t, g.r, cfgB)
	close(hold) // A applies after B replaced it; B then fails
	if err := recv(t, first, "Set A"); err != nil {
		t.Fatalf("Set A = %v", err)
	}
	if err := recv(t, second, "Set B"); !errors.Is(err, boom) {
		t.Fatalf("Set B = %v", err)
	}
	if err := g.r.Set(context.Background(), cfgB); !errors.Is(err, boom) || g.a.n() != 2 {
		t.Fatalf("same Set during B's backoff = %v, applies %d", err, g.a.n())
	}
	g.clk.Advance(time.Second) // B's retry succeeds
	if g.a.n() != 3 || !g.r.State().Applied || g.a.last() != string(g.r.render(cfgB, nil)) {
		t.Fatalf("applies %d, State %+v", g.a.n(), g.r.State())
	}
}

// waitQueued waits until a goroutine is blocked in Router.Set itself:
// its select for applyMu (Set holds mu only briefly and never while
// blocking; a Set blocked in Apply has Apply on top).
func waitQueued(t *testing.T) {
	t.Helper()
	buf := make([]byte, 1<<20)
	for deadline := time.Now().Add(wait); ; time.Sleep(time.Millisecond) {
		for _, g := range strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
			if lines := strings.SplitN(g, "\n", 3); len(lines) > 1 && strings.Contains(lines[0], "[select") && strings.Contains(lines[1], "nesettings.(*Router).set(") {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("no Set queued on applyMu")
		}
	}
}

func TestCapDisarmsArmedRetry(t *testing.T) {
	// Like TestSuccessDisarmsArmedRetry: the cap is reached by an apply,
	// which a retry runs only after its token is consumed, so it is driven
	// directly.
	g := newRig(t, reply{fd: -1, err: errors.New("no")})
	if err := g.r.Set(context.Background(), cfgA); err == nil {
		t.Fatal("Set succeeded")
	}
	g.r.mu.Lock()
	armed := g.r.pending != nil
	g.r.unconfTries = MaxUnconfirmedRetries
	err := g.r.outcomeLocked(g.r.want, 7, fmt.Errorf("swift: %w", ErrUnconfirmed))
	stale := g.r.pending != nil
	g.r.mu.Unlock()
	if !armed || stale || !errors.Is(err, ErrUnconfirmed) {
		t.Fatalf("armed before %v, pending after the cap %v, err %v", armed, stale, err)
	}
	g.clk.Advance(time.Hour)
	if g.a.n() != 1 {
		t.Fatalf("applies %d: a retry fired past the cap", g.a.n())
	}
}

func TestChangedSetDuringRetryInFlight(t *testing.T) {
	boom := errors.New("no")
	hold := make(chan struct{})
	g := newRig(t, reply{fd: -1, err: boom}, reply{fd: -1, err: boom, hold: hold})
	if err := g.r.Set(context.Background(), cfgA); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	advanced := advanceAsync(g.clk, time.Second)
	recv(t, g.a.called, "Apply (first Set)")
	recv(t, g.a.called, "Apply (retry of A)")
	setB := setAsync(g.r, context.Background(), cfgB) // disarms A's running retry, then queues
	waitWant(t, g.r, cfgB)
	close(hold) // A's retry fails after B replaced it: it arms nothing
	recv(t, advanced, "Advance")
	if err := recv(t, setB, "Set B"); err != nil {
		t.Fatalf("Set B = %v", err)
	}
	g.clk.Advance(time.Hour)
	if g.a.n() != 3 || g.a.last() != string(g.r.render(cfgB, nil)) || !g.r.State().Applied {
		t.Fatalf("applies %d, last %s, State %+v", g.a.n(), g.a.last(), g.r.State())
	}
}

func TestCloseDuringRetryInFlight(t *testing.T) {
	base := runtime.NumGoroutine()
	a := newApplier(reply{fd: -1, err: errors.New("no")}, reply{block: true})
	clk := clock.NewFake(t0)
	r := New(Options{Applier: a, Clock: clk})
	if err := r.Set(context.Background(), cfgA); err == nil {
		t.Fatal("Set succeeded")
	}
	advanced := advanceAsync(clk, time.Second)
	recv(t, a.called, "Apply (first Set)")
	recv(t, a.called, "Apply (retry)")
	r.Close() // ends the retry's apply and waits for it
	recv(t, advanced, "Advance")
	clk.Advance(time.Hour)
	if a.n() != 2 {
		t.Fatalf("applies %d after Close", a.n())
	}
	settle(t, base)
}

// Row 34: a Set waiting for a retry's apply (which only Close or the
// apply timeout ends) gives up when its ctx ends, with the cause; the
// changed config stays the latest, so the next Set of it applies once
// the retry is done, and the retry superseded meanwhile arms nothing.
func TestSetWaitingForRetryHonoursCtx(t *testing.T) {
	boom := errors.New("no")
	hold := make(chan struct{})
	g := newRig(t, reply{fd: -1, err: boom}, reply{fd: -1, err: boom, hold: hold})
	if err := g.r.Set(context.Background(), cfgA); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	advanced := advanceAsync(g.clk, time.Second)
	recv(t, g.a.called, "Apply (first Set)")
	recv(t, g.a.called, "Apply (retry of A)")
	why := errors.New("shutting down")
	ctx, cancel := context.WithCancelCause(context.Background())
	setB := setAsync(g.r, ctx, cfgB)
	waitQueued(t)
	cancel(why)
	if err := recv(t, setB, "Set B"); !errors.Is(err, why) || !strings.Contains(err.Error(), "waiting for the apply in flight") {
		t.Fatalf("Set B after its ctx ended = %v", err)
	}
	if g.a.n() != 2 {
		t.Fatalf("applies %d, want 2 (B must not apply after giving up)", g.a.n())
	}
	close(hold)
	recv(t, advanced, "Advance")
	g.clk.Advance(time.Hour) // the superseded retry armed nothing
	if g.a.n() != 2 || g.r.State().Applied {
		t.Fatalf("applies %d, State %+v", g.a.n(), g.r.State())
	}
	if err := g.r.Set(context.Background(), cfgB); err != nil {
		t.Fatalf("Set B again = %v", err)
	}
	if g.a.n() != 3 || g.a.last() != string(g.r.render(cfgB, nil)) || !g.r.State().Applied {
		t.Fatalf("applies %d, last %s, State %+v", g.a.n(), g.a.last(), g.r.State())
	}
}
