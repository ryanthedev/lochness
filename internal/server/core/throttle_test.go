package core_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

// linesWith returns the recorded lines that contain sub, in order.
func (e *env) linesWith(sub string) []string {
	var out []string
	for _, l := range e.logs.Lines() {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return out
}

func wantLines(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("lines:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// Run logs a failing store at failures 1, 2 and 4 over 5 polls, then
// "recovered after 5 failures" on the first good poll; the next outage
// (a failing reload this time) starts at 1 again.
func TestP5_DW_7_2_RunThrottled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEnv(t, "")
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); e.svc.Run(ctx) }()
		poll := func(d time.Duration) { e.clock.Advance(d); synctest.Wait() }
		synctest.Wait()
		e.store.set("Generation")
		poll(0) // Run's first check
		for range 4 {
			poll(core.GenerationPollInterval)
		}
		e.store.set()
		poll(core.GenerationPollInterval)
		poll(core.GenerationPollInterval) // a good poll with nothing to recover from logs nothing
		const op = "core: watching the store for admin writes: "
		wantLines(t, e.linesWith(op),
			op+"injected fault (failure 1)",
			op+"injected fault (failure 2)",
			op+"injected fault (failure 4)",
			op+"recovered after 5 failures")

		// An admin write changes the generation; the reload it causes fails.
		e.authKey(t, core.PreAuthKeyOptions{}) // bumps the generation
		e.store.set("View")
		poll(core.GenerationPollInterval)
		poll(core.GenerationPollInterval)
		e.store.set()
		poll(core.GenerationPollInterval)
		wantLines(t, e.linesWith(op)[4:],
			op+"core: list nodes: injected fault (failure 1)",
			op+"core: list nodes: injected fault (failure 2)",
			op+"recovered after 2 failures")

		// Stopping logs nothing more.
		e.store.set("Generation")
		cancel()
		<-done
		if n := len(e.linesWith(op)); n != 7 {
			t.Fatalf("%d watch lines after stopping, want 7", n)
		}
	})
}

// cancelStore's Generation, once armed, cancels Run's context and fails,
// as a store read cut short by shutdown does.
type cancelStore struct {
	core.Store
	armed  atomic.Bool
	cancel context.CancelFunc
}

func (c *cancelStore) Generation(ctx context.Context) (uint64, error) {
	if c.armed.Load() {
		c.cancel()
		return 0, errFault
	}
	return c.Store.Generation(ctx)
}

// A failure while Run is stopping is neither logged nor counted: the next
// outage, under a new Run, starts at failure 1.
func TestP5_DW_7_2_RunStoppingNotCounted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cs := &cancelStore{}
		e := newEnvDeps(t, func(d *core.Deps) { cs.Store = d.Store; d.Store = cs })
		poll := func(d time.Duration) { e.clock.Advance(d); synctest.Wait() }
		ctx, cancel := context.WithCancel(t.Context())
		cs.cancel = cancel
		done := make(chan struct{})
		go func() { defer close(done); e.svc.Run(ctx) }()
		synctest.Wait()
		poll(0)
		cs.armed.Store(true)
		poll(core.GenerationPollInterval)
		<-done
		const op = "core: watching the store for admin writes: "
		wantLines(t, e.linesWith(op))

		cs.armed.Store(false)
		e.store.set("Generation")
		ctx, cancel = context.WithCancel(t.Context())
		done = make(chan struct{})
		go func() { defer close(done); e.svc.Run(ctx) }()
		synctest.Wait()
		poll(0)
		wantLines(t, e.linesWith(op), op+"injected fault (failure 1)")
		cancel()
		<-done
	})
}

// A failing netmap build is logged at failures 1, 2 and 4 over 5 ticks
// (each retried at the next tick), then "recovered after 5 failures".
func TestP5_DW_7_2_FlushThrottled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHubEnv(t, core.HubConfig{})
		e.join(t, 1)
		e.join(t, 2)
		ka, _ := e.open(t, 1)
		e.advance(time.Second)
		ka.reset()
		e.store.set("View")
		e.join(t, 3)
		for range 5 {
			e.advance(250 * time.Millisecond)
		}
		if len(ka.maps()) != 0 {
			t.Fatal("pushed while the build fails")
		}
		e.store.set()
		e.advance(250 * time.Millisecond)
		if len(ka.maps()) != 1 || len(ka.last(t).Peers) != 2 {
			t.Fatalf("not pushed after recovery: %d pushes", len(ka.maps()))
		}
		const op = "hub: building "
		wantLines(t, e.linesWith(op),
			op+"1 netmaps: injected fault; retrying at the next tick (failure 1)",
			op+"1 netmaps: injected fault; retrying at the next tick (failure 2)",
			op+"1 netmaps: injected fault; retrying at the next tick (failure 4)",
			op+"netmaps: recovered after 5 failures")
		// A later good build logs nothing more.
		e.join(t, 4)
		e.advance(250 * time.Millisecond)
		if n := len(e.linesWith(op)); n != 4 {
			t.Fatalf("%d build lines after a good build, want 4", n)
		}
	})
}

// DERP admission logs a failing store at failures 1, 2 and 4 over 5
// checks, and the recovery on the first check the store answers, even
// one that refuses an unknown key.
func TestP5_DW_7_2_AdmitThrottled(t *testing.T) {
	e := newEnv(t, "")
	mustAuthorized(t, e.register(t, 1, 1, e.authKey(t, core.PreAuthKeyOptions{})))
	e.store.set("View")
	for range 5 {
		if e.svc.AdmitRelayClient(t.Context(), storetest.NodeKey(1)) {
			t.Fatal("admitted while the store fails")
		}
	}
	e.store.set()
	if e.svc.AdmitRelayClient(t.Context(), storetest.NodeKey(2)) {
		t.Fatal("unregistered key admitted")
	}
	if !e.svc.AdmitRelayClient(t.Context(), storetest.NodeKey(1)) {
		t.Fatal("registered key refused after recovery")
	}
	k := storetest.NodeKey(1)
	wantLines(t, e.linesWith("DERP admission"),
		fmt.Sprintf("core: DERP admission of %s refused: injected fault (store failure 1)", k),
		fmt.Sprintf("core: DERP admission of %s refused: injected fault (store failure 2)", k),
		fmt.Sprintf("core: DERP admission of %s refused: injected fault (store failure 4)", k),
		"core: DERP admission: store recovered after 5 failures")
	// Fail, recover, fail again: the count starts at 1.
	e.store.set("View")
	e.svc.AdmitRelayClient(t.Context(), k)
	if l := e.linesWith("DERP admission"); l[len(l)-1] != fmt.Sprintf("core: DERP admission of %s refused: injected fault (store failure 1)", k) {
		t.Fatalf("after a new failure: %q", l[len(l)-1])
	}
}

// Registering against a full pool logs one line naming the machine and
// the store's pool, and returns the same error as before; repeats are
// throttled cumulatively.
func TestP5_DW_7_3_PoolExhaustedLogged(t *testing.T) {
	e := newEnv(t, "100.64.0.0/30") // two host addresses
	mustAuthorized(t, e.register(t, 1, 1, e.authKey(t, core.PreAuthKeyOptions{})))
	mustAuthorized(t, e.register(t, 2, 2, e.authKey(t, core.PreAuthKeyOptions{})))
	key := e.authKey(t, core.PreAuthKeyOptions{Reusable: true})
	m := storetest.MachineKey(3)
	for i := range 4 {
		_, err := e.svc.Register(t.Context(), m, wire.RegisterRequest{DiscoKey: storetest.DiscoKey(3), NodeKey: storetest.NodeKey(3), AuthKey: key})
		if want := "core: register: address pool exhausted (IPv4 pool 100.64.0.0/30)"; !errors.Is(err, core.ErrPoolExhausted) || err.Error() != want {
			t.Fatalf("attempt %d: err = %v, want %s", i, err, want)
		}
	}
	line := func(n int) string {
		return fmt.Sprintf("register: refused %s: address pool 100.64.0.0/30 is exhausted (refusal %d)", m, n)
	}
	wantLines(t, e.linesWith("exhausted"), line(1), line(2), line(4))
	if strings.Contains(strings.Join(e.logs.Lines(), "\n"), key) {
		t.Fatal("the auth key was logged")
	}
}

// The line names the store's pool, not the pool a new store would get.
func TestP5_DW_7_3_PoolExhaustedNamesStorePool(t *testing.T) {
	e := newEnv(t, "100.64.0.0/30")
	mustAuthorized(t, e.register(t, 1, 1, e.authKey(t, core.PreAuthKeyOptions{})))
	mustAuthorized(t, e.register(t, 2, 2, e.authKey(t, core.PreAuthKeyOptions{})))
	key := e.authKey(t, core.PreAuthKeyOptions{})
	// A second Service on the same store, configured with the default pool.
	e.svc = core.New(core.Deps{Store: e.store, Clock: clock.NewFake(t0), Random: storetest.NewSeqRand(50), Logf: e.logs.Logf})
	_, err := e.svc.Register(t.Context(), storetest.MachineKey(3), wire.RegisterRequest{DiscoKey: storetest.DiscoKey(3), NodeKey: storetest.NodeKey(3), AuthKey: key})
	if !errors.Is(err, core.ErrPoolExhausted) {
		t.Fatalf("err = %v", err)
	}
	if !e.logs.Has("address pool 100.64.0.0/30 is exhausted") {
		t.Fatalf("lines %q do not name the store's pool", e.logs.Lines())
	}
}

// 100 refused Registers interleaved with 100 granted ones log at most 8
// refusal lines: the count is cumulative, so good traffic never resets it.
// The refusal reason is a fixed text; the bad key is never logged.
func TestP5_DW_7_3_RefusalsCumulative(t *testing.T) {
	e := newEnv(t, "")
	mustAuthorized(t, e.register(t, 1, 1, e.authKey(t, core.PreAuthKeyOptions{})))
	const bad = "lnauth-0123456789abcdef-feedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedface"
	for range 100 {
		if r := e.register(t, 2, 2, bad); r.Authorized || r.Error != "invalid auth key" {
			t.Fatalf("bad key: %+v", r)
		}
		mustAuthorized(t, e.register(t, 1, 1, "")) // a known machine re-registering: granted
	}
	got := e.linesWith("register: refused")
	if len(got) > 8 {
		t.Fatalf("%d refusal lines, want at most 8", len(got))
	}
	m := storetest.MachineKey(2)
	var want []string
	for n := 1; n <= 64; n *= 2 {
		want = append(want, fmt.Sprintf("register: refused %s: invalid auth key (refusal %d)", m, n))
	}
	wantLines(t, got, want...)
	if strings.Contains(strings.Join(e.logs.Lines(), "\n"), "feedface") {
		t.Fatal("the refused auth key was logged")
	}
}
