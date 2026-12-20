package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	kclock "github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
)

func TestP5_DW_10_3_StatsLine(t *testing.T) {
	cases := map[string]struct {
		prev, now map[string]uint64
		want      string
	}{
		"nothing yet":        {nil, nil, ""},
		"idle":               {map[string]uint64{"a": 3, "b": 0}, map[string]uint64{"a": 3, "b": 0}, ""},
		"first nonzero":      {nil, map[string]uint64{"a": 0, "b": 7}, "stats: +b=7"},
		"rise, sorted":       {map[string]uint64{"z": 1, "a": 1}, map[string]uint64{"z": 4, "m": 2, "a": 1}, "stats: +m=2 +z=3"},
		"lowered is a reset": {map[string]uint64{"a": 9, "b": 1}, map[string]uint64{"a": 2, "b": 3}, "stats: a=2 +b=2"},
		"lowered to zero":    {map[string]uint64{"a": 9}, map[string]uint64{"a": 0}, "stats: a=0"},
		"near the top":       {map[string]uint64{"a": 1}, map[string]uint64{"a": ^uint64(0)}, fmt.Sprintf("stats: +a=%d", ^uint64(0)-1)},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if got := statsLine(c.prev, c.now); got != c.want {
				t.Fatalf("statsLine(%v, %v) = %q, want %q", c.prev, c.now, got, c.want)
			}
		})
	}
}

// hubCounters names every HubStats counter; Streams, a gauge, is left out.
func TestP5_DW_10_3_HubCounters(t *testing.T) {
	var h core.HubStats
	v := reflect.ValueOf(&h).Elem()
	want := map[string]uint64{}
	for i := range v.NumField() {
		f := v.Field(i)
		if v.Type().Field(i).Name == "Streams" {
			f.SetInt(99)
			continue
		}
		f.SetUint(uint64(i + 1)) // distinct values catch a swapped name
		want[v.Type().Field(i).Name] = uint64(i + 1)
	}
	if got := hubCounters(h); !reflect.DeepEqual(got, want) || len(want) != v.NumField()-1 {
		t.Fatalf("hubCounters = %v, want %v", got, want)
	}
}

// statsLines are the stats lines in a serve stderr, without the logger's
// prefix and stamp.
func statsLines(stderr string) []string {
	var out []string
	for _, l := range strings.Split(stderr, "\n") {
		if _, s, ok := strings.Cut(l, " stats: "); ok {
			out = append(out, "stats: "+s)
		}
	}
	return out
}

// serve logs, every statsEvery of its clock, only the counters that
// changed, across the control API (handed over by Serve), the relay and
// the STUN responder; a lowered counter is printed as Name=N; an idle
// tick logs nothing; nothing is logged once serve has returned.
func TestP5_DW_10_3_ServeStats(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	stun := &fakeSTUN{addr: netip.MustParseAddrPort("192.0.2.7:3478"), counters: map[string]uint64{"Answered": 0}}
	h.deps.ListenSTUN = func(netip.AddrPort, func(string, ...any)) (STUN, error) { return stun, nil }
	control := map[string]uint64{"RateLimited": 0, "BadVersion": 0}
	link := map[string]uint64{"relay_refused": 0}
	var errOut syncBuf
	h.deps.Serve = func(ctx context.Context, cfg ServeConfig) error {
		cfg.OnCounters(func() map[string]uint64 { return maps.Clone(control) })
		cfg.OnLinkCounters(func() map[string]uint64 { return maps.Clone(link) })
		if cfg.LinkRelay != h.relays[len(h.relays)-1] {
			t.Error("Serve was not handed the relay's link forwarding")
		}
		cfg.Ready("127.0.0.1:1")
		relay := h.relays[len(h.relays)-1]
		step := func(d time.Duration, wantLines int) {
			t.Helper()
			h.clock.Advance(d)
			if n := len(statsLines(errOut.String())); n != wantLines {
				t.Fatalf("after %v more: %d stats lines, want %d; stderr:\n%s", d, n, wantLines, errOut.String())
			}
		}
		step(statsEvery, 0) // idle
		control["RateLimited"] = 3
		relay.setCounter("Full", 2)
		relay.setCounter("LinkOut", 40) // activity: printed only with a failure
		link["relay_refused"] = 1
		stun.counters["WriteErrors"] = 12
		step(statsEvery-time.Second, 0) // not yet
		step(time.Second, 1)
		step(statsEvery, 1) // idle
		control["RateLimited"] = 4
		stun.counters["WriteErrors"] = 5 // lowered
		step(statsEvery, 2)
		control["BadVersion"] = 1 // at shutdown: the next tick never comes
		return nil
	}
	if code := Run([]string{"serve", "--state", dir, "--listen", "127.0.0.1:0"}, &bytes.Buffer{}, &errOut, h.deps); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	h.clock.Advance(3 * statsEvery) // after serve returned
	want := []string{"stats: +control.RateLimited=3 +derp.Full=2 +derp.LinkOut=40 +link.relay_refused=1 +stun.WriteErrors=12", "stats: +control.RateLimited=1 stun.WriteErrors=5"}
	if got := statsLines(errOut.String()); !slicesEqual(got, want) {
		t.Fatalf("stats lines %q, want %q", got, want)
	}
}

func slicesEqual(a, b []string) bool { return strings.Join(a, "\n") == strings.Join(b, "\n") }

// The hub's counters (from the core) are in the stats line, as hub.Name.
func TestP5_DW_10_3_ServeStatsHub(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	var errOut syncBuf
	h.deps.Serve = func(ctx context.Context, cfg ServeConfig) error {
		cfg.OnCounters(func() map[string]uint64 { return nil })
		text, _, err := cfg.Core.CreatePreAuthKey(ctx, core.PreAuthKeyOptions{Reusable: true, Expiry: time.Hour})
		if err != nil {
			return err
		}
		for i := range byte(2) { // two nodes, one stream slot
			m, nk := keys.MachinePublicFromRaw32([32]byte{1, i}), keys.NodePublicFromRaw32([32]byte{2, i})
			if r, err := cfg.Core.Register(ctx, m, wire.RegisterRequest{DiscoKey: testDisco, NodeKey: nk, AuthKey: text}); err != nil || !r.Authorized {
				return fmt.Errorf("register: %+v %v", r, err)
			}
			_, err := cfg.Core.OpenStream(ctx, m, wire.MapRequest{DiscoKey: testDisco, NodeKey: nk}, &closeSink{closed: make(chan struct{})})
			if i == 1 && !errors.Is(err, core.ErrStreamLimit) {
				return fmt.Errorf("second stream at --max-streams 1: %v", err)
			}
		}
		h.clock.Advance(statsEvery)
		return nil
	}
	if code := Run([]string{"serve", "--state", dir, "--listen", "127.0.0.1:0", "--max-conns", "2", "--max-streams", "1"}, &bytes.Buffer{}, &errOut, h.deps); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if got := statsLines(errOut.String()); len(got) != 1 || !strings.Contains(got[0], " +hub.StreamsRefused=1") {
		t.Fatalf("stats lines %q", got)
	}
}

// captureClock keeps the last AfterFunc callback, so a test can run a
// tick that fired as stop ran.
type captureClock struct {
	*kclock.Fake
	fn func()
}

func (c *captureClock) AfterFunc(d time.Duration, fn func()) kclock.Timer {
	c.fn = fn
	return c.Fake.AfterFunc(d, fn)
}

// A tick that fires as stop runs logs nothing and does not re-arm.
func TestP5_DW_10_3_TickAtShutdown(t *testing.T) {
	c := &captureClock{Fake: kclock.NewFake(t0)}
	var rec logtest.Recorder
	l := startStats(c, rec.Logf)
	l.add("x.", func() map[string]uint64 { return map[string]uint64{"N": 1} })
	c.Advance(statsEvery)
	if lines := rec.Lines(); len(lines) != 1 || lines[0] != "stats: +x.N=1" {
		t.Fatalf("lines %q", lines)
	}
	l.add("y.", func() map[string]uint64 { return map[string]uint64{"M": 1} })
	l.stop()
	c.fn() // the tick that lost the race with stop
	c.Advance(3 * statsEvery)
	if lines := rec.Lines(); len(lines) != 1 {
		t.Fatalf("logged after stop: %q", lines)
	}
}

// Ticks on a timer goroutine race add and stop (run with -race): once
// stop returns, no tick logs.
func TestStatsTicksRaceAddAndStop(t *testing.T) {
	c := &captureClock{Fake: kclock.NewFake(t0)}
	var rec logtest.Recorder
	l := startStats(c, rec.Logf)
	tick := c.fn
	var n atomic.Uint64
	l.add("x.", func() map[string]uint64 { return map[string]uint64{"N": n.Add(1)} })
	tick() // one line for sure
	started, stopped, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			tick()
			if i == 0 {
				close(started)
			}
			select {
			case <-stopped:
				if i > 0 { // at least one tick after stop
					return
				}
			default:
			}
		}
	}()
	<-started
	for i := range 50 {
		l.add(fmt.Sprintf("p%d.", i), func() map[string]uint64 { return map[string]uint64{"M": uint64(i)} })
	}
	l.stop()
	before := len(rec.Lines())
	close(stopped)
	<-done
	if after := len(rec.Lines()); after != before || before < 1 {
		t.Fatalf("%d lines at stop, %d after", before, after)
	}
}

// Only a change of a counter outside activity starts a line: activity
// rising or falling does not, any other counter rising or falling does,
// and a new counter at 0 is no change.
func TestFailureChanged(t *testing.T) {
	cases := map[string]struct {
		prev, now map[string]uint64
		want      bool
	}{
		"idle":                 {map[string]uint64{"derp.Full": 1}, map[string]uint64{"derp.Full": 1}, false},
		"activity rises":       {map[string]uint64{"hub.Pushes": 1, "stun.Answered": 2}, map[string]uint64{"hub.Pushes": 9, "hub.KeepAlives": 1, "hub.Builds": 4, "stun.Answered": 7}, false},
		"activity reset":       {map[string]uint64{"hub.Pushes": 9}, map[string]uint64{"hub.Pushes": 1}, false},
		"new counter at 0":     {nil, map[string]uint64{"control.RateLimited": 0, "hub.Pushes": 3}, false},
		"refusal rises":        {map[string]uint64{"hub.Pushes": 1}, map[string]uint64{"hub.Pushes": 2, "control.RateLimited": 1}, true},
		"failure reset":        {map[string]uint64{"stun.WriteErrors": 5}, map[string]uint64{"stun.WriteErrors": 0}, true},
		"stun.Ignored counts":  {nil, map[string]uint64{"stun.Ignored": 1}, true},
		"hub.Evictions counts": {nil, map[string]uint64{"hub.Evictions": 1}, true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if got := failureChanged(c.prev, c.now); got != c.want {
				t.Fatalf("failureChanged(%v, %v) = %v, want %v", c.prev, c.now, got, c.want)
			}
		})
	}
}

// Every activity name is a counter serve logs: the hub's through
// hubCounters, stun.Answered (stunserver.Stats.Answered, pinned by
// stunserver's Counters test) and the relay's link frames and bytes
// and the disco dropped on relay-only links (derprelay.LinkStats Out,
// OutBytes, In, InBytes, Disco and OutDisco, pinned by derprelay's
// Counters test). A renamed counter would otherwise fall
// out of activity and print a line every minute again.
func TestActivityNamesAreCounters(t *testing.T) {
	hub := hubCounters(core.HubStats{})
	for name := range activity {
		if field, ok := strings.CutPrefix(name, "hub."); ok {
			if _, ok := hub[field]; !ok {
				t.Errorf("activity %q: no hub counter %q", name, field)
			}
		} else if name != "stun.Answered" && !map[string]bool{"derp.PacketsSent": true, "derp.BytesSent": true, "derp.LinkOut": true, "derp.LinkOutBytes": true, "derp.LinkIn": true, "derp.LinkInBytes": true,
			"derp.LinkDisco": true, "derp.LinkOutDisco": true}[name] {
			t.Errorf("activity %q is from no known source", name)
		}
	}
}

// Plan 5 row 69: a healthy server with one connected node (a peer joins,
// so netmaps are built and pushed; keepalives are written; STUN answers)
// logs no stats line over several ticks. One refusal then makes exactly
// one line, which carries it and that minute's activity.
func TestStatsQuietOnHealthyServer(t *testing.T) {
	h := newHarness()
	h.deps.Clock = stillNow{h.clock}
	dir := h.initState(t)
	stun := &fakeSTUN{addr: netip.MustParseAddrPort("192.0.2.7:3478"), counters: map[string]uint64{"Answered": 0, "WriteErrors": 0}}
	h.deps.ListenSTUN = func(netip.AddrPort, func(string, ...any)) (STUN, error) { return stun, nil }
	var errOut syncBuf
	var before, after core.HubStats
	h.deps.Serve = func(ctx context.Context, cfg ServeConfig) error {
		cfg.OnCounters(func() map[string]uint64 { return map[string]uint64{"RateLimited": 0, "NotAuthorized": 0} })
		text, _, err := cfg.Core.CreatePreAuthKey(ctx, core.PreAuthKeyOptions{Reusable: true, Expiry: time.Hour})
		if err != nil {
			return err
		}
		node := func(i byte) (keys.MachinePublic, keys.NodePublic, error) {
			m, nk := keys.MachinePublicFromRaw32([32]byte{1, i}), keys.NodePublicFromRaw32([32]byte{2, i})
			r, err := cfg.Core.Register(ctx, m, wire.RegisterRequest{DiscoKey: testDisco, NodeKey: nk, AuthKey: text})
			if err == nil && !r.Authorized {
				err = fmt.Errorf("register %d: %+v", i, r)
			}
			return m, nk, err
		}
		m, nk, err := node(0)
		if err != nil {
			return err
		}
		if _, err := cfg.Core.OpenStream(ctx, m, wire.MapRequest{DiscoKey: testDisco, NodeKey: nk}, &closeSink{closed: make(chan struct{})}); err != nil {
			return err
		}
		// waitHub waits for the hub's writer to have counted what the
		// last Advance queued. The writer may still be finishing (it
		// clears its busy flag after counting); stillNow keeps that from
		// mattering.
		waitHub := func(ok func(core.HubStats) bool) {
			t.Helper()
			for deadline := time.Now().Add(10 * time.Second); !ok(cfg.Core.HubStats()); time.Sleep(time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("hub stats %+v", cfg.Core.HubStats())
				}
			}
		}
		waitHub(func(s core.HubStats) bool { return s.Pushes >= 1 })
		before = cfg.Core.HubStats()
		mB, nkB, err := node(1) // a peer joins: a netmap is built and pushed
		if err != nil {
			return err
		}
		for i := range 4 {
			stun.counters["Answered"] += 3
			w := cfg.Core.HubStats()
			h.clock.Advance(statsEvery)
			// A keepalive, or the netmap that took its place.
			waitHub(func(s core.HubStats) bool { return s.KeepAlives+s.Pushes > w.KeepAlives+w.Pushes })
			if n := len(statsLines(errOut.String())); n != 0 {
				t.Fatalf("tick %d of a healthy server logged:\n%s", i, errOut.String())
			}
		}
		after = cfg.Core.HubStats()
		// The node behind the second key is over --max-streams 1.
		if _, err := cfg.Core.OpenStream(ctx, mB, wire.MapRequest{DiscoKey: testDisco, NodeKey: nkB}, &closeSink{closed: make(chan struct{})}); !errors.Is(err, core.ErrStreamLimit) {
			return fmt.Errorf("second stream at --max-streams 1: %v", err)
		}
		stun.counters["Answered"]++
		h.clock.Advance(statsEvery)
		h.clock.Advance(statsEvery) // idle again
		return nil
	}
	if code := Run([]string{"serve", "--state", dir, "--listen", "127.0.0.1:0", "--max-conns", "2", "--max-streams", "1"}, &bytes.Buffer{}, &errOut, h.deps); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	// Four ticks each sent a keepalive or a netmap in its place (Run's
	// first reload pushes once while the stream is open, plan 3 row 53).
	if after.Builds <= before.Builds || after.Pushes <= before.Pushes || after.KeepAlives < before.KeepAlives+2 ||
		after.KeepAlives+after.Pushes < before.KeepAlives+before.Pushes+4 {
		t.Fatalf("no activity to stay quiet about: hub %+v, then %+v", before, after)
	}
	lines := statsLines(errOut.String())
	if len(lines) != 1 || !strings.Contains(lines[0], " +hub.StreamsRefused=1") || !strings.Contains(lines[0], " +stun.Answered=1") {
		t.Fatalf("stats lines %q, want one with +hub.StreamsRefused=1 and that minute's +stun.Answered=1", lines)
	}
}

// stillNow is the Fake whose timers still fire on Advance, but whose Now
// stays at t0. The hub measures an in-flight write's age with Now (as
// Backpressure, and as a stall it evicts for), and one 60 s Advance would
// make a write that started microseconds ago look 60 s old: a healthy
// server would log +hub.Backpressure and +hub.Evictions only because the
// test's clock jumped while the writer goroutine was finishing.
type stillNow struct{ *kclock.Fake }

func (stillNow) Now() time.Time { return t0 }

// syncBuf is a stderr buffer the server's goroutines write while the
// test reads it from inside Serve.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
