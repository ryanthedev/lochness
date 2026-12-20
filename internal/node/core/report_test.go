package core

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// session is the current run's session.
func (h *harness) session() *session {
	h.b.mu.Lock()
	defer h.b.mu.Unlock()
	return h.b.cur.s
}

// DW-16.3: the netmap's home report, the endpoint watcher and
// SetListenPort all report through one path: every one-shot map call runs
// holding the session's turn.
func TestP5_DW_16_3_OnePathUnderReportMu(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		changing(h)
		dm := derpMap(900)
		withPaths(h, &dm)
		var unlocked atomic.Int32
		h.onceErr = func(context.Context, wire.MapRequest) error {
			select {
			case h.session().turn <- struct{}{}: // free: the call is not holding it
				<-h.session().turn
				unlocked.Add(1)
			default:
			}
			return nil
		}
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		if once := h.onceReqs(); len(once) != 1 || once[0].HomeDERP != 900 { // the netmap's home report
			t.Fatalf("one-shot calls %+v", once)
		}
		h.set(func() { h.eps = eps("203.0.113.7:61000") })
		h.signal()
		h.advance(endpointDebounce) // the watcher's report
		h.set(func() { h.eps = eps("203.0.113.7:5000") })
		if err := h.b.SetListenPort(context.Background(), 5000); err != nil {
			t.Fatal(err)
		}
		if once := h.onceReqs(); len(once) != 3 || unlocked.Load() != 0 {
			t.Fatalf("%d one-shot calls, %d outside the turn", len(once), unlocked.Load())
		}
	})
}

// DW-16.3: SetListenPort's report is recorded as what the server holds,
// and logged as the watcher's is, so the change signal its port move
// causes finds nothing new and makes no second call.
func TestP5_DW_16_3_SetListenPortRecorded(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		changing(h)
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		h.set(func() { h.eps = eps("192.0.2.1:5000") })
		if err := h.b.SetListenPort(context.Background(), 5000); err != nil {
			t.Fatal(err)
		}
		if s := h.session(); !slices.Equal(s.eps, h.eps) || s.home != 0 {
			t.Fatalf("recorded %v home %d", s.eps, s.home)
		}
		if !strings.Contains(h.logText(), "endpoints [192.0.2.1:5000] reported") {
			t.Fatal(h.logText())
		}
		h.signal() // the rebind's change signal
		h.advance(endpointDebounce)
		if once := h.onceReqs(); len(once) != 1 || !slices.Equal(once[0].Endpoints, h.eps) {
			t.Fatalf("one-shot calls %+v", once)
		}
		// SetListenPort always sends, even with nothing new.
		if err := h.b.SetListenPort(context.Background(), 5000); err != nil || len(h.onceReqs()) != 2 {
			t.Fatalf("%v, %d one-shot calls", err, len(h.onceReqs()))
		}
		// Its errors keep their texts under the backend prefix.
		h.set(func() { h.epsErr = fmt.Errorf("no interfaces") })
		if err := h.b.SetListenPort(context.Background(), 5001); err == nil || err.Error() != "backend: listing local endpoints: no interfaces" {
			t.Fatalf("err %v", err)
		}
		h.set(func() { h.epsErr = nil })
		h.onceErr = func(context.Context, wire.MapRequest) error { return fmt.Errorf("boom") }
		if err := h.b.SetListenPort(context.Background(), 5002); err == nil || err.Error() != "backend: reporting endpoints [192.0.2.1:5000]: boom" {
			t.Fatalf("err %v", err)
		}
	})
}

// DW-16.3: a netmap whose home region is unchanged costs no endpoint
// listing (the home test runs first); a moved home lists them once.
func TestP5_DW_16_3_NetmapListsNoEndpoints(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		dm := derpMap(900)
		withPaths(h, &dm)
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		n := len(h.eventList())
		for range 3 {
			h.send(push{nm: &wire.MapResponse{Self: netmap().Self, DERPMap: derpMap(900)}})
		}
		if got := h.since(n); slices.Contains(got, "endpoints") {
			t.Fatalf("netmaps listed endpoints: %q", got)
		}
		h.send(push{nm: &wire.MapResponse{Self: netmap().Self, DERPMap: derpMap(901)}})
		if got := h.since(n); !slices.Equal(got[len(got)-2:], []string{"endpoints", "map-once [192.0.2.1:41641]"}) {
			t.Fatalf("moved home: %q", got)
		}
	})
}

// DW-16.3: SetListenPort racing the endpoint watcher's report (run with
// -race): the two map calls never overlap, and the server is left
// holding the current endpoints.
func TestP5_DW_16_3_SetListenPortRacesWatcher(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		changing(h)
		var inflight, most atomic.Int32
		h.onceErr = func(context.Context, wire.MapRequest) error {
			n := inflight.Add(1)
			for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
			}
			for range 10000 { // a window for an unserialised call to overlap (core tests may not import runtime)
				inflight.Load()
			}
			inflight.Add(-1)
			return nil
		}
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		for i := range 20 {
			port := uint16(5000 + i)
			cur := eps(fmt.Sprintf("192.0.2.1:%d", port))
			h.set(func() { h.eps = cur })
			h.signal()
			done := make(chan error, 1)
			go func() { done <- h.b.SetListenPort(context.Background(), port) }()
			h.advance(endpointDebounce) // the watcher reports while SetListenPort may
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if once := h.onceReqs(); !slices.Equal(once[len(once)-1].Endpoints, cur) {
				t.Fatalf("round %d: the server was last told %v, want %v", i, once[len(once)-1].Endpoints, cur)
			}
			if s := h.session(); !slices.Equal(s.eps, cur) {
				t.Fatalf("round %d: recorded %v", i, s.eps)
			}
		}
		if most.Load() != 1 {
			t.Fatalf("%d map calls overlapped", most.Load())
		}
		if got := len(h.onceReqs()); got < 20 || got > 40 {
			t.Fatalf("%d one-shot calls for 20 rounds", got)
		}
	})
}

// hangReports makes every one-shot map call hang until its ctx ends; it
// returns the call's cause when cause is set (as the control adapter
// does), else ctx.Err().
func hangReports(h *harness, cause bool) {
	h.onceErr = func(ctx context.Context, _ wire.MapRequest) error {
		<-ctx.Done()
		if cause {
			return context.Cause(ctx)
		}
		return ctx.Err()
	}
}

// Plan 5 row 119: while SetListenPort's map call hangs, a netmap that
// moves the home region (news to report) waits its turn behind it;
// stopping the loop (Down, Close, the next Up) still returns, because it
// ends the hung call, which fails with the stop named once and
// context.Canceled matchable.
func TestSetListenPortReportEndsWithLoop(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cause bool
		stop  func(h *harness) error
	}{
		{"Down", false, func(h *harness) error { return h.b.Down(context.Background()) }},
		{"Close", true, func(h *harness) error { h.b.Close(); return nil }},
		{"Up", false, func(h *harness) error { return h.b.Up(context.Background(), Prefs{}) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bubble(t, 1, func(t *testing.T, h *harness) {
				dm := derpMap(900)
				withPaths(h, &dm)
				if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil { // reports home 900
					t.Fatal(err)
				}
				hangReports(h, tc.cause)
				done := make(chan error, 1)
				go func() { done <- h.b.SetListenPort(context.Background(), 5000) }()
				synctest.Wait()
				// The netmap moves the home region to 901, so its report
				// then waits its turn.
				nm := netmap(peer(2))
				nm.DERPMap = derpMap(901)
				h.push <- push{nm: nm}
				synctest.Wait()
				if n := len(h.b.Status().Peers); n != 1 {
					t.Fatalf("%d peers", n)
				}
				select {
				case err := <-done:
					t.Fatalf("SetListenPort returned before the stop: %v", err)
				default:
				}
				h.set(func() { h.onceErr = nil })
				if err := tc.stop(h); err != nil {
					t.Fatal(err)
				}
				err := <-done
				if !errors.Is(err, context.Canceled) || strings.Count(err.Error(), "the control loop stopped") != 1 ||
					!strings.HasPrefix(err.Error(), "backend: ") {
					t.Fatalf("SetListenPort = %v", err)
				}
			})
		})
	}
}

// While SetListenPort's map call hangs, the stream keeps applying
// netmaps: one whose home region the server already holds has nothing to
// report, so it never waits behind the hung call for its turn (before, the
// first such netmap blocked the stream and the next was never applied).
func TestHungSetListenPortKeepsApplyingNetmaps(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		hangReports(h, false)
		done := make(chan error, 1)
		go func() { done <- h.b.SetListenPort(context.Background(), 5000) }()
		synctest.Wait()
		stopped := make(chan struct{})
		defer close(stopped)
		go func() {
			for _, nm := range []*wire.MapResponse{netmap(peer(2)), netmap(peer(2), peer(3))} {
				select {
				case h.push <- push{nm: nm}:
				case <-stopped:
					return
				}
			}
		}()
		// Both netmaps applied, the stream waits for the next (a stream
		// waiting its turn would leave the second push unsent).
		synctest.Wait()
		got := len(h.b.Status().Peers)
		once := h.onceReqs()
		h.set(func() { h.onceErr = nil })
		// Stopped before any check fails, so the hung call (and a stream
		// waiting behind it) ends and the bubble can finish.
		if err := h.b.Down(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("SetListenPort = %v", err)
		}
		if got != 2 {
			t.Fatalf("%d peers applied while SetListenPort's report hangs, want 2", got)
		}
		if len(once) != 1 { // only SetListenPort's own call
			t.Fatalf("one-shot calls %+v", once)
		}
	})
}

// gateReports makes one-shot map calls wait until release is closed (or
// their ctx ends).
func gateReports(h *harness) (release chan struct{}) {
	release = make(chan struct{})
	h.set(func() {
		h.onceErr = func(ctx context.Context, _ wire.MapRequest) error {
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	})
	return release
}

// inFlightHome starts Up with home region 900 reported, then moves Paths'
// home to 901 and starts SetListenPort, whose report (carrying 901) waits
// on the returned gate; done gets SetListenPort's result.
func inFlightHome(t *testing.T, h *harness) (p *fakePaths, release chan struct{}, done chan error) {
	dm := derpMap(900)
	p = withPaths(h, &dm)
	if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	p.home = 901
	p.mu.Unlock()
	release = gateReports(h)
	done = make(chan error, 1)
	go func() { done <- h.b.SetListenPort(context.Background(), 5000) }()
	synctest.Wait()
	if once := h.onceReqs(); len(once) != 2 || once[0].HomeDERP != 900 || once[1].HomeDERP != 901 {
		t.Fatalf("one-shot calls %+v", once)
	}
	return p, release, done
}

// A netmap that moves the home region back to the one the server holds
// while a report carrying another is in flight is news: that report will
// replace the server's region, so the netmap's report waits its turn and
// then sends the current region (skipping it left the server on 901).
func TestHomeMovedBackDuringReportIsSent(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		p, release, done := inFlightHome(t, h)
		nm := netmap()
		nm.DERPMap = derpMap(900, 902) // drops 901: Paths' home is 900 again
		h.push <- push{nm: nm}
		synctest.Wait()
		if home := p.HomeDERP(); home != 900 || len(h.onceReqs()) != 2 {
			t.Fatalf("home %d, one-shot calls %+v", home, h.onceReqs())
		}
		close(release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		once := h.onceReqs()
		if len(once) != 3 || once[2].HomeDERP != 900 {
			t.Fatalf("one-shot calls %+v", once)
		}
		if s := h.session(); get(h, func() int { s.heldMu.Lock(); defer s.heldMu.Unlock(); return s.home }) != 900 {
			t.Fatal("the held home region is not 900")
		}
	})
}

// A netmap whose home region a report in flight already carries waits its
// turn and then sends nothing: that report put it on the server.
func TestHomeSentByReportInFlightNotRepeated(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		p, release, done := inFlightHome(t, h)
		nm := netmap()
		nm.DERPMap = derpMap(900, 901) // keeps Paths' home on 901
		h.push <- push{nm: nm}
		synctest.Wait()
		close(release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if once := h.onceReqs(); p.HomeDERP() != 901 || len(once) != 2 {
			t.Fatalf("home %d, one-shot calls %+v", p.HomeDERP(), once)
		}
	})
}

// flipPaths is a fakePaths whose next HomeDERP, once flip is set, runs
// flip after reading (so flip acts between a report's read of the home
// region and whatever it does next).
type flipPaths struct {
	*fakePaths
	mu   sync.Mutex
	flip func()
}

func (f *flipPaths) set(flip func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.flip = flip
}

func (f *flipPaths) HomeDERP() int {
	home := f.fakePaths.HomeDERP()
	f.mu.Lock()
	flip := f.flip
	f.flip = nil
	f.mu.Unlock()
	if flip != nil {
		flip()
	}
	return home
}

// A netmap that moves the home region back to the held one just after a
// report read the other region is still sent: the read and the in-flight
// mark are one step, so the netmap's fast path either sees the mark and
// waits, or runs before the read. (With the read apart from the mark, a
// fast path in between skipped, and the report then put 901 on the
// server while the node was on 900.)
func TestHomeMovedWhileReportReadsItIsSent(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		dm := derpMap(900)
		fp := &flipPaths{fakePaths: withPaths(h, &dm)}
		h.b.d.Paths = fp
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil { // reports home 900
			t.Fatal(err)
		}
		setHome := func(home int) {
			fp.fakePaths.mu.Lock()
			defer fp.fakePaths.mu.Unlock()
			fp.fakePaths.home = home
		}
		setHome(901)
		s := h.session()
		fp.set(func() { // SetListenPort's report has read 901
			setHome(900) // a netmap moves the home back, and reports
			netmapReport := func() {
				if err := h.b.report(t.Context(), s, s.client, reportHome); err != nil {
					t.Error(err)
				}
			}
			// The read runs under heldMu when it is one step with the
			// mark; the netmap's report then waits on another goroutine.
			if s.heldMu.TryLock() {
				s.heldMu.Unlock()
				netmapReport()
			} else {
				go netmapReport()
			}
		})
		if err := h.b.SetListenPort(context.Background(), 5000); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		once := h.onceReqs()
		if len(once) != 3 || once[1].HomeDERP != 901 || once[2].HomeDERP != 900 {
			t.Fatalf("one-shot calls %+v", once)
		}
		if held := get(h, func() int { s.heldMu.Lock(); defer s.heldMu.Unlock(); return s.home }); held != 900 {
			t.Fatalf("held home %d", held)
		}
	})
}

// A SetListenPort report that hangs while the loop keeps running gives up
// after StreamTimeout, as the loop's own reports do.
func TestSetListenPortReportTimesOut(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		hangReports(h, true)
		done := make(chan error, 1)
		go func() { done <- h.b.SetListenPort(context.Background(), 5000) }()
		synctest.Wait() // its timer is armed
		h.advance(StreamTimeout - time.Second)
		select {
		case err := <-done:
			t.Fatalf("SetListenPort returned early: %v", err)
		default:
		}
		h.advance(time.Second)
		err := <-done
		if !errors.Is(err, context.DeadlineExceeded) || err.Error() != "backend: reporting endpoints [192.0.2.1:41641]: gave up after 1m58s: context deadline exceeded" {
			t.Fatalf("SetListenPort = %v", err)
		}
		h.set(func() { h.onceErr = nil })
	})
}
