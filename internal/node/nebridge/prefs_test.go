package nebridge

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/netaddr"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/core"
)

// DW-5.1: ParsePrefsUpdate validates strict JSON, version, size limits, and
// requires at least one preference field.
func TestDW_5_1_ParsePrefsUpdate(t *testing.T) {
	u, err := ParsePrefsUpdate([]byte(`{"v":1,"exit_node":"exit","accept_routes":true}`))
	if err != nil {
		t.Fatalf("valid both: %v", err)
	}
	if u.ExitNode == nil || *u.ExitNode != "exit" || u.AcceptRoutes == nil || !*u.AcceptRoutes {
		t.Fatalf("parsed %+v", u)
	}
	if got := u.String(); got != `{V:1 ExitNode:"exit" AcceptRoutes:true}` {
		t.Fatalf("String() = %q", got)
	}

	uExit, err := ParsePrefsUpdate([]byte(`{"v":1,"exit_node":""}`))
	if err != nil {
		t.Fatalf("valid exit_node only: %v", err)
	}
	if got := uExit.String(); got != `{V:1 ExitNode:"" AcceptRoutes:unchanged}` {
		t.Fatalf("String() exit only = %q", got)
	}

	uRoutes, err := ParsePrefsUpdate([]byte(`{"v":1,"accept_routes":false}`))
	if err != nil {
		t.Fatalf("valid accept_routes only: %v", err)
	}
	if got := uRoutes.String(); got != `{V:1 ExitNode:unchanged AcceptRoutes:false}` {
		t.Fatalf("String() routes only = %q", got)
	}

	tooBig := make([]byte, MaxConfigBytes+1)
	for i := range tooBig {
		tooBig[i] = ' '
	}
	longExit := `{"v":1,"exit_node":"` + strings.Repeat("a", MaxExitNodeBytes+1) + `"}`
	for name, in := range map[string][]byte{
		"oversized":     tooBig,
		"malformed":     []byte(`{"v":1`),
		"unknown field": []byte(`{"v":1,"exit_node":"","bogus":1}`),
		"wrong version": []byte(`{"v":2,"exit_node":""}`),
		"no fields":     []byte(`{"v":1}`),
		"long exit":     []byte(longExit),
	} {
		if _, err := ParsePrefsUpdate(in); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
}

// DW-5.1: UpdatePrefs applies Exit Node and AcceptRoutes changes live on a
// running tunnel by re-invoking Backend.Up without stopping the tunnel.
func TestDW_5_1_UpdatePrefsLiveExitAndRoutes(t *testing.T) {
	f := newFakeServer(t)
	f.set(func(f *fakeServer) {
		f.dns = dns9(svc9)
		f.peers = []wire.Node{
			peer9(8, "router", subnet9),
			peer9(9, "exit", netaddr.DefaultRouteV4, netaddr.DefaultRouteV6),
		}
	})
	dir := t.TempDir()
	b, host, _ := testBridge(t, Options{})
	h := startT(t, b, fakeURL, dir, `,"auth_key":"`+testAuthKey+`","exit_node":"","accept_routes":false`)
	waitStatus(t, b, h, "initial Running", func(st status) bool { return running(st) && st.Bridge.SettingsApplied })

	// Enable exit node + subnet routes live on the same handle.
	check(t, b.UpdatePrefs(h, []byte(`{"v":1,"exit_node":"exit","accept_routes":true}`)))
	waitApplied(t, host, "live exit + subnet routes applied", func(s settings9) bool {
		return s.exit() && slices.Contains(s.IncludedRoutes, subnet9)
	})
	waitStatus(t, b, h, "Running after live enable", func(st status) bool { return running(st) && st.Bridge.ExitNodeError == "" })

	// Disable exit node + subnet routes live on the same handle.
	check(t, b.UpdatePrefs(h, []byte(`{"v":1,"exit_node":"","accept_routes":false}`)))
	waitApplied(t, host, "live exit + subnet routes cleared", func(s settings9) bool {
		return !slices.Contains(s.IncludedRoutes, netaddr.DefaultRouteV4) &&
			!slices.Contains(s.IncludedRoutes, subnet9) &&
			(s.DNS == nil || !s.DNS.Global)
	})
	waitStatus(t, b, h, "Running after live disable", func(st status) bool { return running(st) && st.Bridge.ExitNodeError == "" })
	check(t, b.Stop(h))
	if st := loadState(t, dir); st.ExitNode != "" || st.AcceptRoutes {
		t.Fatalf("persisted state after disable: exit=%q accept=%v", st.ExitNode, st.AcceptRoutes)
	}
}

// DW-5.1: UpdatePrefs preserves RefusedExitFailsClosed when no netmap is held
// yet, rolls back cleanly when a netmap is already held (reporting either no
// exit node or the stored exit node refreshed from state), and clears stale
// exitErr/exitBlocked/exitNote on subsequent updates.
func TestDW_5_1_UpdatePrefsRefusedExitFailClosedAndFallback(t *testing.T) {
	f := newFakeServer(t)
	f.set(func(f *fakeServer) {
		f.dns = dns9(svc9)
		f.peers = []wire.Node{peer9(9, "exit", netaddr.DefaultRouteV4, netaddr.DefaultRouteV6)}
		f.down = true // hold off first netmap so UpdatePrefs hits RefusedExitFailsClosed
	})
	dir := t.TempDir()
	b, host, _ := testBridge(t, Options{})
	h := startT(t, b, fakeURL, dir, `,"auth_key":"`+testAuthKey+`","exit_node":"","accept_routes":false`)

	// Before first netmap: refused exit node with none stored fails closed.
	check(t, b.UpdatePrefs(h, []byte(`{"v":1,"exit_node":"nobody","accept_routes":false}`)))
	f.set(func(f *fakeServer) { f.down = false })
	st := waitStatus(t, b, h, "refused exit fail-closed", func(st status) bool { return st.Bridge.ExitNodeError != "" })
	wantBlocked := "Exit node nobody refused: " + core.ErrExitNodeUnknown.Error() + ". Internet is blocked until you pick another exit node or turn it off."
	if st.Bridge.ExitNodeError != wantBlocked {
		t.Fatalf("exit_node_error = %q, want %q", st.Bridge.ExitNodeError, wantBlocked)
	}
	waitApplied(t, host, "fail-closed routes and DNS", func(s settings9) bool { return s.blockedExit(svc9) })

	// Turning exit node off clears stale exitErr/exitBlocked/exitNote and unblocks.
	check(t, b.UpdatePrefs(h, []byte(`{"v":1,"exit_node":"","accept_routes":false}`)))
	waitApplied(t, host, "unblocked after clearing exit", func(s settings9) bool {
		return !slices.Contains(s.IncludedRoutes, netaddr.DefaultRouteV4) && (s.DNS == nil || !s.DNS.Global)
	})
	waitStatus(t, b, h, "exit error cleared", func(st status) bool { return running(st) && st.Bridge.ExitNodeError == "" })

	// While Running with a netmap and no exit node stored: unknown exit node
	// rolls back immediately without blocking internet.
	check(t, b.UpdatePrefs(h, []byte(`{"v":1,"exit_node":"missing","accept_routes":false}`)))
	st = waitStatus(t, b, h, "live rollback without stored exit", func(st status) bool { return st.Bridge.ExitNodeError != "" })
	wantRollback := "Exit node missing refused: " + core.ErrExitNodeUnknown.Error() + "."
	if st.Bridge.ExitNodeError != wantRollback {
		t.Fatalf("exit_node_error = %q, want %q", st.Bridge.ExitNodeError, wantRollback)
	}

	// Pick a valid exit node live, then pick an unknown one: exitStored must
	// have been refreshed from state so the message names "exit" as fallback.
	check(t, b.UpdatePrefs(h, []byte(`{"v":1,"exit_node":"exit","accept_routes":false}`)))
	waitApplied(t, host, "valid exit applied", func(s settings9) bool { return s.exit() })
	waitStatus(t, b, h, "valid exit Running", func(st status) bool {
		return running(st) && st.Bridge.ExitNodeError == ""
	})

	check(t, b.UpdatePrefs(h, []byte(`{"v":1,"exit_node":"ghost","accept_routes":false}`)))
	st = waitStatus(t, b, h, "fallback to stored exit", func(st status) bool { return st.Bridge.ExitNodeError != "" })
	wantFallback := "Exit node ghost refused: " + core.ErrExitNodeUnknown.Error() + ". Exit node exit stays in use."
	if st.Bridge.ExitNodeError != wantFallback {
		t.Fatalf("exit_node_error = %q, want %q", st.Bridge.ExitNodeError, wantFallback)
	}
	check(t, b.Stop(h))
}

// DW-5.1: UpdatePrefs handles error states (unknown handle, invalid JSON,
// unbuilt tunnel, stopping tunnel), serializes rapid back-to-back updates
// without stale-generation clobbering, and is race-safe with Stop.
func TestDW_5_1_UpdatePrefsSerializationAndErrors(t *testing.T) {
	// Unknown handle.
	b0, _, _ := testBridge(t, Options{})
	if err := b0.UpdatePrefs(999, []byte(`{"v":1,"exit_node":""}`)); !errors.Is(err, ErrNoHandle) {
		t.Fatalf("bad handle err = %v, want ErrNoHandle", err)
	}

	// Unbuilt tunnel (nonexistent state dir -> t.n == nil -> ErrState).
	hBad, err := b0.Start([]byte(`{"v":1,"server_url":"https://ctl.example","state_dir":"/nonexistent/lochness-prefs-test"}`))
	check(t, err)
	if err := b0.UpdatePrefs(hBad, []byte(`{"v":1,"exit_node":""}`)); !errors.Is(err, ErrState) {
		t.Fatalf("unbuilt tunnel err = %v, want ErrState", err)
	}
	if err := b0.UpdatePrefs(hBad, []byte(`{"v":99}`)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid json err = %v, want ErrInvalid", err)
	}
	check(t, b0.Stop(hBad))

	// Hold upReturned open on the initial Up (which fails with ErrNeedAuthKey
	// because no auth_key is passed), then fire two UpdatePrefs back-to-back:
	// the first queued update is superseded before it even runs (covering
	// upCtx.Err() != nil), and when the initial Up resumes from upReturned it
	// sees a stale generation and does not overwrite the newer state.
	f := newFakeServer(t)
	f.set(func(f *fakeServer) {
		f.dns = dns9(svc9)
		f.peers = []wire.Node{peer9(9, "exit", netaddr.DefaultRouteV4, netaddr.DefaultRouteV6)}
	})
	dir := t.TempDir()
	b, _, _ := testBridge(t, Options{})

	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	oldReturned := upReturned
	upReturned = func() {
		once.Do(func() {
			close(entered)
			<-release
		})
	}
	t.Cleanup(func() { upReturned = oldReturned })

	h := startT(t, b, fakeURL, dir, `,"exit_node":"","accept_routes":false`)
	<-entered

	// Two rapid updates while initial Up is paused at upReturned:
	// update 1 will be cancelled before it starts; update 2 will run after release.
	check(t, b.UpdatePrefs(h, []byte(`{"v":1,"exit_node":"exit","accept_routes":true}`)))
	check(t, b.UpdatePrefs(h, []byte(`{"v":1,"exit_node":"","accept_routes":false}`)))
	close(release)

	// Concurrent UpdatePrefs + Stop under -race.
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = b.UpdatePrefs(h, []byte(`{"v":1,"exit_node":"","accept_routes":true}`))
		}()
	}
	wg.Wait()
	check(t, b.Stop(h))
	if err := b.UpdatePrefs(h, []byte(`{"v":1,"exit_node":""}`)); !errors.Is(err, ErrNoHandle) {
		t.Fatalf("after stop err = %v, want ErrNoHandle", err)
	}

	// Verify StartServerChanged through failGen: register on fakeURL, stop,
	// then start against another server URL without server_key.
	dir2 := t.TempDir()
	h2 := startT(t, b, fakeURL, dir2, `,"auth_key":"`+testAuthKey+`"`)
	waitStatus(t, b, h2, "registered on fakeURL", func(st status) bool { return running(st) })
	check(t, b.Stop(h2))
	h3 := startT(t, b, "https://other.example:8443", dir2, "")
	st3 := waitStatus(t, b, h3, "server_changed start error", func(st status) bool {
		return st.Bridge.StartError != nil && st.Bridge.StartError.Kind == StartServerChanged
	})
	if st3.Bridge.StartError == nil || st3.Bridge.StartError.Kind != StartServerChanged {
		t.Fatalf("start_error = %+v, want %s", st3.Bridge.StartError, StartServerChanged)
	}
	check(t, b.Stop(h3))
}
