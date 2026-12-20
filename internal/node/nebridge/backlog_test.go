package nebridge

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/kernel/netaddr"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// holdUp holds every start goroutine between Backend.Up's return and up
// recording its outcome: entered receives once Up returned; the hold
// ends at release (or the test's end, before its tunnels stop).
func holdUp(t *testing.T) (entered <-chan struct{}, release func()) {
	in, out := make(chan struct{}, 1), make(chan struct{})
	var once sync.Once
	release = func() { once.Do(func() { close(out) }) }
	saved := upReturned
	upReturned = func() {
		in <- struct{}{}
		<-out
	}
	t.Cleanup(func() { upReturned = saved })
	return in, release
}

// Task 79 (plan 3 row 51): a refused auth key shows the need-auth state
// and its start error together even while Up has returned and up has
// not recorded the start error yet (the window held open): before, that
// status read NeedsAuthKey with no start error.
func TestBL_79_NeedsAuthKeyWithStartError(t *testing.T) {
	f := newFakeServer(t)
	f.set(func(f *fakeServer) { f.refuse = true })
	b, _, _ := testBridge(t, Options{})
	entered, release := holdUp(t)
	h := startT(t, b, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)
	t.Cleanup(release) // runs before startT's Stop, which waits for up
	<-entered
	held := statusOf(t, b, h)
	release()
	done := waitStatus(t, b, h, "start_error recorded", func(st status) bool { return st.Bridge.StartError != nil })
	for _, st := range []status{held, done} {
		if st.BackendState != localapi.StateNeedsAuthKey || st.Bridge.StartError == nil ||
			st.Bridge.StartError.Kind != StartNeedsAuthKey || st.Bridge.StartError.Message != st.Warning || st.Warning == "" {
			t.Fatalf("status %+v, start_error %+v", st.Status, st.Bridge.StartError)
		}
	}
	if held.Bridge.StartError.Message != done.Bridge.StartError.Message {
		t.Fatalf("the shown start error %q differs from the recorded one %q", held.Bridge.StartError.Message, done.Bridge.StartError.Message)
	}
}

// Task 79, the other order: a force-reauth with no auth key is refused
// before the control loop (the core never shows NeedsAuthKey); the
// status still pairs the start error with the need-auth state.
func TestBL_79_EarlyRefusalShowsNeedsAuthKey(t *testing.T) {
	newFakeServer(t)
	b, _, _ := testBridge(t, Options{})
	h := startT(t, b, fakeURL, t.TempDir(), `,"force_reauth":true`)
	st := waitStatus(t, b, h, "start_error", func(st status) bool { return st.Bridge.StartError != nil })
	if st.BackendState != localapi.StateNeedsAuthKey || st.Bridge.StartError.Kind != StartNeedsAuthKey || st.Warning != st.Bridge.StartError.Message {
		t.Fatalf("status %+v, start_error %+v", st.Status, st.Bridge.StartError)
	}
}

// pairAuth's cases, one status snapshot each.
func TestBL_79_PairAuth(t *testing.T) {
	need := &StartError{Kind: StartNeedsAuthKey, Message: "a valid auth key is required to register"}
	other := &StartError{Kind: StartFailed, Message: "boom"}
	for _, c := range []struct {
		name          string
		state, warn   string
		se            *StartError
		wantState     string
		wantWarn      string
		wantKind, msg string
	}{
		{"core first, not recorded yet", localapi.StateNeedsAuthKey, "w", nil, localapi.StateNeedsAuthKey, "w", StartNeedsAuthKey, "w"},
		{"control loop after Up returned", localapi.StateNeedsAuthKey, "w", other, localapi.StateNeedsAuthKey, "w", StartNeedsAuthKey, "w"},
		{"both recorded", localapi.StateNeedsAuthKey, need.Message, need, localapi.StateNeedsAuthKey, need.Message, StartNeedsAuthKey, need.Message},
		{"refused before the loop", localapi.StateStopped, "", need, localapi.StateNeedsAuthKey, need.Message, StartNeedsAuthKey, need.Message},
		{"starting with the refusal", localapi.StateStarting, "", need, localapi.StateNeedsAuthKey, need.Message, StartNeedsAuthKey, need.Message},
		{"running hides it later anyway", localapi.StateRunning, "", need, localapi.StateRunning, "", StartNeedsAuthKey, need.Message},
		{"another start error", localapi.StateStopped, "", other, localapi.StateStopped, "", StartFailed, "boom"},
		{"nothing", localapi.StateStarting, "x", nil, localapi.StateStarting, "x", "", ""},
	} {
		st := localapi.Status{BackendState: c.state, Warning: c.warn}
		se := pairAuth(&st, c.se)
		kind, msg := "", ""
		if se != nil {
			kind, msg = se.Kind, se.Message
		}
		if st.BackendState != c.wantState || st.Warning != c.wantWarn || kind != c.wantKind || msg != c.msg {
			t.Errorf("%s: state %q warning %q start error %q %q", c.name, st.BackendState, st.Warning, kind, msg)
		}
	}
}

// exitView's cases (plan 4 row 99).
func TestBL_95a_ExitView(t *testing.T) {
	ws := []string{"routes", "note"}
	for _, c := range []struct {
		name     string
		err      string
		blocked  bool
		note     string
		ws       []string
		wantErr  string
		wantWarn []string
	}{
		{"none", "", false, "", ws, "", ws},
		{"stored stays in use", "e", false, "", ws, "e", ws},
		{"blocked: one line", "e", true, "note", ws, "e", []string{"routes"}},
		{"recovered", "e", true, "note", []string{"routes"}, "", []string{"routes"}},
		{"lost for another reason", "e", true, "note", []string{"other note"}, "", []string{"other note"}},
		{"recovered before recorded", "e", true, "", ws, "", ws},
	} {
		got, gotWS := exitView(c.err, c.blocked, c.note, c.ws)
		if got != c.wantErr || !slices.Equal(gotWS, c.wantWarn) {
			t.Errorf("%s: %q %q", c.name, got, gotWS)
		}
	}
	if !slices.Equal(ws, []string{"routes", "note"}) {
		t.Fatalf("exitView changed its input: %q", ws)
	}
}

// desktopExitHint is how the core's exit warnings end; the app shows its
// own action in its place (ios NodeStatus.swift exitHintMark).
const desktopExitHint = `(lochness up --exit-node "" stops using an exit node)`

// Task 95a: a refused exit node (MagicDNS off, failing closed) shows one
// line, exit_node_error, in place of the core's exit warning; once the
// server turns MagicDNS on mid-session the core uses the exit node and
// the error is gone (before, it stayed until the next Connect); lost
// again for another reason, the core's own warning (ending in the hint
// the app replaces) stands alone.
func TestBL_95a_ExitNodeErrorClearsOnRecovery(t *testing.T) {
	f := newFakeServer(t)
	exit := peer9(9, "exit", netaddr.DefaultRouteV4, netaddr.DefaultRouteV6)
	f.set(func(f *fakeServer) { f.peers = []wire.Node{exit} })
	b, host, _ := testBridge(t, Options{})
	h := startT(t, b, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`","exit_node":"exit"`)
	st := waitStatus(t, b, h, "the exit node refused", func(st status) bool { return st.Bridge.ExitNodeError != "" })
	if len(st.Warnings) != 0 {
		t.Fatalf("a refused pick shows the core's warning too: %q with %q", st.Warnings, st.Bridge.ExitNodeError)
	}

	f.set(func(f *fakeServer) { f.dns = dns9(svc9) })
	f.pushNetmap()
	waitApplied(t, host, "the exit node in use", func(s settings9) bool { return s.exit() && slices.Equal(s.DNS.Servers, []netip.Addr{svc9}) })
	st = waitStatus(t, b, h, "the refusal gone", func(st status) bool { return st.Bridge.ExitNodeError == "" })
	if len(st.Warnings) != 0 || !running(st) {
		t.Fatalf("recovered: %+v", st.Status)
	}

	f.set(func(f *fakeServer) { f.peers = nil })
	f.pushNetmap()
	st = waitStatus(t, b, h, "the core's lost-exit warning", func(st status) bool { return len(st.Warnings) == 1 })
	if st.Bridge.ExitNodeError != "" || !strings.HasSuffix(st.Warnings[0], desktopExitHint) || !strings.Contains(st.Warnings[0], "not in the netmap") {
		t.Fatalf("lost again: %q, exit_node_error %q", st.Warnings, st.Bridge.ExitNodeError)
	}
}

// Task 95: a restart with the refused choice still saved (nothing new
// checked, so no exit_node_error) shows only the core's exit warning,
// MagicDNS variant, ending in the hint the app replaces.
func TestBL_95_RestartShowsCoreExitWarning(t *testing.T) {
	f := newFakeServer(t)
	f.set(func(f *fakeServer) {
		f.peers = []wire.Node{peer9(9, "exit", netaddr.DefaultRouteV4, netaddr.DefaultRouteV6)}
	})
	dir := t.TempDir()
	b, _, _ := testBridge(t, Options{})
	h := startT(t, b, fakeURL, dir, `,"auth_key":"`+testAuthKey+`","exit_node":"exit"`)
	waitStatus(t, b, h, "the exit node refused", func(st status) bool { return st.Bridge.ExitNodeError != "" })
	check(t, b.Stop(h))
	h = startT(t, b, fakeURL, dir, `,"exit_node":"exit"`)
	st := waitStatus(t, b, h, "the core's exit warning", func(st status) bool { return running(st) && len(st.Warnings) == 1 })
	if st.Bridge.ExitNodeError != "" || !strings.HasPrefix(st.Warnings[0], "MagicDNS is off") || !strings.HasSuffix(st.Warnings[0], desktopExitHint) {
		t.Fatalf("restart: %q, exit_node_error %q", st.Warnings, st.Bridge.ExitNodeError)
	}
}
