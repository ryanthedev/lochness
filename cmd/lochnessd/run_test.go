//go:build !ios

package main

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	kclock "github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr"
	"github.com/ryanthedev/lochness/internal/node/adapters/osrouter"
	"github.com/ryanthedev/lochness/internal/node/adapters/packetfilter"
	"github.com/ryanthedev/lochness/internal/node/adapters/wgdevice"
)

func runCapture(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

// DW-1.7: --help (and -h) prints usage on stdout and exits 0.
func TestDW_1_7_Help(t *testing.T) {
	for _, arg := range []string{"--help", "-h"} {
		code, out, errOut := runCapture(arg)
		if code != 0 || !strings.HasPrefix(out, "usage: lochnessd") || errOut != "" {
			t.Fatalf("run(%s) = %d, stdout %q, stderr %q", arg, code, out, errOut)
		}
	}
}

func TestUsageErrors(t *testing.T) {
	cases := map[string]struct {
		args []string
		want string
	}{
		"unknown flag":     {[]string{"--bogus"}, "flag provided but not defined: -bogus"},
		"unknown argument": {[]string{"extra"}, "unknown argument \"extra\""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			code, out, errOut := runCapture(tc.args...)
			if code != 2 || out != "" || !strings.Contains(errOut, tc.want) {
				t.Fatalf("run(%v) = %d, stdout %q, stderr %q", tc.args, code, out, errOut)
			}
		})
	}
}

// lockedBuffer is a bytes.Buffer safe for the daemon's goroutines.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestDefaults(t *testing.T) {
	if dir, tun := defaults("darwin"); dir != "/Library/lochness" || tun != "utun" {
		t.Fatalf("darwin defaults %q %q", dir, tun)
	}
	if dir, tun := defaults("linux"); dir != "/var/lib/lochness" || tun != "lochness0" {
		t.Fatalf("linux defaults %q %q", dir, tun)
	}
}

func TestPrintNodeKey(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	code, out1, errOut := runCapture("--state", state, "--print-node-key")
	if code != 0 || !strings.HasPrefix(out1, "nodekey:") || errOut != "" {
		t.Fatalf("run = %d, stdout %q, stderr %q", code, out1, errOut)
	}
	if _, out2, _ := runCapture("--state", state, "--print-node-key"); out2 != out1 {
		t.Fatalf("key changed between runs: %q then %q", out1, out2)
	}
}

// A node key that cannot be printed fails the run, and says why.
func TestPrintNodeKeyWriteFails(t *testing.T) {
	var errOut bytes.Buffer
	code := run([]string{"--state", filepath.Join(t.TempDir(), "state"), "--print-node-key"}, errWriter{}, &errOut)
	if code != 1 || !strings.Contains(errOut.String(), "printing the node key: stderr gone") {
		t.Fatalf("run = %d, stderr %q", code, errOut.String())
	}
}

func TestStartupErrors(t *testing.T) {
	open := t.TempDir()
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	fixture := filepath.Join("testdata", "static-one-peer.json")
	cases := map[string]struct {
		args []string
		want string
	}{
		"state dir writable by others": {[]string{"--state", open, "--print-node-key"}, "chmod 700"},
		"empty TUN name":               {[]string{"--tun=", "--static-peers", fixture}, "no TUN name"},
		"missing peer file":            {[]string{"--tun=userspace", "--static-peers", "testdata/missing.json"}, "staticpeers"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			args := tc.args
			if name != "state dir writable by others" {
				args = append([]string{"--state", filepath.Join(t.TempDir(), "s")}, args...)
			}
			code, out, errOut := runCapture(args...)
			if code != 1 || out != "" || !strings.Contains(errOut, tc.want) {
				t.Fatalf("run(%v) = %d, stdout %q, stderr %q", args, code, out, errOut)
			}
		})
	}
}

// A connection manager that cannot be created stops the daemon.
func TestConnmgrError(t *testing.T) {
	old := newConnmgr
	t.Cleanup(func() { newConnmgr = old })
	newConnmgr = func(connmgr.Options) (*connmgr.Conn, error) { return nil, errors.New("no connmgr") }
	code, _, errOut := runCapture("--state", filepath.Join(t.TempDir(), "s"), "--tun=userspace",
		"--static-peers", filepath.Join("testdata", "static-one-peer.json"))
	if code != 1 || !strings.Contains(errOut, "no connmgr") {
		t.Fatalf("run = %d, stderr %q", code, errOut)
	}
}

// The real wiring on the rootless netstack: up, then stopped by a signal.
func TestServeUserspaceUntilSignal(t *testing.T) {
	errOut := serveUntilSignal(t, "static-one-peer.json")
	if !strings.Contains(errOut, "data plane: 1 address(es), 1 peer(s)") {
		t.Fatalf("stderr %q lacks the reconciler log", errOut)
	}
	if strings.Contains(errOut, "no endpoints") {
		t.Fatalf("stderr %q warns about a peer with endpoints", errOut)
	}
}

// DW-8.6 at the wiring: a static peer without endpoints is warned about on
// the daemon's log, and the daemon still comes up with it.
func TestP3_DW_8_6_ServeWarnsEndpointlessPeer(t *testing.T) {
	errOut := serveUntilSignal(t, "static-no-endpoints.json")
	want := "staticpeers: static-no-endpoints.json: peer nodekey:5b1e4a3f7c2d9e8b6a5f4c3d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f: no endpoints; it can never be reached (static peers have no disco key)"
	if strings.Count(errOut, want) != 1 || !strings.Contains(errOut, "data plane: 1 address(es), 1 peer(s)") {
		t.Fatalf("stderr %q, want the warning once and the peer applied", errOut)
	}
}

// serveUntilSignal runs the daemon on netstack with the static peer file
// testdata/name until it is up, stops it with SIGINT and returns its
// stderr.
func serveUntilSignal(t *testing.T, name string) string {
	t.Helper()
	var out, errOut lockedBuffer
	done := make(chan int, 1)
	args := []string{"--state", filepath.Join(t.TempDir(), "s"), "--tun=userspace",
		"--static-peers", filepath.Join("testdata", name)}
	go func() { done <- run(args, &out, &errOut) }()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(out.String(), "lochnessd: up: nodekey:") {
		select {
		case code := <-done:
			t.Fatalf("run exited %d before up; stderr %q", code, errOut.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("not up after 10 s; stdout %q stderr %q", out.String(), errOut.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if strings.Contains(out.String(), "UDP port 0\n") {
		t.Fatalf("up without a bound port: %q", out.String())
	}
	p, _ := os.FindProcess(os.Getpid())
	if err := p.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("run = %d after SIGINT, stderr %q", code, errOut.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run did not stop on SIGINT")
	}
	return errOut.String()
}

// DW-3.5: as non-root on macOS, a static file with an address makes the
// first Apply create the utun device, which fails with the privilege
// error. A temporary --state is passed because the default state dir is
// root's; without it the keystore would fail first.
func TestDW_3_5_NonRootUTUNPrivilegeError(t *testing.T) {
	if runtime.GOOS != "darwin" || os.Geteuid() == 0 {
		t.Skip("needs non-root macOS")
	}
	code, out, errOut := runCapture("--state", filepath.Join(t.TempDir(), "s"), "--tun=utun",
		"--static-peers=testdata/static-one-peer.json")
	if code == 0 || out != "" || !strings.Contains(errOut, "sudo") || !strings.Contains(errOut, "CAP_NET_ADMIN") {
		t.Fatalf("run = %d, stdout %q, stderr %q, want a non-zero exit naming sudo and CAP_NET_ADMIN", code, out, errOut)
	}
	t.Logf("stderr: %s", errOut)
}

func TestUserspaceNamesMatch(t *testing.T) {
	if wgdevice.Userspace != osrouter.Userspace {
		t.Fatalf("wgdevice.Userspace %q != osrouter.Userspace %q", wgdevice.Userspace, osrouter.Userspace)
	}
}

// A state dir the user may not create (the root-owned default, for a
// non-root user) names the two ways out: sudo or --state.
func TestStateDirPermissionHint(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root is never refused a directory")
	}
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(parent, 0o700) })
	code, out, errOut := runCapture("--state", filepath.Join(parent, "s"), "--print-node-key")
	if code != 1 || out != "" || !strings.Contains(errOut, "permission denied") ||
		!strings.Contains(errOut, "sudo") || !strings.Contains(errOut, "--state DIR") {
		t.Fatalf("run = %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// DW-12.1 at the wiring: the daemon hands its logger to the local API, so
// a failed up reaches stderr with the local API prefix, and never the
// request's auth key.
func TestP5_DW_12_1_DaemonLogsLocalAPI(t *testing.T) {
	dir := shortDir(t)
	sock := filepath.Join(dir, "d.sock")
	stderr := startDaemon(t, filepath.Join(dir, "state"), sock, noGroup)
	const secret = "tskey-auth-k1-SECRETSECRET"
	resp, err := localAPI(sock).Post("http://lochnessd/up", "application/json",
		strings.NewReader(`{"server_url":"`+deadURL(t)+`","auth_key":"`+secret+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if w := "lochnessd: local API: up failed: "; !strings.Contains(stderr.String(), w) {
		t.Fatalf("stderr %q lacks %q", stderr.String(), w)
	}
	if strings.Contains(stderr.String(), secret) {
		t.Fatalf("stderr holds the auth key: %q", stderr.String())
	}
}

// armClock is a fake clock that hands each AfterFunc callback to armed,
// so a test can see the stats line armed and run a tick itself.
type armClock struct {
	*kclock.Fake
	armed chan func()
}

func (c armClock) AfterFunc(d time.Duration, f func()) kclock.Timer {
	if d == statsEvery {
		c.armed <- f
	}
	return c.Fake.AfterFunc(d, f)
}

// fakeStatsClock makes statsClock a fake for the test.
func fakeStatsClock(t *testing.T) armClock {
	t.Helper()
	old := statsClock
	t.Cleanup(func() { statsClock = old })
	c := armClock{kclock.NewFake(time.Unix(0, 0)), make(chan func(), 8)}
	statsClock = c
	return c
}

// DW-15.2: every 60 s lochnessd logs only the connmgr counters that
// changed since the tick before; a fallen counter prints as Name=N, an
// idle tick logs nothing, and nothing is logged after stop.
func TestP5_DW_15_2_StatsLine(t *testing.T) {
	clk := fakeStatsClock(t)
	var (
		mu sync.Mutex
		st connmgr.Stats
	)
	set := func(f func(*connmgr.Stats)) {
		mu.Lock()
		defer mu.Unlock()
		f(&st)
	}
	var logs logtest.Recorder
	stop := logStats(func() connmgr.Stats { mu.Lock(); defer mu.Unlock(); return st }, logs.Logf)
	ticks := []struct {
		name   string
		change func(*connmgr.Stats)
		want   string // "" = no line
	}{
		{"idle from the start", func(*connmgr.Stats) {}, ""},
		{"first values", func(s *connmgr.Stats) { s.DiscoUnknownKey, s.Malformed = 3, 2 }, "connmgr: stats +DiscoUnknownKey=3 +Malformed=2"},
		{"idle", func(*connmgr.Stats) {}, ""},
		{"rises", func(s *connmgr.Stats) { s.Malformed, s.Rebinds = 5, 1 }, "connmgr: stats +Malformed=3 +Rebinds=1"},
		{"a reset", func(s *connmgr.Stats) { s.Malformed, s.SplitDrops = 1, 7 }, "connmgr: stats Malformed=1 +SplitDrops=7"},
	}
	for _, tk := range ticks {
		set(tk.change)
		before := len(logs.Lines())
		if tk.name != "idle from the start" {
			clk.Advance(statsEvery - time.Second)
			if n := len(logs.Lines()); n != before {
				t.Fatalf("%s: logged before 60 s: %q", tk.name, logs.Lines())
			}
			clk.Advance(time.Second)
		} else {
			clk.Advance(statsEvery)
		}
		got := logs.Lines()[before:]
		if tk.want == "" && len(got) != 0 || tk.want != "" && !slices.Equal(got, []string{tk.want}) {
			t.Fatalf("%s: logged %q, want %q", tk.name, got, tk.want)
		}
	}
	stop()
	set(func(s *connmgr.Stats) { s.Malformed = 100 })
	clk.Advance(10 * statsEvery)
	if n := len(logs.Lines()); n != 3 {
		t.Fatalf("logged after stop: %q", logs.Lines())
	}
}

// A healthy node with traffic (a DERP connection made, CallMeMaybes
// accepted, a rebind after a link change, handshake copies over UDP and
// DERP) logs no stats line over several ticks. The counters are fed by
// hand, so this checks the gate, not which counters a real node moves. One refused ping then
// makes exactly one line, which carries it and that minute's activity.
func TestStatsQuietOnHealthyNode(t *testing.T) {
	clk := fakeStatsClock(t)
	var (
		mu sync.Mutex
		st connmgr.Stats
	)
	var logs logtest.Recorder
	stop := logStats(func() connmgr.Stats { mu.Lock(); defer mu.Unlock(); return st }, logs.Logf)
	defer stop()
	tick := func(f func(*connmgr.Stats)) []string {
		mu.Lock()
		f(&st)
		mu.Unlock()
		before := len(logs.Lines())
		clk.Advance(statsEvery)
		return logs.Lines()[before:]
	}
	healthy := []func(*connmgr.Stats){
		func(s *connmgr.Stats) { s.DERPConnects, s.CallMeMaybes, s.Duplicates = 1, 2, 1 },
		func(s *connmgr.Stats) { s.Duplicates += 2 },
		// A link change whose DERP connection survived (CheckAlive): a
		// rebind, no redial, so DERPConnects stays put.
		func(s *connmgr.Stats) { s.Rebinds, s.CallMeMaybes = 1, 4 },
		func(s *connmgr.Stats) { s.Duplicates++ },
	}
	for i, f := range healthy {
		if got := tick(f); len(got) != 0 {
			t.Fatalf("healthy tick %d logged %q", i, got)
		}
	}
	const want = "connmgr: stats +Duplicates=2 +PingsRefused=1"
	if got := tick(func(s *connmgr.Stats) { s.Duplicates += 2; s.PingsRefused = 1 }); !slices.Equal(got, []string{want}) {
		t.Fatalf("a refused ping logged %q, want %q", got, want)
	}
	if got := tick(func(s *connmgr.Stats) { s.Duplicates++ }); len(got) != 0 {
		t.Fatalf("healthy tick after the refusal logged %q", got)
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
		"idle":             {map[string]uint64{"Malformed": 1}, map[string]uint64{"Malformed": 1}, false},
		"activity rises":   {nil, map[string]uint64{"DERPConnects": 1, "CallMeMaybes": 2, "Rebinds": 3, "Duplicates": 4}, false},
		"activity reset":   {map[string]uint64{"Rebinds": 3}, map[string]uint64{"Rebinds": 0}, false},
		"new counter at 0": {nil, map[string]uint64{"NoPath": 0, "Duplicates": 1}, false},
		"failure rises":    {map[string]uint64{"Duplicates": 1}, map[string]uint64{"Duplicates": 2, "STUNTimeouts": 1}, true},
		"failure reset":    {map[string]uint64{"SplitDrops": 7}, map[string]uint64{"SplitDrops": 1}, true},
		"redials count":    {nil, map[string]uint64{"DERPRedials": 1}, true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if got := failureChanged(c.prev, c.now, activity); got != c.want {
				t.Fatalf("failureChanged(%v, %v) = %v, want %v", c.prev, c.now, got, c.want)
			}
		})
	}
}

// Every activity name is a connmgr.Stats field, so a renamed field
// cannot fall out of activity and print a line every minute again.
func TestActivityNamesAreCounters(t *testing.T) {
	all := counters(connmgr.Stats{})
	for name := range activity {
		if _, ok := all[name]; !ok {
			t.Errorf("activity %q is no connmgr.Stats field", name)
		}
	}
}

// A tick that fired as stop ran logs nothing and does not re-arm.
func TestStatsTickRacingStop(t *testing.T) {
	clk := fakeStatsClock(t)
	var logs logtest.Recorder
	stop := logStats(func() connmgr.Stats { return connmgr.Stats{Malformed: 1} }, logs.Logf)
	tick := <-clk.armed
	stop()
	tick()
	clk.Advance(2 * statsEvery)
	if len(logs.Lines()) != 0 {
		t.Fatalf("logged %q", logs.Lines())
	}
}

// Every connmgr.Stats field is a uint64 counter (logStats has no gauges
// to tell apart, and counters reads each with Uint), and counters names
// each with its value.
func TestP5_DW_15_2_StatsFieldsAreCounters(t *testing.T) {
	var st connmgr.Stats
	v := reflect.ValueOf(&st).Elem()
	for i := range v.NumField() {
		f := v.Type().Field(i)
		if f.Type.Kind() != reflect.Uint64 {
			t.Fatalf("connmgr.Stats.%s is a %v, not a uint64 counter", f.Name, f.Type)
		}
		v.Field(i).SetUint(uint64(i + 1))
	}
	m := counters(st)
	if len(m) != v.NumField() {
		t.Fatalf("%d counters for %d fields", len(m), v.NumField())
	}
	for i := range v.NumField() {
		if name := v.Type().Field(i).Name; m[name] != uint64(i+1) {
			t.Fatalf("counters[%s] = %d, want %d", name, m[name], i+1)
		}
	}
}

// DW-15.2 at the wiring: lochnessd --static-peers logs connmgr's counters.
// A datagram that is not WireGuard reaches its UDP port, and the next tick
// logs it as +Malformed=1.
func TestP5_DW_15_2_ServeLogsStats(t *testing.T) {
	clk := fakeStatsClock(t)
	var out, errOut lockedBuffer
	done := make(chan int, 1)
	args := []string{"--state", filepath.Join(t.TempDir(), "s"), "--tun=userspace",
		"--static-peers", filepath.Join("testdata", "static-one-peer.json")}
	go func() { done <- run(args, &out, &errOut) }()
	upLine := regexp.MustCompile(`UDP port (\d+)\n`)
	waitFor(t, "lochnessd up", func() bool { return upLine.MatchString(out.String()) }, done, &errOut)
	<-clk.armed
	port := upLine.FindStringSubmatch(out.String())[1]
	uc, err := net.Dial("udp4", "127.0.0.1:"+port)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	if _, err := uc.Write([]byte("not wireguard")); err != nil {
		t.Fatal(err)
	}
	const want = "lochnessd: connmgr: stats +Malformed=1"
	waitFor(t, want, func() bool {
		clk.Advance(statsEvery)
		return strings.Contains(errOut.String(), want)
	}, done, &errOut)
	p, _ := os.FindProcess(os.Getpid())
	if err := p.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("run = %d after SIGINT, stderr %q", code, errOut.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run did not stop on SIGINT")
	}
	if n := strings.Count(errOut.String(), "connmgr: stats"); n != 1 {
		t.Fatalf("%d stats lines, want 1 (the later ticks are idle): %q", n, errOut.String())
	}
}

// Only a Linux daemon on a real TUN can be a subnet router.
func TestCanForward(t *testing.T) {
	for _, c := range []struct {
		goos, tun string
		want      bool
	}{{"linux", "lochness0", true}, {"linux", wgdevice.Userspace, false}, {"darwin", "utun", false}} {
		if got := canForward(c.goos, c.tun); got != c.want {
			t.Errorf("canForward(%s, %s) = %v", c.goos, c.tun, got)
		}
	}
}

// TestBL_82_FilterStatsLine: the packet filter's counters get their own
// "packet filter: stats" line, logged only when the failure-class
// counter (DroppedMalformed) changed; allowed and denied traffic, flow
// evictions and MagicDNS answers alone log nothing, and ride along in a line
// another counter started.
func TestBL_82_FilterStatsLine(t *testing.T) {
	clk := fakeStatsClock(t)
	var (
		mu sync.Mutex
		st packetfilter.Stats
	)
	var logs logtest.Recorder
	stop := logFilterStats(func() packetfilter.Stats { mu.Lock(); defer mu.Unlock(); return st }, logs.Logf)
	defer stop()
	for _, tk := range []struct {
		name   string
		change func(*packetfilter.Stats)
		want   string
	}{
		{"policy at work", func(s *packetfilter.Stats) {
			s.Enforcing, s.Allowed, s.DroppedDenied, s.DroppedFragment, s.Consumed, s.Dropped, s.Flows = true, 900, 40, 2, 5, 42, 30
		}, ""},
		{"a malformed packet", func(s *packetfilter.Stats) { s.Allowed, s.DroppedMalformed, s.Dropped = 1000, 1, 43 }, "packet filter: stats +Allowed=100 +DroppedMalformed=1"},
		{"flows evicted (a full table under load)", func(s *packetfilter.Stats) { s.FlowEvictions, s.Flows = 7, 4096 }, ""},
		{"another malformed packet", func(s *packetfilter.Stats) { s.DroppedMalformed, s.FlowEvictions = 2, 9 }, "packet filter: stats +DroppedMalformed=1 +FlowEvictions=2"},
		{"idle", func(*packetfilter.Stats) {}, ""},
	} {
		mu.Lock()
		tk.change(&st)
		mu.Unlock()
		before := len(logs.Lines())
		clk.Advance(statsEvery)
		if got := logs.Lines()[before:]; tk.want == "" && len(got) != 0 || tk.want != "" && !slices.Equal(got, []string{tk.want}) {
			t.Fatalf("%s: logged %q, want %q", tk.name, got, tk.want)
		}
	}
}

// TestBL_82_FilterStatus: every packetfilter.Stats field reaches the
// local API's FilterStats under its own name.
func TestBL_82_FilterStatus(t *testing.T) {
	in := packetfilter.Stats{Enforcing: true, Allowed: 1, Dropped: 2, DroppedDenied: 3, DroppedMalformed: 4, DroppedFragment: 5, Consumed: 6, Flows: 7, MaxFlows: 8, FlowEvictions: 9}
	got := filterStatus(func() packetfilter.Stats { return in })()
	want := localapi.FilterStats{Enforcing: true, Allowed: 1, Dropped: 2, DroppedDenied: 3, DroppedMalformed: 4, DroppedFragment: 5, Consumed: 6, Flows: 7, MaxFlows: 8, FlowEvictions: 9}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	// A new Stats field must be mapped here too.
	if n, m := reflect.TypeOf(in).NumField(), reflect.TypeOf(want).NumField(); n != m {
		t.Fatalf("packetfilter.Stats has %d fields, localapi.FilterStats %d", n, m)
	}
}
