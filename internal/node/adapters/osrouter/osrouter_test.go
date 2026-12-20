package osrouter

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/osjournal"
)

// recorder is a runner that records argv and fails the commands listed in
// failAt (by 1-based call number). It keeps track of ip rules alone: a
// del of one not added says so, as ip does (the backstop deletes the
// rule until it is gone).
type recorder struct {
	calls  []string
	failAt map[int]bool
	rules  map[string]bool
}

func (r *recorder) run(_ context.Context, argv []string) error {
	cmd := strings.Join(argv, " ")
	r.calls = append(r.calls, cmd)
	if r.failAt[len(r.calls)] {
		return errors.New("exit status 1: boom")
	}
	return trackRule(&r.rules, cmd)
}

// trackRule answers an ip rule command as the kernel would, by the rules
// added before (in *rules).
func trackRule(rules *map[string]bool, cmd string) error {
	if !strings.Contains(cmd, " rule ") {
		return nil
	}
	if *rules == nil {
		*rules = map[string]bool{}
	}
	key := strings.Replace(strings.Replace(cmd, " add ", " ", 1), " del ", " ", 1)
	if strings.Contains(cmd, " rule del ") && !(*rules)[key] {
		return errors.New("exit status 2: RTNETLINK answers: No such file or directory")
	}
	(*rules)[key] = strings.Contains(cmd, " rule add ")
	return nil
}

// The backstop's commands (exit.go): all (no tunnel route wanted) and
// exit (no exit node wanted), with no rule there.
var (
	backstopAll = []string{"ip -4 rule del not fwmark 0x2000000/0x2000000 table 5270 priority 5270", "ip -6 rule del not fwmark 0x2000000/0x2000000 table 5270 priority 5270",
		"ip -4 route flush table 5270", "ip -6 route flush table 5270"}
	backstopExit = []string{"ip route del unreachable 0.0.0.0/0 table 5270 metric 4294967295", "ip -4 route flush table 5270 type throw",
		"ip route del unreachable ::/0 table 5270 metric 4294967295", "ip -6 route flush table 5270 type throw"}
)

func (r *recorder) take() []string {
	c := r.calls
	r.calls = nil
	return c
}

func withGOOS(t *testing.T, os string) {
	t.Helper()
	old := goos
	goos = os
	t.Cleanup(func() { goos = old })
}

func newTestRouter(t *testing.T, os, dev string) (Router, *recorder) {
	t.Helper()
	withGOOS(t, os)
	if os == "linux" {
		fakeProc(t, "0", "0")
	}
	rec := &recorder{}
	r, err := newRouter(dev, rec.run, nil)
	if err != nil {
		t.Fatal(err)
	}
	return skipBackstop(r), rec
}

// skipBackstop marks r's backstop (exit.go) as done, as after a start's
// Recover, so a test sees only the commands it is about (the matrix and
// TestBackstop cover it); exit routes wanted undo it.
func skipBackstop(r Router) Router {
	if rr, ok := r.(*router); ok {
		rr.clean = cleanAll
	}
	return r
}

func pfxs(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

var bg = context.Background()

func mustSet(t *testing.T, r core.Router, cfg core.RouterConfig) {
	t.Helper()
	if err := r.Set(bg, cfg); err != nil {
		t.Fatal(err)
	}
}

// The tunnel table's set-up the first IPv4 route brings on Linux, and
// its removal with the last (exit.go); the recorder's checks find the
// connmark rules there already.
var (
	tableUp4   = []string{"iptables -w -t mangle -C OUTPUT -m mark --mark 0x2000000/0x2000000 -j CONNMARK --save-mark --nfmask 0x2000000 --ctmask 0x2000000", "iptables -w -t mangle -C PREROUTING -m connmark --mark 0x2000000/0x2000000 -j CONNMARK --restore-mark --nfmask 0x2000000 --ctmask 0x2000000", "ip -4 rule add not fwmark 0x2000000/0x2000000 table 5270 priority 5270"}
	tableDown4 = []string{"ip -4 rule del not fwmark 0x2000000/0x2000000 table 5270 priority 5270", "iptables -w -t mangle -D PREROUTING -m connmark --mark 0x2000000/0x2000000 -j CONNMARK --restore-mark --nfmask 0x2000000 --ctmask 0x2000000", "iptables -w -t mangle -D OUTPUT -m mark --mark 0x2000000/0x2000000 -j CONNMARK --save-mark --nfmask 0x2000000 --ctmask 0x2000000"}
)

// calls is the strings of parts, flattened (a string or a []string each).
func calls(parts ...any) []string {
	var out []string
	for _, p := range parts {
		switch v := p.(type) {
		case string:
			out = append(out, v)
		case []string:
			out = append(out, v...)
		}
	}
	return out
}

func wantCalls(t *testing.T, rec *recorder, want ...string) {
	t.Helper()
	if got := rec.take(); !slices.Equal(got, want) {
		t.Fatalf("commands:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

// DW-3.5: the macOS router's ifconfig and route commands.
func TestDW_3_5_DarwinCommands(t *testing.T) {
	r, rec := newTestRouter(t, "darwin", "utun7")
	mustSet(t, r, core.RouterConfig{
		Addresses: pfxs("100.64.0.1/32", "fd7a:115c:a1e0::1/128"),
		Routes:    pfxs("100.64.0.2/32", "fd7a:115c:a1e0::2/128"),
	})
	wantCalls(t, rec,
		"ifconfig utun7 up",
		"ifconfig utun7 inet 100.64.0.1/32 100.64.0.1",
		"ifconfig utun7 inet6 fd7a:115c:a1e0::1/128 fd7a:115c:a1e0::1",
		"route -n add -inet 100.64.0.2/32 -iface utun7",
		"route -n add -inet6 fd7a:115c:a1e0::2/128 -iface utun7",
	)
	// A peer swapped for another: one route goes, one comes.
	mustSet(t, r, core.RouterConfig{
		Addresses: pfxs("100.64.0.1/32", "fd7a:115c:a1e0::1/128"),
		Routes:    pfxs("100.64.0.3/32", "fd7a:115c:a1e0::2/128"),
	})
	wantCalls(t, rec,
		"route -n delete -inet 100.64.0.2/32 -iface utun7",
		"route -n add -inet 100.64.0.3/32 -iface utun7",
	)
	// The v6 address dropped: only it goes, routes stay (only the last
	// address takes them).
	mustSet(t, r, core.RouterConfig{Addresses: pfxs("100.64.0.1/32"), Routes: pfxs("100.64.0.3/32", "fd7a:115c:a1e0::2/128")})
	wantCalls(t, rec, "ifconfig utun7 inet6 fd7a:115c:a1e0::1/128 -alias")
	// Unchanged config: no command.
	mustSet(t, r, core.RouterConfig{Addresses: pfxs("100.64.0.1/32"), Routes: pfxs("100.64.0.3/32", "fd7a:115c:a1e0::2/128")})
	wantCalls(t, rec)
}

func TestLinuxCommands(t *testing.T) {
	r, rec := newTestRouter(t, "linux", "lochness0")
	mustSet(t, r, core.RouterConfig{Addresses: pfxs("100.64.0.1/32"), Routes: pfxs("100.64.0.2/32", "100.64.0.3/32")})
	// Every route goes into lochness's table, behind its rule (exit.go).
	wantCalls(t, rec, calls(
		"ip link set dev lochness0 up",
		"ip addr replace 100.64.0.1/32 dev lochness0",
		tableUp4,
		"ip route replace 100.64.0.2/32 dev lochness0 table 5270",
		"ip route replace 100.64.0.3/32 dev lochness0 table 5270",
	)...)
	mustSet(t, r, core.RouterConfig{Addresses: pfxs("100.64.0.1/32"), Routes: pfxs("100.64.0.3/32")})
	wantCalls(t, rec, "ip route del 100.64.0.2/32 dev lochness0 table 5270")
	mustSet(t, r, core.RouterConfig{})
	// The rule went in again since the last backstop, so the full one
	// runs (review minor 4).
	wantCalls(t, rec, calls("ip route del 100.64.0.3/32 dev lochness0 table 5270", "ip addr del 100.64.0.1/32 dev lochness0", tableDown4, backstopAll)...)
}

// When every installed address is replaced (a new overlay IP), all routes
// are removed before the addresses and installed again after, since the OS
// may drop interface routes with the last address.
func TestAddressReplacementResetsRoutes(t *testing.T) {
	r, rec := newTestRouter(t, "linux", "lochness0")
	mustSet(t, r, core.RouterConfig{Addresses: pfxs("100.64.0.1/32"), Routes: pfxs("100.64.0.2/32")})
	rec.take()
	mustSet(t, r, core.RouterConfig{Addresses: pfxs("100.64.0.9/32"), Routes: pfxs("100.64.0.2/32")})
	wantCalls(t, rec,
		"ip route del 100.64.0.2/32 dev lochness0 table 5270",
		"ip addr del 100.64.0.1/32 dev lochness0",
		"ip addr replace 100.64.0.9/32 dev lochness0",
		"ip route replace 100.64.0.2/32 dev lochness0 table 5270",
	)
}

func TestEmptyConfigOnFreshRouterRunsNothing(t *testing.T) {
	r, rec := newTestRouter(t, "linux", "lochness0")
	mustSet(t, r, core.RouterConfig{})
	wantCalls(t, rec)
}

// A failing command stops Set; the router remembers exactly what it did,
// so the next Set runs only what is still missing.
func TestFailureMidwayIsFinishedByNextSet(t *testing.T) {
	r, rec := newTestRouter(t, "linux", "lochness0")
	cfg := core.RouterConfig{Addresses: pfxs("100.64.0.1/32"), Routes: pfxs("100.64.0.2/32", "100.64.0.3/32")}
	for step, want := range []string{"link set", "addr replace", "-C OUTPUT", "-C PREROUTING", "rule add", "route replace 100.64.0.2", "route replace 100.64.0.3"} {
		// Each Set redoes the step that failed last time, then fails the next.
		rec.failAt = map[int]bool{min(step+1, 2): true}
		err := r.Set(bg, cfg)
		if err == nil || !strings.HasPrefix(err.Error(), "osrouter: ") || !strings.Contains(err.Error(), "boom") {
			t.Fatalf("step %d: Set = %v, want the command error", step, err)
		}
		if got := rec.take(); len(got) != min(step+1, 2) || !strings.Contains(got[len(got)-1], want) {
			t.Fatalf("step %d: ran %q, want it to stop at %q", step, got, want)
		}
	}
	rec.failAt = nil
	mustSet(t, r, cfg)
	wantCalls(t, rec, "ip route replace 100.64.0.3/32 dev lochness0 table 5270")

	// Removal fails half way too: a route delete, then an address delete.
	rec.failAt = map[int]bool{2: true}
	if err := r.Set(bg, core.RouterConfig{}); err == nil {
		t.Fatal("failing route delete not reported")
	}
	wantCalls(t, rec, "ip route del 100.64.0.2/32 dev lochness0 table 5270", "ip route del 100.64.0.3/32 dev lochness0 table 5270")
	if err := r.Set(bg, core.RouterConfig{}); err == nil {
		t.Fatal("failing address delete not reported")
	}
	wantCalls(t, rec, "ip route del 100.64.0.3/32 dev lochness0 table 5270", "ip addr del 100.64.0.1/32 dev lochness0")
	rec.failAt = nil
	mustSet(t, r, core.RouterConfig{})
	wantCalls(t, rec, calls("ip addr del 100.64.0.1/32 dev lochness0", tableDown4, backstopAll)...)
	mustSet(t, r, core.RouterConfig{})
	wantCalls(t, rec)
}

func TestNewChoosesRouter(t *testing.T) {
	r, err := New(Userspace, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Set(bg, core.RouterConfig{Addresses: pfxs("100.64.0.1/32")}); err != nil {
		t.Fatalf("noop Set = %v", err)
	}
	if _, ok := r.(noop); !ok {
		t.Fatalf("New(%q) = %T, want noop", Userspace, r)
	}
	if _, err := New("", nil); err == nil {
		t.Fatal("New(\"\") succeeded")
	}
	withGOOS(t, "plan9")
	if _, err := New("tun0", nil); err == nil || !strings.Contains(err.Error(), "plan9") {
		t.Fatalf("New on plan9 = %v, want an unsupported-OS error", err)
	}
	for _, os := range []string{"linux", "darwin"} {
		withGOOS(t, os)
		r, err := New("tun0", nil)
		if err != nil {
			t.Fatal(err)
		}
		if rr, ok := r.(*router); !ok || rr.dev != "tun0" || rr.run == nil {
			t.Fatalf("%s: New = %#v", os, r)
		}
	}
}

func TestRunCommand(t *testing.T) {
	if err := runCommand(bg, []string{"true"}); err != nil {
		t.Fatalf("true: %v", err)
	}
	err := runCommand(bg, []string{"sh", "-c", "echo bad thing >&2; exit 3"})
	if err == nil || !strings.Contains(err.Error(), "bad thing") || !strings.Contains(err.Error(), "sh -c") {
		t.Fatalf("failing command: %v, want its argv and output", err)
	}
}

func TestDeferred(t *testing.T) {
	var names int
	nameErr := errors.New("not created yet")
	name := func() (string, error) {
		names++
		if names == 1 {
			return "", nameErr
		}
		return "utun9", nil
	}
	var built []string
	inner := &recorder{}
	d := &deferred{name: name, release: func(context.Context) error { return nil }, newRouter: func(n string) (Router, error) {
		built = append(built, n)
		if len(built) == 1 {
			return nil, errors.New("build failed")
		}
		withGOOS(t, "darwin")
		return newRouter(n, inner.run, nil)
	}}
	if err := d.Set(bg, core.RouterConfig{}); err != nil || names != 0 {
		t.Fatalf("empty Set = %v after %d name lookups, want nil and none", err, names)
	}
	cfg := core.RouterConfig{Addresses: pfxs("100.64.0.1/32")}
	if err := d.Set(bg, cfg); !errors.Is(err, nameErr) {
		t.Fatalf("Set = %v, want the name error", err)
	}
	if err := d.Set(bg, cfg); err == nil || !strings.Contains(err.Error(), "build failed") {
		t.Fatalf("Set = %v, want the build error", err)
	}
	mustSet(t, d, cfg)
	mustSet(t, d, cfg)
	if !slices.Equal(built, []string{"utun9", "utun9"}) || names != 3 {
		t.Fatalf("built %v after %d lookups, want two builds for utun9 and 3 lookups", built, names)
	}
	wantCalls(t, inner, "ifconfig utun9 up", "ifconfig utun9 inet 100.64.0.1/32 100.64.0.1")

	// The exported constructor builds with New.
	pub := Deferred("", func() (string, error) { return Userspace, nil }, nil)
	mustSet(t, pub, cfg)
	if _, ok := pub.(*deferred).r.(noop); !ok {
		t.Fatal("Deferred did not build the noop router for Userspace")
	}
	if err := pub.Close(bg); err != nil {
		t.Fatal(err)
	}
	withGOOS(t, "darwin")
	if err := Deferred("", name, nil).Close(bg); err != nil { // never built: nothing to remove
		t.Fatal(err)
	}
}

// Removals run in prefix order (address, then length), whatever the map
// order, so the commands are deterministic.
func TestRemovalOrder(t *testing.T) {
	r, rec := newTestRouter(t, "linux", "lochness0")
	mustSet(t, r, core.RouterConfig{Addresses: pfxs("100.64.0.1/32"), Routes: pfxs("10.0.0.0/16", "10.0.0.0/8", "fd7a::/48")})
	rec.take()
	mustSet(t, r, core.RouterConfig{Addresses: pfxs("100.64.0.1/32")})
	wantCalls(t, rec,
		"ip route del 10.0.0.0/8 dev lochness0 table 5270",
		"ip route del 10.0.0.0/16 dev lochness0 table 5270",
		"ip route del fd7a::/48 dev lochness0 table 5270",
		"ip -4 rule del not fwmark 0x2000000/0x2000000 table 5270 priority 5270",
		"ip -6 rule del not fwmark 0x2000000/0x2000000 table 5270 priority 5270",
		tableDown4[1],
		"ip6tables -w -t mangle -D PREROUTING -m connmark --mark 0x2000000/0x2000000 -j CONNMARK --restore-mark --nfmask 0x2000000 --ctmask 0x2000000",
		tableDown4[2],
		"ip6tables -w -t mangle -D OUTPUT -m mark --mark 0x2000000/0x2000000 -j CONNMARK --save-mark --nfmask 0x2000000 --ctmask 0x2000000",
		backstopAll[0], backstopAll[1], backstopAll[2], backstopAll[3],
	)
}

// Fix round (security review): only an iptables check (-C) exiting 1
// under a live ctx says the rule is not there (errNoRule); another exit
// code, a command that is not a check, or a cancelled ctx does not.
func TestP3P6F_121_RunCommandNoRule(t *testing.T) {
	if err := runCommand(bg, []string{"sh", "-c", "exit 1", "-C"}); !errors.Is(err, errNoRule) || !strings.Contains(err.Error(), "exit status 1") {
		t.Fatalf("check exiting 1: %v", err)
	}
	for name, argv := range map[string][]string{"exit 4 (lock)": {"sh", "-c", "exit 4", "-C"}, "not a check": {"sh", "-c", "exit 1", "-D"}} {
		if err := runCommand(bg, argv); err == nil || errors.Is(err, errNoRule) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	ctx, cancel := context.WithCancel(bg)
	cancel()
	if err := runCommand(ctx, []string{"sh", "-c", "exit 1", "-C"}); err == nil || errors.Is(err, errNoRule) {
		t.Fatalf("cancelled: %v", err)
	}
}

// Test views of the router's state.
func (r *router) hasForward(k osjournal.Entry) bool { return r.has(k) }

func (r *router) installForward(ctx context.Context, e osjournal.Entry) error {
	return r.change(ctx, e, true)
}

// unsure is the held entries not known to be installed.
func (r *router) unsure() map[osjournal.Entry]bool {
	m := map[osjournal.Entry]bool{}
	for k, st := range r.st {
		if st != installed {
			m[k] = true
		}
	}
	return m
}
