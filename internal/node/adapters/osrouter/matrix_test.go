package osrouter

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/node/core"
)

// The fault-injection matrix (plan 3 phase 7 rework): every transition
// of the router (an exit node chosen, dropped, the tunnel's addresses
// changed, allow-LAN on and off, Down, Close), with each of its commands
// in turn killed (before and after it ran), cut short by its ctx (before
// and after), refused, or the host rebooted there; then the same router
// goes on (a later Set or Close) or the daemon starts again (Recover,
// with the exit node kept or not, and a new deferred router) and sets a
// final config. Every case asserts that the kernel ends as a fresh
// router puts that config on an empty kernel, that the journal covers
// the kernel at the kill and at the end (so no run leaves something it
// would not remove), and that while an exit node stays wanted no step
// lets an unmarked packet to the internet (or, without allow-LAN, the
// LAN) leave outside the tunnel.

var (
	mxA       = pfxs("100.64.0.1/32", "fd7a:115c:a1e0::1/128")
	mxB       = pfxs("100.64.0.2/32", "fd7a:115c:a1e0::2/128")
	mxC       = pfxs("100.64.0.3/32", "fd7a:115c:a1e0::1/128") // the IPv4 address alone changed
	mxOverlay = pfxs("100.64.0.0/10", "100.100.100.100/32", "fd7a:115c:a1e0::/48")
	mxLAN     = pfxs("192.168.1.0/24", "fd00:1::/64")
	mxNet     = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700::1111")}
	mxLANDst  = []netip.Addr{netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("fd00:1::10")}
)

// mxCfg is a router config, or Close.
type mxCfg struct {
	name  string
	cfg   core.RouterConfig
	close bool
}

func mxSet(name string, addrs []netip.Prefix, exit, allowLAN bool) mxCfg {
	c := core.RouterConfig{Addresses: addrs}
	if name != "down" && name != "empty" {
		c.Routes = slices.Clone(mxOverlay)
	}
	if exit {
		c.Routes = append(c.Routes, anyIPv4, anyIPv6)
		c.LAN, c.AllowLAN = mxLAN, allowLAN
	}
	return mxCfg{name: name, cfg: c}
}

var (
	mxOvl     = mxSet("overlay", mxA, false, false)
	mxExit    = mxSet("exit", mxA, true, false)
	mxExitLAN = mxSet("exit-lan", mxA, true, true)
	mxExitB   = mxSet("exit-addrB", mxB, true, false)
	mxExitC   = mxSet("exit-addrC", mxC, true, false)
	mxOvlC    = mxSet("overlay-addrC", mxC, false, false)
	// Row 159: an accepted subnet route equal to a LAN prefix wins over its
	// throw (Linux: the two share a key in table 5270).
	mxExitLANRoute = func() mxCfg {
		c := mxSet("exit-lan-route", mxA, true, true)
		c.cfg.Routes = append(c.cfg.Routes, mxLAN[0])
		return c
	}()
	mxDown  = mxSet("down", mxA, false, false)
	mxEmpty = mxSet("empty", nil, false, false)
	mxClose = mxCfg{name: "close", close: true}
	mxSrv   = func() mxCfg { // an exit node itself (Linux): forwarding with SNAT for the tailnet
		c := mxSet("server", mxA, false, false)
		c.cfg.Forward = core.Forwarding{IPv4: true, IPv6: true, SNAT: true, Sources: pfxs("100.64.0.0/10", "fd7a:115c:a1e0::/48"), Routes: []netip.Prefix{anyIPv4, anyIPv6}}
		return c
	}()
)

// mxTransitions are the router's transitions: from (set on a clean
// kernel first) to to; restarted: the daemon was killed after from and
// started again (Recover keeping the exit table, a new deferred router
// adopting the journal) before to.
type mxTransition struct {
	from, to  mxCfg
	restarted bool
	boot      bool // restarted after a reboot: the kernel empty, the journal kept
	linuxOnly bool
}

var mxTransitions = []mxTransition{
	{from: mxEmpty, to: mxExit},      // a start with an exit node chosen
	{from: mxOvl, to: mxExit},        // an exit node chosen
	{from: mxExit, to: mxOvl},        // the exit node dropped
	{from: mxExit, to: mxExitB},      // the tunnel's addresses changed
	{from: mxExit, to: mxExitC},      // its IPv4 address alone changed
	{from: mxExit, to: mxExitLAN},    // allow-LAN on
	{from: mxExitLAN, to: mxExit},    // allow-LAN off
	{from: mxExit, to: mxDown},       // Down
	{from: mxExitLAN, to: mxDown},    // Down with allow-LAN
	{from: mxExitLAN, to: mxEmpty},   // everything released
	{from: mxExit, to: mxClose},      // a clean stop
	{from: mxExitLAN, to: mxClose},   // a clean stop with allow-LAN
	{from: mxDown, to: mxExit},       // up again after Down
	{from: mxOvl, to: mxExitLAN},     // an exit node chosen with allow-LAN
	{from: mxExitLAN, to: mxExitLAN}, // the same config again (nothing to do)
	{from: mxOvl, to: mxSrv},         // serving as an exit node (forwarding)
	{from: mxSrv, to: mxOvl},         // no longer
	{from: mxSrv, to: mxDown},        // Down while serving
	{from: mxSrv, to: mxClose},       // a clean stop while serving
	{from: mxEmpty, to: mxSrv},       // a start serving
	// After a restart: the first calls over adopted entries, and the
	// never-built deferred router's release.
	{from: mxExit, to: mxExit, restarted: true}, {from: mxExit, to: mxOvl, restarted: true}, {from: mxExit, to: mxDown, restarted: true}, {from: mxExit, to: mxEmpty, restarted: true}, {from: mxExit, to: mxClose, restarted: true},
	{from: mxExitLAN, to: mxExitLAN, restarted: true}, {from: mxExitLAN, to: mxEmpty, restarted: true}, {from: mxSrv, to: mxSrv, restarted: true}, {from: mxSrv, to: mxEmpty, restarted: true},
	// After a reboot (an empty kernel, the journal kept).
	{from: mxExit, to: mxExit, restarted: true, boot: true}, {from: mxExit, to: mxDown, restarted: true, boot: true},
	{from: mxExitLAN, to: mxEmpty, restarted: true, boot: true}, {from: mxSrv, to: mxSrv, restarted: true, boot: true},
	// Review round 3 gaps.
	{from: mxExitLAN, to: mxOvl}, {from: mxExit, to: mxOvlC},
	{from: mxExitLAN, to: mxExitLANRoute, linuxOnly: true}, {from: mxExitLANRoute, to: mxExitLAN, linuxOnly: true},
}

// closedDsts is where c's exit node must carry an unmarked packet (or
// drop it): the internet, and the LAN unless allowed.
func closedDsts(c mxCfg) []netip.Addr {
	if c.close || !slices.Contains(c.cfg.Routes, anyIPv4) {
		return nil
	}
	if c.cfg.AllowLAN {
		return mxNet
	}
	return slices.Concat(mxNet, mxLANDst)
}

func mxOp(ctx context.Context, r Router, c mxCfg) error {
	if c.close {
		return r.Close(ctx)
	}
	return r.Set(ctx, c.cfg)
}

// mxRecovery is what follows the fault: the same router (same) or a
// restarted daemon (Recover with keepExit, then a deferred router)
// setting final.
type mxRecovery struct {
	restart, keepExit bool
	first             *mxCfg // set before final, when not nil
	final             mxCfg
}

func (r mxRecovery) String() string {
	s := r.final.name
	if r.first != nil {
		s = r.first.name + "," + s
	}
	if !r.restart {
		return "same/" + s
	}
	return fmt.Sprintf("restart(keepExit=%t)/%s", r.keepExit, s)
}

// mxLeakCheck asserts, step by step, that an exit node's destinations
// stay closed: those in armed from the start; those in pending from the
// first step at which all of them are closed (an exit node being chosen
// is open until then).
type mxLeakCheck struct {
	k       *fakeKernel
	armed   []netip.Addr
	pending []netip.Addr
	err     string
	off     bool // macOS while the tunnel's addresses change (mxDarwinAddrWindow)
}

func (l *mxLeakCheck) step(when string) {
	if l.err != "" || l.off {
		return
	}
	for _, d := range l.armed {
		if l.k.leaks(d) {
			l.err = fmt.Sprintf("%s: %s leaves outside the tunnel (kernel %v)", when, d, l.k.items())
			return
		}
	}
	if len(l.pending) > 0 && !slices.ContainsFunc(l.pending, l.k.leaks) {
		l.armed, l.pending = append(l.armed, l.pending...), nil
	}
}

// rearm keeps checking only what final still closes.
func (l *mxLeakCheck) rearm(final mxCfg, keep bool) {
	want := closedDsts(final)
	var armed []netip.Addr
	if keep {
		armed = slices.DeleteFunc(slices.Clone(l.armed), func(a netip.Addr) bool { return !slices.Contains(want, a) })
	}
	l.armed, l.pending = armed, slices.DeleteFunc(slices.Clone(want), func(a netip.Addr) bool { return slices.Contains(armed, a) })
}

const mxDev = "lochness0"

// mxModel is the kernel a fresh router leaves after setting c on an
// empty one (Close: the empty kernel).
func mxModel(t *testing.T, goos string, c mxCfg) string {
	k := newFakeKernel(t, goos, mxDev)
	k.install(t)
	if !c.close {
		r, err := newRouter(mxDev, k.run, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.Set(context.Background(), c.cfg); err != nil {
			t.Fatalf("model %s: %v", c.name, err)
		}
	}
	return k.state()
}

// mxSetup is a kernel with a journaled router that set from; restarted,
// the daemon was then killed and started again (Recover with keepExit,
// a new deferred router).
func mxSetup(t *testing.T, goos string, from mxCfg, restarted, boot bool) (*fakeKernel, Router) {
	k := newFakeKernel(t, goos, mxDev)
	k.install(t)
	r, err := newRouter(mxDev, k.run, k.j)
	if err != nil {
		t.Fatal(err)
	}
	if err := mxOp(context.Background(), r, from); err != nil {
		t.Fatalf("setting %s: %v", from.name, err)
	}
	if restarted {
		k.kill()
		k.restart(boot)
		if err := mxStart(context.Background(), k.j, k.run, true, nil); err != nil {
			t.Fatal(err)
		}
		r = deferredWith("", func() (string, error) { return mxDev, nil }, k.j, k.run)
	}
	return k, r
}

// mxCase runs one case and returns why it failed ("" when it passed).
func mxCase(t *testing.T, goos string, tr mxTransition, at int, f fault, rec mxRecovery, models map[string]string) string {
	from, to := tr.from, tr.to
	k, r := mxSetup(t, goos, from, tr.restarted, tr.boot)
	if why := k.uncovered(); why != "" {
		return "after the setup: " + why
	}
	l := &mxLeakCheck{k: k}
	closedFrom := closedDsts(from)
	if tr.restarted && (goos == "darwin" || tr.boot) {
		closedFrom = nil // the utun went with the daemon, its halves too
	}
	for _, d := range closedDsts(to) {
		if slices.Contains(closedFrom, d) {
			l.armed = append(l.armed, d)
		} else {
			l.pending = append(l.pending, d)
		}
	}
	// macOS: when the tunnel's addresses change its routes are removed
	// with the old address and installed again with the new (the OS ties
	// a route to the interface's address), so the exit node's halves are
	// briefly out: a known window (plan 3 row 170), not checked.
	l.off = goos == "darwin" && !from.close && !to.close && !slices.Equal(from.cfg.Addresses, to.cfg.Addresses)
	l.step("after the setup")
	k.afterStep = func() { l.step(fmt.Sprintf("during %s", to.name)) }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	k.arm(at, f, cancel)
	opErr := mxOp(ctx, r, to)
	k.disarm()
	if f == killBefore || f == killAfter || f == reboot || f == refuseThenKill && k.dead {
		if !k.dead {
			return "the armed kill never came"
		}
		if why := k.uncovered(); why != "" {
			return "at the kill: " + why
		}
	} else if opErr == nil && f != cancelAfter && f != noFault && !(f == refuse && strings.Contains(k.faultCmd, " -D ")) {
		// A refused or unstarted command must fail the call, but for an
		// iptables delete whose check then finds the rule gone (row 169).
		return fmt.Sprintf("%s at call %d: the call succeeded", f, at)
	} else {
		l.step("at rest after the faulted call")
	}
	if rec.restart {
		if !k.dead {
			k.kill()
		}
		if why := k.uncovered(); why != "" {
			return "at the crash: " + why
		}
		k.restart(f == reboot)
		// The TUN went: on macOS its routes did too (no unreachable route
		// there), and after a reboot nothing is closed.
		// What stays closed across the crash: only what Recover keeps
		// (Linux, keepExit), never after a reboot. Otherwise the start is
		// open until the final call closes it again.
		keep := rec.keepExit && goos == "linux" && f != reboot
		l.off = false
		l.rearm(rec.final, keep)
		pending := l.pending
		l.pending = nil
		l.step("after the crash")
		k.afterStep = func() { l.step("during the restart") }
		if err := mxStart(context.Background(), k.j, k.run, rec.keepExit, nil); err != nil {
			return fmt.Sprintf("Recover: %v", err)
		}
		l.pending = pending
		r = deferredWith("", func() (string, error) { return mxDev, nil }, k.j, k.run)
	} else {
		l.rearm(rec.final, true)
	}
	if rec.first != nil {
		k.afterStep = func() { l.step("during " + rec.first.name) }
		if err := mxOp(context.Background(), r, *rec.first); err != nil {
			return fmt.Sprintf("%s failed: %v (the faulted call: %v)", rec.first.name, err, opErr)
		}
		l.rearm(rec.final, true)
	}
	k.afterStep = func() { l.step("during " + rec.final.name) }
	if err := mxOp(context.Background(), r, rec.final); err != nil {
		return fmt.Sprintf("%s failed: %v (the faulted call: %v)", rec.final.name, err, opErr)
	}
	k.afterStep = nil
	if l.err != "" {
		return l.err
	}
	// Whatever the clock armed: the final kernel closes every destination
	// the final config's exit node must carry (review round 3, major 2: a
	// router that never closed one would pass the clock alone).
	for _, d := range closedDsts(rec.final) {
		if k.leaks(d) {
			return fmt.Sprintf("after %s: %s leaves outside the tunnel (kernel %v)", rec.final.name, d, k.items())
		}
	}
	if got, want := k.state(), models[rec.final.name]; got != want {
		return fmt.Sprintf("kernel after %s:\n%s\nwant\n%s", rec.final.name, got, want)
	}
	if why := k.uncovered(); why != "" {
		return "at the end: " + why
	}
	return ""
}

// mxCalls is how many commands (and switch writes) the transition runs
// without a fault.
func mxCalls(t *testing.T, goos string, tr mxTransition) int {
	k, r := mxSetup(t, goos, tr.from, tr.restarted, tr.boot)
	k.arm(0, noFault, nil)
	if err := mxOp(context.Background(), r, tr.to); err != nil {
		t.Fatalf("%s -> %s: %v", tr.from.name, tr.to.name, err)
	}
	return k.calls
}

func runMatrix(t *testing.T, goos string) {
	finals := []mxCfg{mxExit, mxExitLAN, mxOvl, mxDown, mxEmpty, mxClose, mxExitB, mxExitC, mxOvlC}
	if goos == "linux" {
		finals = append(finals, mxSrv, mxExitLANRoute) // forwarding and row 159 are Linux's
	}
	models := map[string]string{}
	for _, c := range finals {
		models[c.name] = mxModel(t, goos, c)
	}
	faults := []fault{killBefore, killAfter, reboot, cancelBefore, cancelAfter, refuse, sigBefore, sigAfter, refuseThenCancel, refuseThenKill}
	cases, failures := 0, map[string]int{}
	var first []string
	for _, tr := range mxTransitions {
		if goos != "linux" && (tr.linuxOnly || tr.from.cfg.Forward.IPv4 || tr.to.cfg.Forward.IPv4) {
			continue
		}
		n := mxCalls(t, goos, tr)
		var recs []mxRecovery
		for _, final := range []mxCfg{tr.to, mxDown, mxClose} {
			recs = append(recs, mxRecovery{final: final})
			for _, keep := range []bool{true, false} {
				recs = append(recs, mxRecovery{restart: true, keepExit: keep, final: final})
			}
		}
		if !tr.to.close { // the next netmap's Set, then Down
			recs = append(recs, mxRecovery{first: &tr.to, final: mxDown}, mxRecovery{restart: true, keepExit: true, first: &tr.to, final: mxDown})
		}
		recs = slices.CompactFunc(recs, func(a, b mxRecovery) bool { return a.String() == b.String() })
		for at := 1; at <= n; at++ {
			for _, f := range faults {
				for _, rec := range recs {
					if !rec.restart && (f == killBefore || f == killAfter || f == reboot || f == refuseThenKill) {
						continue
					}
					cases++
					if why := mxCase(t, goos, tr, at, f, rec, models); why != "" {
						key := fmt.Sprintf("%s->%s(restarted %t, boot %t) %s %s", tr.from.name, tr.to.name, tr.restarted, tr.boot, f, rec)
						if failures[key]++; failures[key] == 1 && len(first) < 25 {
							first = append(first, fmt.Sprintf("%s at call %d: %s", key, at, why))
						}
					}
				}
			}
		}
	}
	t.Logf("%s: %d cases, %d failing kinds", goos, cases, len(failures))
	if len(failures) > 0 {
		t.Errorf("%d of %d kinds fail; first:\n%s", len(failures), cases, strings.Join(first, "\n\n"))
	}
}

func TestP3_DW_7_Matrix_Linux(t *testing.T)  { runMatrix(t, "linux") }
func TestP3_DW_7_Matrix_Darwin(t *testing.T) { runMatrix(t, "darwin") }

// The backstop: a kernel holding an exit node's set-up (each config of
// the matrix) that the journal lost (or never had) is released all the
// same by every path that wants no exit node: a start without one
// (Recover), a never-built deferred router's release, a first Set
// without one, Close.
func TestP3_DW_7_Matrix_LostJournal(t *testing.T) {
	type path struct {
		name     string
		keepExit bool
		final    mxCfg
	}
	paths := []path{{"start without exit, overlay", false, mxOvl}, {"start without exit, down", false, mxDown},
		{"start with exit kept, down", true, mxDown}, {"start with exit kept, release", true, mxEmpty},
		{"start with exit kept, overlay", true, mxOvl}, {"start with exit kept, close", true, mxClose}}
	for _, from := range []mxCfg{mxExit, mxExitLAN, mxExitB} {
		for _, p := range paths {
			t.Run(from.name+"/"+p.name, func(t *testing.T) {
				want := mxModel(t, "linux", p.final)
				k, _ := mxSetup(t, "linux", from, false, false)
				k.kill()
				k.j.es = nil // lost
				k.restart(false)
				if err := mxStart(context.Background(), k.j, k.run, p.keepExit, nil); err != nil {
					t.Fatal(err)
				}
				r := deferredWith("", func() (string, error) { return mxDev, nil }, k.j, k.run)
				if err := mxOp(context.Background(), r, p.final); err != nil {
					t.Fatal(err)
				}
				// The connmark rules and the switch are not exit state and not
				// the backstop's: without the journal they stay (harmless).
				got := slices.DeleteFunc(k.items(), func(it string) bool { return strings.HasPrefix(it, "ipt ") || strings.HasPrefix(it, "sysctl ") })
				for _, d := range mxNet {
					if p.final.name == "overlay" && !k.leaks(d) {
						t.Errorf("%s still goes into the tunnel table", d)
					}
				}
				for _, it := range got {
					if strings.Contains(it, "unreachable") || strings.Contains(it, "throw") || strings.Contains(it, "/0") ||
						p.final.cfg.Routes == nil && strings.HasPrefix(it, "rule ") {
						t.Errorf("exit state left: %q (kernel %v, want %s)", it, k.items(), want)
					}
				}
			})
		}
	}
}

// A damaged journal (review round 3, major 1): the daemon killed at each
// command of each Linux transition, its journal then unreadable, started
// again (after a crash or a reboot, the exit node kept or not): Recover
// fails, and the first release (Down, the exit node deselected, an empty
// config, Close) still takes the exit node's rule and table 5270 away,
// and says the journal is damaged.
func TestP3_DW_7_Matrix_CorruptJournal(t *testing.T) {
	cases := 0
	for _, tr := range mxTransitions {
		n := mxCalls(t, "linux", tr)
		for at := 0; at <= n; at++ { // 0: killed at rest after the transition
			for _, boot := range []bool{false, true} {
				for _, keep := range []bool{true, false} {
					for _, final := range []mxCfg{mxDown, mxEmpty, mxOvl, mxClose} {
						cases++
						name := fmt.Sprintf("%s->%s(restarted %t) killed at %d, boot %t, keepExit %t, %s", tr.from.name, tr.to.name, tr.restarted, at, boot, keep, final.name)
						k, r := mxSetup(t, "linux", tr.from, tr.restarted, tr.boot)
						k.arm(at, killBefore, nil)
						_ = mxOp(context.Background(), r, tr.to) // drop: the kill (or nothing at 0) is the point
						k.disarm()
						k.kill()
						k.j.loadErr = errors.New("osjournal: memory is corrupt")
						k.restart(boot)
						if err := mxStart(context.Background(), k.j, k.run, keep, nil); err == nil {
							t.Errorf("%s: Recover over a damaged journal did not fail", name)
						}
						r = deferredWith("", func() (string, error) { return mxDev, nil }, k.j, k.run)
						if err := mxOp(context.Background(), r, final); err == nil || !strings.Contains(err.Error(), "is corrupt") {
							t.Errorf("%s: %v, want the damaged journal named", name, err)
						}
						for _, it := range k.items() {
							if strings.HasPrefix(it, "rule ") || strings.HasPrefix(it, "route 5270 ") {
								t.Errorf("%s: exit state left: %q (kernel %v)", name, it, k.items())
							}
						}
						for _, d := range mxNet {
							if !k.leaks(d) {
								t.Errorf("%s: %s still goes into the tunnel table", name, d)
							}
						}
					}
				}
			}
		}
	}
	t.Logf("%d cases", cases)
}

// Recover itself faulted (review round 3, gap 7): each of its commands
// killed, cut short, refused or the host rebooted there; the daemon
// warns and goes on (run.go), or is started again and recovers once
// more; then its first config. The kernel ends as the model, the journal
// covering it at every stop.
func TestP3_DW_7_Matrix_RecoverFaults(t *testing.T) {
	cases, failures := 0, 0
	for _, goos := range []string{"linux", "darwin"} {
		models, finals := map[string]string{}, []mxCfg{mxExit, mxExitLAN, mxOvl, mxDown, mxClose}
		if goos == "linux" {
			finals = append(finals, mxSrv)
		}
		for _, c := range finals {
			models[c.name] = mxModel(t, goos, c)
		}
		for _, from := range []mxCfg{mxExit, mxExitLAN, mxExitB, mxSrv} {
			if goos != "linux" && from.cfg.Forward.IPv4 {
				continue
			}
			for _, keep := range []bool{true, false} {
				setup := func() *fakeKernel {
					k, _ := mxSetup(t, goos, from, false, false)
					k.kill()
					k.restart(false)
					return k
				}
				k := setup()
				k.arm(0, noFault, nil)
				if err := mxStart(context.Background(), k.j, k.run, keep, nil); err != nil {
					t.Fatal(err)
				}
				n := k.calls
				for at := 1; at <= n; at++ {
					for _, f := range []fault{killBefore, killAfter, reboot, cancelBefore, cancelAfter, refuse, sigAfter} {
						for _, final := range finals {
							cases++
							why := func() string {
								k := setup()
								ctx, cancel := context.WithCancel(context.Background())
								defer cancel()
								k.arm(at, f, cancel)
								_ = mxStart(ctx, k.j, k.run, keep, nil) // drop: the daemon warns and goes on
								k.disarm()
								if why := k.uncovered(); why != "" {
									return "after Recover: " + why
								}
								if k.dead {
									k.restart(f == reboot)
									_ = mxStart(context.Background(), k.j, k.run, keep, nil) // drop: as above
								}
								r := deferredWith("", func() (string, error) { return mxDev, nil }, k.j, k.run)
								if err := mxOp(context.Background(), r, final); err != nil {
									return fmt.Sprintf("%s: %v", final.name, err)
								}
								for _, d := range closedDsts(final) {
									if k.leaks(d) {
										return fmt.Sprintf("%s leaves outside the tunnel (kernel %v)", d, k.items())
									}
								}
								if got, want := k.state(), models[final.name]; got != want {
									return fmt.Sprintf("kernel:\n%s\nwant\n%s", got, want)
								}
								return k.uncovered()
							}()
							if why != "" {
								if failures++; failures <= 10 {
									t.Errorf("%s %s keepExit %t, %s at Recover's call %d, then %s: %s", goos, from.name, keep, f, at, final.name, why)
								}
							}
						}
					}
				}
			}
		}
	}
	t.Logf("%d cases, %d failing", cases, failures)
}

// mxStart is a daemon's start over k: Recover, then (the TUN now this
// process's) the backstop, as cmd/lochnessd runs them.
func mxStart(ctx context.Context, j journal, run runner, keepExit bool, logf lf.Func) error {
	err := recoverWith(ctx, j, run, keepExit, logf)
	recoverBackstop(ctx, run, keepExit, logf)
	return err
}

// Fix round 3, plan row 191 (the lab's static-mesh failure): daemon A
// holds the TUN; daemon B (`lochnessd --tun=<A's> --state <its own>
// --static-peers=<file>`) recovers its empty journal, makes its router
// (osRouter: Backstop, then a deferred router whose TUN lookup fails, as
// B's TUN is never made), has its data plane refused the busy TUN (the
// reconciler's router Set fails on the lookup, its release sets the
// router empty), and stops (Close). A's kernel stays as it was. At
// 2228225 B's Close ran the backstop and took A's rule and table 5270.
func TestP3RW3_RefusedDaemonNeverReleases(t *testing.T) {
	for _, a := range []mxCfg{mxOvl, mxExit, mxExitLAN, mxSrv} {
		for _, keep := range []bool{false, true} {
			k, _ := mxSetup(t, "linux", a, false, false)
			before := k.state()
			bj := &memJournal{}
			if err := recoverWith(bg, bj, k.run, keep, nil); err != nil {
				t.Fatal(err)
			}
			if !heldElsewhere(mxDev) {
				t.Fatal("A's TUN is not taken for another process's: B's Backstop would run")
			}
			b := deferredWith(mxDev, func() (string, error) { return "", errors.New("wgdevice: TUN device not created yet") }, bj, k.run)
			static := core.RouterConfig{Addresses: mxB, Routes: pfxs("100.64.0.1/32")}
			if err := b.Set(bg, static); err == nil {
				t.Fatal("B's Set without a TUN succeeded")
			}
			for _, op := range []func() error{func() error { return b.Set(bg, core.RouterConfig{}) }, func() error { return b.Close(bg) }} {
				if err := op(); err != nil {
					t.Fatal(err)
				}
			}
			if got := k.state(); got != before {
				t.Errorf("A %s, B keepExit %t: A's kernel\n%s\nbecame\n%s", a.name, keep, before, got)
			}
		}
	}
	// With no interface of that name (nobody holds the TUN), the release
	// runs as before: a crashed run's rule and table go (row 168).
	k, _ := mxSetup(t, "linux", mxExit, false, false)
	k.kill()
	k.j.es = nil
	k.restart(false)
	k.hasDev = false
	d := deferredWith(mxDev, func() (string, error) { return "", errors.New("not created yet") }, k.j, k.run)
	if err := d.Close(bg); err != nil {
		t.Fatal(err)
	}
	for _, it := range k.items() {
		if strings.HasPrefix(it, "rule ") || strings.HasPrefix(it, "route 5270 ") {
			t.Errorf("free TUN name: %q left", it)
		}
	}
}

// Plan 3 row 197: a --tun=userspace daemon B (no host lock, its own
// state dir) that is refused or stops before its netstack TUN exists
// (name fails) releases nothing: A's kernel, rule and table 5270
// included, is unchanged whatever A runs, and the exported Backstop does
// nothing for a userspace TUN. (On f8b30e9 B's Close ran the backstop.)
func TestP3_197_UserspaceDaemonNeverReleases(t *testing.T) {
	for _, a := range []mxCfg{mxOvl, mxExit, mxExitLAN, mxSrv} {
		k, _ := mxSetup(t, "linux", a, false, false)
		before := k.state()
		b := deferredWith(Userspace, func() (string, error) { return "", errors.New("wgdevice: TUN device not created yet") }, &memJournal{}, k.run)
		for _, op := range []func() error{func() error { return b.Set(bg, core.RouterConfig{}) }, func() error { return b.Close(bg) }} {
			if err := op(); err != nil {
				t.Fatal(err)
			}
		}
		if got := k.state(); got != before {
			t.Errorf("A %s: A's kernel\n%s\nbecame\n%s", a.name, before, got)
		}
	}
	withGOOS(t, "linux")
	var logs []string
	Backstop(bg, Userspace, false, func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) })
	if len(logs) != 0 {
		t.Fatalf("Backstop(userspace) logged %q (it ran)", logs)
	}
}

// Fix round 3 (the lab's static-mesh report): daemon A is up (each
// config); daemon B starts on its own state dir (an empty journal), is
// refused the TUN and exits. What B ran before the TUN (Recover, with an
// exit node kept or not) leaves A's kernel as it was: its rule and table
// 5270 included. The backstop is not Recover's (Backstop, after the TUN).
func TestP3RW3_SecondDaemonLeavesTheRunningOnesRoutes(t *testing.T) {
	for _, a := range []mxCfg{mxOvl, mxExit, mxExitLAN, mxSrv} {
		for _, keep := range []bool{false, true} {
			k, _ := mxSetup(t, "linux", a, false, false)
			before := k.state()
			if err := recoverWith(context.Background(), &memJournal{}, k.run, keep, nil); err != nil {
				t.Fatal(err)
			}
			if got := k.state(); got != before {
				t.Errorf("A %s, B keepExit %t: A's kernel\n%s\nbecame\n%s", a.name, keep, before, got)
			}
		}
	}
}
