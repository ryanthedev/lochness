package osrouter

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/platform/osjournal"
)

// memJournal is a journal in memory. A kill freezes it: what it held
// then is what the next run finds.
type memJournal struct {
	es      []osjournal.Entry
	frozen  bool
	loadErr error // set: the journal is damaged (every Load fails)
}

func (m *memJournal) Load() ([]osjournal.Entry, error) {
	if m.loadErr != nil {
		return nil, m.loadErr
	}
	return slices.Clone(m.es), nil
}
func (m *memJournal) Path() string { return "memory" }
func (m *memJournal) Save(es []osjournal.Entry) error {
	if !m.frozen {
		m.es = slices.Clone(es)
	}
	return nil
}

// fault is what the fake kernel does at the command it is armed for.
type fault int

const (
	noFault          fault = iota
	killBefore             // the daemon dies before the command runs
	killAfter              // the daemon dies after the command ran
	reboot                 // the host goes down before the command runs: the kernel is empty after
	cancelBefore           // the ctx is cancelled before the command runs (it fails, not run)
	cancelAfter            // the ctx is cancelled while the command runs (it ran, its result is lost)
	refuse                 // the command fails, not run, under a live ctx
	sigBefore              // the command is killed by a signal before it acts, the ctx live (errCutShort)
	sigAfter               // the command acts, then is killed by a signal, the ctx live (errCutShort)
	refuseThenCancel       // refused, and the next command (a delete's check, say) is cut short by the ctx after it ran
	refuseThenKill         // refused, and the daemon dies at the next command, after it ran
)

func (f fault) String() string {
	return [...]string{"none", "killBefore", "killAfter", "reboot", "cancelBefore", "cancelAfter", "refuse",
		"sigBefore", "sigAfter", "refuseThenCancel", "refuseThenKill"}[f]
}

type routeKey struct {
	table  string
	p      netip.Prefix
	metric int64
}

type routeVal struct{ typ, dev string } // typ "" is a unicast route on dev

// fakeKernel models what the router's commands change: addresses and
// routes on the TUN (gone with it, and IPv4 routes with its last IPv4
// address), routes in tables, ip rules and iptables rules (duplicates
// counted), and the switches. It answers like ip, iptables, ifconfig and
// route do (and as runCommand reports them): an add of a present entry
// and a del of an absent one fail with their real messages.
type fakeKernel struct {
	t      testing.TB
	goos   string
	dev    string
	hasDev bool
	up     bool
	addrs  map[netip.Prefix]bool
	routes map[routeKey]routeVal
	rules  map[string]int
	ipt    map[string]int
	sys    map[string]string
	orig   map[string]string // the switches before lochness
	tables map[string]bool   // "<table> <family>" that held a route since the boot (a flush of another fails)
	j      *memJournal

	calls    int // commands and switch writes so far
	faultAt  int // the call (1-based) the fault hits, 0: none
	fault    fault
	cancel   context.CancelFunc
	dead     bool
	faultCmd string // the command the fault hit
	// afterStep, when set, runs after every command that ran.
	afterStep func()
}

func newFakeKernel(t testing.TB, goos, dev string) *fakeKernel {
	k := &fakeKernel{t: t, goos: goos, dev: dev, hasDev: true, j: &memJournal{}}
	k.wipe()
	return k
}

// wipe empties the kernel (a boot): only the TUN, new and down.
func (k *fakeKernel) wipe() {
	k.addrs, k.routes, k.rules, k.ipt, k.tables = map[netip.Prefix]bool{}, map[routeKey]routeVal{}, map[string]int{}, map[string]int{}, map[string]bool{}
	// IPv6 forwarding on before lochness: the saved value must be the
	// one put back.
	k.orig = map[string]string{sysctlIPv4: "0", sysctlIPv6: "1", sysctlSrcValidMark: "0"}
	k.sys = maps.Clone(k.orig)
	k.up = false
	if k.goos == "darwin" {
		// The host's LAN on its uplink (not the TUN's: items ignores it),
		// so a LAN destination leaks unless the TUN's halves win.
		for _, p := range []string{"192.168.1.0/24", "fd00:1::/64"} {
			k.routes[routeKey{"main", netip.MustParsePrefix(p), 0}] = routeVal{dev: "en0"}
		}
	}
}

// install points the router's package seams (switches, interfaces) at k.
func (k *fakeKernel) install(t testing.TB) {
	withGOOS(t.(*testing.T), k.goos)
	oldR, oldW, oldI := sysRead, sysWrite, ifaceExists
	sysRead = func(path string) ([]byte, error) {
		v, ok := k.sys[path]
		if !ok {
			return nil, fmt.Errorf("open %s: no such file", path)
		}
		return []byte(v + "\n"), nil
	}
	sysWrite = func(path string, b []byte) error {
		return k.step("write "+path, func() error {
			k.sys[path] = strings.TrimSpace(string(b))
			return nil
		})
	}
	ifaceExists = func(name string) bool { return name == k.dev && k.hasDev }
	t.Cleanup(func() { sysRead, sysWrite, ifaceExists = oldR, oldW, oldI })
}

// arm makes call n (1-based, counted from now) hit f; cancel is the ctx's.
func (k *fakeKernel) arm(n int, f fault, cancel context.CancelFunc) {
	k.calls, k.faultAt, k.fault, k.cancel = 0, n, f, cancel
}

func (k *fakeKernel) disarm() { k.faultAt, k.fault = 0, noFault }

// kill stops the daemon: the journal keeps what it holds now and the
// kernel no longer changes.
func (k *fakeKernel) kill() {
	k.dead, k.j.frozen = true, true
}

// restart is the daemon started again after a kill (or a reboot): its
// TUN went with it (and, after a reboot, everything else); a new one of
// the same name exists, down.
func (k *fakeKernel) restart(boot bool) {
	k.dead, k.j.frozen = false, false
	if boot {
		k.wipe()
		return
	}
	k.dropDev()
	k.up = false
}

// dropDev removes the TUN's addresses and its routes.
func (k *fakeKernel) dropDev() {
	clear(k.addrs)
	maps.DeleteFunc(k.routes, func(_ routeKey, v routeVal) bool { return v.dev == k.dev })
}

func (k *fakeKernel) run(ctx context.Context, argv []string) error {
	cmd := strings.Join(argv, " ")
	if k.dead {
		return fmt.Errorf("%s: signal: killed (%w)", cmd, errCutShort)
	}
	if ctx.Err() != nil { // exec.CommandContext does not start it
		return fmt.Errorf("%s: %w", cmd, ctx.Err())
	}
	return k.step(cmd, func() error { return k.apply(argv) })
}

// step runs do (one command's effect) with the armed fault.
func (k *fakeKernel) step(cmd string, do func() error) error {
	if k.dead {
		return fmt.Errorf("%s: signal: killed (%w)", cmd, errCutShort)
	}
	k.calls++
	f := noFault
	if k.calls == k.faultAt {
		f, k.faultCmd = k.fault, cmd
	}
	switch f {
	case killBefore, reboot:
		k.kill()
		return fmt.Errorf("%s: signal: killed (%w)", cmd, errCutShort)
	case cancelBefore:
		k.cancel()
		return fmt.Errorf("%s: signal: killed (%w)", cmd, context.Canceled)
	case refuse:
		return fmt.Errorf("%s: exit status 1: boom", cmd)
	case refuseThenCancel, refuseThenKill:
		k.faultAt, k.fault = k.calls+1, map[fault]fault{refuseThenCancel: cancelAfter, refuseThenKill: killAfter}[f]
		return fmt.Errorf("%s: exit status 1: boom", cmd)
	case sigBefore:
		return fmt.Errorf("%s: signal: killed (%w)", cmd, errCutShort)
	}
	err := do()
	switch f {
	case sigAfter:
		return fmt.Errorf("%s: signal: killed (%w)", cmd, errCutShort)
	case killAfter:
		k.kill()
		return fmt.Errorf("%s: signal: killed (%w)", cmd, errCutShort)
	case cancelAfter:
		k.cancel()
		return fmt.Errorf("%s: signal: killed (%w)", cmd, context.Canceled)
	}
	if k.afterStep != nil {
		k.afterStep()
	}
	if err != nil {
		return fmt.Errorf("%s: exit status %w", cmd, err)
	}
	return nil
}

func failed(code int, msg string) error { return fmt.Errorf("%d: %s", code, msg) }

// apply is one command's effect on the kernel.
func (k *fakeKernel) apply(argv []string) error {
	switch argv[0] {
	case "ip":
		return k.ip(argv[1:])
	case "iptables", "ip6tables":
		return k.iptables(argv)
	case "ifconfig":
		return k.ifconfig(argv[1:])
	case "route":
		return k.bsdRoute(argv[1:])
	}
	k.t.Fatalf("fake kernel: unknown command %q", argv)
	return nil
}

func (k *fakeKernel) needDev(dev string) error {
	if dev != k.dev || !k.hasDev {
		return failed(1, fmt.Sprintf("Cannot find device %q", dev))
	}
	return nil
}

func (k *fakeKernel) ip(a []string) error {
	fam := ""
	if a[0] == "-4" || a[0] == "-6" {
		fam, a = a[0], a[1:]
	}
	switch a[0] {
	case "link": // link set dev X up
		if err := k.needDev(a[3]); err != nil {
			return err
		}
		k.up = true
		return nil
	case "addr": // addr replace|del P dev X
		if err := k.needDev(a[4]); err != nil {
			return err
		}
		p := netip.MustParsePrefix(a[2])
		if a[1] == "replace" {
			k.addrs[p] = true
			return nil
		}
		if !k.addrs[p] {
			return failed(2, "RTNETLINK answers: Cannot assign requested address")
		}
		k.delAddr(p)
		return nil
	case "rule": // -4|-6 rule add|del <spec>
		key := fam + " " + strings.Join(a[2:], " ")
		if a[1] == "add" {
			if k.rules[key] > 0 {
				return failed(2, "RTNETLINK answers: File exists")
			}
			k.rules[key]++
			return nil
		}
		if k.rules[key] == 0 {
			return failed(2, "RTNETLINK answers: No such file or directory")
		}
		k.rules[key]--
		return nil
	case "route":
		return k.ipRoute(fam, a[1], a[2:])
	}
	k.t.Fatalf("fake kernel: ip %q", a)
	return nil
}

// ipRoute is ip route replace|del [type] P [dev D] [table T] [metric M],
// or flush table T [type X] (a family given).
func (k *fakeKernel) ipRoute(fam, op string, a []string) error {
	typ := ""
	if a[0] == "unreachable" || a[0] == "throw" {
		typ, a = a[0], a[1:]
	}
	var p netip.Prefix
	if op != "flush" {
		p, a = netip.MustParsePrefix(a[0]), a[1:]
	}
	kv := map[string]string{"table": "main"}
	for i := 0; i+1 < len(a); i += 2 {
		kv[a[i]] = a[i+1]
	}
	if op == "flush" {
		if fam == "" {
			k.t.Fatalf("fake kernel: a flush without a family flushes IPv4 only")
		}
		if !k.tables[kv["table"]+" "+fam] {
			return failed(2, "Error: ipv4: FIB table does not exist.\nFlush terminated")
		}
		if t := kv["type"]; t == "unicast" {
			typ = ""
		} else {
			typ = t
		}
		maps.DeleteFunc(k.routes, func(rk routeKey, v routeVal) bool {
			return rk.table == kv["table"] && rk.p.Addr().Is4() == (fam == "-4") && (kv["type"] == "" || v.typ == typ)
		})
		return nil
	}
	metric := int64(0)
	if p.Addr().Is6() {
		metric = 1024
	}
	if m, ok := kv["metric"]; ok {
		metric, _ = strconv.ParseInt(m, 10, 64)
	}
	rk, rv := routeKey{kv["table"], p, metric}, routeVal{typ, kv["dev"]}
	if op == "replace" {
		if typ == "" {
			if err := k.needDev(rv.dev); err != nil {
				return err
			}
		}
		k.routes[rk] = rv
		f := "-6"
		if p.Addr().Is4() {
			f = "-4"
		}
		k.tables[rk.table+" "+f] = true
		return nil
	}
	if got, ok := k.routes[rk]; !ok || got.typ != typ || rv.dev != "" && got.dev != rv.dev {
		return failed(2, "RTNETLINK answers: No such process")
	}
	delete(k.routes, rk)
	return nil
}

// delAddr removes p. With the TUN's last IPv4 address Linux drops its
// IPv4 routes (fib_disable_ip); macOS is taken to drop every route of
// the TUN with its last address (routes are tied to an address).
func (k *fakeKernel) delAddr(p netip.Prefix) {
	delete(k.addrs, p)
	last := true
	for a := range k.addrs {
		last = last && (k.goos == "linux" && a.Addr().Is4() != p.Addr().Is4())
	}
	if last && (k.goos == "darwin" || p.Addr().Is4()) {
		maps.DeleteFunc(k.routes, func(rk routeKey, v routeVal) bool {
			return v.dev == k.dev && (k.goos == "darwin" || rk.p.Addr().Is4())
		})
	}
}

func (k *fakeKernel) iptables(argv []string) error {
	i := slices.IndexFunc(argv, func(s string) bool { return s == "-C" || s == "-I" || s == "-D" })
	key := strings.Join(slices.Delete(slices.Clone(argv), i, i+1), " ")
	switch argv[i] {
	case "-C":
		if k.ipt[key] == 0 {
			return fmt.Errorf("1 (%w)", errNoRule) // as runCommand marks it
		}
	case "-I":
		k.ipt[key]++
	default:
		if k.ipt[key] == 0 {
			return failed(1, "iptables: Bad rule (does a matching rule exist in that chain?).")
		}
		k.ipt[key]--
	}
	return nil
}

// ifconfig is "D up", "D inet|inet6 P A" (add) or "D inet|inet6 P -alias".
func (k *fakeKernel) ifconfig(a []string) error {
	if err := k.needDev(a[0]); err != nil {
		return err
	}
	if a[1] == "up" {
		k.up = true
		return nil
	}
	p := netip.MustParsePrefix(a[2])
	if a[3] != "-alias" {
		k.addrs[p] = true
		return nil
	}
	if !k.addrs[p] {
		return failed(1, "ifconfig: ioctl (SIOCDIFADDR): Can't assign requested address")
	}
	k.delAddr(p)
	return nil
}

// bsdRoute is route [-q] -n add|delete -inet|-inet6 P -iface D; -q hides
// the reason of a failure.
func (k *fakeKernel) bsdRoute(a []string) error {
	quiet := a[0] == "-q"
	a = slices.DeleteFunc(slices.Clone(a), func(s string) bool { return s == "-q" || s == "-n" })
	p := netip.MustParsePrefix(a[2])
	rk := routeKey{"main", p, 0}
	msg := ""
	switch {
	case a[0] == "add" && k.needDev(a[4]) != nil:
		msg = "route: writing to routing socket: Network is down"
	case a[0] == "add" && k.routes[rk] != (routeVal{}):
		msg = "route: writing to routing socket: File exists"
	case a[0] == "add":
		k.routes[rk] = routeVal{dev: a[4]}
	case k.routes[rk].dev != a[4]:
		msg = "route: writing to routing socket: not in table"
	default:
		delete(k.routes, rk)
	}
	if msg == "" {
		return nil
	}
	if quiet {
		msg = ""
	}
	return failed(1, msg)
}

// items is what the kernel holds that lochness put there, one string each
// (journalItem's form), duplicates repeated.
func (k *fakeKernel) items() []string {
	var out []string
	for p := range k.addrs {
		out = append(out, "addr "+p.String())
	}
	for rk, v := range k.routes {
		if v.typ == "" && v.dev != k.dev {
			continue
		}
		out = append(out, strings.TrimSpace("route "+rk.table+" "+rk.p.String()+" "+v.typ))
	}
	for key, n := range k.rules {
		for range n {
			out = append(out, "rule "+key[:2])
		}
	}
	for key, n := range k.ipt {
		for range n {
			out = append(out, "ipt "+key)
		}
	}
	for path, v := range k.sys {
		if v != k.orig[path] {
			out = append(out, "sysctl "+path)
		}
	}
	slices.Sort(out)
	return out
}

// journalItem is the kernel item journal entry e covers.
func (k *fakeKernel) journalItem(e osjournal.Entry) string {
	table := "5270"
	if k.goos == "darwin" {
		table = "main"
	}
	fam := "-4"
	if e.Prefix.Addr().Is6() {
		fam = "-6"
	}
	switch e.Kind {
	case kindAddr:
		return "addr " + e.Prefix.String()
	case kindRoute:
		return "route " + table + " " + e.Prefix.String()
	case kindUnreachable:
		return "route 5270 " + e.Prefix.String() + " unreachable"
	case kindThrow:
		return "route 5270 " + e.Prefix.String() + " throw"
	case kindExitRule:
		return "rule " + fam
	case kindSysctl:
		return "sysctl " + e.Path
	}
	argv := ruleArgv("-I", e)
	i := slices.Index(argv, "-I")
	return "ipt " + strings.Join(slices.Delete(argv, i, i+1), " ")
}

// uncovered is why the journal does not cover every item the kernel
// holds, each switch with its value from before lochness ("" when it
// does).
func (k *fakeKernel) uncovered() string {
	covered := map[string]bool{}
	for _, e := range k.j.es {
		covered[k.journalItem(e)] = true
		if e.Kind == kindSysctl && e.Value != k.orig[e.Path] {
			return fmt.Sprintf("the journal saved %s=%s, it was %s", e.Path, e.Value, k.orig[e.Path])
		}
	}
	for _, it := range k.items() {
		if !covered[it] {
			return fmt.Sprintf("the kernel holds %q, which the journal does not", it)
		}
	}
	return ""
}

// leaks reports whether an unmarked packet to dst leaves outside the
// tunnel: Linux follows the policy rule to table 5270 (a throw, a miss
// or no rule fall to the main table: the uplink); macOS takes the
// longest match among the TUN's routes over the host's default.
func (k *fakeKernel) leaks(dst netip.Addr) bool {
	var best routeKey
	var bestV routeVal
	found := false
	for rk, v := range k.routes {
		if !rk.p.Contains(dst) || k.goos == "linux" && rk.table != "5270" {
			continue
		}
		if !found || rk.p.Bits() > best.p.Bits() || rk.p.Bits() == best.p.Bits() && rk.metric < best.metric {
			best, bestV, found = rk, v, true
		}
	}
	if k.goos == "linux" {
		fam := "-4"
		if dst.Is6() {
			fam = "-6"
		}
		ruled := false
		for key, n := range k.rules {
			ruled = ruled || n > 0 && strings.HasPrefix(key, fam+" ")
		}
		if !ruled || !found {
			return true
		}
		return bestV.typ == "throw" || bestV.typ == "" && (bestV.dev != k.dev || !k.hasDev)
	}
	return !found || bestV.dev != k.dev
}

// state is the kernel for comparison.
func (k *fakeKernel) state() string {
	return fmt.Sprintf("items %v\nswitches %v", k.items(), k.sys)
}
