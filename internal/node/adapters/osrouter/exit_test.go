package osrouter

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/osjournal"
)

var exitRoutes = pfxs("100.64.0.0/10", "0.0.0.0/0", "::/0")

// fakeSrcValidMark adds src_valid_mark, set to v, to the fake /proc.
func fakeSrcValidMark(t *testing.T, root, v string) {
	t.Helper()
	p := filepath.Join(root, sysctlSrcValidMark)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(v+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

const (
	saveV4    = "iptables -w -t mangle %s OUTPUT -m mark --mark 0x2000000/0x2000000 -j CONNMARK --save-mark --nfmask 0x2000000 --ctmask 0x2000000"
	restoreV4 = "iptables -w -t mangle %s PREROUTING -m connmark --mark 0x2000000/0x2000000 -j CONNMARK --restore-mark --nfmask 0x2000000 --ctmask 0x2000000"
	saveV6    = "ip6tables -w -t mangle %s OUTPUT -m mark --mark 0x2000000/0x2000000 -j CONNMARK --save-mark --nfmask 0x2000000 --ctmask 0x2000000"
	restoreV6 = "ip6tables -w -t mangle %s PREROUTING -m connmark --mark 0x2000000/0x2000000 -j CONNMARK --restore-mark --nfmask 0x2000000 --ctmask 0x2000000"
	ruleV4    = "ip -4 rule %s not fwmark 0x2000000/0x2000000 table 5270 priority 5270"
	ruleV6    = "ip -6 rule %s not fwmark 0x2000000/0x2000000 table 5270 priority 5270"
	unreachV4 = "ip route %s unreachable 0.0.0.0/0 table 5270 metric 4294967295"
	unreachV6 = "ip route %s unreachable ::/0 table 5270 metric 4294967295"
)

func op(format, o string) string { return strings.Replace(format, "%s", o, 1) }

// DW-7.3 / review majors 2 and 8a, row 134 (Linux, fake runner): every
// tunnel route goes into lochness's table, never the main one (whose
// default route stays the host's), behind a policy rule per family that
// takes only unmarked packets, so marked daemon sockets reach the uplink
// even through an accepted subnet route or a default route. The mark is
// saved and restored (connmark) and src_valid_mark is on while the table
// has routes. With an exit node chosen the table holds an unreachable
// default per family (fail closed when the TUN's routes are gone). All
// of it goes in before the routes and out after them: the rule first,
// then connmark, the switch last.
func TestP3_DW_7_3_LinuxExitRouting(t *testing.T) {
	root := fakeProc(t, "0", "0")
	r, rec, j := fwdRouter(t)
	rec.hideTable = false
	mustSet(t, r, core.RouterConfig{Addresses: tunAddrs, Routes: exitRoutes})
	wantCmds(t, rec.take()[3:], // after the link and addresses
		op(saveV4, "-C"), op(saveV4, "-I"), op(restoreV4, "-C"), op(restoreV4, "-I"), op(unreachV4, "replace"),
		op(saveV6, "-C"), op(saveV6, "-I"), op(restoreV6, "-C"), op(restoreV6, "-I"), op(unreachV6, "replace"),
		op(ruleV4, "add"), op(ruleV6, "add"),
		"ip route replace 100.64.0.0/10 dev lochness0 table 5270",
		"ip route replace 0.0.0.0/0 dev lochness0 table 5270", "ip route replace ::/0 dev lochness0 table 5270")
	if v := switchValue(t, root, sysctlSrcValidMark); v != "1" {
		t.Fatalf("src_valid_mark = %s", v)
	}
	kinds := strings.Join(journalKinds(t, j), "\n")
	for _, want := range []string{"route lochness0 0.0.0.0/0", "route lochness0 ::/0", "sysctl net/ipv4/conf/all/src_valid_mark=0",
		"mark-save  0.0.0.0/0", "mark-restore  ::/0", "exit-rule  0.0.0.0/0", "exit-rule  ::/0", "exit-unreachable  0.0.0.0/0", "exit-unreachable  ::/0"} {
		if !strings.Contains(kinds, want) {
			t.Fatalf("journal %q lacks %q", kinds, want)
		}
	}
	mustSet(t, r, core.RouterConfig{Addresses: tunAddrs, Routes: exitRoutes})
	if c := rec.take(); len(c) != 0 {
		t.Fatalf("a repeated Set ran %q", c)
	}
	// The exit node cleared: its routes go, then the unreachable defaults;
	// the overlay keeps the table, its rule, connmark and the switch.
	mustSet(t, r, core.RouterConfig{Addresses: tunAddrs, Routes: exitRoutes[:1]})
	// Then the backstop: the unreachable defaults and throws, whatever is
	// held (exit.go).
	wantCmds(t, rec.take(), slices.Concat([]string{"ip route del 0.0.0.0/0 dev lochness0 table 5270", "ip route del ::/0 dev lochness0 table 5270",
		op(ruleV6, "del"), op(unreachV4, "del"), op(unreachV6, "del"), op(restoreV6, "-D"), op(saveV6, "-D")}, backstopExit)...)
	if v := switchValue(t, root, sysctlSrcValidMark); v != "1" {
		t.Fatalf("src_valid_mark with the overlay left = %s", v)
	}
	// No routes: the rule, then connmark, then the switch back.
	mustSet(t, r, core.RouterConfig{Addresses: tunAddrs})
	wantCmds(t, rec.take(), slices.Concat([]string{"ip route del 100.64.0.0/10 dev lochness0 table 5270", op(ruleV4, "del"), op(restoreV4, "-D"), op(saveV4, "-D")}, backstopAll)...)
	if v := switchValue(t, root, sysctlSrcValidMark); v != "0" {
		t.Fatalf("src_valid_mark after = %s", v)
	}
	if kinds := journalKinds(t, j); len(kinds) != 2 {
		t.Fatalf("journal after %q", kinds)
	}
}

// Review major 8a: a teardown that fails half way never leaves the
// policy rule (and the table's routes) behind with src_valid_mark off or
// connmark gone: the rule goes first, and a failure there stops the rest.
func TestP3F_8a_TeardownOrder(t *testing.T) {
	root := fakeProc(t, "0", "0")
	r, rec, _ := fwdRouter(t)
	rec.hideTable = false
	mustSet(t, r, core.RouterConfig{Addresses: tunAddrs, Routes: pfxs("100.64.0.0/10")})
	rec.take()
	rec.failOn = []string{"rule del"}
	if err := r.Set(bg, core.RouterConfig{Addresses: tunAddrs}); err == nil {
		t.Fatal("a failing rule removal was not reported")
	}
	got := rec.take()
	if last := got[len(got)-1]; !strings.Contains(last, "rule del") {
		t.Fatalf("commands after the failing rule removal: %q", got)
	}
	if v := switchValue(t, root, sysctlSrcValidMark); v != "1" {
		t.Fatalf("src_valid_mark %s with the rule still in", v)
	}
	rec.failOn = nil
	// Close (keeps going after failures) follows the same order.
	rec.failOn = []string{"-D PREROUTING"}
	if err := r.Close(bg); err == nil {
		t.Fatal("Close hid a failure")
	}
	got = rec.take()
	if i, k := slices.IndexFunc(got, func(c string) bool { return strings.Contains(c, "rule del") }), slices.IndexFunc(got, func(c string) bool { return strings.Contains(c, "-D OUTPUT") }); i < 0 || k < i {
		t.Fatalf("Close's order %q", got)
	}
}

// ipRuleRunner answers ip rule and table route commands with err (nil
// for the others).
type ipRuleRunner struct {
	iptRecorder
	err error
}

func (r *ipRuleRunner) run(ctx context.Context, argv []string) error {
	if c := strings.Join(argv, " "); strings.Contains(c, " rule ") || strings.Contains(c, " unreachable ") || strings.Contains(c, " throw ") {
		r.calls = append(r.calls, c)
		if r.err != nil {
			return r.err
		}
		return trackRule(&r.rules, c)
	}
	return r.iptRecorder.run(ctx, argv)
}

// An ip add of a rule already there ("File exists") and a del of one
// already gone (a rule: "No such file or directory", a route: "No such
// process") succeed; any other failure fails the Set, and is not a
// forwarding failure (no route goes in). Review major 8b: an add cut
// short by ctx may have gone in, so it is journaled all the same and
// removed later.
func TestExitRuleFailures(t *testing.T) {
	fakeProc(t, "0", "0")
	withGOOS(t, "linux")
	rec := &ipRuleRunner{iptRecorder: iptRecorder{present: map[string]bool{}}, err: errors.New("exit status 2: RTNETLINK answers: File exists")}
	j := osjournal.Open(t.TempDir(), "osrouter")
	rr, err := newRouter("lochness0", rec.run, j)
	if err != nil {
		t.Fatal(err)
	}
	r := rr.(*router)
	cfg := core.RouterConfig{Addresses: tunAddrs, Routes: pfxs("0.0.0.0/0")}
	mustSet(t, r, cfg)
	rec.err = errors.New("exit status 2: RTNETLINK answers: No such file or directory")
	mustSet(t, r, core.RouterConfig{Addresses: tunAddrs})
	rec.err = nil
	mustSet(t, r, cfg)
	rec.err = errors.New("exit status 2: RTNETLINK answers: No such process")
	mustSet(t, r, core.RouterConfig{Addresses: tunAddrs})
	rec.err = errors.New("exit status 2: RTNETLINK answers: Operation not permitted")
	rec.take()
	err = r.Set(bg, cfg)
	if err == nil || errors.Is(err, core.ErrForwarding) || !strings.Contains(err.Error(), "Operation not permitted") {
		t.Fatalf("failed rule: %v", err)
	}
	for _, c := range rec.take() {
		if strings.HasPrefix(c, "ip route replace 0.0.0.0/0 dev") {
			t.Fatalf("a default route went in without its rule: %s", c)
		}
	}
	rec.err = nil
	mustSet(t, r, cfg)
	rec.err = errors.New("exit status 2: RTNETLINK answers: Operation not permitted")
	if err := r.Set(bg, core.RouterConfig{Addresses: tunAddrs}); err == nil || !strings.Contains(err.Error(), "Operation not permitted") {
		t.Fatalf("failed del: %v", err)
	}
	if !r.hasForward(osjournal.Entry{Kind: kindExitRule, Prefix: anyIPv4}) {
		t.Fatal("the rule whose del failed was forgotten")
	}
	// A cancelled ctx: the add's "File exists" is not trusted, and the
	// entry is tracked (journaled) though the add failed.
	rec.err = nil
	mustSet(t, r, core.RouterConfig{Addresses: tunAddrs})
	ctx, cancel := context.WithCancel(bg)
	cancel()
	rec.err = errors.New("signal: killed: File exists")
	e := osjournal.Entry{Kind: kindExitRule, Prefix: anyIPv4}
	if err := r.installForward(ctx, e); err == nil {
		t.Fatal("a cut-short add succeeded")
	}
	if !r.hasForward(e) {
		t.Fatal("a cut-short rule add was not tracked: it would leak past the journal")
	}
}

// DW-7.3 (Recover): after a crash the policy rules, connmark, unreachable
// defaults, throws and src_valid_mark are undone, the rule first and the
// switch last, though the TUN (with its routes) is gone. With keepExit
// (the node comes back with an exit node chosen) a blocking table is
// kept, journaled, and the next router takes it over (row 134: no gap
// between the crash and the exit node's routes); without an unreachable
// entry there is nothing to keep.
func TestP3_DW_7_3_RecoverUndoesExitRouting(t *testing.T) {
	root := fakeProc(t, "0", "0")
	if err := os.WriteFile(filepath.Join(root, sysctlSrcValidMark), []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	withGOOS(t, "linux")
	useIfaces(t)
	left := []osjournal.Entry{{Kind: kindRoute, Dev: "lochness0", Prefix: anyIPv4},
		{Kind: kindSysctl, Path: sysctlSrcValidMark, Value: "0"},
		{Kind: kindMarkSave, Prefix: anyIPv4}, {Kind: kindMarkRestore, Prefix: anyIPv4}, {Kind: kindUnreachable, Prefix: anyIPv4},
		{Kind: kindThrow, Prefix: pfxs("192.168.1.0/24")[0]}, {Kind: kindExitRule, Prefix: anyIPv4}, {Kind: kindExitRule, Prefix: anyIPv6}}
	j := osjournal.Open(t.TempDir(), "osrouter")
	seed(t, j, left...)
	rec := &iptRecorder{present: map[string]bool{}}
	var logs logtest.Recorder
	if err := recoverWith(bg, j, rec.run, false, logs.Logf); err != nil {
		t.Fatal(err)
	}
	wantCmds(t, rec.take(), op(ruleV4, "del"), op(ruleV6, "del"), "ip route del throw 192.168.1.0/24 table 5270", op(unreachV4, "del"),
		op(restoreV4, "-D"), op(saveV4, "-D")) // the backstop is Backstop's, after the TUN (fix round 3)
	if v := switchValue(t, root, sysctlSrcValidMark); v != "0" {
		t.Fatalf("src_valid_mark = %s", v)
	}
	if !logs.Has("left 8 routes and addresses: 7 removed, 1 gone with their interface, 0 failed") {
		t.Fatalf("logs %q", logs.Lines())
	}

	// keepExit: the table stays but its LAN throws (fix round 2, F7: DNS
	// is back on the host's resolvers until the exit node's are), the
	// router takes it over.
	seed(t, j, left...)
	if err := recoverWith(bg, j, rec.run, true, logs.Logf); err != nil {
		t.Fatal(err)
	}
	if c := rec.take(); !slices.Equal(c, []string{"ip route del throw 192.168.1.0/24 table 5270"}) || !logs.Has("keeping the tunnel table's 6 entries") {
		t.Fatalf("keepExit ran %q, logs %q", c, logs.Lines())
	}
	if kinds := journalKinds(t, j); len(kinds) != 6 || slices.ContainsFunc(kinds, func(k string) bool { return strings.HasPrefix(k, "lan-throw") }) {
		t.Fatalf("kept %q", kinds)
	}
	rr, err := newRouter("lochness0", rec.run, j)
	if err != nil {
		t.Fatal(err)
	}
	r := rr.(*router)
	cfg := core.RouterConfig{Addresses: tunAddrs, Routes: pfxs("0.0.0.0/0", "::/0"), LAN: pfxs("192.168.1.0/24"), AllowLAN: true}
	mustSet(t, r, cfg)
	for _, c := range rec.take() {
		if strings.Contains(c, "-D ") || strings.Contains(c, " del ") {
			t.Fatalf("the taken-over table was torn down: %s", c)
		}
	}
	// Without an unreachable entry keepExit keeps nothing.
	seed(t, j, left[:4]...)
	if err := recoverWith(bg, j, rec.run, true, logs.Logf); err != nil || len(journalKinds(t, j)) != 0 {
		t.Fatalf("keepExit without a blocking table: %v, kept %q", err, journalKinds(t, j))
	}
	// A journal that cannot be read fails the new router.
	if err := os.WriteFile(j.Path(), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newRouter("lochness0", rec.run, j); err == nil {
		t.Fatal("a corrupt journal was taken over")
	}
}

// Row 134: a router never built (the node did not come up again) gives
// back what Recover kept at its first empty Set or at Close, so the host
// is not left blocked.
func TestDeferredReleasesKeptTable(t *testing.T) {
	fakeProc(t, "0", "0")
	withGOOS(t, "linux")
	j := osjournal.Open(t.TempDir(), "osrouter")
	for _, close := range []bool{false, true} {
		seed(t, j, osjournal.Entry{Kind: kindUnreachable, Prefix: anyIPv4}, osjournal.Entry{Kind: kindExitRule, Prefix: anyIPv4})
		rec := &iptRecorder{present: map[string]bool{}}
		d := deferredWith("", func() (string, error) { return "", errors.New("no TUN") }, j, rec.run)
		var err error
		if close {
			err = d.Close(bg)
		} else {
			err = d.Set(bg, core.RouterConfig{})
		}
		// The kept rule and unreachable default (adopted as uncertain: an
		// idempotent del each), then the backstop.
		if err != nil || len(journalKinds(t, j)) != 0 {
			t.Fatalf("close %v: %v, journal %q", close, err, journalKinds(t, j))
		}
		wantCmds(t, rec.take(), slices.Concat([]string{op(ruleV4, "del"), op(unreachV4, "del")}, backstopAll)...)
	}
	// Rework (third review, finding 2): a release that fails returns the
	// error and keeps what it could not remove in the journal.
	seed(t, j, osjournal.Entry{Kind: kindUnreachable, Prefix: anyIPv4})
	rec := &iptRecorder{present: map[string]bool{}, failOn: []string{"unreachable"}}
	if err := deferredWith("", func() (string, error) { return "", nil }, j, rec.run).Set(bg, core.RouterConfig{}); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("a failing release: %v", err)
	}
	if got := journalKinds(t, j); !slices.Equal(got, []string{"exit-unreachable  0.0.0.0/0"}) {
		t.Fatalf("journal after a failed release %q", got)
	}
	if d := Deferred("", func() (string, error) { return "", nil }, j).(*deferred); d.release == nil {
		t.Fatal("Deferred has no release")
	}
	// A userspace TUN's router is the noop one: its release runs nothing
	// (no ip command for a node that never touches the OS's routing).
	rec = &iptRecorder{present: map[string]bool{}}
	if err := deferredWith("", func() (string, error) { return Userspace, nil }, j, rec.run).Close(bg); err != nil || len(rec.take()) != 0 {
		t.Fatalf("a userspace release: %v", err)
	}
}

// A damaged table entry (a prefix that is not a family, a throw of
// nothing) is refused by Recover.
func TestCheckExitEntries(t *testing.T) {
	for _, e := range []osjournal.Entry{{Kind: kindExitRule, Prefix: pfxs("10.0.0.0/8")[0]}, {Kind: kindMarkSave}, {Kind: kindUnreachable, Prefix: pfxs("10.0.0.0/8")[0]}} {
		if err := checkEntry(e); err == nil || !strings.Contains(err.Error(), "not a family") {
			t.Fatalf("%+v: %v", e, err)
		}
	}
	for _, e := range []osjournal.Entry{{Kind: kindThrow}, {Kind: kindThrow, Prefix: anyIPv4}, {Kind: kindThrow, Prefix: pfxs("192.160.0.0/12")[0]},
		{Kind: kindThrow, Prefix: netip.MustParsePrefix("192.168.1.5/24")}} {
		if err := checkEntry(e); err == nil || !strings.Contains(err.Error(), "not a LAN prefix") {
			t.Fatalf("%+v: %v", e, err)
		}
	}
	if err := checkEntry(osjournal.Entry{Kind: kindMarkRestore, Prefix: anyIPv6}); err != nil {
		t.Fatal(err)
	}
}

// Lead ruling (row 132), Linux: with --exit-node-allow-lan the host's LAN
// prefixes are throw routes in the table (looked up in the main table:
// they stay on the LAN); without it there are none (the LAN goes through
// the exit node with everything else); no exit node, no throws.
func TestP3F_132_LinuxLANThrows(t *testing.T) {
	fakeProc(t, "0", "0")
	r, rec, _ := fwdRouter(t)
	rec.hideTable = false
	lan := pfxs("192.168.1.0/24")
	mustSet(t, r, core.RouterConfig{Addresses: tunAddrs, Routes: pfxs("0.0.0.0/0"), LAN: lan})
	if c := strings.Join(rec.take(), "\n"); strings.Contains(c, "throw") {
		t.Fatalf("throws without allow-LAN: %s", c)
	}
	mustSet(t, r, core.RouterConfig{Addresses: tunAddrs, Routes: pfxs("0.0.0.0/0"), LAN: lan, AllowLAN: true})
	wantCmds(t, rec.take(), "ip route replace throw 192.168.1.0/24 table 5270")
	// Fix round 2 F6: a prefix only starting in a LAN range (public
	// space) is never thrown; an accepted subnet route equal to a LAN
	// prefix wins over its throw (row 159).
	mustSet(t, r, core.RouterConfig{Addresses: tunAddrs, Routes: pfxs("0.0.0.0/0", "192.168.1.0/24"), LAN: pfxs("192.168.1.0/24", "192.160.0.0/12", "10.9.0.0/16"), AllowLAN: true})
	wantCmds(t, rec.take(), "ip route del throw 192.168.1.0/24 table 5270", "ip route replace throw 10.9.0.0/16 table 5270",
		"ip route replace 192.168.1.0/24 dev lochness0 table 5270")
	mustSet(t, r, core.RouterConfig{Addresses: tunAddrs, Routes: pfxs("0.0.0.0/0"), LAN: lan, AllowLAN: true})
	rec.take()
	mustSet(t, r, core.RouterConfig{Addresses: tunAddrs, Routes: pfxs("100.64.0.0/10"), LAN: lan, AllowLAN: true})
	if c := strings.Join(rec.take(), "\n"); !strings.Contains(c, "ip route del throw 192.168.1.0/24 table 5270") {
		t.Fatalf("throws kept with no exit node: %s", c)
	}
}

// macOS: a default route goes in as its two /1 halves, which leave the
// host's default route (and the interface the bypass binds to) in place.
// Lead ruling (row 132): without --exit-node-allow-lan the LAN's prefixes
// go in as halves too (longer than the LAN's on-link route, so the LAN
// goes through the exit node); with it they stay on the LAN.
func TestDarwinDefaultRouteHalves(t *testing.T) {
	r, rec := newTestRouter(t, "darwin", "utun7")
	mustSet(t, r, core.RouterConfig{Addresses: pfxs("100.64.0.1/32"), Routes: exitRoutes, LAN: pfxs("192.168.1.0/24"), AllowLAN: true})
	wantCalls(t, rec, "ifconfig utun7 up", "ifconfig utun7 inet 100.64.0.1/32 100.64.0.1",
		"route -n add -inet 0.0.0.0/1 -iface utun7", "route -n add -inet 100.64.0.0/10 -iface utun7", "route -n add -inet 128.0.0.0/1 -iface utun7",
		"route -n add -inet6 ::/1 -iface utun7", "route -n add -inet6 8000::/1 -iface utun7")
	mustSet(t, r, core.RouterConfig{Addresses: pfxs("100.64.0.1/32"), Routes: exitRoutes, LAN: pfxs("192.168.1.0/24", "192.160.0.0/12")})
	wantCalls(t, rec, "route -n add -inet 192.168.1.0/25 -iface utun7", "route -n add -inet 192.168.1.128/25 -iface utun7")
	mustSet(t, r, core.RouterConfig{Addresses: pfxs("100.64.0.1/32"), Routes: exitRoutes[:1], LAN: pfxs("192.168.1.0/24")})
	wantCalls(t, rec, "route -n delete -inet 0.0.0.0/1 -iface utun7", "route -n delete -inet 128.0.0.0/1 -iface utun7",
		"route -n delete -inet 192.168.1.0/25 -iface utun7", "route -n delete -inet 192.168.1.128/25 -iface utun7",
		"route -n delete -inet6 ::/1 -iface utun7", "route -n delete -inet6 8000::/1 -iface utun7")
	if got := halves(pfxs("10.0.0.1/32")[0]); len(got) != 1 {
		t.Fatalf("a host route split: %v", got)
	}
}

// Fix round 2 F1: what Recover kept is adopted as uncertain. After a
// reboot (or a crash between the journal and the install) the kernel has
// none of it: the next Set installs every entry again (iptables checked
// first, ip adds idempotent, src_valid_mark written again with the saved
// value before lochness kept), and an exit node dropped before any Set
// removes the adopted entries without failing on absent rules.
func TestP3F2_F1_AdoptedTableReinstalledAfterReboot(t *testing.T) {
	kept := []osjournal.Entry{{Kind: kindSysctl, Path: sysctlSrcValidMark, Value: "0"},
		{Kind: kindMarkSave, Prefix: anyIPv4}, {Kind: kindMarkRestore, Prefix: anyIPv4}, {Kind: kindUnreachable, Prefix: anyIPv4},
		{Kind: kindMarkSave, Prefix: anyIPv6}, {Kind: kindMarkRestore, Prefix: anyIPv6}, {Kind: kindUnreachable, Prefix: anyIPv6},
		{Kind: kindExitRule, Prefix: anyIPv4}, {Kind: kindExitRule, Prefix: anyIPv6}}
	for _, drop := range []bool{false, true} {
		root := fakeProc(t, "0", "0") // the empty kernel: switch off, no rules
		withGOOS(t, "linux")
		j := osjournal.Open(t.TempDir(), "osrouter")
		seed(t, j, kept...)
		rec := &iptRecorder{present: map[string]bool{}}
		rr, err := newRouter("lochness0", rec.run, j)
		if err != nil {
			t.Fatal(err)
		}
		r := rr.(*router)
		if drop { // the exit node no longer chosen: an empty Set
			mustSet(t, r, core.RouterConfig{})
			// Each adopted entry's idempotent removal (a delete of a rule not
			// there fails, and a check then says it is gone), then the backstop.
			wantCmds(t, rec.take(), slices.Concat([]string{op(ruleV4, "del"), op(ruleV6, "del"), op(unreachV4, "del"), op(unreachV6, "del"),
				op(restoreV4, "-D"), op(restoreV6, "-D"), op(saveV4, "-D"), op(saveV6, "-D")}, backstopAll)...)
			if len(journalKinds(t, j)) != 0 || len(r.unsure()) != 0 {
				t.Fatalf("left %q, uncertain %v", journalKinds(t, j), r.unsure())
			}
			continue
		}
		mustSet(t, r, core.RouterConfig{Addresses: tunAddrs, Routes: exitRoutes})
		got := rec.take()
		for _, want := range []string{op(ruleV4, "add"), op(ruleV6, "add"), op(unreachV4, "replace"), op(unreachV6, "replace"),
			op(saveV4, "-I"), op(restoreV4, "-I"), op(saveV6, "-I"), op(restoreV6, "-I")} {
			if !slices.Contains(got, want) {
				t.Fatalf("after a reboot %q was not run: %q", want, got)
			}
		}
		if v := switchValue(t, root, sysctlSrcValidMark); v != "1" {
			t.Fatalf("src_valid_mark = %s", v)
		}
		if kinds := strings.Join(journalKinds(t, j), "\n"); !strings.Contains(kinds, "sysctl net/ipv4/conf/all/src_valid_mark=0") {
			t.Fatalf("the saved value before lochness was lost: %s", kinds)
		}
		if len(r.unsure()) != 0 {
			t.Fatalf("still uncertain: %v", r.unsure())
		}
		rec.take()
		mustSet(t, r, core.RouterConfig{Addresses: tunAddrs, Routes: exitRoutes})
		if c := rec.take(); len(c) != 0 {
			t.Fatalf("a repeated Set ran %q", c)
		}
	}
	// The adopted switch written again fails the Set and stays uncertain.
	fakeProc(t, "0", "0")
	procRoot = filepath.Join(t.TempDir(), "missing")
	j := osjournal.Open(t.TempDir(), "osrouter")
	seed(t, j, kept[0])
	rr, err := newRouter("lochness0", (&iptRecorder{present: map[string]bool{}}).run, j)
	if err != nil {
		t.Fatal(err)
	}
	if err := rr.Set(bg, core.RouterConfig{Addresses: tunAddrs, Routes: exitRoutes}); err == nil || !rr.(*router).unsure()[fwdKey(kept[0])] {
		t.Fatalf("a failed switch write: %v", err)
	}
}

// Fix round 2 F2: an ip add cut short by ctx (maybe before the command
// ran) is tracked as uncertain: the next Set adds it again, and a
// removal runs its idempotent del without a check.
func TestP3F2_F2_CutShortAddRetried(t *testing.T) {
	fakeProc(t, "0", "0")
	withGOOS(t, "linux")
	rec := &ipRuleRunner{iptRecorder: iptRecorder{present: map[string]bool{}}}
	rr, err := newRouter("lochness0", rec.run, osjournal.Open(t.TempDir(), "osrouter"))
	if err != nil {
		t.Fatal(err)
	}
	r := rr.(*router)
	cfg := core.RouterConfig{Addresses: tunAddrs, Routes: pfxs("0.0.0.0/0")}
	ctx, cancel := context.WithCancel(bg)
	cancel()
	rec.err = context.Canceled
	for _, e := range []osjournal.Entry{{Kind: kindUnreachable, Prefix: anyIPv4}, {Kind: kindExitRule, Prefix: anyIPv4}} {
		if err := r.installForward(ctx, e); err == nil || !r.hasForward(e) {
			t.Fatalf("a cut-short add of %s: %v, tracked %v", e.Kind, err, r.hasForward(e))
		}
	}
	rec.err = nil
	rec.take()
	mustSet(t, r, cfg)
	got := rec.take()
	if !slices.Contains(got, op(unreachV4, "replace")) || !slices.Contains(got, op(ruleV4, "add")) {
		t.Fatalf("the cut-short adds were not retried: %q", got)
	}
	// Cut short again (killed while it ran), then removed: a del.
	mustSet(t, r, core.RouterConfig{Addresses: tunAddrs})
	rec.err = fmt.Errorf("signal: killed (%w)", errCutShort)
	if err := r.installForward(bg, osjournal.Entry{Kind: kindExitRule, Prefix: anyIPv4}); err == nil {
		t.Fatal("a cut-short add succeeded")
	}
	rec.err = nil
	rec.take()
	mustSet(t, r, core.RouterConfig{Addresses: tunAddrs})
	if got := rec.take(); !slices.Equal(got, []string{op(ruleV4, "del")}) || len(r.unsure()) != 0 {
		t.Fatalf("removing an uncertain rule ran %q, uncertain %v", got, r.unsure())
	}
}

// The backstop gives up on a rule that will not go (each delete
// succeeds, as if copies kept coming back) after maxRuleCopies deletes,
// and fails; a release whose journal cannot be read fails before any
// command; a switch that cannot be read fails its install before the
// journal or the switch change.
func TestBackstopAndReleaseFailures(t *testing.T) {
	withGOOS(t, "linux")
	var n int
	err := deleteRule(bg, func(context.Context, []string) error { n++; return nil }, anyIPv4)
	if err == nil || n != maxRuleCopies || !strings.Contains(err.Error(), "still there") {
		t.Fatalf("a rule that stays: %v after %d deletes", err, n)
	}
	j := osjournal.Open(t.TempDir(), "osrouter")
	if err := os.WriteFile(j.Path(), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A release whose journal cannot be read still runs the backstop and
	// fails with the load error (review major 1): Close, an empty Set, and
	// a Set without an exit node whose router cannot be built; a Set with
	// an exit node stays closed and runs nothing.
	for name, op := range map[string]func(Router) error{
		"close":     func(d Router) error { return d.Close(bg) },
		"empty set": func(d Router) error { return d.Set(bg, core.RouterConfig{}) },
		"down set":  func(d Router) error { return d.Set(bg, core.RouterConfig{Addresses: tunAddrs}) },
	} {
		rec := &iptRecorder{present: map[string]bool{}}
		if err := op(deferredWith("", func() (string, error) { return "lochness0", nil }, j, rec.run)); err == nil || !strings.Contains(err.Error(), "is corrupt") {
			t.Fatalf("%s with a corrupt journal: %v", name, err)
		}
		wantCmds(t, rec.take(), backstopAll...)
	}
	rec := &iptRecorder{present: map[string]bool{}}
	if err := deferredWith("", func() (string, error) { return "lochness0", nil }, j, rec.run).Set(bg, core.RouterConfig{Addresses: tunAddrs, Routes: exitRoutes}); err == nil || len(rec.take()) != 0 {
		t.Fatalf("an exit Set with a corrupt journal: %v", err)
	}
	withGOOS(t, "darwin") // no backstop there: just the load error
	if err := deferredWith("", func() (string, error) { return "utun3", nil }, j, rec.run).Close(bg); err == nil || len(rec.take()) != 0 {
		t.Fatalf("darwin: %v", err)
	}
	withGOOS(t, "linux")
	k := newFakeKernel(t, "linux", mxDev)
	k.install(t)
	mj := &memJournal{}
	r, err := newRouter(mxDev, k.run, mj)
	if err != nil {
		t.Fatal(err)
	}
	delete(k.sys, sysctlSrcValidMark)
	if err := r.Set(bg, mxOvl.cfg); err == nil || !strings.Contains(err.Error(), "reading the switch") {
		t.Fatalf("an unreadable switch: %v", err)
	}
	if slices.ContainsFunc(mj.es, func(e osjournal.Entry) bool { return e.Kind == kindSysctl }) {
		t.Fatalf("the switch was journaled: %v", mj.es)
	}
}
