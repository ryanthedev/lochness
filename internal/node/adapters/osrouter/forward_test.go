package osrouter

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/osjournal"
)

// fakeProc points procRoot at a temporary tree with both forwarding
// switches set to v4 and v6.
func fakeProc(t *testing.T, v4, v6 string) string {
	t.Helper()
	root := t.TempDir()
	for path, v := range map[string]string{sysctlIPv4: v4, sysctlIPv6: v6, sysctlSrcValidMark: "0"} {
		p := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := procRoot
	procRoot = root
	t.Cleanup(func() { procRoot = old })
	return root
}

func switchValue(t *testing.T, root, path string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, path))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// iptRecorder records argv; an iptables check (-C) fails unless the rule
// is in present (as iptables reports a missing rule), and failOn fails
// any command containing one of its strings.
type iptRecorder struct {
	calls     []string
	present   map[string]bool
	failOn    []string
	hideTable bool // take leaves out the tunnel table's commands (exit.go): the forwarding tests' view
	rules     map[string]bool
}

// isTableCmd reports whether cmd sets up or removes the tunnel table
// (exit.go) rather than forwarding.
func isTableCmd(cmd string) bool {
	return strings.Contains(cmd, "-t mangle") || strings.Contains(cmd, " rule ") || strings.Contains(cmd, " unreachable ") || strings.Contains(cmd, " throw") || strings.Contains(cmd, " flush ")
}

// fwdJournal is journalKinds without the tunnel table's entries.
func fwdJournal(t *testing.T, j *osjournal.Journal) []string {
	t.Helper()
	return slices.DeleteFunc(journalKinds(t, j), func(k string) bool {
		return strings.HasPrefix(k, "mark-") || strings.HasPrefix(k, "exit-") || strings.HasPrefix(k, "lan-throw") || strings.Contains(k, "src_valid_mark")
	})
}

func (r *iptRecorder) run(_ context.Context, argv []string) error {
	cmd := strings.Join(argv, " ")
	r.calls = append(r.calls, cmd)
	for _, f := range r.failOn {
		if strings.Contains(cmd, f) {
			return errors.New("exit status 1: boom")
		}
	}
	if err := trackRule(&r.rules, cmd); err != nil {
		return err
	}
	if slices.Contains(argv, "-C") && !r.present[strings.Replace(cmd, " -C ", " ", 1)] {
		return fmt.Errorf("exit status 1 (%w)", errNoRule)
	}
	// An insert is there until it is deleted (a delete that fails comes
	// back above, before it changes anything).
	if slices.Contains(argv, "-I") {
		r.present[strings.Replace(cmd, " -I ", " ", 1)] = true
	}
	if slices.Contains(argv, "-D") {
		delete(r.present, strings.Replace(cmd, " -D ", " ", 1))
	}
	return nil
}

func (r *iptRecorder) take() []string {
	c := r.calls
	r.calls = nil
	if r.hideTable {
		c = slices.DeleteFunc(c, isTableCmd)
	}
	return c
}

func fwdRouter(t *testing.T) (*router, *iptRecorder, *osjournal.Journal) {
	t.Helper()
	withGOOS(t, "linux")
	j := osjournal.Open(t.TempDir(), "osrouter")
	rec := &iptRecorder{present: map[string]bool{}, hideTable: true}
	r, err := newRouter("lochness0", rec.run, j)
	if err != nil {
		t.Fatal(err)
	}
	return skipBackstop(r).(*router), rec, j
}

var (
	tunAddrs = pfxs("100.64.0.1/32", "fd7a::1/128")
	overlay  = pfxs("100.64.0.0/10", "fd7a::/48")
	// the forwarded routes: one per family
	lanRoutes = pfxs("10.0.1.0/24", "fd12::/64")
)

func journalKinds(t *testing.T, j *osjournal.Journal) []string {
	t.Helper()
	es, err := j.Load()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		s := e.Kind + " " + e.Dev + " " + e.Prefix.String()
		if e.Dst.IsValid() {
			s += " -> " + e.Dst.String()
		}
		if e.Kind == kindSysctl {
			s = e.Kind + " " + e.Path + "=" + e.Value
		}
		out = append(out, s)
	}
	return out
}

func wantCmds(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("commands:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

// The forwarding hook (subnet routers; reused by exit nodes): IPv4
// forwarding turns on ip_forward after FORWARD accept rules for the TUN
// both ways (a FORWARD policy of DROP, as on Docker hosts) and, with
// SNAT, a MASQUERADE of the overlay to the route leaving another interface; all
// journaled, the switch with its old value. Turning it off restores the
// switch first, then deletes the rules.
func TestP3_DW_6_1_ForwardingRulesAndSwitch(t *testing.T) {
	root := fakeProc(t, "0", "0")
	r, rec, j := fwdRouter(t)
	cfg := core.RouterConfig{Addresses: tunAddrs, Routes: pfxs("100.64.0.2/32"),
		Forward: core.Forwarding{IPv4: true, SNAT: true, Sources: overlay, Routes: lanRoutes}}
	mustSet(t, r, cfg)
	wantCmds(t, rec.take()[4:], // after the link, addresses and route
		"iptables -w -C FORWARD -i lochness0 -d 10.0.1.0/24 -j ACCEPT", "iptables -w -I FORWARD -i lochness0 -d 10.0.1.0/24 -j ACCEPT",
		"iptables -w -C FORWARD -o lochness0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT", "iptables -w -I FORWARD -o lochness0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"iptables -w -t nat -C POSTROUTING -s 100.64.0.0/10 -d 10.0.1.0/24 ! -o lochness0 -j MASQUERADE",
		"iptables -w -t nat -I POSTROUTING -s 100.64.0.0/10 -d 10.0.1.0/24 ! -o lochness0 -j MASQUERADE")
	if v := switchValue(t, root, sysctlIPv4); v != "1" {
		t.Fatalf("ip_forward = %s", v)
	}
	if v := switchValue(t, root, sysctlIPv6); v != "0" {
		t.Fatalf("IPv6 forwarding touched: %s", v)
	}
	want := []string{"addr lochness0 100.64.0.1/32", "addr lochness0 fd7a::1/128", "route lochness0 100.64.0.2/32",
		"forward-in lochness0 10.0.1.0/24", "forward-out lochness0 0.0.0.0/0", "snat lochness0 100.64.0.0/10 -> 10.0.1.0/24", "sysctl net/ipv4/ip_forward=0"}
	if got := fwdJournal(t, j); !slices.Equal(got, want) {
		t.Fatalf("journal %q, want %q", got, want)
	}
	mustSet(t, r, cfg) // unchanged: no command
	wantCmds(t, rec.take())

	// IPv6 too, without SNAT: the IPv4 MASQUERADE goes, IPv6 rules come.
	cfg.Forward = core.Forwarding{IPv4: true, IPv6: true, Sources: overlay, Routes: lanRoutes}
	mustSet(t, r, cfg)
	wantCmds(t, rec.take(),
		"iptables -w -t nat -D POSTROUTING -s 100.64.0.0/10 -d 10.0.1.0/24 ! -o lochness0 -j MASQUERADE",
		"ip6tables -w -C FORWARD -i lochness0 -d fd12::/64 -j ACCEPT", "ip6tables -w -I FORWARD -i lochness0 -d fd12::/64 -j ACCEPT",
		"ip6tables -w -C FORWARD -o lochness0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT", "ip6tables -w -I FORWARD -o lochness0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT")
	if v := switchValue(t, root, sysctlIPv6); v != "1" {
		t.Fatalf("IPv6 forwarding = %s", v)
	}

	// Off: both switches back to 0, then every rule deleted.
	cfg.Forward = core.Forwarding{}
	mustSet(t, r, cfg)
	wantCmds(t, rec.take(),
		"iptables -w -D FORWARD -i lochness0 -d 10.0.1.0/24 -j ACCEPT", "iptables -w -D FORWARD -o lochness0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"ip6tables -w -D FORWARD -i lochness0 -d fd12::/64 -j ACCEPT", "ip6tables -w -D FORWARD -o lochness0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT")
	if a, b := switchValue(t, root, sysctlIPv4), switchValue(t, root, sysctlIPv6); a != "0" || b != "0" {
		t.Fatalf("switches after off: %s %s", a, b)
	}
	if got := fwdJournal(t, j); len(got) != 3 {
		t.Fatalf("journal after off %q", got)
	}
}

// A switch that was on already stays on when forwarding ends (lochness
// restores what it found, never forces it off); a rule already there is
// not inserted twice.
func TestForwardingRestoresWhatItFound(t *testing.T) {
	root := fakeProc(t, "1", "0")
	r, rec, _ := fwdRouter(t)
	rec.present["iptables -w FORWARD -i lochness0 -d 10.0.1.0/24 -j ACCEPT"] = true
	cfg := core.RouterConfig{Addresses: tunAddrs, Forward: core.Forwarding{IPv4: true, Sources: overlay, Routes: lanRoutes}}
	mustSet(t, r, cfg)
	wantCmds(t, rec.take()[3:], "iptables -w -C FORWARD -i lochness0 -d 10.0.1.0/24 -j ACCEPT",
		"iptables -w -C FORWARD -o lochness0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT", "iptables -w -I FORWARD -o lochness0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT")
	if err := r.Close(bg); err != nil {
		t.Fatal(err)
	}
	if v := switchValue(t, root, sysctlIPv4); v != "1" {
		t.Fatalf("ip_forward after close = %s, want the 1 it was", v)
	}
	if got := rec.take(); !slices.Contains(got, "iptables -w -D FORWARD -i lochness0 -d 10.0.1.0/24 -j ACCEPT") {
		t.Fatalf("close: %q", got)
	}
}

// Failures: a failed insert or a failed switch write fails Set and the
// next Set tries again; a failed removal keeps the entry journaled (Close
// tries every entry and reports what failed); a switch that cannot be
// read fails Set; a journal that cannot be written stops the switch
// before it changes.
func TestForwardingFailures(t *testing.T) {
	root := fakeProc(t, "0", "0")
	r, rec, j := fwdRouter(t)
	cfg := core.RouterConfig{Addresses: tunAddrs, Forward: core.Forwarding{IPv4: true, Sources: overlay, Routes: lanRoutes}}
	rec.failOn = []string{"-I FORWARD -o"}
	if err := r.Set(bg, cfg); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("failing insert: %v", err)
	}
	if got := fwdJournal(t, j); !slices.Equal(got, []string{"addr lochness0 100.64.0.1/32", "addr lochness0 fd7a::1/128", "forward-in lochness0 10.0.1.0/24"}) {
		t.Fatalf("journal after a failed insert %q", got)
	}
	rec.failOn = nil
	rec.take()
	// The switch cannot be written (a directory stands in its place).
	if err := os.Remove(filepath.Join(root, sysctlIPv4)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, sysctlIPv4), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := r.Set(bg, cfg); err == nil || !strings.Contains(err.Error(), "reading the switch net/ipv4/ip_forward") {
		t.Fatalf("unreadable switch: %v", err)
	}
	if err := os.Remove(filepath.Join(root, sysctlIPv4)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, sysctlIPv4), []byte("0\n"), 0o444); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 { // root writes a read-only file anyway
		if err := r.Set(bg, cfg); err == nil || !strings.Contains(err.Error(), "setting the switch net/ipv4/ip_forward to 1") {
			t.Fatalf("unwritable switch: %v", err)
		}
		if got := fwdJournal(t, j); slices.Contains(got, "sysctl net/ipv4/ip_forward=0") {
			t.Fatalf("a switch that did not turn on is journaled: %q", got)
		}
	}
	if err := os.Chmod(filepath.Join(root, sysctlIPv4), 0o644); err != nil {
		t.Fatal(err)
	}
	mustSet(t, r, cfg)
	if v := switchValue(t, root, sysctlIPv4); v != "1" {
		t.Fatalf("ip_forward = %s", v)
	}
	// Removal failures: Set stops at the first and keeps it; Close tries
	// all and keeps what failed.
	rec.take()
	rec.failOn = []string{"-D FORWARD -i"}
	if err := r.Set(bg, core.RouterConfig{Addresses: tunAddrs}); err == nil {
		t.Fatal("a failing rule delete succeeded")
	}
	if got := fwdJournal(t, j); !slices.Contains(got, "forward-in lochness0 10.0.1.0/24") || !slices.Contains(got, "forward-out lochness0 0.0.0.0/0") {
		t.Fatalf("journal after a failed delete %q", got)
	}
	if v := switchValue(t, root, sysctlIPv4); v != "0" {
		t.Fatalf("the switch goes before the rules: %s", v)
	}
	if err := r.Close(bg); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("Close with a failing delete: %v", err)
	}
	if got := fwdJournal(t, j); !slices.Equal(got, []string{"forward-in lochness0 10.0.1.0/24"}) {
		t.Fatalf("journal after Close %q", got)
	}
	// A failing switch restore is kept too.
	rec.failOn = nil
	r2, _, j2 := fwdRouter(t)
	mustSet(t, r2, cfg)
	if err := os.Chmod(filepath.Join(root, sysctlIPv4), 0o444); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		if err := r2.Close(bg); err == nil || !strings.Contains(err.Error(), "to 0") {
			t.Fatalf("Close with a failing restore: %v", err)
		}
		if got := fwdJournal(t, j2); !slices.Equal(got, []string{"sysctl net/ipv4/ip_forward=0"}) {
			t.Fatalf("journal after a failed restore %q", got)
		}
	}
}

// The journal write ahead of turning a switch on fails: the switch stays
// as it was.
func TestForwardingJournalFailureLeavesTheSwitch(t *testing.T) {
	root := fakeProc(t, "0", "0")
	withGOOS(t, "linux")
	dir := t.TempDir()
	j := osjournal.Open(dir, "osrouter")
	rec := &iptRecorder{present: map[string]bool{}}
	rr, err := newRouter("lochness0", rec.run, j)
	if err != nil {
		t.Fatal(err)
	}
	r := rr.(*router)
	mustSet(t, r, core.RouterConfig{Addresses: tunAddrs})
	// The rules are journaled with the addresses; then the directory goes
	// read-only before the switch's own write-ahead.
	if err := r.journalAhead([]osjournal.Entry{{Kind: kindForwardIn, Dev: "lochness0", Prefix: lanRoutes[0]}, {Kind: kindForwardOut, Dev: "lochness0", Prefix: anyIPv4}}); err != nil {
		t.Fatal(err)
	}
	n := len(r.held)
	if os.Geteuid() == 0 {
		t.Skip("root writes a read-only directory")
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	if err := r.installForward(bg, osjournal.Entry{Kind: kindSysctl, Path: sysctlIPv4}); err == nil {
		t.Fatal("a failing journal write let the switch change")
	}
	if v := switchValue(t, root, sysctlIPv4); v != "0" || len(r.held) != n {
		t.Fatalf("switch %s, held %v", v, r.held)
	}
}

// Forwarding on macOS (or any OS but Linux) fails before anything
// changes; the noop router ignores it.
func TestForwardingIsLinuxOnly(t *testing.T) {
	r, rec := newTestRouter(t, "darwin", "utun7")
	err := r.Set(bg, core.RouterConfig{Addresses: tunAddrs, Forward: core.Forwarding{IPv4: true}})
	if !errors.Is(err, ErrNoForwarding) || !strings.Contains(err.Error(), "darwin") || len(rec.take()) != 0 {
		t.Fatalf("darwin forwarding: %v", err)
	}
	if err := (noop{}).Set(bg, core.RouterConfig{Forward: core.Forwarding{IPv4: true}}); err != nil {
		t.Fatal(err)
	}
}

// A crash with forwarding on: Recover restores the switch and deletes
// the rules, whether or not the TUN is still there, after routes and
// addresses; a failing undo is logged and kept in the journal (rework:
// for this run's router to remove).
func TestP3_RecoverUndoesForwarding(t *testing.T) {
	root := fakeProc(t, "1", "1")
	withGOOS(t, "linux")
	old := ifaceExists
	ifaceExists = func(string) bool { return false }
	t.Cleanup(func() { ifaceExists = old })
	j := osjournal.Open(t.TempDir(), "osrouter")
	if err := j.Save([]osjournal.Entry{
		{Kind: kindRoute, Dev: "lochness0", Prefix: pfxs("10.0.1.0/24")[0]},
		{Kind: kindForwardIn, Dev: "lochness0", Prefix: lanRoutes[0]},
		{Kind: kindSNAT, Dev: "lochness0", Prefix: overlay[0], Dst: lanRoutes[0]},
		{Kind: kindForwardOut, Dev: "lochness0", Prefix: anyIPv6},
		{Kind: kindSysctl, Path: sysctlIPv4, Value: "0"},
		{Kind: kindSysctl, Path: sysctlIPv6, Value: "1"},
	}); err != nil {
		t.Fatal(err)
	}
	rec := &iptRecorder{failOn: []string{"ip6tables"}, hideTable: true}
	var logs logtest.Recorder
	if err := recoverWith(bg, j, rec.run, false, logs.Logf); err != nil {
		t.Fatal(err)
	}
	wantCmds(t, rec.take(),
		"iptables -w -D FORWARD -i lochness0 -d 10.0.1.0/24 -j ACCEPT",
		"iptables -w -t nat -D POSTROUTING -s 100.64.0.0/10 -d 10.0.1.0/24 ! -o lochness0 -j MASQUERADE",
		"ip6tables -w -D FORWARD -o lochness0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"ip6tables -w -C FORWARD -o lochness0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT") // after a failed delete: is it gone?
	if a, b := switchValue(t, root, sysctlIPv4), switchValue(t, root, sysctlIPv6); a != "0" || b != "1" {
		t.Fatalf("switches after recover: %s %s", a, b)
	}
	if !logs.Has("removing a forward-out left by a previous run (kept for this run's router): osrouter: exit status 1: boom") ||
		!logs.Has("a previous run left 6 routes and addresses: 4 removed, 1 gone with their interface, 1 failed") {
		t.Fatalf("logs %q", logs.Lines())
	}
	if got := journalKinds(t, j); !slices.Equal(got, []string{"forward-out lochness0 ::/0"}) {
		t.Fatalf("journal after recover %q", got)
	}
}

// Security review (2026-11-24): forwarding never opens the tailnet to
// traffic started elsewhere on the host. Every FORWARD rule into the TUN
// is limited to replies (conntrack RELATED,ESTABLISHED), every rule out
// of it to a forwarded route, for both families; the old rules
// ("-i <tun> -j ACCEPT", "-o <tun> -j ACCEPT") fail this.
func TestForwardRulesAreScoped(t *testing.T) {
	fakeProc(t, "0", "0")
	r, rec, _ := fwdRouter(t)
	mustSet(t, r, core.RouterConfig{Addresses: tunAddrs, Forward: core.Forwarding{IPv4: true, IPv6: true, Routes: lanRoutes, Sources: overlay}})
	var ins int
	for _, c := range rec.take() {
		if !strings.Contains(c, " -I FORWARD ") {
			continue
		}
		ins++
		switch {
		case strings.Contains(c, "-o lochness0"):
			if !strings.Contains(c, "-m conntrack --ctstate RELATED,ESTABLISHED") {
				t.Errorf("into the TUN without a reply-only match: %s", c)
			}
		case strings.Contains(c, "-i lochness0"):
			if !strings.Contains(c, "-d 10.0.1.0/24 ") && !strings.Contains(c, "-d fd12::/64 ") {
				t.Errorf("out of the TUN to no route: %s", c)
			}
		default:
			t.Errorf("a FORWARD rule not naming the TUN: %s", c)
		}
	}
	if ins != 4 {
		t.Fatalf("%d FORWARD inserts, want 4 (one route and one reply rule per family)", ins)
	}
	// A family with no route gets no rule out of the TUN.
	r2, rec2, _ := fwdRouter(t)
	mustSet(t, r2, core.RouterConfig{Addresses: tunAddrs, Forward: core.Forwarding{IPv4: true, Routes: lanRoutes[1:]}})
	for _, c := range rec2.take() {
		if strings.Contains(c, "-i lochness0") {
			t.Fatalf("an IPv4 rule out of the TUN with only an IPv6 route: %s", c)
		}
	}
}

// Review fix (2026-11-24): MASQUERADE is scoped to tailnet traffic to a
// served route, one rule per source and route of a family
// ("-s <overlay> -d <route> ! -o <tun>"), so other traffic the host
// forwards from overlay-looking sources is never masqueraded; the old
// single "-s <overlay> ! -o <tun>" rule fails this. A default route
// (an exit node, plan 3 phase 7) is the one case without -d. Every
// shape is journaled with its destination and undone by Close.
func TestSNATIsScopedToServedRoutes(t *testing.T) {
	fakeProc(t, "0", "0")
	r, rec, j := fwdRouter(t)
	routes := pfxs("10.0.1.0/24", "192.168.5.0/24", "fd12::/64")
	mustSet(t, r, core.RouterConfig{Addresses: tunAddrs, Forward: core.Forwarding{IPv4: true, IPv6: true, SNAT: true, Routes: routes, Sources: overlay}})
	var masq []string
	for _, c := range rec.take() {
		if strings.Contains(c, " -I POSTROUTING ") {
			masq = append(masq, c)
		}
	}
	wantCmds(t, masq,
		"iptables -w -t nat -I POSTROUTING -s 100.64.0.0/10 -d 10.0.1.0/24 ! -o lochness0 -j MASQUERADE",
		"iptables -w -t nat -I POSTROUTING -s 100.64.0.0/10 -d 192.168.5.0/24 ! -o lochness0 -j MASQUERADE",
		"ip6tables -w -t nat -I POSTROUTING -s fd7a::/48 -d fd12::/64 ! -o lochness0 -j MASQUERADE")
	var snat []string
	for _, k := range fwdJournal(t, j) {
		if strings.HasPrefix(k, "snat ") {
			snat = append(snat, k)
		}
	}
	if want := []string{"snat lochness0 100.64.0.0/10 -> 10.0.1.0/24", "snat lochness0 100.64.0.0/10 -> 192.168.5.0/24",
		"snat lochness0 fd7a::/48 -> fd12::/64"}; !slices.Equal(snat, want) {
		t.Fatalf("journal %q, want %q", snat, want)
	}
	// One route revoked: only its MASQUERADE goes.
	mustSet(t, r, core.RouterConfig{Addresses: tunAddrs, Forward: core.Forwarding{IPv4: true, IPv6: true, SNAT: true, Routes: routes[1:], Sources: overlay}})
	wantCmds(t, rec.take(), "iptables -w -D FORWARD -i lochness0 -d 10.0.1.0/24 -j ACCEPT",
		"iptables -w -t nat -D POSTROUTING -s 100.64.0.0/10 -d 10.0.1.0/24 ! -o lochness0 -j MASQUERADE")
	if err := r.Close(bg); err != nil {
		t.Fatal(err)
	}
	if got := rec.take(); !slices.Contains(got, "ip6tables -w -t nat -D POSTROUTING -s fd7a::/48 -d fd12::/64 ! -o lochness0 -j MASQUERADE") {
		t.Fatalf("close: %q", got)
	}
	// The exit-node hook: a default route masquerades without -d.
	if got := strings.Join(ruleArgv("-I", osjournal.Entry{Kind: kindSNAT, Dev: "lochness0", Prefix: overlay[0], Dst: anyIPv4}), " "); got !=
		"iptables -w -t nat -I POSTROUTING -s 100.64.0.0/10 ! -o lochness0 -j MASQUERADE" {
		t.Fatalf("default route SNAT: %s", got)
	}
	if got := strings.Join(ruleArgv("-D", osjournal.Entry{Kind: kindSNAT, Dev: "lochness0", Prefix: overlay[1], Dst: anyIPv6}), " "); got !=
		"ip6tables -w -t nat -D POSTROUTING -s fd7a::/48 ! -o lochness0 -j MASQUERADE" {
		t.Fatalf("default route SNAT (IPv6): %s", got)
	}
}

// Review fix (2026-11-24): Recover acts only on entries it could have
// written: known kinds, a usable interface name, a valid prefix, a
// family for a reply rule, a destination of the source's family for a
// MASQUERADE, and only the two forwarding switches with a numeric saved
// value. Anything else is logged and dropped without a command or a
// file write.
func TestRecoverRefusesDamagedEntries(t *testing.T) {
	root := fakeProc(t, "1", "1")
	withGOOS(t, "linux")
	old := ifaceExists
	ifaceExists = func(string) bool { return true }
	t.Cleanup(func() { ifaceExists = old })
	j := osjournal.Open(t.TempDir(), "osrouter")
	bad := []osjournal.Entry{
		{Kind: kindSysctl, Path: "../../../etc/passwd", Value: "0"},
		{Kind: kindSysctl, Path: sysctlIPv4, Value: "0\nx"},
		{Kind: kindSysctl, Path: sysctlIPv6},
		{Kind: kindForwardIn, Dev: "-j", Prefix: lanRoutes[0]},
		{Kind: kindForwardIn, Dev: "eth+", Prefix: lanRoutes[0]},
		{Kind: kindRoute, Dev: "!lochness0", Prefix: lanRoutes[0]},
		{Kind: kindAddr, Dev: "lochness0"},
		{Kind: kindForwardOut, Dev: "lochness0", Prefix: lanRoutes[0]},
		{Kind: kindSNAT, Dev: "lochness0", Prefix: overlay[0]},
		{Kind: kindSNAT, Dev: "lochness0", Prefix: overlay[0], Dst: lanRoutes[1]},
		{Kind: "rule", Dev: "lochness0", Prefix: anyIPv4},
	}
	good := osjournal.Entry{Kind: kindForwardOut, Dev: "lochness0", Prefix: anyIPv4}
	if err := j.Save(append(slices.Clone(bad), good)); err != nil {
		t.Fatal(err)
	}
	rec := &iptRecorder{hideTable: true}
	var logs logtest.Recorder
	if err := recoverWith(bg, j, rec.run, false, logs.Logf); err != nil {
		t.Fatal(err)
	}
	wantCmds(t, rec.take(), "iptables -w -D FORWARD -o lochness0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT")
	if a, b := switchValue(t, root, sysctlIPv4), switchValue(t, root, sysctlIPv6); a != "1" || b != "1" {
		t.Fatalf("switches written from damaged entries: %s %s", a, b)
	}
	for _, want := range []string{`"../../../etc/passwd" is not a forwarding or src_valid_mark switch`, `saved value "0\nx" is not a number`, `saved value "" is not a number`,
		`interface name "-j"`, `interface name "eth+"`, `interface name "!lochness0"`, "a addr on lochness0 without a valid prefix",
		"a forward-out on lochness0 for 10.0.1.0/24, not a family", "a snat on lochness0 from 100.64.0.0/10 without a valid destination of its family",
		`unknown kind "rule"`, "left 12 routes and addresses: 1 removed, 0 gone with their interface, 11 failed"} {
		if !logs.Has(want) {
			t.Errorf("no log %q in %q", want, logs.Lines())
		}
	}
}

// Review fix (2026-11-24): the TUN name goes on ip and iptables command
// lines, so a name an option parser or iptables would read as something
// else is refused before any command.
func TestRouterRefusesUnsafeTUNNames(t *testing.T) {
	withGOOS(t, "linux")
	for _, name := range []string{"-j", "!x", "eth+", "tun 0", "tun0;rm", "a23456789012345x", "tun/0", "-"} {
		if _, err := newRouter(name, (&iptRecorder{}).run, nil); err == nil || !strings.Contains(err.Error(), "interface name") {
			t.Errorf("newRouter(%q): %v", name, err)
		}
	}
	for _, name := range []string{"lochness0", "utun7", "tun_0", "wg.1", "a23456789012345", "0tun"} {
		if _, err := newRouter(name, (&iptRecorder{}).run, nil); err != nil {
			t.Errorf("newRouter(%q): %v", name, err)
		}
	}
}

// Ruling on plan 3 row 101 (adapter side): a failure in setting up
// forwarding (here a missing conntrack match: the reply rule's insert
// fails) matches core.ErrForwarding and carries the command and its
// output; the addresses and routes are installed. Setting the config
// without Forward, as the core then does, removes the half of the
// forwarding the failed call left (the inbound ACCEPT rule), so none of
// it stays and the journal holds only the addresses and routes. A
// failure to remove stale forwarding does not match ErrForwarding, and
// neither does a failing address.
func TestP3P6F_3_ForwardingSetupFailureIsTyped(t *testing.T) {
	fakeProc(t, "0", "0")
	r, rec, j := fwdRouter(t)
	cfg := core.RouterConfig{Addresses: tunAddrs, Routes: pfxs("100.64.0.2/32"), Forward: core.Forwarding{IPv4: true, Sources: overlay, Routes: lanRoutes}}
	rec.failOn = []string{"-I FORWARD -o"}
	err := r.Set(bg, cfg)
	if !errors.Is(err, core.ErrForwarding) || !strings.Contains(err.Error(), "boom") || !strings.HasPrefix(err.Error(), core.ErrForwarding.Error()) {
		t.Fatalf("failing conntrack rule: %v", err)
	}
	rec.failOn = nil
	rec.take()
	bare := cfg
	bare.Forward = core.Forwarding{}
	mustSet(t, r, bare)
	wantCmds(t, rec.take(), "iptables -w -D FORWARD -i lochness0 -d 10.0.1.0/24 -j ACCEPT")
	if got := fwdJournal(t, j); !slices.Equal(got, []string{"addr lochness0 100.64.0.1/32", "addr lochness0 fd7a::1/128", "route lochness0 100.64.0.2/32"}) {
		t.Fatalf("journal after the rollback %q", got)
	}
	// Stale forwarding that cannot be removed, and a failing address,
	// are not forwarding setup failures.
	mustSet(t, r, cfg)
	rec.failOn = []string{"-D FORWARD -i"}
	if err := r.Set(bg, bare); err == nil || errors.Is(err, core.ErrForwarding) {
		t.Fatalf("failing removal: %v", err)
	}
	rec.failOn = []string{"ip addr replace"}
	if err := r.Set(bg, core.RouterConfig{Addresses: pfxs("100.64.0.9/32"), Forward: cfg.Forward}); err == nil || errors.Is(err, core.ErrForwarding) {
		t.Fatalf("failing address: %v", err)
	}
	// Another OS: ErrNoForwarding and ErrForwarding both match.
	d, _ := newTestRouter(t, "darwin", "utun7")
	if err := d.Set(bg, core.RouterConfig{Addresses: tunAddrs, Forward: core.Forwarding{IPv4: true}}); !errors.Is(err, ErrNoForwarding) || !errors.Is(err, core.ErrForwarding) {
		t.Fatalf("darwin: %v", err)
	}
}

// Fix round, major: a Set cut short by its ctx while installing
// forwarding (the insert killed) is not core.ErrForwarding, so the core
// fails the netmap and retries it; the killed insert is kept as
// uncertain and journaled. The next Set removes it idempotently when
// forwarding is no longer wanted, and one still wanted is checked and
// inserted again.
func TestP3P6F_116_CancelledInstallIsNotAForwardingFailure(t *testing.T) {
	fakeProc(t, "0", "0")
	cfg := core.RouterConfig{Addresses: tunAddrs, Forward: core.Forwarding{IPv4: true, Sources: overlay, Routes: lanRoutes}}
	bare := core.RouterConfig{Addresses: tunAddrs}
	out := "iptables -w FORWARD -o lochness0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
	for _, wentIn := range []bool{true, false} {
		r, rec, j := fwdRouter(t)
		ctx, cancel := context.WithCancel(bg)
		killer := rec.run
		r.run = func(c context.Context, argv []string) error {
			if strings.Contains(strings.Join(argv, " "), "-I FORWARD -o") {
				cancel()
				rec.present[out] = wentIn
				return errors.New("signal: killed")
			}
			return killer(c, argv)
		}
		err := r.Set(ctx, cfg)
		if err == nil || errors.Is(err, core.ErrForwarding) || !strings.Contains(err.Error(), "signal: killed") {
			t.Fatalf("went in %t: cancelled install: %v", wentIn, err)
		}
		if got := fwdJournal(t, j); !slices.Contains(got, "forward-out lochness0 0.0.0.0/0") {
			t.Fatalf("went in %t: the uncertain rule is not journaled: %q", wentIn, got)
		}
		r.run = rec.run
		rec.take()
		mustSet(t, r, bare)
		// Rework: the uncertain rule's removal is idempotent: a delete, and
		// only after a failed one a check (the matrix's kernel answers both).
		wantCmds(t, rec.take(), "iptables -w -D FORWARD -i lochness0 -d 10.0.1.0/24 -j ACCEPT", "iptables -w -D FORWARD -o lochness0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT")
		if got := fwdJournal(t, j); len(got) != 2 {
			t.Fatalf("went in %t: journal after the cleanup %q", wentIn, got)
		}
		// Still wanted: the uncertain rule is checked again before use.
		r2, rec2, _ := fwdRouter(t)
		ctx2, cancel2 := context.WithCancel(bg)
		r2.run = func(c context.Context, argv []string) error {
			if strings.Contains(strings.Join(argv, " "), "-I FORWARD -o") {
				cancel2()
				return errors.New("signal: killed")
			}
			return rec2.run(c, argv)
		}
		if err := r2.Set(ctx2, cfg); err == nil || errors.Is(err, core.ErrForwarding) {
			t.Fatalf("cancelled: %v", err)
		}
		r2.run = rec2.run
		rec2.take()
		mustSet(t, r2, cfg)
		got := rec2.take()
		if !slices.Contains(got, "iptables -w -I FORWARD -o lochness0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT") || len(r2.unsure()) != 0 {
			t.Fatalf("retry: %q, uncertain %v", got, r2.unsure())
		}
	}
}

// Fix round, minor: a journal write that fails while turning a switch on
// is not core.ErrForwarding (it fails the netmap like any journal
// failure).
func TestP3P6F_117_JournalFailureIsNotAForwardingFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes read-only files")
	}
	root := fakeProc(t, "0", "0")
	withGOOS(t, "linux")
	dir := t.TempDir()
	rec := &iptRecorder{present: map[string]bool{}}
	rr, err := newRouter("lochness0", rec.run, osjournal.Open(dir, "osrouter"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := core.RouterConfig{Addresses: tunAddrs, Forward: core.Forwarding{IPv4: true, Sources: overlay, Routes: lanRoutes}}
	if err := os.Chmod(filepath.Join(root, sysctlIPv4), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := rr.Set(bg, cfg); !errors.Is(err, core.ErrForwarding) { // the switch write: a forwarding failure
		t.Fatalf("unwritable switch: %v", err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	if err := rr.Set(bg, cfg); err == nil || errors.Is(err, core.ErrForwarding) {
		t.Fatalf("journal failure before the switch: %v", err)
	}
}

// Fix round (security review): a rule whose insert was cut short is
// dropped from tracking only when its check says it is not there
// (errNoRule under a live ctx). A check that fails otherwise (a lock
// timeout, a killed iptables, a cancelled ctx) keeps it uncertain and
// journaled and fails the Set, so a later Set (or Recover) removes it.
// An install-time check that fails so does not insert (it could add the
// Fix round (security review), rework: a rule whose insert was cut short
// is uncertain; its removal is a delete, and only a delete that fails
// for a rule not there (the check after it says errNoRule under a live
// ctx) counts as done. A delete that fails otherwise (a lock timeout and
// a check failing too), one killed, or a cancelled ctx keeps it
// uncertain and journaled and fails the Set, so a later Set (or Recover)
// removes it. An install-time check that fails so does not insert (it
// could add the rule twice).
func TestP3P6F_121_UncertainRuleKeptOnAFailedCheck(t *testing.T) {
	fakeProc(t, "0", "0")
	cfg := core.RouterConfig{Addresses: tunAddrs, Forward: core.Forwarding{IPv4: true, Sources: overlay, Routes: lanRoutes}}
	bare := core.RouterConfig{Addresses: tunAddrs}
	out := "iptables -w FORWARD -o lochness0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
	r, rec, j := fwdRouter(t)
	ctx, cancel := context.WithCancel(bg)
	var delErr, checkErr error // returned by the uncertain rule's delete and check while set
	r.run = func(c context.Context, argv []string) error {
		cmd := strings.Join(argv, " ")
		switch {
		case strings.Contains(cmd, "-I FORWARD -o"):
			cancel()
			rec.present[out] = true // it did go in
			return errors.New("signal: killed")
		case delErr != nil && strings.Contains(cmd, "-D FORWARD -o"):
			rec.calls = append(rec.calls, cmd)
			return delErr
		case checkErr != nil && strings.Contains(cmd, "-C FORWARD -o"):
			rec.calls = append(rec.calls, cmd)
			return checkErr
		}
		return rec.run(c, argv)
	}
	if err := r.Set(ctx, cfg); err == nil {
		t.Fatal("cancelled install succeeded")
	}
	uncertainOut := osjournal.Entry{Kind: kindForwardOut, Dev: "lochness0", Prefix: anyIPv4}
	lock := errors.New("exit status 4: Another app is currently holding the xtables lock")
	for name, c := range map[string]struct{ del, check error }{
		"lock timeout": {lock, lock},
		"killed":       {fmt.Errorf("signal: killed (%w)", errCutShort), nil},
		"not a check":  {lock, errors.New("exit status 1: no -C")},
	} {
		delErr, checkErr = c.del, c.check
		if err := r.Set(bg, bare); err == nil {
			t.Fatalf("%s: Set with a failing delete succeeded", name)
		}
		if got := fwdJournal(t, j); !slices.Contains(got, "forward-out lochness0 0.0.0.0/0") || !r.unsure()[uncertainOut] {
			t.Fatalf("%s: the uncertain rule was dropped: journal %q, held %v", name, got, r.held)
		}
	}
	// A cancelled ctx runs nothing and keeps it.
	delErr, checkErr = nil, nil
	dead, stop := context.WithCancel(bg)
	stop()
	if err := r.Set(dead, bare); err == nil || !r.unsure()[uncertainOut] {
		t.Fatalf("cancelled: %v, uncertain %v", err, r.unsure())
	}
	// The delete fails for a rule not there: the check says so, it is done.
	delErr = errors.New("exit status 1: iptables: Bad rule (does a matching rule exist in that chain?).")
	checkErr = fmt.Errorf("exit status 1 (%w)", errNoRule)
	rec.take()
	mustSet(t, r, bare)
	wantCmds(t, rec.take(), "iptables -w -D FORWARD -o lochness0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"iptables -w -C FORWARD -o lochness0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT")
	if got := fwdJournal(t, j); len(got) != 2 || len(r.unsure()) != 0 {
		t.Fatalf("journal after the cleanup %q, uncertain %v", got, r.unsure())
	}
	// Install time: a check that fails without saying "not there" stops
	// before the insert.
	r2, rec2, _ := fwdRouter(t)
	r2.run = func(c context.Context, argv []string) error {
		if strings.Contains(strings.Join(argv, " "), "-C FORWARD -i") {
			return errors.New("exit status 4: xtables lock")
		}
		return rec2.run(c, argv)
	}
	if err := r2.Set(bg, cfg); !errors.Is(err, core.ErrForwarding) || !strings.Contains(err.Error(), "xtables lock") ||
		slices.ContainsFunc(rec2.take(), func(c string) bool { return strings.Contains(c, "-I FORWARD -i") }) {
		t.Fatalf("install-time check failure: %v", err)
	}
}

// TestBL_88_ForwardingFailureNamesTheFamily: a failed forwarding install
// is a *core.ForwardingError naming the family of the entry that failed
// (an ip6tables rule or the IPv6 switch: IPv6; an iptables rule: IPv4),
// still matching core.ErrForwarding with the command's output. The
// core's next Set with the other family alone (Forwarding.without)
// serves it and removes what the failed family left, journal included.
func TestBL_88_ForwardingFailureNamesTheFamily(t *testing.T) {
	root := fakeProc(t, "0", "0")
	both := core.Forwarding{IPv4: true, IPv6: true, SNAT: true, Sources: overlay, Routes: lanRoutes}
	v4only := core.Forwarding{IPv4: true, SNAT: true, Sources: overlay, Routes: lanRoutes[:1]}
	for _, tc := range []struct {
		name   string
		failOn string
		v6     bool
	}{
		{"ip6tables missing", "ip6tables", true},
		{"ip6tables nat", "ip6tables -w -t nat", true},
		{"iptables conntrack", "iptables -w -I FORWARD -o", false},
	} {
		r, rec, j := fwdRouter(t)
		rec.failOn = []string{tc.failOn}
		err := r.Set(bg, core.RouterConfig{Addresses: tunAddrs, Forward: both})
		var fe *core.ForwardingError
		if !errors.As(err, &fe) || fe.IPv6 != tc.v6 || !errors.Is(err, core.ErrForwarding) || !strings.Contains(err.Error(), "boom") ||
			!strings.HasPrefix(err.Error(), core.ErrForwarding.Error()) {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if !tc.v6 {
			continue
		}
		rec.failOn = nil
		mustSet(t, r, core.RouterConfig{Addresses: tunAddrs, Forward: v4only})
		for _, e := range fwdJournal(t, j) {
			if strings.Contains(e, "fd12::") || strings.Contains(e, "::/0") || strings.Contains(e, "fd7a::/48 ") {
				t.Fatalf("%s: the IPv6 half stays journaled: %q", tc.name, fwdJournal(t, j))
			}
		}
		if !slices.Contains(fwdJournal(t, j), "forward-in lochness0 10.0.1.0/24") || switchValue(t, root, sysctlIPv4) != "1" || switchValue(t, root, sysctlIPv6) != "0" {
			t.Fatalf("%s: IPv4 alone: %q, switches %s %s", tc.name, fwdJournal(t, j), switchValue(t, root, sysctlIPv4), switchValue(t, root, sysctlIPv6))
		}
		for rule := range rec.rules {
			if strings.HasPrefix(rule, "ip6tables") {
				t.Fatalf("%s: an IPv6 rule stays: %s", tc.name, rule)
			}
		}
		mustSet(t, r, core.RouterConfig{Addresses: tunAddrs})
	}
	// The IPv6 switch write failing is IPv6's.
	if os.Geteuid() == 0 {
		return // root writes read-only files
	}
	r, _, _ := fwdRouter(t)
	if err := os.Chmod(filepath.Join(root, sysctlIPv6), 0o444); err != nil {
		t.Fatal(err)
	}
	var fe *core.ForwardingError
	if err := r.Set(bg, core.RouterConfig{Addresses: tunAddrs, Forward: both}); !errors.As(err, &fe) || !fe.IPv6 {
		t.Fatalf("unwritable IPv6 switch: %v", err)
	}
	root = fakeProc(t, "0", "0")
	r, _, _ = fwdRouter(t)
	if err := os.Chmod(filepath.Join(root, sysctlIPv4), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := r.Set(bg, core.RouterConfig{Addresses: tunAddrs, Forward: both}); !errors.As(err, &fe) || fe.IPv6 {
		t.Fatalf("unwritable IPv4 switch: %v", err)
	}
}
