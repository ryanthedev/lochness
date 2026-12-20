package osrouter

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/osjournal"
)

func journaled(t *testing.T, os string) (Router, *recorder, *osjournal.Journal) {
	t.Helper()
	withGOOS(t, os)
	if os == "linux" {
		fakeProc(t, "0", "0")
	}
	j := osjournal.Open(t.TempDir(), "osrouter")
	rec := &recorder{}
	r, err := newRouter("lochness0", rec.run, j)
	if err != nil {
		t.Fatal(err)
	}
	return skipBackstop(r), rec, j
}

func entries(t *testing.T, j *osjournal.Journal) []string {
	t.Helper()
	es, err := j.Load()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Kind+" "+e.Dev+" "+e.Prefix.String())
	}
	return out
}

// DW-2.1: the journal holds what is installed: written ahead of the adds
// (so a crash between a command and the record still leaves it known),
// trimmed when routes go; an unchanged Set does not write it again; a
// clean Close removes everything and the journal file.
func TestP3_DW_2_1_JournalFollowsSet(t *testing.T) {
	r, rec, j := journaled(t, "linux")
	var ahead []string
	rec.failAt = map[int]bool{2: true} // the address add fails: the journal was written before it
	rr := r.(*router)
	if err := r.Set(bg, core.RouterConfig{Addresses: pfxs("100.64.0.1/32"), Routes: pfxs("100.64.0.2/32")}); err == nil {
		t.Fatal("Set with a failing add succeeded")
	}
	ahead = entries(t, j)
	if len(ahead) != 0 { // after the failed Set, only what is installed (nothing)
		t.Fatalf("journal after a failed add %q", ahead)
	}
	rec.failAt = nil
	rec.take()
	mustSet(t, r, core.RouterConfig{Addresses: pfxs("100.64.0.1/32"), Routes: pfxs("100.64.0.2/32", "100.64.0.3/32")})
	table := []string{"sysctl  invalid Prefix", "mark-save  0.0.0.0/0", "mark-restore  0.0.0.0/0", "exit-rule  0.0.0.0/0"} // exit.go
	want := []string{"addr lochness0 100.64.0.1/32", "route lochness0 100.64.0.2/32", "route lochness0 100.64.0.3/32"}
	if got := entries(t, j); !sameSet(got, slices.Concat(want, table)) {
		t.Fatalf("journal %q, want %q", got, want)
	}
	saved := rr.saved
	mustSet(t, r, core.RouterConfig{Addresses: pfxs("100.64.0.1/32"), Routes: pfxs("100.64.0.2/32", "100.64.0.3/32")})
	if &saved[0] != &rr.saved[0] {
		t.Fatal("an unchanged Set rewrote the journal")
	}
	mustSet(t, r, core.RouterConfig{Addresses: pfxs("100.64.0.1/32"), Routes: pfxs("100.64.0.2/32")})
	if got := entries(t, j); !sameSet(got, slices.Concat(want[:2], table)) {
		t.Fatalf("journal after a route went %q", got)
	}
	rec.take()
	if err := r.Close(bg); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, rec, calls("ip route del 100.64.0.2/32 dev lochness0 table 5270", "ip addr del 100.64.0.1/32 dev lochness0", tableDown4, backstopAll)...)
	if _, err := os.Stat(j.Path()); !os.IsNotExist(err) {
		t.Fatalf("journal after Close: %v", err)
	}
}

// sameSet reports whether a and b hold the same strings, in any order.
func sameSet(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

// A crash between the ahead record and the adds' end leaves the pending
// adds in the journal: a Set that cannot finish the journal write after
// its adds still leaves them recorded.
func TestJournalAheadOfAdds(t *testing.T) {
	r, rec, j := journaled(t, "linux")
	rec.failAt = map[int]bool{6: true} // up, addr, the table's set-up ok; the route add fails
	err := r.Set(bg, core.RouterConfig{Addresses: pfxs("100.64.0.1/32"), Routes: pfxs("100.64.0.2/32")})
	if err == nil {
		t.Fatal("Set succeeded")
	}
	if got := entries(t, j); !slices.Contains(got, "addr lochness0 100.64.0.1/32") || slices.Contains(got, "route lochness0 100.64.0.2/32") {
		t.Fatalf("journal %q", got)
	}
	// Write-ahead: with the journal's directory gone after the ahead write
	// the record at the end fails, and the error says so.
	r2, rec2, j2 := journaled(t, "linux")
	rec2.failAt = nil
	dir := filepath.Dir(j2.Path())
	mustSet(t, r2, core.RouterConfig{Addresses: pfxs("100.64.0.1/32")})
	rec2.take()
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	err = r2.Set(bg, core.RouterConfig{Addresses: pfxs("100.64.0.9/32")})
	if err == nil || !strings.Contains(err.Error(), "osrouter: osjournal:") {
		t.Fatalf("Set with no journal dir = %v", err)
	}
	if calls := rec2.take(); len(calls) != 1 || !strings.HasPrefix(calls[0], "ip addr del") { // the removal ran; no add without a record
		t.Fatalf("commands %q", calls)
	}
}

// Close tries every removal and keeps what failed recorded.
func TestCloseKeepsFailures(t *testing.T) {
	r, rec, j := journaled(t, "linux")
	mustSet(t, r, core.RouterConfig{Addresses: pfxs("100.64.0.1/32"), Routes: pfxs("100.64.0.2/32")})
	rec.take()
	rec.failAt = map[int]bool{1: true, 2: true}
	err := r.Close(bg)
	if err == nil || strings.Count(err.Error(), "boom") != 2 {
		t.Fatalf("Close = %v", err)
	}
	if got := entries(t, j); len(got) != 2 {
		t.Fatalf("journal after a failed Close %q", got)
	}
}

func useIfaces(t *testing.T, present ...string) {
	t.Helper()
	saved := ifaceExists
	ifaceExists = func(name string) bool { return slices.Contains(present, name) }
	t.Cleanup(func() { ifaceExists = saved })
}

func seed(t *testing.T, j *osjournal.Journal, es ...osjournal.Entry) {
	t.Helper()
	if err := j.Save(es); err != nil {
		t.Fatal(err)
	}
}

// DW-2.1: at start, Recover removes (Linux) what a crashed run recorded,
// routes before addresses, on interfaces still there (a persistent TUN);
// entries of a gone interface went with it; a failed delete is logged and
// stays journaled, for this run's router (rework: the journal keeps
// covering the kernel); unknown kinds are dropped. Then the backstop
// removes lochness's policy rules and table, whatever the journal said.
func TestP3_DW_2_1_RecoverRemovesLeftovers(t *testing.T) {
	withGOOS(t, "linux")
	useIfaces(t, "lochness0")
	j := osjournal.Open(t.TempDir(), "osrouter")
	seed(t, j,
		osjournal.Entry{Kind: kindAddr, Dev: "lochness0", Prefix: pfxs("100.64.0.1/32")[0]},
		osjournal.Entry{Kind: kindRoute, Dev: "lochness0", Prefix: pfxs("100.64.0.2/32")[0]},
		osjournal.Entry{Kind: kindRoute, Dev: "lochness0", Prefix: pfxs("100.64.0.3/32")[0]},
		osjournal.Entry{Kind: kindRoute, Dev: "gone0", Prefix: pfxs("100.64.0.4/32")[0]},
		osjournal.Entry{Kind: "rule", Dev: "lochness0", Prefix: pfxs("0.0.0.0/0")[0]},
	)
	rec := &recorder{failAt: map[int]bool{2: true}}
	var logs logtest.Recorder
	if err := recoverWith(bg, j, rec.run, false, logs.Logf); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, rec, calls("ip route del 100.64.0.2/32 dev lochness0 table 5270", "ip route del 100.64.0.3/32 dev lochness0 table 5270", "ip addr del 100.64.0.1/32 dev lochness0")...)
	if !logs.Has("left 5 routes and addresses: 2 removed, 1 gone with their interface, 2 failed") ||
		!logs.Has("removing a route left by a previous run (kept for this run's router): osrouter: exit status 1: boom") || !logs.Has(`unknown kind "rule"`) {
		t.Fatalf("logs %q", logs.Lines())
	}
	if got := entries(t, j); !slices.Equal(got, []string{"route lochness0 100.64.0.3/32"}) {
		t.Fatalf("journal after Recover %q, want the route whose delete failed", got)
	}
	if err := recoverWith(bg, j, rec.run, false, logs.Logf); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, rec, "ip route del 100.64.0.3/32 dev lochness0 table 5270")
	if es, _ := j.Load(); es != nil {
		t.Fatalf("journal after the second Recover %v", es)
	}
	// An empty journal: Recover runs nothing; the backstop (a lost journal
	// must not leave the host blocked) runs after it, once the TUN is held,
	// and not with an exit node kept or off Linux (fix round 3).
	if err := recoverWith(bg, j, rec.run, false, logs.Logf); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, rec)
	recoverBackstop(bg, rec.run, false, nil)
	wantCalls(t, rec, backstopAll...)
	recoverBackstop(bg, rec.run, true, nil)
	Backstop(bg, "", true, nil) // the exported one, over the real runner: kept, so nothing runs
	// Another process holds the TUN asked for (plan row 191): nothing
	// runs, and the log says why.
	useIfaces(t, "lochness0")
	Backstop(bg, "lochness0", false, logs.Logf)
	if !logs.Has("lochness0 is another process's (a running lochnessd?): leaving lochness's policy rules and table 5270 to it") {
		t.Fatalf("logs %q", logs.Lines())
	}
	withGOOS(t, "darwin")
	recoverBackstop(bg, rec.run, false, nil)
	wantCalls(t, rec)
}

// On macOS Recover runs no command (a utun ends with its process, and
// its name may now be another VPN's); an OS without a router likewise.
func TestRecoverDarwinRunsNothing(t *testing.T) {
	for _, goos := range []string{"darwin", "plan9"} {
		withGOOS(t, goos)
		useIfaces(t, "utun5")
		j := osjournal.Open(t.TempDir(), "osrouter")
		seed(t, j, osjournal.Entry{Kind: kindRoute, Dev: "utun5", Prefix: pfxs("100.64.0.2/32")[0]})
		rec := &recorder{}
		var logs logtest.Recorder
		if err := recoverWith(bg, j, rec.run, false, logs.Logf); err != nil || len(rec.take()) != 0 || !logs.Has("dropping 1 entries") {
			t.Fatalf("%s: %v, logs %q", goos, err, logs.Lines())
		}
		if es, _ := j.Load(); es != nil {
			t.Fatalf("%s: journal %v", goos, es)
		}
	}
}

func TestRecoverErrors(t *testing.T) {
	withGOOS(t, "linux")
	dir := t.TempDir()
	j := osjournal.Open(dir, "osrouter")
	if err := os.WriteFile(j.Path(), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Recover(bg, j, false, nil); err == nil || !strings.Contains(err.Error(), "reading what a previous run installed") {
		t.Fatalf("corrupt journal: %v", err)
	}
	// A journal that cannot be emptied (its path is a non-empty directory
	// after the load).
	useIfaces(t)
	j2 := osjournal.Open(t.TempDir(), "osrouter")
	seed(t, j2, osjournal.Entry{Kind: kindRoute, Dev: "gone0", Prefix: pfxs("100.64.0.2/32")[0]})
	failing := &failingJournalRun{j: j2}
	if err := recoverWith(bg, j2, (&recorder{}).run, false, nil); err != nil {
		t.Fatal(err) // gone interface: no command for it, and the journal empties
	}
	seed(t, j2, osjournal.Entry{Kind: kindRoute, Dev: "gone0", Prefix: pfxs("100.64.0.2/32")[0]})
	useIfaces(t, "gone0")
	err := recoverWith(bg, j2, failing.run, false, func(string, ...any) {})
	if err == nil || !strings.HasPrefix(err.Error(), "osrouter: osjournal:") {
		t.Fatalf("Recover with an unremovable journal: %v", err)
	}
}

// failingJournalRun turns the journal's path into a non-empty directory
// when the first command runs, so emptying it fails.
type failingJournalRun struct{ j *osjournal.Journal }

func (f *failingJournalRun) run(_ context.Context, _ []string) error {
	if err := os.Remove(f.j.Path()); err != nil {
		return err
	}
	if err := os.Mkdir(f.j.Path(), 0o700); err != nil {
		return err
	}
	return errors.Join(os.WriteFile(filepath.Join(f.j.Path(), "x"), nil, 0o600))
}

func TestIfaceExists(t *testing.T) {
	ifs, err := net.Interfaces()
	if err != nil || len(ifs) == 0 {
		t.Skipf("no interfaces: %v", err)
	}
	if !ifaceExists(ifs[0].Name) || ifaceExists("lochness-no-such-if") {
		t.Fatal("ifaceExists")
	}
}
