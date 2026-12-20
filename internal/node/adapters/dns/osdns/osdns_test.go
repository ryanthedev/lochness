package osdns

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/node/adapters/dns"
	"github.com/ryanthedev/lochness/internal/platform/osjournal"
)

var (
	svc = netip.MustParseAddr("100.127.255.254")
	cfg = dns.OSConfig{Nameservers: []netip.Addr{svc}, MatchDomains: []string{"lochness.internal"}, SearchDomains: []string{"lochness.internal"}}
)

// host is a temp root with a state dir and a recording command runner.
type host struct {
	t     *testing.T
	o     Options
	logs  logtest.Recorder
	mu    sync.Mutex
	cmds  []string
	fail  map[string]error // command line prefix -> error
	paths map[string]error // LookPath results by name (missing = found)
	// scutil: the scripts RunInput was given; scutilOut answers them.
	scutil    []string
	scutilOut func(script string) ([]byte, error)
}

func newHost(t *testing.T, goos string) *host {
	h := &host{t: t, fail: map[string]error{}, paths: map[string]error{"resolvectl": errors.New("not found")}}
	root := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(root, "etc"), 0o755))
	h.o = Options{GOOS: goos, Root: root, StateDir: t.TempDir(), TUNName: func() (string, error) { return "lochness0", nil },
		Logf: h.logs.Logf,
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			line := strings.Join(append([]string{name}, args...), " ")
			h.mu.Lock()
			defer h.mu.Unlock()
			h.cmds = append(h.cmds, line)
			for prefix, err := range h.fail {
				if strings.HasPrefix(line, prefix) {
					return []byte("  Failed to set DNS configuration: Link lochness0 not known\n"), err
				}
			}
			return nil, nil
		},
		RunInput: func(_ context.Context, input []byte, name string, args ...string) ([]byte, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			if name != "scutil" || len(args) != 0 {
				t.Errorf("RunInput %s %q", name, args)
			}
			h.scutil = append(h.scutil, string(input))
			if h.scutilOut != nil {
				return h.scutilOut(string(input))
			}
			return nil, nil
		},
		LookPath: func(name string) (string, error) { return "/usr/bin/" + name, h.paths[name] }}
	return h
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (h *host) file(p string) string { return filepath.Join(h.o.Root, p) }

func (h *host) read(p string) (string, bool) {
	b, err := os.ReadFile(h.file(p))
	return string(b), err == nil
}

func (h *host) write(p, data string) {
	must(h.t, os.MkdirAll(filepath.Dir(h.file(p)), 0o755))
	must(h.t, os.WriteFile(h.file(p), []byte(data), 0o644))
}

func (h *host) newConf() *Configurator {
	c, err := New(h.o)
	must(h.t, err)
	return c
}

func (h *host) journal() []osjournal.Entry {
	e, err := osjournal.Open(h.o.StateDir, "dns").Load()
	must(h.t, err)
	return e
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	want, err := os.ReadFile(filepath.Join("testdata", name))
	must(t, err)
	if got != string(want) {
		t.Fatalf("%s:\n got %q\nwant %q", name, got, want)
	}
}

// DW-5.4 (macOS): Set writes /etc/resolver/<suffix> and the search file
// (golden), journaled; Restore removes them; a later Set that drops a
// domain removes its file; a file another tool wrote is never touched.
func TestP3_DW_5_4_DarwinResolverFiles(t *testing.T) {
	h := newHost(t, "darwin")
	c := h.newConf()
	if c.Mode() != "/etc/resolver files" {
		t.Fatal(c.Mode())
	}
	must(t, c.Set(t.Context(), cfg))
	got, _ := h.read("/etc/resolver/lochness.internal")
	golden(t, "resolver-lochness.internal.golden", got)
	got, _ = h.read("/etc/resolver/search.lochness")
	golden(t, "resolver-search.lochness.golden", got)
	if j := h.journal(); len(j) != 2 || j[0].Path != h.file("/etc/resolver/lochness.internal") || j[1].Kind != kindResolverFile {
		t.Fatalf("journal %+v", j)
	}
	// Another domain, no search domains: the old files go.
	must(t, c.Set(t.Context(), dns.OSConfig{Nameservers: cfg.Nameservers, MatchDomains: []string{"corp.example"}}))
	if _, ok := h.read("/etc/resolver/lochness.internal"); ok {
		t.Fatal("the old domain's file is still there")
	}
	if _, ok := h.read("/etc/resolver/search.lochness"); ok {
		t.Fatal("the search file is still there")
	}
	if j := h.journal(); len(j) != 1 || j[0].Path != h.file("/etc/resolver/corp.example") {
		t.Fatalf("journal %+v", j)
	}
	// Real Tailscale's files and the user's own stay.
	h.write("/etc/resolver/ts.net", "# Added by tailscaled\nnameserver 100.100.100.100\n")
	h.write("/etc/resolver/lochness.internal", "nameserver 192.0.2.1\n")
	if err := c.Set(t.Context(), cfg); err == nil || !strings.Contains(err.Error(), "lochness.internal exists and lochness did not write it") {
		t.Fatalf("Set over another tool's file: %v", err)
	}
	must(t, c.Restore(t.Context()))
	if got, _ := h.read("/etc/resolver/lochness.internal"); got != "nameserver 192.0.2.1\n" {
		t.Fatalf("another tool's file changed: %q", got)
	}
	if _, ok := h.read("/etc/resolver/ts.net"); !ok {
		t.Fatal("Tailscale's file was removed")
	}
	if _, ok := h.read("/etc/resolver/corp.example"); ok || len(h.journal()) != 0 {
		t.Fatalf("Restore left lochness's file or journal: %+v", h.journal())
	}
}

// DW-5.4, row 33 carry-over (macOS crash recovery): a run that crashed
// after Set leaves its files; Recover at the next start removes exactly
// the journaled files lochness wrote, and a file replaced meanwhile by
// another tool stays.
func TestP3_DW_5_4_DarwinCrashRecovery(t *testing.T) {
	h := newHost(t, "darwin")
	must(t, h.newConf().Set(t.Context(), cfg))
	// "Crash": no Restore. Another tool takes over the search file name.
	h.write("/etc/resolver/search.lochness", "search other.example\n")
	h.write("/etc/resolver/unrelated", "nameserver 192.0.2.9\n")
	must(t, Recover(t.Context(), h.o))
	if _, ok := h.read("/etc/resolver/lochness.internal"); ok {
		t.Fatal("Recover left lochness's resolver file")
	}
	for _, p := range []string{"/etc/resolver/search.lochness", "/etc/resolver/unrelated"} {
		if _, ok := h.read(p); !ok {
			t.Fatalf("Recover removed %s, which lochness did not write", p)
		}
	}
	if len(h.journal()) != 0 || !h.logs.Has("search.lochness was replaced by something other than lochness; leaving it") {
		t.Fatalf("journal %+v, logs %q", h.journal(), h.logs.Lines())
	}
	must(t, Recover(t.Context(), h.o)) // nothing left: a no-op
}

// DW-5.4 (Linux fallback): with no systemd-resolved, Set saves the
// original resolv.conf and writes the managed one (golden: our
// nameserver, our search domains then the original's, its options);
// Restore puts the original back byte for byte.
func TestP3_DW_5_4_LinuxResolvConfRestored(t *testing.T) {
	h := newHost(t, "linux")
	orig := "# from DHCP\nnameserver 192.0.2.53\nnameserver 2001:db8::53\nsearch corp.example\noptions ndots:2 timeout:1\nsortlist 10.0.0.0\n"
	h.write("/etc/resolv.conf", orig)
	c := h.newConf()
	if c.Mode() != "a managed /etc/resolv.conf" {
		t.Fatal(c.Mode())
	}
	must(t, c.Set(t.Context(), cfg))
	got, _ := h.read("/etc/resolv.conf")
	golden(t, "resolv.conf.golden", got)
	if hr := c.HostResolvers(); !slices.Equal(hr, []netip.Addr{netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("2001:db8::53")}) {
		t.Fatalf("host resolvers while managed: %v", hr)
	}
	// A second Set rewrites from the saved original, not from our file.
	must(t, c.Set(t.Context(), cfg))
	got, _ = h.read("/etc/resolv.conf")
	golden(t, "resolv.conf.golden", got)
	must(t, c.Restore(t.Context()))
	if got, _ := h.read("/etc/resolv.conf"); got != orig {
		t.Fatalf("restored %q, want %q", got, orig)
	}
	if _, err := os.Stat(filepath.Join(h.o.StateDir, backupName)); !errors.Is(err, os.ErrNotExist) || len(h.journal()) != 0 {
		t.Fatalf("backup or journal left: %v, %+v", err, h.journal())
	}
	// Not managed: the current file's nameservers, minus what Set pointed
	// the host at.
	if hr := c.HostResolvers(); len(hr) != 2 {
		t.Fatalf("host resolvers unmanaged: %v", hr)
	}
	h.write("/etc/resolv.conf", "nameserver 100.127.255.254\nnameserver 192.0.2.53\n")
	c.servers = []netip.Addr{svc}
	if hr := c.HostResolvers(); !slices.Equal(hr, []netip.Addr{netip.MustParseAddr("192.0.2.53")}) {
		t.Fatalf("host resolvers skip the service address: %v", hr)
	}
}

// Writes go in place, so a bind-mounted or symlinked resolv.conf keeps
// being that file (the lab's /etc/netns files; a resolvconf symlink).
func TestResolvConfWrittenInPlace(t *testing.T) {
	h := newHost(t, "linux")
	h.write("/run/resolvconf/resolv.conf", "nameserver 192.0.2.53\n")
	must(t, os.Symlink(h.file("/run/resolvconf/resolv.conf"), h.file("/etc/resolv.conf")))
	c := h.newConf()
	must(t, c.Set(t.Context(), cfg))
	if target, err := os.Readlink(h.file("/etc/resolv.conf")); err != nil || target != h.file("/run/resolvconf/resolv.conf") {
		t.Fatalf("the symlink was replaced: %q %v", target, err)
	}
	if got, _ := h.read("/run/resolvconf/resolv.conf"); !strings.HasPrefix(got, Header) {
		t.Fatalf("the target was not written: %q", got)
	}
	must(t, c.Restore(t.Context()))
	if got, _ := h.read("/run/resolvconf/resolv.conf"); got != "nameserver 192.0.2.53\n" {
		t.Fatalf("restored %q", got)
	}
}

// DW-5.4, row 33 (Linux crash recovery): the managed resolv.conf of a
// crashed run gets its original back at the next start; if another tool
// rewrote it meanwhile, it is left; a missing original file comes back
// empty.
func TestP3_DW_5_4_LinuxCrashRecovery(t *testing.T) {
	h := newHost(t, "linux")
	h.write("/etc/resolv.conf", "nameserver 192.0.2.53\n")
	must(t, h.newConf().Set(t.Context(), cfg))
	must(t, Recover(t.Context(), h.o))
	if got, _ := h.read("/etc/resolv.conf"); got != "nameserver 192.0.2.53\n" || len(h.journal()) != 0 {
		t.Fatalf("after recovery %q, journal %+v", got, h.journal())
	}

	must(t, h.newConf().Set(t.Context(), cfg))
	h.write("/etc/resolv.conf", "nameserver 198.51.100.1\n") // NetworkManager rewrote it
	must(t, Recover(t.Context(), h.o))
	if got, _ := h.read("/etc/resolv.conf"); got != "nameserver 198.51.100.1\n" || !h.logs.Has("was rewritten by another tool") {
		t.Fatalf("another tool's file: %q, logs %q", got, h.logs.Lines())
	}

	g := newHost(t, "linux") // no resolv.conf at all
	c := g.newConf()
	must(t, c.Set(t.Context(), cfg))
	if hr := c.HostResolvers(); len(hr) != 0 {
		t.Fatalf("host resolvers from no file: %v", hr)
	}
	must(t, Recover(t.Context(), g.o))
	if got, ok := g.read("/etc/resolv.conf"); !ok || got != "" {
		t.Fatalf("restored a missing original as %q (%v)", got, ok)
	}
	// A stale lochness file without a journal is noted.
	g.write("/etc/resolv.conf", Header+"nameserver 100.127.255.254\n")
	must(t, g.newConf().Set(t.Context(), cfg))
	if !g.logs.Has("is a lochness file with no saved original; the original is lost") {
		t.Fatalf("logs %q", g.logs.Lines())
	}
}

// DW-5.4 (resolved, fake command runner): resolved is used when it
// manages resolv.conf and resolvectl exists; Set gives the tunnel link
// its server and domains; Restore and Recover revert the link; a failing
// command's error names it and carries its output.
func TestP3_DW_5_4_Resolved(t *testing.T) {
	for name, setup := range map[string]func(h *host){
		"symlink": func(h *host) {
			h.write("/run/systemd/resolve/stub-resolv.conf", "nameserver 127.0.0.53\n")
			must(t, os.Symlink("../run/systemd/resolve/stub-resolv.conf", h.file("/etc/resolv.conf")))
		},
		"stub file": func(h *host) {
			h.write("/etc/resolv.conf", "# This is /run/systemd/resolve/stub-resolv.conf managed by man:systemd-resolved(8).\nnameserver 127.0.0.53\n")
		},
	} {
		h := newHost(t, "linux")
		h.paths["resolvectl"] = nil
		setup(h)
		c := h.newConf()
		if c.Mode() != "systemd-resolved (resolvectl)" {
			t.Fatalf("%s: mode %s", name, c.Mode())
		}
		must(t, c.Set(t.Context(), dns.OSConfig{Nameservers: cfg.Nameservers, MatchDomains: []string{"lochness.internal", "corp.example"}, SearchDomains: cfg.SearchDomains}))
		must(t, c.Set(t.Context(), cfg)) // journaled once
		must(t, c.Restore(t.Context()))
		want := []string{"resolvectl dns lochness0 100.127.255.254", "resolvectl domain lochness0 lochness.internal ~corp.example",
			"resolvectl dns lochness0 100.127.255.254", "resolvectl domain lochness0 lochness.internal", "resolvectl revert lochness0"}
		if !slices.Equal(h.cmds, want) {
			t.Fatalf("%s: commands\n%q\nwant\n%q", name, h.cmds, want)
		}
		if hr := c.HostResolvers(); !slices.Equal(hr, []netip.Addr{netip.MustParseAddr("127.0.0.53")}) {
			t.Fatalf("%s: host resolvers %v", name, hr)
		}
	}
	// resolvectl missing, or resolv.conf not resolved's: the fallback.
	h := newHost(t, "linux")
	h.write("/etc/resolv.conf", "# generated by systemd-resolved\n")
	if h.newConf().Mode() != "a managed /etc/resolv.conf" {
		t.Fatal("no resolvectl, still resolved mode")
	}
	h.paths["resolvectl"] = nil
	h.write("/etc/resolv.conf", "nameserver 192.0.2.53\n")
	if h.newConf().Mode() != "a managed /etc/resolv.conf" {
		t.Fatal("a plain resolv.conf in resolved mode")
	}
	// Failures: the command and its output; a crash's link is reverted at
	// the next start, its failure logged and dropped.
	h.write("/etc/resolv.conf", "# systemd-resolved\n")
	c := h.newConf()
	h.fail["resolvectl domain"] = errors.New("exit status 1")
	if err := c.Set(t.Context(), cfg); err == nil || err.Error() != `osdns: resolvectl domain lochness0 lochness.internal: exit status 1: "Failed to set DNS configuration: Link lochness0 not known"` {
		t.Fatalf("failing command: %v", err)
	}
	h.fail["resolvectl revert"] = errors.New("exit status 1")
	must(t, Recover(t.Context(), h.o))
	if !h.logs.Has("osdns: undoing resolved lochness0: resolvectl revert lochness0: exit status 1") || len(h.journal()) != 0 {
		t.Fatalf("logs %q, journal %+v", h.logs.Lines(), h.journal())
	}
	delete(h.fail, "resolvectl domain")
	must(t, c.Set(t.Context(), dns.OSConfig{Nameservers: cfg.Nameservers})) // no domains: dns and domain still run
	if err := c.Restore(t.Context()); err == nil || !strings.Contains(err.Error(), "resolvectl revert lochness0") {
		t.Fatalf("Restore hid the failure: %v", err)
	}
	c.o.TUNName = func() (string, error) { return "", errors.New("no TUN yet") }
	if err := c.Set(t.Context(), cfg); err == nil || !strings.Contains(err.Error(), "the tunnel interface: no TUN yet") {
		t.Fatalf("no TUN: %v", err)
	}
}

// Domains that are not plain DNS names never become files or lines.
func TestNamesChecked(t *testing.T) {
	h := newHost(t, "darwin")
	c := h.newConf()
	for _, bad := range []string{"../../etc/passwd", "a/b", "a\nnameserver 1.2.3.4", ""} {
		if err := c.Set(t.Context(), dns.OSConfig{Nameservers: cfg.Nameservers, MatchDomains: []string{bad}}); err == nil {
			t.Errorf("%q accepted", bad)
		}
		if err := c.Set(t.Context(), dns.OSConfig{Nameservers: cfg.Nameservers, SearchDomains: []string{bad}}); err == nil {
			t.Errorf("search %q accepted", bad)
		}
	}
	if entries, _ := os.ReadDir(h.file("/etc")); len(entries) != 0 {
		t.Fatalf("files written: %v", entries)
	}
}

func TestUnsupportedAndDefaults(t *testing.T) {
	if _, err := New(Options{GOOS: "windows"}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("windows: %v", err)
	}
	if err := Recover(t.Context(), Options{GOOS: "plan9"}); err != nil {
		t.Fatalf("Recover on an unsupported OS: %v", err)
	}
	o := Options{GOOS: "linux", StateDir: t.TempDir()}
	o.fill()
	if out, err := o.Run(t.Context(), "true"); err != nil || len(out) != 0 {
		t.Fatalf("default runner: %q %v", out, err)
	}
	if out, err := o.RunInput(t.Context(), []byte("from stdin"), "cat"); err != nil || string(out) != "from stdin" {
		t.Fatalf("default input runner: %q %v", out, err)
	}
	if _, err := o.LookPath("sh"); err != nil {
		t.Fatalf("default LookPath: %v", err)
	}
	if o.path("/etc/resolv.conf") != "/etc/resolv.conf" {
		t.Fatal(o.path("/etc/resolv.conf"))
	}
	if (&Configurator{mode: "x"}).Mode() != "" {
		t.Fatal("unknown mode named")
	}
}

// Journal and file system failures are errors naming the cause; an
// unknown or broken journal entry is reported and dropped.
func TestFailures(t *testing.T) {
	skipIfRoot(t)
	corrupt := func(h *host) {
		must(t, os.WriteFile(filepath.Join(h.o.StateDir, "os-state-dns.json"), []byte("{"), 0o600))
	}
	for _, goos := range []string{"darwin", "linux"} {
		h := newHost(t, goos)
		c := h.newConf()
		corrupt(h)
		if err := c.Set(t.Context(), cfg); err == nil || !strings.Contains(err.Error(), "is corrupt") {
			t.Errorf("%s: Set with a corrupt journal: %v", goos, err)
		}
		if err := Recover(t.Context(), h.o); err == nil || !strings.Contains(err.Error(), "is corrupt") {
			t.Errorf("%s: Recover with a corrupt journal: %v", goos, err)
		}
		h.paths["resolvectl"] = nil
		h.write("/etc/resolv.conf", "# systemd-resolved\n")
		if goos == "linux" {
			if err := h.newConf().Set(t.Context(), cfg); err == nil || !strings.Contains(err.Error(), "is corrupt") {
				t.Errorf("resolved Set with a corrupt journal: %v", err)
			}
		}
	}
	// An unwritable state directory: the journal cannot be saved.
	for _, goos := range []string{"darwin", "linux"} {
		h := newHost(t, goos)
		h.o.StateDir = filepath.Join(h.o.Root, "no", "such")
		if err := h.newConf().Set(t.Context(), cfg); err == nil {
			t.Errorf("%s: Set without a state dir succeeded", goos)
		}
	}
	h := newHost(t, "linux")
	h.paths["resolvectl"] = nil
	h.write("/etc/resolv.conf", "# systemd-resolved\n")
	h.o.StateDir = filepath.Join(h.o.Root, "no", "such")
	if err := h.newConf().Set(t.Context(), cfg); err == nil {
		t.Error("resolved Set without a state dir succeeded")
	}
	// /etc/resolver cannot be made (a file is in its way).
	h = newHost(t, "darwin")
	h.write("/etc/resolver", "not a dir")
	if err := h.newConf().Set(t.Context(), cfg); err == nil {
		t.Error("Set with /etc/resolver a file succeeded")
	}
	// A resolver file that cannot be read or written.
	h = newHost(t, "darwin")
	must(t, os.MkdirAll(h.file("/etc/resolver/lochness.internal"), 0o755))
	if err := h.newConf().Set(t.Context(), cfg); err == nil {
		t.Error("Set over a directory succeeded")
	}
	h = newHost(t, "darwin")
	h.write("/etc/resolver/lochness.internal", Header)
	must(t, os.Chmod(h.file("/etc/resolver/lochness.internal"), 0))
	if err := h.newConf().Set(t.Context(), cfg); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("Set over an unreadable file: %v", err)
	}
	h = newHost(t, "darwin")
	must(t, os.MkdirAll(h.file("/etc/resolver"), 0o555))
	if err := h.newConf().Set(t.Context(), cfg); err == nil || !strings.Contains(err.Error(), "osdns: atomicfs") {
		t.Errorf("Set into a read-only dir: %v", err)
	}
	// Removing an old file fails (its directory went read-only): kept in
	// the journal and reported.
	h = newHost(t, "darwin")
	c := h.newConf()
	must(t, c.Set(t.Context(), cfg))
	must(t, os.Chmod(h.file("/etc/resolver"), 0o555))
	t.Cleanup(func() { os.Chmod(h.file("/etc/resolver"), 0o755) })
	if err := c.Set(t.Context(), dns.OSConfig{Nameservers: cfg.Nameservers}); err == nil {
		t.Error("a failed removal was not reported")
	}
	if len(h.journal()) != 2 {
		t.Errorf("journal after a failed removal %+v", h.journal())
	}
	// Restore then fails to remove too: reported, and (review M1) the
	// entries stay journaled, so the next Restore removes the files.
	if err := c.Restore(t.Context()); err == nil || len(h.journal()) != 2 {
		t.Errorf("Restore of unremovable files: %v, %+v", err, h.journal())
	}
	must(t, os.Chmod(h.file("/etc/resolver"), 0o755))
	must(t, c.Restore(t.Context()))
	if _, ok := h.read("/etc/resolver/lochness.internal"); ok || len(h.journal()) != 0 {
		t.Errorf("the retried Restore left a file or journal %+v", h.journal())
	}
	// The journal cannot be saved after the writes (state dir read-only).
	h = newHost(t, "darwin")
	c = h.newConf()
	must(t, c.Set(t.Context(), cfg))
	must(t, os.Chmod(h.o.StateDir, 0o555))
	t.Cleanup(func() { os.Chmod(h.o.StateDir, 0o755) })
	if err := c.Set(t.Context(), dns.OSConfig{Nameservers: cfg.Nameservers, MatchDomains: cfg.MatchDomains}); err == nil {
		t.Error("an unsavable journal was not reported")
	}
	if err := c.Restore(t.Context()); err == nil {
		t.Error("Restore with an unsavable journal succeeded")
	}
	must(t, os.Chmod(h.o.StateDir, 0o755))
	// An unknown entry kind (a newer version's journal) is reported.
	h = newHost(t, "darwin")
	must(t, osjournal.Open(h.o.StateDir, "dns").Save([]osjournal.Entry{{Kind: "global"}}))
	if err := h.newConf().Restore(t.Context()); err == nil || !strings.Contains(err.Error(), `unknown journal entry kind "global"`) || len(h.journal()) != 0 {
		t.Errorf("unknown kind: %v, journal %+v (no retry can undo it: dropped)", err, h.journal())
	}
	// An unreadable resolver file: its removal fails and is kept.
	h = newHost(t, "darwin")
	c = h.newConf()
	must(t, c.Set(t.Context(), cfg))
	must(t, os.Chmod(h.file("/etc/resolver/lochness.internal"), 0))
	if err := c.Restore(t.Context()); err == nil || len(h.journal()) != 1 {
		t.Errorf("Restore of an unreadable file: %v, journal %+v", err, h.journal())
	}
}

// A journal save that fails after the writes (the second of a Set) is
// reported; removing a journaled file that is already gone is fine, one
// that cannot be read is reported.
func TestJournalSaveAndRemoveFailures(t *testing.T) {
	h := newHost(t, "darwin")
	c := h.newConf()
	must(t, c.Set(t.Context(), cfg))
	n := 0
	save := c.save
	c.save = func(e []osjournal.Entry) error {
		if n++; n == 2 {
			return errors.New("disk full")
		}
		return save(e)
	}
	if err := c.Set(t.Context(), dns.OSConfig{Nameservers: cfg.Nameservers, MatchDomains: cfg.MatchDomains}); err == nil || !strings.Contains(err.Error(), "osdns: disk full") {
		t.Fatalf("second save: %v", err)
	}
	c.save = save
	must(t, os.Remove(h.file("/etc/resolver/lochness.internal")))
	must(t, os.MkdirAll(h.file("/etc/resolver/search.lochness"), 0o755)) // not a regular file: not lochness's
	if err := c.Restore(t.Context()); err != nil || len(h.journal()) != 0 || !h.logs.Has("search.lochness was replaced by something other than lochness") {
		t.Fatalf("Restore: %v, journal %+v, logs %q", err, h.journal(), h.logs.Lines())
	}
}

// resolv.conf failure paths.
func TestResolvConfFailures(t *testing.T) {
	skipIfRoot(t)
	// resolv.conf is a directory: it cannot be read.
	h := newHost(t, "linux")
	must(t, os.MkdirAll(h.file("/etc/resolv.conf"), 0o755))
	c := h.newConf()
	if err := c.Set(t.Context(), cfg); err == nil {
		t.Error("Set with resolv.conf a directory succeeded")
	}
	if hr := c.HostResolvers(); hr != nil {
		t.Errorf("host resolvers from a directory: %v", hr)
	}
	// The backup cannot be written (the journal already holds the entry,
	// the state directory is read-only).
	h = newHost(t, "linux")
	must(t, osjournal.Open(h.o.StateDir, "dns").Save([]osjournal.Entry{{Kind: kindResolvConf, Path: h.file("/etc/resolv.conf")}}))
	must(t, os.Chmod(h.o.StateDir, 0o555))
	err := h.newConf().Set(t.Context(), cfg)
	must(t, os.Chmod(h.o.StateDir, 0o755))
	if err == nil || !strings.Contains(err.Error(), "saving the original") {
		t.Errorf("backup write: %v", err)
	}
	// The journal cannot be saved after the backup.
	h = newHost(t, "linux")
	jp := filepath.Join(h.o.StateDir, "os-state-dns.json")
	must(t, os.MkdirAll(jp+".x", 0o700))
	c = h.newConf()
	must(t, os.Chmod(h.o.StateDir, 0o555))
	if err := c.Set(t.Context(), cfg); err == nil {
		t.Error("Set with a read-only state dir succeeded")
	}
	must(t, os.Chmod(h.o.StateDir, 0o755))
	// The backup is lost while managed: Restore cannot put it back; a Set
	// saves the current (lochness) file as the original, logged.
	h = newHost(t, "linux")
	c = h.newConf()
	must(t, c.Set(t.Context(), cfg))
	must(t, os.Remove(filepath.Join(h.o.StateDir, backupName)))
	if err := c.Restore(t.Context()); err == nil || !strings.Contains(err.Error(), "reading the original") {
		t.Errorf("Restore without a backup: %v", err)
	}
	h = newHost(t, "linux")
	c = h.newConf()
	must(t, c.Set(t.Context(), cfg))
	must(t, os.Remove(filepath.Join(h.o.StateDir, backupName)))
	must(t, c.Set(t.Context(), cfg))
	if !h.logs.Has("no saved original") {
		t.Errorf("logs %q", h.logs.Lines())
	}
	// The backup is unreadable (a directory).
	must(t, os.Remove(filepath.Join(h.o.StateDir, backupName)))
	must(t, os.MkdirAll(filepath.Join(h.o.StateDir, backupName), 0o700))
	if err := c.Set(t.Context(), cfg); err == nil || !strings.Contains(err.Error(), "reading the original") {
		t.Errorf("Set with an unreadable backup: %v", err)
	}
	// resolv.conf cannot be written (its directory and file read-only).
	h = newHost(t, "linux")
	h.write("/etc/resolv.conf", "nameserver 192.0.2.53\n")
	must(t, os.Chmod(h.file("/etc/resolv.conf"), 0o444))
	c = h.newConf()
	if err := c.Set(t.Context(), cfg); err == nil {
		t.Error("Set over a read-only resolv.conf succeeded")
	}
	// ... and the original cannot be put back.
	must(t, os.Chmod(h.file("/etc/resolv.conf"), 0o644))
	must(t, c.Set(t.Context(), cfg))
	must(t, os.Chmod(h.file("/etc/resolv.conf"), 0o444))
	if err := c.Restore(t.Context()); err == nil {
		t.Error("Restore into a read-only resolv.conf succeeded")
	}
	// resolv.conf unreadable at restore (replaced by a directory).
	h = newHost(t, "linux")
	c = h.newConf()
	must(t, c.Set(t.Context(), cfg))
	must(t, os.Remove(h.file("/etc/resolv.conf")))
	must(t, os.MkdirAll(h.file("/etc/resolv.conf"), 0o755))
	if err := c.Restore(t.Context()); err == nil {
		t.Error("Restore of a directory succeeded")
	}
	// The backup cannot be removed (its directory read-only).
	h = newHost(t, "linux")
	c = h.newConf()
	must(t, c.Set(t.Context(), cfg))
	must(t, os.Chmod(h.o.StateDir, 0o555))
	t.Cleanup(func() { os.Chmod(h.o.StateDir, 0o755) })
	if err := c.restoreResolvConf(h.file("/etc/resolv.conf")); err == nil {
		t.Error("an unremovable backup was not reported")
	}
}

func TestParseResolvConf(t *testing.T) {
	f := parseResolvConf([]byte("nameserver\nnameserver junk\nnameserver 192.0.2.1 extra\ndomain a.example\nsearch b.example c.example\noptions edns0 # ours\n#nameserver 192.0.2.2\nnameserver 192.0.2.3# a comment\nnameserver 192.0.2.4 ; another\n;nameserver 192.0.2.5\n"))
	// Review minor 7: inline # and ; comments are not fields.
	if !slices.Equal(f.nameservers, []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.3"), netip.MustParseAddr("192.0.2.4")}) ||
		!slices.Equal(f.search, []string{"a.example", "b.example", "c.example"}) || !slices.Equal(f.options, []string{"options edns0"}) {
		t.Fatalf("%+v", f)
	}
	if got := string(managedResolvConf(dns.OSConfig{Nameservers: cfg.Nameservers}, resolvFile{})); got != Header+"nameserver 100.127.255.254\n" {
		t.Fatalf("%q", got)
	}
}

// skipIfRoot skips a test whose cases rely on file modes, which root
// ignores; it runs as a normal user (the macOS profile covers the code).
func skipIfRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores file modes; this test runs as a normal user (macOS profile)")
	}
}

// Review M1: an undo that fails during Restore (lochness down) stays
// journaled and is retried by the next Restore; only Recover (a start)
// drops it. Old code emptied the journal, so the retry found nothing and
// the host kept pointing at an unrouted address.
func TestRestoreKeepsFailedUndos(t *testing.T) {
	h := newHost(t, "linux")
	h.paths["resolvectl"] = nil
	h.write("/etc/resolv.conf", "# systemd-resolved\n")
	c := h.newConf()
	must(t, c.Set(t.Context(), cfg))
	h.fail["resolvectl revert"] = context.Canceled
	if err := c.Restore(t.Context()); err == nil || len(h.journal()) != 1 {
		t.Fatalf("failed Restore: %v, journal %+v", err, h.journal())
	}
	delete(h.fail, "resolvectl revert")
	h.cmds = nil
	must(t, c.Restore(t.Context()))
	if !slices.Equal(h.cmds, []string{"resolvectl revert lochness0"}) || len(h.journal()) != 0 {
		t.Fatalf("retried Restore: commands %q, journal %+v", h.cmds, h.journal())
	}
	// Recover at a start still drops what fails.
	must(t, c.Set(t.Context(), cfg))
	h.fail["resolvectl revert"] = errors.New("exit status 1")
	must(t, Recover(t.Context(), h.o))
	if len(h.journal()) != 0 {
		t.Fatalf("Recover kept %+v", h.journal())
	}

	// A managed resolv.conf whose restore write fails: kept, then retried.
	skipIfRoot(t)
	g := newHost(t, "linux")
	g.write("/etc/resolv.conf", "nameserver 192.0.2.53\n")
	c = g.newConf()
	must(t, c.Set(t.Context(), cfg))
	must(t, os.Chmod(g.file("/etc/resolv.conf"), 0o444))
	if err := c.Restore(t.Context()); err == nil || len(g.journal()) != 1 {
		t.Fatalf("failed resolv.conf restore: %v, journal %+v", err, g.journal())
	}
	must(t, os.Chmod(g.file("/etc/resolv.conf"), 0o644))
	must(t, c.Restore(t.Context()))
	if got, _ := g.read("/etc/resolv.conf"); got != "nameserver 192.0.2.53\n" || len(g.journal()) != 0 {
		t.Fatalf("retried restore: %q, journal %+v", got, g.journal())
	}
}

// Review M2: an IPv4-mapped form of the address Set pointed the host at
// is not a host resolver either (it would loop queries back).
func TestHostResolversSkipMapped(t *testing.T) {
	h := newHost(t, "linux")
	h.paths["resolvectl"] = nil
	h.write("/etc/resolv.conf", "# systemd-resolved\nnameserver ::ffff:100.127.255.254\nnameserver 127.0.0.53\n")
	c := h.newConf()
	must(t, c.Set(t.Context(), cfg))
	if hr := c.HostResolvers(); !slices.Equal(hr, []netip.Addr{netip.MustParseAddr("127.0.0.53")}) {
		t.Fatalf("host resolvers %v", hr)
	}
}

// Review minor 9: a resolv.conf that cannot be read (here a directory)
// gives no host resolvers and is logged at 1, 2, 4, ... failures in a
// row, its recovery once; a missing one is not logged.
func TestHostResolversReadFailureLogged(t *testing.T) {
	h := newHost(t, "darwin")
	c := h.newConf()
	if hr := c.HostResolvers(); hr != nil || len(h.logs.Lines()) != 0 {
		t.Fatalf("missing resolv.conf: %v, logs %q", hr, h.logs.Lines())
	}
	must(t, os.MkdirAll(h.file("/etc/resolv.conf"), 0o755))
	for range 3 {
		if hr := c.HostResolvers(); hr != nil {
			t.Fatal(hr)
		}
	}
	if !h.logs.Has("osdns: reading the host's resolvers:") || !h.logs.Has("not a regular file") || !h.logs.Has("(failure 2)") || h.logs.Has("(failure 3)") {
		t.Fatalf("logs %q", h.logs.Lines())
	}
	must(t, os.Remove(h.file("/etc/resolv.conf")))
	h.write("/etc/resolv.conf", "nameserver 192.0.2.53\n")
	if hr := c.HostResolvers(); len(hr) != 1 || !h.logs.Has("the host's resolvers read again after 3 failures") {
		t.Fatalf("%v, logs %q", hr, h.logs.Lines())
	}
}

// Review minor 3: a resolver file path that is a symlink (dangling or
// not) or a FIFO is not lochness's: Set refuses it without reading it
// (a FIFO would block), Restore leaves it. A FIFO resolv.conf is refused.
func TestNonRegularFilesLeftAlone(t *testing.T) {
	for name, mk := range map[string]func(h *host, p string){
		"dangling symlink": func(h *host, p string) { must(t, os.Symlink("/nonexistent/lochness", p)) },
		"symlink":          func(h *host, p string) { h.write("/x", Header); must(t, os.Symlink(h.file("/x"), p)) },
		"fifo":             func(h *host, p string) { must(t, mkfifo(p)) },
	} {
		h := newHost(t, "darwin")
		must(t, os.MkdirAll(h.file("/etc/resolver"), 0o755))
		p := h.file("/etc/resolver/lochness.internal")
		mk(h, p)
		c := h.newConf()
		if err := c.Set(t.Context(), cfg); err == nil || !strings.Contains(err.Error(), "lochness did not write it") {
			t.Fatalf("%s: Set: %v", name, err)
		}
		if err := removeOurs(p, h.logs.Logf); err != nil || !h.logs.Has("replaced by something other than lochness") {
			t.Fatalf("%s: removeOurs: %v, logs %q", name, err, h.logs.Lines())
		}
		if _, err := os.Lstat(p); err != nil {
			t.Fatalf("%s: removed: %v", name, err)
		}
	}
	h := newHost(t, "linux")
	must(t, mkfifo(h.file("/etc/resolv.conf")))
	if err := h.newConf().Set(t.Context(), cfg); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("FIFO resolv.conf: %v", err)
	}
}

// Review minor 4: the suffix "search.lochness" (the search file's name)
// shares that file: its nameserver and the search line, both kept.
func TestSuffixNamedLikeSearchFile(t *testing.T) {
	h := newHost(t, "darwin")
	c := h.newConf()
	must(t, c.Set(t.Context(), dns.OSConfig{Nameservers: cfg.Nameservers, MatchDomains: []string{searchFile}, SearchDomains: []string{searchFile}}))
	got, _ := h.read("/etc/resolver/" + searchFile)
	if got != Header+"nameserver 100.127.255.254\nsearch search.lochness\n" || len(h.journal()) != 1 {
		t.Fatalf("shared file %q, journal %+v", got, h.journal())
	}
	must(t, c.Restore(t.Context()))
	if _, ok := h.read("/etc/resolver/" + searchFile); ok {
		t.Fatal("not removed")
	}
}

// Review minor 5: Set takes only specified IPv4 nameservers.
func TestNameserversChecked(t *testing.T) {
	h := newHost(t, "darwin")
	c := h.newConf()
	for _, bad := range []netip.Addr{{}, netip.IPv4Unspecified(), netip.MustParseAddr("fd00::53"), netip.MustParseAddr("::ffff:100.127.255.254"), netip.MustParseAddr("fe80::1%en0")} {
		if err := c.Set(t.Context(), dns.OSConfig{Nameservers: []netip.Addr{bad}, MatchDomains: cfg.MatchDomains}); err == nil || !strings.Contains(err.Error(), "is not a specified IPv4 address") {
			t.Errorf("%v: %v", bad, err)
		}
	}
	if entries, _ := os.ReadDir(h.file("/etc")); len(entries) != 0 {
		t.Fatalf("files written: %v", entries)
	}
}
