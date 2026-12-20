package osdns

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/node/adapters/dns"
	"github.com/ryanthedev/lochness/internal/platform/osjournal"
)

var (
	globalCfg = dns.OSConfig{Nameservers: cfg.Nameservers, MatchDomains: cfg.MatchDomains, SearchDomains: cfg.SearchDomains, Global: true}
	removeKey = "remove " + globalKey + "\nquit\n"
	uplink    = netip.MustParseAddr("192.0.2.1")
)

// DW-7.6 (macOS, fake runner): a Global Set writes the dynamic-store
// default resolver through scutil (golden script), journaled first and
// once; the host's resolvers are saved before it and returned while it
// holds; a split Set removes it and reads the host's resolvers again; a
// Restore removes it too.
func TestP3_DW_7_6_DarwinGlobalResolver(t *testing.T) {
	h := newHost(t, "darwin")
	h.write("/etc/resolv.conf", "nameserver 192.0.2.1\n")
	c := h.newConf()
	must(t, c.Set(t.Context(), globalCfg))
	if len(h.scutil) != 1 {
		t.Fatalf("scutil %q", h.scutil)
	}
	golden(t, "scutil-global.golden", h.scutil[0])
	j := h.journal()
	if i := slices.IndexFunc(j, func(e osjournal.Entry) bool { return e.Kind == kindGlobal }); i < 0 || j[i].Path != globalKey || j[i].Value != "192.0.2.1" {
		t.Fatalf("journal %+v", j)
	}
	// What macOS makes of resolv.conf now: our address first.
	h.write("/etc/resolv.conf", "nameserver 100.127.255.254\nnameserver 192.0.2.99\n")
	if hr := c.HostResolvers(); !slices.Equal(hr, []netip.Addr{uplink}) || !slices.Equal(c.SavedResolvers(), hr) {
		t.Fatalf("host resolvers while global %v, saved %v", hr, c.SavedResolvers())
	}
	must(t, c.Set(t.Context(), globalCfg))
	if n := countKind(h, kindGlobal); n != 1 || len(h.scutil) != 2 {
		t.Fatalf("second Set: %d entries, scutil %q", n, h.scutil)
	}

	must(t, c.Set(t.Context(), cfg))
	if h.scutil[2] != removeKey || countKind(h, kindGlobal) != 0 {
		t.Fatalf("split Set: scutil %q journal %+v", h.scutil, h.journal())
	}
	if hr := c.HostResolvers(); !slices.Equal(hr, []netip.Addr{netip.MustParseAddr("192.0.2.99")}) || c.SavedResolvers() != nil {
		t.Fatalf("host resolvers after global %v, saved %v", hr, c.SavedResolvers())
	}
	must(t, c.Set(t.Context(), cfg)) // nothing to remove
	if len(h.scutil) != 3 {
		t.Fatalf("scutil %q", h.scutil)
	}

	// Search domains are optional in the script.
	must(t, c.Set(t.Context(), dns.OSConfig{Nameservers: cfg.Nameservers, MatchDomains: cfg.MatchDomains, Global: true}))
	if strings.Contains(h.scutil[3], "SearchDomains") {
		t.Fatalf("script %q", h.scutil[3])
	}
	must(t, c.Restore(t.Context()))
	if h.scutil[4] != removeKey || len(h.journal()) != 0 {
		t.Fatalf("Restore: scutil %q journal %+v", h.scutil, h.journal())
	}
}

// DW-7.6: a crash with global DNS set is undone from the journal at the
// next start (Recover removes the default resolver); a key already gone
// is fine.
func TestP3_DW_7_6_GlobalCrashRecovered(t *testing.T) {
	h := newHost(t, "darwin")
	must(t, h.newConf().Set(t.Context(), globalCfg))
	h.scutilOut = func(string) ([]byte, error) { return []byte("  No such key\n"), nil }
	must(t, Recover(t.Context(), h.o))
	if h.scutil[len(h.scutil)-1] != removeKey || len(h.journal()) != 0 {
		t.Fatalf("Recover: scutil %q journal %+v", h.scutil, h.journal())
	}
}

// A failing scutil (an exit status, or output on success: scutil exits 0
// when a command fails) fails the Set or Restore with the verb, key and
// output; a failed removal stays journaled for the retry.
func TestGlobalScutilFailures(t *testing.T) {
	h := newHost(t, "darwin")
	c := h.newConf()
	h.scutilOut = func(string) ([]byte, error) { return nil, errors.New("exit status 1") }
	if err := c.Set(t.Context(), globalCfg); err == nil || !strings.Contains(err.Error(), "scutil set "+globalKey+": exit status 1") {
		t.Fatalf("Set: %v", err)
	}
	if countKind(h, kindGlobal) != 1 {
		t.Fatalf("journal %+v: a failed set may have half-written the key", h.journal())
	}
	h.scutilOut = func(string) ([]byte, error) { return []byte("d.add: bad value\n"), nil }
	if err := c.Set(t.Context(), globalCfg); err == nil || !strings.Contains(err.Error(), `"d.add: bad value"`) {
		t.Fatalf("Set: %v", err)
	}
	if err := c.Set(t.Context(), cfg); err == nil || !strings.Contains(err.Error(), "scutil remove") || countKind(h, kindGlobal) != 1 {
		t.Fatalf("split Set: %v, journal %+v", err, h.journal())
	}
	if err := c.Restore(t.Context()); err == nil || countKind(h, kindGlobal) != 1 {
		t.Fatalf("Restore: %v, journal %+v", err, h.journal())
	}
	h.scutilOut = nil
	must(t, c.Restore(t.Context()))
	if len(h.journal()) != 0 {
		t.Fatalf("journal %+v", h.journal())
	}
}

// Review minor 13: a failed Restore keeps the capture's saved resolvers
// in force (the OS may still send every name to lochness); a successful
// one drops them.
func TestP3F_13_FailedRestoreKeepsSaved(t *testing.T) {
	h := newHost(t, "darwin")
	h.write("/etc/resolv.conf", "nameserver 192.0.2.1\n")
	c := h.newConf()
	must(t, c.Set(t.Context(), globalCfg))
	h.scutilOut = func(string) ([]byte, error) { return nil, errors.New("exit status 1") }
	if err := c.Restore(t.Context()); err == nil || !slices.Equal(c.SavedResolvers(), []netip.Addr{uplink}) {
		t.Fatalf("Restore: %v, saved %v", err, c.SavedResolvers())
	}
	h.scutilOut = nil
	must(t, c.Restore(t.Context()))
	if len(h.journal()) != 0 || c.SavedResolvers() != nil {
		t.Fatalf("journal %+v, saved %v", h.journal(), c.SavedResolvers())
	}
}

// Review minor 13: a loopback stub is never saved for the capture (with
// every name sent to lochness it would send them back).
func TestP3F_13_GlobalSavesNoStub(t *testing.T) {
	h := newHost(t, "darwin")
	h.write("/etc/resolv.conf", "nameserver 127.0.0.1\nnameserver 192.0.2.1\n")
	c := h.newConf()
	must(t, c.Set(t.Context(), globalCfg))
	if got := c.SavedResolvers(); !slices.Equal(got, []netip.Addr{uplink}) {
		t.Fatalf("saved %v", got)
	}
}

// A corrupt journal or one that cannot be saved fails a Global Set and
// the split Set that would remove it.
func TestGlobalJournalFailures(t *testing.T) {
	h := newHost(t, "darwin")
	c := h.newConf()
	save := c.save
	c.save = func(e []osjournal.Entry) error {
		if slices.ContainsFunc(e, func(e osjournal.Entry) bool { return e.Kind == kindGlobal }) {
			return errors.New("disk full")
		}
		return save(e)
	}
	if err := c.Set(t.Context(), globalCfg); err == nil || !strings.Contains(err.Error(), "disk full") || len(h.scutil) != 0 {
		t.Fatalf("Set: %v, scutil %q", err, h.scutil)
	}
	c.save = save
	must(t, c.Set(t.Context(), globalCfg))
	c.save = func([]osjournal.Entry) error { return errors.New("disk full") }
	if err := c.dropJournaled(kindGlobal); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("drop: %v", err)
	}
	must(t, os.WriteFile(filepath.Join(h.o.StateDir, "os-state-dns.json"), []byte("{"), 0o600))
	for _, err := range []error{c.setGlobalDarwin(t.Context(), globalCfg), c.dropJournaled(kindGlobal)} {
		if err == nil || !strings.Contains(err.Error(), "is corrupt") {
			t.Fatalf("corrupt journal: %v", err)
		}
	}
}

// DW-7.6 (Linux resolved, fake runner): a Global Set adds "~." to the
// tunnel link's domains and turns default-route on; a split Set after it
// turns default-route off again (one before it never does); Restore
// reverts the link. While Global holds the host's resolvers are
// resolved's uplink servers saved before it, not its stub (which would
// send every name back to lochness).
func TestP3_DW_7_6_ResolvedGlobal(t *testing.T) {
	h := newHost(t, "linux")
	h.paths["resolvectl"] = nil
	h.write("/etc/resolv.conf", "# systemd-resolved stub-resolv.conf\nnameserver 127.0.0.53\n")
	h.write("/run/systemd/resolve/resolv.conf", "nameserver 192.0.2.1\n")
	c := h.newConf()
	must(t, c.Set(t.Context(), cfg))
	must(t, c.Set(t.Context(), globalCfg))
	h.write("/run/systemd/resolve/resolv.conf", "nameserver 192.0.2.99\n")
	if hr := c.HostResolvers(); !slices.Equal(hr, []netip.Addr{uplink}) {
		t.Fatalf("host resolvers while global %v", hr)
	}
	must(t, c.Set(t.Context(), cfg))
	if hr := c.HostResolvers(); !slices.Equal(hr, []netip.Addr{netip.MustParseAddr("127.0.0.53")}) {
		t.Fatalf("host resolvers after global %v", hr)
	}
	must(t, c.Restore(t.Context()))
	want := []string{
		"resolvectl dns lochness0 100.127.255.254", "resolvectl domain lochness0 lochness.internal",
		"resolvectl dns lochness0 100.127.255.254", "resolvectl domain lochness0 lochness.internal ~.", "resolvectl default-route lochness0 yes",
		"resolvectl dns lochness0 100.127.255.254", "resolvectl domain lochness0 lochness.internal", "resolvectl default-route lochness0 no",
		"resolvectl revert lochness0"}
	if !slices.Equal(h.cmds, want) {
		t.Fatalf("commands\n%q\nwant\n%q", h.cmds, want)
	}
	// A failed Global Set leaves the saved resolvers in force (the host
	// may be half switched); the next split Set that succeeds drops them.
	h.fail["resolvectl default-route"] = errors.New("exit status 1")
	if err := c.Set(t.Context(), globalCfg); err == nil {
		t.Fatal("Set succeeded")
	}
	if hr := c.HostResolvers(); !slices.Equal(hr, []netip.Addr{netip.MustParseAddr("192.0.2.99")}) {
		t.Fatalf("host resolvers after a failed global Set %v", hr)
	}
	delete(h.fail, "resolvectl default-route")
	must(t, c.Set(t.Context(), cfg))
	if hr := c.HostResolvers(); !slices.Equal(hr, []netip.Addr{netip.MustParseAddr("127.0.0.53")}) {
		t.Fatalf("host resolvers %v", hr)
	}
}

// A managed resolv.conf (Linux without resolved) needs nothing more for
// Global: it names only the service address; the original's resolvers
// are the saved ones.
func TestGlobalResolvConf(t *testing.T) {
	h := newHost(t, "linux")
	h.write("/etc/resolv.conf", "nameserver 192.0.2.1\n")
	c := h.newConf()
	must(t, c.Set(t.Context(), globalCfg))
	if hr := c.HostResolvers(); !slices.Equal(hr, []netip.Addr{uplink}) || len(h.cmds)+len(h.scutil) != 0 {
		t.Fatalf("host resolvers %v, commands %q %q", hr, h.cmds, h.scutil)
	}
	must(t, c.Restore(t.Context()))
	if hr := c.HostResolvers(); !slices.Equal(hr, []netip.Addr{uplink}) {
		t.Fatalf("host resolvers after Restore %v", hr)
	}
}

func countKind(h *host, kind string) int {
	n := 0
	for _, e := range h.journal() {
		if e.Kind == kind {
			n++
		}
	}
	return n
}

// Rework minor 3: the resolvers saved for the global capture never hold
// lochness's own nameservers: neither this Set's (a resolv.conf that
// names the service address already) nor the split Set's before it.
func TestP3RW_GlobalSavesNoOwnNameserver(t *testing.T) {
	h := newHost(t, "darwin")
	svc := globalCfg.Nameservers[0]
	h.write("/etc/resolv.conf", "nameserver "+svc.String()+"\nnameserver 192.0.2.1\nnameserver 100.100.100.100\n")
	c := h.newConf()
	split := globalCfg
	split.Global, split.Nameservers = false, []netip.Addr{netip.MustParseAddr("100.100.100.100")}
	must(t, c.Set(t.Context(), split))
	must(t, c.Set(t.Context(), globalCfg))
	if got := c.SavedResolvers(); !slices.Equal(got, []netip.Addr{uplink}) {
		t.Fatalf("saved %v, want only the uplink's", got)
	}
}
