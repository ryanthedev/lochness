// Package osdns points the host's resolver configuration at the MagicDNS
// resolver (dns.OSConfigurator) on macOS and Linux, and undoes it: on
// macOS with split-DNS files in /etc/resolver (one per match domain, plus
// a "search" file); on Linux through systemd-resolved's per-link DNS
// (resolvectl) when resolved manages /etc/resolv.conf, else by managing
// /etc/resolv.conf itself (the original kept in the state directory and
// put back). Every change is journaled in the state directory before it
// is made (platform/osjournal, owner "dns"), because these changes
// outlive the process: Recover, run at daemon start, undoes what a
// crashed run left, and only ever touches files lochness wrote (each
// carries Header; another tool's file is left alone).
//
// The code is portable (the OS is an Options field, files live under an
// injectable root, commands run through an injectable runner), so every
// path is tested on any host; it imports os/exec and is kept out of the
// iOS graph (buildcheck), where nesettings renders NEDNSSettings instead.
//
// Layer: node adapter (part of dns). Imports: dns, platform/osjournal,
// platform/atomicfs, the kernel.
package osdns

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/adapters/dns"
	"github.com/ryanthedev/lochness/internal/platform/osjournal"
)

// Header starts every file lochness writes; only a file starting with it
// is ever removed or replaced by Restore and Recover.
const Header = "# Added by lochnessd (MagicDNS); removed when lochness goes down or the daemon stops\n"

// Journal entry kinds.
const (
	kindResolverFile = "resolver-file" // macOS: Path, a file lochness wrote under /etc/resolver
	kindResolvConf   = "resolv.conf"   // Linux: Path, a resolv.conf lochness manages; the original is backupName in the state dir
	kindResolved     = "resolved"      // Linux: Dev, a link whose resolved DNS settings lochness set
)

const backupName = "resolv.conf.lochness-orig"

// Options configure New and Recover.
type Options struct {
	GOOS     string // "darwin" or "linux" (runtime.GOOS)
	Root     string // the file system root; "" = "/" (tests: a temp dir)
	StateDir string // where the journal and the resolv.conf backup live
	// TUNName is the tunnel interface, for resolved's per-link settings.
	TUNName func() (string, error)
	// Run runs a command and returns its combined output (nil = os/exec).
	Run func(ctx context.Context, name string, args ...string) ([]byte, error)
	// RunInput is Run with input on the command's stdin (nil = os/exec):
	// scutil scripts.
	RunInput func(ctx context.Context, input []byte, name string, args ...string) ([]byte, error)
	// LookPath finds a command (nil = exec.LookPath).
	LookPath func(file string) (string, error)
	Logf     func(format string, args ...any)
}

// ErrUnsupported: New has no configurator for the OS.
var ErrUnsupported = errors.New("osdns: no OS resolver configuration on this OS")

// Configurator is the dns.OSConfigurator of the host. Set and Restore are
// called one at a time (the resolver serialises them); HostResolvers may
// run alongside.
type Configurator struct {
	o       Options
	journal *osjournal.Journal
	save    func([]osjournal.Entry) error // journal.Save; a test fails it
	mode    string                        // kindResolverFile, kindResolvConf or kindResolved: how Set works here

	mu      sync.Mutex
	servers []netip.Addr // the nameservers of the last Set (never an upstream)
	global  bool         // the last Set was Global (an exit node is chosen)
	saved   []netip.Addr // the host's resolvers saved before the first Global Set

	readFails lf.Failures // HostResolvers' failed reads in a row
}

var _ dns.OSConfigurator = (*Configurator)(nil)

func (o *Options) fill() {
	if o.Run == nil {
		o.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).CombinedOutput()
		}
	}
	if o.LookPath == nil {
		o.LookPath = exec.LookPath
	}
	if o.RunInput == nil {
		o.RunInput = func(ctx context.Context, input []byte, name string, args ...string) ([]byte, error) {
			cmd := exec.CommandContext(ctx, name, args...)
			cmd.Stdin = bytes.NewReader(input)
			return cmd.CombinedOutput()
		}
	}
	o.Logf = lf.Or(o.Logf)
}

func (o *Options) path(p string) string { return filepath.Join(cmpRoot(o.Root), p) }

func cmpRoot(r string) string {
	if r == "" {
		return "/"
	}
	return r
}

// New returns the configurator for o.GOOS: macOS resolver files; on
// Linux resolvectl when systemd-resolved manages /etc/resolv.conf (a
// symlink into /run/systemd/resolve, or a file that says it is resolved's
// stub) and resolvectl is installed, else a managed /etc/resolv.conf.
func New(o Options) (*Configurator, error) {
	o.fill()
	c := &Configurator{o: o, journal: osjournal.Open(o.StateDir, "dns")}
	c.save = c.journal.Save
	switch o.GOOS {
	case "darwin":
		c.mode = kindResolverFile
	case "linux":
		c.mode = kindResolvConf
		if c.resolvedManages() {
			c.mode = kindResolved
		}
	default:
		return nil, fmt.Errorf("%w (%s)", ErrUnsupported, o.GOOS)
	}
	return c, nil
}

// Mode names how Set configures the host, for the daemon's log.
func (c *Configurator) Mode() string {
	return map[string]string{kindResolverFile: "/etc/resolver files", kindResolvConf: "a managed /etc/resolv.conf",
		kindResolved: "systemd-resolved (resolvectl)"}[c.mode]
}

// Set points the host at cfg.Nameservers for cfg.MatchDomains (and its
// search domains), or with cfg.Global for every name (global.go),
// replacing what an earlier Set did.
func (c *Configurator) Set(ctx context.Context, cfg dns.OSConfig) error {
	for _, d := range slices.Concat(cfg.MatchDomains, cfg.SearchDomains) {
		if err := checkName(d); err != nil {
			return err
		}
	}
	for _, a := range cfg.Nameservers {
		if !a.Is4() || a.IsUnspecified() { // v1 serves MagicDNS on IPv4; Is4 also refuses zones and ::ffff:a.b.c.d
			return fmt.Errorf("osdns: nameserver %v is not a specified IPv4 address", a)
		}
	}
	c.saveHostResolvers(cfg)
	c.mu.Lock()
	c.servers = slices.Clone(cfg.Nameservers)
	wasGlobal := c.global
	c.mu.Unlock()
	var err error
	switch c.mode {
	case kindResolverFile:
		if err = c.setResolverFiles(cfg); err == nil {
			err = c.setGlobalDarwin(ctx, cfg)
		}
	case kindResolved:
		err = c.setResolved(ctx, cfg, wasGlobal)
	default:
		err = c.setResolvConf(cfg)
	}
	if err == nil && !cfg.Global {
		c.mu.Lock()
		c.global, c.saved = false, nil
		c.mu.Unlock()
	}
	return err
}

// Restore undoes everything the journal holds. An entry whose undo
// fails stays journaled and the error is returned, so the next Restore
// (the reconciler retries a failed DNS-off), the daemon's clean-stop
// Close or the next start's Recover tries it again.
func (c *Configurator) Restore(ctx context.Context) error {
	if err := c.undoAll(ctx, true); err != nil {
		return err // still captured, maybe: the saved resolvers stay in force (review minor 13)
	}
	c.mu.Lock()
	c.servers, c.global, c.saved = nil, false, nil
	c.mu.Unlock()
	return nil
}

// Recover undoes what an earlier run left on the host (its journal in
// o.StateDir), as at a daemon start after a crash: resolver files lochness
// wrote are removed, a managed resolv.conf gets its original back, and
// resolved links are reverted. Failures are logged and the entry dropped,
// so a start never sticks; the error is for a journal that cannot be
// read. An OS without a configurator has nothing to recover.
func Recover(ctx context.Context, o Options) error {
	c, err := New(o)
	if err != nil { // only ErrUnsupported: such an OS never journals anything
		return nil
	}
	return c.undoAll(ctx, false)
}

// errUnknownKind: a journal entry no undo knows, which no retry can undo.
var errUnknownKind = errors.New("unknown journal entry kind")

// undoAll undoes every journaled entry. With retry (Restore) an entry
// whose undo failed stays journaled and the errors are returned; without
// (Recover, at a start) it is logged and dropped, so a start never
// sticks on an entry that can never be undone. An unknown kind is always
// dropped.
func (c *Configurator) undoAll(ctx context.Context, retry bool) error {
	entries, err := c.journal.Load()
	if err != nil {
		return fmt.Errorf("osdns: %w", err)
	}
	var kept []osjournal.Entry
	var errs []error
	for _, e := range entries {
		if err := c.undo(ctx, e); err != nil {
			c.o.Logf("osdns: undoing %s %s%s: %v", e.Kind, e.Path, e.Dev, err)
			errs = append(errs, err)
			if retry && !errors.Is(err, errUnknownKind) {
				kept = append(kept, e)
			}
		}
	}
	if err := c.save(kept); err != nil {
		return fmt.Errorf("osdns: %w", err)
	}
	if !retry {
		return nil
	}
	return errors.Join(errs...)
}

func (c *Configurator) undo(ctx context.Context, e osjournal.Entry) error {
	switch e.Kind {
	case kindResolverFile:
		return removeOurs(e.Path, c.o.Logf)
	case kindResolvConf:
		return c.restoreResolvConf(e.Path)
	case kindResolved:
		return c.run(ctx, "resolvectl", "revert", e.Dev)
	case kindGlobal:
		return c.removeGlobal(ctx)
	}
	return fmt.Errorf("%w %q", errUnknownKind, e.Kind)
}

// run runs a command; its error carries the command and up to 512 bytes
// of its output.
func (c *Configurator) run(ctx context.Context, name string, args ...string) error {
	out, err := c.o.Run(ctx, name, args...)
	if err != nil {
		out = bytes.TrimSpace(out)
		return fmt.Errorf("%s %s: %w: %q", name, strings.Join(args, " "), err, out[:min(len(out), 512)])
	}
	return nil
}

// HostResolvers are the host's own resolvers, the upstreams of names
// outside the tailnet: those saved before a Global Set while it holds;
// else the nameservers of the original resolv.conf while lochness
// manages it, else of the current one; never one Set pointed the host
// at.
func (c *Configurator) HostResolvers() []netip.Addr {
	c.mu.Lock()
	saved, global := slices.Clone(c.saved), c.global
	c.mu.Unlock()
	if global {
		return saved
	}
	return c.hostResolvers(false)
}

// SavedResolvers are the host's resolvers saved before the global
// capture while it holds (an exit node is chosen), else none: the name
// servers lochnessd's own lookups (the server, DERP relays) must use
// then, since the OS sends every name to MagicDNS.
func (c *Configurator) SavedResolvers() []netip.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.global {
		return nil
	}
	return slices.Clone(c.saved)
}

// hostResolvers reads the host's resolvers; with uplinks, in resolved
// mode, resolved's list of the links' own servers rather than its stub
// (with "~." on the tunnel link the stub would send every name back to
// lochness).
func (c *Configurator) hostResolvers(uplinks bool) []netip.Addr {
	c.mu.Lock()
	skip := slices.Clone(c.servers)
	c.mu.Unlock()
	data, err := c.readResolvConfSource(uplinks)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil { // asked per forwarded query: logged at 1, 2, 4, ... failures in a row
		if n, log := c.readFails.Fail(); log {
			c.o.Logf("osdns: reading the host's resolvers: %v (failure %d)", err, n)
		}
		return nil
	}
	if n := c.readFails.Recover(); n > 0 {
		c.o.Logf("osdns: the host's resolvers read again after %d failures", n)
	}
	return slices.DeleteFunc(parseResolvConf(data).nameservers, func(a netip.Addr) bool {
		return slices.ContainsFunc(skip, func(s netip.Addr) bool { return s.Unmap() == a.Unmap() })
	})
}

// checkName refuses a domain that is not a plain DNS name, before it can
// name a file or reach a config line (the wire already checked it; this
// adapter does not rely on that).
func checkName(d string) error {
	if err := wire.CheckDNSName(d); err != nil {
		return fmt.Errorf("osdns: %w", err)
	}
	return nil
}
