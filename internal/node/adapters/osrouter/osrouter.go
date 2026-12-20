package osrouter

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/ryanthedev/lochness/internal/kernel/netaddr"
	"github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/osjournal"
)

// Router is a core.Router that removes what it installed on Close (a
// clean stop of lochnessd); Set and Close keep its journal, if any.
type Router interface {
	core.Router
	// Close removes every route, then every address, the router
	// installed, and empties its journal. It tries all of them and
	// returns what failed.
	Close(ctx context.Context) error
}

// Journal entry kinds.
const (
	kindAddr  = "addr"
	kindRoute = "route"
)

// Userspace as a TUN name selects the noop router: the userspace netstack
// has no OS interface. It equals wgdevice.Userspace.
const Userspace = "userspace"

// goos picks the command set; tests set it to reach every table.
var goos = runtime.GOOS

// runner runs one command; tests record or fail it.
type runner func(ctx context.Context, argv []string) error

// runCommand runs argv. An iptables check (-C) exiting 1 also matches
// errNoRule: the rule is not there (any other failure, such as a lock
// timeout, a killed command or a missing binary, says nothing about it).
// A command cut short (its ctx done, or killed by a signal) matches
// errCutShort: whether it changed anything is unknown.
func runCommand(ctx context.Context, argv []string) error {
	out, err := exec.CommandContext(ctx, argv[0], argv[1:]...).CombinedOutput()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return nil
	case ctx.Err() != nil || errors.As(err, &ee) && ee.ExitCode() < 0: // ExitCode is -1 when a signal ended it
		return fmt.Errorf("%s: %w (%w): %s", strings.Join(argv, " "), err, errCutShort, bytes.TrimSpace(out))
	case errors.As(err, &ee) && ee.ExitCode() == 1 && slices.Contains(argv, "-C"):
		return fmt.Errorf("%s: %w (%w): %s", strings.Join(argv, " "), err, errNoRule, bytes.TrimSpace(out))
	}
	return fmt.Errorf("%s: %w: %s", strings.Join(argv, " "), err, bytes.TrimSpace(out))
}

// errCutShort is matched by a runner error for a command whose outcome
// is unknown: cut short by its ctx or killed.
var errCutShort = errors.New("cut short")

// cutShort reports whether err (from a command run under ctx) leaves its
// outcome unknown. Any other failure under a live ctx is a refusal: the
// command changed nothing.
func cutShort(ctx context.Context, err error) bool {
	return ctx.Err() != nil || errors.Is(err, errCutShort)
}

// commands renders the argv of each operation for one OS.
type commands struct {
	up                                   func(dev string) []string
	addAddr, delAddr, addRoute, delRoute func(dev string, p netip.Prefix) []string
}

var commandSets = map[string]commands{
	// iproute2. "replace" is idempotent, so a leftover address or route
	// from an earlier run does not fail the add.
	"linux": {
		up: func(dev string) []string { return []string{"ip", "link", "set", "dev", dev, "up"} },
		addAddr: func(dev string, p netip.Prefix) []string {
			return []string{"ip", "addr", "replace", p.String(), "dev", dev}
		},
		delAddr: func(dev string, p netip.Prefix) []string {
			return []string{"ip", "addr", "del", p.String(), "dev", dev}
		},
		addRoute: func(dev string, p netip.Prefix) []string {
			return append([]string{"ip", "route", "replace"}, linuxRouteArgs(dev, p)...)
		},
		delRoute: func(dev string, p netip.Prefix) []string {
			return append([]string{"ip", "route", "del"}, linuxRouteArgs(dev, p)...)
		},
	},
	// utun is point to point: an address is "addr/bits addr" (Tailscale's
	// router_userspace_bsd.go does the same), routes point at the interface.
	"darwin": {
		up: func(dev string) []string { return []string{"ifconfig", dev, "up"} },
		addAddr: func(dev string, p netip.Prefix) []string {
			return []string{"ifconfig", dev, family(p), p.String(), p.Addr().String()}
		},
		delAddr: func(dev string, p netip.Prefix) []string {
			return []string{"ifconfig", dev, family(p), p.String(), "-alias"}
		},
		// No -q: it hides why a command failed, and an add of a route
		// already there ("File exists") or a delete of one gone ("not in
		// table") must be told from other failures (settled).
		addRoute: func(dev string, p netip.Prefix) []string {
			return []string{"route", "-n", "add", "-" + family(p), p.String(), "-iface", dev}
		},
		delRoute: func(dev string, p netip.Prefix) []string {
			return []string{"route", "-n", "delete", "-" + family(p), p.String(), "-iface", dev}
		},
	},
}

func family(p netip.Prefix) string {
	if p.Addr().Is6() {
		return "inet6"
	}
	return "inet"
}

// New returns the router for the TUN interface tunName: the noop router
// for Userspace, otherwise the one for this OS (Linux or macOS). j, when
// not nil, records what it installs (Recover reads it at the next start).
func New(tunName string, j *osjournal.Journal) (Router, error) {
	return newRouter(tunName, runCommand, asJournal(j))
}

// journal is what the router keeps its record in: an *osjournal.Journal;
// tests use one in memory.
type journal interface {
	Load() ([]osjournal.Entry, error)
	Save([]osjournal.Entry) error
	Path() string
}

// asJournal is j as a journal, nil for none.
func asJournal(j *osjournal.Journal) journal {
	if j == nil {
		return nil
	}
	return j
}

func newRouter(tunName string, run runner, j journal) (Router, error) {
	if tunName == "" {
		return nil, errors.New("osrouter: no TUN name")
	}
	if tunName == Userspace {
		return noop{}, nil
	}
	if err := checkDev(tunName); err != nil {
		return nil, err
	}
	return openRouter(tunName, run, j)
}

// openRouter is the router for dev (none: one that only removes, of what
// j holds), owning, as uncertain (review fix round 2, F1), every entry j
// holds: what Recover kept (keepExit) or could not remove. After a reboot
// the kernel holds none of it, and a crash may have come between the
// journal and the command, so the next Set installs each again (every
// add is idempotent, a switch keeps its adopted saved value) and a
// removal is idempotent. A damaged entry (checkEntry) is dropped: no
// command could be built from it.
func openRouter(dev string, run runner, j journal) (*router, error) {
	cmds, ok := commandSets[goos]
	if !ok {
		return nil, fmt.Errorf("osrouter: no router for %s", goos)
	}
	r := &router{dev: dev, cmds: cmds, run: run, j: j, st: map[osjournal.Entry]entryState{}}
	if j == nil {
		return r, nil
	}
	es, err := j.Load()
	if err != nil {
		return nil, fmt.Errorf("osrouter: %w", err)
	}
	for _, e := range es {
		if checkEntry(e) == nil && !r.has(fwdKey(e)) {
			r.held = append(r.held, e)
			r.st[fwdKey(e)] = uncertain
		}
	}
	r.saved = slices.Clone(es)
	return r, nil
}

// devName is an interface name the router puts on command lines: a
// letter, digit or underscore first (never an option's '-' or iptables'
// '!'), then letters, digits, '_', '.' and '-' (never iptables' '+'
// wildcard), at most 15 bytes (Linux IFNAMSIZ less its NUL).
var devName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$`)

func checkDev(name string) error {
	if !devName.MatchString(name) {
		return fmt.Errorf("osrouter: interface name %q: want up to 15 letters, digits, '_', '.' or '-', not starting with '-'", name)
	}
	return nil
}

type noop struct{}

func (noop) Set(context.Context, core.RouterConfig) error { return nil }
func (noop) Close(context.Context) error                  { return nil }

// Deferred returns a Router that asks name for the interface name on the
// first Set that has something to install, then builds the router with
// New (journaled in j, which may be nil). It serves a TUN created lazily,
// whose name the OS picks (macOS "utun" becomes "utunN");
// wgdevice.(*Device).TUNName fits name. A failed lookup or New is
// returned by that Set and retried by the next.
//
// Before it is built, an empty Set and Close undo what Recover kept in j
// (keepExit), and on Linux remove lochness's policy rule and empty its
// table whatever j says (release): the exit node is no longer wanted,
// so the host must not stay blocked. A failure is returned and what
// failed stays in j.
//
// tun is the TUN name asked for (--tun). Before this process made its
// TUN (name fails), an interface of that name is another process's (a
// running lochnessd that has it, so this one was refused it): the
// release then does nothing, since the rule and table carry no device
// and are that one's (fix round 3, plan row 191). With no such interface
// nobody holds the TUN, and whatever a crashed run left is released.
func Deferred(tun string, name func() (string, error), j *osjournal.Journal) Router {
	return deferredWith(tun, name, asJournal(j), runCommand)
}

// deferredWith is Deferred with the runner run (tests fake it).
func deferredWith(tun string, name func() (string, error), j journal, run runner) Router {
	d := &deferred{name: name, newRouter: func(dev string) (Router, error) { return newRouter(dev, run, j) }}
	d.release = func(ctx context.Context) error {
		if tun == Userspace {
			// The noop router's: nothing on the OS, whatever name says (before
			// the netstack TUN exists name fails; a userspace daemon refused
			// or stopped early must not run the Linux backstop, which would
			// take a running daemon's rule and table 5270: plan 3 row 197).
			return nil
		}
		switch n, err := name(); {
		case err == nil && n == Userspace:
			return nil // the noop router's: nothing on the OS
		case err != nil && heldElsewhere(tun):
			return nil
		}
		r, err := openRouter("", run, j)
		if err != nil {
			// The journal cannot be read (fix round 3, review major 1): what
			// it held is unknown, but on Linux the backstop still takes out
			// lochness's rules and table, so the host is never left blocked.
			return errors.Join(err, linuxBackstop(ctx, run))
		}
		return r.Close(ctx)
	}
	return d
}

// heldElsewhere reports whether the TUN tun, which this process has not
// made, exists all the same: another process holds it.
func heldElsewhere(tun string) bool { return tun != "" && ifaceExists(tun) }

// linuxBackstop is the whole backstop on Linux, nothing elsewhere.
func linuxBackstop(ctx context.Context, run runner) error {
	if goos != "linux" {
		return nil
	}
	return backstop(ctx, run, true)
}

type deferred struct {
	name      func() (string, error)
	newRouter func(string) (Router, error)
	release   func(context.Context) error

	mu sync.Mutex
	r  Router
}

// Close closes the router once built; before that nothing was installed.
func (d *deferred) Close(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.r == nil {
		return d.releaseKept(ctx)
	}
	return d.r.Close(ctx)
}

// wantsExit reports whether cfg routes a default route into the tunnel.
func wantsExit(cfg core.RouterConfig) bool {
	return slices.ContainsFunc(cfg.Routes, netaddr.IsDefaultRoute)
}

// releaseKept undoes what Recover kept for a router never built.
func (d *deferred) releaseKept(ctx context.Context) error { return d.release(ctx) }

func (d *deferred) Set(ctx context.Context, cfg core.RouterConfig) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.r == nil {
		if len(cfg.Addresses) == 0 && len(cfg.Routes) == 0 {
			return d.releaseKept(ctx) // nothing installed yet but what Recover kept
		}
		n, err := d.name()
		if err != nil {
			return fmt.Errorf("osrouter: %w", err)
		}
		if d.r, err = d.newRouter(n); err != nil {
			if wantsExit(cfg) {
				return err // closed stays closed
			}
			// No exit node wanted and no router (its journal unreadable):
			// release all the same (review major 1).
			return errors.Join(err, d.release(ctx))
		}
	}
	return d.r.Set(ctx, cfg)
}

// router installs addresses, routes and forwarding on one interface.
//
// Two invariants hold it together (plan 3 phase 7 rework):
//
//   - The journal covers the kernel. Every kernel change goes through
//     change, which journals an add before its command runs, keeps an
//     entry whose command was cut short (uncertain), and runs commands
//     that are idempotent both ways (kernelOp), so an entry can always be
//     installed or removed again. save is the one journal writer and
//     writes exactly held, which holds every entry the kernel may hold
//     from this router, including the one in flight.
//   - Removal never trusts memory alone: on Linux, a release (no exit
//     node wanted) also removes lochness's unreachable defaults and LAN
//     throws, and with no tunnel route the policy rule and the whole
//     table, whatever held says (backstop).
type router struct {
	dev  string // "" for a router that only removes (Deferred's release)
	cmds commands
	run  runner
	j    journal // nil: no journal

	mu    sync.Mutex
	up    bool
	held  []osjournal.Entry              // what the kernel may hold from this router, in install order (forward.go: a switch with its saved value)
	st    map[osjournal.Entry]entryState // per held entry (by fwdKey)
	saved []osjournal.Entry              // what the journal holds (as last saved)
	clean cleanLevel                     // what the backstop removed since an exit node was last wanted (Linux)
}

// entryState is what the router knows of a held entry.
type entryState int

const (
	installed entryState = iota // its command succeeded
	pending                     // journaled ahead; no command for it ran since: not installed
	uncertain                   // a command for it was cut short, or adopted from the journal: maybe installed
)

// cleanLevel is how much exit state the backstop has removed.
type cleanLevel int

const (
	cleanNone cleanLevel = iota
	cleanExit            // the unreachable defaults and LAN throws
	cleanAll             // also the policy rules and the table
)

// Set makes the interface match cfg, in this order: stale forwarding
// goes (forward.go), stale routes go (and those the OS drops with the
// addresses that go, to be installed again), stale addresses go, the stale table set-up goes
// (exit.go; then, without an exit node, the backstop), every new entry
// is journaled ahead, the link comes up once, new addresses, the table's
// set-up, new routes, then new forwarding. The first failing command
// stops Set; the journal then holds every entry the kernel may hold, and
// the next Set finishes the job. Forwarding on another OS than Linux
// fails before anything changes (ErrNoForwarding). A failure in setting
// up forwarding (on another OS, or in installing it) matches
// core.ErrForwarding, and in installing it is a *core.ForwardingError
// naming the family of the entry that failed; removing stale forwarding, a journal write and a
// Set cut short by ctx do not.
func (r *router) Set(ctx context.Context, cfg core.RouterConfig) (err error) {
	fwd := forwardWanted(cfg.Forward, r.dev)
	if len(fwd) > 0 && goos != "linux" {
		return fmt.Errorf("%w: %w (asked on %s)", core.ErrForwarding, ErrNoForwarding, goos)
	}
	var table []osjournal.Entry // exit.go
	if goos == "linux" {
		table = tableWanted(cfg)
	} else {
		cfg.Routes = darwinRoutes(cfg)
	}
	addrs, routes := r.entries(kindAddr, cfg.Addresses), r.entries(kindRoute, cfg.Routes)
	r.mu.Lock()
	defer r.mu.Unlock()
	defer func() { err = errors.Join(err, r.settle()) }()
	if err := r.dropStaleForwards(ctx, fwd); err != nil {
		return err
	}
	// Routes go again with the addresses the OS drops them with: all of
	// them when every address goes (macOS ties a route to the interface's
	// address), and on Linux the IPv4 ones with the last IPv4 address
	// (the kernel flushes the device's IPv4 routes then).
	reset := map[bool]bool{} // per family, IPv4: true
	allGo := len(r.heldOf(kindAddr)) > 0
	for _, is4 := range []bool{true, false} {
		had, kept := false, false
		for _, e := range r.heldOf(kindAddr) {
			kept = kept || slices.Contains(addrs, e) && e.Prefix.Addr().Is4() == is4
			had = had || e.Prefix.Addr().Is4() == is4
			allGo = allGo && !slices.Contains(addrs, e)
		}
		reset[is4] = goos == "linux" && is4 && had && !kept
	}
	reset[true], reset[false] = reset[true] || allGo, allGo
	for _, e := range r.heldOf(kindRoute) {
		if reset[e.Prefix.Addr().Is4()] || !slices.Contains(routes, e) {
			if err := r.change(ctx, e, false); err != nil {
				return err
			}
		}
	}
	for _, e := range r.heldOf(kindAddr) {
		if !slices.Contains(addrs, e) {
			if err := r.change(ctx, e, false); err != nil {
				return err
			}
		}
	}
	// The table's set-up after its stale routes (exit.go: the rule first,
	// the switch last).
	if err := r.removeTable(ctx, func(e osjournal.Entry) bool { return !slices.Contains(table, fwdKey(e)) }, true); err != nil {
		return err
	}
	if err := r.release(ctx, table); err != nil {
		return err
	}
	if err := r.journalAhead(slices.Concat(addrs, table, routes, fwd)); err != nil {
		return err // nothing is installed that the journal would not know of
	}
	if !r.up && len(addrs)+len(routes) > 0 {
		if err := r.exec(ctx, r.cmds.up(r.dev)); err != nil { // not a change to undo: the TUN is the data plane's
			return err
		}
		r.up = true
	}
	if err := r.installAll(ctx, addrs); err != nil {
		return err
	}
	// The table's set-up before its routes; a failure is the Set's, not
	// core.ErrForwarding (no route goes in without it).
	if err := r.installAll(ctx, table); err != nil {
		return err
	}
	if err := r.installAll(ctx, routes); err != nil {
		return err
	}
	for _, e := range fwd {
		if err := r.installAll(ctx, []osjournal.Entry{e}); err != nil {
			// Cut short (ctx) or the journal: not the forwarding's own
			// failure, so the netmap fails and is retried as a whole.
			if cutShort(ctx, err) || errors.As(err, new(journalError)) {
				return err
			}
			// The family of the entry that failed (task 88): the core then
			// sets cfg with the other family's forwarding only, else
			// without any, which removes what is half in place.
			return &core.ForwardingError{IPv6: entryIs6(e), Err: err}
		}
	}
	return nil
}

// entryIs6 reports whether forwarding entry e is IPv6's: its prefix, or
// for a switch its path.
func entryIs6(e osjournal.Entry) bool {
	if e.Kind == kindSysctl {
		return e.Path == sysctlIPv6
	}
	return e.Prefix.Addr().Is6()
}

// Close implements Router: forwarding goes first (a switch back to its
// old value), then routes and addresses, then the table's set-up
// (exit.go), then, on Linux, the backstop. It tries all of them; what
// failed stays held and journaled, and is returned.
func (r *router) Close(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	var errs []error
	if err := r.removeForwards(ctx, func(e osjournal.Entry) bool { return !isTableKind(e) }, false); err != nil {
		errs = append(errs, err)
	}
	for _, kind := range []string{kindRoute, kindAddr} {
		for _, e := range r.heldOf(kind) {
			if err := r.change(ctx, e, false); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if err := r.removeTable(ctx, func(osjournal.Entry) bool { return true }, false); err != nil {
		errs = append(errs, err)
	}
	r.clean = cleanNone // whatever an earlier backstop did: Close always runs it
	if err := r.release(ctx, nil); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(append(errs, r.settle())...)
}

// change is the router's one way to change the kernel: entry e installed
// (add) or removed. r.mu is held.
//
//   - A new entry is held, as pending, and journaled before its command
//     runs (a switch with the value it had before lochness).
//   - Its command (kernelOp) is idempotent: an add of an entry already
//     there and a removal of one gone succeed.
//   - Cut short (ctx done, the command killed: its outcome unknown), the
//     entry stays held as uncertain: journaled, installed again by the
//     next Set that wants it, removed (idempotently) by the next that
//     does not.
//   - Refused under a live ctx, the kernel did not change: a pending
//     entry is dropped (never installed), any other keeps its state.
//   - Done, an added entry is installed, a removed one is dropped (the
//     journal follows at the next save; until then it holds more than
//     the kernel, never less).
func (r *router) change(ctx context.Context, e osjournal.Entry, add bool) error {
	k := fwdKey(e)
	if add && !r.has(k) {
		if e.Kind == kindSysctl {
			old, err := readSysctl(e.Path)
			if err != nil {
				return err
			}
			e.Value = old
		}
		r.held = append(r.held, e)
		r.st[k] = pending
		if err := r.save(); err != nil {
			r.drop(k)
			return journalError{err}
		}
	}
	if i := slices.IndexFunc(r.held, func(h osjournal.Entry) bool { return fwdKey(h) == k }); i >= 0 {
		e = r.held[i] // the held one: a switch's saved value
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("osrouter: %w", err) // nothing ran: its state stands
	}
	err := kernelOp(ctx, r.run, r.cmds, e, add)
	switch {
	case err == nil && add:
		r.st[k] = installed
	case err == nil:
		r.drop(k)
	case cutShort(ctx, err):
		r.st[k] = uncertain
	case r.st[k] == pending:
		r.drop(k)
	}
	return err
}

// journalAhead holds every entry of want not held yet, as pending, and
// journals them in one write (switches are journaled by change, with
// their saved value). r.mu is held.
func (r *router) journalAhead(want []osjournal.Entry) error {
	n := len(r.held)
	for _, w := range want {
		if !r.has(w) && w.Kind != kindSysctl {
			r.held = append(r.held, w)
			r.st[w] = pending
		}
	}
	if err := r.save(); err != nil {
		for _, w := range r.held[n:] {
			delete(r.st, w)
		}
		r.held = r.held[:n]
		return journalError{err}
	}
	return nil
}

// installAll installs, in order, each entry of want not installed yet.
// r.mu is held.
func (r *router) installAll(ctx context.Context, want []osjournal.Entry) error {
	for _, w := range want {
		if st, ok := r.st[w]; !ok || st != installed {
			if err := r.change(ctx, w, true); err != nil {
				return err
			}
		}
	}
	return nil
}

// settle drops what is still pending (no command for it ran: the kernel
// does not hold it) and saves. r.mu is held.
func (r *router) settle() error {
	for _, e := range slices.Clone(r.held) {
		if r.st[fwdKey(e)] == pending {
			r.drop(fwdKey(e))
		}
	}
	return r.save()
}

// save is the router's one journal writer: it writes held, unless the
// journal holds exactly that already. r.mu is held.
func (r *router) save() error {
	if r.j == nil || slices.Equal(r.held, r.saved) {
		return nil
	}
	if err := r.j.Save(r.held); err != nil {
		return fmt.Errorf("osrouter: %w", err)
	}
	r.saved = slices.Clone(r.held)
	return nil
}

// has reports whether entry k (a fwdKey) is held.
func (r *router) has(k osjournal.Entry) bool {
	_, ok := r.st[k]
	return ok
}

// drop forgets held entry k.
func (r *router) drop(k osjournal.Entry) {
	delete(r.st, k)
	r.held = slices.DeleteFunc(r.held, func(e osjournal.Entry) bool { return fwdKey(e) == k })
}

// heldOf is the held entries of kind, in a fixed order (sorted by
// prefix), so commands are deterministic.
func (r *router) heldOf(kind string) []osjournal.Entry {
	var out []osjournal.Entry
	for _, e := range r.held {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	slices.SortFunc(out, func(a, b osjournal.Entry) int { return comparePrefix(a.Prefix, b.Prefix) })

	return out
}

// entries is ps as entries of kind on the router's interface.
func (r *router) entries(kind string, ps []netip.Prefix) []osjournal.Entry {
	out := make([]osjournal.Entry, 0, len(ps))
	for _, p := range ps {
		if e := (osjournal.Entry{Kind: kind, Dev: r.dev, Prefix: p}); !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	return out
}

func (r *router) exec(ctx context.Context, argv []string) error {
	if err := r.run(ctx, argv); err != nil {
		return fmt.Errorf("osrouter: %w", err)
	}
	return nil
}

// kernelOp runs the idempotent command that installs (add) or removes
// entry e: an address or route on e.Dev, a table entry (exit.go), an
// iptables rule (checked before an insert; a delete that fails checked
// after), or a switch (written; back to its saved value on removal).
func kernelOp(ctx context.Context, run runner, cmds commands, e osjournal.Entry, add bool) error {
	switch {
	case e.Kind == kindSysctl:
		v := e.Value
		if add {
			v = "1"
		}
		return writeSysctl(e.Path, v)
	case e.Kind == kindAddr || e.Kind == kindRoute:
		argv := map[[2]bool]func(string, netip.Prefix) []string{
			{true, true}: cmds.addAddr, {true, false}: cmds.delAddr, {false, true}: cmds.addRoute, {false, false}: cmds.delRoute,
		}[[2]bool{e.Kind == kindAddr, add}](e.Dev, e.Prefix)
		return runSettled(ctx, run, argv, add)
	case isIPKind(e.Kind):
		op := "del"
		if add {
			op = "add"
		}
		return runSettled(ctx, run, ipArgv(op, e), add)
	}
	if add {
		switch err := run(ctx, ruleArgv("-C", e)); {
		case err == nil:
			return nil // there already
		case cutShort(ctx, err) || !errors.Is(err, errNoRule): // unknown: an insert could add it twice
			return fmt.Errorf("osrouter: %w", err)
		}
		return runSettled(ctx, run, ruleArgv("-I", e), true)
	}
	err := run(ctx, ruleArgv("-D", e))
	if err == nil || cutShort(ctx, err) {
		return wrap(err)
	}
	// A delete fails for a rule that is not there ("Bad rule"): gone is
	// what it wanted; the check tells that from other failures.
	if cerr := run(ctx, ruleArgv("-C", e)); cerr != nil && !cutShort(ctx, cerr) && errors.Is(cerr, errNoRule) {
		return nil
	}
	return fmt.Errorf("osrouter: %w", err)
}

// runSettled runs argv; a failure that only says the entry is already as
// wanted (settled) succeeds. A command cut short is never settled.
func runSettled(ctx context.Context, run runner, argv []string, add bool) error {
	if err := run(ctx, argv); err != nil && (cutShort(ctx, err) || !settled(add, err)) {
		return fmt.Errorf("osrouter: %w", err)
	}
	return nil
}

// settled reports whether a failed command's err only says its entry is
// already as wanted: there already for an add ("File exists": a
// duplicate ip rule, a macOS route), gone for a removal (an ip route:
// "No such process", an ip rule: "No such file or directory", an
// address: "Cannot assign requested address" from ip, "Can't assign
// requested address" from ifconfig, a macOS route: "not in table", any
// of a family the host has turned off, a table that never existed).
func settled(add bool, err error) bool {
	msg := err.Error()
	if add {
		return strings.Contains(msg, "File exists")
	}
	// "Address family not supported": IPv6 is off, so none of it can be
	// there; "FIB table does not exist": a flush of a table that never held
	// a route (measured: ip -4 route flush table 5270 exits 2 so).
	for _, s := range []string{"No such process", "No such file or directory", "assign requested address", "not in table",
		"Address family not supported", "FIB table does not exist"} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

func wrap(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("osrouter: %w", err)
}

func set(ps []netip.Prefix) map[netip.Prefix]bool {
	m := make(map[netip.Prefix]bool, len(ps))
	for _, p := range ps {
		m[p] = true
	}
	return m
}

// sorted lists m's prefixes in a fixed order, so commands are
// deterministic.
func sorted(m map[netip.Prefix]bool) []netip.Prefix {
	return slices.SortedFunc(maps.Keys(m), comparePrefix)
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return cmp.Compare(a.Bits(), b.Bits())
}
