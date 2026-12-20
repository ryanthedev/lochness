package osrouter

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/ryanthedev/lochness/internal/kernel/netaddr"
	"github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/osjournal"
)

// Forwarding journal entry kinds (Linux; plan 3 phase 6). Rules are
// iptables (ip6tables for IPv6) rules naming the TUN; a sysctl entry
// holds the value the switch had before lochness turned it on.
const (
	kindForwardIn  = "forward-in"  // filter FORWARD -i <tun> -d <Prefix> -j ACCEPT: one per forwarded route
	kindForwardOut = "forward-out" // filter FORWARD -o <tun> -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT; Prefix: the family (0.0.0.0/0 or ::/0)
	kindSNAT       = "snat"        // nat POSTROUTING -s <Prefix> -d <Dst> ! -o <tun> -j MASQUERADE: one per source and route of a family (no -d for a default route Dst)
	kindSysctl     = "sysctl"      // Path under procRoot; Value: its value before
)

// sysctlValue is what a forwarding switch's saved value may be.
var sysctlValue = regexp.MustCompile(`^[0-9]{1,3}$`)

// procRoot is where the forwarding switches are read and written; tests
// point it at a temporary directory.
var procRoot = "/proc/sys"

// The forwarding switch of each family, under procRoot.
const (
	sysctlIPv4 = "net/ipv4/ip_forward"
	sysctlIPv6 = "net/ipv6/conf/all/forwarding"
)

var (
	anyIPv4 = netip.MustParsePrefix("0.0.0.0/0")
	anyIPv6 = netip.MustParsePrefix("::/0")
)

// ErrNoForwarding is matched by a Set asking for forwarding on an OS this
// router cannot forward on (only Linux can).
var ErrNoForwarding = errors.New("osrouter: forwarding for the tailnet is Linux-only")

// fwdKey is a forwarding entry without its Value: what Set compares.
func fwdKey(e osjournal.Entry) osjournal.Entry { e.Value = ""; return e }

// forwardWanted is the entries f needs on dev, in install order: per
// family a FORWARD accept from the TUN to each route of that family and
// one into the TUN for replies only (nothing else on the host may start
// traffic into the tailnet), then SNAT per source and route of that
// family (only tailnet traffic to a served route is masqueraded, never
// anything else the host forwards), then the switch (so forwarding
// starts with its rules in place).
func forwardWanted(f core.Forwarding, dev string) []osjournal.Entry {
	var rules, switches []osjournal.Entry
	for _, fam := range []struct {
		on     bool
		any    netip.Prefix
		sysctl string
	}{{f.IPv4, anyIPv4, sysctlIPv4}, {f.IPv6, anyIPv6, sysctlIPv6}} {
		if !fam.on {
			continue
		}
		for _, rt := range f.Routes {
			if rt.Addr().Is4() == fam.any.Addr().Is4() {
				rules = append(rules, osjournal.Entry{Kind: kindForwardIn, Dev: dev, Prefix: rt.Masked()})
			}
		}
		rules = append(rules, osjournal.Entry{Kind: kindForwardOut, Dev: dev, Prefix: fam.any})
		for _, src := range f.Sources {
			for _, rt := range f.Routes {
				if f.SNAT && src.Addr().Is4() == fam.any.Addr().Is4() && rt.Addr().Is4() == fam.any.Addr().Is4() {
					rules = append(rules, osjournal.Entry{Kind: kindSNAT, Dev: dev, Prefix: src.Masked(), Dst: rt.Masked()})
				}
			}
		}
		switches = append(switches, osjournal.Entry{Kind: kindSysctl, Path: fam.sysctl})
	}
	return append(rules, switches...)
}

// ruleArgv is the iptables command op ("-C" check, "-I" insert, "-D"
// delete) for rule e.
func ruleArgv(op string, e osjournal.Entry) []string {
	if e.Kind == kindMarkSave || e.Kind == kindMarkRestore {
		return markArgv(op, e)
	}
	bin := "iptables"
	if e.Prefix.Addr().Is6() {
		bin = "ip6tables"
	}
	switch e.Kind {
	case kindForwardIn:
		return []string{bin, "-w", op, "FORWARD", "-i", e.Dev, "-d", e.Prefix.String(), "-j", "ACCEPT"}
	case kindForwardOut:
		return []string{bin, "-w", op, "FORWARD", "-o", e.Dev, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"}
	}
	argv := []string{bin, "-w", "-t", "nat", op, "POSTROUTING", "-s", e.Prefix.String()}
	// An exit node (plan 3 phase 7) serves the default route: everything
	// leaving another interface, so no -d.
	if !netaddr.IsDefaultRoute(e.Dst) {
		argv = append(argv, "-d", e.Dst.String())
	}
	return append(argv, "!", "-o", e.Dev, "-j", "MASQUERADE")
}

// errNoRule is matched by a runner error for an iptables check (-C) that
// found no such rule (exit status 1).
var errNoRule = errors.New("no such rule")

// journalError is a journal write that failed while installing: not a
// forwarding failure (Set does not report it as core.ErrForwarding), so
// the netmap fails and is retried.
type journalError struct{ error }

func (e journalError) Unwrap() error { return e.error }

// removeForwards removes the held forwarding entries drop picks,
// switches before rules (forwarding stops first); those whose removal
// failed stay held. With stop set the first failure ends it; else it
// tries all. r.mu is held.
func (r *router) removeForwards(ctx context.Context, drop func(osjournal.Entry) bool, stop bool) error {
	var errs []error
	for _, sw := range []bool{true, false} {
		for _, e := range slices.Clone(r.held) {
			if !isForwardKind(e.Kind) || (e.Kind == kindSysctl) != sw || !drop(e) || len(errs) > 0 && stop {
				continue
			}
			if err := r.change(ctx, e, false); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// removeTable removes the held table entries drop picks (exit.go), in
// tableRank order: the policy rules, the throws and unreachable routes,
// connmark, the switch last. Those whose removal failed stay held; with
// stop set the first failure ends it (what is left stays consistent: a
// rule never outlives the switch its replies need). r.mu is held.
func (r *router) removeTable(ctx context.Context, drop func(osjournal.Entry) bool, stop bool) error {
	var errs []error
	for rank := range 6 {
		for _, e := range slices.Clone(r.held) {
			if !isTableKind(e) || tableRank(e) != rank || !drop(e) || len(errs) > 0 && stop {
				continue
			}
			if err := r.change(ctx, e, false); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// dropStaleForwards removes the held forwarding want no longer holds
// (all of it for none). r.mu is held.
func (r *router) dropStaleForwards(ctx context.Context, want []osjournal.Entry) error {
	return r.removeForwards(ctx, func(e osjournal.Entry) bool { return !isTableKind(e) && !slices.Contains(want, fwdKey(e)) }, true)
}

// sysRead and sysWrite read and write a switch under procRoot; tests
// fake them.
var (
	sysRead  = func(path string) ([]byte, error) { return os.ReadFile(filepath.Join(procRoot, path)) }
	sysWrite = func(path string, b []byte) error { return os.WriteFile(filepath.Join(procRoot, path), b, 0o644) }
)

func readSysctl(path string) (string, error) {
	b, err := sysRead(path)
	if err != nil {
		return "", fmt.Errorf("osrouter: reading the switch %s: %w", path, err)
	}
	return strings.TrimSpace(string(b)), nil
}

func writeSysctl(path, v string) error {
	if err := sysWrite(path, []byte(v+"\n")); err != nil {
		return fmt.Errorf("osrouter: setting the switch %s to %s: %w", path, v, err)
	}
	return nil
}

// checkEntry reports why Recover must not act on journal entry e: an
// unknown kind, an interface name lochness would not use, a missing or
// wrong prefix for its kind, or a switch other than the two forwarding
// ones (with a saved value that is not a small number). The journal is
// lochness's own 0600 file; this keeps a damaged one from turning into
// arbitrary iptables arguments or file writes.
func checkEntry(e osjournal.Entry) error {
	switch e.Kind {
	case kindSysctl:
		if e.Path != sysctlIPv4 && e.Path != sysctlIPv6 && e.Path != sysctlSrcValidMark {
			return fmt.Errorf("%q is not a forwarding or src_valid_mark switch", e.Path)
		}
		if !sysctlValue.MatchString(e.Value) {
			return fmt.Errorf("switch %s: saved value %q is not a number", e.Path, e.Value)
		}
		return nil
	case kindExitRule, kindMarkSave, kindMarkRestore, kindUnreachable: // no interface: a family's rule or route
		if e.Prefix != anyIPv4 && e.Prefix != anyIPv6 {
			return fmt.Errorf("a %s for %s, not a family (0.0.0.0/0 or ::/0)", e.Kind, e.Prefix)
		}
		return nil
	case kindThrow: // the rule of tableWanted (fix round 2 F6): masked, inside the LAN ranges
		if !netaddr.IsLANPrefix(e.Prefix) || e.Prefix != e.Prefix.Masked() {
			return fmt.Errorf("a %s for %s, not a LAN prefix", e.Kind, e.Prefix)
		}
		return nil
	case kindRoute, kindAddr, kindForwardIn, kindForwardOut, kindSNAT:
	default:
		return fmt.Errorf("unknown kind %q", e.Kind)
	}
	if err := checkDev(e.Dev); err != nil {
		return err
	}
	switch {
	case !e.Prefix.IsValid():
		return fmt.Errorf("a %s on %s without a valid prefix", e.Kind, e.Dev)
	case e.Kind == kindForwardOut && e.Prefix != anyIPv4 && e.Prefix != anyIPv6:
		return fmt.Errorf("a %s on %s for %s, not a family (0.0.0.0/0 or ::/0)", e.Kind, e.Dev, e.Prefix)
	case e.Kind == kindSNAT && (!e.Dst.IsValid() || e.Dst.Addr().Is4() != e.Prefix.Addr().Is4()):
		return fmt.Errorf("a %s on %s from %s without a valid destination of its family", e.Kind, e.Dev, e.Prefix)
	}
	return nil
}

// isForwardKind reports whether kind is a forwarding entry.
func isForwardKind(kind string) bool {
	switch kind {
	case kindForwardIn, kindForwardOut, kindSNAT, kindSysctl, kindExitRule, kindMarkSave, kindMarkRestore, kindUnreachable, kindThrow:
		return true
	}
	return false
}
