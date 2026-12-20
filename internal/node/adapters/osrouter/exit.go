package osrouter

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"

	"github.com/ryanthedev/lochness/internal/kernel/netaddr"
	"github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/bypass"
	"github.com/ryanthedev/lochness/internal/platform/osjournal"
)

// The tunnel's routing (plan 3 phase 7) keeps lochness's own traffic off
// the tunnel and never replaces the host's default route.
//
//   - Linux: every tunnel route (the overlay, the MagicDNS address,
//     accepted subnet routes, an exit node's default routes) goes into
//     lochness's own table (tunnelTable), and a policy rule per family
//     sends every packet without lochness's mark (bypass.Mark: the
//     control, DERP, peer UDP and DNS forwarder sockets carry it) to
//     that table; marked packets skip it, reach the main table and the
//     uplink, even when an accepted subnet route or a default route
//     covers their destination (plan 3 row 101). So that a strict
//     rp_filter keeps the replies to marked sockets, the mark is saved on
//     the connection and restored on its replies (connmark) and
//     net.ipv4.conf.all.src_valid_mark is on, while the table has routes.
//     While an exit node is chosen the table also holds an unreachable
//     default route per family at the highest metric: with the TUN gone
//     (a crash) or its routes briefly out (an address change), unmarked
//     traffic is refused, never sent out the uplink (fail closed); with
//     --exit-node-allow-lan the host's LAN prefixes are "throw" routes
//     there (looked up in the main table, so they stay on the LAN). All
//     of it is journaled, installed before the routes and removed after
//     them (the rule first, then connmark, then the switch), and undone
//     by Recover (a rule outlives the TUN).
//   - macOS: a default route is installed as its two halves (/1 each),
//     which win over the host's default by length and leave it in place:
//     the link monitor still reports its interface, and the sockets the
//     bypass binds to that interface (IP_BOUND_IF) keep using it. Without
//     --exit-node-allow-lan the host's LAN prefixes go in as their two
//     halves too (longer than the LAN's on-link route), so LAN traffic
//     goes through the exit node as on Linux.
const (
	kindExitRule    = "exit-rule"        // ip rule: not fwmark Mark/Mask lookup tunnelTable; Prefix: the family
	kindMarkSave    = "mark-save"        // mangle OUTPUT: a packet carrying the mark saves it on its connection; Prefix: the family
	kindMarkRestore = "mark-restore"     // mangle PREROUTING: a reply of such a connection gets the mark back; Prefix: the family
	kindUnreachable = "exit-unreachable" // unreachable default route in tunnelTable at unreachableMetric; Prefix: the family
	kindThrow       = "lan-throw"        // throw route in tunnelTable; Prefix: a LAN prefix kept local

	tunnelTable       = 5270       // lochness's routing table
	exitPriority      = 5270       // its policy rule's priority, ahead of the main table's (32766)
	unreachableMetric = 4294967295 // below every other route of the table

	sysctlSrcValidMark = "net/ipv4/conf/all/src_valid_mark" // rp_filter honours the restored mark
)

var markArg = fmt.Sprintf("%#x/%#x", bypass.Mark, bypass.Mask)

// tableWanted is what cfg's routes need on Linux, in install order: the
// switch, the connmark rules, the unreachable defaults and LAN throws
// (an exit node chosen), then the policy rules.
func tableWanted(cfg core.RouterConfig) []osjournal.Entry {
	var v4, v6 bool
	for _, p := range cfg.Routes {
		v4, v6 = v4 || p.Addr().Is4(), v6 || p.Addr().Is6()
	}
	if !v4 && !v6 {
		return nil
	}
	var es, rules []osjournal.Entry
	if v4 {
		es = append(es, osjournal.Entry{Kind: kindSysctl, Path: sysctlSrcValidMark})
	}
	exit := false
	for _, fam := range []struct {
		on  bool
		any netip.Prefix
	}{{v4, anyIPv4}, {v6, anyIPv6}} {
		if !fam.on {
			continue
		}
		es = append(es, osjournal.Entry{Kind: kindMarkSave, Prefix: fam.any}, osjournal.Entry{Kind: kindMarkRestore, Prefix: fam.any})
		if slices.Contains(cfg.Routes, fam.any) {
			exit = true
			es = append(es, osjournal.Entry{Kind: kindUnreachable, Prefix: fam.any})
		}
		rules = append(rules, osjournal.Entry{Kind: kindExitRule, Prefix: fam.any})
	}
	if exit && cfg.AllowLAN {
		for _, p := range cfg.LAN {
			// Only a prefix inside the LAN ranges (fix round 2 F6); an
			// accepted subnet route equal to it wins (the tunnel route
			// and the throw share a key in the table; plan 3 row 159).
			if netaddr.IsLANPrefix(p) && !slices.Contains(cfg.Routes, p.Masked()) {
				es = append(es, osjournal.Entry{Kind: kindThrow, Prefix: p.Masked()})
			}
		}
	}
	return append(es, rules...)
}

// isTableKind reports whether e is part of the tunnel table's set-up
// (tableWanted) rather than forwarding.
func isTableKind(e osjournal.Entry) bool {
	switch e.Kind {
	case kindExitRule, kindMarkSave, kindMarkRestore, kindUnreachable, kindThrow:
		return true
	}
	return e.Kind == kindSysctl && e.Path == sysctlSrcValidMark
}

// tableRank orders the removal of table entries: the policy rules first
// (the table stops being used), then the throws and unreachable routes,
// then connmark, the switch last (replies to marked sockets are kept
// until nothing can send them through the table).
func tableRank(e osjournal.Entry) int {
	return slices.Index([]string{kindExitRule, kindThrow, kindUnreachable, kindMarkRestore, kindMarkSave, kindSysctl}, e.Kind)
}

// markArgv is the iptables command op for connmark rule e.
func markArgv(op string, e osjournal.Entry) []string {
	bin := "iptables"
	if e.Prefix.Addr().Is6() {
		bin = "ip6tables"
	}
	mask := fmt.Sprintf("%#x", bypass.Mask)
	if e.Kind == kindMarkSave {
		return []string{bin, "-w", "-t", "mangle", op, "OUTPUT", "-m", "mark", "--mark", markArg,
			"-j", "CONNMARK", "--save-mark", "--nfmask", mask, "--ctmask", mask}
	}
	return []string{bin, "-w", "-t", "mangle", op, "PREROUTING", "-m", "connmark", "--mark", markArg,
		"-j", "CONNMARK", "--restore-mark", "--nfmask", mask, "--ctmask", mask}
}

// ipArgv is the ip command add ("add") or del ("del") for table entry e
// (a policy rule, an unreachable default or a throw route).
func ipArgv(op string, e osjournal.Entry) []string {
	table := strconv.Itoa(tunnelTable)
	switch e.Kind {
	case kindUnreachable:
		if op == "add" {
			op = "replace"
		}
		return []string{"ip", "route", op, "unreachable", e.Prefix.String(), "table", table, "metric", strconv.Itoa(unreachableMetric)}
	case kindThrow:
		if op == "add" {
			op = "replace"
		}
		return []string{"ip", "route", op, "throw", e.Prefix.String(), "table", table}
	}
	fam := "-4"
	if e.Prefix.Addr().Is6() {
		fam = "-6"
	}
	return []string{"ip", fam, "rule", op, "not", "fwmark", markArg, "table", table, "priority", strconv.Itoa(exitPriority)}
}

// maxRuleCopies bounds the backstop's deletes of the policy rule.
const maxRuleCopies = 8

// release is the backstop (Linux), run by a Set without an exit node
// (cfg's table set-up is table) and by Close: whatever the router holds
// or the journal says, lochness's unreachable defaults and LAN throws
// go, and with no tunnel route at all its policy rules and every route
// of its table too (backstop). Lochness owns them alone: table 5270, and
// a rule matched by its whole selector (Tailscale's own rule at priority
// 5270 looks up table 52 and carries no lochness mark). A Set runs it
// once until an exit node is wanted again; r.mu is held.
func (r *router) release(ctx context.Context, table []osjournal.Entry) error {
	if goos != "linux" {
		return nil
	}
	if slices.ContainsFunc(table, func(e osjournal.Entry) bool { return e.Kind == kindUnreachable }) {
		r.clean = cleanNone
		return nil
	}
	need := cleanExit
	if len(table) == 0 {
		need = cleanAll
	} else if r.clean > cleanExit {
		r.clean = cleanExit // the rule and table come back: a later full release runs the whole backstop again (review minor 4)
	}
	if r.clean >= need {
		return nil
	}
	if err := backstop(ctx, r.run, need == cleanAll); err != nil {
		return err
	}
	r.clean = need
	return nil
}

// backstop removes, per family, lochness's unreachable default and LAN
// throws from its table, and with all its policy rule (each copy, by its
// whole selector) and the whole table: whatever the journal holds, so a
// lost or damaged journal never leaves the host blocked past a release.
func backstop(ctx context.Context, run runner, all bool) error {
	var errs []error
	fams := []netip.Prefix{anyIPv4, anyIPv6}
	flush := func(fam netip.Prefix, extra ...string) {
		f := "-4"
		if fam.Addr().Is6() {
			f = "-6"
		}
		if err := runSettled(ctx, run, append([]string{"ip", f, "route", "flush", "table", strconv.Itoa(tunnelTable)}, extra...), false); err != nil {
			errs = append(errs, err)
		}
	}
	if !all {
		for _, fam := range fams {
			if err := runSettled(ctx, run, ipArgv("del", osjournal.Entry{Kind: kindUnreachable, Prefix: fam}), false); err != nil {
				errs = append(errs, err)
			}
			flush(fam, "type", "throw")
		}
		return errors.Join(errs...)
	}
	for _, fam := range fams {
		if err := deleteRule(ctx, run, fam); err != nil {
			errs = append(errs, err)
		}
	}
	for _, fam := range fams {
		flush(fam)
	}
	return errors.Join(errs...)
}

// deleteRule deletes family fam's policy rule until it is gone (at most
// maxRuleCopies deletes).
func deleteRule(ctx context.Context, run runner, fam netip.Prefix) error {
	for range maxRuleCopies {
		switch err := run(ctx, ipArgv("del", osjournal.Entry{Kind: kindExitRule, Prefix: fam})); {
		case err == nil:
		case !cutShort(ctx, err) && settled(false, err):
			return nil
		default:
			return fmt.Errorf("osrouter: %w", err)
		}
	}
	return fmt.Errorf("osrouter: lochness's %s policy rule is still there after %d deletes", fam, maxRuleCopies)
}

// isIPKind reports whether table entry e is installed with ip (runIP).
func isIPKind(kind string) bool {
	return kind == kindExitRule || kind == kindUnreachable || kind == kindThrow
}

// linuxRouteArgs is the tail of an ip route command for p on dev: every
// tunnel route goes into tunnelTable (never the main table, where a
// default route's "replace" would take the host's own, and where marked
// sockets would follow a route into the TUN).
func linuxRouteArgs(dev string, p netip.Prefix) []string {
	return []string{p.String(), "dev", dev, "table", strconv.Itoa(tunnelTable)}
}

// halves is p's two halves (one bit longer); p itself when it cannot be
// split.
func halves(p netip.Prefix) []netip.Prefix {
	p = p.Masked()
	if p.Bits() >= p.Addr().BitLen() {
		return []netip.Prefix{p}
	}
	lo := netip.PrefixFrom(p.Addr(), p.Bits()+1)
	b := p.Addr().AsSlice()
	b[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
	hi, _ := netip.AddrFromSlice(b) // AsSlice's own length always converts back
	return []netip.Prefix{lo, netip.PrefixFrom(hi, p.Bits()+1)}
}

// darwinRoutes is cfg's routes as macOS installs them: each default
// route as its halves, and, with an exit node chosen and LAN traffic not
// kept local, each LAN prefix as its halves too (so they beat the LAN's
// on-link route).
func darwinRoutes(cfg core.RouterConfig) []netip.Prefix {
	var out []netip.Prefix
	exit := false
	for _, p := range cfg.Routes {
		if netaddr.IsDefaultRoute(p) {
			exit = true
			out = append(out, halves(p)...)
		} else {
			out = append(out, p)
		}
	}
	if exit && !cfg.AllowLAN {
		for _, p := range cfg.LAN {
			if netaddr.IsLANPrefix(p) { // fix round 2 F6
				out = append(out, halves(p)...)
			}
		}
	}
	return sorted(set(out))
}
