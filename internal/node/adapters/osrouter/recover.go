package osrouter

import (
	"context"
	"fmt"
	"net"
	"slices"

	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/platform/osjournal"
)

// ifaceExists reports whether the interface is there now; tests fake it.
var ifaceExists = func(name string) bool {
	_, err := net.InterfaceByName(name)
	return err == nil
}

// Recover removes what an earlier run recorded in j and did not remove
// (it crashed), before this run installs anything. Routes go before
// addresses. An entry whose interface is gone went with it (Linux and
// macOS TUNs end with the process that opened them, unless the device
// was made persistent, such as with `ip tuntap add`). On macOS no
// command is run at all: a utun always ends with its process, and its
// utunN name may by now belong to another VPN (Tailscale's utun routes
// 100.64.0.0/10 too), whose routes a delete could take. Forwarding
// entries (Linux) outlive the TUN: a forwarding switch is set back to
// its value before lochness, and an iptables rule is deleted, whether or
// not the interface is there. Every removal is idempotent; one that
// fails is logged and stays in j, for this run's router to remove (it
// adopts what j holds), so j keeps covering what the kernel may hold.
// Only a journal that cannot be read or written is an error. The
// journal-independent backstop is not Recover's: it is Backstop's, once
// this process holds the TUN.
//
// With keepExit (the node comes up again with an exit node chosen) a
// tunnel table that blocks with its unreachable defaults (Linux, exit.go)
// is kept, journaled, for this run's router to take over, so unmarked
// traffic stays blocked from the crash until the exit node's routes are
// back (fail closed); everything else goes, LAN throws included.
func Recover(ctx context.Context, j *osjournal.Journal, keepExit bool, logf lf.Func) error {
	return recoverWith(ctx, j, runCommand, keepExit, logf)
}

func recoverWith(ctx context.Context, j journal, run runner, keepExit bool, logf lf.Func) error {
	logf = lf.Or(logf)
	es, err := j.Load()
	if err != nil {
		return fmt.Errorf("osrouter: reading what a previous run installed: %w", err)
	}
	var keep []osjournal.Entry
	if keepExit && goos == "linux" && slices.ContainsFunc(es, func(e osjournal.Entry) bool { return e.Kind == kindUnreachable && checkEntry(e) == nil }) {
		// Not the throws (fix round 2, F7): DNS is back on the host's
		// resolvers until the exit node's are, and a kept throw would let
		// it reach a LAN resolver; the router adds them again once the
		// exit LAN is known.
		keep = slices.DeleteFunc(slices.Clone(es), func(e osjournal.Entry) bool { return !isTableKind(e) || e.Kind == kindThrow || checkEntry(e) != nil })
		es = slices.DeleteFunc(es, func(e osjournal.Entry) bool { return slices.Contains(keep, e) })
		logf("osrouter: keeping the tunnel table's %d entries left by a previous run: an exit node is still chosen, so it stays closed until its routes are back", len(keep))
	}
	cmds, ok := commandSets[goos]
	switch {
	case len(es) == 0:
	case !ok:
		logf("osrouter: dropping %d entries of %s left by a previous run: no router for %s", len(es), j.Path(), goos)
	case goos == "darwin":
		logf("osrouter: dropping %d entries of %s left by a previous run: a utun ends with its process, and its name may now be another VPN's", len(es), j.Path())
	default:
		keep = append(keep, removeLeftovers(ctx, es, cmds, run, logf)...)
	}
	if err := j.Save(keep); err != nil {
		return fmt.Errorf("osrouter: %w", err)
	}
	return nil
}

// Backstop removes, without keepExit, lochness's policy rules and table
// 5270 whatever the journal says (Linux), so a lost or damaged journal
// never leaves the host blocked; a failure is logged (the router's first
// release tries again). Call it at a start, after Recover. The rule and
// table carry no device, and this process makes its TUN lazily (wgdevice,
// at the first data-plane apply), so an interface named tun there now is
// another process's (a running lochnessd): then nothing runs, and a
// second lochnessd refused the TUN never takes the running one's routes
// (fix round 3, plan row 191).
func Backstop(ctx context.Context, tun string, keepExit bool, logf lf.Func) {
	if tun == Userspace {
		return // a userspace node installs nothing on the OS (plan 3 row 197)
	}
	if heldElsewhere(tun) {
		lf.Or(logf)("osrouter: %s is another process's (a running lochnessd?): leaving lochness's policy rules and table 5270 to it", tun)
		return
	}
	recoverBackstop(ctx, runCommand, keepExit, logf)
}

// recoverBackstop is Backstop over run.
func recoverBackstop(ctx context.Context, run runner, keepExit bool, logf lf.Func) {
	logf = lf.Or(logf)
	if keepExit || goos != "linux" {
		return
	}
	if err := backstop(ctx, run, true); err != nil {
		logf("osrouter: removing lochness's policy rules and table 5270 at start: %v", err)
	}
}

// removeLeftovers deletes es, routes first, then addresses, then the
// forwarding (switches before rules), then the table (exit.go's order),
// logs the outcome, and returns the entries whose removal failed.
func removeLeftovers(ctx context.Context, es []osjournal.Entry, cmds commands, run runner, logf lf.Func) []osjournal.Entry {
	var removed, gone, failed int
	var kept []osjournal.Entry
	defer func() {
		// The wording is older than forwarding entries (lab/scenarios/service.sh
		// matches it); the counts include them.
		logf("osrouter: a previous run left %d routes and addresses: %d removed, %d gone with their interface, %d failed", len(es), removed, gone, failed)
	}()
	valid := slices.DeleteFunc(slices.Clone(es), func(e osjournal.Entry) bool {
		if err := checkEntry(e); err != nil {
			failed++
			logf("osrouter: a journal entry left by a previous run is dropped: %v", err)
			return true
		}
		return false
	})
	undo := func(e osjournal.Entry) {
		if err := kernelOp(ctx, run, cmds, e, false); err != nil {
			failed++
			kept = append(kept, e)
			logf("osrouter: removing a %s left by a previous run (kept for this run's router): %v", e.Kind, err)
			return
		}
		removed++
	}
	for _, kind := range []string{kindRoute, kindAddr} {
		for _, e := range valid {
			if e.Kind != kind {
				continue
			}
			if !ifaceExists(e.Dev) {
				gone++
				continue
			}
			undo(e)
		}
	}
	for _, sw := range []bool{true, false} {
		for _, e := range valid {
			if isForwardKind(e.Kind) && !isTableKind(e) && (e.Kind == kindSysctl) == sw {
				undo(e)
			}
		}
	}
	for rank := range 6 { // the table's order (exit.go): the rule first, the switch last
		for _, e := range valid {
			if isTableKind(e) && tableRank(e) == rank {
				undo(e)
			}
		}
	}
	return kept
}
