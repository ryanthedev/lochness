//go:build !ios

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr"
	"github.com/ryanthedev/lochness/internal/node/adapters/dns/osdns"
	"github.com/ryanthedev/lochness/internal/node/adapters/osrouter"
	"github.com/ryanthedev/lochness/internal/node/adapters/wgdevice"
	"github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/osjournal"
)

type failingRouter struct{}

func (failingRouter) Set(context.Context, core.RouterConfig) error { return nil }
func (failingRouter) Close(context.Context) error                  { return errors.New("route del: busy") }

// A journal that cannot be read is a warning, not a failed start; a
// removal that fails at a clean stop is logged.
func TestOSRouterFailuresLogged(t *testing.T) {
	savedRecover, savedRouter := recoverOS, deferredRouter
	t.Cleanup(func() { recoverOS, deferredRouter = savedRecover, savedRouter })
	var dir string
	recoverOS = func(_ context.Context, j *osjournal.Journal, _ bool, _ func(string, ...any)) error {
		if filepath.Dir(j.Path()) != dir {
			t.Errorf("journal %s outside the state dir %s", j.Path(), dir)
		}
		return errors.New("osrouter: reading what a previous run installed: corrupt")
	}
	deferredRouter = func(string, func() (string, error), *osjournal.Journal) osrouter.Router { return failingRouter{} }
	fakeBackstop(t)
	dir = t.TempDir()
	var buf bytes.Buffer
	logger := log.New(&buf, "", 0)
	_, stop := osRouter(recoverAtStart(dir, "lochness0", nil, false, logger), "lochness0", func() (string, error) { return "lochness0", nil }, false, logger)
	stop()
	if out := buf.String(); !strings.Contains(out, "warning: osrouter: reading what a previous run installed: corrupt") ||
		!strings.Contains(out, "removing the routes and addresses at stop: route del: busy") {
		t.Fatalf("log %q", out)
	}
}

// Rework minor 2: at a start the router's journal is recovered before
// osdns's, so DNS returns to the host's resolvers only after the LAN
// throws went; without MagicDNS on the OS only the router's.
func TestRecoverAtStartOrder(t *testing.T) {
	savedOS, savedDNS := recoverOS, recoverDNS
	t.Cleanup(func() { recoverOS, recoverDNS = savedOS, savedDNS })
	var order []string
	recoverOS = func(_ context.Context, _ *osjournal.Journal, keep bool, _ func(string, ...any)) error {
		order = append(order, fmt.Sprintf("router keepExit=%t", keep))
		return nil
	}
	recoverDNS = func(context.Context, osdns.Options) error {
		order = append(order, "dns")
		return errors.New("osdns: corrupt")
	}
	var buf bytes.Buffer
	dir := t.TempDir()
	if j := recoverAtStart(dir, "lochness0", func() (string, error) { return "lochness0", nil }, true, log.New(&buf, "", 0)); filepath.Dir(j.Path()) != dir {
		t.Fatalf("journal %s", j.Path())
	}
	if !slices.Equal(order, []string{"router keepExit=true", "dns"}) || !strings.Contains(buf.String(), "warning: osdns: corrupt") {
		t.Fatalf("order %q, log %q", order, buf.String())
	}
	order = nil
	recoverAtStart(dir, "lochness0", nil, false, log.New(&buf, "", 0))
	if !slices.Equal(order, []string{"router keepExit=false"}) {
		t.Fatalf("without MagicDNS: %q", order)
	}
	order = nil
	recoverAtStart(dir, wgdevice.Userspace, nil, false, log.New(&buf, "", 0))
	if len(order) != 0 {
		t.Fatalf("userspace: %q", order)
	}
}

// stateOf is a StateStore whose Load returns st or err.
type stateOf struct {
	core.StateStore
	st  core.State
	err error
}

func (s stateOf) Load(context.Context) (core.State, error) { return s.st, s.err }

// Row 134: Recover keeps a crashed run's blocking table only when the
// node comes up again with an exit node chosen; a state that cannot be
// read keeps nothing (logged).
func TestKeepExitAtStart(t *testing.T) {
	var buf bytes.Buffer
	logger := log.New(&buf, "", 0)
	if !keepExit(stateOf{st: core.State{WantRunning: true, ExitNode: "e"}}, logger) ||
		keepExit(stateOf{st: core.State{ExitNode: "e"}}, logger) || keepExit(stateOf{st: core.State{WantRunning: true}}, logger) {
		t.Fatal("keepExit")
	}
	if keepExit(stateOf{err: errors.New("corrupt")}, logger) || !strings.Contains(buf.String(), "blocking table is not kept): corrupt") {
		t.Fatalf("log %q", buf.String())
	}
}

// fakeBackstop records each osrouter.Backstop call's keepExit.
func fakeBackstop(t *testing.T) *[]bool {
	saved := backstopOS
	t.Cleanup(func() { backstopOS = saved })
	var calls []bool
	backstopOS = func(_ context.Context, tun string, keep bool, _ func(string, ...any)) {
		if tun != "lochness0" {
			t.Errorf("backstop for TUN %q", tun)
		}
		calls = append(calls, keep)
	}
	return &calls
}

// Fix round 3, plan row 191: osRouter hands the TUN name asked for to
// the backstop (with the start's keepExit) and to the deferred router,
// which do nothing while another process holds that name; a userspace
// TUN gets no backstop.
func TestOSRouterPassesTheTUNName(t *testing.T) {
	calls := fakeBackstop(t)
	saved := deferredRouter
	t.Cleanup(func() { deferredRouter = saved })
	var names []string
	deferredRouter = func(tun string, _ func() (string, error), _ *osjournal.Journal) osrouter.Router {
		names = append(names, tun)
		return failingRouter{}
	}
	logger := log.New(&bytes.Buffer{}, "", 0)
	j := osjournal.Open(t.TempDir(), "osrouter")
	name := func() (string, error) { return "lochness0", nil }
	osRouter(j, "lochness0", name, true, logger)
	osRouter(j, "lochness0", name, false, logger)
	osRouter(j, wgdevice.Userspace, name, false, logger)
	if !slices.Equal(*calls, []bool{true, false}) || !slices.Equal(names, []string{"lochness0", "lochness0", wgdevice.Userspace}) {
		t.Fatalf("backstop calls (keepExit) %v, routers for %q", *calls, names)
	}
}

// A start whose data plane cannot be made (here its connection manager)
// runs no backstop and builds no router, in either mode; the daemon
// recovers only its own state dir's journal. (A start refused the busy
// TUN gets further, to the router: osrouter's
// TestP3RW3_RefusedDaemonNeverReleases.)
func TestRefusedStartTouchesNoRouterState(t *testing.T) {
	calls := fakeBackstop(t)
	savedC, savedR, savedOS, savedDNS, savedNew := newConnmgr, deferredRouter, recoverOS, recoverDNS, newOSDNS
	t.Cleanup(func() {
		newConnmgr, deferredRouter, recoverOS, recoverDNS, newOSDNS = savedC, savedR, savedOS, savedDNS, savedNew
	})
	newConnmgr = func(connmgr.Options) (*connmgr.Conn, error) { return nil, wgdevice.ErrTUNBusy }
	built := 0
	deferredRouter = func(string, func() (string, error), *osjournal.Journal) osrouter.Router {
		built++
		return failingRouter{}
	}
	recovered := 0
	recoverOS = func(context.Context, *osjournal.Journal, bool, func(string, ...any)) error { recovered++; return nil }
	recoverDNS = func(context.Context, osdns.Options) error { return nil }
	newOSDNS = func(osdns.Options) (*osdns.Configurator, error) { return nil, errors.New("no OS DNS here") }
	dir := t.TempDir()
	for _, args := range [][]string{
		{"--state", filepath.Join(dir, "static"), "--tun=lochness0", "--static-peers", filepath.Join("testdata", "static-one-peer.json")},
		{"--state", filepath.Join(dir, "daemon"), "--tun=lochness0", "--socket", filepath.Join(dir, "d.sock")},
	} {
		if code, _, errOut := runCapture(args...); code != 1 || !strings.Contains(errOut, "already in use") {
			t.Fatalf("run(%v) = %d, stderr %q", args, code, errOut)
		}
	}
	if len(*calls) != 0 || built != 0 || recovered != 1 {
		t.Fatalf("backstop %v, routers built %d, journals recovered %d (want none, none, the daemon's own)", *calls, built, recovered)
	}
}
