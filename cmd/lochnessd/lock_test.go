//go:build !ios

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr"
	"github.com/ryanthedev/lochness/internal/node/adapters/dns/osdns"
	"github.com/ryanthedev/lochness/internal/node/adapters/instancelock"
	"github.com/ryanthedev/lochness/internal/node/adapters/keystore"
	"github.com/ryanthedev/lochness/internal/node/adapters/osrouter"
	"github.com/ryanthedev/lochness/internal/platform/osjournal"
)

// TestMain points the default host lock at a temp file: the system path
// is root's, and a test daemon with an OS TUN takes it.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "lochnessd-test")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Setenv(hostLockEnv, filepath.Join(dir, "host.lock")) // drop: Setenv fails only on an invalid name
	code := m.Run()
	os.RemoveAll(dir) // drop: a temp dir left behind is harmless
	os.Exit(code)
}

// noHostWork makes every seam a refused daemon must not reach fail the
// test: the router's recovery, backstop and router, osdns's recovery and
// configurator, the data plane and the state store.
func noHostWork(t *testing.T) {
	t.Helper()
	savedOS, savedB, savedR, savedDNS, savedNew, savedC, savedS := recoverOS, backstopOS, deferredRouter, recoverDNS, newOSDNS, newConnmgr, openStates
	t.Cleanup(func() {
		recoverOS, backstopOS, deferredRouter, recoverDNS, newOSDNS, newConnmgr, openStates = savedOS, savedB, savedR, savedDNS, savedNew, savedC, savedS
	})
	recoverOS = func(context.Context, *osjournal.Journal, bool, func(string, ...any)) error {
		t.Error("router journal recovered")
		return nil
	}
	backstopOS = func(context.Context, string, bool, func(string, ...any)) { t.Error("backstop ran") }
	deferredRouter = func(string, func() (string, error), *osjournal.Journal) osrouter.Router {
		t.Error("router built")
		return failingRouter{}
	}
	recoverDNS = func(context.Context, osdns.Options) error { t.Error("osdns recovered"); return nil }
	newOSDNS = func(osdns.Options) (*osdns.Configurator, error) {
		t.Error("osdns configured")
		return nil, errors.New("no")
	}
	newConnmgr = func(connmgr.Options) (*connmgr.Conn, error) { t.Error("data plane made"); return nil, errors.New("no") }
	openStates = func(string) (stateStore, error) { t.Error("state store opened"); return nil, errors.New("no") }
}

// modes are a static and a daemon start on stateDir with TUN tun.
func modes(dir, stateDir, tun string) map[string][]string {
	return map[string][]string{
		"static": {"--state", stateDir, "--tun=" + tun, "--static-peers", filepath.Join("testdata", "static-one-peer.json")},
		"daemon": {"--state", stateDir, "--tun=" + tun, "--socket", filepath.Join(dir, "d.sock")},
	}
}

// Plan 3 row 193: a second lochnessd on the host, with another --tun and
// another --state, is refused by the host lock before any recovery,
// router, DNS or data-plane work, naming the running one's pid and the
// lock, in both modes.
func TestP3_193_SecondDaemonOnTheHostRefused(t *testing.T) {
	dir := shortDir(t)
	path := filepath.Join(dir, "host.lock")
	held, err := instancelock.Host(path)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	noHostWork(t)
	want := fmt.Sprintf("another lochnessd (pid %d) is running on this host (lock %s); v1 runs one per host", os.Getpid(), path)
	other := filepath.Join(dir, "other-state")
	for name, args := range modes(dir, other, "lochness7") {
		t.Run(name, func(t *testing.T) {
			code, out, errOut := runCapture(append(args, "--host-lock", path)...)
			if code != 1 || out != "" || !strings.Contains(errOut, want) {
				t.Fatalf("run = %d, stdout %q, stderr %q, want %q", code, out, errOut, want)
			}
			// Row 199: refused before keystore.Open, so no state dir or keys.
			if _, err := os.Lstat(other); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a refused daemon made its state dir: %v", err)
			}
		})
	}
}

// The state directory's lock refuses a second daemon on a running one's
// --state even with another host lock (a lab namespace, say), in both
// modes and with a userspace TUN: the static mode, which opens no state
// store, would otherwise recover the running one's journal. The host
// lock it took first is released.
func TestP3_193_SecondDaemonOnTheStateDirRefused(t *testing.T) {
	dir := shortDir(t)
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	held, err := instancelock.StateDir(state)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	noHostWork(t)
	want := fmt.Sprintf("another lochnessd (pid %d) is using the state directory %s", os.Getpid(), state)
	host := filepath.Join(dir, "own-host.lock")
	cases := modes(dir, state, "lochness7")
	for name, args := range modes(dir, state, "userspace") {
		cases[name+"-userspace"] = args
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			code, out, errOut := runCapture(append(args, "--host-lock", host)...)
			if code != 1 || out != "" || !strings.Contains(errOut, want) {
				t.Fatalf("run = %d, stdout %q, stderr %q, want %q", code, out, errOut, want)
			}
			// Row 199: refused before keystore.Open, so no keys are made.
			if _, err := os.Lstat(filepath.Join(state, keystore.MachineKeyFile)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a refused daemon made keys in the running one's state dir: %v", err)
			}
			l, err := instancelock.Host(host)
			if err != nil {
				t.Fatalf("host lock not released after the refusal: %v", err)
			}
			l.Close()
		})
	}
}

// A userspace daemon takes no host lock (it installs nothing host-wide):
// it starts while another holds the host lock, and gets as far as its
// static peer file. Its state lock is released when run returns.
func TestP3_193_UserspaceTakesNoHostLock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "host.lock")
	held, err := instancelock.Host(path)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	state := filepath.Join(dir, "s")
	code, _, errOut := runCapture("--state", state, "--tun=userspace", "--host-lock", path, "--static-peers", "testdata/missing.json")
	if code != 1 || !strings.Contains(errOut, "staticpeers") || strings.Contains(errOut, "another lochnessd") {
		t.Fatalf("run = %d, stderr %q, want the static peer file's error", code, errOut)
	}
	l, err := instancelock.StateDir(state)
	if err != nil {
		t.Fatalf("state lock not released when run returned: %v", err)
	}
	l.Close()
}

// --print-node-key takes no lock: it only reads the keys, and the lab
// asks a node's key beside its running daemon.
func TestPrintNodeKeyTakesNoLock(t *testing.T) {
	state := t.TempDir()
	held, err := instancelock.StateDir(state)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if code, out, errOut := runCapture("--state", state, "--tun=lochness7", "--print-node-key"); code != 0 || !strings.HasPrefix(out, "nodekey:") {
		t.Fatalf("run = %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// A host lock the user may not create (the system path, for a non-root
// user) names the two ways out: sudo or a userspace TUN.
func TestHostLockPermissionHint(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root is never refused a directory")
	}
	dir := t.TempDir()
	ro := filepath.Join(dir, "ro")
	if err := os.Mkdir(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCapture("--state", filepath.Join(dir, "s"), "--tun=lochness7", "--host-lock", filepath.Join(ro, "host.lock"),
		"--static-peers", "testdata/missing.json")
	if code != 1 || !strings.Contains(errOut, "permission denied: the host lock needs root: run lochnessd with sudo, or pass --tun=userspace") {
		t.Fatalf("run = %d, stderr %q", code, errOut)
	}
}

func TestHostLockFlag(t *testing.T) {
	if code, _, errOut := runCapture("--host-lock="); code != 2 || !strings.Contains(errOut, "--host-lock: no path") {
		t.Fatalf("run(--host-lock=) = %d, stderr %q", code, errOut)
	}
	t.Setenv(hostLockEnv, "/x/lab.lock")
	if got := hostLockDefault(); got != "/x/lab.lock" {
		t.Fatalf("hostLockDefault with %s set = %q", hostLockEnv, got)
	}
	t.Setenv(hostLockEnv, "")
	if got := hostLockDefault(); got != instancelock.DefaultHostPath {
		t.Fatalf("hostLockDefault = %q, want %q", got, instancelock.DefaultHostPath)
	}
}

// A running (userspace) daemon holds its state lock until it stops.
func TestRunningDaemonHoldsTheLocks(t *testing.T) {
	dir := shortDir(t)
	state, sock := filepath.Join(dir, "state"), filepath.Join(dir, "d.sock")
	startDaemon(t, state, sock, noGroup)
	if _, err := instancelock.StateDir(state); !errors.Is(err, instancelock.ErrHeld) {
		t.Fatalf("StateDir of a running daemon's state = %v, want ErrHeld", err)
	}
}

// A state dir the user may not create, for a daemon (not --print-node-key,
// which TestStateDirPermissionHint covers): the state lock comes first and
// names the same two ways out.
func TestStateLockPermissionHint(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root is never refused a directory")
	}
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(parent, 0o700) })
	state := filepath.Join(parent, "s")
	code, _, errOut := runCapture("--state", state, "--tun=userspace", "--static-peers", "testdata/missing.json")
	if code != 1 || !strings.Contains(errOut, "permission denied: the state dir "+state+" needs root: run lochnessd with sudo, or pass --state DIR") {
		t.Fatalf("run = %d, stderr %q", code, errOut)
	}
}
