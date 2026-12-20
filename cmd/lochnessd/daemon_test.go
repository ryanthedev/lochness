//go:build !ios

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/node/adapters/linkmon"
	"github.com/ryanthedev/lochness/internal/node/adapters/packetfilter"
	"github.com/ryanthedev/lochness/internal/node/adapters/statestore"
	"github.com/ryanthedev/lochness/internal/platform/poll"
)

// shortDir is a directory with a short path: a unix socket path must fit
// in 104 bytes on macOS, which t.TempDir() can exceed.
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "lnd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

// deadURL is an http URL on which nothing listens.
func deadURL(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	return "http://" + ln.Addr().String()
}

// noGroup is a socket group that does not exist, so a test's socket does
// not depend on whether this host has a lochness group.
const noGroup = "lochness-test-no-such-group"

// startDaemon runs lochnessd in daemon mode with --socket-group group
// (and the extra flags) until the test's end, when it is stopped with SIGINT and must exit 0.
func startDaemon(t *testing.T, state, sock, group string, extra ...string) (stderr *lockedBuffer) {
	t.Helper()
	var out lockedBuffer
	stderr = &lockedBuffer{}
	done := make(chan int, 1)
	go func() {
		done <- run(append([]string{"--state", state, "--tun=userspace", "--socket", sock, "--socket-group", group}, extra...), &out, stderr)
	}()
	waitFor(t, "lochnessd listening", func() bool {
		return strings.Contains(out.String(), "lochnessd: listening on "+sock+", node key nodekey:")
	}, done, stderr)
	t.Cleanup(func() {
		p, _ := os.FindProcess(os.Getpid())
		p.Signal(os.Interrupt)
		select {
		case code := <-done:
			if code != 0 {
				t.Errorf("lochnessd exited %d; stderr %q", code, stderr.String())
			}
		case <-time.After(10 * time.Second):
			t.Error("lochnessd did not stop on SIGINT")
		}
		if _, err := os.Lstat(sock); err == nil {
			t.Error("socket left behind")
		}
	})
	return stderr
}

// waitFor polls cond for up to 10 s, failing at once if lochnessd exits
// (a code on done) first; a timeout reports stderr.
func waitFor(t *testing.T, what string, cond func() bool, done chan int, stderr *lockedBuffer) {
	t.Helper()
	poll.Until(t, 10*time.Second, what, func() bool {
		if cond() {
			return true
		}
		select {
		case code := <-done:
			t.Fatalf("lochnessd exited %d; stderr %q", code, stderr.String())
		default:
		}
		return false
	}, func() string { return fmt.Sprintf("stderr %q", stderr.String()) })
}

func localAPI(sock string) *http.Client {
	return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
}

// The daemon serves the local API: a fresh node is stopped, and an up
// against a server that does not answer reports the failure and keeps
// retrying.
func TestDaemonLocalAPI(t *testing.T) {
	dir := shortDir(t)
	sock := filepath.Join(dir, "d.sock")
	stderr := startDaemon(t, filepath.Join(dir, "state"), sock, noGroup)
	c := localAPI(sock)
	resp, err := c.Get("http://lochnessd/status")
	if err != nil {
		t.Fatal(err)
	}
	var st localapi.Status
	json.NewDecoder(resp.Body).Decode(&st)
	resp.Body.Close()
	// Task 82: the packet filter's counters, passing all until a netmap.
	if st.BackendState != localapi.StateStopped || st.Filter == nil || st.Filter.Enforcing || st.Filter.MaxFlows != packetfilter.DefaultMaxFlows {
		t.Fatalf("status %+v, filter %+v", st, st.Filter)
	}
	resp, err = c.Post("http://lochnessd/up", "application/json", strings.NewReader(`{"server_url":"`+deadURL(t)+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var up localapi.UpResponse
	if err := json.Unmarshal(body, &up); err != nil || !strings.Contains(up.Error, "fetching the server key") ||
		up.Status.BackendState != localapi.StateStarting {
		t.Fatalf("up answered %s (%v)", body, err)
	}
	if fi, err := os.Lstat(sock); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket %v %v", fi, err)
	}
	// FU-2: the missing group is a startup warning, not an error.
	if w := `lochnessd: warning: socket group "` + noGroup + `"`; !strings.Contains(stderr.String(), w) {
		t.Fatalf("stderr %q lacks %q", stderr.String(), w)
	}
}

// FU-2: --socket-group gives the socket to that group with mode 0660, and
// the daemon's own user is still let in.
func TestDaemonSocketGroup(t *testing.T) {
	g, err := user.LookupGroupId(strconv.Itoa(os.Getegid()))
	if err != nil {
		t.Fatal(err)
	}
	dir := shortDir(t)
	sock := filepath.Join(dir, "d.sock")
	stderr := startDaemon(t, filepath.Join(dir, "state"), sock, g.Name)
	fi, err := os.Lstat(sock)
	if err != nil || fi.Mode().Perm() != 0o660 || strconv.Itoa(int(fi.Sys().(*syscall.Stat_t).Gid)) != g.Gid {
		t.Fatalf("socket %v %v, want 0660 group %s", fi, err, g.Gid)
	}
	resp, err := localAPI(sock).Get("http://lochnessd/status")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("status: %v %v", resp, err)
	}
	resp.Body.Close()
	if strings.Contains(stderr.String(), "warning") {
		t.Fatalf("stderr %q", stderr.String())
	}
}

// A node that was up when the daemon stopped is brought up again.
func TestDaemonResumes(t *testing.T) {
	dir := shortDir(t)
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	url := deadURL(t)
	if err := os.WriteFile(filepath.Join(state, statestore.FileName), []byte(`{"v":1,"server_url":"`+url+`","want_running":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	stderr := startDaemon(t, state, filepath.Join(dir, "d.sock"), noGroup)
	waitFor(t, "the restart's retry", func() bool {
		return strings.Contains(stderr.String(), "bringing the node up again on "+url) && strings.Contains(stderr.String(), "up: fetching the server key")
	}, make(chan int), stderr)
}

func TestDaemonStartupErrors(t *testing.T) {
	dir := shortDir(t)
	locked := filepath.Join(dir, "locked")
	if err := os.Mkdir(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	held, err := statestore.Open(locked)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	corrupt := filepath.Join(dir, "corrupt")
	os.Mkdir(corrupt, 0o700)
	os.WriteFile(filepath.Join(corrupt, statestore.FileName), []byte("{"), 0o600)
	sock := filepath.Join(dir, "d.sock")
	cases := map[string]struct {
		args []string
		want string
	}{
		"state in use":   {[]string{"--state", locked, "--tun=userspace", "--socket", sock}, "in use by another lochnessd"},
		"empty TUN name": {[]string{"--state", filepath.Join(dir, "s1"), "--tun=", "--socket", sock}, "no TUN name"},
		"corrupt state":  {[]string{"--state", corrupt, "--tun=userspace", "--socket", sock}, "corrupt"},
		"bad socket dir": {[]string{"--state", filepath.Join(dir, "s2"), "--tun=userspace", "--socket", filepath.Join(dir, "missing", "d.sock")}, "ipc: "},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			code, out, errOut := runCapture(c.args...)
			if code != 1 || out != "" || !strings.Contains(errOut, c.want) {
				t.Fatalf("run = %d, stdout %q, stderr %q", code, out, errOut)
			}
		})
	}
}

// Without a link monitor the daemon still serves (with a warning): the
// node core then gets no link events.
func TestDaemonWithoutLinkMonitor(t *testing.T) {
	old := newLinkMonitor
	t.Cleanup(func() { newLinkMonitor = old })
	newLinkMonitor = func(linkmon.Options) (*linkmon.Monitor, error) { return nil, errors.New("no routes") }
	dir := shortDir(t)
	sock := filepath.Join(dir, "d.sock")
	stderr := startDaemon(t, filepath.Join(dir, "state"), sock, noGroup)
	if w := "lochnessd: warning: no link monitor (no routes)"; !strings.Contains(stderr.String(), w) {
		t.Fatalf("stderr %q lacks %q", stderr.String(), w)
	}
}

// DW-15.2 at the wiring: the daemon arms the stats line too, and its
// ticks run against the daemon's connection manager (closed until up:
// nothing changed, so nothing is logged).
func TestP5_DW_15_2_DaemonArmsStats(t *testing.T) {
	clk := fakeStatsClock(t)
	dir := shortDir(t)
	stderr := startDaemon(t, filepath.Join(dir, "state"), filepath.Join(dir, "d.sock"), noGroup)
	select {
	case tick := <-clk.armed:
		tick()
	case <-time.After(10 * time.Second):
		t.Fatal("the daemon armed no stats line")
	}
	clk.Advance(statsEvery)
	if strings.Contains(stderr.String(), "connmgr: stats") {
		t.Fatalf("idle ticks logged: %q", stderr.String())
	}
}

// Row 17: the daemon loads the SSH settings at start; one it cannot
// load (here corrupt) is a warning, and the daemon serves on.
func TestP8_DaemonRestoresSSH(t *testing.T) {
	dir := shortDir(t)
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, statestore.SSHName), []byte(`{"v":1,"users":["a b"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	stderr := startDaemon(t, state, filepath.Join(dir, "d.sock"), noGroup)
	waitFor(t, "the SSH warning", func() bool {
		return strings.Contains(stderr.String(), "warning: backend: loading the SSH settings: statestore:") &&
			strings.Contains(stderr.String(), "(SSH stays off until lochness up loads them)")
	}, make(chan int), stderr)
}
