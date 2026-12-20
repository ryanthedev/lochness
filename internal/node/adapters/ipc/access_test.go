package ipc

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/kernel/logtest"
)

// primaryGroup is this process's effective group: a group the test can
// chown a socket to as root (lab) and as a normal user (macOS).
func primaryGroup(t *testing.T) *user.Group {
	t.Helper()
	g, err := user.LookupGroupId(strconv.Itoa(os.Getegid()))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func restoreOps(t *testing.T) {
	real := ops
	t.Cleanup(func() { ops = real })
}

// FU-2: with a socket group the socket is 0660 and has that group.
func TestFU2_SocketGroup(t *testing.T) {
	g := primaryGroup(t)
	path := filepath.Join(shortDir(t), "s.sock")
	var logs logtest.Recorder
	ln, err := Listen(path, Options{Group: g.Name, Logf: logs.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Type() != fs.ModeSocket || fi.Mode().Perm() != 0o660 {
		t.Fatalf("socket mode %v, want 0660", fi.Mode())
	}
	if gid := fi.Sys().(*syscall.Stat_t).Gid; strconv.Itoa(int(gid)) != g.Gid {
		t.Fatalf("socket group %d, want %s", gid, g.Gid)
	}
	if acc := ln.(*listener).access; acc.group != g.Name || strconv.Itoa(acc.gid) != g.Gid {
		t.Fatalf("access %+v", acc)
	}
	if logged := logs.Lines(); len(logged) != 0 {
		t.Fatalf("logged %q", logged)
	}
}

// FU-2: a group that does not exist (or whose gid is not a number) gives a
// 0600 socket and a startup warning; with no Logf the warning is dropped.
func TestFU2_GroupFallback(t *testing.T) {
	restoreOps(t)
	const missing = "lochness-test-no-such-group"
	for name, c := range map[string]struct {
		lookup func(string) (*user.Group, error)
		want   string
	}{
		"missing":    {user.LookupGroup, `socket group "` + missing + `": group: unknown group ` + missing},
		"bad gid":    {func(string) (*user.Group, error) { return &user.Group{Gid: "x", Name: missing}, nil }, `strconv.Atoi: parsing "x"`},
		"nil logger": {user.LookupGroup, ""},
	} {
		t.Run(name, func(t *testing.T) {
			ops.lookupGroup = c.lookup
			var logs logtest.Recorder
			opts := Options{Group: missing, Logf: logs.Logf}
			if c.want == "" {
				opts.Logf = nil
			}
			path := filepath.Join(shortDir(t), "s.sock")
			ln, err := Listen(path, opts)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			if fi, err := os.Lstat(path); err != nil || fi.Mode().Perm() != 0o600 {
				t.Fatalf("socket %v %v, want 0600", fi, err)
			}
			if acc := ln.(*listener).access; acc.gid != -1 || acc.group != "" {
				t.Fatalf("access %+v, want no group", acc)
			}
			logged := logs.Lines()
			if c.want == "" {
				if len(logged) != 0 {
					t.Fatalf("logged %q", logged)
				}
				return
			}
			if len(logged) != 1 || !strings.Contains(logged[0], c.want) || !strings.Contains(logged[0], "0600, for root and this daemon's user only") {
				t.Fatalf("logged %q, want %q", logged, c.want)
			}
		})
	}
}

// A daemon that may not give the socket to the group fails to start,
// naming the fix, and leaves nothing behind.
func TestFU2_ChownFails(t *testing.T) {
	restoreOps(t)
	boom := errors.New("boom")
	ops.chown = func(string, int, int) error { return boom }
	dir := shortDir(t)
	_, err := Listen(filepath.Join(dir, "s.sock"), Options{Group: primaryGroup(t).Name})
	if !errors.Is(err, boom) || !strings.Contains(err.Error(), `--socket-group ""`) {
		t.Fatalf("Listen = %v", err)
	}
	if names := entries(t, dir); len(names) != 0 {
		t.Fatalf("left behind %v", names)
	}
}

// FU-2: root, the daemon's own user and the group's members are allowed;
// everyone else gets "permission denied".
func TestFU2_AccessCheck(t *testing.T) {
	restoreOps(t)
	members := map[uint32]bool{600: true}
	ops.inGroup = func(uid uint32, gid int) (bool, error) {
		if gid != 77 {
			t.Fatalf("inGroup gid %d", gid)
		}
		if uid == 666 {
			return false, errors.New("no such user")
		}
		return members[uid], nil
	}
	grouped := &access{euid: 501, group: "lochness", gid: 77}
	plain := &access{euid: 501, gid: -1}
	for _, c := range []struct {
		acc  *access
		uid  uint32
		want string // "" = allowed
	}{
		{grouped, 0, ""},
		{grouped, 501, ""},
		{grouped, 600, ""},
		{grouped, 601, "permission denied: uid 601 is not root and not in group lochness"},
		{grouped, 666, "permission denied: uid 666: cannot read its groups: no such user"},
		{plain, 0, ""},
		{plain, 501, ""},
		{plain, 600, "permission denied: uid 600 is not root, and the socket has no group"},
	} {
		err := c.acc.check(c.uid)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.HasPrefix(err.Error(), c.want)) {
			t.Errorf("%+v check(%d) = %v, want %q", c.acc, c.uid, err, c.want)
		}
	}
	var none *peerConn
	if err := none.authorize(); err == nil || !strings.HasPrefix(err.Error(), "permission denied: not a lochnessd") {
		t.Fatalf("nil peerConn: %v", err)
	}
	pc := &peerConn{uid: 0, credErr: errors.New("EINVAL"), access: plain}
	if err := pc.authorize(); err == nil || !strings.Contains(err.Error(), "cannot read the peer's credentials: EINVAL") {
		t.Fatalf("credential error: %v", err)
	}
}

// serveOn serves a fake backend on ln and returns a client dialing addr.
func serveOn(t *testing.T, ln net.Listener, network, addr string) *http.Client {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, ln, &fakeBackend{status: localapi.Status{BackendState: localapi.StateRunning}}, Options{})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve = %v", err)
		}
	})
	return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}}
}

func get(t *testing.T, c *http.Client, path string) (int, string) {
	t.Helper()
	resp, err := c.Get("http://lochnessd" + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// FU-2 over the real socket: a peer that is not allowed gets 403 and a
// clear "permission denied", the backend is never reached for it, and a
// connection from some other listener is refused too.
func TestFU2_ServeDenies(t *testing.T) {
	restoreOps(t)
	ops.peerUID = func(net.Conn) (uint32, error) { return 4242, nil }
	path := filepath.Join(shortDir(t), "s.sock")
	ln, err := Listen(path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if code, body := get(t, serveOn(t, ln, "unix", path), "/status"); code != http.StatusForbidden ||
		!strings.HasPrefix(body, "permission denied: uid 4242 is not root") || strings.Contains(body, "Running") {
		t.Fatalf("%d %q", code, body)
	}

	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if code, body := get(t, serveOn(t, tcp, "tcp", tcp.Addr().String()), "/status"); code != http.StatusForbidden ||
		!strings.Contains(body, "not a lochnessd local API connection") {
		t.Fatalf("tcp: %d %q", code, body)
	}
}

// FU-2: the real credential read sees this process's own uid on a unix
// socket and fails cleanly on anything else.
func TestFU2_PeerUID(t *testing.T) {
	path := filepath.Join(shortDir(t), "s.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if uid, err := peerUID(server); err != nil || int(uid) != os.Geteuid() {
		t.Fatalf("peerUID = %d, %v; want %d", uid, err, os.Geteuid())
	}
	server.Close()
	if _, err := peerUID(server); err == nil {
		t.Fatal("peerUID of a closed conn succeeded")
	}
	if _, err := peerUID(&net.UnixConn{}); err == nil {
		t.Fatal("peerUID of a zero UnixConn succeeded")
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, err := peerUID(a); err == nil || !strings.Contains(err.Error(), "not a socket") {
		t.Fatalf("peerUID(pipe) = %v", err)
	}
	f, err := os.CreateTemp(t.TempDir(), "f")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := sockUID(int(f.Fd())); err == nil {
		t.Fatal("sockUID of a regular file succeeded")
	}
}

// FU-2: group membership against the real user database.
func TestFU2_InGroup(t *testing.T) {
	me := uint32(os.Geteuid())
	if ok, err := inGroup(me, os.Getegid()); err != nil || !ok {
		t.Fatalf("inGroup(me, my group) = %v, %v", ok, err)
	}
	if ok, err := inGroup(me, 2147480001); err != nil || ok {
		t.Fatalf("inGroup(me, unused gid) = %v, %v", ok, err)
	}
	if _, err := inGroup(2147480001, os.Getegid()); err == nil {
		t.Fatal("inGroup of an unknown uid succeeded")
	}
}
