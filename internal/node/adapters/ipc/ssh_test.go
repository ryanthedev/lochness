package ipc

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/kernel/logtest"
)

// DW-3.2 over the real socket: a socket group member (not root) can still
// run lochness up, but any SSH setting in its request (--ssh, --ssh=false,
// --ssh-users, --ssh-allow-root, --ssh-allow-sftp) is refused with 403
// before the backend sees it, and logged; so is one from the daemon's own
// (non-root) user: the check is uid 0, not the daemon's euid. Root's
// request reaches the backend with its SSH settings.
func TestP8_DW_3_2_SSHSettingsRootOnly(t *testing.T) {
	restoreOps(t)
	var uid atomic.Uint32
	ops.peerUID = func(net.Conn) (uint32, error) { return uid.Load(), nil }
	ops.inGroup = func(u uint32, _ int) (bool, error) { return u == 4242, nil }
	path := filepath.Join(shortDir(t), "s.sock")
	var logs logtest.Recorder
	ln, err := Listen(path, Options{Group: primaryGroup(t).Name, Logf: logs.Logf})
	if err != nil {
		t.Fatal(err)
	}
	b := &fakeBackend{status: localapi.Status{BackendState: localapi.StateRunning}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, ln, b, Options{Logf: logs.Logf}) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}}
	up := func(body string) (int, string) {
		t.Helper()
		resp, err := c.Post("http://lochnessd/up", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(b)
	}
	sshBodies := []string{`{"ssh":true}`, `{"ssh":false}`, `{"ssh_users":[]}`, `{"ssh_users":["alice"]}`, `{"ssh_allow_root":true}`, `{"ssh_allow_sftp":false}`}

	uid.Store(4242) // a socket group member
	if code, body := up(`{"server_url":"http://ctl"}`); code != http.StatusOK || len(b.prefs) != 1 {
		t.Fatalf("plain up by a group member: %d %q", code, body)
	}
	for _, body := range sshBodies {
		code, resp := up(body)
		if code != http.StatusForbidden || !strings.Contains(resp, "permission denied: only root may change SSH settings (uid 4242; use sudo lochness up --ssh ...)") {
			t.Errorf("%s by a group member: %d %q", body, code, resp)
		}
	}
	uid.Store(uint32(os.Geteuid())) // the daemon's own user (a rootless daemon in tests)
	if uid.Load() != 0 {
		if code, resp := up(`{"ssh":true}`); code != http.StatusForbidden || !strings.Contains(resp, "only root may change SSH settings") {
			t.Errorf("the daemon's own non-root user: %d %q", code, resp)
		}
	}
	if len(b.prefs) != 1 {
		t.Fatalf("the backend saw %d up calls, want only the plain one", len(b.prefs))
	}
	// Refusals go through the per-uid denial throttle: 6 refusals of uid
	// 4242 make lines 1, 2 and 4.
	if n := countHas(logs.Lines(), "local API: uid 4242 denied: permission denied: only root may change SSH settings"); n != 3 {
		t.Fatalf("%d denial lines for uid 4242: %q", n, logs.Lines())
	}

	uid.Store(0)
	if code, body := up(`{"ssh":true,"ssh_users":["alice","bob"],"ssh_allow_root":false,"ssh_allow_sftp":true}`); code != http.StatusOK {
		t.Fatalf("root: %d %q", code, body)
	}
	p := b.prefs[len(b.prefs)-1]
	if p.SSH == nil || !*p.SSH || !slices.Equal(p.SSHUsers, []string{"alice", "bob"}) || p.SSHAllowRoot == nil || *p.SSHAllowRoot ||
		p.SSHAllowSFTP == nil || !*p.SSHAllowSFTP {
		t.Fatalf("root's prefs %v", p)
	}
}

// An up with SSH settings through the Handler alone (no connection from
// Listen, so no known caller) is refused too.
func TestP8_SSHHandlerNoCaller(t *testing.T) {
	b := &fakeBackend{}
	w := do(t, Handler(b, Options{}), "POST", "/up", `{"ssh":true}`)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "the caller's uid is unknown") || len(b.prefs) != 0 {
		t.Fatalf("%d %q", w.Code, w.Body)
	}
	body, _ := json.Marshal(localapi.UpRequest{})
	if w := do(t, Handler(b, Options{}), "POST", "/up", string(body)); w.Code != http.StatusOK {
		t.Fatalf("plain up: %d %q", w.Code, w.Body)
	}
}

func countHas(lines []string, sub string) int {
	n := 0
	for _, l := range lines {
		if strings.Contains(l, sub) {
			n++
		}
	}
	return n
}
