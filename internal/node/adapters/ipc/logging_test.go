package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/platform/poll"
)

const testAuthKey = "tskey-auth-k1-SECRETSECRET"

// noSecret fails t when any logged line holds the auth key or a request
// path.
func noSecret(t *testing.T, lines []string) {
	t.Helper()
	for _, l := range lines {
		if strings.Contains(l, testAuthKey) || strings.Contains(l, "SECRET") || strings.Contains(l, "/up") || strings.Contains(l, "/status") {
			t.Fatalf("logged request content: %q", l)
		}
	}
}

// DW-12.1: a refused caller is logged once per power-of-two refusal of
// its uid, with the uid and the reason and nothing of the request (not
// the path, not the /up body holding the auth key).
func TestP5_DW_12_1_DenialLogged(t *testing.T) {
	restoreOps(t)
	ops.peerUID = func(net.Conn) (uint32, error) { return 4242, nil }
	path := filepath.Join(shortDir(t), "s.sock")
	ln, err := Listen(path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var logs logtest.Recorder
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, ln, &fakeBackend{}, Options{Logf: logs.Logf}) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve = %v", err)
		}
	})
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}}
	body, _ := json.Marshal(localapi.UpRequest{ServerURL: "http://s", AuthKey: testAuthKey})
	for range 3 {
		resp, err := client.Post("http://lochnessd/up", "application/json", strings.NewReader(string(body)))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status %d", resp.StatusCode)
		}
	}
	reason := "permission denied: uid 4242 is not root, and the socket has no group (lochnessd --socket-group)"
	want := []string{
		"local API: uid 4242 denied: " + reason + " (denial 1)",
		"local API: uid 4242 denied: " + reason + " (denial 2)",
	}
	if got := logs.Lines(); !slices.Equal(got, want) {
		t.Fatalf("logs\n%q\nwant\n%q", got, want)
	}
	noSecret(t, logs.Lines())
}

// Each uid has its own cumulative run; a caller with no known uid (not
// from Listen's listener, or unreadable credentials) and uids past the
// cap share one run; an allowed caller resets nothing.
func TestP5_DW_12_1_DenialRuns(t *testing.T) {
	var logs logtest.Recorder
	d := &denials{logf: logs.Logf}
	deny := errors.New("permission denied: x")
	plain := &access{euid: 501, gid: -1}
	for range 2 {
		d.log(&peerConn{uid: 7, access: plain}, deny)
		d.log(&peerConn{uid: 8, access: plain}, deny)
	}
	d.log(nil, deny)
	d.log(&peerConn{uid: 7, credErr: errors.New("EINVAL"), access: plain}, deny)
	d.log(&peerConn{uid: 7, access: plain}, deny) // run 3: not logged
	want := []string{
		"local API: uid 7 denied: permission denied: x (denial 1)",
		"local API: uid 8 denied: permission denied: x (denial 1)",
		"local API: uid 7 denied: permission denied: x (denial 2)",
		"local API: uid 8 denied: permission denied: x (denial 2)",
		"local API: a caller denied: permission denied: x (denial 1)",
		"local API: a caller denied: permission denied: x (denial 2)",
	}
	if got := logs.Lines(); !slices.Equal(got, want) {
		t.Fatalf("logs\n%q\nwant\n%q", got, want)
	}
	for uid := range uint32(maxDeniedUIDs) {
		d.forUID(1000 + uid)
	}
	if f := d.forUID(1 << 30); f != &d.other || len(d.byUID) != maxDeniedUIDs {
		t.Fatalf("uid past the cap got its own run (%d runs)", len(d.byUID))
	}
	if f := d.forUID(7); f == &d.other || f.Total() != 3 {
		t.Fatal("uid 7's run lost")
	}
}

// DW-12.1: a failed up or down is logged with its error only: never the
// request, so never the auth key; a successful one logs nothing.
func TestP5_DW_12_1_UpDownFailuresNoSecret(t *testing.T) {
	var logs logtest.Recorder
	b := &fakeBackend{}
	h := Handler(b, Options{Logf: logs.Logf})
	body, _ := json.Marshal(localapi.UpRequest{ServerURL: "http://s", AuthKey: testAuthKey, Hostname: "h"})
	do(t, h, "POST", "/up", string(body))
	do(t, h, "POST", "/down", "")
	if l := logs.Lines(); len(l) != 0 {
		t.Fatalf("successes logged %q", l)
	}
	b.upErr, b.downErr = errors.New("server unreachable"), errors.New("boom")
	if w := do(t, h, "POST", "/up", string(body)); w.Code != 200 {
		t.Fatalf("up: %d", w.Code)
	}
	if w := do(t, h, "POST", "/down", ""); w.Code != 500 {
		t.Fatalf("down: %d", w.Code)
	}
	want := []string{"local API: up failed: server unreachable", "local API: down failed: boom"}
	if got := logs.Lines(); !slices.Equal(got, want) {
		t.Fatalf("logs %q, want %q", got, want)
	}
	noSecret(t, logs.Lines())
}

// tempErr is an Accept error net/http retries (and logs).
type tempErr struct{}

func (tempErr) Error() string   { return "too many open files" }
func (tempErr) Timeout() bool   { return false }
func (tempErr) Temporary() bool { return true }

// flakyListener fails its first Accept with tempErr, then blocks until
// Close.
type flakyListener struct {
	net.Listener // only Addr is used
	failed       bool
	closed       chan struct{}
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if !l.failed {
		l.failed = true
		return nil, tempErr{}
	}
	<-l.closed
	return nil, net.ErrClosed
}

func (l *flakyListener) Close() error { close(l.closed); return nil }

// DW-12.1: net/http's own errors reach Logf with the local API prefix.
func TestP5_DW_12_1_HTTPErrorLog(t *testing.T) {
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	var logs logtest.Recorder
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, &flakyListener{Listener: tcp, closed: make(chan struct{})}, &fakeBackend{}, Options{Logf: logs.Logf})
	}()
	poll.Until(t, 10*time.Second, "the Accept error logged", func() bool {
		return logs.Has("local API: http: Accept error: too many open files; retrying in ")
	}, func() string { return fmt.Sprint(logs.Lines()) })
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Serve = %v, want nil on cancel", err)
	}
}

// A bind directory Listen cannot remove is logged with its path; the
// socket itself is fine.
func TestP5_DW_12_1_RemoveAllLogged(t *testing.T) {
	restoreOps(t)
	var leftover string
	ops.removeAll = func(p string) error { leftover = p; return errors.New("boom") }
	var logs logtest.Recorder
	ln, err := Listen(filepath.Join(shortDir(t), "s.sock"), Options{Logf: logs.Logf})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	want := []string{"local API: removing the socket's bind directory " + leftover + ": boom"}
	if got := logs.Lines(); leftover == "" || !slices.Equal(got, want) {
		t.Fatalf("logs %q, want %q", got, want)
	}
}

// Close reports a failed socket removal (joined to the listener's own
// close error), returns the same error on every call, and takes a socket
// that is already gone as removed.
func TestP5_DW_12_1_CloseRemoveError(t *testing.T) {
	restoreOps(t)
	ln, err := Listen(filepath.Join(shortDir(t), "s.sock"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	ops.remove = func(string) error { return boom }
	err = ln.Close()
	if !errors.Is(err, boom) || !strings.Contains(err.Error(), "ipc: removing the socket: boom") {
		t.Fatalf("Close = %v", err)
	}
	if again := ln.Close(); again != err {
		t.Fatalf("second Close = %v, want %v", again, err)
	}

	path := filepath.Join(shortDir(t), "s.sock")
	ln, err = Listen(path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	ops.remove = func(string) error { return fs.ErrNotExist }
	if err := ln.Close(); err != nil {
		t.Fatalf("Close of a removed socket = %v", err)
	}
}

// lochnessd's own Close after Serve stopped (Serve's http.Server closed
// the listener first) reports nothing: a clean shutdown logs no close
// failure, and the socket is gone.
func TestP5_DW_12_1_CloseAfterServe(t *testing.T) {
	path := filepath.Join(shortDir(t), "s.sock")
	ln, err := Listen(path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, ln, &fakeBackend{}, Options{}) }()
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}}
	resp, err := client.Get("http://lochnessd/status") // Serve is running
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Serve = %v", err)
	}
	if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Serve left the listener open: %v", err)
	}
	if err := ln.Close(); err != nil {
		t.Fatalf("Close after Serve = %v", err)
	}
	if names := entries(t, filepath.Dir(path)); len(names) != 0 {
		t.Fatalf("left behind %v", names)
	}
}
