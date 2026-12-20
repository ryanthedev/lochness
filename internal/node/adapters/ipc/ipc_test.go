package ipc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/node/core"
)

// shortDir is a fresh directory with a short path: a unix socket path
// must fit in 104 bytes on macOS, which t.TempDir() can exceed.
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "lnipc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func entries(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	return names
}

// DW-7.4: the socket has mode 0600 and is owned by the daemon's euid;
// the private bind directory is gone; Close removes the socket.
func TestDW_7_4_SocketModeAndOwner(t *testing.T) {
	dir := shortDir(t)
	path := filepath.Join(dir, "lochnessd.sock")
	ln, err := Listen(path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Type() != fs.ModeSocket || fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode %v, want a socket with 0600", fi.Mode())
	}
	if uid := fi.Sys().(*syscall.Stat_t).Uid; int(uid) != os.Geteuid() {
		t.Fatalf("socket owner %d, want euid %d", uid, os.Geteuid())
	}
	if names := entries(t, dir); len(names) != 1 || names[0] != "lochnessd.sock" {
		t.Fatalf("dir holds %v, want only the socket", names)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("socket left after Close: %v", err)
	}
}

func TestLiveSocketRefused(t *testing.T) {
	path := filepath.Join(shortDir(t), "s.sock")
	ln, err := Listen(path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if _, err := Listen(path, Options{}); err == nil || !strings.Contains(err.Error(), "another lochnessd") {
		t.Fatalf("second Listen = %v", err)
	}
}

// A socket left by a daemon that died is replaced.
func TestStaleSocketReplaced(t *testing.T) {
	path := filepath.Join(shortDir(t), "s.sock")
	old, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	old.(*net.UnixListener).SetUnlinkOnClose(false)
	old.Close()
	ln, err := Listen(path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
}

func TestNonSocketRefused(t *testing.T) {
	path := filepath.Join(shortDir(t), "file")
	if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(path, Options{}); err == nil || !strings.Contains(err.Error(), "not a socket") {
		t.Fatalf("Listen = %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "keep" {
		t.Fatal("file replaced")
	}
}

func TestListenFaults(t *testing.T) {
	boom := errors.New("boom")
	real := ops
	t.Cleanup(func() { ops = real })
	cases := map[string]func(){
		"mkdirTemp": func() { ops.mkdirTemp = func(string, string) (string, error) { return "", boom } },
		"listen":    func() { ops.listen = func(string, string) (net.Listener, error) { return nil, boom } },
		"chmod":     func() { ops.chmod = func(string, fs.FileMode) error { return boom } },
		"rename":    func() { ops.rename = func(string, string) error { return boom } },
	}
	for name, inject := range cases {
		t.Run(name, func(t *testing.T) {
			ops = real
			inject()
			dir := shortDir(t)
			if _, err := Listen(filepath.Join(dir, "s.sock"), Options{}); !errors.Is(err, boom) {
				t.Fatalf("Listen = %v", err)
			}
			if names := entries(t, dir); len(names) != 0 {
				t.Fatalf("left behind %v", names)
			}
		})
	}
}

// fakeBackend records calls and answers as scripted.
type fakeBackend struct {
	mu      sync.Mutex
	prefs   []core.Prefs
	upErr   error
	downErr error
	downs   int
	status  localapi.Status
	// Ping's answer, and the targets and deadlines it was asked with.
	pingRes   localapi.PingResult
	pingErr   error
	pinged    []string
	deadlines []time.Duration
}

func (f *fakeBackend) Ping(ctx context.Context, target string) (localapi.PingResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pinged = append(f.pinged, target)
	dl, _ := ctx.Deadline() // drop: the handler always sets one; a zero one fails the test
	f.deadlines = append(f.deadlines, time.Until(dl))
	return f.pingRes, f.pingErr
}

func (f *fakeBackend) Up(_ context.Context, p core.Prefs) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.prefs = append(f.prefs, p)
	return f.upErr
}

func (f *fakeBackend) Down(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.downs++
	return f.downErr
}

func (f *fakeBackend) Status() localapi.Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status
}

func do(t *testing.T, h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
	return w
}

func TestUp(t *testing.T) {
	k := keys.MachinePublicFromRaw32([32]byte{9})
	b := &fakeBackend{status: localapi.Status{BackendState: localapi.StateRunning}}
	body, _ := json.Marshal(localapi.UpRequest{ServerURL: "http://s", ServerKey: k, AuthKey: "secret", Hostname: "h", TLSCA: []byte("PEM")})
	w := do(t, Handler(b, Options{}), "POST", "/up", string(body))
	var resp localapi.UpResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || w.Code != 200 || resp.Error != "" || resp.Status.BackendState != localapi.StateRunning {
		t.Fatalf("%d %s (%v)", w.Code, w.Body, err)
	}
	if want := (core.Prefs{ServerURL: "http://s", ServerKey: k, AuthKey: "secret", Hostname: "h", TLSCA: []byte("PEM")}); !reflect.DeepEqual(b.prefs[0], want) {
		t.Fatalf("prefs %+v", b.prefs[0])
	}
}

// The subnet route choices on the wire reach Prefs; absent ones stay nil
// (the stored choice), an empty list stays empty (no routes).
func TestUpRouteChoices(t *testing.T) {
	b := &fakeBackend{}
	h := Handler(b, Options{})
	if w := do(t, h, "POST", "/up", `{"advertise_routes":["10.0.1.0/24"],"accept_routes":true,"snat_subnet_routes":false}`); w.Code != 200 {
		t.Fatalf("up: %d %s", w.Code, w.Body)
	}
	if p := b.prefs[0]; !reflect.DeepEqual(p.AdvertiseRoutes, []netip.Prefix{netip.MustParsePrefix("10.0.1.0/24")}) ||
		p.AcceptRoutes == nil || !*p.AcceptRoutes || p.SNATSubnetRoutes == nil || *p.SNATSubnetRoutes {
		t.Fatalf("prefs %+v", p)
	}
	if w := do(t, h, "POST", "/up", `{"advertise_routes":[]}`); w.Code != 200 {
		t.Fatalf("up: %d %s", w.Code, w.Body)
	}
	if p := b.prefs[1]; p.AdvertiseRoutes == nil || len(p.AdvertiseRoutes) != 0 || p.AcceptRoutes != nil || p.SNATSubnetRoutes != nil {
		t.Fatalf("prefs %+v", p)
	}
}

// p3p2 follow-up 7: tls_ca_system on the wire is Prefs.SystemRoots.
func TestUpTLSCASystem(t *testing.T) {
	b := &fakeBackend{}
	if w := do(t, Handler(b, Options{}), "POST", "/up", `{"tls_ca_system":true}`); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if want := (core.Prefs{SystemRoots: true}); !reflect.DeepEqual(b.prefs[0], want) {
		t.Fatalf("prefs %+v", b.prefs[0])
	}
}

func TestUpErrorKinds(t *testing.T) {
	cases := map[error]string{
		fmt.Errorf("x: %w", core.ErrServerChanged):                                   localapi.ErrorKindServerChanged,
		fmt.Errorf("x: %w", core.ErrNeedAuthKey):                                     localapi.ErrorKindNeedsAuthKey,
		core.ServerKeyChangedError{Pinned: keys.MachinePublicFromRaw32([32]byte{1})}: localapi.ErrorKindServerKeyChanged,
		fmt.Errorf("x: %w", core.ErrNoSubnetRouter):                                  localapi.ErrorKindUsage, // plan 3 row 101
		fmt.Errorf("x: %w", core.ErrNoSSH):                                           localapi.ErrorKindUsage, // plan 8: SSH on a daemon that cannot serve it
		errors.New("unreachable"):                                                    "",
	}
	for err, kind := range cases {
		b := &fakeBackend{upErr: err}
		w := do(t, Handler(b, Options{}), "POST", "/up", `{"server_url":"http://s"}`)
		var resp localapi.UpResponse
		if json.Unmarshal(w.Body.Bytes(), &resp); w.Code != 200 || resp.Error != err.Error() || resp.ErrorKind != kind {
			t.Fatalf("%v: %d %s", err, w.Code, w.Body)
		}
	}
}

func TestMalformedUp(t *testing.T) {
	for name, body := range map[string]string{
		"not json":      "{",
		"unknown field": `{"evil":1}`,
		"trailing data": `{} {}`,
		"bad key":       `{"server_key":"nodekey:00"}`,
		"too large":     `{"auth_key":"` + strings.Repeat("a", localapi.MaxRequestSize) + `"}`,
	} {
		b := &fakeBackend{}
		if w := do(t, Handler(b, Options{}), "POST", "/up", body); w.Code != 400 || !strings.HasPrefix(w.Body.String(), "malformed up request") || len(b.prefs) != 0 {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		}
	}
}

// DW-16.1: a body with a stray '}' or ']' (or a second value) after the
// request is refused with 400 and reaches no Up; white space after it
// is fine.
func TestP5_DW_16_1_TrailingRefused(t *testing.T) {
	for _, body := range []string{`{"server_url":"x"}}`, `{"server_url":"x"}]`, `{"server_url":"x"} {}`, `{"server_url":"x"} x`} {
		b := &fakeBackend{}
		w := do(t, Handler(b, Options{}), "POST", "/up", body)
		if w.Code != http.StatusBadRequest || w.Body.String() != "malformed up request: data after the request\n" || len(b.prefs) != 0 {
			t.Fatalf("%s: %d %q, %d Up calls", body, w.Code, w.Body, len(b.prefs))
		}
	}
	b := &fakeBackend{}
	if w := do(t, Handler(b, Options{}), "POST", "/up", "{\"server_url\":\"x\"} \r\n\t"); w.Code != 200 || len(b.prefs) != 1 || b.prefs[0].ServerURL != "x" {
		t.Fatalf("trailing white space: %d %s", w.Code, w.Body)
	}
}

func TestDownAndStatus(t *testing.T) {
	b := &fakeBackend{status: localapi.Status{BackendState: localapi.StateStopped}}
	h := Handler(b, Options{})
	if w := do(t, h, "POST", "/down", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"backend_state":"Stopped"`) || b.downs != 1 {
		t.Fatalf("down: %d %s", w.Code, w.Body)
	}
	b.downErr = errors.New("boom")
	if w := do(t, h, "POST", "/down", ""); w.Code != 500 || !strings.Contains(w.Body.String(), "boom") {
		t.Fatalf("down error: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, "GET", "/status", ""); w.Code != 200 || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("status: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, "GET", "/up", ""); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /up: %d", w.Code)
	}
}

// Serve answers over the real socket and returns nil once ctx ends.
func TestServe(t *testing.T) {
	path := filepath.Join(shortDir(t), "s.sock")
	ln, err := Listen(path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	b := &fakeBackend{status: localapi.Status{BackendState: localapi.StateRunning}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, ln, b, Options{}) }()
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}}
	resp, err := client.Get("http://lochnessd/status")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !bytes.Contains(got, []byte(`"Running"`)) {
		t.Fatalf("status %s", got)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Serve = %v", err)
	}
}

func TestServeClosedListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	if err := Serve(context.Background(), ln, &fakeBackend{}, Options{}); err == nil || !strings.HasPrefix(err.Error(), "ipc: ") {
		t.Fatalf("Serve = %v", err)
	}
}

// DW-1.10: force_reauth reaches the backend's Prefs; the strict decoder
// still refuses unknown fields next to it.
func TestP3_DW_1_10_UpForceReauth(t *testing.T) {
	b := &fakeBackend{status: localapi.Status{BackendState: localapi.StateRunning}}
	w := do(t, Handler(b, Options{}), "POST", "/up", `{"auth_key":"k","force_reauth":true}`)
	if w.Code != 200 || len(b.prefs) != 1 || !b.prefs[0].ForceReauth || b.prefs[0].AuthKey != "k" {
		t.Fatalf("%d %s, prefs %+v", w.Code, w.Body, b.prefs)
	}
	b = &fakeBackend{}
	if w := do(t, Handler(b, Options{}), "POST", "/up", `{"force_reauth":true,"force":true}`); w.Code != 400 || len(b.prefs) != 0 {
		t.Fatalf("unknown field next to force_reauth: %d %s", w.Code, w.Body)
	}
}

// TestBL_82_StatusCarriesFilterStats: with Options.FilterStats every
// status reply (status, up, down) carries the filter's counters; without
// it none has a "filter" field, as an older daemon's replies do not.
func TestBL_82_StatusCarriesFilterStats(t *testing.T) {
	b := &fakeBackend{status: localapi.Status{BackendState: localapi.StateRunning}}
	fs := localapi.FilterStats{Enforcing: true, Allowed: 7, Dropped: 3, DroppedDenied: 2, DroppedMalformed: 1, Flows: 4, MaxFlows: 4096}
	h := Handler(b, Options{FilterStats: func() localapi.FilterStats { return fs }})
	up, _ := json.Marshal(localapi.UpRequest{})
	for _, req := range [][3]string{{"GET", "/status", ""}, {"POST", "/down", ""}, {"POST", "/up", string(up)}} {
		w := do(t, h, req[0], req[1], req[2])
		var st localapi.Status
		if req[1] == "/up" {
			var resp localapi.UpResponse
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
			st = resp.Status
		} else if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
			t.Fatal(err)
		}
		if st.Filter == nil || *st.Filter != fs {
			t.Fatalf("%s %s: filter %+v in %s", req[0], req[1], st.Filter, w.Body)
		}
	}
	if w := do(t, Handler(b, Options{}), "GET", "/status", ""); strings.Contains(w.Body.String(), `"filter"`) {
		t.Fatalf("no FilterStats: %s", w.Body)
	}
}

// POST /ping pings the target with the request's timeout (default 5 s,
// at most a minute) and answers the result; a failed ping is a 200 with
// the error in the result; a malformed or negative-timeout request is a
// 400.
func TestPing(t *testing.T) {
	want := localapi.PingResult{PeerName: "p2", PeerIP: netip.MustParseAddr("100.64.0.2"), Kind: localapi.PathDirect,
		Addr: netip.MustParseAddrPort("192.0.2.2:41641"), LatencyMS: 1.5}
	b := &fakeBackend{pingRes: want}
	h := Handler(b, Options{})
	for _, c := range []struct {
		body string
		max  time.Duration
	}{
		{`{"target":"p2"}`, localapi.DefaultPingTimeout},
		{`{"target":"p2","timeout_ms":250}`, 250 * time.Millisecond},
		{`{"target":"p2","timeout_ms":9223372036854775807}`, localapi.MaxPingTimeout},
	} {
		w := do(t, h, "POST", localapi.PathPing, c.body)
		var got localapi.PingResult
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 || got != want {
			t.Fatalf("%s: %d %s (%v)", c.body, w.Code, w.Body, err)
		}
		if dl := b.deadlines[len(b.deadlines)-1]; dl > c.max || dl < c.max-time.Second {
			t.Fatalf("%s: deadline in %v, want %v", c.body, dl, c.max)
		}
	}
	b.pingRes, b.pingErr = localapi.PingResult{PeerName: "p2"}, errors.New("connmgr: no pong from p2: context deadline exceeded")
	w := do(t, h, "POST", localapi.PathPing, `{"target":"p2"}`)
	var got localapi.PingResult
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 || got != (localapi.PingResult{PeerName: "p2", Error: b.pingErr.Error()}) {
		t.Fatalf("failed ping: %d %s (%v)", w.Code, w.Body, err)
	}
	for _, body := range []string{`{"target":"p2","bogus":1}`, `{"target":"p2","timeout_ms":-1}`, `[]`} {
		if w := do(t, h, "POST", localapi.PathPing, body); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "malformed ping request") {
			t.Fatalf("%s: %d %s", body, w.Code, w.Body)
		}
	}
	if len(b.pinged) != 4 {
		t.Fatalf("pinged %v", b.pinged)
	}
	if w := do(t, h, "GET", localapi.PathPing, ""); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET: %d", w.Code)
	}
}
