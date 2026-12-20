package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

var t0 = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

type env struct {
	svc   *core.Service
	store *failStore
	srv   *httptest.Server
	key   string
	logs  logtest.Recorder
	clock *clock.Fake
}

// failStore fails every transaction while fail is set.
type failStore struct {
	core.Store
	fail   bool
	onView func() // run at each View's start (set before serving)
}

var errFault = errors.New("injected fault")

func (f *failStore) Update(ctx context.Context, fn func(core.Tx) error) error {
	if f.fail {
		return errFault
	}
	return f.Store.Update(ctx, fn)
}

func (f *failStore) View(ctx context.Context, fn func(core.Tx) error) error {
	if f.onView != nil {
		f.onView()
	}
	if f.fail {
		return errFault
	}
	return f.Store.View(ctx, fn)
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{store: &failStore{Store: storetest.NewMem()}, clock: clock.NewFake(t0)}
	e.svc = core.New(core.Deps{Store: e.store, Clock: e.clock, Random: storetest.NewSeqRand(0), KeyExpiry: time.Hour})
	key, _, err := e.svc.CreateAPIKey(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	e.key = key
	srv := New(e.svc, e.logs.Logf)
	srv.now = e.clock.Now
	e.srv = httptest.NewServer(srv)
	t.Cleanup(e.srv.Close)
	return e
}

func (e *env) do(t *testing.T, method, path, key, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, e.srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(data)
}

func (e *env) register(t *testing.T, i int) uint64 {
	t.Helper()
	text, _, err := e.svc.CreatePreAuthKey(t.Context(), core.PreAuthKeyOptions{Expiry: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.svc.Register(t.Context(), storetest.MachineKey(i), wire.RegisterRequest{NodeKey: storetest.NodeKey(i), DiscoKey: storetest.DiscoKey(i), AuthKey: text})
	if err != nil || !r.Authorized {
		t.Fatal(r, err)
	}
	return r.NodeID
}

// DW-1.4: no key, a revoked key and a valid key get 401, 401, 200; the
// refusals are logged without the key.
func TestP3_DW_1_4_BearerStatuses(t *testing.T) {
	e := newEnv(t)
	revoked, k, err := e.svc.CreateAPIKey(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RevokeAPIKey(t.Context(), k.ID); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		key  string
		want int
	}{{"", 401}, {revoked, 401}, {"lnapi-junk", 401}, {e.key, 200}} {
		if code, _ := e.do(t, "GET", wire.AdminPathNodes, c.key, ""); code != c.want {
			t.Errorf("key %.12q: status %d, want %d", c.key, code, c.want)
		}
	}
	if !e.logs.Has("refused: no bearer API key") || !e.logs.Has("refused: invalid API key") || e.logs.Has(revoked) {
		t.Fatalf("log lines: %v", e.logs.Lines())
	}
	e.store.fail = true
	if code, _ := e.do(t, "GET", wire.AdminPathNodes, e.key, ""); code != 500 {
		t.Fatalf("store failure during the key check: %d", code)
	}
}

// The node and pre-auth key routes, through the core.
func TestNodeAndKeyRoutes(t *testing.T) {
	e := newEnv(t)
	a, b := e.register(t, 1), e.register(t, 2)
	code, body := e.do(t, "GET", wire.AdminPathNodes, e.key, "")
	var ns []wire.AdminNode
	if err := json.Unmarshal([]byte(body), &ns); code != 200 || err != nil || len(ns) != 2 || ns[0].ID != a || ns[0].Expired {
		t.Fatalf("list: %d %s", code, body)
	}
	if code, _ := e.do(t, "POST", wire.AdminPathNodes+"/1/expire", e.key, ""); code != 204 {
		t.Fatalf("expire: %d", code)
	}
	_, body = e.do(t, "GET", wire.AdminPathNodes, e.key, "")
	if err := json.Unmarshal([]byte(body), &ns); err != nil || !ns[0].Expired {
		t.Fatalf("after expire: %s", body)
	}
	for _, c := range []struct {
		body string
		want int
	}{{`{"never":true}`, 204}, {`{"expiry":"2030-01-01T00:00:00Z"}`, 204}, {`{}`, 400},
		{`{"never":true,"expiry":"2030-01-01T00:00:00Z"}`, 400}, {`{"nope":1}`, 400}, {strings.Repeat(" ", wire.AdminMaxRequestSize+1), 400}} {
		if code, body := e.do(t, "POST", wire.AdminPathNodes+"/2/expiry", e.key, c.body); code != c.want {
			t.Errorf("set expiry %.30q: %d %s", c.body, code, body)
		}
	}
	if code, _ := e.do(t, "DELETE", wire.AdminPathNodes+"/"+itoa(b), e.key, ""); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	if code, _ := e.do(t, "DELETE", wire.AdminPathNodes+"/"+itoa(b), e.key, ""); code != 404 {
		t.Fatalf("delete again: %d", code)
	}
	if code, _ := e.do(t, "DELETE", wire.AdminPathNodes+"/x", e.key, ""); code != 400 {
		t.Fatalf("bad ID: %d", code)
	}
	code, body = e.do(t, "POST", wire.AdminPathPreAuthKeys, e.key, `{"reusable":true,"expiry":"2h"}`)
	var ck wire.AdminCreatedPreAuthKey
	if err := json.Unmarshal([]byte(body), &ck); code != 200 || err != nil || !strings.HasPrefix(ck.Key, "lnauth-"+ck.PreAuthKey.ID) || !ck.PreAuthKey.Reusable {
		t.Fatalf("create key: %d %s", code, body)
	}
	if e.logs.Has(ck.Key) {
		t.Fatal("the new pre-auth key was logged")
	}
	for _, bad := range []string{`{"expiry":"-1h"}`, `{"expiry":"soon"}`, `[`} {
		if code, _ := e.do(t, "POST", wire.AdminPathPreAuthKeys, e.key, bad); code != 400 {
			t.Errorf("create key %s: %d", bad, code)
		}
	}
	code, body = e.do(t, "GET", wire.AdminPathPreAuthKeys, e.key, "")
	var ks []wire.AdminPreAuthKey
	if err := json.Unmarshal([]byte(body), &ks); code != 200 || err != nil || len(ks) != 3 {
		t.Fatalf("list keys: %d %s", code, body)
	}
	if code, _ := e.do(t, "GET", "/api/v1/other", e.key, ""); code != 404 {
		t.Fatalf("unknown route: %d", code)
	}
}

func itoa(id uint64) string { return strconv.FormatUint(id, 10) }

// Store failures behind a valid key: 500, logged.
func TestStoreFailures(t *testing.T) {
	e := newEnv(t)
	// The key check reads the store too, so the routes are driven past it
	// (srv.mux) with the store failing.
	srv := New(e.svc, e.logs.Logf)
	for _, c := range []struct{ method, path, body string }{
		{"GET", wire.AdminPathNodes, ""}, {"GET", wire.AdminPathPreAuthKeys, ""}, {"POST", wire.AdminPathPreAuthKeys, `{"expiry":"1h"}`},
		{"POST", wire.AdminPathNodes + "/1/expire", ""},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
		e.store.fail = true
		srv.mux.ServeHTTP(rec, req) // past the key check
		e.store.fail = false
		if rec.Code != 500 {
			t.Errorf("%s %s with a failing store: %d", c.method, c.path, rec.Code)
		}
	}
	if !e.logs.Has("injected fault") {
		t.Fatal("store failure not logged")
	}
	// A body that cannot be read.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", wire.AdminPathPreAuthKeys, errReader{})
	srv.mux.ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatalf("unreadable body: %d", rec.Code)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("broken body") }

// DW-1.4: a non-loopback TCP address is refused before anything binds;
// unix sockets and loopback addresses are accepted.
func TestP3_DW_1_4_ParseAddr(t *testing.T) {
	for _, bad := range []string{"0.0.0.0:9000", "[::]:9000", ":9000", "192.0.2.1:9000", "localhost:9000", "example.com:1"} {
		if _, err := ParseAddr(bad); !errors.Is(err, ErrNotLoopback) {
			t.Errorf("ParseAddr(%q) = %v, want ErrNotLoopback", bad, err)
		}
		if _, err := Listen(Addr{"tcp", bad}, nil); !errors.Is(err, ErrNotLoopback) {
			t.Errorf("Listen(%q) = %v, want ErrNotLoopback", bad, err)
		}
	}
	for _, bad := range []string{"unix:", "nonsense", "127.0.0.1:@evil.example", "127.0.0.1:1/x", "127.0.0.1:99999"} {
		if _, err := ParseAddr(bad); err == nil || errors.Is(err, ErrNotLoopback) {
			t.Errorf("ParseAddr(%q) = %v", bad, err)
		}
	}
	for in, want := range map[string]Addr{"127.0.0.1:9000": {"tcp", "127.0.0.1:9000"}, "[::1]:9": {"tcp", "[::1]:9"}, "unix:/x/a.sock": {"unix", "/x/a.sock"}} {
		if got, err := ParseAddr(in); err != nil || got != want {
			t.Errorf("ParseAddr(%q) = %v, %v", in, got, err)
		}
	}
}

// Listen on a unix socket: mode 0600, a stale socket is replaced, any
// other file is left alone; Serve answers on it and stops with ctx.
func TestListenAndServe(t *testing.T) {
	e := newEnv(t)
	dir, err := os.MkdirTemp("/tmp", "lnadm") // short: unix socket paths are limited
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "a.sock")
	stale, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	stale.Close()
	ln, err := Listen(Addr{"unix", path}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode: %v %v", fi, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- New(e.svc, nil).Serve(ctx, ln) }()
	cl := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}}
	req, _ := http.NewRequest("GET", "http://admin"+wire.AdminPathNodes, nil)
	req.Header.Set("Authorization", "Bearer "+e.key)
	resp, err := cl.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("over the socket: %v %v", resp, err)
	}
	resp.Body.Close()
	cl.CloseIdleConnections()
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Serve: %v", err)
	}
	// A regular file where the socket goes is not removed.
	file := filepath.Join(dir, "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(Addr{"unix", file}, nil); err == nil {
		t.Fatal("Listen replaced a regular file")
	}
	// A listener that fails makes Serve return its error.
	ln2, err := Listen(Addr{"tcp", "127.0.0.1:0"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ln2.Close()
	if err := New(e.svc, nil).Serve(t.Context(), ln2); err == nil {
		t.Fatal("Serve on a closed listener succeeded")
	}
}

// Listen's file failures are returned with the socket path; a failed
// chmod closes the listener again.
func TestListenFileFaults(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "lnadm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "a.sock")
	defer func() { removeFile, chmodFile, renameFile, mkdirTemp = os.Remove, os.Chmod, os.Rename, os.MkdirTemp }()
	chmodFile = func(string, os.FileMode) error { return errFault }
	if _, err := Listen(Addr{"unix", path}, nil); !errors.Is(err, errFault) || !strings.Contains(err.Error(), path) {
		t.Fatalf("chmod fault: %v", err)
	}
	stale, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	stale.Close()
	removeFile = func(string) error { return errFault }
	if _, err := Listen(Addr{"unix", path}, nil); !errors.Is(err, errFault) || !strings.Contains(err.Error(), "stale") {
		t.Fatalf("remove fault: %v", err)
	}
	if got := (errBadRequest{"m"}).Error(); got != "m" {
		t.Fatal(got)
	}
}

// Review M3: Serve returns only after every request in flight is done, so
// the caller may close the store; a request arriving while Serve shuts
// down never reaches the service.
func TestServeWaitsForHandlers(t *testing.T) {
	e := newEnv(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var handlerDone atomic.Bool
	views := 0
	e.store.onView = func() { // the 1st View checks the API key, the 2nd lists the nodes
		if views++; views == 2 {
			close(entered)
			<-release
			handlerDone.Store(true)
		}
	}
	serveDraining = func() { close(release) } // let the handler go only once Serve waits for it
	t.Cleanup(func() { serveDraining = func() {} })
	ln, err := Listen(Addr{"tcp", "127.0.0.1:0"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- New(e.svc, nil).Serve(ctx, ln) }()
	reqDone := make(chan struct{})
	go func() {
		defer close(reqDone)
		req, _ := http.NewRequest("GET", "http://"+ln.Addr().String()+wire.AdminPathNodes, nil)
		req.Header.Set("Authorization", "Bearer "+e.key)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			resp.Body.Close()
		}
	}()
	<-entered
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Serve: %v", err)
	}
	if !handlerDone.Load() {
		t.Fatal("Serve returned while a request was in flight")
	}
	<-reqDone

	// Once Serve is shutting down, a request is refused before the service.
	s := New(e.svc, nil)
	s.closed = true
	w := httptest.NewRecorder()
	s.tracked(w, httptest.NewRequest("GET", wire.AdminPathNodes, nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("request during shutdown: %d", w.Code)
	}
}

// Review m3: a live admin socket is never unlinked; the socket is bound
// in a private directory, renamed into place and removed on Close; each
// step's failure is returned with the socket path and leaves no socket.
func TestListenUnixGuards(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "lnadm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	defer func() { removeFile, chmodFile, renameFile, mkdirTemp = os.Remove, os.Chmod, os.Rename, os.MkdirTemp }()
	path := filepath.Join(dir, "a.sock")
	ln, err := Listen(Addr{"unix", path}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := ln.Addr().String(); got != path {
		t.Fatalf("Addr %q, want the socket's path %q", got, path)
	}
	if _, err := Listen(Addr{"unix", path}, nil); err == nil || !strings.Contains(err.Error(), "another process is listening") {
		t.Fatalf("Listen over a live socket: %v", err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Fatalf("bind directory left behind: %v", ents)
	}
	if err := errors.Join(ln.Close(), ln.Close()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("socket left after Close: %v", err)
	}

	faults := []struct {
		name string
		set  func()
	}{
		{"mkdir", func() { mkdirTemp = func(string, string) (string, error) { return "", errFault } }},
		{"bind", func() { mkdirTemp = func(d, _ string) (string, error) { return filepath.Join(d, "missing"), nil } }},
		{"rename", func() { renameFile = func(string, string) error { return errFault } }},
		{"rename and cleanup", func() {
			renameFile = func(string, string) error { return errFault }
			removeFile = func(string) error { return errFault }
		}},
		{"bind directory removal", func() {
			removeFile = func(p string) error {
				if strings.Contains(p, bindDirPrefix) && !strings.HasSuffix(p, "/s") {
					return errFault
				}
				return os.Remove(p)
			}
		}},
	}
	for _, f := range faults {
		removeFile, chmodFile, renameFile, mkdirTemp = os.Remove, os.Chmod, os.Rename, os.MkdirTemp
		f.set()
		if _, err := Listen(Addr{"unix", path}, nil); err == nil || !strings.Contains(err.Error(), path) {
			t.Fatalf("%s fault: %v", f.name, err)
		}
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s fault left a socket: %v", f.name, err)
		}
	}
	removeFile, chmodFile, renameFile, mkdirTemp = os.Remove, os.Chmod, os.Rename, os.MkdirTemp

	// A directory too deep for the private bind directory, though not for
	// the socket itself, is refused (never bound in place), naming the limit.
	deep := filepath.Join(dir, strings.Repeat("d", maxSocketPath-len(dir)-len("/x/a.sock")-1), "x")
	long := filepath.Join(deep, "a.sock")
	maxDir := maxSocketPath - len(bindSuffix)
	want := fmt.Sprintf("admin socket %s (%d bytes): binding it needs a %d-byte path, over the %d-byte socket path limit "+
		"(its directory may be at most %d bytes); use a shorter --state, or a shorter --admin-listen unix:PATH",
		long, len(long), len(deep)+len(bindSuffix), maxSocketPath, maxDir)
	if _, err := Listen(Addr{"unix", long}, nil); err == nil || err.Error() != want {
		t.Fatalf("Listen on a %d-byte path in a deep directory:\n got %v\nwant %s", len(long), err, want)
	}
	// The longest directory the message names still binds; one byte more
	// does not.
	ok := filepath.Join(dir, strings.Repeat("o", maxDir-len(dir)-1))
	if err := os.Mkdir(ok, 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err = Listen(Addr{"unix", filepath.Join(ok, "a")}, nil)
	if err != nil {
		t.Fatalf("Listen in a %d-byte directory: %v", len(ok), err)
	}
	ln.Close() // drop: the test is done with it
	if _, err := Listen(Addr{"unix", filepath.Join(ok+"o", "a")}, nil); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("at most %d bytes", maxDir)) {
		t.Fatalf("Listen in a %d-byte directory: %v", len(ok)+1, err)
	}
	// A socket name too long by itself is refused too, naming its length.
	name := filepath.Join(dir, strings.Repeat("n", maxSocketPath-len(dir)))
	if _, err := Listen(Addr{"unix", name}, nil); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("(%d bytes): binding it needs a %[1]d-byte path", len(name))) {
		t.Fatalf("Listen on a %d-byte socket name: %v", len(name), err)
	}
	removeFile = func(string) error { return errFault }
	if err := removeIfThere(path); !errors.Is(err, errFault) {
		t.Fatalf("removeIfThere: %v", err)
	}
}

// TestBL_73_OverLongPathNeverTouchesTheFilesystem: a stale socket at a
// path over the socket path limit is neither probed nor removed; the
// length refusal comes first. (Before task 73, Listen removed the stale
// socket and then refused the length.)
func TestBL_73_OverLongPathNeverTouchesTheFilesystem(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "lnadm") // short: unix socket paths are limited
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	ln, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	long := filepath.Join(dir, strings.Repeat("n", maxSocketPath-len(dir)))
	if err := os.Rename(filepath.Join(dir, "s"), long); err != nil {
		t.Fatal(err)
	}
	defer func() { removeFile = os.Remove }()
	removeFile = func(p string) error { t.Errorf("Listen removed %s", p); return os.Remove(p) }
	if _, err := Listen(Addr{"unix", long}, nil); err == nil || !strings.Contains(err.Error(), "use a shorter --state") {
		t.Fatalf("Listen on a %d-byte path: %v", len(long), err)
	}
	if fi, err := os.Lstat(long); err != nil || fi.Mode().Type() != fs.ModeSocket {
		t.Fatalf("the stale socket at the over-long path: %v, %v", fi, err)
	}
}
