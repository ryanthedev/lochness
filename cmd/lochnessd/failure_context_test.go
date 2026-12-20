//go:build !ios

package main

import (
	"bytes"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/node/adapters/statestore"
)

type fakeCloser struct{ err error }

func (f fakeCloser) Close() error { return f.err }

// DW-11.4: closeLogged logs a failed Close, naming what was closed, and
// nothing for a clean one.
func TestP5_DW_11_4_CloseLogged(t *testing.T) {
	var buf bytes.Buffer
	logger := log.New(&buf, "lochnessd: ", 0)
	closeLogged(logger, "state store", fakeCloser{})
	if buf.Len() != 0 {
		t.Fatalf("a clean Close logged %q", buf.String())
	}
	closeLogged(logger, "state store", fakeCloser{errors.New("disk gone")})
	if want := "lochnessd: closing state store: disk gone\n"; buf.String() != want {
		t.Fatalf("logged %q, want %q", buf.String(), want)
	}
}

// failingClose is a real state store whose Close also reports a failure.
type failingClose struct{ *statestore.Store }

func (f failingClose) Close() error {
	f.Store.Close()
	return errors.New("injected close failure")
}

// DW-11.4: the daemon logs a failed state-store Close at shutdown.
func TestP5_DW_11_4_StateStoreCloseFailureLogged(t *testing.T) {
	old := openStates
	t.Cleanup(func() { openStates = old })
	openStates = func(dir string) (stateStore, error) {
		s, err := statestore.Open(dir)
		if err != nil {
			return nil, err
		}
		return failingClose{s}, nil
	}
	dir := shortDir(t)
	var stderr *lockedBuffer
	t.Cleanup(func() { // runs after startDaemon's cleanup has stopped the daemon
		if want := "lochnessd: closing state store: injected close failure\n"; !strings.Contains(stderr.String(), want) {
			t.Errorf("stderr %q lacks %q", stderr.String(), want)
		}
	})
	stderr = startDaemon(t, filepath.Join(dir, "state"), filepath.Join(dir, "d.sock"), noGroup)
}

// DW-11.4: a clean shutdown (state store and link monitor closed, the
// listener closed by the server) logs no Close error.
func TestP5_DW_11_4_CleanShutdownLogsNoCloseError(t *testing.T) {
	dir := shortDir(t)
	var stderr *lockedBuffer
	t.Cleanup(func() {
		if strings.Contains(stderr.String(), "closing ") {
			t.Errorf("a clean shutdown logged a Close error: %q", stderr.String())
		}
	})
	stderr = startDaemon(t, filepath.Join(dir, "state"), filepath.Join(dir, "d.sock"), noGroup)
}

// DW-11.6: the node core's lines carry their prefix, added at the wiring:
// the backend's on the daemon's retry line, the reconciler's on the static
// tunnel's apply (the daemon builds its reconciler with the same
// newReconciler).
func TestP5_DW_11_6_CorePrefixes(t *testing.T) {
	dir := shortDir(t)
	url := deadURL(t)
	state := filepath.Join(dir, "state")
	stderr := startDaemon(t, state, filepath.Join(dir, "d.sock"), noGroup)
	resp, err := localAPI(filepath.Join(dir, "d.sock")).Post("http://lochnessd/up", "application/json", strings.NewReader(`{"server_url":"`+url+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	waitFor(t, "the backend's retry line", func() bool {
		return strings.Contains(stderr.String(), " lochnessd: backend: control "+url+": attempt 1 failed: fetching the server key")
	}, make(chan int), stderr)
}

// DW-11.6: see TestP5_DW_11_6_CorePrefixes; one daemon per test, since
// SIGINT stops every running one.
func TestP5_DW_11_6_ReconcilerPrefix(t *testing.T) {
	var out, errOut lockedBuffer
	done := make(chan int, 1)
	go func() {
		done <- run([]string{"--state", filepath.Join(t.TempDir(), "s"), "--tun=userspace", "--static-peers", filepath.Join("testdata", "static-one-peer.json")}, &out, &errOut)
	}()
	waitFor(t, "the reconciler's line", func() bool {
		return strings.Contains(errOut.String(), " lochnessd: reconciler: data plane: 1 address(es), 1 peer(s)")
	}, done, &errOut)
	p, _ := os.FindProcess(os.Getpid())
	p.Signal(os.Interrupt)
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("run = %d after SIGINT, stderr %q", code, errOut.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run did not stop on SIGINT")
	}
}

// DW-11.7: with a fixed clock a log line starts with an RFC 3339 UTC stamp
// with milliseconds, then "lochnessd: ".
func TestP5_DW_11_7_StampedLine(t *testing.T) {
	old := now
	t.Cleanup(func() { now = old })
	east := time.FixedZone("east", 5*3600)
	now = func() time.Time { return time.Date(2026, 11, 23, 2, 4, 5, 123456789, east) }
	code, _, errOut := runCapture("--state", filepath.Join(t.TempDir(), "s"), "--tun=userspace", "--static-peers", "testdata/missing.json")
	if code != 1 || !strings.HasPrefix(errOut, "2026-11-22T21:04:05.123Z lochnessd: ") {
		t.Fatalf("run = %d, stderr %q", code, errOut)
	}
	stamp, _, _ := strings.Cut(errOut, " ")
	if ts, err := time.Parse(time.RFC3339, stamp); err != nil || !ts.Equal(time.Date(2026, 11, 22, 21, 4, 5, 123e6, time.UTC)) {
		t.Fatalf("stamp %q parses as %v, %v", stamp, ts, err)
	}
	if n := strings.Count(errOut, "\n"); n != 1 {
		t.Fatalf("%d lines in %q", n, errOut)
	}
}

// DW-11.7: one stamp per Write, with or without a trailing newline; the
// count returned is the caller's bytes.
func TestP5_DW_11_7_OneStampPerWrite(t *testing.T) {
	var buf bytes.Buffer
	w := stampWriter{w: &buf, now: func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }}
	for _, p := range []string{"no newline", "two\nlines\n"} {
		if n, err := w.Write([]byte(p)); n != len(p) || err != nil {
			t.Fatalf("Write(%q) = %d, %v", p, n, err)
		}
	}
	if want := "2026-01-02T03:04:05.000Z no newline2026-01-02T03:04:05.000Z two\nlines\n"; buf.String() != want {
		t.Fatalf("wrote %q, want %q", buf.String(), want)
	}
}

// DW-11.7: a failed write is reported with no bytes written.
func TestP5_DW_11_7_WriteError(t *testing.T) {
	w := stampWriter{w: errWriter{}, now: time.Now}
	if n, err := w.Write([]byte("x\n")); n != 0 || err == nil {
		t.Fatalf("Write = %d, %v", n, err)
	}
}

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, errors.New("stderr gone") }
