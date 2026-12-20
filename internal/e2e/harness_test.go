package e2e

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/platform/poll"
)

// errorsT is a testing.TB that records Errorf instead of failing the
// test; everything else (TempDir, Cleanup, Fatal, Logf) is the real t's.
type errorsT struct {
	testing.TB
	mu   sync.Mutex
	errs []string
}

func (e *errorsT) Errorf(format string, args ...any) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.errs = append(e.errs, fmt.Sprintf(format, args...))
}

func (e *errorsT) has(sub string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.ContainsFunc(e.errs, func(s string) bool { return strings.Contains(s, sub) })
}

// dyingListener fails every Accept with a permanent error, as a listener
// whose socket died does.
type dyingListener struct{ net.Listener }

func (dyingListener) Accept() (net.Conn, error) { return nil, errors.New("listener died") }

// DW-12.4: a harness whose server listener dies fails the test with the
// Serve error while the test still runs.
func TestP5_DW_12_4_ListenerDies(t *testing.T) {
	ft := &errorsT{TB: t}
	Start(ft, Options{listen: func(network, addr string) (net.Listener, error) {
		ln, err := net.Listen(network, addr)
		return dyingListener{ln}, err
	}})
	poll.Until(t, 10*time.Second, "the Serve error reported", func() bool { return ft.has("server: Serve: listener died") },
		func() string { return fmt.Sprint(ft.errs) })
}

// serveDone reports only an error that came while ctx was live: Serve
// returning nil, or failing after cancel, is the normal stop.
func TestP5_DW_12_4_ServeDone(t *testing.T) {
	boom := errors.New("boom")
	ctx, cancel := context.WithCancel(context.Background())
	ft := &errorsT{TB: t}
	serveDone(ft, ctx, nil)
	if len(ft.errs) != 0 {
		t.Fatalf("nil error reported: %q", ft.errs)
	}
	serveDone(ft, ctx, boom)
	if !slices.Equal(ft.errs, []string{"server: Serve: boom"}) {
		t.Fatalf("errors %q", ft.errs)
	}
	cancel()
	serveDone(ft, ctx, boom)
	if len(ft.errs) != 1 {
		t.Fatalf("error after cancel reported: %q", ft.errs)
	}
}

type closer struct{ err error }

func (c closer) Close() error { return c.err }

// A failed close (store, state store) fails the test, naming what was
// closed; a clean one does not.
func TestP5_DW_12_4_CloseChecked(t *testing.T) {
	ft := &errorsT{TB: t}
	closeChecked(ft, "server store", closer{})
	closeChecked(ft, "server store", closer{errors.New("disk gone")})
	if !slices.Equal(ft.errs, []string{"closing the server store: disk gone"}) {
		t.Fatalf("errors %q", ft.errs)
	}
}
