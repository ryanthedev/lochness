package derprelay

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
	"github.com/ryanthedev/lochness/internal/server/adapters/derprelay/derptest"
)

// dialAsync dials as k in the background; the result arrives once the
// admission verdict is in.
func (e *env) dialAsync(t *testing.T, k key.NodePrivate) <-chan dialResult {
	t.Helper()
	res := make(chan dialResult, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		c, err := derptest.Dial(ctx, e.url, k)
		if err == nil {
			err = c.Admitted()
		}
		res <- dialResult{c, err}
	}()
	return res
}

type dialResult struct {
	c   *derptest.Client
	err error
}

// The window between derpserver's admission and its registration: a
// node is deleted (and evicted) after admission read its row but before
// the connection is registered, so the eviction finds nothing to close.
// The post-registration recheck still closes it within 1 s.
func TestDW_3_2_EvictDuringAdmission(t *testing.T) {
	e := newEnv(t)
	k := key.NewNode()
	kp := tskey.FromNode(k.Public())
	e.allow(k, true)
	read, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	e.setHold(func(context.Context, keys.NodePublic) { once.Do(func() { close(read); <-release }) })
	res := e.dialAsync(t, k)
	<-read            // admission read the row: still registered
	e.allow(k, false) // the delete commits...
	e.relay.Evict(kp) // ...and evicts, before the connection is registered
	waitUntil(t, "the eviction to find no connection", func() bool { return e.logged("failed to find peer") })
	close(release) // admission answers with what it read: allowed
	start := time.Now()
	r := <-res
	if r.c != nil {
		t.Cleanup(func() { r.c.Close() })
	}
	if r.err == nil {
		if _, err := r.c.WaitClosed(time.Second); err != nil {
			t.Fatalf("deleted node's relay connection still open 1 s after its admission: %v", err)
		}
	}
	t.Logf("closed %v after the stale admission answered", time.Since(start))
	if n := e.askedFor(kp); n != 2 {
		t.Fatalf("Admit asked %d times for the key, want 2 (handshake + recheck)", n)
	}
	if _, err := e.dial(t, k); err == nil {
		t.Fatal("deleted key reconnected")
	}
}

// Every registered connection is admitted a second time, a key's second
// connection included; a key still allowed keeps its connections, and
// the mesh client's own key is never asked about (it would evict
// itself).
func TestRecheckKeepsAllowedAndSkipsMeshKey(t *testing.T) {
	e := newEnv(t)
	k := key.NewNode()
	c := e.mustDial(t, k)
	kp := tskey.FromNode(k.Public())
	waitUntil(t, "the recheck", func() bool { return e.askedFor(kp) == 2 })
	if _, err := c.WaitClosed(200 * time.Millisecond); !errors.Is(err, derptest.ErrStillOpen) {
		t.Fatal("a still-allowed key was closed by its recheck")
	}
	// A second connection of the same key is announced and rechecked too.
	c2 := e.mustDial(t, k)
	waitUntil(t, "the second connection's recheck", func() bool { return e.askedFor(kp) == 4 })
	if _, err := c2.WaitClosed(200 * time.Millisecond); !errors.Is(err, derptest.ErrStillOpen) {
		t.Fatal("a still-allowed second connection was closed by its recheck")
	}
	if n := e.askedFor(tskey.FromNode(e.relay.meshPriv.Public())); n != 0 {
		t.Fatalf("Admit asked %d times about the mesh client's own key", n)
	}
}

// A mesh reconnect replays every registered key; one refused by then
// (its eviction lost or never sent) is closed.
func TestMeshReconnectRechecksRegisteredKeys(t *testing.T) {
	p := usePipes(t, func(int) (bool, error) { return false, nil })
	e := newEnv(t)
	k, other := key.NewNode(), key.NewNode()
	c, keep := e.mustDial(t, k), e.mustDial(t, other)
	kp := tskey.FromNode(k.Public())
	waitUntil(t, "the first recheck", func() bool { return e.askedFor(kp) == 2 })
	e.allow(k, false) // refused now, and no Evict
	p.last().Close()  // the mesh pipe dies; the next one replays both keys
	if _, err := c.WaitClosed(5 * time.Second); err != nil {
		t.Fatalf("refused key not closed after the mesh reconnect: %v", err)
	}
	if _, err := keep.WaitClosed(200 * time.Millisecond); !errors.Is(err, derptest.ErrStillOpen) {
		t.Fatal("an allowed key was closed by the replay")
	}
}

// A recheck Admit that answers only once its context ends (here: Close)
// is a refusal, and Close does not wait on a late answer forever.
func TestCloseCancelsRecheck(t *testing.T) {
	e := newEnv(t)
	k := key.NewNode()
	kp := tskey.FromNode(k.Public())
	inRecheck := make(chan struct{})
	e.setHold(func(ctx context.Context, got keys.NodePublic) {
		if got == kp && e.askedFor(kp) == 2 {
			close(inRecheck)
			<-ctx.Done()
		}
	})
	e.mustDial(t, k)
	<-inRecheck
	if ok, err := e.relay.admitAgain(key.NewNode().Public()); ok || err != nil {
		t.Fatalf("unknown key: admitAgain = %v, %v, want false, nil", ok, err)
	}
	closed := make(chan struct{})
	go func() { e.relay.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close waited on a blocked recheck")
	}
	if ok, err := e.relay.admitAgain(k.Public()); ok || !errors.Is(err, context.Canceled) {
		t.Fatalf("recheck after Close: admitAgain = %v, %v, want false, context.Canceled", ok, err)
	}
}

// writeLimitConn fails every Write after the first n.
type writeLimitConn struct {
	net.Conn
	mu sync.Mutex
	n  int
}

func (c *writeLimitConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n == 0 {
		return 0, errors.New("write fault")
	}
	c.n--
	return c.Conn.Write(p)
}

// The registration watch is part of the mesh connect: if it cannot be
// sent, the connect fails (here the first one, so New fails).
func TestMeshWatchFails(t *testing.T) {
	saved := newPipe
	newPipe = func() (net.Conn, net.Conn, error) {
		c, s := net.Pipe()
		return &writeLimitConn{Conn: c, n: 1}, s, nil // the client key goes out, the watch does not
	}
	defer func() { newPipe = saved }()
	if _, err := New(Options{Key: key.NewNode(), Admit: allowAll}); err == nil {
		t.Fatal("New succeeded without the registration watch")
	}
}

// MaxConns caps open client connections: the next upgrade gets 503 until
// one closes.
func TestMaxConns(t *testing.T) {
	e := newEnvOpts(t, Options{Key: key.NewNode(), MaxConns: 1})
	a, b := key.NewNode(), key.NewNode()
	e.allow(b, true)
	ca := e.mustDial(t, a)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := derptest.Dial(ctx, e.url, b); err == nil || !contains(err, "503") {
		t.Fatalf("upgrade beyond MaxConns: %v, want 503", err)
	}
	ca.Close()
	waitUntil(t, "the slot to free", func() bool { return !e.relay.full() })
	if _, err := e.dial(t, b); err != nil {
		t.Fatalf("upgrade after a slot freed: %v", err)
	}
}

// Hijack's own check catches upgrades that passed Handler's together.
func TestHijackWhenFull(t *testing.T) {
	e := newEnvOpts(t, Options{Key: key.NewNode(), MaxConns: 1})
	a, b := net.Pipe()
	defer b.Close()
	if _, _, err := (&trackingWriter{fakeHijacker{conn: a}, e.relay}).Hijack(); err != nil {
		t.Fatal(err)
	}
	a2, b2 := net.Pipe()
	defer b2.Close()
	if _, _, err := (&trackingWriter{fakeHijacker{conn: a2}, e.relay}).Hijack(); !errors.Is(err, errFull) {
		t.Fatalf("hijack beyond MaxConns: %v", err)
	}
	if _, err := b2.Write([]byte{1}); err == nil {
		t.Fatal("connection refused by the cap left open")
	}
	rec := httptest.NewRecorder()
	e.relay.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/derp", nil))
	if rec.Code != http.StatusUpgradeRequired {
		t.Fatalf("a plain GET answered %d", rec.Code)
	}
	req := httptest.NewRequest("GET", "/derp", nil)
	req.Header.Set("Upgrade", "DERP")
	rec = httptest.NewRecorder()
	e.relay.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("full relay answered %d", rec.Code)
	}
}

func contains(err error, s string) bool { return err != nil && strings.Contains(err.Error(), s) }
