package derprelay

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/types/key"

	kclock "github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/platform/poll"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
)

// pipes replaces newPipe for one test: each call runs next(n) with the
// call number (from 1), which may return an error, a closed pipe, or
// nothing (a working pipe). Client ends are recorded.
type pipes struct {
	mu      sync.Mutex
	n       int
	clients []*faultConn
	next    func(n int) (closed bool, err error)
}

// faultConn fails writes once failWrites is set.
type faultConn struct {
	net.Conn
	failWrites atomic.Bool
}

func (c *faultConn) Write(p []byte) (int, error) {
	if c.failWrites.Load() {
		return 0, errors.New("write fault")
	}
	return c.Conn.Write(p)
}

func usePipes(t *testing.T, next func(n int) (closed bool, err error)) *pipes {
	p := &pipes{next: next}
	saved := newPipe
	newPipe = func() (net.Conn, net.Conn, error) {
		p.mu.Lock()
		p.n++
		n := p.n
		p.mu.Unlock()
		closed, err := p.next(n)
		if err != nil {
			return nil, nil, err
		}
		c, s := net.Pipe()
		if closed {
			c.Close()
		}
		fc := &faultConn{Conn: c}
		p.mu.Lock()
		p.clients = append(p.clients, fc)
		p.mu.Unlock()
		return fc, s, nil
	}
	t.Cleanup(func() { newPipe = saved })
	return p
}

func (p *pipes) last() *faultConn {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.clients[len(p.clients)-1]
}

func (p *pipes) calls() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.n
}

// meshTestClock replaces meshClock for one test: a Fake clock that
// reports each timer the relay arms, so the test advances time only once
// the mesh client waits on it (an Advance before the arm would be lost).
// Every arm must be taken with expect, or the mesh client blocks.
type meshTestClock struct {
	*kclock.Fake
	armed chan time.Duration
}

func useMeshClock(t *testing.T) *meshTestClock {
	c := &meshTestClock{Fake: kclock.NewFake(time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC)), armed: make(chan time.Duration, 64)}
	saved := meshClock
	meshClock = c
	t.Cleanup(func() { meshClock = saved })
	return c
}

func (c *meshTestClock) NewTimer(d time.Duration) kclock.Timer {
	tm := c.Fake.NewTimer(d) // armed before it is reported
	c.armed <- d
	return tm
}

// expect waits for the next timer armed, which must be of duration d:
// meshStable when a connection is up, meshRetry when one has ended.
func (c *meshTestClock) expect(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case got := <-c.armed:
		if got != d {
			t.Fatalf("armed a %v timer, want %v", got, d)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("no %v timer armed within 5s", d)
	}
}

// retry waits until the mesh client waits to reconnect, then lets it.
func (c *meshTestClock) retry(t *testing.T) {
	t.Helper()
	c.expect(t, meshRetry)
	c.Advance(meshRetry)
}

// waitUntil waits up to 5 s for cond.
func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	poll.Until(t, 5*time.Second, what, cond, nil)
}

func TestMeshFirstConnectFails(t *testing.T) {
	k := key.NewNode()
	for name, next := range map[string]func(int) (bool, error){
		"pipe error":      func(int) (bool, error) { return false, errors.New("no pipe") },
		"handshake fails": func(int) (bool, error) { return true, nil },
	} {
		usePipes(t, next)
		if _, err := New(Options{Key: k, Admit: allowAll}); err == nil {
			t.Fatalf("%s: New succeeded", name)
		}
	}
	newPipe = func() (net.Conn, net.Conn, error) { c, s := net.Pipe(); return c, s, nil }
	// The failed relays freed the key.
	r, err := New(Options{Key: k, Admit: allowAll})
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
}

// The mesh client reconnects after its pipe dies (and after failed
// attempts), and an eviction made while it is down is sent once it is
// back.
func TestMeshReconnect(t *testing.T) {
	p := usePipes(t, func(n int) (bool, error) {
		switch n {
		case 2:
			return false, errors.New("no pipe")
		case 3:
			return true, nil
		}
		return false, nil
	})
	e := newEnv(t)
	k := key.NewNode()
	c := e.mustDial(t, k)
	p.last().Close() // the mesh pipe dies
	e.relay.Evict(tskey.FromNode(k.Public()))
	if _, err := c.WaitClosed(5 * time.Second); err != nil {
		t.Fatalf("eviction not delivered after the mesh reconnect: %v", err)
	}
	if p.calls() < 4 {
		t.Fatalf("%d pipes made, want 4 (1 + error + failed handshake + working)", p.calls())
	}
}

// A ClosePeer that fails keeps the key pending; the next mesh connection
// sends it.
func TestMeshClosePeerFailureRetried(t *testing.T) {
	p := usePipes(t, func(int) (bool, error) { return false, nil })
	e := newEnv(t)
	k1, k2 := key.NewNode(), key.NewNode()
	c1, c2 := e.mustDial(t, k1), e.mustDial(t, k2)
	p.last().failWrites.Store(true)
	e.relay.mu.Lock() // both keys go out in one batch
	e.relay.pending[k1.Public()] = struct{}{}
	e.relay.pending[k2.Public()] = struct{}{}
	e.relay.mu.Unlock()
	e.relay.Evict(tskey.FromNode(k1.Public()))
	for _, c := range []interface {
		WaitClosed(time.Duration) (time.Duration, error)
	}{c1, c2} {
		if _, err := c.WaitClosed(5 * time.Second); err != nil {
			t.Fatalf("eviction lost after a failed ClosePeer: %v", err)
		}
	}
	if p.calls() < 2 {
		t.Fatal("the mesh client did not reconnect")
	}
}

// Close while the mesh client is between connections: it does not
// reconnect into the closed server.
func TestCloseDuringMeshReconnect(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	p := usePipes(t, func(n int) (bool, error) {
		if n == 2 {
			close(entered)
			<-release
		}
		return false, nil
	})
	e := newEnv(t)
	p.last().Close()
	<-entered
	closed := make(chan struct{})
	go func() { e.relay.Close(); close(closed) }()
	waitUntil(t, "Close to mark the relay closed", e.relay.isClosed)
	close(release)
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return")
	}
	if p.calls() != 2 {
		t.Fatalf("%d pipes made; the closed relay reconnected", p.calls())
	}
}

func allowAll(context.Context, keys.NodePublic) bool { return true }
