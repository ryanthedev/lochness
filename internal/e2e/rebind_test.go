package e2e

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	kclock "github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/batchconn"
	nodecore "github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/poll"
	"github.com/ryanthedev/lochness/internal/server/core"
)

// recoverLimit is how soon peer-started traffic must reach a node again
// after its rebind failed (plan 2 row 106 measured about 16 s, when the
// failure cost the node its socket and, on the next full render, its
// WireGuard sessions).
const recoverLimit = 2 * time.Second

// mustBeBound fails t unless port is held on the IPv4 wildcard (what a
// node binds): a listen there must be refused.
func mustBeBound(t *testing.T, port uint16) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", fmt.Sprintf(":%d", port))
	if err == nil {
		pc.Close()
		t.Fatalf("UDP port %d is not bound", port)
	}
	if !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("probing UDP port %d: %v", port, err)
	}
}

// pingWithin pings dst from n until a ping succeeds and fails t unless
// one does within limit; it returns how long that took.
func pingWithin(t *testing.T, n *Node, dst *Node, limit time.Duration) time.Duration {
	t.Helper()
	ip := selfIP(t, dst)
	var err error
	return poll.Until(t, limit, fmt.Sprintf("a ping to %v", ip), func() bool {
		err = ping(n, ip, 200*time.Millisecond)
		return err == nil
	}, func() string { return fmt.Sprint(err) })
}

// Plan 2 row 106: a rebind onto a port another socket holds fails with
// EADDRINUSE, yet the node stays bound to its old port (and reports it),
// keeps its WireGuard sessions, and a peer that sends first reaches it
// within recoverLimit; so does it after the next rebind, which succeeds.
func TestFailedRebindKeepsSocketAndSessions(t *testing.T) {
	c := Start(t, Options{Nodes: 2})
	a, b := c.Node(0), c.Node(1)
	waitPeers(t, c, 1, 5*time.Second)
	pingAmong(t, c.nodes)
	busy, err := net.ListenPacket("udp4", ":0")
	check(t, err)
	defer busy.Close()
	taken, old := uint16(busy.LocalAddr().(*net.UDPAddr).Port), b.ListenPort()
	if err := b.Rebind(taken); !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("rebind onto held port %d: %v, want EADDRINUSE", taken, err)
	}
	if got := b.ListenPort(); got != old {
		t.Fatalf("after the failed rebind ListenPort = %d, want the old port %d", got, old)
	}
	mustBeBound(t, old)
	t.Logf("failed rebind: a peer-started ping got through after %v", pingWithin(t, a, b, recoverLimit))
	// Row 106's sequence: the next rebind succeeds (a port taken in between
	// fails as above and is retried), and peers still reach the node.
	for {
		port := freeUDPPort(t, b)
		err := b.Rebind(port)
		if errors.Is(err, syscall.EADDRINUSE) {
			continue
		}
		check(t, err)
		if b.ListenPort() != port {
			t.Fatalf("bound to %d, want %d", b.ListenPort(), port)
		}
		break
	}
	waitEndpoint(t, a, b)
	t.Logf("next rebind: a peer-started ping got through after %v", pingWithin(t, a, b, recoverLimit))
}

// refusing is a node's UDP listen that refuses the ports in refused with
// EADDRINUSE, as if another socket held them.
type refusing struct {
	mu      sync.Mutex
	refused map[uint16]bool
	tries   map[uint16]int // listens per port, refused or not
}

// unrefuse lets ports be bound again.
func (r *refusing) unrefuse(ports ...uint16) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range ports {
		delete(r.refused, p)
	}
}

// tried is how many listens on port were made.
func (r *refusing) tried(port uint16) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.tries[port]
}

func (r *refusing) refuse(ports ...uint16) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range ports {
		r.refused[p] = true
	}
}

func (r *refusing) listen(network string, port uint16) (batchconn.Conn, error) {
	r.mu.Lock()
	no := r.refused[port]
	if r.tries == nil {
		r.tries = map[uint16]int{}
	}
	r.tries[port]++
	r.mu.Unlock()
	if no {
		return nil, fmt.Errorf("listen %s :%d: %w", network, port, syscall.EADDRINUSE)
	}
	return batchconn.Listen(context.Background(), nil, network, port, batchconn.Options{BatchSize: batchconn.DefaultBatchSize})
}

// A failed rebind whose old port is gone too binds any free port: the
// node reports the port it really holds, the server learns its new
// endpoints, and peers reach it.
func TestFailedRebindFallsBackToAnyPort(t *testing.T) {
	r := &refusing{refused: map[uint16]bool{}}
	c := Start(t, Options{Nodes: 2, Listen: func(i int) func(string, uint16) (batchconn.Conn, error) {
		if i != 1 {
			return nil
		}
		return r.listen
	}})
	a, b := c.Node(0), c.Node(1)
	waitPeers(t, c, 1, 5*time.Second)
	pingAmong(t, c.nodes)
	old, target := b.ListenPort(), freeUDPPort(t, b)
	r.refuse(old, target)
	if err := b.Rebind(target); !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("rebind onto refused port %d: %v, want EADDRINUSE", target, err)
	}
	got := b.ListenPort()
	if got == 0 || got == old || got == target {
		t.Fatalf("after the failed rebind ListenPort = %d, want a new port (old %d, refused %d)", got, old, target)
	}
	mustBeBound(t, got)
	start := time.Now()
	waitEndpoint(t, a, b)
	pingWithin(t, a, b, 5*time.Second)
	t.Logf("fell back to port %d: a peer-started ping got through after %v", got, time.Since(start))
}

// homesReported waits until the server holds a home DERP region for
// every node of c: each node's own home report is done, so a control
// stall that starts after it catches the call the test makes, not a
// setup report (which would hang the node's stream itself).
func homesReported(t *testing.T, c *Cluster) {
	t.Helper()
	var ns []core.Node
	poll.Until(t, 5*time.Second, "every node's home DERP region reported", func() bool {
		var err error
		ns, err = c.Server().ListNodes(t.Context())
		check(t, err)
		return len(ns) == len(c.nodes) && !slices.ContainsFunc(ns, func(n core.Node) bool { return n.HomeDERP == 0 })
	}, func() string { return fmt.Sprintf("%+v", ns) })
}

// Plan 5 row 119: while SetListenPort's report hangs (the server accepted
// the connection and never answers), B keeps applying netmaps (one with
// no home-region news never waits behind the hung report); Down, Close
// and a new Up still return promptly, the hung call returns an error,
// and the node comes up again.
func TestStalledListenPortReportDoesNotBlockStop(t *testing.T) {
	for _, tc := range []struct {
		name string
		stop func(b *Node) error
	}{
		{"Down", func(b *Node) error { return b.Backend().Down(context.Background()) }},
		{"Close", func(b *Node) error { b.Backend().Close(); return nil }},
		{"Up", func(b *Node) error { return b.Backend().Up(context.Background(), nodecore.Prefs{}) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := Start(t, Options{Nodes: 2})
			b := c.Node(1)
			waitPeers(t, c, 1, 5*time.Second)
			homesReported(t, c)
			port := freeUDPPort(t, b)
			b.StallControl(true)
			rebound := make(chan error, 1)
			go func() { rebound <- b.Rebind(port) }()
			poll.Until(t, 5*time.Second, "SetListenPort's report hanging", func() bool { return b.Stalled() > 0 }, nil)
			b.StallControl(false)
			// A join pushes netmaps to B while the report hangs.
			c.AddNode()
			poll.Until(t, 5*time.Second, "B's netmap listing the new node", func() bool { return len(b.Backend().Status().Peers) == 2 }, nil)
			start := time.Now()
			stopped := make(chan error, 1)
			go func() { stopped <- tc.stop(b) }()
			select {
			case err := <-stopped:
				check(t, err)
			case <-time.After(10 * time.Second):
				t.Fatalf("%s still blocked after 10 s behind the hung report", tc.name)
			}
			took := time.Since(start)
			if err := <-rebound; !errors.Is(err, context.Canceled) {
				t.Fatalf("the hung SetListenPort returned %v, want it cancelled", err)
			}
			if took > 2*time.Second {
				t.Fatalf("%s took %v, want it prompt", tc.name, took)
			}
			t.Logf("%s returned after %v", tc.name, took)
			if tc.name != "Up" {
				check(t, b.Backend().Up(context.Background(), nodecore.Prefs{}))
			}
			waitPeers(t, c, 2, 5*time.Second)
			waitEndpoint(t, c.Node(0), b) // the rebind's port, reported by the new stream
			waitEndpoint(t, c.Node(2), b)
			start = time.Now()
			pingAll(t, c)
			t.Logf("all pairs pinged %v after", time.Since(start))
		})
	}
}

// While SetListenPort's report hangs, the node keeps applying every
// netmap: a netmap whose home region the server already holds needs no
// report, so it never waits behind the hung one (before, the first netmap
// during the hang blocked B's stream, so the second join never showed).
// Two joins push several netmaps to B during the hang; B lists both.
func TestStalledListenPortReportKeepsApplyingNetmaps(t *testing.T) {
	c := Start(t, Options{Nodes: 2})
	b := c.Node(1)
	waitPeers(t, c, 1, 5*time.Second)
	homesReported(t, c)
	port := freeUDPPort(t, b)
	b.StallControl(true)
	rebound := make(chan error, 1)
	go func() { rebound <- b.Rebind(port) }()
	poll.Until(t, 5*time.Second, "SetListenPort's report hanging", func() bool { return b.Stalled() > 0 }, nil)
	b.StallControl(false)
	c.AddNode()
	poll.Until(t, 5*time.Second, "B's netmap listing the first new node", func() bool { return len(b.Backend().Status().Peers) == 2 }, nil)
	c.AddNode()
	poll.Until(t, 5*time.Second, "B's netmap listing the second new node", func() bool { return len(b.Backend().Status().Peers) == 3 }, nil)
	b.Backend().Close()
	if err := <-rebound; !errors.Is(err, context.Canceled) {
		t.Fatalf("the hung SetListenPort returned %v, want it cancelled", err)
	}
}

// DW-8.5 (task 43): a node on explicit port P is moved to Q while Q and P
// are both refused (held elsewhere): the change fails and the node falls
// back to a free port R, as before. Its configured port stays P: while P
// is refused the device's retries only probe it (no rebind), and once P
// is free the next retry (the device's fake clock) binds it, ListenPort
// reports P, the peer learns endpoints on P from the node's next map
// request (the peer saw R before), and peer-started traffic gets through.
// Q is never tried again, not even when a later netmap is applied.
// Then a new port change that binds ends a pending retry: P freed later
// is not taken back.
func TestP3_DW_8_5_ListenPortReturnsToConfiguredPort(t *testing.T) {
	r := &refusing{refused: map[uint16]bool{}}
	clk := kclock.NewFake(time.Now())
	c := Start(t, Options{Nodes: 2,
		Listen: func(i int) func(string, uint16) (batchconn.Conn, error) {
			if i != 1 {
				return nil
			}
			return r.listen
		},
		DeviceClock: func(i int) kclock.Clock {
			if i != 1 {
				return nil
			}
			return clk
		}})
	a, b := c.Node(0), c.Node(1)
	waitPeers(t, c, 1, 5*time.Second)
	pingAmong(t, c.nodes)
	p := rebindFree(t, b)
	waitEndpoint(t, a, b)
	q := freeUDPPort(t, b)
	r.refuse(p, q)
	if err := b.Rebind(q); !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("rebind onto refused port %d: %v, want EADDRINUSE", q, err)
	}
	fallback := b.ListenPort()
	if fallback == 0 || fallback == p || fallback == q {
		t.Fatalf("after the failed change ListenPort = %d (configured %d, refused %d)", fallback, p, q)
	}
	waitEndpoint(t, a, b) // the peer holds b's endpoints on R now, not P
	triedQ, triedP, triedR := r.tried(q), r.tried(p), r.tried(fallback)
	clk.Advance(3 * time.Second) // the retries at 1 s and 3 s: P still refused
	if got := b.ListenPort(); got != fallback {
		t.Fatalf("ListenPort = %d while %d is refused, want the fallback %d", got, p, fallback)
	}
	// Two probes of P, and no rebind (which would listen on R again).
	if n, m := r.tried(p)-triedP, r.tried(fallback)-triedR; n != 2 || m != 0 {
		t.Fatalf("two retries: %d listens on P, %d on the fallback port, want 2 and 0", n, m)
	}
	r.unrefuse(p)
	clk.Advance(4 * time.Second) // the retry at 7 s
	if got := b.ListenPort(); got != p {
		t.Fatalf("ListenPort = %d after P was freed and retried, want %d", got, p)
	}
	mustBeBound(t, p)
	waitEndpoint(t, a, b)
	t.Logf("back on port %d: a peer-started ping got through after %v", p, pingWithin(t, a, b, 5*time.Second))
	// A netmap reaching b (a moves) makes b's core apply its desired
	// state again: its port is still P, so Q is not tried then either.
	rebindFree(t, a)
	waitEndpoint(t, b, a)
	if b.ListenPort() != p {
		t.Fatalf("ListenPort = %d after a netmap, want %d", b.ListenPort(), p)
	}
	if r.tried(q) != triedQ {
		t.Fatalf("Q (%d) tried %d more times after its change failed", q, r.tried(q)-triedQ)
	}

	// A new port change that binds wins over a pending retry.
	q2 := freeUDPPort(t, b)
	r.refuse(p, q2)
	if err := b.Rebind(q2); !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("rebind onto refused port %d: %v", q2, err)
	}
	p2 := rebindFree(t, b)
	r.unrefuse(p)
	triedP = r.tried(p)
	clk.Advance(time.Hour)
	if got := b.ListenPort(); got != p2 || r.tried(p) != triedP {
		t.Fatalf("ListenPort = %d (want %d), %d listens on the old port %d after the new change", got, p2, r.tried(p)-triedP, p)
	}
}

// rebindFree moves n to a free UDP port and returns it; a port taken
// before the node binds it (a parallel test) is skipped.
func rebindFree(t *testing.T, n *Node) uint16 {
	t.Helper()
	for {
		port := freeUDPPort(t, n)
		err := n.Rebind(port)
		if errors.Is(err, syscall.EADDRINUSE) {
			continue
		}
		check(t, err)
		return port
	}
}
