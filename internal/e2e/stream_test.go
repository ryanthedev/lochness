package e2e

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/platform/poll"
)

// lists reports whether every node in ns is running and lists exactly
// the others of ns (by node key) as peers.
func lists(ns []*Node) bool {
	for _, n := range ns {
		st := n.Backend().Status()
		if st.BackendState != localapi.StateRunning || len(st.Peers) != len(ns)-1 {
			return false
		}
		for _, o := range ns {
			if o != n && !slices.ContainsFunc(st.Peers, func(p localapi.PeerStatus) bool { return p.NodeKey == o.NodeKey() }) {
				return false
			}
		}
	}
	return true
}

func pingAmong(t *testing.T, ns []*Node) {
	t.Helper()
	for _, a := range ns {
		for _, b := range ns {
			if a != b {
				mustPing(t, a, b.Backend().Status().Self.Addresses[0].Addr())
			}
		}
	}
}

// DW-1.1: node D joins a running 3-node mesh and all pairs ping within
// 5 s, nobody restarted; `lochness-server nodes delete D` (another
// process: a second store handle) removes it from every peer within 5 s
// and closes D's stream, so D's reconnect is refused.
func TestDW_1_1_JoinAndCLIDelete(t *testing.T) {
	c := Start(t, Options{Nodes: 3})
	first := []*Node{c.Node(0), c.Node(1), c.Node(2)}
	poll.Until(t, 5*time.Second, "the first three mesh", func() bool { return lists(first) }, nil)
	start := time.Now()
	d := c.AddNode()
	all := append(slices.Clone(first), d)
	poll.Until(t, 5*time.Second, "D's join reaching every node", func() bool { return lists(all) }, nil)
	pingAmong(t, all)
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("all pairs pinged %v after D joined, want within 5 s", took)
	} else {
		t.Logf("D joined: all pairs ping after %v", took)
	}
	id := d.Backend().Status().Self.ID
	start = time.Now()
	c.DeleteNodeCLI(id)
	took := poll.Until(t, 5*time.Second, "the CLI delete reaching every peer", func() bool { return lists(first) }, nil)
	poll.Until(t, 5*time.Second-took, "D's stream closing", func() bool { return !slices.Contains(c.Server().Streams(), id) }, nil)
	t.Logf("CLI delete: peers dropped D and its stream closed after %v", time.Since(start))
	poll.Until(t, 5*time.Second, "D asking for an auth key", func() bool {
		return d.Backend().Status().BackendState == localapi.StateNeedsAuthKey
	}, nil)
}

// DW-1.1: a node deleted by the CLI while it has no open stream is still
// dropped from every peer's netmap (the generation poll diffs the whole
// registered node set).
func TestDW_1_1_CLIDeleteWithoutStream(t *testing.T) {
	c := Start(t, Options{Nodes: 3})
	poll.Until(t, 5*time.Second, "the mesh", func() bool { return lists(c.nodes) }, nil)
	gone := c.Node(2)
	id := gone.Backend().Status().Self.ID
	gone.close() // the daemon exits: its stream ends
	poll.Until(t, 5*time.Second, "the stream to end", func() bool { return !slices.Contains(c.Server().Streams(), id) }, nil)
	c.DeleteNodeCLI(id)
	rest := []*Node{c.Node(0), c.Node(1)}
	took := poll.Until(t, 5*time.Second, "the peers dropping the stream-less node", func() bool { return lists(rest) }, nil)
	t.Logf("dropped after %v", took)
}

// freeUDPPort returns a UDP port other than n's that was free on the
// IPv4 wildcard (what the node binds) a moment ago.
func freeUDPPort(t *testing.T, n *Node) uint16 {
	t.Helper()
	for {
		pc, err := net.ListenPacket("udp4", ":0")
		if err != nil {
			t.Fatal(err)
		}
		port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
		pc.Close()
		if port != n.ListenPort() {
			return port
		}
	}
}

// rebindFresh runs DW-1.2's check and returns how many attempts it took.
// Each attempt, a subtest, starts a 3-node mesh and rebinds Node(1) (B)
// to pick(t, B) (t is the attempt's), then checks the others reach B on
// that port within 5 s. A picked port can be taken before B binds it (a
// parallel test package binding :0). So on EADDRINUSE the attempt is
// skipped, its cluster stopped, and a fresh cluster tried, up to 5
// attempts; any other error fails the test. Since plan 2 row 106's fix a
// failed rebind keeps B's socket and sessions (see
// TestFailedRebindKeepsSocketAndSessions), so the same cluster would do;
// a fresh one keeps each attempt's check independent of the last.
func rebindFresh(t *testing.T, pick func(t *testing.T, b *Node) uint16) int {
	t.Helper()
	for i := 1; i <= 5; i++ {
		retry := false
		t.Run(fmt.Sprintf("attempt%d", i), func(t *testing.T) {
			c := Start(t, Options{Nodes: 3})
			poll.Until(t, 5*time.Second, "the mesh", func() bool { return lists(c.nodes) }, nil)
			pingAmong(t, c.nodes)
			b := c.Node(1)
			port := pick(t, b)
			start := time.Now()
			if err := b.Rebind(port); errors.Is(err, syscall.EADDRINUSE) {
				retry = true
				t.Skipf("port %d taken before the rebind; retrying on a fresh cluster: %v", port, err)
			} else if err != nil {
				t.Fatal(err)
			}
			if b.ListenPort() != port {
				t.Fatalf("bound to %d, want %d", b.ListenPort(), port)
			}
			for _, o := range []*Node{c.Node(0), c.Node(2)} {
				waitEndpoint(t, o, b)
				mustPing(t, o, b.Backend().Status().Self.Addresses[0].Addr())
			}
			if took := time.Since(start); took > 5*time.Second {
				t.Fatalf("B reachable again %v after the rebind, want within 5 s", took)
			} else {
				t.Logf("B reachable on port %d after %v", port, took)
			}
		})
		if !retry {
			return i
		}
	}
	t.Fatal("the picked port was taken before the rebind in all 5 attempts")
	return 0
}

// DW-1.2: after Node(B).Rebind(newPort) the other nodes reach B again
// within 5 s (the new endpoint is pushed on their streams).
func TestDW_1_2_Rebind(t *testing.T) {
	rebindFresh(t, freeUDPPort)
}

// A rebind onto a port another socket holds, on the IPv4 or the IPv6
// wildcard, fails with EADDRINUSE through connmgr, wireguard-go's
// IPCError, wgdevice, the reconciler and the backend; rebindFresh then
// passes on a fresh cluster's second attempt.
func TestRebindRetriesBusyPort(t *testing.T) {
	for _, tc := range []struct{ network, addr string }{{"udp4", ":0"}, {"udp6", "[::]:0"}} {
		t.Run(tc.network, func(t *testing.T) {
			busy, err := net.ListenPacket(tc.network, tc.addr)
			if err != nil {
				t.Skipf("no %s socket: %v", tc.network, err)
			}
			defer busy.Close()
			taken := uint16(busy.LocalAddr().(*net.UDPAddr).Port)
			picked := 0
			attempts := rebindFresh(t, func(t *testing.T, b *Node) uint16 {
				if picked++; picked == 1 {
					return taken
				}
				return freeUDPPort(t, b)
			})
			if attempts != 2 || picked != 2 {
				t.Fatalf("%d attempts, %d picks; want the held port %d refused once, then one fresh cluster", attempts, picked, taken)
			}
		})
	}
}

// DW-1.11 and DW-1.6: pings between existing peers keep succeeding
// through a server restart (a reconnect with an unchanged netmap removes
// no peer); every node resyncs with the new server process (its stream
// delivers again), and a node that joins afterwards reaches them all.
func TestServerRestartKeepsMesh(t *testing.T) {
	c := Start(t, Options{Nodes: 3})
	poll.Until(t, 5*time.Second, "the mesh", func() bool { return lists(c.nodes) }, nil)
	pingAmong(t, c.nodes)
	dst := c.Node(1).Backend().Status().Self.Addresses[0].Addr()
	var failed, sent atomic.Int32
	stop := make(chan struct{})
	pinged := make(chan struct{})
	go func() {
		defer close(pinged)
		for {
			select {
			case <-stop:
				return
			default:
			}
			sent.Add(1)
			if ping(c.Node(0), dst, 2*time.Second) != nil {
				failed.Add(1)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	c.RestartServer()
	poll.Until(t, 15*time.Second, "every node resyncing", func() bool {
		for _, n := range c.nodes {
			if n.Backend().Status().LastError != "" {
				return false
			}
		}
		return len(c.Server().Streams()) == 3
	}, nil)
	close(stop)
	<-pinged
	if failed.Load() != 0 {
		t.Fatalf("%d of %d pings failed through the restart", failed.Load(), sent.Load())
	}
	start := time.Now()
	c.AddNode()
	poll.Until(t, 5*time.Second, "a join after the restart", func() bool { return lists(c.nodes) }, nil)
	t.Logf("%d pings through the restart, join after it seen in %v", sent.Load(), time.Since(start))
}
