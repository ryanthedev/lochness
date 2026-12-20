package e2e

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/platform/poll"
)

// serveTCP listens on n's overlay address on port and answers every
// connection with "hi from <port>"; it stops when the test ends.
func serveTCP(t *testing.T, n *Node, port uint16) {
	t.Helper()
	l, err := n.Net().ListenTCPAddrPort(netip.AddrPortFrom(ownV4(t, n), port))
	check(t, err)
	var wg sync.WaitGroup
	t.Cleanup(func() {
		l.Close() // drop: ends Accept below; nothing to report
		wg.Wait()
	})
	wg.Go(func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			fmt.Fprintf(c, "hi from %d", port) // drop: a reply the client misses fails the client's read
			c.Close()                          // drop: a served connection's close has nothing to report
		}
	})
}

func ownV4(t *testing.T, n *Node) netip.Addr {
	t.Helper()
	for _, a := range n.Backend().Status().Self.Addresses {
		if a.Addr().Is4() {
			return a.Addr()
		}
	}
	t.Fatal("no IPv4 overlay address")
	return netip.Addr{}
}

// dialTCP connects from n to dst:port within timeout and reads the
// greeting; a nil error means the connection and its replies got through.
func dialTCP(n *Node, dst netip.Addr, port uint16, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c, err := n.Net().DialContextTCPAddrPort(ctx, netip.AddrPortFrom(dst, port))
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(timeout)) // drop: a deadline on a fresh netstack conn cannot fail
	b, err := io.ReadAll(c)
	if err != nil {
		return err
	}
	if want := fmt.Sprintf("hi from %d", port); string(b) != want {
		return fmt.Errorf("read %q, want %q", b, want)
	}
	return nil
}

// mustDial retries dialTCP for up to limit (handshakes, a policy on its
// way).
func mustDial(t *testing.T, from *Node, dst netip.Addr, port uint16, limit time.Duration) {
	t.Helper()
	var err error
	poll.Until(t, limit, fmt.Sprintf("TCP to %v:%d", dst, port), func() bool { err = dialTCP(from, dst, port, time.Second); return err == nil },
		func() string { return fmt.Sprint(err) })
}

// dropped reports a dial that timed out (its packets dropped), not one
// refused or reset.
func dropped(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) || isTimeout(err)
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// mustDrop waits up to limit for a dial from n to dst:port to time out.
func mustDrop(t *testing.T, from *Node, dst netip.Addr, port uint16, limit time.Duration) {
	t.Helper()
	var err error
	poll.Until(t, limit, fmt.Sprintf("TCP to %v:%d dropped", dst, port), func() bool {
		err = dialTCP(from, dst, port, 1500*time.Millisecond)
		return dropped(err)
	}, func() string { return fmt.Sprint("last dial: ", err) })
}

// DW-4.1 (e2e, as lab/run.sh acl): with a policy allowing A->B:22 only,
// A reaches B:22 (and the replies flow), A cannot reach B:80, B cannot
// initiate to A (B's SYN to A:22 is dropped), and B drops A's pings; the
// drops show in B's and A's filter counters.
func TestP3_DW_4_1_OneWayPortRule(t *testing.T) {
	c := Start(t, Options{Nodes: 2})
	a, b := c.Node(0), c.Node(1)
	waitPeerSet(t, a, 10*time.Second, "A sees B", b.NodeKey())
	waitPeerSet(t, b, 10*time.Second, "B sees A", a.NodeKey())
	for _, p := range []uint16{22, 80} {
		serveTCP(t, b, p)
	}
	serveTCP(t, a, 22)
	aIP, bIP := ownV4(t, a), ownV4(t, b)
	// Every listener is reachable before the policy (no policy = allow all).
	mustDial(t, a, bIP, 22, 15*time.Second)
	mustDial(t, a, bIP, 80, 5*time.Second)
	mustDial(t, b, aIP, 22, 15*time.Second)

	_, err := c.Server().SetPolicy(t.Context(), fmt.Appendf(nil, `{"rules": [{"src": [%q], "dst": [%q], "ports": ["22"], "proto": ["tcp"]}]}`, nodeSel(a), nodeSel(b)))
	check(t, err)
	bDrops := b.FilterStats().Dropped
	mustDrop(t, a, bIP, 80, 5*time.Second)
	mustDial(t, a, bIP, 22, 5*time.Second)
	mustDrop(t, b, aIP, 22, 5*time.Second)
	if err := ping(a, bIP, time.Second); err == nil {
		t.Fatal("A's ping reached B under a TCP-22-only rule")
	}
	if b.FilterStats().Dropped <= bDrops || a.FilterStats().Dropped == 0 {
		t.Fatalf("drop counters: A %+v, B %+v (B had %d)", a.FilterStats(), b.FilterStats(), bDrops)
	}
}

// DW-4.3: a policy change reaches the node's filter within 5 s, without
// restarts: B:80 opens to A, then closes again.
func TestP3_DW_4_3_PolicyChangeReachesFilter(t *testing.T) {
	c := Start(t, Options{Nodes: 2})
	a, b := c.Node(0), c.Node(1)
	waitPeerSet(t, a, 10*time.Second, "A sees B", b.NodeKey())
	serveTCP(t, b, 80)
	bIP := ownV4(t, b)
	mustDial(t, a, bIP, 80, 15*time.Second)
	rule := func(port string) []byte {
		return fmt.Appendf(nil, `{"rules": [{"src": [%q], "dst": [%q], "ports": [%q]}]}`, nodeSel(a), nodeSel(b), port)
	}
	steps := []struct {
		port string
		open bool
	}{{"22", false}, {"80", true}, {"22", false}}
	for _, s := range steps {
		start := time.Now()
		_, err := c.Server().SetPolicy(t.Context(), rule(s.port))
		check(t, err)
		if s.open {
			mustDial(t, a, bIP, 80, 5*time.Second)
		} else {
			mustDrop(t, a, bIP, 80, 5*time.Second)
		}
		t.Logf("policy allowing port %s in force on B after %v", s.port, time.Since(start))
	}
}

// DW-4.6 (iOS, plan 4 DW-4.5's filter half): with a policy allowing A to
// the bridge node and B only TCP 443 there, A pings the bridge node (and the bridge
// node may not ping A: A's filter drops it), while B's pings are
// dropped by the bridge node's filter and its drop counter rises.
func TestP3_DW_4_6_BridgeFilterDrops(t *testing.T) {
	c := Start(t, Options{Nodes: 2})
	a, b := c.Node(0), c.Node(1)
	bn := newBridgeNode(t, c)
	h := bn.start(c.URL, `,"auth_key":"`+c.AuthKey+`"`)
	st := bn.waitRunning(h, 2)
	self := v4(t, st.Self.Addresses)
	pingBoth(t, c, bn, self) // before the policy everything passes
	if st := bn.status(h); st.Bridge.FilterMaxFlows != 1024 {
		t.Fatalf("the bridge's flow table holds %d, want the iOS 1024", st.Bridge.FilterMaxFlows)
	}
	// B keeps a TCP 443 grant, so it still sees the bridge node (visibility
	// is per pair) and its pings reach the bridge's filter.
	_, err := c.Server().SetPolicy(t.Context(), fmt.Appendf(nil, `{"rules": [{"src": [%q], "dst": ["node:%d"]}, {"src": [%q], "dst": ["node:%d"], "ports": ["443"], "proto": ["tcp"]}]}`,
		nodeSel(a), st.Self.ID, nodeSel(b), st.Self.ID))
	check(t, err)
	before := bn.status(h).Bridge.FilterDropped
	poll.Until(t, 10*time.Second, "B's pings dropped by the bridge node's filter", func() bool {
		ping(b, self, 500*time.Millisecond) // drop: it is expected to fail; the counter tells
		return bn.status(h).Bridge.FilterDropped > before
	}, func() string { return fmt.Sprintf("bridge status %+v", bn.status(h).Bridge) })
	if err := ping(b, self, time.Second); err == nil {
		t.Fatal("B's ping reached the bridge node")
	}
	mustPing(t, a, self)
	// One way: the bridge node may not initiate to A (A's filter drops it).
	aDrops := a.FilterStats().Dropped
	if err := bn.ping(self, ownV4(t, a), time.Second); err == nil || a.FilterStats().Dropped <= aDrops {
		t.Fatalf("the bridge node's ping to A: %v, A's drops %d -> %d", err, aDrops, a.FilterStats().Dropped)
	}
}
