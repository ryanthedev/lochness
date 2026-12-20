package e2e

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/node/adapters/statestore"
	nodecore "github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/poll"
)

var pingSeq atomic.Uint32

// ping sends one ICMP echo from n to dst over the overlay and waits up to
// timeout for its reply. gvisor's ping endpoint sets the ident and the
// checksum itself, so the reply is matched on sequence and payload.
func ping(n *Node, dst netip.Addr, timeout time.Duration) error {
	return pingNet(n.Net(), dst, timeout)
}

// pingNet is ping from a userspace network stack.
func pingNet(tnet *netstack.Net, dst netip.Addr, timeout time.Duration) error {
	network, echo, reply := "ping4", byte(8), byte(0)
	if dst.Is6() {
		network, echo, reply = "ping6", 128, 129
	}
	c, err := tnet.Dial(network, dst.String())
	if err != nil {
		return err
	}
	defer c.Close()
	seq := uint16(pingSeq.Add(1))
	payload := []byte("lochness-e2e-" + strconv.Itoa(int(seq)))
	if _, err := c.Write(append([]byte{echo, 0, 0, 0, 0, 0, byte(seq >> 8), byte(seq)}, payload...)); err != nil {
		return err
	}
	c.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 1500)
	for {
		m, err := c.Read(buf)
		if err != nil {
			return err
		}
		if got := buf[:m]; m >= 8 && got[0] == reply && got[6] == byte(seq>>8) && got[7] == byte(seq) && bytes.Equal(got[8:], payload) {
			return nil
		}
	}
}

// mustPing retries for up to 15 s: the first packet waits for the
// WireGuard handshake, and an initiation a peer dropped is retried by
// WireGuard only after 5 s.
func mustPing(t *testing.T, from *Node, dst netip.Addr) {
	t.Helper()
	var err error
	for range 15 {
		if err = ping(from, dst, time.Second); err == nil {
			return
		}
	}
	for _, p := range from.Backend().Status().Peers {
		t.Logf("from %s: peer %s %v path %+v", from.NodeKey(), p.Name, p.Addresses, p.Path)
	}
	t.Logf("from %s: connmgr stats %+v", from.NodeKey(), from.Paths().Stats())
	t.Fatalf("ping %v: %v", dst, err)
}

// waitPeers waits until every node's status lists want peers and
// returns how long that took.
func waitPeers(t *testing.T, c *Cluster, want int, limit time.Duration) time.Duration {
	t.Helper()
	return poll.Until(t, limit, fmt.Sprintf("every node listing %d peers", want), func() bool {
		for i := range c.nodes {
			if st := c.Node(i).Backend().Status(); st.BackendState != localapi.StateRunning || len(st.Peers) != want {
				return false
			}
		}
		return true
	}, func() string {
		var b strings.Builder
		for i := range c.nodes {
			fmt.Fprintf(&b, "\nnode %d: %+v", i, c.Node(i).Backend().Status())
		}
		return b.String()
	})
}

func pingAll(t *testing.T, c *Cluster) {
	t.Helper()
	for i := range c.nodes {
		for j := range c.nodes {
			if i != j {
				for _, a := range c.Node(j).Backend().Status().Self.Addresses {
					mustPing(t, c.Node(i), a.Addr())
				}
			}
		}
	}
}

// DW-7.1, rewritten for the stream by plan 2 DW-1.11: an in-process server
// and 3 netstack nodes registered one after another with one reusable key
// (first contact pins the server key); with no map poll, the stream's
// pushes alone have every node list the other two and all pairs ping over
// IPv4 and IPv6 within 5 s of the last join.
func TestDW_7_1_ThreeNodesMesh(t *testing.T) {
	const limit = 5 * time.Second
	c := Start(t, Options{Nodes: 3})
	joined := time.Now() // Start returns once the last node has joined
	took := waitPeers(t, c, 2, limit)
	// A peer is listed before its endpoints arrive (row 13 of plan 2's
	// Decided During Build); a ping sent before then waits for WireGuard's
	// 5 s handshake retry, with any Bind.
	for i := range 3 {
		for j := range 3 {
			if i != j {
				waitEndpoint(t, c.Node(i), c.Node(j))
			}
		}
	}
	pingAll(t, c)
	if all := time.Since(joined); all > limit {
		for i := range 3 {
			t.Logf("node %d connmgr stats %+v", i, c.Node(i).Paths().Stats())
		}
		t.Fatalf("all pairs pinged %v after the last join, want within %v", all, limit)
	} else {
		t.Logf("every node lists 2 peers %v and all pairs ping %v after the last join", took, all)
	}
	// plan 2 DW-2.1: connmgr is the Bind and carries every pair direct;
	// since plan 2 phase 5 a path is direct once a disco pong verified
	// it, within the same limit.
	poll.Until(t, limit, "every pair on a direct path", func() bool {
		for _, n := range c.nodes {
			if ps := n.Paths().Status(); len(ps) != 2 || ps[0].Kind != nodecore.PathDirect || ps[1].Kind != nodecore.PathDirect {
				return false
			}
		}
		return true
	}, nil)
	for i := range 3 {
		n := c.Node(i)
		st := n.Backend().Status()
		if st.ServerKey != c.Key {
			t.Fatalf("node %d pinned %s, server key %s", i, st.ServerKey, c.Key)
		}
		data, err := os.ReadFile(filepath.Join(n.StateDir(), statestore.FileName))
		if err != nil || !strings.Contains(string(data), c.Key.String()) || strings.Contains(string(data), c.AuthKey) {
			t.Fatalf("node %d state file %s (%v): want the pin and never the auth key", i, data, err)
		}
		if st.Self.Name != "node"+strconv.Itoa(i+1) || len(st.Self.Addresses) != 2 {
			t.Fatalf("node %d self %+v", i, st.Self)
		}
	}
}

// A restarted node comes back without an auth key with the same node ID
// and addresses (real statestore and server), and the mesh heals once
// the peers' streams bring its new endpoint.
func TestRestartKeepsIdentity(t *testing.T) {
	c := Start(t, Options{Nodes: 2})
	waitPeers(t, c, 1, 2*time.Second)
	before := c.Node(0).Backend().Status().Self
	n := c.Restart(0)
	after := n.Backend().Status().Self
	if after.ID != before.ID || after.Addresses[0] != before.Addresses[0] || after.Addresses[1] != before.Addresses[1] {
		t.Fatalf("restart changed self from %+v to %+v", before, after)
	}
	waitEndpoint(t, c.Node(1), n)
	pingAll(t, c)
}

// waitEndpoint waits until from's status shows to's current first
// endpoint, so pings do not race the push of it.
func waitEndpoint(t *testing.T, from, to *Node) {
	t.Helper()
	port := to.dev.ListenPort()
	poll.Until(t, 5*time.Second, fmt.Sprintf("peer endpoint for port %d", port), func() bool {
		port = to.dev.ListenPort()
		for _, p := range from.Backend().Status().Peers {
			if p.NodeKey == to.NodeKey() && len(p.Endpoints) > 0 && p.Endpoints[0].Port() == port {
				return true
			}
		}
		return false
	}, func() string { return fmt.Sprintf("port %d, peers %+v", port, from.Backend().Status().Peers) })
}

// Down removes the peers from the real device (pings stop), and up
// brings them back.
func TestDownThenUp(t *testing.T) {
	c := Start(t, Options{Nodes: 2})
	waitPeers(t, c, 1, 2*time.Second)
	peerAddr := c.Node(1).Backend().Status().Self.Addresses[0].Addr()
	mustPing(t, c.Node(0), peerAddr)
	if err := c.Node(0).Backend().Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := c.Node(0).Backend().Status(); st.BackendState != localapi.StateStopped {
		t.Fatalf("status %+v", st)
	}
	if err := ping(c.Node(0), peerAddr, 500*time.Millisecond); err == nil {
		t.Fatal("ping answered after down")
	}
	if err := c.Node(0).Backend().Up(context.Background(), nodecore.Prefs{}); err != nil {
		t.Fatal(err)
	}
	mustPing(t, c.Node(0), peerAddr)
}

// A node deleted on the server loses its stream, is refused when it
// reconnects and asks for an auth key; it keeps its last netmap.
func TestDeletedNodeNeedsAuthKey(t *testing.T) {
	c := Start(t, Options{Nodes: 2})
	waitPeers(t, c, 1, 2*time.Second)
	id := c.Node(0).Backend().Status().Self.ID
	if err := c.Server().DeleteNode(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	poll.Until(t, 5*time.Second, "the deleted node asking for an auth key", func() bool {
		return c.Node(0).Backend().Status().BackendState == localapi.StateNeedsAuthKey
	}, func() string { return fmt.Sprintf("status %+v", c.Node(0).Backend().Status()) })
	if st := c.Node(0).Backend().Status(); !strings.Contains(st.Warning, "auth key is required") || len(st.Peers) != 1 {
		t.Fatalf("status %+v", st)
	}
	// With the auth key it registers again.
	if err := c.Node(0).Backend().Up(context.Background(), nodecore.Prefs{AuthKey: c.AuthKey}); err != nil {
		t.Fatal(err)
	}
}

// User decision 2026-11-22 over the real channel: an explicit server key
// that is not the server's is refused with a warning naming both keys;
// supplying the right key works.
func TestWrongServerKeyRefused(t *testing.T) {
	c := Start(t, Options{})
	n := c.AddNode()
	wrong := keys.MachinePublicFromRaw32([32]byte{0x42})
	err := n.Backend().Up(context.Background(), nodecore.Prefs{ServerKey: wrong})
	var kc nodecore.ServerKeyChangedError
	if !errors.As(err, &kc) || kc.Pinned != wrong || kc.Offered != c.Key {
		t.Fatalf("Up = %v", err)
	}
	if st := n.Backend().Status(); st.OfferedServerKey != c.Key || !strings.Contains(st.Warning, wrong.String()) {
		t.Fatalf("status %+v", st)
	}
	if err := n.Backend().Up(context.Background(), nodecore.Prefs{ServerKey: c.Key}); err != nil {
		t.Fatal(err)
	}
}

// fatalTB records Fatal instead of stopping the test.
type fatalTB struct {
	testing.TB
	failed string
}

func (f *fatalTB) Helper()           {}
func (f *fatalTB) Fatal(args ...any) { f.failed = args[0].(error).Error() }

func TestCheck(t *testing.T) {
	f := &fatalTB{TB: t}
	check(f, nil)
	check(f, errors.New("boom"))
	if f.failed != "boom" {
		t.Fatalf("check recorded %q", f.failed)
	}
}

// ping's error paths: a bad address and a peer that does not answer.
func TestPingErrors(t *testing.T) {
	c := Start(t, Options{Nodes: 1})
	if err := ping(c.Node(0), netip.Addr{}, time.Second); err == nil {
		t.Fatal("ping of the zero address succeeded")
	}
	if err := ping(c.Node(0), netip.MustParseAddr("100.64.9.9"), 200*time.Millisecond); err == nil {
		t.Fatal("ping of nobody succeeded")
	}
}
