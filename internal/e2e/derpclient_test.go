package e2e

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/batchconn"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/derpclient"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/memnet"
	"github.com/ryanthedev/lochness/internal/platform/poll"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
)

// isolated gives every node its own memnet network: UDP between nodes
// goes nowhere, so the only path between them is the relay.
func isolated(i int) func(string, uint16) (batchconn.Conn, error) {
	return memnet.New().Host(netip.AddrFrom4([4]byte{127, 0, 0, byte(10 + i)}), netip.Addr{})
}

func selfIP(t *testing.T, n *Node) netip.Addr {
	t.Helper()
	a := n.Backend().Status().Self.Addresses
	if len(a) == 0 {
		t.Fatal("node has no address")
	}
	return a[0].Addr()
}

// peerPath is the path node n's status shows for its only peer.
func peerPath(n *Node) localapi.PeerPath {
	ps := n.Backend().Status().Peers
	if len(ps) != 1 {
		return localapi.PeerPath{}
	}
	return ps[0].Path
}

// DW-4.2: two netstack nodes with no UDP path between them ping through
// the in-process relay, their status shows path derp, and after the relay
// restarts (Close, then New with the same key) they ping again within
// 10 s.
func TestDW_4_2_DERPOnlyPairAndRelayRestart(t *testing.T) {
	c := Start(t, Options{Nodes: 2, Listen: isolated})
	a, b := c.Node(0), c.Node(1)
	waitPeers(t, c, 1, 5*time.Second)
	ipA, ipB := selfIP(t, a), selfIP(t, b)
	mustPing(t, a, ipB)
	mustPing(t, b, ipA)
	for _, n := range []*Node{a, b} {
		if p := peerPath(n); p.Kind != localapi.PathDERP || p.Region != 900 {
			t.Fatalf("peer path %+v, want derp in region 900", p)
		}
		if st := n.Paths().Stats(); st.DERPUnknown != 0 || st.DERPRecvDrops != 0 {
			t.Fatalf("connmgr stats %+v", st)
		}
	}
	start := time.Now()
	c.RestartRelay()
	took := poll.Until(t, 10*time.Second, "pings through the restarted relay", func() bool {
		return ping(a, ipB, 500*time.Millisecond) == nil && ping(b, ipA, 500*time.Millisecond) == nil
	}, nil)
	t.Logf("pings through the restarted relay %v after the restart (%v measured from the restart call)", took, time.Since(start))
}

// DW-4.7 against the real relay: the client pinning the relay's key is
// admitted; pinning any other key it is refused, every attempt.
func TestDW_4_7_RealRelayPinned(t *testing.T) {
	c := Start(t, Options{})
	n := registerRelayNode(t, c)
	addr := netip.MustParseAddrPort(c.addr)
	region := func(pin key.NodePublic) wire.DERPRegion {
		return wire.DERPRegion{ID: 900, Code: "e2e", Nodes: []wire.DERPNode{{Name: "900a", HostName: addr.Addr().String(), IPv4: addr.Addr(),
			Scheme: "http", Port: addr.Port(), PublicKey: tskey.FromNode(pin)}}}
	}
	good, err := derpclient.New(derpclient.Options{Key: n.nodeKey, Region: region(c.DERPKey().Public()), Logf: c.logs.logf})
	check(t, err)
	defer good.Close()
	poll.Until(t, 5*time.Second, "the pinned client admitted", good.Connected, nil)
	other := registerRelayNode(t, c)
	bad, err := derpclient.New(derpclient.Options{Key: other.nodeKey, Region: region(key.NewNode().Public()), Logf: c.logs.logf})
	check(t, err)
	defer bad.Close()
	poll.Until(t, 5*time.Second, "the wrongly pinned client refused", func() bool { return bad.Stats().ConnectFailures >= 1 }, nil)
	if bad.Connected() || bad.Stats().Connects != 0 || good.Stats().Connects != 1 {
		t.Fatalf("good %+v, wrongly pinned %+v", good.Stats(), bad.Stats())
	}
}

// Until a direct path is confirmed, a handshake message goes over UDP
// and DERP, and the receiver gets two copies. connmgr drops the second:
// wireguard-go's initiation replay check is not atomic, and two copies
// consumed at once leave the peers with different keypairs, so pings
// fail until a rekey, at least 15 s (seen before the fix). Eight fresh
// 3-node meshes must each ping every pair within 10 s: more than one lost
// initiation's 5 s retry, less than the broken session's 15 s.
func TestHandshakeCopiesOverBothPaths(t *testing.T) {
	var dups uint64
	for iter := range 8 {
		c := Start(t, Options{Nodes: 3})
		poll.Until(t, 5*time.Second, "the mesh", func() bool { return lists(c.nodes) }, nil)
		for _, a := range c.nodes {
			for _, b := range c.nodes {
				if a == b {
					continue
				}
				dst := selfIP(t, b)
				poll.Until(t, 10*time.Second, fmt.Sprintf("mesh %d: a ping to %v", iter, dst), func() bool {
					return ping(a, dst, time.Second) == nil
				}, func() string {
					var s strings.Builder
					for i, n := range c.nodes {
						fmt.Fprintf(&s, "\nmesh %d node %d: %+v", iter, i, n.Paths().Stats())
					}
					return s.String()
				})
			}
		}
		for _, n := range c.nodes {
			dups += n.Paths().Stats().Duplicates
			n.close() // so the next mesh does not share the CPU with this one
		}
		c.stop()
		c.stop = func() {}
	}
	t.Logf("handshake copies dropped: %d", dups)
}

// sendBlackhole is a socket whose sends are lost without an error, while
// it still receives: a node whose outbound UDP is blocked but which the
// peer can reach.
type sendBlackhole struct{ batchconn.Conn }

func (s sendBlackhole) WriteBatch(msgs []batchconn.Msg) (int, error) { return len(msgs), nil }

// One-way UDP loss: node 0's UDP sends are lost, node 1's reach it. A
// packet from node 1 proves only that node 1's packets reach node 0, so
// neither may take the direct path: since plan 2 phase 5 a direct path
// needs a disco pong, and node 0's pongs and pings are lost. Both stay on
// the relay and both directions ping, past trustDirect (6.5 s, the
// phase 4 rule under which node 0 showed direct).
func TestOneWayUDPLossKeepsRelaying(t *testing.T) {
	c := Start(t, Options{Nodes: 2, Listen: func(i int) func(string, uint16) (batchconn.Conn, error) {
		if i != 0 {
			return nil
		}
		return func(network string, port uint16) (batchconn.Conn, error) {
			bc, err := batchconn.Listen(context.Background(), nil, network, port, batchconn.Options{BatchSize: batchconn.DefaultBatchSize})
			if err != nil {
				return nil, err
			}
			return sendBlackhole{bc}, nil
		}
	}})
	a, b := c.Node(0), c.Node(1)
	waitPeers(t, c, 1, 5*time.Second)
	ipA, ipB := selfIP(t, a), selfIP(t, b)
	mustPing(t, a, ipB)
	mustPing(t, b, ipA)
	end := time.Now().Add(10 * time.Second) // past trustDirect (6.5 s)
	for time.Now().Before(end) {
		mustPing(t, a, ipB)
		mustPing(t, b, ipA)
		time.Sleep(500 * time.Millisecond)
	}
	// The case under test: node 1's UDP reaches node 0, yet neither side
	// has a verified direct path.
	mustPing(t, b, ipA)
	if pa, pb := peerPath(a), peerPath(b); pa.Kind != localapi.PathDERP || pb.Kind != localapi.PathDERP {
		t.Fatalf("paths: node 0 sees %+v, node 1 sees %+v; want derp on both", pa, pb)
	}
}
