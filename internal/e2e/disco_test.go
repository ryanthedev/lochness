package e2e

import (
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/batchconn"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/memnet"
	"github.com/ryanthedev/lochness/internal/platform/poll"
)

// stunAt is the STUN responder's address in a memnet network: the
// relay's host (127.0.0.1), as the harness advertises it.
var stunAt = netip.MustParseAddrPort("127.0.0.1:3478")

// gatedConn holds every read until open is closed, so STUN answers come
// only once the test lets them.
type gatedConn struct {
	net.PacketConn
	open <-chan struct{}
}

func (g gatedConn) ReadFrom(b []byte) (int, net.Addr, error) {
	<-g.open
	return g.PacketConn.ReadFrom(b)
}

// stunOn returns a harness STUN option on n, gated by open (nil: not
// gated).
func stunOn(t *testing.T, n *memnet.Network, open <-chan struct{}) func() net.PacketConn {
	return func() net.PacketConn {
		s, err := n.Listen(stunAt)
		check(t, err)
		if open == nil {
			return s.PacketConn()
		}
		return gatedConn{s.PacketConn(), open}
	}
}

// natted puts node i behind its own NAT on n (public 198.51.100.<i+1>,
// inner 10.0.<i+1>.2).
func natted(n *memnet.Network, m memnet.Mapping, f memnet.Filtering) func(int) func(string, uint16) (batchconn.Conn, error) {
	return func(i int) func(string, uint16) (batchconn.Conn, error) {
		inner := netip.AddrFrom4([4]byte{10, 0, byte(i + 1), 2})
		n.AddNAT(netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}), m, f, inner)
		return n.Host(inner, netip.Addr{})
	}
}

// serverEndpoints are the endpoints the server holds for the node.
func serverEndpoints(t *testing.T, c *Cluster, n *Node) []netip.AddrPort {
	t.Helper()
	ns, err := c.Server().ListNodes(t.Context())
	check(t, err)
	for _, sn := range ns {
		if sn.NodeKey == n.NodeKey() {
			return sn.Endpoints
		}
	}
	t.Fatalf("server has no node %v", n.NodeKey())
	return nil
}

// publicOf is the endpoint the server holds for n inside pub, if any.
func publicOf(t *testing.T, c *Cluster, n *Node, pub netip.Addr) (netip.AddrPort, bool) {
	i := slices.IndexFunc(serverEndpoints(t, c, n), func(ap netip.AddrPort) bool { return ap.Addr() == pub })
	if i < 0 {
		return netip.AddrPort{}, false
	}
	return serverEndpoints(t, c, n)[i], true
}

// natPair starts two nodes behind NATs of the given kind, with STUN held
// back; they ping over the relay and show derp, and the server has no
// public endpoint for them yet. It returns the cluster and the STUN
// release.
func natPair(t *testing.T, m memnet.Mapping) (*Cluster, func()) {
	n := memnet.New()
	open := make(chan struct{})
	c := Start(t, Options{Nodes: 2, Listen: natted(n, m, memnet.AddrPortFiltering), STUN: stunOn(t, n, open)})
	a, b := c.Node(0), c.Node(1)
	waitPeers(t, c, 1, 5*time.Second)
	mustPing(t, a, selfIP(t, b))
	mustPing(t, b, selfIP(t, a))
	for i, nd := range []*Node{a, b} {
		if p := peerPath(nd); p.Kind != localapi.PathDERP {
			t.Fatalf("node %d before STUN: path %+v, want derp", i, p)
		}
		if ap, ok := publicOf(t, c, nd, netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)})); ok {
			t.Fatalf("node %d: server has public endpoint %v before any STUN answer", i, ap)
		}
	}
	return c, func() { close(open) }
}

// DW-5.1 and DW-5.5: two nodes behind EIM NATs (endpoint-independent
// mapping, address-and-port filtering, as Linux MASQUERADE) start on the
// relay. Once STUN answers, each node's public address reaches the
// server with no call the test or the core made (the node's only trigger
// is its EndpointSource's Changes), the peers learn it from the stream,
// and their disco pings (both sides probe, so each NAT has a mapping for
// the other) move the pair to the direct path on the public addresses.
func TestDW_5_1_EIMUpgradesToDirect(t *testing.T) {
	c, release := natPair(t, memnet.EIM)
	a, b := c.Node(0), c.Node(1)
	release()
	pubs := make([]netip.AddrPort, 2)
	poll.Until(t, 15*time.Second, "both public endpoints on the server", func() bool {
		var ok0, ok1 bool
		pubs[0], ok0 = publicOf(t, c, a, netip.MustParseAddr("198.51.100.1"))
		pubs[1], ok1 = publicOf(t, c, b, netip.MustParseAddr("198.51.100.2"))
		return ok0 && ok1
	}, nil)
	if pubs[0].Port() != a.ListenPort() || pubs[1].Port() != b.ListenPort() {
		t.Fatalf("EIM public endpoints %v, want the listen ports %d, %d", pubs, a.ListenPort(), b.ListenPort())
	}
	took := poll.Until(t, 15*time.Second, "both on direct paths", func() bool {
		return peerPath(a) == direct(peerPath(a), pubs[1]) && peerPath(b) == direct(peerPath(b), pubs[0])
	}, nil)
	t.Logf("direct %v after the public endpoints reached the server", took)
	mustPing(t, a, selfIP(t, b))
	mustPing(t, b, selfIP(t, a))
	if pa := peerPath(a); pa.LastPong.IsZero() {
		t.Fatalf("direct path without a pong: %+v", pa)
	}
}

// Behind NATs that block UDP, STUN probes time out and no public
// endpoint reaches the server; the pair stays on the relay past a ping
// interval and keeps pinging.
func TestBlockedUDPStaysOnRelay(t *testing.T) {
	c, release := natPair(t, memnet.Blocked)
	a, b := c.Node(0), c.Node(1)
	release()
	time.Sleep(6 * time.Second) // past a STUN timeout (3 s) and a ping interval (5 s)
	for i, nd := range []*Node{a, b} {
		if p := peerPath(nd); p.Kind != localapi.PathDERP {
			t.Fatalf("node %d behind a blocked NAT: path %+v, want derp", i, p)
		}
		if ap, ok := publicOf(t, c, nd, netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)})); ok {
			t.Fatalf("node %d: public endpoint %v through a blocked NAT", i, ap)
		}
		if st := nd.Paths().Stats(); st.STUNTimeouts == 0 {
			t.Fatalf("node %d: no STUN timeout counted: %+v", i, st)
		}
	}
	mustPing(t, a, selfIP(t, b))
	mustPing(t, b, selfIP(t, a))
}

// direct is p if it is the direct path to ap, else a path that never
// equals p.
func direct(p localapi.PeerPath, ap netip.AddrPort) localapi.PeerPath {
	if p.Kind == localapi.PathDirect && p.Addr == ap {
		return p
	}
	return localapi.PeerPath{Kind: "not " + p.Kind}
}

// DW-5.1: behind EDM NATs (a new public port per destination) the
// STUN-mapped endpoints do not reach the peer, so the pair stays on the
// relay, through a full ping round, and keeps pinging.
func TestDW_5_1_EDMStaysOnRelay(t *testing.T) {
	c, release := natPair(t, memnet.EDM)
	a, b := c.Node(0), c.Node(1)
	release()
	poll.Until(t, 15*time.Second, "both public endpoints in the peers' netmaps", func() bool {
		return hasEndpointIn(a, "198.51.100.2") && hasEndpointIn(b, "198.51.100.1")
	}, nil)
	time.Sleep(6 * time.Second) // more than a ping interval (5 s)
	for i, nd := range []*Node{a, b} {
		if p := peerPath(nd); p.Kind != localapi.PathDERP {
			t.Fatalf("node %d behind EDM: path %+v, want derp", i, p)
		}
	}
	mustPing(t, a, selfIP(t, b))
	mustPing(t, b, selfIP(t, a))
}

// hasEndpointIn reports whether n's only peer lists an endpoint on ip.
func hasEndpointIn(n *Node, ip string) bool {
	ps := n.Backend().Status().Peers
	return len(ps) == 1 && slices.ContainsFunc(ps[0].Endpoints, func(ap netip.AddrPort) bool { return ap.Addr().String() == ip })
}

// Sizes of sealed disco datagrams (magic 6 + sender key 32 + nonce 24 +
// box overhead 16 + message): a ping is a 2-byte header, a 12-byte TxID
// and a 32-byte node key; a pong a header, a TxID and an 18-byte address.
const (
	discoPingLen = 6 + 32 + 24 + 16 + 2 + 12 + 32
	discoPongLen = 6 + 32 + 24 + 16 + 2 + 12 + 18
)

// DW-5.6 (accepted sources, both directions): node 1 sits behind an EDM
// NAT without filtering, so its STUN-mapped endpoint (the only public one
// it lists) reaches it, but everything it sends to node 0 leaves from
// another public port X that no netmap lists. Node 0's pings to the
// listed endpoint are answered from X: node 0 verifies X and takes it as
// the direct path. Node 1's pings come from X too: node 0 admits X, and
// its pong lets node 1 take node 0's address, so node 1's WireGuard from
// X is delivered (pings succeed, no non-candidate drops). A captured
// ping replayed from a third address gets no pong, and that address is
// not accepted: its WireGuard-looking packets are dropped.
func TestDW_5_6_UnlistedSourceBothWays(t *testing.T) {
	n := memnet.New()
	pub1 := netip.MustParseAddr("198.51.100.9")
	inner1 := netip.MustParseAddr("10.0.9.2")
	n.AddNAT(pub1, memnet.EDM, memnet.NoFiltering, inner1)
	addr0 := netip.MustParseAddr("192.0.2.10")
	var mu sync.Mutex
	var lastPing []byte
	var x netip.AddrPort // node 1's source as node 0 sees it
	third := netip.MustParseAddrPort("192.0.2.66:7")
	toThird := 0
	n.Tap(func(src, dst netip.AddrPort, b []byte) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case dst == third:
			toThird++
		case src.Addr() == pub1 && dst.Addr() == addr0 && len(b) == discoPingLen:
			lastPing, x = slices.Clone(b), src
		}
	})
	c := Start(t, Options{Nodes: 2, STUN: stunOn(t, n, nil), Listen: func(i int) func(string, uint16) (batchconn.Conn, error) {
		if i == 0 {
			return n.Host(addr0, netip.Addr{})
		}
		return n.Host(inner1, netip.Addr{})
	}})
	a, b := c.Node(0), c.Node(1)
	poll.Until(t, 15*time.Second, "both on direct paths", func() bool {
		return peerPath(a).Kind == localapi.PathDirect && peerPath(b).Kind == localapi.PathDirect
	}, nil)
	mu.Lock()
	src := x
	mu.Unlock()
	listed := a.Backend().Status().Peers[0].Endpoints
	if pa := peerPath(a); pa.Addr != src || slices.Contains(listed, src) {
		t.Fatalf("node 0's path %+v; node 1's source %v, listed %v", pa, src, listed)
	}
	if pb := peerPath(b); pb.Addr.Addr() != addr0 {
		t.Fatalf("node 1's path %+v, want node 0's address", pb)
	}
	mustPing(t, a, selfIP(t, b))
	mustPing(t, b, selfIP(t, a))
	if st := a.Paths().Stats(); st.NonCandidate != 0 {
		t.Fatalf("node 0 dropped packets from an accepted source: %+v", st)
	}

	// The replay from a third address.
	before := a.Paths().Stats()
	mu.Lock()
	ping := lastPing
	mu.Unlock()
	if ping == nil {
		t.Fatal("no ping from node 1 captured")
	}
	tsock, err := n.Listen(third)
	check(t, err)
	defer tsock.Close()
	n.Deliver(third, netip.AddrPortFrom(addr0, a.ListenPort()), ping)
	wg := make([]byte, 64)
	wg[0] = 4 // a WireGuard transport message's shape
	n.Deliver(third, netip.AddrPortFrom(addr0, a.ListenPort()), wg)
	poll.Until(t, 5*time.Second, "the replay and the packet handled", func() bool {
		st := a.Paths().Stats()
		return st.PingsRefused > before.PingsRefused && st.NonCandidate > before.NonCandidate
	}, nil)
	time.Sleep(100 * time.Millisecond) // a pong would have left by now
	mu.Lock()
	defer mu.Unlock()
	if toThird != 0 {
		t.Fatalf("%d datagrams sent to the replaying address", toThird)
	}
}

// DW-5.5: a STUN-mapped address appears in the server's record of the
// node without any call the test or the node core initiates: the stream
// opened before STUN answered, so the only trigger left is the
// EndpointSource's Changes, after which the node reports once.
func TestDW_5_5_STUNEndpointPushed(t *testing.T) {
	c, release := natPair(t, memnet.EIM) // checks the server has no public endpoint yet
	release()
	for i, nd := range []*Node{c.Node(0), c.Node(1)} {
		pub := netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)})
		took := poll.Until(t, 10*time.Second, "the public endpoint on the server", func() bool {
			_, ok := publicOf(t, c, nd, pub)
			return ok
		}, nil)
		ap, _ := publicOf(t, c, nd, pub)
		if eps := serverEndpoints(t, c, nd); eps[0] != ap {
			t.Fatalf("node %d: server endpoints %v, want the STUN-mapped %v first", i, eps, ap)
		}
		t.Logf("node %d: %v on the server %v after the STUN release", i, ap, took)
	}
}

// DW-6.4: a node that restarts comes back with a new disco key (keystore
// makes one per start). Its peer drops what it knew under the old key,
// pings it under the new one, and the pair is direct again, both ways,
// with a pong after the restart.
func TestDW_6_4_NewDiscoKeyReestablishes(t *testing.T) {
	n := memnet.New()
	c := Start(t, Options{Nodes: 2, Listen: natted(n, memnet.EIM, memnet.AddrPortFiltering), STUN: stunOn(t, n, nil)})
	a := c.Node(0)
	bothDirect := func(a, b *Node) func() bool {
		return func() bool { return peerPath(a).Kind == localapi.PathDirect && peerPath(b).Kind == localapi.PathDirect }
	}
	poll.Until(t, 20*time.Second, "both on direct paths", bothDirect(a, c.Node(1)), nil)
	old := c.Node(1).keys.DiscoPublic()
	restarted := time.Now()
	b := c.Restart(1)
	if b.keys.DiscoPublic() == old {
		t.Fatal("the restarted node kept its disco key")
	}
	took := poll.Until(t, 20*time.Second, "direct again after the restart", func() bool {
		return bothDirect(a, b)() && peerPath(a).LastPong.After(restarted) && peerPath(b).LastPong.After(restarted)
	}, nil)
	t.Logf("direct %v after the restart", took)
	mustPing(t, a, selfIP(t, b))
	mustPing(t, b, selfIP(t, a))
}
