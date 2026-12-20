package e2e

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/httpx"
	"github.com/ryanthedev/lochness/internal/platform/noise"
	"github.com/ryanthedev/lochness/internal/platform/poll"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
)

// pathTo is the path n's status shows to its peer named name.
func pathTo(n *Node, name string) localapi.PeerPath {
	for _, p := range n.Backend().Status().Peers {
		if p.Name == name {
			return p.Path
		}
	}
	return localapi.PeerPath{}
}

// Plan 7 Phase 4: two linked clusters whose nodes have no UDP path to
// each other at all (each node on its own isolated network), so every
// packet between ax and bx goes ax -> A's relay -> the link -> B's relay
// -> bx. They ping each other over IPv6 both ways, each shows the other
// on its own relay (derp), and both relays count frames out and in. A
// raw client holding A's server key then sends B frames that would cross
// B between two nodes of A, or between two of B's own: none is
// delivered, each counted as transit.
func TestP7_4_RelayBetweenClusters(t *testing.T) {
	a := Start(t, Options{Nodes: 2, Listen: isolated})
	b := Start(t, Options{Nodes: 1, Listen: isolated})
	ax, ay, bx := a.Node(0), a.Node(1), b.Node(0)
	tag(t, a, ax, "tag:shared")
	tag(t, b, bx, "tag:shared")
	check(t, a.LinkCLI("b", b, []string{"tag:shared"}, icmpRules("b")...))
	check(t, b.LinkCLI("a", a, []string{"tag:shared"}, icmpRules("a")...))
	waitPeerNamed(t, ax, "node1.b", true)
	waitPeerNamed(t, bx, "node1.a", true)
	axIP, bxIP := ownV6(t, ax), ownV6(t, bx)
	start := time.Now()
	mustPing(t, ax, bxIP)
	mustPing(t, bx, axIP)
	t.Logf("first pings both ways through two relays after %v", time.Since(start))
	if pa, pb := pathTo(ax, "node1.b"), pathTo(bx, "node1.a"); pa.Kind != localapi.PathDERP || pb.Kind != localapi.PathDERP {
		t.Fatalf("paths %+v and %+v, want derp on both", pa, pb)
	}
	// Round trips over the warm path.
	var rtts []time.Duration
	for range 20 {
		t0 := time.Now()
		check(t, ping(ax, bxIP, time.Second))
		rtts = append(rtts, time.Since(t0))
	}
	t.Logf("ping ax -> bx through both relays: %v", rtts)
	sa, sb := a.Relay().LinkStats(), b.Relay().LinkStats()
	if sa.Out == 0 || sa.In == 0 || sb.Out == 0 || sb.In == 0 {
		t.Fatalf("relay link counters: A %+v, B %+v", sa, sb)
	}
	t.Logf("A's relay: %+v", sa)
	t.Logf("B's relay: %+v", sb)

	// The abuse: A's own key on a relay connection of its own.
	nc := rawRelay(t, a, b)
	frames := []wire.LinkRelayFrame{
		{Src: ax.NodeKey(), Dst: ay.NodeKey(), Payload: []byte("A to A")}, // ay: not imported at B, not B's
		{Src: ax.NodeKey(), Dst: ax.NodeKey(), Payload: []byte("A to A, both imported")},
		{Src: bx.NodeKey(), Dst: bx.NodeKey(), Payload: []byte("B to B")},
	}
	before := b.Relay().LinkStats()
	for range 10 {
		for _, f := range frames {
			buf, err := wire.AppendLinkRelayFrame(nil, f)
			check(t, err)
			_, err = nc.Write(buf)
			check(t, err)
		}
	}
	// Each frame gets exactly one outcome: all 30 counted as drops means
	// none was delivered.
	poll.Until(t, 5*time.Second, "the abuse frames counted as drops", func() bool {
		s := b.Relay().LinkStats()
		return s.Transit-before.Transit == 20 && s.DstNotExported-before.DstNotExported == 10
	}, func() string { return fmt.Sprintf("before %+v, now %+v", before, b.Relay().LinkStats()) })

	// bx goes away: B's feed shows it offline (after its hub's offline
	// grace), A drops its forwarder, and ax, which keeps trying to reach
	// it, sees the path as none.
	bx.close()
	gone := time.Now()
	poll.Until(t, 30*time.Second, "ax's path to node1.b to be none", func() bool {
		ping(ax, bxIP, 200*time.Millisecond) // drop: it fails; it keeps ax sending
		return pathTo(ax, "node1.b").Kind == localapi.PathNone
	}, func() string {
		return fmt.Sprintf("path %+v, A's relay %+v", pathTo(ax, "node1.b"), a.Relay().LinkStats())
	})
	t.Logf("ax saw node1.b gone %v after it stopped", time.Since(gone))
}

// rawRelay opens a relay connection to to's server as from's server
// (its key, its static link at to), and returns the transport.
func rawRelay(t *testing.T, from, to *Cluster) *noise.Conn {
	t.Helper()
	return dialLinkRelay(t, from.serverKey, to.Key, to.URL)
}

// dialLinkRelay opens a relay connection (incarnation 0: a static link)
// to the server with key to at serverURL as the holder of server key
// from, and returns the transport.
func dialLinkRelay(t *testing.T, from key.MachinePrivate, to keys.MachinePublic, serverURL string) *noise.Conn {
	t.Helper()
	u, err := url.Parse(serverURL)
	check(t, err)
	msg1, finish, err := noise.Initiate(noise.ClientOptions{Machine: from, Server: tskey.ToMachine(to), Prologue: []byte(wire.LinkPrologue)})
	check(t, err)
	conn, err := net.Dial("tcp", u.Host)
	check(t, err)
	t.Cleanup(func() { conn.Close() })
	req := &http.Request{Method: http.MethodPost, URL: &url.URL{Path: wire.LinkPath}, Host: u.Host, ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{"Upgrade": {wire.LinkUpgradeProtocol}, "Connection": {"Upgrade"}, wire.HandshakeHeader: {base64.StdEncoding.EncodeToString(msg1)}}}
	check(t, req.Write(conn))
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	check(t, err)
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade: %s", resp.Status)
	}
	nc, err := finish(context.Background(), httpx.BufferedConn{Conn: conn, R: br})
	check(t, err)
	check(t, wire.WriteLinkRequest(nc, wire.RouteLinkRelay, wire.LinkFeedRequest{Versions: []int{wire.LinkRelayVersion}}))
	return nc
}
