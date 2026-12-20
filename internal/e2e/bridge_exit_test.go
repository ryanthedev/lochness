package e2e

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/ryanthedev/lochness/internal/kernel/netaddr"
	"github.com/ryanthedev/lochness/internal/node/adapters/dns"
	nodecore "github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/poll"
)

// bridgeQueries numbers the bridge's DNS queries (IDs from 0x9001).
var bridgeQueries atomic.Uint32

// query writes a DNS query for name from src to svc:53 on the bridge
// node's TUN, as the phone's resolver would, and returns the answer's
// rcode, addresses and size (ok false: none within timeout).
func (bn *bridgeNode) query(src, svc netip.Addr, name string, timeout time.Duration) (rcode dnsmessage.RCode, addrs []netip.Addr, size int, ok bool) {
	bn.t.Helper()
	id := uint16(0x9000 + bridgeQueries.Add(1))
	c := bn.tuns.current()
	deadline := time.After(timeout)
	select {
	case c.ch.Outbound <- udpPacket(src, svc, 40000+id%1000, 53, dnsQuery(bn.t, id, name, dnsmessage.TypeA)):
	case <-deadline:
		bn.t.Fatal("the bridge's TUN read no packet")
	}
	for {
		select {
		case p := <-c.replies:
			if len(p) < 30 || p[9] != 17 || netip.AddrFrom4([4]byte(p[12:16])) != svc || binary.BigEndian.Uint16(p[28:30]) != id {
				continue
			}
			rcode, addrs = dnsAnswers(bn.t, p[28:])
			return rcode, addrs, len(p) - 28, true
		case <-deadline:
			return 0, nil, 0, false
		}
	}
}

// send writes one UDP packet from src to dst on the bridge node's TUN.
func (bn *bridgeNode) send(src, dst netip.Addr) {
	bn.t.Helper()
	select {
	case bn.tuns.current().ch.Outbound <- udpPacket(src, dst, 40999, 443, []byte("lochness-internet")):
	case <-time.After(10 * time.Second):
		bn.t.Fatal("the bridge's TUN read no packet")
	}
}

// DW-9.2 (e2e): the bridge node, using exit node E (a netstack node with
// an approved exit offer whose DNS endpoint answers from its fake
// upstream), resolves E's tailnet name through the intercept on its TUN
// (an answer within the 1232-byte EDNS0 limit) and a name outside the
// tailnet through E. With E's offer revoked (the exit node removed, still
// chosen) a packet to an internet address is dropped for no peer and
// counted (bridge.no_peer_dropped; with E present it was not), and a
// name outside the tailnet gets SERVFAIL with no upstream asked. The
// bridge's filter runs with MaxFlows 1024.
func TestP4_DW_9_2_BridgeExitNode(t *testing.T) {
	answer, internet := netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("203.0.113.9")
	up := newFakeUpstream(t, answer)
	c := Start(t, Options{Nodes: 1, HostResolvers: []netip.Addr{hostResolver}, DNSDial: up.dial})
	e := c.Node(0)
	yes := true
	check(t, e.Backend().Up(context.Background(), nodecore.Prefs{AdvertiseExitNode: &yes}))
	eid, ename := e.Backend().Status().Self.ID, e.Backend().Status().Self.Name
	poll.Until(t, 10*time.Second, "E's exit offer at the server", func() bool {
		rs, err := c.Server().ListRoutes(context.Background())
		return err == nil && len(rs) == 1 && len(rs[0].Routes) == 2
	}, nil)
	check(t, c.Server().ApproveRoutes(context.Background(), eid, []netip.Prefix{netaddr.DefaultRouteV4}))
	svc := serviceAddr(t, c)

	bn := newBridgeNode(t, c)
	h := bn.start(c.URL, fmt.Sprintf(`,"auth_key":%q,"exit_node":%q`, c.AuthKey, ename))
	st := bn.waitFor(h, "the bridge Running with E as its exit node", func(st bridgeStatus) bool {
		return st.BackendState == "Running" && len(st.Peers) == 1 && len(st.Peers[0].Routes) == 2 && st.Bridge.TUNAttached && st.Bridge.SettingsApplied
	})
	if st.Bridge.FilterMaxFlows != 1024 || st.Bridge.ExitNodeError != "" {
		t.Fatalf("bridge %+v", st.Bridge)
	}
	self := v4(t, st.Self.Addresses)

	// The tailnet name, answered locally on the TUN.
	rcode, got, size, ok := bn.query(self, svc, ename+".lochness.internal.", 10*time.Second)
	if want := addrsOf(e.Backend().Status().Self.Addresses)[:1]; !ok || rcode != dnsmessage.RCodeSuccess || !slices.Equal(got, want) || size > dns.MaxUDPSize {
		t.Fatalf("tailnet name: ok %v rcode %v %v (%d bytes), want %v", ok, rcode, got, size, want)
	}
	// A name outside the tailnet, through E's DNS endpoint.
	poll.Until(t, 15*time.Second, "example.com through E", func() bool {
		rcode, got, _, ok = bn.query(self, svc, "example.com.", time.Second)
		return ok && rcode == dnsmessage.RCodeSuccess && slices.Equal(got, []netip.Addr{answer})
	}, func() string { return fmt.Sprintf("rcode %v %v, E dns %+v", rcode, got, e.DNSStats()) })
	if up.got.Load() == 0 || e.DNSStats().ExitServed == 0 {
		t.Fatalf("E's upstream %d queries, E dns %+v", up.got.Load(), e.DNSStats())
	}
	// An internet packet with E present goes to E: not counted.
	before := bn.status(h).Bridge.NoPeerDropped
	bn.send(self, internet)
	bn.mustPing(self, v4(t, e.Backend().Status().Self.Addresses)) // the device has read the packet before the ping
	if n := bn.status(h).Bridge.NoPeerDropped; n != before {
		t.Fatalf("with E present, %d packets counted as dropped for no peer", n-before)
	}

	// E's offer revoked: still chosen, now missing.
	check(t, c.Server().RevokeRoutes(context.Background(), eid, []netip.Prefix{netaddr.DefaultRouteV4}))
	bn.waitFor(h, "E's offer gone at the bridge", func(st bridgeStatus) bool { return len(st.Peers) == 1 && len(st.Peers[0].Routes) == 0 })
	bn.send(self, internet)
	bn.mustPing(self, v4(t, e.Backend().Status().Self.Addresses))
	if n := bn.status(h).Bridge.NoPeerDropped; n != before+1 {
		t.Fatalf("with E missing, no_peer_dropped %d, want %d", n, before+1)
	}
	asked := up.got.Load()
	for range 3 {
		if rcode, got, _, ok := bn.query(self, svc, "down.example.", 5*time.Second); !ok || rcode != dnsmessage.RCodeServerFailure {
			t.Fatalf("with E missing: ok %v rcode %v %v, want SERVFAIL", ok, rcode, got)
		}
	}
	if n := up.got.Load(); n != asked {
		t.Fatalf("with E missing the upstream was asked %d times", n-asked)
	}
	if st := bn.status(h); len(st.Warnings) == 0 {
		t.Fatalf("no warning for the missing exit node: %+v", st.Status)
	}
}

// Plan 4 row 89 (lead ruling, e2e): a new exit node no peer offers, with
// none stored, keeps the bridge Running for the tailnet (a peer still
// answers) but blocks the internet: an internet packet is dropped for no
// peer and counted, and a name outside the tailnet gets SERVFAIL; the
// status says so in the lead's words.
func TestP4_Row89_BridgeRefusedExitBlocks(t *testing.T) {
	c := Start(t, Options{Nodes: 1})
	svc := serviceAddr(t, c)
	bn := newBridgeNode(t, c)
	h := bn.start(c.URL, fmt.Sprintf(`,"auth_key":%q,"exit_node":"nobody"`, c.AuthKey))
	st := bn.waitFor(h, "the bridge Running with the refused exit node", func(st bridgeStatus) bool {
		return st.BackendState == "Running" && len(st.Peers) == 1 && st.Bridge.SettingsApplied && st.Bridge.ExitNodeError != ""
	})
	if want := "Exit node nobody refused: " + nodecore.ErrExitNodeUnknown.Error() + ". Internet is blocked until you pick another exit node or turn it off."; st.Bridge.ExitNodeError != want {
		t.Fatalf("exit_node_error %q", st.Bridge.ExitNodeError)
	}
	self, peer := v4(t, st.Self.Addresses), v4(t, st.Peers[0].Addresses)
	before := st.Bridge.NoPeerDropped
	bn.send(self, netip.MustParseAddr("203.0.113.9"))
	bn.mustPing(self, peer) // the tailnet still works; the device has read the packet before the ping
	if n := bn.status(h).Bridge.NoPeerDropped; n != before+1 {
		t.Fatalf("no_peer_dropped %d, want %d", n, before+1)
	}
	if rcode, got, _, ok := bn.query(self, svc, "example.com.", 5*time.Second); !ok || rcode != dnsmessage.RCodeServerFailure {
		t.Fatalf("a name outside the tailnet: ok %v rcode %v %v, want SERVFAIL", ok, rcode, got)
	}
}

// DW-9.2: lc_resolve's path (Bridge.Resolve) answers a peer by full and
// short name from the same records.
func TestP4_DW_9_2_BridgeResolvesPeer(t *testing.T) {
	c := Start(t, Options{Nodes: 1})
	bn := newBridgeNode(t, c)
	h := bn.start(c.URL, `,"auth_key":"`+c.AuthKey+`"`)
	peer := bn.waitRunning(h, 1).Peers[0]
	want := fmt.Sprintf(`{"v":1,"name":"%s.lochness.internal","addrs":[%q`, peer.Name, addrsOf(peer.Addresses)[0])
	for _, name := range []string{peer.Name, peer.Name + ".lochness.internal"} {
		var js []byte
		poll.Until(t, 10*time.Second, "resolve "+name, func() bool {
			var err error
			js, err = bn.b.Resolve(h, name)
			return err == nil && len(js) >= len(want) && string(js[:len(want)]) == want
		}, func() string { return string(js) })
	}
}
