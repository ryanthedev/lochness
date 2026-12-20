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
	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/batchconn"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/memnet"
	"github.com/ryanthedev/lochness/internal/platform/poll"
	"github.com/ryanthedev/lochness/internal/server/core"
)

// Plan 7 Phase 5: imported nodes have MagicDNS names, and relay-only
// keeps addresses on their own side. Two linked clusters whose nodes
// have no UDP path to each other (each on its own isolated network):
//   - ax resolves node1.b.<suffix> at its MagicDNS address to bx's IPv6
//     address (AAAA), and gets no A record for it; bx resolves
//     node1.a.<suffix> the same way
//   - before relay-only, each side's imported node carries endpoints
//     (the harness keeps loopback ones), and a CallMeMaybe forged by
//     B's side (sealed with bx's disco key, sent by a raw link client
//     holding B's server key) makes ax ping the address it names: the
//     attack the final review found
//   - A turns relay-only on for its link to B as the CLI does, from
//     another Service on the same store (the final review's finding 2:
//     the serving Service must notice the switch). Then B's import of
//     ax has no endpoints (A sends none), ax's view of bx has none (A
//     gives its nodes none), A's relay drops disco both ways (the
//     honest nodes' relayed pings: this pins derprelay's copy of the
//     disco magic to what nodes send), the same forged CallMeMaybe is
//     never accepted and ax pings the address no more, and the pair
//     still pings both ways through both relays with no disco between
//     them.
func TestP7_5_NamesAndRelayOnly(t *testing.T) {
	attacker := netip.MustParseAddrPort("198.51.100.66:41641")
	var probes atomic.Int32
	aNet := memnet.New()
	aNet.Tap(func(_, dst netip.AddrPort, _ []byte) {
		if dst == attacker {
			probes.Add(1)
		}
	})
	a := Start(t, Options{Nodes: 1, Listen: func(int) func(string, uint16) (batchconn.Conn, error) {
		return aNet.Host(netip.AddrFrom4([4]byte{127, 0, 0, 10}), netip.Addr{})
	}})
	b := Start(t, Options{Nodes: 1, Listen: isolated})
	ax, bx := a.Node(0), b.Node(0)
	tag(t, a, ax, "tag:shared")
	tag(t, b, bx, "tag:shared")
	check(t, a.LinkCLI("b", b, []string{"tag:shared"}, icmpRules("b")...))
	check(t, b.LinkCLI("a", a, []string{"tag:shared"}, icmpRules("a")...))
	waitPeerNamed(t, ax, "node1.b", true)
	waitPeerNamed(t, bx, "node1.a", true)
	axIP, bxIP := ownV6(t, ax), ownV6(t, bx)

	for _, c := range []struct {
		n    *Node
		svc  *Cluster
		name string
		want netip.Addr
	}{{ax, a, "node1.b.lochness.internal.", bxIP}, {bx, b, "node1.a.lochness.internal.", axIP}} {
		svc := serviceAddr(t, c.svc)
		poll.Until(t, 15*time.Second, "AAAA "+c.name, func() bool {
			rc, addrs, err := lookup(t, c.n, svc, c.name, dnsmessage.TypeAAAA)
			return err == nil && rc == dnsmessage.RCodeSuccess && slices.Equal(addrs, []netip.Addr{c.want})
		}, nil)
		rc, addrs, err := lookup(t, c.n, svc, c.name, dnsmessage.TypeA)
		if err != nil || rc != dnsmessage.RCodeSuccess || len(addrs) != 0 {
			t.Fatalf("A %s: %v %v %v, want NOERROR and no address", c.name, rc, addrs, err)
		}
	}

	endpoints := func() (bAtA, aAtB int) {
		for _, p := range ax.Backend().Status().Peers {
			if p.Name == "node1.b" {
				bAtA = len(p.Endpoints)
			}
		}
		for _, n := range b.Server().Imported("a") {
			aAtB += len(n.Endpoints)
		}
		return bAtA, aAtB
	}
	poll.Until(t, 15*time.Second, "endpoints on both imports before relay-only", func() bool { x, y := endpoints(); return x > 0 && y > 0 }, nil)

	// The forgery works while the link is not relay-only.
	nc := rawRelay(t, b, a)
	forge := func() {
		buf, err := wire.AppendLinkRelayFrame(nil, wire.LinkRelayFrame{Src: bx.NodeKey(), Dst: ax.NodeKey(),
			Payload: forgedCallMeMaybe(bx.keys.DiscoPrivate(), ax.keys.DiscoPrivate().Public(), attacker)})
		check(t, err)
		_, err = nc.Write(buf)
		check(t, err)
	}
	// (Repeated: ax takes at most one CallMeMaybe from bx per 2 s, and
	// bx sends its own.)
	poll.Until(t, 10*time.Second, "ax to ping the forged CallMeMaybe's address", func() bool { forge(); return probes.Load() > 0 },
		func() string { return fmt.Sprintf("A's relay %+v, ax %+v", a.Relay().LinkStats(), ax.paths.Stats()) })

	check(t, a.cliService(func(s *core.Service) error { return s.SetLinkRelayOnly(context.Background(), "b", true) }))
	poll.Until(t, 15*time.Second, "no endpoints either way once A's link is relay-only", func() bool { x, y := endpoints(); return x == 0 && y == 0 },
		func() string { x, y := endpoints(); return fmt.Sprintf("bx at ax: %d, ax at B: %d", x, y) })
	mustPing(t, ax, bxIP)
	mustPing(t, bx, axIP)
	poll.Until(t, 30*time.Second, "A's relay to drop the nodes' disco both ways", func() bool {
		s := a.Relay().LinkStats()
		return s.Disco > 0 && s.OutDisco > 0
	}, func() string { return fmt.Sprintf("A's relay %+v", a.Relay().LinkStats()) })

	// The same forgery, repeated past the node's CallMeMaybe spacing (2 s)
	// and its ping interval (5 s): every copy is dropped at A's relay, so
	// ax accepts none and pings the address no more (the relay-only
	// netmap cleared the entries it had accepted).
	before := a.Relay().LinkStats().Disco
	cmm, sent := ax.paths.Stats().CallMeMaybes, probes.Load()
	for range 24 {
		forge()
		time.Sleep(250 * time.Millisecond)
	}
	if d := a.Relay().LinkStats().Disco - before; d < 24 {
		t.Fatalf("A's relay dropped %d disco frames, want at least the 24 forged", d)
	}
	if got := ax.paths.Stats().CallMeMaybes; got != cmm {
		t.Fatalf("ax accepted %d CallMeMaybes over a relay-only link", got-cmm)
	}
	if n := probes.Load() - sent; n != 0 {
		t.Fatalf("ax pinged the forged address %d times over a relay-only link", n)
	}
	mustPing(t, ax, bxIP)
	mustPing(t, bx, axIP)
	if pa, pb := pathTo(ax, "node1.b"), pathTo(bx, "node1.a"); pa.Kind != localapi.PathDERP || pb.Kind != localapi.PathDERP {
		t.Fatalf("paths %+v and %+v, want derp on both", pa, pb)
	}
}

// forgedCallMeMaybe is a disco CallMeMaybe naming entries, from the
// holder of disco key from to the node holding to (tailscale.com/disco's
// layout: the magic, the sender's disco key, then a NaCl box of type 3,
// version 0 and each entry as 16 address bytes and a 2-byte port).
func forgedCallMeMaybe(from key.DiscoPrivate, to key.DiscoPublic, entries ...netip.AddrPort) []byte {
	msg := []byte{3, 0}
	for _, ap := range entries {
		a := ap.Addr().As16()
		msg = binary.BigEndian.AppendUint16(append(msg, a[:]...), ap.Port())
	}
	pkt := from.Public().AppendTo([]byte("TS\xf0\x9f\x92\xac"))
	return append(pkt, from.Shared(to).Seal(msg)...)
}
