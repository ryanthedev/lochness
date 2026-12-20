package e2e

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/platform/poll"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
	"github.com/ryanthedev/lochness/internal/server/core"
)

func ownV6(t *testing.T, n *Node) netip.Addr {
	t.Helper()
	for _, a := range n.Backend().Status().Self.Addresses {
		if a.Addr().Is6() {
			return a.Addr()
		}
	}
	t.Fatal("no IPv6 overlay address")
	return netip.Addr{}
}

// serveTCP6 is serveTCP on n's IPv6 overlay address.
func serveTCP6(t *testing.T, n *Node, port uint16) {
	t.Helper()
	l, err := n.Net().ListenTCPAddrPort(netip.AddrPortFrom(ownV6(t, n), port))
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

func tag(t *testing.T, c *Cluster, n *Node, tags ...string) {
	t.Helper()
	check(t, c.Server().SetNodeTags(t.Context(), n.Backend().Status().Self.ID, tags))
}

// hasPeer reports whether n lists a peer named name.
func hasPeer(n *Node, name string) bool {
	for _, p := range n.Backend().Status().Peers {
		if p.Name == name {
			return true
		}
	}
	return false
}

func waitPeerNamed(t *testing.T, n *Node, name string, want bool) {
	t.Helper()
	poll.Until(t, 15*time.Second, fmt.Sprintf("peer %s listed: %v", name, want), func() bool { return hasPeer(n, name) == want },
		func() string { return fmt.Sprint(peerKeys(n)) })
}

// DW-7.1 (two-cluster e2e): two servers, each with its own nodes, linked
// by `link add-static` on both sides from another process. A has an
// explicit allow-all policy (`*` -> `*`), B none: neither lets a linked
// node in (a local `*` never matches the link). The exported members
// ping each other over IPv6 both ways (each sees the other as
// NAME.link); an unexported member sees nothing of the other side, at
// any point. Each side's link rules decide what reaches its own nodes: a
// port either side does not allow is dropped there, whatever the other
// side allows (being a peer is not access). Removing the link on one
// side takes the peers out of both sides' netmaps.
func TestP7_1_TwoClusterLink(t *testing.T) {
	a := Start(t, Options{Nodes: 2})
	b := Start(t, Options{Nodes: 1})
	ax, ay, bx := a.Node(0), a.Node(1), b.Node(0)
	tag(t, a, ax, "tag:shared")
	tag(t, b, bx, "tag:shared")
	check(t, a.SetPolicyCLI(`{"rules":[{"src":["*"],"dst":["*"]}]}`))
	unexported := func(when string) {
		t.Helper()
		if hasPeer(ay, "node1.b") || hasPeer(bx, "node2.a") {
			t.Fatalf("%s: an unexported member and the other side see each other: %v %v", when, peerKeys(ay), peerKeys(bx))
		}
	}
	icmp := func(link string) core.LinkRule {
		return core.LinkRule{Src: []string{"link:" + link}, Dst: []string{"tag:shared"}, Proto: []string{"icmp"}}
	}
	// A lets b reach its shared nodes on 22; B lets a reach its shared
	// nodes on 80, and everything from them out (*).
	check(t, a.LinkCLI("b", b, []string{"tag:shared"}, icmp("b"),
		core.LinkRule{Src: []string{"link:b"}, Dst: []string{"tag:shared"}, Ports: []string{"22"}, Proto: []string{"tcp"}},
		core.LinkRule{Src: []string{"tag:shared"}, Dst: []string{"link:b"}}))
	check(t, b.LinkCLI("a", a, []string{"tag:shared"}, icmp("a"),
		core.LinkRule{Src: []string{"link:a"}, Dst: []string{"tag:shared"}, Ports: []string{"80"}, Proto: []string{"tcp"}},
		core.LinkRule{Src: []string{"*"}, Dst: []string{"link:a"}}))
	waitPeerNamed(t, ax, "node1.b", true)
	waitPeerNamed(t, bx, "node1.a", true)
	unexported("once the link is up")
	axIP, bxIP := ownV6(t, ax), ownV6(t, bx)
	mustPing(t, ax, bxIP)
	mustPing(t, bx, axIP)
	unexported("after the pings") // both netmaps have settled with the link
	for _, p := range []uint16{22, 80} {
		serveTCP6(t, ax, p)
		serveTCP6(t, bx, p)
	}
	mustDial(t, ax, bxIP, 80, 15*time.Second) // B allows 80
	mustDial(t, bx, axIP, 22, 15*time.Second) // A allows 22
	mustDrop(t, ax, bxIP, 22, 10*time.Second) // B does not allow 22, though A's side lets ax out
	mustDrop(t, bx, axIP, 80, 10*time.Second) // A does not allow 80 (its "*" -> "*" does not cover the link), though B lets bx out to everything
	// A widens its rule: 80 now reaches ax too.
	check(t, a.LinkRuleCLI("b", core.LinkRule{Src: []string{"link:b"}, Dst: []string{"tag:shared"}, Ports: []string{"80"}}))
	mustDial(t, bx, axIP, 80, 15*time.Second)
	unexported("after the rule change")

	check(t, a.RemoveLinkCLI("b"))
	waitPeerNamed(t, ax, "node1.b", false)
	waitPeerNamed(t, bx, "node1.a", false)
}

// icmpRules: each side lets the link ping its tag:shared nodes and lets
// them out to the link.
func icmpRules(link string) []core.LinkRule {
	return []core.LinkRule{{Src: []string{"link:" + link}, Dst: []string{"tag:shared"}, Proto: []string{"icmp"}},
		{Src: []string{"tag:shared"}, Dst: []string{"link:" + link}}}
}

// invitePair links a (as "b") and b (as "a") with an invite: a invites,
// b accepts with --confirm (active on b), a confirms b's key; each
// exports tag:shared (node 0 on each side carries it) and allows ICMP.
// It returns once both sides imported the other's node.
func invitePair(t *testing.T, a, b *Cluster) {
	t.Helper()
	tag(t, a, a.Node(0), "tag:shared")
	tag(t, b, b.Node(0), "tag:shared")
	code, err := a.InviteCLI("b", keys.MachinePublic{})
	check(t, err)
	check(t, b.AcceptCLI(code, "a", true))
	check(t, a.LinkSetupCLI("b", []string{"tag:shared"}, icmpRules("b")...))
	check(t, b.LinkSetupCLI("a", []string{"tag:shared"}, icmpRules("a")...))
	check(t, a.ConfirmCLI("b", b.Key))
	waitImported(t, a, "b", 1, 15*time.Second)
	waitImported(t, b, "a", 1, 15*time.Second)
}

// waitImported waits until c's server imports n nodes over link name.
func waitImported(t *testing.T, c *Cluster, name string, n int, within time.Duration) {
	t.Helper()
	poll.Until(t, within, fmt.Sprintf("%d nodes imported over %s", n, name), func() bool { return len(c.Server().Imported(name)) == n },
		func() string { return fmt.Sprint(c.Server().Imported(name)) })
}

// DW-7.2 (invite, confirm, unlink from either side): two clusters linked
// by an invite. While a has not confirmed b's key, the link is pending
// there and nothing crosses either way (b is active, but a serves it
// nothing and dials nothing). Once confirmed the exported members ping
// over IPv6 both ways. Removing the link on one side takes the peers out
// of both servers' netmaps within 2 s (the servers' imports, which the
// netmaps are built from), and then out of the nodes'.
func TestP7_2_InviteLinkAndUnlink(t *testing.T) {
	for _, from := range []string{"inviter", "accepter"} {
		t.Run("unlink by the "+from, func(t *testing.T) {
			a := Start(t, Options{Nodes: 1})
			b := Start(t, Options{Nodes: 1})
			ax, bx := a.Node(0), b.Node(0)
			tag(t, a, ax, "tag:shared")
			tag(t, b, bx, "tag:shared")
			code, err := a.InviteCLI("b", keys.MachinePublic{})
			check(t, err)
			check(t, b.AcceptCLI(code, "a", true))
			check(t, a.LinkSetupCLI("b", []string{"tag:shared"}, icmpRules("b")...))
			check(t, b.LinkSetupCLI("a", []string{"tag:shared"}, icmpRules("a")...))
			links, err := a.LinksCLI()
			check(t, err)
			if len(links) != 1 || !links[0].Pending || links[0].PeerKey != b.Key {
				t.Fatalf("a's links before confirming: %+v", links)
			}
			// Pending on a: nothing crosses (b dials and is refused; a
			// does not dial).
			time.Sleep(3 * time.Second)
			if a.Server().Imported("b") != nil || b.Server().Imported("a") != nil || hasPeer(ax, "node1.b") || hasPeer(bx, "node1.a") {
				t.Fatalf("a pending link exchanged: a %v, b %v", a.Server().Imported("b"), b.Server().Imported("a"))
			}
			check(t, a.ConfirmCLI("b", b.Key))
			waitImported(t, a, "b", 1, 15*time.Second)
			waitImported(t, b, "a", 1, 15*time.Second)
			waitPeerNamed(t, ax, "node1.b", true)
			waitPeerNamed(t, bx, "node1.a", true)
			mustPing(t, ax, ownV6(t, bx))
			mustPing(t, bx, ownV6(t, ax))

			start := time.Now()
			if from == "inviter" {
				check(t, a.RemoveLinkCLI("b"))
			} else {
				check(t, b.RemoveLinkCLI("a"))
			}
			poll.Until(t, 2*time.Second, "both servers to drop the other's nodes", func() bool {
				return a.Server().Imported("b") == nil && b.Server().Imported("a") == nil
			}, func() string { return fmt.Sprint(a.Server().Imported("b"), b.Server().Imported("a")) })
			t.Logf("unlinked by the %s: both servers dropped the peers in %v", from, time.Since(start).Round(time.Millisecond))
			waitPeerNamed(t, ax, "node1.b", false)
			waitPeerNamed(t, bx, "node1.a", false)
		})
	}
}

// DW-7.2 (stolen code, T7): an attacker's server accepts alice's code
// before bob does. Bob's accept fails with "already used" (the alarm);
// alice's link is pending with the attacker's key, which is not the key
// bob sends her, so she does not confirm it; nothing crosses meanwhile.
func TestP7_2_StolenCode(t *testing.T) {
	alice := Start(t, Options{Nodes: 1})
	bob := Start(t, Options{Nodes: 1})
	mallory := Start(t, Options{Nodes: 1})
	tag(t, alice, alice.Node(0), "tag:shared")
	tag(t, mallory, mallory.Node(0), "tag:shared")
	code, err := alice.InviteCLI("bob", keys.MachinePublic{})
	check(t, err)
	check(t, mallory.AcceptCLI(code, "alice", true))
	check(t, alice.LinkSetupCLI("bob", []string{"tag:shared"}, icmpRules("bob")...))
	check(t, mallory.LinkSetupCLI("alice", []string{"tag:shared"}, icmpRules("alice")...))
	err = bob.AcceptCLI(code, "alice", true)
	if err == nil || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("bob's accept: %v", err)
	}
	links, err := alice.LinksCLI()
	check(t, err)
	if len(links) != 1 || links[0].Name != "bob" || !links[0].Pending || links[0].PeerKey != mallory.Key || links[0].PeerKey == bob.Key {
		t.Fatalf("alice's links: %+v (mallory %s, bob %s)", links, mallory.Key, bob.Key)
	}
	if err := alice.ConfirmCLI("bob", bob.Key); err == nil || !strings.Contains(err.Error(), "do not confirm") {
		t.Fatalf("confirming with bob's key: %v", err)
	}
	if bl, _ := bob.LinksCLI(); len(bl) != 0 {
		t.Fatalf("bob stored a link: %+v", bl)
	}
	time.Sleep(3 * time.Second)
	if alice.Server().Imported("bob") != nil || mallory.Server().Imported("alice") != nil || hasPeer(mallory.Node(0), "node1.alice") {
		t.Fatalf("the pending link exchanged: %v %v", alice.Server().Imported("bob"), mallory.Server().Imported("alice"))
	}
}

// DW-7.2 (wrong key in the code, T8): a code whose server key is not the
// server at its URL fails the handshake; nothing is written on either
// side (no link; the invite stays unused).
func TestP7_2_WrongKeyInCode(t *testing.T) {
	a := Start(t, Options{})
	b := Start(t, Options{})
	code, err := a.InviteCLI("b", keys.MachinePublic{})
	check(t, err)
	code.ServerKey = tskey.FromMachine(key.NewMachine().Public())
	if err := b.AcceptCLI(code, "a", false); err == nil || !strings.Contains(err.Error(), "does not hold the code's key") {
		t.Fatalf("accept: %v", err)
	}
	al, err := a.LinksCLI()
	check(t, err)
	bl, err := b.LinksCLI()
	check(t, err)
	is, err := a.InvitesCLI()
	check(t, err)
	if len(al) != 0 || len(bl) != 0 || len(is) != 1 || is[0].Used {
		t.Fatalf("links a %+v, b %+v, invites %+v", al, bl, is)
	}
}

// DW-7.2 (importer restart during an outage, T17): b's server goes down;
// a keeps b's nodes, also across a restart of its own server (they come
// back from its store), until the stale TTL from the last contact, then
// drops them.
func TestP7_2_ImporterRestartKeepsUntilTTL(t *testing.T) {
	const ttl = 8 * time.Second
	a := Start(t, Options{Nodes: 1, LinkStaleTTL: ttl})
	b := Start(t, Options{Nodes: 2})
	invitePair(t, a, b)
	ax := a.Node(0)
	waitPeerNamed(t, ax, "node1.b", true)
	// A fresh contact: b exports one more node (a snapshot crosses).
	tag(t, b, b.Node(1), "tag:shared")
	waitImported(t, a, "b", 2, 15*time.Second)
	contact := time.Now()
	b.StopServer()
	a.RestartServer()
	poll.Until(t, 2*time.Second, "a's restarted server to load b's nodes", func() bool { return len(a.Server().Imported("b")) == 2 }, nil)
	if time.Since(contact) >= ttl-time.Second {
		t.Fatalf("the restart took %v; the test needs it well under the TTL", time.Since(contact))
	}
	waitPeerNamed(t, ax, "node1.b", true)
	poll.Until(t, ttl+5*time.Second, "the TTL to drop b's nodes", func() bool { return a.Server().Imported("b") == nil }, nil)
	if gone := time.Since(contact); gone < ttl-time.Second {
		t.Fatalf("dropped %v after the last contact, before the TTL (%v)", gone, ttl)
	}
	waitPeerNamed(t, ax, "node1.b", false)
	b.StartServer()
}
