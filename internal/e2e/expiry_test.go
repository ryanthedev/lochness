package e2e

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/node/adapters/keystore"
	nodecore "github.com/ryanthedev/lochness/internal/node/core"
	pclock "github.com/ryanthedev/lochness/internal/platform/clock"
	"github.com/ryanthedev/lochness/internal/platform/poll"
	"github.com/ryanthedev/lochness/internal/server/core"
)

// serverNode is node id's row on the running server.
func serverNode(t *testing.T, c *Cluster, id uint64) core.Node {
	t.Helper()
	ns, err := c.Server().ListNodes(context.Background())
	check(t, err)
	for _, n := range ns {
		if n.ID == id {
			return n
		}
	}
	t.Fatalf("node %d is not on the server", id)
	return core.Node{}
}

// peerKeys is node n's peers' node keys.
func peerKeys(n *Node) []keys.NodePublic {
	var out []keys.NodePublic
	for _, p := range n.Backend().Status().Peers {
		out = append(out, p.NodeKey)
	}
	return out
}

func staged(t *testing.T, n *Node) bool {
	t.Helper()
	_, err := os.Stat(filepath.Join(n.StateDir(), keystore.NodeNextFile))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

// waitPeerKey waits until n lists exactly one peer, with key k.
func waitPeerKey(t *testing.T, n *Node, k keys.NodePublic) {
	t.Helper()
	poll.Until(t, 10*time.Second, "the peer's new node key", func() bool {
		ks := peerKeys(n)
		return len(ks) == 1 && ks[0] == k
	}, func() string { return fmt.Sprint(peerKeys(n)) })
}

// DW-1.1, DW-1.11 (e2e): expiring a node drops it from its peer within
// 5 s and shows it the "key expired" warning; --force-reauth brings it
// back with the same ID and IP, a new node key and a fresh key expiry.
func TestP3_DW_1_1_ExpiryAndForceReauth(t *testing.T) {
	c := Start(t, Options{Nodes: 2, KeyExpiry: 24 * time.Hour})
	a, b := c.Node(0), c.Node(1)
	waitPeers(t, c, 1, 5*time.Second)
	ipA, ipB := selfIP(t, a), selfIP(t, b)
	mustPing(t, a, ipB)
	id, old := b.Backend().Status().Self.ID, b.NodeKey()

	check(t, c.Server().ExpireNode(context.Background(), id))
	poll.Until(t, 5*time.Second, "the expired node dropping out of its peer's netmap", func() bool {
		return len(a.Backend().Status().Peers) == 0
	}, func() string { return fmt.Sprintf("%+v", a.Backend().Status()) })
	poll.Until(t, 10*time.Second, "the key expired warning", func() bool {
		st := b.Backend().Status()
		return st.BackendState == localapi.StateNeedsAuthKey && strings.Contains(st.Warning, "node key expired")
	}, func() string { return fmt.Sprintf("%+v", b.Backend().Status()) })

	check(t, b.Backend().Up(context.Background(), nodecore.Prefs{ForceReauth: true, AuthKey: c.AuthKey}))
	waitPeers(t, c, 1, 10*time.Second)
	st := b.Backend().Status()
	if b.NodeKey() == old || st.Self.ID != id || selfIP(t, b) != ipB || staged(t, b) {
		t.Fatalf("after re-auth: key %v (old %v), id %d (want %d), ip %v (want %v), staged %v", b.NodeKey(), old, st.Self.ID, id, selfIP(t, b), ipB, staged(t, b))
	}
	if row := serverNode(t, c, id); row.NodeKey != b.NodeKey() || time.Until(row.KeyExpiry) < 23*time.Hour {
		t.Fatalf("server row %+v: want the new key and an expiry a day out", row)
	}
	waitPeerKey(t, a, b.NodeKey())
	mustPing(t, a, ipB)
	mustPing(t, b, ipA)
}

// DW-1.8 (e2e): a running node's --force-reauth swaps the key under a
// live data plane: with UDP blocked the pair keeps pinging through the
// relay, which admits the new key, and the peer sees the new key.
func TestP3_DW_1_8_RotationDataPlaneOverRelay(t *testing.T) {
	c := Start(t, Options{Nodes: 2, Listen: isolated})
	a, b := c.Node(0), c.Node(1)
	waitPeers(t, c, 1, 5*time.Second)
	ipA, ipB := selfIP(t, a), selfIP(t, b)
	mustPing(t, a, ipB)
	id, old := b.Backend().Status().Self.ID, b.NodeKey()

	check(t, b.Backend().Up(context.Background(), nodecore.Prefs{ForceReauth: true, AuthKey: c.AuthKey}))
	waitPeers(t, c, 1, 10*time.Second)
	if b.NodeKey() == old || b.Backend().Status().Self.ID != id || selfIP(t, b) != ipB {
		t.Fatalf("after rotation: key %v (old %v), status %+v", b.NodeKey(), old, b.Backend().Status().Self)
	}
	waitPeerKey(t, a, b.NodeKey())
	mustPing(t, a, ipB)
	mustPing(t, b, ipA)
	for _, n := range []*Node{a, b} {
		if p := peerPath(n); p.Kind != localapi.PathDERP {
			t.Fatalf("peer path %+v, want derp", p)
		}
	}
}

// startForceReauth runs b's --force-reauth Up on a goroutine (it hangs at
// a CrashAt point) and returns a wait for its end.
func startForceReauth(t *testing.T, c *Cluster, b *Node) func() {
	done := make(chan error, 1)
	go func() {
		done <- b.Backend().Up(context.Background(), nodecore.Prefs{ForceReauth: true, AuthKey: c.AuthKey})
	}()
	return func() {
		select {
		case err := <-done:
			t.Logf("the crashed up ended: %v", err)
		case <-time.After(10 * time.Second):
			t.Fatal("the crashed up did not end after the node closed")
		}
	}
}

func waitCrash(t *testing.T, hit <-chan struct{}) {
	t.Helper()
	select {
	case <-hit:
	case <-time.After(10 * time.Second):
		t.Fatal("the rotation never reached the fault point")
	}
}

// DW-1.8: a daemon stopped after node.next was written and before the
// server was asked restarts, probes the staged key (refused: the server
// holds the old one), rolls back and joins with the old key.
func TestP3_DW_1_8_CrashBeforeGrantRollsBack(t *testing.T) {
	c := Start(t, Options{Nodes: 2})
	waitPeers(t, c, 1, 5*time.Second)
	a, b := c.Node(0), c.Node(1)
	id, old := b.Backend().Status().Self.ID, b.NodeKey()
	hit := b.CrashAt(CrashAfterStage)
	ended := startForceReauth(t, c, b)
	waitCrash(t, hit)
	if !staged(t, b) || serverNode(t, c, id).NodeKey != old {
		t.Fatal("the fault point is not after the stage and before the grant")
	}
	b = c.Restart(1)
	ended()
	waitPeers(t, c, 1, 10*time.Second)
	if b.NodeKey() != old || staged(t, b) || serverNode(t, c, id).NodeKey != old {
		t.Fatalf("after restart: key %v, want the old %v; staged %v", b.NodeKey(), old, staged(t, b))
	}
	mustPing(t, a, selfIP(t, b))
}

// DW-1.13 (e2e): a daemon stopped after the server committed the new key
// and before node.next was renamed restarts, probes the staged key
// (granted), promotes it and joins with the same ID and IP and the new
// key, on a direct path.
func TestP3_DW_1_13_CrashAfterGrantPromotes(t *testing.T) {
	c := Start(t, Options{Nodes: 2})
	waitPeers(t, c, 1, 5*time.Second)
	a, b := c.Node(0), c.Node(1)
	id, ip, old := b.Backend().Status().Self.ID, selfIP(t, b), b.NodeKey()
	hit := b.CrashAt(CrashAfterGrant)
	ended := startForceReauth(t, c, b)
	waitCrash(t, hit)
	granted := serverNode(t, c, id).NodeKey
	if !staged(t, b) || granted == old || b.NodeKey() != old {
		t.Fatalf("the fault point is not after the grant and before the commit (server %v, node %v)", granted, b.NodeKey())
	}
	b = c.Restart(1)
	ended()
	waitPeers(t, c, 1, 10*time.Second)
	if b.NodeKey() != granted || staged(t, b) || b.Backend().Status().Self.ID != id || selfIP(t, b) != ip {
		t.Fatalf("after restart: key %v (server %v), staged %v, self %+v", b.NodeKey(), granted, staged(t, b), b.Backend().Status().Self)
	}
	if w := b.Backend().Status().Warning; w != "" {
		t.Fatalf("warning %q after a staged-key start", w)
	}
	waitPeerKey(t, a, granted)
	mustPing(t, a, ip)
	poll.Until(t, 10*time.Second, "a direct path", func() bool {
		return peerPath(a).Kind == localapi.PathDirect && peerPath(b).Kind == localapi.PathDirect
	}, func() string { return fmt.Sprintf("%+v / %+v", peerPath(a), peerPath(b)) })
}

// skewed is the real clock, off by d.
type skewed struct {
	pclock.Real
	d time.Duration
}

func (s skewed) Now() time.Time { return s.Real.Now().Add(s.d) }

// DW-1.2 (e2e): nodes whose clocks are a year ahead and a year behind
// join and ping under an hour of key lifetime, and an expiry still
// follows the server's clock.
func TestP3_DW_1_2_NodeClockSkew(t *testing.T) {
	const year = 365 * 24 * time.Hour
	c := Start(t, Options{Nodes: 2, KeyExpiry: time.Hour, NodeClock: func(i int) clock.Clock {
		return skewed{d: map[int]time.Duration{0: year, 1: -year}[i]}
	}})
	waitPeers(t, c, 1, 5*time.Second)
	a, b := c.Node(0), c.Node(1)
	mustPing(t, a, selfIP(t, b))
	mustPing(t, b, selfIP(t, a))
	check(t, c.Server().ExpireNode(context.Background(), b.Backend().Status().Self.ID))
	poll.Until(t, 5*time.Second, "the expired node dropping out", func() bool {
		return len(a.Backend().Status().Peers) == 0 && strings.Contains(b.Backend().Status().Warning, "node key expired")
	}, func() string { return fmt.Sprintf("%+v / %+v", a.Backend().Status(), b.Backend().Status()) })
}

// DW-1.3 (e2e): an ephemeral node that goes offline is deleted after the
// grace and drops out of its peer's netmap; one that reconnects keeps its
// ID (the reconnect inside the grace is timed in core's fake-clock test).
func TestP3_DW_1_3_EphemeralDeletedAfterGrace(t *testing.T) {
	const grace = time.Second
	c := Start(t, Options{Nodes: 1, EphemeralGrace: grace})
	key, _, err := c.Server().CreatePreAuthKey(context.Background(), core.PreAuthKeyOptions{Reusable: true, Ephemeral: true, Expiry: time.Hour})
	check(t, err)
	e := c.openNode(1, t.TempDir())
	c.nodes = append(c.nodes, e)
	check(t, e.Backend().Up(context.Background(), nodecore.Prefs{ServerURL: c.URL, AuthKey: key, Hostname: "eph"}))
	waitPeers(t, c, 1, 5*time.Second)
	id := e.Backend().Status().Self.ID
	if !serverNode(t, c, id).Ephemeral {
		t.Fatal("the node is not ephemeral")
	}
	e = c.Restart(1)
	waitPeers(t, c, 1, 5*time.Second)
	if e.Backend().Status().Self.ID != id {
		t.Fatal("a reconnecting ephemeral node lost its ID")
	}
	e.close()
	start := time.Now()
	poll.Until(t, 10*time.Second, "the ephemeral node's deletion", func() bool {
		ns, err := c.Server().ListNodes(context.Background())
		return err == nil && len(ns) == 1 && len(c.Node(0).Backend().Status().Peers) == 0
	}, func() string { return fmt.Sprintf("%+v", c.Node(0).Backend().Status()) })
	if d := time.Since(start); d < grace-100*time.Millisecond {
		t.Fatalf("deleted %v after going offline, before the %v grace", d, grace)
	}
}
