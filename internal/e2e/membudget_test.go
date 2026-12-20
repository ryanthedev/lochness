package e2e

// Bridge memory budgets, host tier (plan 4 Phase 5, DW-5.1): the bridge
// node's live heap after GC with 0 and with 200 netmap peers, against
// Tailscale's membudget budgets (startup <= 8 MiB, <= 64 KiB per peer).
// darwin's wireguard-go pools are uncapped, so this tier cannot show a
// pool stall; the iOS tier (make test-ios-heap) does that.

import (
	"context"
	"fmt"
	"runtime"
	"testing"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
)

// Host-tier budgets (MEMORY.md).
const (
	hostStartupBudget = 8 << 20
	hostPerPeerBudget = 64 << 10
)

// liveHeap is the live heap after two GCs (membudget_test.go does the
// same: the first GC may leave objects a finalizer frees).
func liveHeap() uint64 {
	var ms runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&ms)
	return ms.HeapAlloc
}

// fakeNode is a node registered on a server that never connects.
type fakeNode struct {
	ID uint64 `json:"id"`
	IP string `json:"ip"`
}

// registerFakes registers n nodes on c's server that never connect: they
// are offline peers in every netmap.
func registerFakes(t testing.TB, c *Cluster, n int) []fakeNode {
	t.Helper()
	var out []fakeNode
	for range n {
		f, err := registerFake(c)
		check(t, err)
		out = append(out, f)
	}
	return out
}

func registerFake(c *Cluster) (fakeNode, error) {
	resp, err := c.Server().Register(context.Background(), tskey.FromMachine(key.NewMachine().Public()), wire.RegisterRequest{
		NodeKey: tskey.FromNode(key.NewNode().Public()), DiscoKey: tskey.FromDisco(key.NewDisco().Public()), AuthKey: c.AuthKey, Hostname: "fake"})
	switch {
	case err != nil:
		return fakeNode{}, err
	case resp.Error != "" || len(resp.Addresses) == 0:
		return fakeNode{}, fmt.Errorf("registering a fake node: %+v", resp)
	}
	return fakeNode{ID: resp.NodeID, IP: resp.Addresses[0].Addr().String()}, nil
}

// DW-5.1: a bridge node's startup heap and per-peer marginal heap, each as
// a delta over the process before it started (the servers and their
// stores are already up), so the in-process servers are not counted.
func TestP4_DW_5_1_BridgeHeapHostTier(t *testing.T) {
	empty := Start(t, Options{})
	full := Start(t, Options{})
	const peers = 200
	registerFakes(t, full, peers)
	bn := newBridgeNode(t, empty)
	bn2 := newBridgeNode(t, full)
	base := liveHeap()

	h := bn.start(empty.URL, `,"auth_key":"`+empty.AuthKey+`"`)
	bn.waitRunning(h, 0)
	at0 := liveHeap()
	bn.stop(h)

	h = bn2.start(full.URL, `,"auth_key":"`+full.AuthKey+`"`)
	bn2.waitRunning(h, peers)
	at200 := liveHeap()
	bn2.stop(h)

	startup := int64(at0) - int64(base)
	perPeer := (int64(at200) - int64(at0)) / peers
	t.Logf("bridge heap: startup %d B (budget %d), at %d peers %d B over base, per peer %d B (budget %d)",
		startup, hostStartupBudget, peers, int64(at200)-int64(base), perPeer, hostPerPeerBudget)
	if startup > hostStartupBudget {
		t.Errorf("startup heap %d B over the %d B budget", startup, hostStartupBudget)
	}
	switch {
	case perPeer < 0:
		t.Logf("per-peer marginal below 0 (GC noise): not judged") // membudget_test.go:175-178
	case perPeer > hostPerPeerBudget:
		t.Errorf("per-peer heap %d B over the %d B budget", perPeer, hostPerPeerBudget)
	}
}
