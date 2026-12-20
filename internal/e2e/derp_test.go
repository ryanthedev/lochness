package e2e

import (
	"context"
	"errors"
	"testing"
	"time"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/adapters/control"
	nodecore "github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
	"github.com/ryanthedev/lochness/internal/server/adapters/derprelay/derptest"
)

// relayNode is a machine registered over the real control channel that
// has no map stream; its node key can connect to the relay.
type relayNode struct {
	id      uint64
	nodeKey key.NodePrivate
	client  nodecore.ControlClient
}

func registerRelayNode(t *testing.T, c *Cluster) relayNode {
	t.Helper()
	conn := control.New(control.Options{Machine: key.NewMachine(), Logf: t.Logf})
	url, err := conn.CanonicalURL(c.URL)
	if err != nil {
		t.Fatal(err)
	}
	cl := conn.Client(url, c.Key)
	nk := key.NewNode()
	r, err := cl.Register(t.Context(), wire.RegisterRequest{DiscoKey: testDisco, NodeKey: tskey.FromNode(nk.Public()), AuthKey: c.AuthKey, Hostname: "relay-node"})
	if err != nil || !r.Authorized {
		t.Fatalf("register: %+v %v", r, err)
	}
	return relayNode{id: r.NodeID, nodeKey: nk, client: cl}
}

// dialRelay connects k to the cluster's relay and returns the admission
// verdict.
func dialRelay(t *testing.T, c *Cluster, k key.NodePrivate) (*derptest.Client, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	dc, err := derptest.Dial(ctx, c.DERPURL, k)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dc.Close() })
	return dc, dc.Admitted()
}

// DW-3.1 (end to end): nodes registered with the server are admitted by
// its relay and exchange a packet; an unregistered key is refused.
func TestDW_3_1_RelayAdmitsRegisteredNodes(t *testing.T) {
	c := Start(t, Options{})
	a, b := registerRelayNode(t, c), registerRelayNode(t, c)
	ca, err := dialRelay(t, c, a.nodeKey)
	if err != nil {
		t.Fatalf("registered node refused: %v", err)
	}
	cb, err := dialRelay(t, c, b.nodeKey)
	if err != nil {
		t.Fatalf("registered node refused: %v", err)
	}
	if err := ca.Send(b.nodeKey.Public(), []byte("via relay")); err != nil {
		t.Fatal(err)
	}
	if src, data, err := cb.RecvPacket(); err != nil || src != a.nodeKey.Public() || string(data) != "via relay" {
		t.Fatalf("received %v %q %v", src, data, err)
	}
	if _, err := dialRelay(t, c, key.NewNode()); err == nil {
		t.Fatal("unregistered key admitted")
	}
}

// DW-3.2: an in-process DeleteNode closes the node's relay connection
// within 1 s, and its reconnect is refused.
func TestDW_3_2_DeleteNodeInProcess(t *testing.T) {
	c := Start(t, Options{})
	n := registerRelayNode(t, c)
	dc, err := dialRelay(t, c, n.nodeKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Server().DeleteNode(t.Context(), n.id); err != nil {
		t.Fatal(err)
	}
	took, err := dc.WaitClosed(time.Second)
	if err != nil {
		t.Fatalf("relay connection open 1 s after DeleteNode: %v", err)
	}
	t.Logf("in-process delete closed the relay connection after %v", took)
	if _, err := dialRelay(t, c, n.nodeKey); err == nil {
		t.Fatal("deleted node reconnected to the relay")
	}
}

// DW-3.2: `lochness-server nodes delete` from a separate process closes
// the relay connection of a node with no control stream within the
// generation poll interval + 1 s (2 s).
func TestDW_3_2_CLIDeleteEvicts(t *testing.T) {
	c := Start(t, Options{})
	n := registerRelayNode(t, c)
	keep := registerRelayNode(t, c)
	dc, err := dialRelay(t, c, n.nodeKey)
	if err != nil {
		t.Fatal(err)
	}
	other, err := dialRelay(t, c, keep.nodeKey)
	if err != nil {
		t.Fatal(err)
	}
	if streams := c.Server().Streams(); len(streams) != 0 {
		t.Fatalf("streams %v; the node must have none", streams)
	}
	c.DeleteNodeCLI(n.id)
	took, err := dc.WaitClosed(2 * time.Second)
	if err != nil {
		t.Fatalf("relay connection open 2 s after the CLI delete: %v", err)
	}
	t.Logf("CLI delete closed the relay connection after %v", took)
	if _, err := other.WaitClosed(100 * time.Millisecond); !errors.Is(err, derptest.ErrStillOpen) {
		t.Fatal("another node's relay connection was closed")
	}
	if _, err := dialRelay(t, c, n.nodeKey); err == nil {
		t.Fatal("deleted node reconnected to the relay")
	}
}

// DW-3.4 (end to end): every netmap over the control channel, one-shot
// and streamed, carries the DERP map with the relay's key; a HomeDERP
// from an authorized map call reaches the peers; one naming another
// machine's node key is refused and records nothing.
func TestDW_3_4_NetmapsCarryDERPMap(t *testing.T) {
	c := Start(t, Options{})
	a, b := registerRelayNode(t, c), registerRelayNode(t, c)
	wantKey := tskey.FromNode(c.DERPKey().Public())
	checkMap := func(what string, m *wire.MapResponse) {
		t.Helper()
		r, ok := m.DERPMap.Regions[900]
		if !ok || len(r.Nodes) != 1 || r.Nodes[0].PublicKey != wantKey || r.Nodes[0].Port == 0 {
			t.Fatalf("%s: DERP map %+v, want region 900 with key %v", what, m.DERPMap, wantKey)
		}
	}
	var nm *wire.MapResponse
	req := wire.MapRequest{DiscoKey: testDisco, NodeKey: tskey.FromNode(a.nodeKey.Public()), HomeDERP: 900}
	if err := a.client.Map(t.Context(), req, func(m *wire.MapResponse) error { nm = m; return nil }); err != nil {
		t.Fatal(err)
	}
	checkMap("one-shot", nm)
	// b's map call naming a's node key is refused; a's HomeDERP stays.
	err := b.client.Map(t.Context(), wire.MapRequest{DiscoKey: testDisco, NodeKey: tskey.FromNode(a.nodeKey.Public()), HomeDERP: 0},
		func(*wire.MapResponse) error { return nil })
	if err == nil {
		t.Fatal("map call with another machine's node key accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	got := make(chan *wire.MapResponse, 4)
	go b.client.Map(ctx, wire.MapRequest{DiscoKey: testDisco, NodeKey: tskey.FromNode(b.nodeKey.Public()), Stream: true}, func(m *wire.MapResponse) error {
		if !m.KeepAlive {
			got <- m
		}
		return nil
	})
	select {
	case m := <-got:
		checkMap("stream", m)
		var peer wire.Node
		for _, p := range m.Peers {
			if p.NodeKey == tskey.FromNode(a.nodeKey.Public()) {
				peer = p
			}
		}
		if peer.HomeDERP != 900 {
			t.Fatalf("peer's home DERP %d, want 900", peer.HomeDERP)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no netmap on the stream")
	}
	ns, err := c.Server().ListNodes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range ns {
		if n.NodeKey == tskey.FromNode(a.nodeKey.Public()) && n.HomeDERP != 900 {
			t.Fatalf("stored home DERP %d after the refused call", n.HomeDERP)
		}
	}
}

// After RestartServer the relay is back on the same key and admits the
// nodes again (Relay.Close frees the key for the new instance).
func TestRelayAfterServerRestart(t *testing.T) {
	c := Start(t, Options{})
	n := registerRelayNode(t, c)
	dc, err := dialRelay(t, c, n.nodeKey)
	if err != nil {
		t.Fatal(err)
	}
	c.RestartServer()
	if _, err := dc.WaitClosed(time.Second); err != nil {
		t.Fatalf("relay connection survived the server restart: %v", err)
	}
	if _, err := dialRelay(t, c, n.nodeKey); err != nil {
		t.Fatalf("node refused by the restarted relay: %v", err)
	}
	if c.Relay().PublicKey() != tskey.FromNode(c.DERPKey().Public()) {
		t.Fatal("restarted relay on another key")
	}
}
