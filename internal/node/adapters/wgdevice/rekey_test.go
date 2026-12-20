package wgdevice

import (
	"encoding/hex"
	"strings"
	"sync/atomic"
	"testing"

	"go4.org/mem"
	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/node/adapters/wgdevice/netstackdev"
	"github.com/ryanthedev/lochness/internal/node/core"
)

// rotKey is a node key holder a rotation swaps (keystore's role).
type rotKey struct {
	p atomic.Pointer[key.NodePrivate]
}

func (r *rotKey) NodePrivate() key.NodePrivate { return *r.p.Load() }

func (r *rotKey) swap() keys.NodePublic {
	k := key.NewNode()
	r.p.Store(&k)
	return keys.NodePublicFromRaw32(k.Public().Raw32())
}

// devicePublic is the public half of the private key the device holds.
func (n *meshNode) devicePublic() keys.NodePublic {
	n.t.Helper()
	n.dev.mu.Lock()
	dump, err := n.dev.dev.IpcGet()
	n.dev.mu.Unlock()
	if err != nil {
		n.t.Fatal(err)
	}
	for line := range strings.Lines(dump) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "private_key="); ok {
			raw, err := hex.DecodeString(v)
			if err != nil || len(raw) != 32 {
				n.t.Fatal("bad private_key in the dump")
			}
			k := key.NodePrivateFromRaw32(mem.B(raw))
			return keys.NodePublicFromRaw32(k.Public().Raw32())
		}
	}
	n.t.Fatal("no private_key in the dump")
	return keys.NodePublic{}
}

// DW-1.8 (data plane, real wireguard-go on netstack): after a rotation
// the device holds the new private key (its public half is the new node
// key) with its peers kept, and traffic flows again once the peer knows
// the new key.
func TestP3_DW_1_8_RotationKeepsPeers(t *testing.T) {
	rk := &rotKey{}
	oldKey := rk.swap()
	stack := new(netstackdev.Stack)
	dev, err := New(Options{TUN: Userspace, NewStackTUN: stack.NewTUN, Keys: rk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dev.Close() })
	a := &meshNode{t: t, key: rk.NodePrivate(), dev: dev, stack: stack}
	a.cfg.Addresses = append(a.cfg.Addresses, selfV4)
	a.cfg.NodeKey = oldKey
	a.apply()
	b := newMeshNode(t, "100.64.0.2/32")
	connect(a, b)
	a.mustPing(b.addr(0))

	newKey := rk.swap()
	a.key, a.cfg.NodeKey = rk.NodePrivate(), newKey
	a.apply()
	if got := a.devicePublic(); got != newKey {
		t.Fatalf("device public key %v, want the new node key %v", got, newKey)
	}
	if _, _, ok := a.handshake(b.nodeKey()); !ok {
		t.Fatal("peer b dropped by the key change")
	}
	b.cfg.Peers = []core.PeerConfig{a.asPeer()} // the netmap names a's new key
	b.apply()
	a.mustPing(b.addr(0))
	b.mustPing(a.addr(0))
}

// The key change is a delta (no replace_peers) carrying only the new
// private key when nothing else changed; a config naming a key the
// identity does not hold is refused; a zero NodeKey (static peers) is not
// checked.
func TestP3_DW_1_8_KeyChangeDelta(t *testing.T) {
	rk := &rotKey{}
	k0 := rk.swap()
	h := newHarness(t, Options{TUN: "lochness0", Keys: rk})
	cfg := cfgWith(peerB)
	cfg.NodeKey = k0
	if err := h.dev.Apply(bg, cfg); err != nil {
		t.Fatal(err)
	}
	k1 := rk.swap()
	if err := h.dev.Apply(bg, cfg); err == nil || !strings.Contains(err.Error(), "identity holds") {
		t.Fatalf("stale NodeKey: %v", err)
	}
	cfg.NodeKey = k1
	if err := h.dev.Apply(bg, cfg); err != nil {
		t.Fatal(err)
	}
	f := h.last()
	want := "private_key=" + rk.NodePrivate().UntypedHexString() + "\n"
	if got := f.sets[len(f.sets)-1]; got != want {
		t.Fatalf("key change wrote %q, want %q", got, want)
	}
	n := len(f.sets)
	if err := h.dev.Apply(bg, cfg); err != nil || len(f.sets) != n {
		t.Fatalf("an unchanged config wrote again (%v)", err)
	}
	cfg.NodeKey = keys.NodePublic{}
	if err := h.dev.Apply(bg, cfg); err != nil || len(f.sets) != n {
		t.Fatalf("a zero NodeKey wrote or failed (%v)", err)
	}
}
