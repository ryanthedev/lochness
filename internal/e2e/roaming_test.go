package e2e

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/memnet"
	nodecore "github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/poll"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
)

type privKeys struct {
	n key.NodePrivate
	d key.DiscoPrivate
}

func (k privKeys) NodePrivate() key.NodePrivate   { return k.n }
func (k privKeys) DiscoPrivate() key.DiscoPrivate { return k.d }

// wgNode is a real wireguard-go device on netstack with connmgr as its
// Bind, over memnet.
type wgNode struct {
	key  key.NodePrivate
	cm   *connmgr.Conn
	dev  *device.Device
	tnet *netstack.Net
	ip   netip.Addr
}

func (w *wgNode) pub() keys.NodePublic { return tskey.FromNode(w.key.Public()) }

func hexKey(k keys.NodePublic) string {
	raw := k.Raw32()
	return hex.EncodeToString(raw[:])
}

// startWG makes a device at overlay ip with sockets on (v4, v6), roaming
// disabled before any peer exists as wgdevice does with EndpointByKey
// (unless roaming).
func startWG(t *testing.T, n *memnet.Network, ip, v4, v6 netip.Addr, roaming bool) *wgNode {
	t.Helper()
	w := &wgNode{key: key.NewNode(), ip: ip}
	cm, err := connmgr.New(connmgr.Options{NodeKey: privKeys{n: w.key}, Disco: privKeys{d: key.NewDisco()}, Listen: n.Host(v4, v6)})
	check(t, err)
	tunDev, tnet, err := netstack.CreateNetTUN([]netip.Addr{ip}, nil, 1280)
	check(t, err)
	w.cm, w.tnet = cm, tnet
	w.dev = device.NewDevice(tunDev, cm, device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(w.dev.Close)
	if !roaming {
		w.dev.DisableSomeRoamingForBrokenMobileSemantics()
	}
	return w
}

// configure gives w its peers (key -> overlay address) through UAPI.
func (w *wgNode) configure(t *testing.T, peers map[keys.NodePublic]netip.Addr) {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\nlisten_port=41641\nreplace_peers=true\n", w.key.UntypedHexString())
	for k, ip := range peers {
		fmt.Fprintf(&b, "public_key=%s\nallowed_ip=%s/32\nendpoint=lk:%s\n", hexKey(k), ip, hexKey(k))
	}
	check(t, w.dev.IpcSet(b.String()))
	check(t, w.dev.Up())
}

// endpoints reads every peer's endpoint= from UAPI, by key hex.
func (w *wgNode) endpoints(t *testing.T) map[string]string {
	t.Helper()
	dump, err := w.dev.IpcGet()
	check(t, err)
	out, cur := map[string]string{}, ""
	for line := range strings.Lines(dump) {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch k {
		case "public_key":
			cur = v
		case "endpoint":
			out[cur] = v
		}
	}
	return out
}

// DW-2.5: on a real device.Device, packets from peer B that connmgr
// delivers with peer A's endpoint (A claims B's address) or with a shared
// raw endpoint (A and B both claim it) authenticate as B, yet B's
// endpoint stays lk:<B> and A's lk:<A>: wireguard-go never re-points a
// peer. The roaming control (roaming left on) shows the same packets do
// move B's endpoint, so the check can fail.
func TestDW_2_5_RoamingOff(t *testing.T) {
	ip := netip.MustParseAddr
	b4, b6 := ip("192.0.2.2"), ip("2001:db8::2")
	c4, c6 := ip("192.0.2.3"), ip("2001:db8::3")
	a4 := ip("192.0.2.1") // A is only a key in C's peer list; nothing listens there
	on := func(a netip.Addr) netip.AddrPort { return netip.AddrPortFrom(a, 41641) }
	for _, tc := range []struct {
		name    string
		roaming bool
		claims  func(a, b keys.NodePublic) []nodecore.PeerConfig // C's view
	}{
		{"foreign endpoint", false, func(a, b keys.NodePublic) []nodecore.PeerConfig {
			return []nodecore.PeerConfig{{NodeKey: a, Endpoints: []netip.AddrPort{on(a4), on(b4)}}, {NodeKey: b, Endpoints: []netip.AddrPort{on(b6)}}}
		}},
		{"shared address", false, func(a, b keys.NodePublic) []nodecore.PeerConfig {
			return []nodecore.PeerConfig{{NodeKey: a, Endpoints: []netip.AddrPort{on(a4), on(b4)}}, {NodeKey: b, Endpoints: []netip.AddrPort{on(b6), on(b4)}}}
		}},
		{"foreign endpoint, roaming control", true, func(a, b keys.NodePublic) []nodecore.PeerConfig {
			return []nodecore.PeerConfig{{NodeKey: a, Endpoints: []netip.AddrPort{on(a4), on(b4)}}, {NodeKey: b, Endpoints: []netip.AddrPort{on(b6)}}}
		}},
		{"shared address, roaming control", true, func(a, b keys.NodePublic) []nodecore.PeerConfig {
			return []nodecore.PeerConfig{{NodeKey: a, Endpoints: []netip.AddrPort{on(a4), on(b4)}}, {NodeKey: b, Endpoints: []netip.AddrPort{on(b6), on(b4)}}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := memnet.New()
			aKey := tskey.FromNode(key.NewNode().Public())
			b := startWG(t, n, ip("100.64.0.2"), b4, b6, tc.roaming)
			c := startWG(t, n, ip("100.64.0.3"), c4, c6, tc.roaming)
			b.cm.SetPeers([]nodecore.PeerConfig{{NodeKey: c.pub(), Endpoints: []netip.AddrPort{on(c4), on(c6)}}})
			c.cm.SetPeers(tc.claims(aKey, b.pub()))
			b.configure(t, map[keys.NodePublic]netip.Addr{c.pub(): c.ip})
			c.configure(t, map[keys.NodePublic]netip.Addr{aKey: ip("100.64.0.1"), b.pub(): b.ip})
			wantB, wantA := "lk:"+hexKey(b.pub()), "lk:"+hexKey(aKey)
			if tc.roaming {
				// B's handshake reaches C from b4 and moves B's endpoint.
				pingNet(b.tnet, c.ip, time.Second) // C's answer goes astray; only its arrival matters
				poll.Until(t, 5*time.Second, "B's endpoint to move", func() bool { return c.endpoints(t)[hexKey(b.pub())] != wantB }, nil)
				return
			}
			var err error
			for range 3 { // the first echo waits for the handshake
				if err = pingNet(b.tnet, c.ip, 2*time.Second); err == nil {
					break
				}
			}
			if err != nil {
				t.Fatalf("B -> C ping: %v", err)
			}
			eps := c.endpoints(t)
			if eps[hexKey(b.pub())] != wantB || eps[hexKey(aKey)] != wantA {
				t.Fatalf("C's endpoints after B's traffic: B %q, A %q; want %q, %q", eps[hexKey(b.pub())], eps[hexKey(aKey)], wantB, wantA)
			}
			// B sends from b4 (to C's first candidate c4), which only A
			// claims, or A and B both: every packet was accepted, so each
			// came with A's endpoint or the shared raw one.
			st := c.cm.Stats()
			if st.NonCandidate != 0 || (tc.name == "shared address") != (st.Ambiguous > 0) {
				t.Fatalf("C's stats %+v", st)
			}
		})
	}
}
