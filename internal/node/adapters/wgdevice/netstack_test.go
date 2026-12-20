package wgdevice

// Rootless integration tests: real wireguard-go devices on the userspace
// netstack, talking over loopback UDP with the stock bind.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/node/adapters/wgdevice/netstackdev"
	"github.com/ryanthedev/lochness/internal/node/core"
)

type staticKey key.NodePrivate

func (k staticKey) NodePrivate() key.NodePrivate { return key.NodePrivate(k) }

// meshNode is one netstack device plus the config the test last applied.
type meshNode struct {
	t     *testing.T
	key   key.NodePrivate
	dev   *Device
	stack *netstackdev.Stack // dev's netstack: Net() is its current one
	cfg   core.DataPlaneConfig
}

func newMeshNode(t *testing.T, addrs ...string) *meshNode {
	t.Helper()
	return newMeshNodeLog(t, nil, addrs...)
}

// newMeshNodeLog is newMeshNode with logf as the device's Logf.
func newMeshNodeLog(t *testing.T, logf func(string, ...any), addrs ...string) *meshNode {
	t.Helper()
	k := key.NewNode()
	stack := new(netstackdev.Stack)
	dev, err := New(Options{TUN: Userspace, NewStackTUN: stack.NewTUN, Keys: staticKey(k), Logf: logf})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dev.Close() })
	n := &meshNode{t: t, key: k, dev: dev, stack: stack}
	for _, a := range addrs {
		n.cfg.Addresses = append(n.cfg.Addresses, netip.MustParsePrefix(a))
	}
	n.apply()
	if dev.ListenPort() == 0 {
		t.Fatal("device not bound after the first Apply with addresses")
	}
	return n
}

func (n *meshNode) nodeKey() keys.NodePublic { return keys.NodePublicFromRaw32(n.key.Public().Raw32()) }

func (n *meshNode) apply() {
	n.t.Helper()
	if err := n.dev.Apply(context.Background(), n.cfg); err != nil {
		n.t.Fatal(err)
	}
}

// asPeer is n as a peer of someone else: its overlay addresses as allowed
// IPs, reached on loopback at its bound port.
func (n *meshNode) asPeer() core.PeerConfig {
	p := core.PeerConfig{NodeKey: n.nodeKey()}
	for _, a := range n.cfg.Addresses {
		p.AllowedIPs = append(p.AllowedIPs, netip.PrefixFrom(a.Addr(), a.Addr().BitLen()))
	}
	p.Endpoints = []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), n.dev.ListenPort())}
	return p
}

func (n *meshNode) addr(i int) netip.Addr { return n.cfg.Addresses[i].Addr() }

// connect makes a and b peers of each other.
func connect(a, b *meshNode) {
	a.cfg.Peers = append(a.cfg.Peers, b.asPeer())
	b.cfg.Peers = append(b.cfg.Peers, a.asPeer())
	a.apply()
	b.apply()
}

var pingSeq atomic.Uint32

// ping sends one ICMP echo from n to dst over the overlay and waits up to
// timeout for the matching reply. gvisor's ping endpoint sets the ident
// and checksum itself, so replies are matched on sequence and payload.
func (n *meshNode) ping(dst netip.Addr, timeout time.Duration) error {
	network, echo, reply := "ping4", byte(8), byte(0)
	if dst.Is6() {
		network, echo, reply = "ping6", 128, 129
	}
	c, err := n.stack.Net().Dial(network, dst.String())
	if err != nil {
		return err
	}
	defer c.Close()
	seq := uint16(pingSeq.Add(1))
	payload := []byte("lochness-" + strconv.Itoa(int(seq)))
	msg := append([]byte{echo, 0, 0, 0, 0, 0, byte(seq >> 8), byte(seq)}, payload...)
	if _, err := c.Write(msg); err != nil {
		return err
	}
	if err := c.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	buf := make([]byte, 1500)
	for {
		m, err := c.Read(buf)
		if err != nil {
			return err
		}
		got := buf[:m]
		if m >= 8 && got[0] == reply && got[6] == byte(seq>>8) && got[7] == byte(seq) && bytes.Equal(got[8:], payload) {
			return nil
		}
	}
}

// mustPing retries, since the first packet waits for the handshake.
func (n *meshNode) mustPing(dst netip.Addr) {
	n.t.Helper()
	var err error
	for range 5 {
		if err = n.ping(dst, time.Second); err == nil {
			return
		}
	}
	n.t.Fatalf("ping %v: %v", dst, err)
}

func (n *meshNode) mustNotPing(dst netip.Addr) {
	n.t.Helper()
	if err := n.ping(dst, 700*time.Millisecond); err == nil {
		n.t.Fatalf("ping %v got a reply, want none", dst)
	}
}

// handshake returns the peer's last_handshake_time_{sec,nsec} from the
// device and whether the peer is configured at all.
func (n *meshNode) handshake(peer keys.NodePublic) (sec, nsec int64, ok bool) {
	n.t.Helper()
	n.dev.mu.Lock()
	dump, err := n.dev.dev.IpcGet()
	n.dev.mu.Unlock()
	if err != nil {
		n.t.Fatal(err)
	}
	in := false
	for line := range strings.Lines(dump) {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch {
		case k == "public_key":
			in = v == keyHex(peer)
			ok = ok || in
		case in && k == "last_handshake_time_sec":
			sec, _ = strconv.ParseInt(v, 10, 64)
		case in && k == "last_handshake_time_nsec":
			nsec, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	return sec, nsec, ok
}

// DW-3.1: two netstack devices over loopback UDP exchange ICMP echo (v4
// and v6) and a 1 MiB TCP stream whose checksum matches.
func TestDW_3_1_NetstackPairPingAndTCP(t *testing.T) {
	a := newMeshNode(t, "100.64.0.1/32", "fd7a:115c:a1e0::1/128")
	b := newMeshNode(t, "100.64.0.2/32", "fd7a:115c:a1e0::2/128")
	connect(a, b)
	a.mustPing(b.addr(0))
	b.mustPing(a.addr(0))
	a.mustPing(b.addr(1))

	ln, err := b.stack.Net().ListenTCPAddrPort(netip.AddrPortFrom(b.addr(0), 9000))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	served := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			served <- err
			return
		}
		defer c.Close()
		h := sha256.New()
		if _, err := io.Copy(h, c); err != nil {
			served <- err
			return
		}
		_, err = c.Write(h.Sum(nil))
		served <- err
	}()

	data := make([]byte, 1<<20)
	rand.Read(data)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := a.stack.Net().DialContextTCPAddrPort(ctx, netip.AddrPortFrom(b.addr(0), 9000))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := c.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-served; err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(data)
	if !bytes.Equal(got, want[:]) {
		t.Fatalf("server digest %x, want %x", got, want)
	}
}

// DW-3.2: an Apply that leaves a peer unchanged (identical config, then a
// new peer added) keeps that peer's session: its handshake time is set and
// stays the same through more traffic.
func TestDW_3_2_UnchangedPeersKeepSession(t *testing.T) {
	a := newMeshNode(t, "100.64.0.1/32")
	b := newMeshNode(t, "100.64.0.2/32")
	connect(a, b)
	a.mustPing(b.addr(0))
	sec, nsec, _ := a.handshake(b.nodeKey())
	if sec == 0 && nsec == 0 {
		t.Fatal("no handshake recorded after a ping")
	}

	a.apply() // identical
	other := key.NewNode()
	a.cfg.Peers = append(a.cfg.Peers, core.PeerConfig{
		NodeKey:    keys.NodePublicFromRaw32(other.Public().Raw32()),
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.3/32")},
		Endpoints:  []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:9")},
	})
	a.apply() // b unchanged, a peer added
	a.mustPing(b.addr(0))
	b.mustPing(a.addr(0))
	if s, ns, _ := a.handshake(b.nodeKey()); s != sec || ns != nsec {
		t.Fatalf("handshake time changed from %d.%09d to %d.%09d: session was reset", sec, nsec, s, ns)
	}
}

// DW-3.2: removing a peer stops traffic in both directions.
func TestDW_3_2_RemovedPeerStopsTraffic(t *testing.T) {
	a := newMeshNode(t, "100.64.0.1/32")
	b := newMeshNode(t, "100.64.0.2/32")
	connect(a, b)
	a.mustPing(b.addr(0))

	a.cfg.Peers = nil
	a.apply()
	if _, _, ok := a.handshake(b.nodeKey()); ok {
		t.Fatal("removed peer still configured")
	}
	a.mustNotPing(b.addr(0))
	b.mustNotPing(a.addr(0))
}

// DW-3.2: on netstack an address change re-creates the device (a new Net,
// the same UDP port) and traffic resumes once the peer knows the address.
func TestDW_3_2_AddressChangeRecreatesNetstack(t *testing.T) {
	a := newMeshNode(t, "100.64.0.1/32")
	b := newMeshNode(t, "100.64.0.2/32")
	connect(a, b)
	a.mustPing(b.addr(0))
	oldNet, oldPort := a.stack.Net(), a.dev.ListenPort()
	// b refuses a second initiation from the same key within 20 ms (flood
	// rule) or with a TAI64N stamp in the same ~16.7 ms slot (replay rule),
	// and the new device would retry only after 5 s. A real address change
	// never follows a handshake that closely.
	time.Sleep(50 * time.Millisecond)

	a.cfg.Addresses = []netip.Prefix{netip.MustParsePrefix("100.64.0.11/32")}
	a.apply()
	if a.stack.Net() == oldNet {
		t.Fatal("address change kept the old netstack")
	}
	if got := a.dev.ListenPort(); got != oldPort {
		t.Fatalf("listen port %d after re-creation, want %d", got, oldPort)
	}
	b.cfg.Peers = []core.PeerConfig{a.asPeer()}
	b.apply()
	// The re-created device has no session, so it starts the handshake.
	a.mustPing(b.addr(0))
	b.mustPing(a.addr(0))
}

// Edge case: a peer removed while its handshake is in flight (the other
// side does not know us yet) is dropped cleanly, and adding it back works.
func TestPeerRemovedWhileHandshaking(t *testing.T) {
	a := newMeshNode(t, "100.64.0.1/32")
	b := newMeshNode(t, "100.64.0.2/32")
	a.cfg.Peers = []core.PeerConfig{b.asPeer()}
	a.apply()
	if err := a.ping(b.addr(0), 200*time.Millisecond); err == nil {
		t.Fatal("ping answered by a peer that does not know us")
	}
	a.cfg.Peers = nil
	a.apply()
	if _, _, ok := a.handshake(b.nodeKey()); ok {
		t.Fatal("peer still configured after removal")
	}
	connect(a, b)
	a.mustPing(b.addr(0))
}

// A ListenPort in the config binds that port, and changing it rebinds.
func TestListenPortChangeRebinds(t *testing.T) {
	a := newMeshNode(t, "100.64.0.1/32")
	b := newMeshNode(t, "100.64.0.2/32")
	connect(a, b)
	a.mustPing(b.addr(0))
	for range 5 {
		port := freeUDPPort(t)
		a.cfg.ListenPort = port
		err := a.dev.Apply(context.Background(), a.cfg)
		if err != nil && strings.Contains(err.Error(), "address already in use") {
			continue // lost a race for the port; try another
		}
		if err != nil {
			t.Fatal(err)
		}
		if got := a.dev.ListenPort(); got != port {
			t.Fatalf("ListenPort = %d, want %d", got, port)
		}
		b.cfg.Peers = []core.PeerConfig{a.asPeer()}
		b.apply()
		b.mustPing(a.addr(0))
		return
	}
	t.Fatal("no free UDP port found")
}

func freeUDPPort(t *testing.T) uint16 {
	t.Helper()
	n := newMeshNodeRaw(t)
	defer n.Close()
	return n.ListenPort()
}

// newMeshNodeRaw binds a throwaway device to learn a free port.
func newMeshNodeRaw(t *testing.T) *Device {
	t.Helper()
	dev, err := New(Options{TUN: Userspace, NewStackTUN: new(netstackdev.Stack).NewTUN, Keys: staticKey(key.NewNode())})
	if err != nil {
		t.Fatal(err)
	}
	if err := dev.Apply(context.Background(), core.DataPlaneConfig{Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.9.9/32")}}); err != nil {
		t.Fatal(err)
	}
	return dev
}
