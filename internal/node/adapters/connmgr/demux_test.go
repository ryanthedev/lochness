package connmgr

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"tailscale.com/disco"
	"tailscale.com/net/stun"
	"tailscale.com/types/key"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"

	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/memnet"
	"github.com/ryanthedev/lochness/internal/node/core"
)

func TestIsWireGuard(t *testing.T) {
	for _, tc := range []struct {
		b    []byte
		want bool
	}{
		{packet(device.MessageInitiationType, device.MessageInitiationSize), true},
		{packet(device.MessageInitiationType, device.MessageInitiationSize+1), false},
		{packet(device.MessageResponseType, device.MessageResponseSize), true},
		{packet(device.MessageResponseType, device.MessageResponseSize-1), false},
		{packet(device.MessageCookieReplyType, device.MessageCookieReplySize), true},
		{packet(device.MessageCookieReplyType, 65), false},
		{packet(device.MessageTransportType, device.MessageTransportSize), true},
		{packet(device.MessageTransportType, device.MessageTransportSize-1), false},
		{packet(5, 64), false},
		{packet(0, 64), false},
		{[]byte{4, 0, 0}, false},
		{nil, false},
		{append([]byte{4, 0, 1, 0}, make([]byte, 60)...), false}, // reserved byte set
	} {
		if got := isWireGuard(tc.b); got != tc.want {
			t.Errorf("isWireGuard(type %v, %d bytes) = %v", tc.b[:min(len(tc.b), 1)], len(tc.b), got)
		}
	}
}

// DW-2.4: in one batch with mixed sources, a claimed source is delivered
// with its peer's endpoint, a source no peer claims and a malformed
// datagram are dropped (size 0) and counted, and a source two peers claim
// is delivered with a fixed-address endpoint neither peer owns.
func TestDW_2_4_DropAndCount(t *testing.T) {
	n := memnet.New()
	c, fns := open(t, n, hostA4, netip.Addr{}, 41641)
	self := ap("192.0.2.1:41641")
	mine, other, shared := ap("192.0.2.2:41641"), ap("192.0.2.66:41641"), ap("10.0.0.5:41641")
	c.SetPeers([]core.PeerConfig{
		{NodeKey: peer1, Endpoints: []netip.AddrPort{mine, shared}},
		{NodeKey: peer2, Endpoints: []netip.AddrPort{shared, shared}},
	})
	for _, d := range []struct {
		src netip.AddrPort
		b   []byte
	}{
		{mine, transport()},
		{other, transport()},
		{mine, []byte("not wireguard")},
		{shared, packet(device.MessageInitiationType, device.MessageInitiationSize)},
		{mine, transport()}, // the one-entry cache hit
	} {
		if !n.Deliver(d.src, self, d.b) {
			t.Fatal("deliver failed")
		}
	}
	sizes, eps := recv(t, fns[0], 8)
	if len(sizes) != 5 {
		t.Fatalf("batch of %d, want 5", len(sizes))
	}
	want := []int{64, 0, 0, device.MessageInitiationSize, 64}
	for i := range want {
		if sizes[i] != want[i] {
			t.Errorf("size[%d] = %d, want %d", i, sizes[i], want[i])
		}
	}
	if eps[0] != c.eps[peer1] || eps[4] != c.eps[peer1] || eps[1] != nil || eps[2] != nil {
		t.Errorf("endpoints %v", eps)
	}
	raw, ok := eps[3].(*rawEndpoint)
	if !ok || raw.ap != shared || eps[3] == conn.Endpoint(c.eps[peer1]) || eps[3] == conn.Endpoint(c.eps[peer2]) {
		t.Errorf("shared source endpoint = %#v", eps[3])
	}
	st := c.Stats()
	if st.NonCandidate != 1 || st.Malformed != 1 || st.Ambiguous != 1 {
		t.Fatalf("stats %+v", st)
	}
}

// A peer's address change invalidates the cached source: its old address
// is dropped, its new one delivered.
func TestCacheInvalidatedBySetPeers(t *testing.T) {
	n := memnet.New()
	c, fns := open(t, n, hostA4, netip.Addr{}, 41641)
	self, old, moved := ap("192.0.2.1:41641"), ap("192.0.2.2:41641"), ap("192.0.2.3:41641")
	c.SetPeers([]core.PeerConfig{{NodeKey: peer1, Endpoints: []netip.AddrPort{old}}})
	n.Deliver(old, self, transport())
	if sizes, _ := recv(t, fns[0], 8); sizes[0] != 64 {
		t.Fatal("first packet dropped")
	}
	c.SetPeers([]core.PeerConfig{{NodeKey: peer1, Endpoints: []netip.AddrPort{moved}}})
	n.Deliver(old, self, transport())
	n.Deliver(moved, self, transport())
	sizes, eps := recv(t, fns[0], 8)
	if len(sizes) != 2 || sizes[0] != 0 || sizes[1] != 64 || eps[1] != c.eps[peer1] {
		t.Fatalf("after the move: sizes %v eps %v", sizes, eps)
	}
}

// FuzzDemux (DW-2.4, DW-5.4): any datagram from any source, through the
// whole demux (STUN answer, disco, WireGuard) of an open Conn with a
// disco peer, a peer without disco and an outstanding STUN probe, is
// either dropped (size 0) or delivered whole with a non-nil endpoint, and
// then it is a WireGuard message from a source the table accepts. State
// (learned sources, pongs) carries over between inputs, as it would.
func FuzzDemux(f *testing.F) {
	n := memnet.New()
	o := baseOpts()
	o.Listen, o.BatchSize = n.Host(hostA4, netip.Addr{}), 8
	o.Dial = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("no relay") }
	c, err := New(o)
	if err != nil {
		f.Fatal(err)
	}
	if _, _, err := c.Open(41641); err != nil {
		f.Fatal(err)
	}
	defer c.Close()
	srcs := aps("192.0.2.2:1", "192.0.2.3:1", "198.51.100.9:4", "192.0.2.200:3478")
	p := &sim{node: key.NewNode(), disco: key.NewDisco()}
	p.shared = p.disco.Shared(c.discoPub)
	c.SetPeers([]core.PeerConfig{p.peer(srcs[0]), {NodeKey: peer1, Endpoints: srcs[1:2]}})
	s := c.cur.Load()
	tx := stun.NewTxID()
	s.stun.mu.Lock()
	s.stun.pending = map[stun.TxID]stunProbe{tx: {server: srcs[3], sent: time.Now().Add(time.Hour)}}
	s.stun.n.Store(1)
	s.stun.mu.Unlock()
	f.Add([]byte{4, 0, 0, 0, 1, 2, 3}, uint8(0))
	f.Add(packet(1, 148), uint8(1))
	f.Add(transport(), uint8(2))
	f.Add(p.seal(&disco.Ping{TxID: [12]byte{1}, NodeKey: p.node.Public()}), uint8(2))
	f.Add(p.seal(&disco.Pong{TxID: [12]byte{2}, Src: self}), uint8(0))
	f.Add(stun.Response(tx, ap("203.0.113.7:9")), uint8(3))
	f.Add(stun.Response(stun.NewTxID(), ap("203.0.113.7:9")), uint8(3))
	f.Add(p.seal(&disco.CallMeMaybe{MyNumber: aps("203.0.113.7:9")}), uint8(0))
	r := newReader(c, s, 0)
	f.Fuzz(func(t *testing.T, b []byte, which uint8) {
		src := srcs[int(which)%len(srcs)]
		buf := make([]byte, len(b))
		copy(buf, b)
		r.msgs[0].Buf, r.msgs[0].N, r.msgs[0].Addr = buf, len(b), src
		sizes, eps := make([]int, 1), make([]conn.Endpoint, 1)
		r.demux(r.msgs[:1], sizes, eps)
		if sizes[0] == 0 {
			return
		}
		if sizes[0] != len(b) || eps[0] == nil || !isWireGuard(b) || c.tab.Load().bySrc[src] == nil {
			t.Fatalf("delivered %d bytes of %d from %v with %v", sizes[0], len(b), src, eps[0])
		}
	})
}
