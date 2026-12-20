//go:build !ios

package main

import (
	"context"
	"crypto/rand"
	"net/netip"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/adapters/packetfilter"
	"github.com/ryanthedev/lochness/internal/node/adapters/wgdevice/netstackdev"
	"github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/clock"
)

var (
	tSelfKey = keys.NodePublicFromRaw32([32]byte{1})
	tPeerKey = keys.NodePublicFromRaw32([32]byte{2})
	tPeers   = []netip.Prefix{netip.PrefixFrom(tPeer4, 32), netip.PrefixFrom(tPeer6, 128)}
	// tAllowAll is a netmap filter rule allowing everything inbound.
	tAllowAll = wire.FilterRule{SrcPrefixes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
		Dsts: []wire.NetPortRange{{Net: netip.MustParsePrefix("0.0.0.0/0"), Ports: wire.PortRange{Last: 65535}},
			{Net: netip.MustParsePrefix("::/0"), Ports: wire.PortRange{Last: 65535}}}}
)

// fakeControl is a server for a real core.Backend: it registers the node
// at tSelfs and answers every map call with nm (a stream then stays open
// until its ctx ends).
type fakeControl struct{ nm wire.MapResponse }

func (f *fakeControl) CanonicalURL(raw string) (string, error) { return raw, nil }
func (f *fakeControl) FetchServerKey(context.Context, string) (keys.MachinePublic, error) {
	return keys.MachinePublicFromRaw32([32]byte{9}), nil
}
func (f *fakeControl) SetTLSRoots([]byte) error                             { return nil }
func (f *fakeControl) Client(string, keys.MachinePublic) core.ControlClient { return f }
func (f *fakeControl) StreamLocalAddr() (netip.AddrPort, bool)              { return netip.AddrPort{}, false }
func (f *fakeControl) Register(context.Context, wire.RegisterRequest) (wire.RegisterResponse, error) {
	return wire.RegisterResponse{NodeID: 1, Addresses: tSelfs, Authorized: true}, nil
}
func (f *fakeControl) Map(ctx context.Context, req wire.MapRequest, onNetmap func(*wire.MapResponse) error) error {
	nm := f.nm
	if err := onNetmap(&nm); err != nil || !req.Stream {
		return err
	}
	<-ctx.Done()
	return ctx.Err()
}

// The rest of a Backend's ports, doing nothing.
type fakeNode struct{ st core.State }

func (*fakeNode) MachinePublic() keys.MachinePublic { return keys.MachinePublicFromRaw32([32]byte{8}) }
func (*fakeNode) NodePublic() keys.NodePublic       { return tSelfKey }
func (*fakeNode) DiscoPublic() keys.DiscoPublic     { return keys.DiscoPublicFromRaw32([32]byte{7}) }
func (f *fakeNode) Load(context.Context) (core.State, error) {
	return f.st, nil
}
func (f *fakeNode) Save(_ context.Context, st core.State) error { f.st = st; return nil }
func (*fakeNode) LocalEndpoints(context.Context) ([]netip.AddrPort, error) {
	return []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:41641")}, nil
}
func (*fakeNode) Changes() <-chan struct{}                          { return nil }
func (*fakeNode) Apply(context.Context, core.DataPlaneConfig) error { return nil }
func (*fakeNode) Set(context.Context, core.RouterConfig) error      { return nil }

// Down through the real Backend: the reconciler's filter port is
// withServices, as the daemon wires it. While a netmap is enforced the
// in-tunnel stack serves the node's addresses; Down (the backend keeps
// its addresses and hands the filter the zero, pass-all spec) leaves the
// stack none, so its connections are aborted at once (no hang) and the
// port's next SYN goes on to the OS.
func TestDownAbortsInTunnelConnections(t *testing.T) {
	var l late
	svc, err := inTunnel(&l)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	host, peer := new(netstackdev.Stack), new(netstackdev.Stack)
	hostDev := newStack(t, host.NewTUN, tSelf4, tSelf6)
	peerDev := newStack(t, peer.NewTUN, tPeer4, tPeer6)
	defer peerDev.Close()
	// Pumping all the time: the host netstack TUN cannot be woken.
	l.filter = packetfilter.New(filterOptions("linux", "lochness0", packetfilter.Chain(svc), 0))
	w := l.filter.Wrap(hostDev)
	defer w.Close()
	go relay(w, peerDev)
	go relay(peerDev, w)

	ctl := &fakeControl{nm: wire.MapResponse{
		Self:            wire.Node{ID: 1, Name: "target", NodeKey: tSelfKey, Addresses: tSelfs},
		Peers:           []wire.Node{{ID: 2, Name: "peer", NodeKey: tPeerKey, Addresses: tPeers, AllowedIPs: tPeers}},
		OverlayPrefixes: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fd7a:115c:a1e0::/48")},
		PacketFilter:    []wire.FilterRule{tAllowAll},
	}}
	node := &fakeNode{}
	b := core.NewBackend(core.BackendDeps{Identity: node, Control: ctl, State: node, Endpoints: node,
		Reconciler: core.NewReconciler(core.ReconcilerDeps{DataPlane: node, Router: node, Filter: withServices{l.filter, svc}}), Clock: clock.Real{}, Random: rand.Reader})
	defer b.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := b.Up(ctx, core.Prefs{ServerURL: "http://ctl.test", AuthKey: "k"}); err != nil {
		t.Fatal(err)
	}
	ln, err := svc.Listen(22)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := peer.Net().DialContextTCPAddrPort(ctx, netip.AddrPortFrom(tSelf4, 22))
	if err != nil {
		t.Fatalf("dial in-tunnel :22 under the netmap: %v", err)
	}
	defer c.Close()
	a, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	if err := b.Down(ctx); err != nil {
		t.Fatal(err)
	}
	read := make(chan error, 1)
	go func() { _, err := a.Read(make([]byte, 1)); read <- err }()
	select {
	case err := <-read:
		if err == nil {
			t.Fatal("read data after Down")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Down left the in-tunnel connection open")
	}
	taken := svc.Stats().Taken
	dctx, dcancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer dcancel()
	if c, err := peer.Net().DialContextTCPAddrPort(dctx, netip.AddrPortFrom(tSelf4, 22)); err == nil {
		c.Close()
	}
	if got := svc.Stats().Taken; got != taken {
		t.Fatalf("after Down the stack took %d packets", got-taken)
	}
}
