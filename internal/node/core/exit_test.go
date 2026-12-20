package core

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/kernel/netaddr"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// exitPeerNode is peer b offering an approved exit node (its default
// routes in AllowedIPs and PrimaryRoutes, as the server sends them).
func exitPeerNode(b byte) wire.Node { return routerPeer(b, "0.0.0.0/0", "::/0") }

// exitRig is a Backend whose router and DNS port are recorded.
type exitRig struct {
	router *routeRouter
	dns    *fakeDNS
	log    []string
}

func newExitRig(h *harness, subnetRouter bool) *exitRig {
	x := &exitRig{}
	x.router = &routeRouter{log: &x.log}
	x.dns = &fakeDNS{log: &x.log}
	h.b = NewBackend(BackendDeps{Identity: h, Control: h, State: h, Endpoints: h,
		Reconciler: NewReconciler(ReconcilerDeps{DataPlane: h, Router: x.router, DNS: x.dns, Logf: h.logs.Logf}), Clock: h.clk, Random: &xorshift{1},
		Logf: h.logs.Logf, SubnetRouter: subnetRouter})
	return x
}

// serve makes every netmap (stream open and pushes) nm().
func (h *harness) serve(nm func() *wire.MapResponse) {
	h.set(func() { h.mapFn = func(context.Context) (*wire.MapResponse, error) { return nm(), nil } })
}

// exitNetmap is a netmap with MagicDNS and peers ps.
func exitNetmap(ps ...wire.Node) *wire.MapResponse {
	nm := netmap(ps...)
	nm.OverlayPrefixes, nm.DNS = pfxs("100.64.0.0/10", "fd00::/48"), testDNS("100.127.255.254")
	return nm
}

func hasDefault(ps []netip.Prefix) bool { return slices.ContainsFunc(ps, netaddr.IsDefaultRoute) }

func str(s string) *string { return &s }

func (x *exitRig) lastExit() ExitDNS { return x.dns.exit[len(x.dns.exit)-1] }

// DW-7.3 (core) and DW-7.5: with an exit node chosen, its peer holds the
// default routes in AllowedIPs (no other peer does) and RouterConfig
// routes them; with the exit peer gone, RouterConfig.Routes still holds
// 0/0 and ::/0 and no peer's AllowedIPs does (fail closed), the DNS port
// keeps the capture with no Via, and the status warns; with it back the
// traffic flows again; choosing no exit node takes the default routes out.
func TestP3_DW_7_3_ExitPeerAbsentFailsClosed(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		x := newExitRig(h, false)
		exitUp := true
		h.serve(func() *wire.MapResponse {
			if exitUp {
				return exitNetmap(exitPeerNode(2), exitPeerNode(3), peer(4))
			}
			return exitNetmap(exitPeerNode(3), peer(4))
		})
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP}); err != nil {
			t.Fatal(err)
		}
		if err := h.up(Prefs{ExitNode: str("p2")}); err != nil {
			t.Fatal(err)
		}
		peers := h.lastPeers()
		if !hasDefault(peers[0].AllowedIPs) || hasDefault(peers[1].AllowedIPs) || hasDefault(peers[2].AllowedIPs) {
			t.Fatalf("allowed IPs %v / %v / %v: only the chosen exit peer holds the default routes", peers[0].AllowedIPs, peers[1].AllowedIPs, peers[2].AllowedIPs)
		}
		if rs := x.router.last().Routes; !slices.Contains(rs, netaddr.DefaultRouteV4) || !slices.Contains(rs, netaddr.DefaultRouteV6) {
			t.Fatalf("routes %v", rs)
		}
		if e := x.lastExit(); !e.Active || e.Via != netip.MustParseAddr("100.64.0.2") {
			t.Fatalf("exit DNS %+v", e)
		}
		if h.state().ExitNode != "p2" {
			t.Fatalf("stored exit node %q", h.state().ExitNode)
		}
		exitUp = false
		h.send(push{nm: exitNetmap(exitPeerNode(3), peer(4))})
		for _, p := range h.lastPeers() {
			if hasDefault(p.AllowedIPs) {
				t.Fatalf("peer %s holds a default route with the exit node gone: %v", p.NodeKey, p.AllowedIPs)
			}
		}
		if rs := x.router.last().Routes; !slices.Contains(rs, netaddr.DefaultRouteV4) || !slices.Contains(rs, netaddr.DefaultRouteV6) {
			t.Fatalf("routes with the exit node gone %v: want the default routes kept (blackhole)", rs)
		}
		if e := x.lastExit(); !e.Active || e.Via.IsValid() {
			t.Fatalf("exit DNS with the exit node gone %+v", e)
		}
		if ws := h.b.Status().Warnings; len(ws) != 1 || !strings.Contains(ws[0], "the exit node p2 is not in the netmap") {
			t.Fatalf("warnings %q", ws)
		}
		exitUp = true
		h.send(push{nm: exitNetmap(exitPeerNode(2), exitPeerNode(3), peer(4))})
		if !hasDefault(h.lastPeers()[0].AllowedIPs) || len(h.b.Status().Warnings) != 0 {
			t.Fatalf("exit node back: %v, warnings %q", h.lastPeers()[0].AllowedIPs, h.b.Status().Warnings)
		}
		if err := h.up(Prefs{ExitNode: str("")}); err != nil {
			t.Fatal(err)
		}
		if rs := x.router.last().Routes; hasDefault(rs) || hasDefault(h.lastPeers()[0].AllowedIPs) {
			t.Fatalf("no exit node: routes %v, allowed IPs %v", rs, h.lastPeers()[0].AllowedIPs)
		}
		if e := x.lastExit(); !e.IsZero() || h.state().ExitNode != "" {
			t.Fatalf("no exit node: exit DNS %+v, stored %q", e, h.state().ExitNode)
		}
	})
}

// The exit node may be named by its name, name.suffix (with or without
// the trailing dot) or an overlay address; a peer without an approved
// exit offer, an unknown one and the node itself are refused at Up while
// a netmap is held, with nothing changed.
func TestP3_ExitNodeNames(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		x := newExitRig(h, false)
		self := netmap().Self
		self.Name = "me"
		h.serve(func() *wire.MapResponse {
			nm := exitNetmap(exitPeerNode(2), peer(4))
			nm.Peers = append(nm.Peers, wire.Node{NodeKey: selfKey, Name: "me", Addresses: selfAddr, PrimaryRoutes: defaultRoutes})
			return nm
		})
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP}); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"p2", "p2.lochness.internal", "p2.lochness.internal.", "100.64.0.2"} {
			if err := h.up(Prefs{ExitNode: str(name)}); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if !hasDefault(h.lastPeers()[0].AllowedIPs) {
				t.Fatalf("%s: not used", name)
			}
		}
		calls := len(x.router.calls)
		for name, want := range map[string]string{"p4": "does not offer an approved exit node", "nobody": ErrExitNodeUnknown.Error(),
			"me": ErrExitNodeUnknown.Error(), "100.64.0.9": ErrExitNodeUnknown.Error()} {
			err := h.up(Prefs{ExitNode: str(name)})
			if !errors.Is(err, ErrExitNodeUnknown) || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "--exit-node "+name) {
				t.Errorf("%s: %v", name, err)
			}
		}
		if len(x.router.calls) != calls || h.state().ExitNode != "100.64.0.2" {
			t.Fatalf("a refused exit node changed the router (%d calls, was %d) or the state (%q)", len(x.router.calls), calls, h.state().ExitNode)
		}
	})
}

// DW-7.6 (core): with MagicDNS off on the server, lochness up --exit-node
// fails naming MagicDNS with no route or DNS change: checked against the
// netmap held, else the first one (the node then runs on without it); a
// netmap that loses MagicDNS while an exit node is chosen keeps the
// default routes blackholed, keeps the DNS capture (no DNS-off call: the
// DNS port gets the exit node with no config), and warns.
func TestP3_DW_7_6_ExitNodeNeedsMagicDNS(t *testing.T) {
	noDNS := func() *wire.MapResponse { nm := exitNetmap(exitPeerNode(2)); nm.DNS = nil; return nm }
	t.Run("netmap held", func(t *testing.T) {
		bubble(t, 1, func(t *testing.T, h *harness) {
			x := newExitRig(h, false)
			h.serve(noDNS)
			if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP}); err != nil {
				t.Fatal(err)
			}
			calls, dnsCalls := len(x.router.calls), len(x.dns.cfgs)
			err := h.up(Prefs{ExitNode: str("p2")})
			if !errors.Is(err, ErrExitNodeNoMagicDNS) || !strings.Contains(err.Error(), "MagicDNS is off on the server") {
				t.Fatalf("up: %v", err)
			}
			if len(x.router.calls) != calls || len(x.dns.cfgs) != dnsCalls || h.state().ExitNode != "" {
				t.Fatal("the refused exit node changed the router, DNS or state")
			}
		})
	})
	t.Run("first netmap", func(t *testing.T) {
		bubble(t, 1, func(t *testing.T, h *harness) {
			x := newExitRig(h, false)
			h.serve(noDNS)
			err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, ExitNode: str("p2")})
			if !errors.Is(err, ErrExitNodeNoMagicDNS) {
				t.Fatalf("up: %v", err)
			}
			for _, c := range x.router.calls {
				if hasDefault(c.Routes) {
					t.Fatalf("default routes set for a refused exit node: %v", c.Routes)
				}
			}
			for _, e := range x.dns.exit {
				if !e.IsZero() {
					t.Fatalf("exit DNS for a refused exit node: %+v", e)
				}
			}
			if st := h.state(); st.ExitNode != "" || h.b.Status().BackendState != "Running" {
				t.Fatalf("stored %q, state %s", st.ExitNode, h.b.Status().BackendState)
			}
		})
	})
	t.Run("lost later", func(t *testing.T) {
		bubble(t, 1, func(t *testing.T, h *harness) {
			x := newExitRig(h, false)
			h.serve(func() *wire.MapResponse { return exitNetmap(exitPeerNode(2)) })
			if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, ExitNode: str("p2")}); err != nil {
				t.Fatal(err)
			}
			if !h.lastExit(x).Active || h.state().ExitNode != "p2" {
				t.Fatalf("exit DNS %+v", h.lastExit(x))
			}
			x.log = x.log[:0]
			h.send(push{nm: noDNS()})
			if slices.Contains(x.log, "dns off") {
				t.Fatalf("MagicDNS lost with an exit node turned DNS off: %v", x.log)
			}
			if cfg, e := x.dns.cfgs[len(x.dns.cfgs)-1], x.lastExit(); cfg != nil || !e.Active || e.Via.IsValid() {
				t.Fatalf("DNS port got %v %+v", cfg, e)
			}
			if rs := x.router.last().Routes; !hasDefault(rs) || hasDefault(h.lastPeers()[0].AllowedIPs) {
				t.Fatalf("routes %v, exit peer %v: want blackholed", rs, h.lastPeers()[0].AllowedIPs)
			}
			if ws := h.b.Status().Warnings; len(ws) != 1 || !strings.Contains(ws[0], "MagicDNS is off on the server, so the exit node p2 is not used") {
				t.Fatalf("warnings %q", ws)
			}
		})
	})
}

func (h *harness) lastExit(x *exitRig) ExitDNS { return x.lastExit() }

// A stored exit node fails closed from the registration on: the default
// routes go in before the first netmap names the exit peer.
func TestP3_StoredExitNodeClosedFromTheStart(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		x := newExitRig(h, false)
		h.st = State{ServerURL: "http://s", ServerKey: pinP, NodeID: 7, Addresses: selfAddr, ExitNode: "p2", ExitNodeAllowLAN: true}
		h.serve(func() *wire.MapResponse { return exitNetmap(exitPeerNode(2)) })
		if err := h.up(Prefs{}); err != nil {
			t.Fatal(err)
		}
		var first RouterConfig
		for _, c := range x.router.calls {
			if len(c.Addresses) > 0 {
				first = c
				break
			}
		}
		if !hasDefault(first.Routes) || len(x.dns.exit) == 0 || !x.dns.exit[0].Active || !x.dns.exit[0].AllowLAN || x.dns.exit[0].Via.IsValid() {
			t.Fatalf("first router config %+v, first exit DNS %+v", first, x.dns.exit)
		}
		if e := x.lastExit(); e.Via != netip.MustParseAddr("100.64.0.2") || !e.AllowLAN {
			t.Fatalf("exit DNS after the netmap %+v", e)
		}
	})
}

// A move to another server drops the exit node (a peer of the old one)
// and keeps the other exit choices.
func TestP3_ServerMoveDropsExitNode(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		newExitRig(h, true)
		h.st = State{ServerURL: "http://s", ServerKey: pinP, NodeID: 7, Addresses: selfAddr, ExitNode: "p2", ExitNodeAllowLAN: true}
		h.serve(func() *wire.MapResponse { return exitNetmap(peer(4)) })
		if err := h.up(Prefs{ServerURL: "http://other", ServerKey: pinP, AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		if st := h.state(); st.ExitNode != "" || !st.ExitNodeAllowLAN {
			t.Fatalf("state after the move %+v", st)
		}
		// Lead ruling: the dropped exit node is a warning until a new
		// choice (or Down).
		if w := strings.Join(h.b.Status().Warnings, "|"); !strings.Contains(w, "the exit node p2 was a peer of http://s and is no longer used") {
			t.Fatalf("status warnings %q", w)
		}
		none := ""
		if err := h.up(Prefs{ExitNode: &none}); err != nil {
			t.Fatal(err)
		}
		if w := strings.Join(h.b.Status().Warnings, "|"); strings.Contains(w, "no longer used") {
			t.Fatalf("warning kept after a new choice: %q", w)
		}
	})
}

// Review minors 9 and 12: Down forgets the netmap (the next up's exit
// node is checked by a fresh one); the exit offer's two default routes
// count toward wire.MaxAdvertiseRoutes.
func TestP3F_DownForgetsNetmapAndRouteCount(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		newExitRig(h, true)
		h.serve(func() *wire.MapResponse { return exitNetmap(peer(2)) })
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP}); err != nil {
			t.Fatal(err)
		}
		if err := h.b.Down(t.Context()); err != nil {
			t.Fatal(err)
		}
		h.b.mu.Lock()
		nm := h.b.nm
		h.b.mu.Unlock()
		if nm != nil {
			t.Fatal("Down kept the netmap")
		}
		var routes []netip.Prefix
		for i := range wire.MaxAdvertiseRoutes - 1 {
			routes = append(routes, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i), 0, 0}), 16))
		}
		err := h.up(Prefs{AdvertiseRoutes: routes, AdvertiseExitNode: on()})
		if err == nil || !strings.Contains(err.Error(), "and the exit node offer's 2, at most") {
			t.Fatalf("%d routes and the offer: %v", len(routes), err)
		}
	})
}

// DW-7.5 (node): --advertise-exit-node adds exactly 0.0.0.0/0 and ::/0 to
// the advertised routes; once the server serves them the node forwards
// everything, always masqueraded, and answers as an exit node's DNS;
// after Down ExtraRoutes is empty and the router has no default route;
// on a node that cannot forward, or with --exit-node, Up refuses it.
func TestP3_DW_7_5_AdvertiseExitNode(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		x := newExitRig(h, true)
		served := false
		h.serve(func() *wire.MapResponse {
			nm := exitNetmap(peer(2))
			if served {
				nm.Self.PrimaryRoutes = slices.Clone(defaultRoutes)
			}
			return nm
		})
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, AdvertiseExitNode: on(), AdvertiseRoutes: pfxs("10.0.1.0/24"), SNATSubnetRoutes: off()}); err != nil {
			t.Fatal(err)
		}
		if got := h.lastReq().AdvertiseRoutes; !slices.Equal(got, pfxs("10.0.1.0/24", "0.0.0.0/0", "::/0")) {
			t.Fatalf("advertised %v", got)
		}
		if f := x.router.last().Forward; !f.IsZero() || x.lastExit().Serve {
			t.Fatalf("before approval: forwarding %+v, exit DNS %+v", f, x.lastExit())
		}
		served = true
		h.send(push{nm: h.netmapNow()})
		want := Forwarding{IPv4: true, IPv6: true, Routes: defaultRoutes, SNAT: true, Sources: pfxs("100.64.0.0/10", "fd00::/48")}
		if f := x.router.last().Forward; !f.equal(want) {
			t.Fatalf("forwarding %+v, want %+v", f, want)
		}
		if e := x.lastExit(); !e.Serve || e.Active {
			t.Fatalf("exit DNS %+v", e)
		}
		if hasDefault(x.router.last().Routes) {
			t.Fatalf("an exit node routes the default routes into its tunnel: %v", x.router.last().Routes)
		}
		if !h.state().AdvertiseExitNode {
			t.Fatal("the offer was not stored")
		}
		if err := h.b.Down(context.Background()); err != nil {
			t.Fatal(err)
		}
		if rc := x.router.last(); hasDefault(rc.Routes) || !rc.Forward.IsZero() || len(h.b.desired.ExtraRoutes) != 0 || !x.lastExit().IsZero() {
			t.Fatalf("after down: %+v, extra %v, exit DNS %+v", rc, h.b.desired.ExtraRoutes, x.lastExit())
		}
	})
	bubble(t, 1, func(t *testing.T, h *harness) {
		newExitRig(h, false)
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, AdvertiseExitNode: on()}); !errors.Is(err, ErrNoSubnetRouter) {
			t.Fatalf("offer on a node that cannot forward: %v", err)
		}
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, AdvertiseExitNode: on(), ExitNode: str("p2")}); !errors.Is(err, ErrExitNodeConflict) {
			t.Fatalf("offer with an exit node: %v", err)
		}
		if h.registerCount() != 0 {
			t.Fatal("a refused Up reached the server")
		}
	})
}

// A stored exit offer on a node that cannot forward (a userspace TUN) is
// kept but neither advertised nor served, with a warning.
func TestP3_StoredExitOfferUnserved(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		newExitRig(h, false)
		h.st = State{ServerURL: "http://s", ServerKey: pinP, NodeID: 7, Addresses: selfAddr, AdvertiseExitNode: true}
		if err := h.up(Prefs{}); err != nil {
			t.Fatal(err)
		}
		if got := h.lastReq().AdvertiseRoutes; len(got) != 0 {
			t.Fatalf("advertised %v", got)
		}
		if ws := h.b.Status().Warnings; len(ws) != 1 || !strings.Contains(ws[0], "the stored exit node offer is neither advertised nor served") {
			t.Fatalf("warnings %q", ws)
		}
	})
}

// A stored exit offer kept on Up before the first netmap keeps its
// forwarding (Forwarding.within), and one dropped by Up loses it.
func TestP3_ExitForwardingWithin(t *testing.T) {
	f := Forwarding{IPv4: true, IPv6: true, Routes: slices.Concat(pfxs("10.0.1.0/24"), defaultRoutes), Sources: pfxs("100.64.0.0/10")}
	if got := f.within(routing{advertiseExit: true}); !got.equal(Forwarding{IPv4: true, IPv6: true, Routes: defaultRoutes, SNAT: true, Sources: f.Sources}) {
		t.Fatalf("offer kept: %+v", got)
	}
	if got := f.within(routing{advertise: pfxs("10.0.1.0/24")}); !got.equal(Forwarding{IPv4: true, Routes: pfxs("10.0.1.0/24"), Sources: f.Sources}) {
		t.Fatalf("offer dropped: %+v", got)
	}
}

// peerRoutes (Paths' overlay, the LAN warning) never takes an exit
// peer's default routes: as overlay they would rule out every endpoint.
func TestP3_PeerRoutesWithoutDefaults(t *testing.T) {
	ps := []PeerConfig{{AllowedIPs: slices.Concat(pfxs("100.64.0.2/32", "10.0.1.0/24"), defaultRoutes)}}
	if got := peerRoutes(ps, pfxs("100.64.0.0/10")); !slices.Equal(got, pfxs("10.0.1.0/24")) {
		t.Fatalf("peer routes %v", got)
	}
}

// Desired.Validate refuses an exit DNS address that is not IPv4 or with
// no exit node chosen.
func TestP3_ExitDNSValidate(t *testing.T) {
	for _, e := range []ExitDNS{{Via: netip.MustParseAddr("100.64.0.2")}, {Active: true, Via: netip.MustParseAddr("fd00::2")}} {
		if err := (Desired{ExitDNS: e}).Validate(); err == nil || !strings.Contains(err.Error(), "exit DNS") {
			t.Errorf("%+v: %v", e, err)
		}
	}
	if err := (Desired{ExitDNS: ExitDNS{Active: true, Via: netip.MustParseAddr("100.64.0.2")}}).Validate(); err != nil {
		t.Fatal(err)
	}
}

func (h *harness) lastReq() wire.MapRequest {
	return get(h, func() wire.MapRequest { return h.reqs[len(h.reqs)-1] })
}

// netmapNow is the netmap mapFn serves now.
func (h *harness) netmapNow() *wire.MapResponse {
	fn := get(h, func() func(context.Context) (*wire.MapResponse, error) { return h.mapFn })
	nm, _ := fn(context.Background()) // drop: serve's mapFn never fails
	return nm
}

// A new exit node the first netmap allows is saved with it; a failed
// save fails that netmap (the stream reopens) and the next one checks
// and saves again. AllowLAN given to Up is kept.
func TestP3_ExitChoiceSavedWithTheFirstNetmap(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		x := newExitRig(h, false)
		opens := 0
		h.serve(func() *wire.MapResponse {
			h.mu.Lock()
			if opens++; opens == 1 {
				h.saveErr = errors.New("disk full")
			} else {
				h.saveErr = nil
			}
			h.mu.Unlock()
			return exitNetmap(exitPeerNode(2))
		})
		h.b.Up(context.Background(), Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, ExitNode: str("p2"), ExitNodeAllowLAN: on()}) // drop: the first attempt fails on the save, the retry is what counts
		synctest.Wait()
		h.advance(h.lastWait())
		if st := h.state(); st.ExitNode != "p2" || !st.ExitNodeAllowLAN {
			t.Fatalf("state %+v", st)
		}
		if !strings.Contains(h.logText(), "saving the exit node choice: disk full") || !x.lastExit().AllowLAN {
			t.Fatalf("logs %s, exit DNS %+v", h.logText(), x.lastExit())
		}
	})
}

// Review major 7: with an exit node and addresses stored, a restart
// closes everything before control is reached: the default routes go in
// with no peer to carry them, and every name points at the stored
// MagicDNS address (answered SERVFAIL there), while the server cannot be
// reached at all. The netmap's MagicDNS address is stored while an exit
// node is in use.
func TestP3F_7_FailClosedBeforeControl(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		x := newExitRig(h, false)
		svc := netip.MustParseAddr("100.127.255.254")
		h.st = State{ServerURL: "http://s", ServerKey: pinP, NodeID: 7, Addresses: selfAddr, WantRunning: true, ExitNode: "p2", ExitDNSAddr: svc, ExitDNSSuffix: "lochness.internal"}
		reg := h.register
		h.set(func() {
			h.register = func(context.Context, wire.RegisterRequest) (wire.RegisterResponse, error) {
				return wire.RegisterResponse{}, errors.New("server unreachable")
			}
		})
		if err := h.up(Prefs{}); err == nil {
			t.Fatal("up reached an unreachable server")
		}
		rc := x.router.last()
		if !hasDefault(rc.Routes) || len(rc.Addresses) == 0 || len(x.dns.cfgs) == 0 || x.dns.cfgs[0] == nil || x.dns.cfgs[0].ServiceAddr != svc ||
			!x.dns.exit[0].Active || x.dns.exit[0].Via.IsValid() {
			t.Fatalf("before control: router %+v, dns %+v %+v", rc, x.dns.cfgs, x.dns.exit)
		}
		h.downAtEnd()
		// A failing early apply is logged; the registration retries it.
		x.dns.err = errors.New("dns port down")
		h.up(Prefs{}) // drop: the server is still unreachable
		if !strings.Contains(h.logText(), "closing the exit node's routes and DNS before connecting: ") {
			t.Fatalf("logs %s", h.logText())
		}
		x.dns.err = nil
		h.downAtEnd()

		// Stored from the netmap while the exit node is in use; a failed
		// save fails that netmap and the next one saves.
		h.st = State{ServerURL: "http://s", ServerKey: pinP, NodeID: 7, Addresses: selfAddr, ExitNode: "p2"}
		h.set(func() { h.register = reg })
		opens := 0
		h.serve(func() *wire.MapResponse {
			h.mu.Lock()
			if opens++; opens == 1 {
				h.saveErr = errors.New("disk full")
			} else {
				h.saveErr = nil
			}
			h.mu.Unlock()
			return exitNetmap(exitPeerNode(2))
		})
		h.up(Prefs{}) // drop: the first netmap fails on the save, the retry is what counts
		h.advance(h.lastWait())
		if !strings.Contains(h.logText(), "saving the exit node's DNS address: disk full") {
			t.Fatalf("logs %s", h.logText())
		}
		if st := h.state(); st.ExitDNSAddr != svc || st.ExitDNSSuffix == "" {
			t.Fatalf("stored %+v", st)
		}
		none := ""
		if err := h.up(Prefs{ExitNode: &none}); err != nil {
			t.Fatal(err)
		}
		if st := h.state(); st.ExitDNSAddr.IsValid() {
			t.Fatalf("kept with no exit node: %+v", st)
		}
	})
}

// Lead ruling (row 132), core: while an exit node is chosen the router
// gets the host's LAN prefixes (from link changes: private and
// link-local ones) and whether --exit-node-allow-lan keeps them local; a
// link change moves them; with no exit node none; a failing apply after
// the change is logged.
func TestP3F_132_ExitLANToRouter(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		x := newExitRig(h, false)
		_, links := withLinks(h)
		d := h.b.d
		d.Reconciler = NewReconciler(ReconcilerDeps{DataPlane: h, Router: x.router, DNS: x.dns, Logf: h.logs.Logf})
		h.b = NewBackend(d)
		h.serve(func() *wire.MapResponse { return exitNetmap(exitPeerNode(2)) })
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, ExitNode: str("p2"), ExitNodeAllowLAN: on()}); err != nil {
			t.Fatal(err)
		}
		links.link(LinkChange{DefaultInterface: "eth0", Addrs: pfxs("192.168.1.5/24", "203.0.113.9/24", "fe80::1/64")})
		links.link(LinkChange{DefaultInterface: "eth0", Addrs: pfxs("192.168.7.5/24", "203.0.113.9/24")})
		if rc := x.router.last(); !slices.Equal(rc.LAN, pfxs("192.168.7.0/24")) || !rc.AllowLAN || !hasDefault(rc.Routes) {
			t.Fatalf("router %+v", rc)
		}
		x.router.err = errors.New("router gone")
		links.link(LinkChange{DefaultInterface: "eth0", Addrs: pfxs("10.1.0.5/16")})
		if !strings.Contains(h.logText(), "following the LAN for the exit node after a link change: ") {
			t.Fatalf("logs %s", h.logText())
		}
		x.router.err = nil
		none := ""
		if err := h.up(Prefs{ExitNode: &none}); err != nil {
			t.Fatal(err)
		}
		if rc := x.router.last(); rc.LAN != nil || hasDefault(rc.Routes) {
			t.Fatalf("no exit node: router %+v", rc)
		}
		h.downAtEnd()
	})
}

// Fix round 2 F4: the first link state (the baseline) already gives the
// router the host's LAN while an exit node is in use; before, only a
// second, changed state did, so the LAN halves (macOS) or throws (Linux,
// allow-LAN) were missing from the start.
func TestP3F2_F4_BaselineLANApplied(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		x := newExitRig(h, false)
		_, links := withLinks(h)
		d := h.b.d
		d.Reconciler = NewReconciler(ReconcilerDeps{DataPlane: h, Router: x.router, DNS: x.dns, Logf: h.logs.Logf})
		h.b = NewBackend(d)
		h.serve(func() *wire.MapResponse { return exitNetmap(exitPeerNode(2)) })
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, ExitNode: str("p2")}); err != nil {
			t.Fatal(err)
		}
		links.link(LinkChange{DefaultInterface: "eth0", Addrs: pfxs("192.168.1.5/24", "203.0.113.9/24")})
		if rc := x.router.last(); !slices.Equal(rc.LAN, pfxs("192.168.1.0/24")) || rc.AllowLAN || !hasDefault(rc.Routes) {
			t.Fatalf("after the baseline: router %+v", rc)
		}
		n := len(x.router.calls)
		links.link(LinkChange{DefaultInterface: "eth0", Addrs: pfxs("192.168.1.5/24", "203.0.113.9/24")})
		if len(x.router.calls) != n {
			t.Fatal("an unchanged LAN set the router again")
		}
		h.downAtEnd()
	})
}

// Fix round 2 F6: only host prefixes inside the LAN ranges count as the
// LAN: 192.168.1.5/12 (192.160.0.0/12, public) never does.
func TestP3F2_F6_ExitLANContained(t *testing.T) {
	h := &Backend{hostLAN: pfxs("192.168.1.5/12", "10.2.3.4/16", "172.31.0.9/12", "8.8.8.8/24", "fd12::5/64", "192.168.9.9/32")}
	if got := h.exitLAN(); !slices.Equal(got, pfxs("10.2.0.0/16", "172.16.0.0/12", "fd12::/64")) {
		t.Fatalf("exitLAN %v", got)
	}
}

// Fix round 2 F3: a Down that finds nothing applied in this run (the
// first Up still trying, or its fail-closed apply failed) still releases
// what an exit node left closed (the router's kept table, the DNS
// capture), so the host is not cut off after lochness down; both orders.
func TestP3F2_F3_DownReleasesTheKeptExit(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		x := newExitRig(h, false)
		st := State{ServerURL: "http://s", ServerKey: pinP, NodeID: 7, Addresses: selfAddr, WantRunning: true, ExitNode: "p2"}
		// (a) down before any Up ran.
		h.st = st
		if err := h.b.Down(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(x.router.calls) != 1 || len(x.router.last().Routes)+len(x.router.last().Addresses) != 0 ||
			len(x.dns.cfgs) != 1 || x.dns.cfgs[0] != nil || x.dns.exit[0].Active {
			t.Fatalf("(a) router %+v, dns %+v %+v", x.router.calls, x.dns.cfgs, x.dns.exit)
		}
		if h.state().WantRunning {
			t.Fatal("down kept WantRunning")
		}
		// (b) the fail-closed apply failed at the router, the server is
		// unreachable: down releases all the same.
		h.st = st
		h.set(func() {
			h.register = func(context.Context, wire.RegisterRequest) (wire.RegisterResponse, error) {
				return wire.RegisterResponse{}, errors.New("server unreachable")
			}
		})
		x.router.err = errors.New("router busy")
		h.up(Prefs{}) // drop: unreachable
		x.router.err = nil
		n := len(x.router.calls)
		h.downAtEnd()
		if len(x.router.calls) != n+1 || len(x.router.last().Routes) != 0 || x.dns.cfgs[len(x.dns.cfgs)-1] != nil {
			t.Fatalf("(b) router %+v, dns %+v", x.router.calls, x.dns.cfgs)
		}
		// A failing release fails the Down.
		h.st = st
		x.router.err = errors.New("router gone")
		if err := h.b.Down(context.Background()); err == nil || !strings.Contains(err.Error(), "releasing the exit node's routes and DNS") {
			t.Fatalf("Down: %v", err)
		}
		x.router.err = nil
		// No exit node stored: released all the same (rework, invariant 2:
		// the state may be stale; row 167 supersedes row 157's "nothing set").
		h.st = State{ServerURL: "http://s", ServerKey: pinP, NodeID: 7, Addresses: selfAddr}
		n = len(x.router.calls)
		h.downAtEnd()
		if len(x.router.calls) != n+1 || len(x.router.last().Routes)+len(x.router.last().Addresses) != 0 {
			t.Fatalf("a down with no exit node stored: router %+v", x.router.calls[n:])
		}
	})
}

// Fix round 2 F5: an exit node not yet checked against a netmap (a
// stopped node told up --exit-node X) does not blackhole before control:
// only the validated (stored) choice fails closed at the start.
func TestP3F2_F5_UncheckedExitNotClosedAtStart(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		x := newExitRig(h, false)
		h.st = State{ServerURL: "http://s", ServerKey: pinP, NodeID: 7, Addresses: selfAddr}
		h.set(func() {
			h.register = func(context.Context, wire.RegisterRequest) (wire.RegisterResponse, error) {
				return wire.RegisterResponse{}, errors.New("server unreachable")
			}
		})
		h.up(Prefs{ExitNode: str("p9")}) // drop: unreachable
		for _, rc := range x.router.calls {
			if hasDefault(rc.Routes) {
				t.Fatalf("an unchecked exit node closed the routes: %+v", rc)
			}
		}
		h.downAtEnd()
	})
}

// Fix round 2 F8: up --exit-node "" releases the exit node's routes and
// DNS capture at once, not at the first registration (which an
// unreachable server puts off): with the tunnel up the default routes
// and exit DNS go and the overlay stays; before it, what the previous
// run left is released.
func TestP3F2_F8_DroppedExitReleasedAtOnce(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		x := newExitRig(h, false)
		h.serve(func() *wire.MapResponse { return exitNetmap(exitPeerNode(2)) })
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, ExitNode: str("p2")}); err != nil {
			t.Fatal(err)
		}
		if !hasDefault(x.router.last().Routes) {
			t.Fatalf("router %+v", x.router.last())
		}
		h.set(func() {
			h.register = func(context.Context, wire.RegisterRequest) (wire.RegisterResponse, error) {
				return wire.RegisterResponse{}, errors.New("server unreachable")
			}
			h.mapFn = func(context.Context) (*wire.MapResponse, error) { return nil, errors.New("server unreachable") }
		})
		h.up(Prefs{ExitNode: str("")}) // drop: the server may be unreachable
		rc := x.router.last()
		if hasDefault(rc.Routes) || len(rc.Addresses) == 0 || x.lastExit().Active {
			t.Fatalf("after --exit-node \"\": router %+v, exit %+v", rc, x.lastExit())
		}
		h.downAtEnd()
		// Before the tunnel: the previous run's kept exit is released.
		h.st = State{ServerURL: "http://s", ServerKey: pinP, NodeID: 7, Addresses: selfAddr, WantRunning: true, ExitNode: "p2"}
		x2 := newExitRig(h, false)
		h.up(Prefs{ExitNode: str("")}) // drop: unreachable
		if len(x2.router.calls) == 0 || len(x2.router.calls[0].Routes)+len(x2.router.calls[0].Addresses) != 0 {
			t.Fatalf("before the tunnel: router %+v", x2.router.calls)
		}
		h.downAtEnd()
		// A failing release fails the Up (row 157) and is logged; the node
		// runs on and its first registration retries it.
		h.st = State{ServerURL: "http://s", ServerKey: pinP, NodeID: 7, Addresses: selfAddr, WantRunning: true, ExitNode: "p2"}
		x3 := newExitRig(h, false)
		x3.router.err = errors.New("router busy")
		err := h.up(Prefs{ExitNode: str("")})
		x3.router.err = nil
		if err == nil || !strings.Contains(err.Error(), "router busy") || !strings.Contains(h.logText(), "releasing the exit node's routes and DNS: ") {
			t.Fatalf("Up %v, logs %s", err, h.logText())
		}
		if h.b.Status().BackendState == localapi.StateStopped {
			t.Fatal("a failed release stopped the node")
		}
		h.downAtEnd()
	})
}
