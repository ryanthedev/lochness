package core

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/netaddr"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

var lan = pfx("10.0.1.0/24")

// router is peer b serving routes: they follow its address in
// AllowedIPs and are its PrimaryRoutes, as the server sends them.
func routerPeer(b byte, routes ...string) wire.Node {
	p := peer(b)
	p.PrimaryRoutes = pfxs(routes...)
	p.AllowedIPs = append(p.AllowedIPs, p.PrimaryRoutes...)
	return p
}

// routesRig is a Backend whose router is recorded.
func routesRig(h *harness, subnetRouter bool) *routeRouter {
	var log []string
	router := &routeRouter{log: &log}
	h.b = NewBackend(BackendDeps{Identity: h, Control: h, State: h, Endpoints: h,
		Reconciler: NewReconciler(ReconcilerDeps{DataPlane: h, Router: router, Logf: h.logs.Logf}), Clock: h.clk, Random: &xorshift{1},
		Logf: h.logs.Logf, SubnetRouter: subnetRouter})
	return router
}

func (h *harness) lastPeers() []PeerConfig {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.dpCalls[len(h.dpCalls)-1].Peers
}

func on() *bool  { t := true; return &t }
func off() *bool { f := false; return &f }

// DW-6.2 (node): with --accept-routes off an approved route a peer serves
// is in neither its AllowedIPs nor RouterConfig.Routes; on, it is in
// both. The peer's own address is kept either way.
func TestP3_DW_6_2_AcceptRoutesOff(t *testing.T) {
	for _, accept := range []bool{false, true} {
		bubble(t, 1, func(t *testing.T, h *harness) {
			router := routesRig(h, false)
			h.peers = []wire.Node{routerPeer(2, "10.0.1.0/24")}
			if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, AcceptRoutes: &accept}); err != nil {
				t.Fatal(err)
			}
			allowed := h.lastPeers()[0].AllowedIPs
			routes := router.last().Routes
			if slices.Contains(allowed, lan) != accept || slices.Contains(routes, lan) != accept {
				t.Fatalf("accept %v: allowed IPs %v, routes %v", accept, allowed, routes)
			}
			if !slices.Contains(allowed, pfx("100.64.0.2/32")) || !slices.Contains(routes, pfx("100.64.0.2/32")) {
				t.Fatalf("accept %v: the peer's own address is missing: %v, %v", accept, allowed, routes)
			}
		})
	}
}

// DW-6.4 (node): with --accept-routes on, a peer offering 0.0.0.0/0 and
// ::/0 (or a route the netmap's overlay or DNS address refuses, or one
// inside a route this node advertises itself) puts it in neither
// AllowedIPs nor RouterConfig.Routes; other routes pass.
func TestP3_DW_6_4_PeerDefaultRouteIgnored(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		router := routesRig(h, true)
		h.set(func() {
			h.mapFn = func(context.Context) (*wire.MapResponse, error) {
				nm := netmap(routerPeer(2, "0.0.0.0/0", "::/0", "100.64.5.0/24", "10.99.0.0/24", "192.168.1.128/25", "172.16.0.0/12"))
				nm.OverlayPrefixes, nm.DNS = pfxs("100.64.0.0/10", "fd7a::/48"), testDNS("10.99.0.53")
				return nm, nil
			}
		})
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, AcceptRoutes: on(), AdvertiseRoutes: pfxs("192.168.1.0/24")}); err != nil {
			t.Fatal(err)
		}
		allowed := h.lastPeers()[0].AllowedIPs
		if want := pfxs("100.64.0.2/32", "172.16.0.0/12"); !slices.Equal(allowed, want) {
			t.Fatalf("allowed IPs %v, want %v", allowed, want)
		}
		for _, r := range router.last().Routes {
			if netaddr.IsDefaultRoute(r) || r.Bits() < 8 {
				t.Fatalf("a default route reached the router: %v", router.last().Routes)
			}
		}
		if !slices.Contains(router.last().Routes, pfx("172.16.0.0/12")) {
			t.Fatalf("routes %v", router.last().Routes)
		}
	})
}

// A subnet router forwards a route once the server serves it through the
// node (PrimaryRoutes) and the node still advertises it: forwarding for
// that family, SNAT as chosen, the overlay prefixes as SNAT sources. A
// Down turns it off.
func TestP3_ForwardingFollowsServedRoutes(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		router := routesRig(h, true)
		served := pfxs()
		h.set(func() {
			h.mapFn = func(context.Context) (*wire.MapResponse, error) {
				nm := netmap(peer(2))
				nm.Self.PrimaryRoutes, nm.OverlayPrefixes = served, pfxs("100.64.0.0/10", "fd7a::/48")
				return nm, nil
			}
		})
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, AdvertiseRoutes: pfxs("10.0.1.0/24", "fd12::/64"), SNATSubnetRoutes: off()}); err != nil {
			t.Fatal(err)
		}
		if f := router.last().Forward; !f.IsZero() {
			t.Fatalf("forwarding before approval: %+v", f)
		}
		served = pfxs("10.0.1.0/24", "10.0.9.0/24") // 10.0.9.0/24: not advertised here
		h.send(push{nm: func() *wire.MapResponse { nm, _ := h.mapFn(context.Background()); return nm }()})
		want := Forwarding{IPv4: true, Routes: pfxs("10.0.1.0/24"), SNAT: false, Sources: pfxs("100.64.0.0/10", "fd7a::/48")}
		if f := router.last().Forward; !f.equal(want) {
			t.Fatalf("forwarding %+v, want %+v", f, want)
		}
		if !strings.Contains(strings.Join(h.logs.Lines(), "\n"), "forwarding (IPv4 true, IPv6 false, SNAT false)") {
			t.Fatalf("logs %v", h.logs.Lines())
		}
		if err := h.b.Down(context.Background()); err != nil {
			t.Fatal(err)
		}
		if f := router.last().Forward; !f.IsZero() {
			t.Fatalf("forwarding after down: %+v", f)
		}
	})
}

// The route choices: refused routes, too many, or routes on a node that
// cannot forward fail Up before anything reaches the server; the choices
// are saved with the registration, and an Up with none given (a daemon
// restart) keeps them; an empty list clears the routes.
func TestP3_DW_6_4_RoutePrefs(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		routesRig(h, true)
		base := Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP}
		for _, c := range []struct {
			routes []netip.Prefix
			want   string
		}{
			{pfxs("0.0.0.0/0"), "--advertise-exit-node"},
			{pfxs("::/0"), "--advertise-exit-node"},
			{pfxs("0.0.0.0/1"), "this network"},
			{pfxs("127.0.0.0/8"), "loopback"},
			{pfxs("10.0.1.5/24"), "not a network address"},
			{manyRoutes(wire.MaxAdvertiseRoutes + 1), "at most 64"},
		} {
			p := base
			p.AdvertiseRoutes = c.routes
			if err := h.up(p); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("routes %v: %v, want %q", c.routes, err, c.want)
			}
		}
		if h.maps != 0 || len(h.registers) != 0 {
			t.Fatalf("a refused route reached the server: %d maps, %d registers", h.maps, len(h.registers))
		}
		p := base
		p.AdvertiseRoutes, p.AcceptRoutes = pfxs("192.168.0.0/16", "10.0.1.0/24", "10.0.1.0/24"), on()
		if err := h.up(p); err != nil {
			t.Fatal(err)
		}
		st := h.saves[len(h.saves)-1]
		if !slices.Equal(st.AdvertiseRoutes, pfxs("10.0.1.0/24", "192.168.0.0/16")) || !st.AcceptRoutes || st.NoSNAT {
			t.Fatalf("saved %+v", st)
		}
		if got := h.reqs[len(h.reqs)-1].AdvertiseRoutes; !slices.Equal(got, st.AdvertiseRoutes) {
			t.Fatalf("map request routes %v", got)
		}
		if err := h.up(Prefs{}); err != nil { // the restart path
			t.Fatal(err)
		}
		if st := h.saves[len(h.saves)-1]; !slices.Equal(st.AdvertiseRoutes, pfxs("10.0.1.0/24", "192.168.0.0/16")) || !st.AcceptRoutes {
			t.Fatalf("restart saved %+v", st)
		}
		if err := h.up(Prefs{AdvertiseRoutes: []netip.Prefix{}, SNATSubnetRoutes: off()}); err != nil {
			t.Fatal(err)
		}
		if st := h.saves[len(h.saves)-1]; st.AdvertiseRoutes != nil && len(st.AdvertiseRoutes) != 0 || !st.NoSNAT || !st.AcceptRoutes {
			t.Fatalf("cleared: saved %+v", st)
		}
		if got := h.reqs[len(h.reqs)-1].AdvertiseRoutes; len(got) != 0 {
			t.Fatalf("map request routes after clearing %v", got)
		}
	})
	bubble(t, 1, func(t *testing.T, h *harness) {
		routesRig(h, false)
		err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, AdvertiseRoutes: pfxs("10.0.1.0/24")})
		if !errors.Is(err, ErrNoSubnetRouter) {
			t.Fatalf("routes on a node that cannot forward: %v", err)
		}
		// Accepting routes needs no forwarding.
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, AcceptRoutes: on()}); err != nil {
			t.Fatal(err)
		}
	})
}

// A move to another server (with its key) keeps the route choices: they
// are this node's, not the server's.
func TestRoutePrefsSurviveAServerMove(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		routesRig(h, true)
		h.st = State{ServerURL: "http://old", ServerKey: pinQ, NodeID: 3, Addresses: selfAddr, AdvertiseRoutes: pfxs("10.0.1.0/24"), AcceptRoutes: true, NoSNAT: true}
		if err := h.up(Prefs{ServerURL: "http://new", ServerKey: pinP, AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		if st := h.saves[len(h.saves)-1]; st.ServerURL != "http://new" || !slices.Equal(st.AdvertiseRoutes, pfxs("10.0.1.0/24")) || !st.AcceptRoutes || !st.NoSNAT {
			t.Fatalf("saved %+v", st)
		}
	})
}

// Once a netmap names the overlay and the DNS address, a route they
// refuse is left out of what the node advertises (logged once), on the
// next map call too.
func TestAdvertisedRoutesCheckedAgainstTheNetmap(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		routesRig(h, true)
		h.set(func() {
			h.mapFn = func(context.Context) (*wire.MapResponse, error) {
				nm := netmap()
				nm.OverlayPrefixes, nm.DNS = pfxs("10.64.0.0/10", "fd7a::/48"), testDNS("10.0.9.53")
				nm.Self.HomeDERP = 0
				return nm, nil
			}
		})
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, AdvertiseRoutes: pfxs("10.64.1.0/24", "10.0.9.0/24", "192.168.0.0/16")}); err != nil {
			t.Fatal(err)
		}
		// The stream open went before any netmap: everything was sent.
		if got := h.reqs[0].AdvertiseRoutes; len(got) != 3 {
			t.Fatalf("stream open routes %v", got)
		}
		for range 2 {
			if got := h.b.mapRequest(h.b.cur.s, nil, 0).AdvertiseRoutes; !slices.Equal(got, pfxs("192.168.0.0/16")) {
				t.Fatalf("after the netmap: %v", got)
			}
		}
		n := 0
		for _, l := range h.logs.Lines() {
			if strings.Contains(l, "not advertising routes the tailnet refuses: route 10.0.9.0/24 holds the MagicDNS address 10.0.9.53; route 10.64.1.0/24 overlaps the overlay range 10.64.0.0/10") {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("refusal logged %d times: %v", n, h.logs.Lines())
		}
	})
}

func TestForwardingSourcesValidated(t *testing.T) {
	if err := (Desired{Forward: Forwarding{IPv4: true, Sources: []netip.Prefix{{}}}}).Validate(); err == nil || !strings.Contains(err.Error(), "forwarding source") {
		t.Fatalf("Validate: %v", err)
	}
}

func manyRoutes(n int) []netip.Prefix {
	out := make([]netip.Prefix, n)
	for i := range out {
		out[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i), 0, 0}), 16)
	}
	return out
}

// Review fix (2026-11-24): the node forwards a primary route only when
// the netmap's own overlay and DNS address allow it, whatever the
// server says: a primary route inside the overlay, one holding the DNS
// address, or a default route never reaches Forward.Routes (a default
// route would make the MASQUERADE rule lose its -d).
func TestServedRoutesCheckedAgainstTheNetmap(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		router := routesRig(h, true)
		h.set(func() {
			h.mapFn = func(context.Context) (*wire.MapResponse, error) {
				nm := netmap(peer(2))
				nm.OverlayPrefixes, nm.DNS = pfxs("100.64.0.0/10", "fd7a::/48"), testDNS("10.99.0.53")
				nm.Self.PrimaryRoutes = pfxs("10.0.1.0/24", "100.64.5.0/24", "10.99.0.0/24", "0.0.0.0/0", "fd7a::/64")
				return nm, nil
			}
		})
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, AdvertiseRoutes: pfxs("10.0.1.0/24", "100.64.5.0/24", "10.99.0.0/24", "fd7a::/64")}); err != nil {
			t.Fatal(err)
		}
		if f := router.last().Forward; !slices.Equal(f.Routes, pfxs("10.0.1.0/24")) || !f.IPv4 || f.IPv6 {
			t.Fatalf("forwarding %+v, want 10.0.1.0/24 only", f)
		}
		h.downAtEnd()
	})
}

// Review fix (2026-11-24): a move to another server drops the old
// server's overlay, DNS and forwarding when the node registers there, so
// the stream open advertises every route (the old overlay refused one)
// and nothing is forwarded for the old server; once the new server's
// netmap refuses a route, exactly one map call sends the routes without
// it, and a repeated netmap sends none. A node with no routes makes no
// such call.
func TestServerMoveResetsTheNetmapState(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		router := routesRig(h, true)
		routes := pfxs("10.64.1.0/24", "100.64.7.0/24", "192.168.0.0/16")
		old := func(context.Context) (*wire.MapResponse, error) {
			nm := netmap()
			nm.OverlayPrefixes, nm.DNS = pfxs("10.64.0.0/10"), testDNS("10.64.0.53")
			nm.Self.PrimaryRoutes = pfxs("100.64.7.0/24", "192.168.0.0/16")
			return nm, nil
		}
		h.set(func() { h.mapFn = old })
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, AdvertiseRoutes: routes}); err != nil {
			t.Fatal(err)
		}
		if f := router.last().Forward; len(f.Routes) != 2 {
			t.Fatalf("forwarding on the old server %+v", f)
		}
		var atOpen Forwarding
		opened := false
		nmNew := func() *wire.MapResponse {
			nm := netmap()
			nm.OverlayPrefixes = pfxs("100.64.0.0/10")
			return nm
		}
		h.set(func() {
			h.mapFn = func(context.Context) (*wire.MapResponse, error) {
				if !opened {
					opened, atOpen = true, router.last().Forward
				}
				return nmNew(), nil
			}
		})
		n := len(h.reqs)
		if err := h.up(Prefs{ServerURL: "http://new", AuthKey: "k", ServerKey: pinP}); err != nil {
			t.Fatal(err)
		}
		reqs := get(h, func() []wire.MapRequest { return slices.Clone(h.reqs[n:]) })
		if len(reqs) != 2 || !reqs[0].Stream || !slices.Equal(reqs[0].AdvertiseRoutes, routes) || reqs[1].Stream ||
			!slices.Equal(reqs[1].AdvertiseRoutes, pfxs("10.64.1.0/24", "192.168.0.0/16")) {
			t.Fatalf("map calls after the move %+v", reqs)
		}
		if !atOpen.IsZero() || !router.last().Forward.IsZero() {
			t.Fatalf("forwarding at the new stream's open %+v, after its netmap %+v", atOpen, router.last().Forward)
		}
		if !strings.Contains(h.logText(), "advertised routes [10.64.1.0/24 192.168.0.0/16] reported") {
			t.Fatalf("logs %s", h.logText())
		}
		h.send(push{nm: nmNew()})
		if got := get(h, func() int { return len(h.reqs) }); got != n+2 {
			t.Fatalf("%d map calls after a repeated netmap, want %d", got, n+2)
		}
		h.downAtEnd()
	})
	bubble(t, 1, func(t *testing.T, h *harness) {
		routesRig(h, true)
		h.st = State{ServerURL: "http://old", ServerKey: pinQ, NodeID: 3, Addresses: selfAddr}
		h.set(func() {
			h.mapFn = func(context.Context) (*wire.MapResponse, error) {
				nm := netmap()
				nm.OverlayPrefixes = pfxs("100.64.0.0/10")
				return nm, nil
			}
		})
		if err := h.up(Prefs{ServerURL: "http://new", ServerKey: pinP, AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		if got := h.mapCount(); got != 1 {
			t.Fatalf("%d map calls for a node without routes, want the stream only", got)
		}
		h.downAtEnd()
	})
}
