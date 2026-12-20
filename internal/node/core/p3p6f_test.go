package core

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// fwdFailRouter is a Router whose forwarding fails, as osrouter's does on
// a host without iptables or the conntrack match: a Set with Forward
// returns an ErrForwarding error naming the command and its output (while
// fail is set); everything else succeeds. Calls are recorded.
type fwdFailRouter struct {
	mu    sync.Mutex
	fail  bool
	bare  error // returned by a Set without Forward
	calls []RouterConfig
}

func (r *fwdFailRouter) Set(_ context.Context, c RouterConfig) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, c)
	switch {
	case !c.Forward.IsZero() && r.fail:
		return fmt.Errorf("%w: osrouter: iptables -w -I FORWARD -o lochness0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT: exit status 2:\n"+
			"iptables v1.8.9 (nf_tables): Couldn't load match `conntrack':No such file or directory", ErrForwarding)
	case c.Forward.IsZero():
		return r.bare
	}
	return nil
}

func (r *fwdFailRouter) setFail(v bool) { r.mu.Lock(); r.fail = v; r.mu.Unlock() }

func (r *fwdFailRouter) count() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.calls) }

func (r *fwdFailRouter) last() RouterConfig {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls[len(r.calls)-1]
}

// fwdRig is a subnet router (or, with subnetRouter false, a node that
// cannot forward) whose router is router, with a fake LinkMonitor, served
// the netmap nm makes.
func fwdRig(h *harness, router Router, subnetRouter bool, nm func() *wire.MapResponse) *fakeLinks {
	links := &fakeLinks{ch: make(chan LinkChange)}
	h.b = NewBackend(BackendDeps{Identity: h, Control: h, State: h, Endpoints: h,
		Reconciler: NewReconciler(ReconcilerDeps{DataPlane: h, Router: router, Filter: h, Logf: h.logs.Logf}), Clock: h.clk, Random: &xorshift{1},
		Logf: h.logs.Logf, SubnetRouter: subnetRouter, Links: links})
	h.set(func() { h.mapFn = func(context.Context) (*wire.MapResponse, error) { return nm(), nil } })
	return links
}

func (h *harness) lastFilter() FilterSpec {
	return get(h, func() FilterSpec { return h.filters[len(h.filters)-1] })
}

func countLines(lines []string, sub string) int {
	n := 0
	for _, l := range lines {
		if strings.Contains(l, sub) {
			n++
		}
	}
	return n
}

// notServed is the warning (task 88 replaced row 112's text: the routes
// are withdrawn, not only unserved).
const notServed = "IPv4 forwarding failed, so the subnet routes [10.0.1.0/24] are withdrawn (neither advertised nor served until lochness up retries; the node stays up): " +
	"setting up forwarding for the tailnet failed: osrouter: iptables -w -I FORWARD -o lochness0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT: exit status 2: " +
	"iptables v1.8.9 (nf_tables): Couldn't load match `conntrack':No such file or directory"

// Ruling on plan 3 row 101: when setting up forwarding fails (iptables or
// xt_conntrack missing), Up still succeeds and the node keeps its peers
// and filter; the routes are not served (the router holds the config
// without Forward), and the status and the log say why, with the
// command's output, once. Netmaps that change nothing for the router do
// not retry it (no churn) and do not reopen the stream; a changed router
// config retries, a new Up retries, and once forwarding works the
// warning clears (logged once).
func TestP3P6F_3_ForwardingFailureKeepsTheNodeUp(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		router := &fwdFailRouter{fail: true}
		extra := 0
		fwdRig(h, router, true, func() *wire.MapResponse {
			nm := netmap(peer(2))
			for i := range extra {
				nm.Peers = append(nm.Peers, peer(byte(3+i)))
			}
			nm.Self.PrimaryRoutes, nm.OverlayPrefixes = pfxs("10.0.1.0/24"), pfxs("100.64.0.0/10", "fd7a::/48")
			nm.PacketFilter = []wire.FilterRule{{SrcPrefixes: pfxs("100.64.0.2/32"), Dsts: []wire.NetPortRange{{Net: pfx("10.0.1.0/24"), Ports: wire.PortRange{Last: 65535}}}}}
			return nm
		})
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, AdvertiseRoutes: pfxs("10.0.1.0/24")}); err != nil {
			t.Fatalf("Up with failing forwarding: %v", err)
		}
		st := h.b.Status()
		if st.BackendState != "Running" || len(st.Peers) != 1 || !slices.Equal(st.Warnings, []string{notServed}) || !slices.Equal(st.NotServing, pfxs("10.0.1.0/24")) {
			t.Fatalf("status %+v", st)
		}
		if f := router.last(); !f.Forward.IsZero() || !slices.Contains(f.Routes, pfx("100.64.0.2/32")) {
			t.Fatalf("the router holds %+v, want the config without forwarding", f)
		}
		if peers := h.lastPeers(); len(peers) != 1 {
			t.Fatalf("data plane peers %v", peers)
		}
		if spec := h.lastFilter(); !spec.Enforce || len(spec.Rules) != 1 {
			t.Fatalf("filter %+v", spec)
		}
		if n := countLines(h.logs.Lines(), "warning: "+notServed); n != 1 {
			t.Fatalf("warning logged %d times:\n%s", n, h.logText())
		}
		// Task 88: the next netmap sets the router once without the
		// withdrawn route (the node no longer asks to forward it), and
		// the report withdrew it.
		calls := router.count()
		nm0, _ := h.mapFn(context.Background())
		h.send(push{nm: nm0})
		if router.count() != calls+1 || !router.last().Forward.IsZero() || len(h.lastReq().AdvertiseRoutes) != 0 {
			t.Fatalf("withdrawal: %d router calls (was %d), last %+v, advertised %v", router.count(), calls, router.last(), h.lastReq().AdvertiseRoutes)
		}
		// The same netmap again: no router call, no new log, no reopen.
		calls, opens := router.count(), streamOpens(h)
		for i := range 3 {
			nm, _ := h.mapFn(context.Background())
			nm.Peers[0].Endpoints = append(nm.Peers[0].Endpoints, ap(fmt.Sprintf("198.51.100.%d:41641", i+1))) // a peer change only
			h.send(push{nm: nm})
			nm, _ = h.mapFn(context.Background())
			h.send(push{nm: nm})
		}
		if router.count() != calls || streamOpens(h) != opens || countLines(h.logs.Lines(), "warning: ") != 1 {
			t.Fatalf("churn: %d router calls (was %d), %d opens (was %d), logs:\n%s", router.count(), calls, streamOpens(h), opens, h.logText())
		}
		// A router config change elsewhere (another peer) sets the router
		// once, without the failed forwarding (its commands are not
		// rerun): the warning stays, logged once.
		h.set(func() { extra = 1 })
		nm, _ := h.mapFn(context.Background())
		h.send(push{nm: nm})
		if router.count() != calls+1 || !router.last().Forward.IsZero() || !slices.Equal(h.b.Status().Warnings, []string{notServed}) || countLines(h.logs.Lines(), "warning: ") != 1 {
			t.Fatalf("after a peer change: %d router calls (was %d), status %v", router.count(), calls, h.b.Status().Warnings)
		}
		// A change of the forwarding itself (SNAT off, via a new Up that
		// also retries) tries it again: still failing, the warning stays.
		calls = router.count()
		if err := h.up(Prefs{SNATSubnetRoutes: off()}); err != nil {
			t.Fatal(err)
		}
		tried := slices.ContainsFunc(router.calls[calls:], func(c RouterConfig) bool { return !c.Forward.IsZero() && !c.Forward.SNAT })
		if !tried || !slices.Equal(h.b.Status().Warnings, []string{notServed}) || countLines(h.logs.Lines(), "warning: ") != 1 {
			t.Fatalf("after a forwarding change: %d router calls (was %d), status %v\n%s", router.count(), calls, h.b.Status().Warnings, h.logText())
		}
		// Fixed (iptables installed), then lochness up: retried, served,
		// the warning clears.
		router.setFail(false)
		if err := h.up(Prefs{}); err != nil {
			t.Fatal(err)
		}
		if f := router.last().Forward; !slices.Equal(f.Routes, pfxs("10.0.1.0/24")) || len(h.b.Status().Warnings) != 0 || h.b.Status().NotServing != nil {
			t.Fatalf("after the fix: forward %+v, warnings %v", f, h.b.Status().Warnings)
		}
		if countLines(h.logs.Lines(), "warning cleared: "+notServed) != 1 {
			t.Fatalf("logs:\n%s", h.logText())
		}
	})
}

// A failure that is not the forwarding's (an address or route), or a
// failure to set the config without forwarding, still fails the netmap
// as before; so does an ErrForwarding error when no forwarding was asked.
func TestP3P6F_3_OtherRouterFailuresStillFail(t *testing.T) {
	ctx := context.Background()
	d := Desired{Addresses: pfxs("100.64.0.1/32"), Forward: Forwarding{IPv4: true, Routes: pfxs("10.0.1.0/24"), Sources: pfxs("100.64.0.0/10")}}
	router := &fwdFailRouter{fail: true, bare: errors.New("ip route replace: exit status 2")}
	r := NewReconciler(ReconcilerDeps{DataPlane: &recorder{}, Router: router})
	if err := r.Apply(ctx, d); err == nil || !errors.Is(err, ErrForwarding) || !strings.Contains(err.Error(), "without forwarding: ip route replace") {
		t.Fatalf("both fail: %v", err)
	}
	if r.forwardingError() != nil {
		t.Fatal("a failed Apply recorded a forwarding error")
	}
	router.bare = ErrForwarding // nonsense without Forward: a plain failure
	d.Forward = Forwarding{}
	if err := r.Apply(ctx, d); !errors.Is(err, ErrForwarding) {
		t.Fatalf("no forwarding asked: %v", err)
	}
	// Forwarding fails: an unrelated change (an address) sets the router
	// once without it; a change of the forwarding (another route) tries
	// it again; a later success clears the failure.
	router.fail, router.bare = true, nil
	d.Forward = Forwarding{IPv4: true, Routes: pfxs("10.0.1.0/24"), Sources: pfxs("100.64.0.0/10")}
	if err := r.Apply(ctx, d); err != nil || r.forwardingError() == nil {
		t.Fatalf("failing forwarding: %v, %v", err, r.forwardingError())
	}
	n0 := router.count()
	d.Addresses = pfxs("100.64.0.1/32", "fd7a::1/128")
	if err := r.Apply(ctx, d); err != nil || router.count() != n0+1 || !router.last().Forward.IsZero() || r.forwardingError() == nil {
		t.Fatalf("unrelated change: %v, %d calls (was %d), last %+v", err, router.count(), n0, router.last())
	}
	d.Forward.Routes = pfxs("10.0.1.0/24", "10.0.2.0/24")
	if err := r.Apply(ctx, d); err != nil || router.count() != n0+3 || r.forwardingError() == nil {
		t.Fatalf("forwarding change: %v, %d calls (was %d)", err, router.count(), n0)
	}
	router.setFail(false)
	d.Forward.Routes = pfxs("10.0.1.0/24")
	if err := r.Apply(ctx, d); err != nil || r.forwardingError() != nil || router.last().Forward.IsZero() {
		t.Fatalf("fixed: %v, %v", err, r.forwardingError())
	}
	d.Forward = Forwarding{}
	// retryForwarding with nothing failed changes nothing.
	router.bare = nil
	if err := r.Apply(ctx, d); err != nil {
		t.Fatal(err)
	}
	n := router.count()
	r.retryForwarding()
	if err := r.Apply(ctx, d); err != nil || router.count() != n {
		t.Fatalf("retry with nothing failed: %v, %d calls (was %d)", err, router.count(), n)
	}
}

// Ruling on plan 3 row 101: lochness up --advertise-routes on a node that
// cannot forward (a userspace TUN) is refused before anything reaches the
// server (ErrNoSubnetRouter; the local API makes it a usage error), but a
// node whose routes are stored comes up: they are kept in the state,
// neither advertised nor served, and the status and log say so. Up with
// an empty list drops them and the warning.
func TestP3P6F_3_StoredRoutesOnUserspaceTUN(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		router := &fwdFailRouter{}
		fwdRig(h, router, false, func() *wire.MapResponse {
			nm := netmap(routerPeer(2, "10.0.2.0/24"))
			nm.Self.PrimaryRoutes = pfxs("10.0.1.0/24") // the server's word alone: not served
			return nm
		})
		h.st = State{ServerURL: "http://s", ServerKey: pinP, NodeID: 7, Addresses: selfAddr, WantRunning: true, AdvertiseRoutes: pfxs("10.0.1.0/24")}
		if err := h.up(Prefs{AdvertiseRoutes: pfxs("10.0.3.0/24")}); !errors.Is(err, ErrNoSubnetRouter) || h.mapCount() != 0 || h.registerCount() != 0 {
			t.Fatalf("explicit routes: %v (%d maps, %d registers)", err, h.mapCount(), h.registerCount())
		}
		if err := h.up(Prefs{}); err != nil {
			t.Fatalf("restart with stored routes: %v", err)
		}
		want := `the stored subnet routes [10.0.1.0/24] are neither advertised nor served: ` + ErrNoSubnetRouter.Error() + `; lochness up --advertise-routes "" drops them`
		if w := h.b.Status().Warnings; !slices.Equal(w, []string{want}) {
			t.Fatalf("warnings %q", w)
		}
		if countLines(h.logs.Lines(), "warning: "+want) != 1 {
			t.Fatalf("logs:\n%s", h.logText())
		}
		for _, req := range h.reqs {
			if len(req.AdvertiseRoutes) != 0 {
				t.Fatalf("advertised %v", req.AdvertiseRoutes)
			}
		}
		if f := router.last().Forward; !f.IsZero() {
			t.Fatalf("forwarding %+v", f)
		}
		if st := h.state(); !slices.Equal(st.AdvertiseRoutes, pfxs("10.0.1.0/24")) {
			t.Fatalf("stored routes lost: %+v", st)
		}
		if err := h.up(Prefs{AdvertiseRoutes: pfxs()}); err != nil {
			t.Fatal(err)
		}
		if w := h.b.Status().Warnings; len(w) != 0 || countLines(h.logs.Lines(), "warning cleared: "+want) != 1 {
			t.Fatalf("after clearing: warnings %q", w)
		}
		if err := h.up(Prefs{}); err != nil || len(h.b.Status().Warnings) != 0 {
			t.Fatalf("restart without routes: %v, %v", err, h.b.Status().Warnings)
		}
	})
}

// Ruling on plan 3 row 100: an accepted route covering this host's LAN
// (so its LAN endpoints and direct LAN paths are lost) is a status
// warning, logged once per change, not per netmap; it follows the netmap
// (route withdrawn, accept-routes off) and the link (the host moves to
// another LAN), and Down clears it.
func TestP3P6F_2_AcceptedRouteCoveringTheLANWarns(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		routes := []string{"192.168.1.0/24", "10.0.9.0/24"}
		links := fwdRig(h, &fwdFailRouter{}, false, func() *wire.MapResponse { return netmap(routerPeer(2, routes...)) })
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, AcceptRoutes: on()}); err != nil {
			t.Fatal(err)
		}
		if w := h.b.Status().Warnings; len(w) != 0 {
			t.Fatalf("before any link state: %q", w)
		}
		links.link(LinkChange{DefaultInterface: "en0", Addrs: pfxs("192.168.1.20/24", "fd00:1::20/64", "100.64.0.1/32")})
		want := "accepted subnet routes cover this host's LAN (192.168.1.0/24 covers 192.168.1.20/24): its addresses there are not offered to peers " +
			"and peers on that LAN are not reached directly, only through DERP or public addresses"
		if w := h.b.Status().Warnings; !slices.Equal(w, []string{want}) {
			t.Fatalf("warnings %q", w)
		}
		for range 3 {
			nm, _ := h.mapFn(context.Background())
			h.send(push{nm: nm})
		}
		if n := countLines(h.logs.Lines(), "warning: "+want); n != 1 {
			t.Fatalf("logged %d times:\n%s", n, h.logText())
		}
		// A route containing the LAN, or inside it, counts too.
		h.set(func() { routes = []string{"192.168.0.0/16", "192.168.1.128/25"} })
		nm, _ := h.mapFn(context.Background())
		h.send(push{nm: nm})
		if w := h.b.Status().Warnings; len(w) != 1 || !strings.Contains(w[0], "192.168.0.0/16 covers 192.168.1.20/24, 192.168.1.128/25 covers 192.168.1.20/24") {
			t.Fatalf("warnings %q", w)
		}
		// Another LAN: cleared.
		links.link(LinkChange{DefaultInterface: "en0", Addrs: pfxs("172.20.0.5/16")})
		if w := h.b.Status().Warnings; len(w) != 0 || countLines(h.logs.Lines(), "warning cleared: ") != 2 {
			t.Fatalf("after moving: %q\n%s", w, h.logText())
		}
		// Back on the LAN, then the routes go: cleared.
		links.link(LinkChange{DefaultInterface: "en0", Addrs: pfxs("192.168.1.20/24")})
		if len(h.b.Status().Warnings) != 1 {
			t.Fatalf("back: %q", h.b.Status().Warnings)
		}
		h.set(func() { routes = nil })
		nm, _ = h.mapFn(context.Background())
		h.send(push{nm: nm})
		if w := h.b.Status().Warnings; len(w) != 0 {
			t.Fatalf("routes withdrawn: %q", w)
		}
		// Accept-routes off: no route taken, no warning; Down clears too.
		h.set(func() { routes = []string{"192.168.1.0/24"} })
		if err := h.up(Prefs{AcceptRoutes: off()}); err != nil {
			t.Fatal(err)
		}
		if w := h.b.Status().Warnings; len(w) != 0 {
			t.Fatalf("accept-routes off: %q", w)
		}
		if err := h.up(Prefs{AcceptRoutes: on()}); err != nil || len(h.b.Status().Warnings) != 1 {
			t.Fatalf("on again: %v, %q", err, h.b.Status().Warnings)
		}
		if err := h.b.Down(context.Background()); err != nil {
			t.Fatal(err)
		}
		if w := h.b.Status().Warnings; len(w) != 0 {
			t.Fatalf("after down: %q", w)
		}
	})
}

// ctxRouter's forwarding Set cancels ctx and fails as the old osrouter
// did, wrapping the killed command in ErrForwarding.
type ctxRouter struct {
	fwdFailRouter
	cancel func()
}

func (r *ctxRouter) Set(ctx context.Context, c RouterConfig) error {
	if !c.Forward.IsZero() && r.cancel != nil {
		r.cancel()
		r.cancel = nil
		r.calls = append(r.calls, c)
		return fmt.Errorf("%w: osrouter: iptables -w -I FORWARD ...: signal: killed", ErrForwarding)
	}
	return r.fwdFailRouter.Set(ctx, c)
}

// Fix round, major: a router Set cut short by ctx is never taken for a
// forwarding failure, even when the error says ErrForwarding: Apply
// fails, no failure is recorded, nothing is set without forwarding on
// the dead ctx, and the next equal Apply sets the router again (and
// serves the routes). A cut-short retry after a real failure keeps the
// retry armed.
func TestP3P6F_116_CancelledSetIsNotAForwardingFailure(t *testing.T) {
	d := Desired{Addresses: pfxs("100.64.0.1/32"), Forward: Forwarding{IPv4: true, Routes: pfxs("10.0.1.0/24"), Sources: pfxs("100.64.0.0/10")}}
	ctx, cancel := context.WithCancel(context.Background())
	router := &ctxRouter{cancel: cancel}
	r := NewReconciler(ReconcilerDeps{DataPlane: &recorder{}, Router: router})
	if err := r.Apply(ctx, d); err == nil || r.forwardingError() != nil || router.count() != 1 {
		t.Fatalf("cancelled: %v, forwarding error %v, %d router calls", err, r.forwardingError(), router.count())
	}
	if err := r.Apply(context.Background(), d); err != nil || router.last().Forward.IsZero() || r.forwardingError() != nil {
		t.Fatalf("next apply: %v, last %+v", err, router.last())
	}
	// A real failure, then retryForwarding, then a cut-short retry: the
	// next Apply still tries the forwarding.
	router.setFail(true)
	d.Forward.Routes = pfxs("10.0.2.0/24")
	if err := r.Apply(context.Background(), d); err != nil || r.forwardingError() == nil {
		t.Fatalf("real failure: %v", err)
	}
	r.retryForwarding()
	ctx, cancel = context.WithCancel(context.Background())
	router.cancel = cancel
	if err := r.Apply(ctx, d); err == nil || r.forwardingError() == nil {
		t.Fatalf("cut-short retry: %v, %v", err, r.forwardingError())
	}
	router.setFail(false)
	if err := r.Apply(context.Background(), d); err != nil || router.last().Forward.IsZero() || r.forwardingError() != nil {
		t.Fatalf("after the cut-short retry: %v, last %+v, %v", err, router.last(), r.forwardingError())
	}
}

// Fix round, minor: after a forwarding failure, a same-server Up that
// changes the route choices applies them from its registration on: the
// previous session's forwarding is never retried in between. Routes
// dropped (--advertise-routes "") are not set up again; SNAT turned off
// is tried with SNAT off.
func TestP3P6F_118_UpAppliesItsRouteChoicesBeforeTheNetmap(t *testing.T) {
	for _, tc := range []struct {
		name string
		p    Prefs
		ok   func(RouterConfig) bool
	}{
		{"routes dropped", Prefs{AdvertiseRoutes: pfxs()}, func(c RouterConfig) bool { return c.Forward.IsZero() }},
		{"snat off", Prefs{SNATSubnetRoutes: off()}, func(c RouterConfig) bool { return c.Forward.IsZero() || !c.Forward.SNAT }},
	} {
		bubble(t, 1, func(t *testing.T, h *harness) {
			router := &fwdFailRouter{fail: true}
			fwdRig(h, router, true, func() *wire.MapResponse {
				nm := netmap(peer(2))
				nm.Self.PrimaryRoutes, nm.OverlayPrefixes = pfxs("10.0.1.0/24"), pfxs("100.64.0.0/10", "fd7a::/48")
				return nm
			})
			if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, AdvertiseRoutes: pfxs("10.0.1.0/24")}); err != nil {
				t.Fatal(err)
			}
			if h.b.Status().Warnings == nil {
				t.Fatal("no forwarding failure")
			}
			n := router.count()
			if err := h.up(tc.p); err != nil {
				t.Fatal(err)
			}
			router.mu.Lock()
			calls := slices.Clone(router.calls[n:])
			router.mu.Unlock()
			if len(calls) == 0 {
				t.Fatalf("%s: no router call", tc.name)
			}
			for i, c := range calls {
				if !tc.ok(c) {
					t.Fatalf("%s: router call %d after the Up set %+v", tc.name, i, c.Forward)
				}
			}
		})
	}
}
