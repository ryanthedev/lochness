package core

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/netaddr"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// famRouter is a Router whose forwarding fails per address family, as
// osrouter's does on a host without ip6tables (fail6) or without
// iptables (fail4): a Set asking for a failing family returns a
// *ForwardingError naming it (IPv4 is installed first, as osrouter
// does). Calls are recorded.
type famRouter struct {
	mu           sync.Mutex
	fail4, fail6 bool
	calls        []RouterConfig
}

func (r *famRouter) Set(_ context.Context, c RouterConfig) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, c)
	switch {
	case c.Forward.IPv4 && r.fail4:
		return &ForwardingError{Err: errors.New("osrouter: iptables -w -I FORWARD ...: exec: \"iptables\": executable file not found in $PATH")}
	case c.Forward.IPv6 && r.fail6:
		return &ForwardingError{IPv6: true, Err: errors.New("osrouter: ip6tables -w -I FORWARD ...: exec: \"ip6tables\": executable file not found in $PATH")}
	}
	return nil
}

func (r *famRouter) set(f func()) { r.mu.Lock(); defer r.mu.Unlock(); f() }

func (r *famRouter) count() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.calls) }

func (r *famRouter) last() RouterConfig {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls[len(r.calls)-1]
}

const (
	v4Route = "10.0.1.0/24"
	v6Route = "fd12::/64"
)

// famRig serves a netmap whose Self.PrimaryRoutes follow what the node
// last advertised, as the server's are (approved and advertised; the
// exit offer only as the pair): every route is approved.
func famRig(h *harness, router Router) {
	fwdRig(h, router, true, func() *wire.MapResponse { return famNetmap(h) })
}

func famNetmap(h *harness) *wire.MapResponse {
	nm := netmap(peer(2))
	nm.OverlayPrefixes = pfxs("100.64.0.0/10", "fd7a::/48")
	var adv []netip.Prefix
	if n := get(h, func() int { return len(h.reqs) }); n > 0 {
		adv = h.lastReq().AdvertiseRoutes
	}
	for _, p := range adv {
		if !netaddr.IsDefaultRoute(p) || netaddr.HasExitOffer(adv) {
			nm.Self.PrimaryRoutes = append(nm.Self.PrimaryRoutes, p)
		}
	}
	return nm
}

// Task 88: a node advertising IPv4 and IPv6 subnet routes and an exit
// offer, on a host without ip6tables. The IPv4 route is still served
// (the router keeps IPv4's forwarding, without the default routes); the
// IPv6 route and the exit offer (which needs both families) are
// withdrawn: the next report advertises only the IPv4 route, the status
// warns once and lists them as not serving, and netmaps that follow
// the withdrawal (the server no longer asks for them) neither retry nor
// re-advertise them (no churn). Once ip6tables is installed, lochness up
// advertises everything again and serves it; the warning clears once.
func TestBL_88_IPv6FailureWithdrawsOnlyIPv6AndTheExitOffer(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		router := &famRouter{fail6: true}
		famRig(h, router)
		all := pfxs(v4Route, v6Route, "0.0.0.0/0", "::/0")
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, AdvertiseRoutes: pfxs(v4Route, v6Route), AdvertiseExitNode: on(), SNATSubnetRoutes: off()}); err != nil {
			t.Fatalf("Up with IPv6 forwarding failing: %v", err)
		}
		if adv := h.lastReq().AdvertiseRoutes; !slices.Equal(adv, pfxs(v4Route)) {
			t.Fatalf("advertised after the failure %v, want only %s", adv, v4Route)
		}
		if f := router.last().Forward; !f.IPv4 || f.IPv6 || !slices.Equal(f.Routes, pfxs(v4Route)) {
			t.Fatalf("the router forwards %+v, want IPv4's route alone", f)
		}
		want := "IPv6 forwarding failed, so the subnet routes [fd12::/64] and the exit node offer are withdrawn (neither advertised nor served until lochness up retries; the node stays up): " +
			"setting up forwarding for the tailnet failed (IPv6): osrouter: ip6tables -w -I FORWARD ...: exec: \"ip6tables\": executable file not found in $PATH"
		st := h.b.Status()
		if st.BackendState != "Running" || !slices.Equal(st.Warnings, []string{want}) || !slices.Equal(st.NotServing, pfxs(v6Route, "0.0.0.0/0", "::/0")) {
			t.Fatalf("status warnings %q, not serving %v", st.Warnings, st.NotServing)
		}
		// The server's answer to the withdrawal: it serves only the IPv4
		// route through the node, which then forwards with its own SNAT
		// choice (off; the exit offer forced it on).
		h.send(push{nm: famNetmap(h)})
		if !slices.Equal(h.b.Status().Self.PrimaryRoutes, pfxs(v4Route)) {
			t.Fatalf("the server still serves %v through the node", h.b.Status().Self.PrimaryRoutes)
		}
		if f := router.last().Forward; !f.IPv4 || f.IPv6 || !slices.Equal(f.Routes, pfxs(v4Route)) || f.SNAT {
			t.Fatalf("the router forwards %+v after the server's answer, want IPv4's route alone, SNAT off", f)
		}
		// Netmaps after that: no router call, no report, no
		// re-advertisement, the warning logged once and never cleared.
		calls, maps := router.count(), h.mapCount()
		for range 5 {
			h.send(push{nm: famNetmap(h)})
		}
		if router.count() != calls || h.mapCount() != maps || !slices.Equal(h.lastReq().AdvertiseRoutes, pfxs(v4Route)) {
			t.Fatalf("churn: %d router calls (was %d), %d map calls (was %d), advertised %v", router.count(), calls, h.mapCount(), maps, h.lastReq().AdvertiseRoutes)
		}
		if countLines(h.logs.Lines(), "warning: ") != 1 || countLines(h.logs.Lines(), "warning cleared: ") != 0 {
			t.Fatalf("logs:\n%s", h.logText())
		}
		// A stream reopen keeps the withdrawal: the new stream advertises
		// the IPv4 route alone.
		h.send(push{err: errors.New("reset")})
		h.advanceWait()
		if !h.lastReq().Stream || !slices.Equal(h.lastReq().AdvertiseRoutes, pfxs(v4Route)) || !slices.Equal(h.b.Status().Warnings, []string{want}) {
			t.Fatalf("after a reopen: %+v, warnings %q", h.lastReq(), h.b.Status().Warnings)
		}
		// Fixed, then lochness up: everything advertised and served again.
		router.set(func() { router.fail6 = false })
		if err := h.up(Prefs{}); err != nil {
			t.Fatal(err)
		}
		if adv := h.lastReq().AdvertiseRoutes; !slices.Equal(adv, all) {
			t.Fatalf("advertised after the fix %v, want %v", adv, all)
		}
		if f := router.last().Forward; !f.IPv4 || !f.IPv6 || !slices.Equal(f.Routes, all) || !f.SNAT {
			t.Fatalf("forwarding after the fix %+v", f)
		}
		if st := h.b.Status(); len(st.Warnings) != 0 || st.NotServing != nil || countLines(h.logs.Lines(), "warning cleared: "+want) != 1 {
			t.Fatalf("after the fix: %q, %v\n%s", st.Warnings, st.NotServing, h.logText())
		}
	})
}

// Task 88, the other family: a host without iptables keeps serving its
// IPv6 route and withdraws only the IPv4 one (no exit offer here); the
// router is asked for IPv6 alone after the failed Set. Still failing at
// the next Up (after the server's answer to the withdrawal, so the node
// forwards IPv6 alone), the cycle is one advertisement and one
// withdrawal per Up.
func TestBL_88_IPv4FailureWithdrawsOnlyIPv4(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		router := &famRouter{fail4: true}
		famRig(h, router)
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, AdvertiseRoutes: pfxs(v4Route, v6Route)}); err != nil {
			t.Fatal(err)
		}
		if adv := h.lastReq().AdvertiseRoutes; !slices.Equal(adv, pfxs(v6Route)) {
			t.Fatalf("advertised %v", adv)
		}
		if f := router.last().Forward; f.IPv4 || !f.IPv6 || !slices.Equal(f.Routes, pfxs(v6Route)) || !f.SNAT {
			t.Fatalf("forwarding %+v", f)
		}
		w := h.b.Status().Warnings
		if len(w) != 1 || !strings.HasPrefix(w[0], "IPv4 forwarding failed, so the subnet routes [10.0.1.0/24] are withdrawn (") || !slices.Equal(h.b.Status().NotServing, pfxs(v4Route)) {
			t.Fatalf("warnings %q, not serving %v", w, h.b.Status().NotServing)
		}
		h.send(push{nm: famNetmap(h)}) // the server's answer
		maps := h.mapCount()
		if err := h.up(Prefs{}); err != nil {
			t.Fatal(err)
		}
		// One stream open advertising both, one report withdrawing IPv4.
		reqs := get(h, func() []wire.MapRequest { return slices.Clone(h.reqs[maps:]) })
		var advs []string
		for _, r := range reqs {
			advs = append(advs, fmt.Sprint(r.AdvertiseRoutes))
		}
		if !slices.Equal(advs, []string{"[10.0.1.0/24 fd12::/64]", "[fd12::/64]"}) {
			t.Fatalf("map calls after the second Up advertised %q\n%s", advs, h.logText())
		}
		if countLines(h.logs.Lines(), "warning: IPv4 forwarding failed") != 1 || countLines(h.logs.Lines(), "warning cleared: ") != 0 { // the retry fails the same: no clear and again
			t.Fatalf("logs:\n%s", h.logText())
		}
	})
}

// Task 88: a router that cannot tell the family (a plain ErrForwarding,
// as on another OS) fails every family asked: one warning for both, all
// the routes and the exit offer withdrawn, the router left without
// forwarding.
func TestBL_88_UntypedFailureWithdrawsEverything(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		router := &fwdFailRouter{fail: true}
		fwdRig(h, router, true, func() *wire.MapResponse { return famNetmap(h) })
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, AdvertiseRoutes: pfxs(v4Route, v6Route), AdvertiseExitNode: on()}); err != nil {
			t.Fatal(err)
		}
		if adv := h.lastReq().AdvertiseRoutes; len(adv) != 0 {
			t.Fatalf("advertised %v", adv)
		}
		if f := router.last().Forward; !f.IsZero() {
			t.Fatalf("forwarding %+v", f)
		}
		w := h.b.Status().Warnings
		if len(w) != 1 || !strings.HasPrefix(w[0], "forwarding failed, so the subnet routes [10.0.1.0/24 fd12::/64] and the exit node offer are withdrawn (") {
			t.Fatalf("warnings %q", w)
		}
		if ns := h.b.Status().NotServing; !slices.Equal(ns, pfxs(v4Route, v6Route, "0.0.0.0/0", "::/0")) {
			t.Fatalf("not serving %v", ns)
		}
		// Down clears the withdrawal and its warning.
		if err := h.b.Down(context.Background()); err != nil {
			t.Fatal(err)
		}
		if st := h.b.Status(); len(st.Warnings) != 0 || st.NotServing != nil {
			t.Fatalf("after down: %q %v", st.Warnings, st.NotServing)
		}
	})
}

// Task 88: an exit offer alone (no subnet routes) on a host whose IPv4
// forwarding fails: the offer is withdrawn; IPv6 is not tried alone
// (nothing of it is left to serve without the offer), so the router
// holds no forwarding.
func TestBL_88_ExitOfferAloneWithdrawn(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		router := &famRouter{fail4: true}
		famRig(h, router)
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, AdvertiseExitNode: on()}); err != nil {
			t.Fatal(err)
		}
		if adv := h.lastReq().AdvertiseRoutes; len(adv) != 0 {
			t.Fatalf("advertised %v", adv)
		}
		if f := router.last().Forward; !f.IsZero() {
			t.Fatalf("forwarding %+v", f)
		}
		if w := h.b.Status().Warnings; len(w) != 1 || !strings.HasPrefix(w[0], "IPv4 forwarding failed, so the exit node offer is withdrawn (") {
			t.Fatalf("warnings %q", w)
		}
	})
}

// Task 88 (reconciler): the router's errors along the way are kept: a
// non-forwarding failure of the one-family Set fails the Apply naming
// both, records no failure, and the next Apply tries everything again. A
// failure after retryForwarding is not reported (forwardFailure) until a
// Set reports again.
func TestBL_88_ReconcilerFamilySteps(t *testing.T) {
	ctx := context.Background()
	both := Forwarding{IPv4: true, IPv6: true, Routes: pfxs(v4Route, v6Route), Sources: pfxs("100.64.0.0/10", "fd7a::/48")}
	d := Desired{Addresses: pfxs("100.64.0.1/32"), Forward: both}
	router := &stepRouter{errs: []error{&ForwardingError{IPv6: true, Err: errors.New("no ip6tables")}, errors.New("ip route replace: exit status 2")}}
	r := NewReconciler(ReconcilerDeps{DataPlane: &recorder{}, Router: router})
	err := r.Apply(ctx, d)
	if err == nil || !strings.Contains(err.Error(), "no ip6tables") || !strings.Contains(err.Error(), "with IPv4 forwarding only: ip route replace") || r.forwardFailure().any() {
		t.Fatalf("one-family Set failing: %v, %+v", err, r.forwardFailure())
	}
	if c := router.calls; len(c) != 2 || !c[0].Forward.equal(both) || c[1].Forward.IPv6 || !slices.Equal(c[1].Forward.Routes, pfxs(v4Route)) {
		t.Fatalf("router calls %+v", c)
	}
	router.errs = []error{&ForwardingError{IPv6: true, Err: errors.New("no ip6tables")}}
	if err := r.Apply(ctx, d); err != nil || r.forwardFailure().v6 == nil || r.forwardFailure().v4 != nil || len(router.calls) != 4 {
		t.Fatalf("next Apply: %v, %+v, %d calls", err, r.forwardFailure(), len(router.calls))
	}
	r.retryForwarding()
	if r.forwardFailure().any() || r.forwardingError() == nil {
		t.Fatalf("after retryForwarding: %+v, %v", r.forwardFailure(), r.forwardingError())
	}
	router.errs = []error{&ForwardingError{IPv6: true, Err: errors.New("still no ip6tables")}}
	if err := r.Apply(ctx, d); err != nil || r.forwardFailure().v6 == nil || !strings.Contains(r.forwardFailure().v6.Error(), "still") {
		t.Fatalf("the retry: %v, %+v", err, r.forwardFailure())
	}
}

// cfgFailDNS fails every SetDNS with a config (turning DNS off works).
type cfgFailDNS struct{ err error }

func (f cfgFailDNS) SetDNS(_ context.Context, cfg *wire.DNSConfig, _ []netip.Prefix, _ ExitDNS) error {
	if cfg != nil {
		return f.err
	}
	return nil
}

// stepRouter returns errs in order, one per Set, then nil.
type stepRouter struct {
	errs  []error
	calls []RouterConfig
}

func (r *stepRouter) Set(_ context.Context, c RouterConfig) error {
	r.calls = append(r.calls, c)
	if len(r.errs) == 0 {
		return nil
	}
	err := r.errs[0]
	r.errs = r.errs[1:]
	return err
}

// Task 88: a netmap whose apply fails after the router withdrew a
// family (here the DNS port) still shows the withdrawal in the status.
func TestBL_88_WithdrawalShownWhenTheApplyFails(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		dns := cfgFailDNS{errors.New("resolvectl: exit status 1")}
		router := &famRouter{fail6: true}
		h.b = NewBackend(BackendDeps{Identity: h, Control: h, State: h, Endpoints: h,
			Reconciler: NewReconciler(ReconcilerDeps{DataPlane: h, Router: router, Filter: h, DNS: dns, Logf: h.logs.Logf}), Clock: h.clk, Random: &xorshift{1},
			Logf: h.logs.Logf, SubnetRouter: true, Links: &fakeLinks{ch: make(chan LinkChange)}})
		h.serve(func() *wire.MapResponse {
			nm := famNetmap(h)
			nm.DNS = &wire.DNSConfig{ServiceAddr: netip.MustParseAddr("100.100.100.100"), Suffix: "lochness.internal"}
			return nm
		})
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, AdvertiseRoutes: pfxs(v4Route, v6Route)}); err == nil || !strings.Contains(err.Error(), "resolvectl") {
			t.Fatalf("Up with DNS failing: %v", err)
		}
		if w := h.b.Status().Warnings; len(w) != 1 || !strings.HasPrefix(w[0], "IPv6 forwarding failed, so the subnet routes [fd12::/64] are withdrawn (") {
			t.Fatalf("warnings %q", w)
		}
	})
}

// Task 88: both families failing with their own errors (no iptables, no
// ip6tables) give one warning each, all routes withdrawn, and the router
// tried IPv4 and IPv6 then none (three Sets).
func TestBL_88_BothFamiliesFailSeparately(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		router := &famRouter{fail4: true, fail6: true}
		famRig(h, router)
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, AdvertiseRoutes: pfxs(v4Route, v6Route)}); err != nil {
			t.Fatal(err)
		}
		w := h.b.Status().Warnings
		if len(w) != 2 || !strings.HasPrefix(w[0], "IPv4 forwarding failed, so the subnet routes [10.0.1.0/24] are withdrawn (") ||
			!strings.HasPrefix(w[1], "IPv6 forwarding failed, so the subnet routes [fd12::/64] are withdrawn (") {
			t.Fatalf("warnings %q", w)
		}
		if adv := h.lastReq().AdvertiseRoutes; len(adv) != 0 || !router.last().Forward.IsZero() {
			t.Fatalf("advertised %v, forwarding %+v", adv, router.last().Forward)
		}
		router.mu.Lock()
		var fwd []string
		for _, c := range router.calls {
			if c.Forward.IPv4 || c.Forward.IPv6 || len(fwd) > 0 {
				fwd = append(fwd, fmt.Sprint(c.Forward.IPv4, c.Forward.IPv6))
			}
		}
		router.mu.Unlock()
		if len(fwd) < 3 || !slices.Equal(fwd[:3], []string{"true true", "false true", "false false"}) {
			t.Fatalf("router steps %q", fwd)
		}
	})
}
