package core

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// fakeDNS records every SetDNS into the shared log.
type fakeDNS struct {
	log  *[]string
	cfgs []*wire.DNSConfig
	self [][]netip.Prefix
	exit []ExitDNS
	err  error
}

func (f *fakeDNS) SetDNS(_ context.Context, cfg *wire.DNSConfig, self []netip.Prefix, exit ExitDNS) error {
	f.cfgs, f.self, f.exit = append(f.cfgs, cfg), append(f.self, self), append(f.exit, exit)
	what := "dns off"
	if cfg != nil {
		what = "dns " + cfg.ServiceAddr.String()
	}
	if exit.Active {
		what += " exit " + exit.Via.String()
	}
	*f.log = append(*f.log, what)
	return f.err
}

// routeRouter records every RouterConfig into the shared log.
type routeRouter struct {
	log   *[]string
	calls []RouterConfig
	err   error
}

func (r *routeRouter) Set(_ context.Context, c RouterConfig) error {
	r.calls = append(r.calls, c)
	*r.log = append(*r.log, "router")
	return r.err
}

func (r *routeRouter) last() RouterConfig { return r.calls[len(r.calls)-1] }

func testDNS(addr string) *wire.DNSConfig {
	return &wire.DNSConfig{Suffix: "lochness.internal", ServiceAddr: netip.MustParseAddr(addr), SearchDomains: []string{"lochness.internal"},
		Records: map[string][]netip.Addr{"b.lochness.internal": {netip.MustParseAddr("100.64.0.2")}}}
}

type dnsRig struct {
	rec    *Reconciler
	dp     *recorder
	router *routeRouter
	dns    *fakeDNS
}

func newDNSRig(t *testing.T) *dnsRig {
	r := &dnsRig{dp: &recorder{}}
	r.router = &routeRouter{log: &r.dp.log}
	r.dns = &fakeDNS{log: &r.dp.log}
	r.rec = NewReconciler(ReconcilerDeps{DataPlane: r.dp, Router: r.router, DNS: r.dns, Logf: t.Logf})
	return r
}

func (r *dnsRig) apply(d Desired) ([]string, error) {
	r.dp.log = r.dp.log[:0]
	err := r.rec.Apply(context.Background(), d)
	return slices.Clone(r.dp.log), err
}

// DW-5.4: ServiceAddr/32 is in RouterConfig.Routes exactly while
// Desired.DNS is set (derived; ExtraRoutes empty, no peer holds it); the
// DNS port is set after the router and turned off before it.
func TestP3_DW_5_4_ServiceRouteFollowsDNS(t *testing.T) {
	r := newDNSRig(t)
	d := twoPeers()
	if _, err := r.apply(d); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(r.router.last().Routes, pfx("100.127.255.254/32")) || len(r.dns.cfgs) != 0 {
		t.Fatalf("no DNS: routes %v, DNS calls %d", r.router.last().Routes, len(r.dns.cfgs))
	}
	d.DNS = testDNS("100.127.255.254")
	log, err := r.apply(d)
	if err != nil || !slices.Equal(log, []string{"router", "dns 100.127.255.254"}) {
		t.Fatalf("DNS on: %v, %v", log, err)
	}
	if !slices.Contains(r.router.last().Routes, pfx("100.127.255.254/32")) || len(d.ExtraRoutes) != 0 {
		t.Fatalf("DNS on: routes %v", r.router.last().Routes)
	}
	for _, p := range d.Peers {
		if slices.Contains(p.AllowedIPs, pfx("100.127.255.254/32")) {
			t.Fatalf("service address in peer %s's allowed IPs", p.NodeKey)
		}
	}
	if !slices.Equal(r.dns.self[0], d.Addresses) {
		t.Fatalf("DNS self %v", r.dns.self[0])
	}
	// Unchanged: no call.
	if log, err := r.apply(d); err != nil || len(log) != 0 {
		t.Fatalf("unchanged: %v, %v", log, err)
	}
	// Another address (an operator who moved it never does, but the route
	// follows the config): both change, the route first.
	d.DNS = testDNS("10.9.9.9")
	if log, err := r.apply(d); err != nil || !slices.Equal(log, []string{"router", "dns 10.9.9.9"}) ||
		!slices.Contains(r.router.last().Routes, pfx("10.9.9.9/32")) || slices.Contains(r.router.last().Routes, pfx("100.127.255.254/32")) {
		t.Fatalf("moved: %v, %v, routes %v", log, err, r.router.last().Routes)
	}
	// Own addresses change: the resolver hears them.
	d.Addresses = pfxs("100.64.0.9/32")
	if _, err := r.apply(d); err != nil || !slices.Equal(r.dns.self[len(r.dns.self)-1], d.Addresses) {
		t.Fatalf("self change: %v, %v", r.dns.self, err)
	}
	// Off: DNS first, then the route leaves.
	d.DNS = nil
	if log, err := r.apply(d); err != nil || !slices.Equal(log, []string{"dns off", "router"}) || slices.Contains(r.router.last().Routes, pfx("10.9.9.9/32")) {
		t.Fatalf("off: %v, %v, routes %v", log, err, r.router.last().Routes)
	}
	// ExtraRoutes are routed too.
	d.ExtraRoutes = pfxs("0.0.0.0/0")
	if _, err := r.apply(d); err != nil || !slices.Contains(r.router.last().Routes, pfx("0.0.0.0/0")) {
		t.Fatalf("extra routes: %v, %v", r.router.last().Routes, err)
	}
}

// A failing DNS port is retried; turning it off fails only after the
// other ports ran (a Down still removes the peers).
func TestDNSFailuresAreRetried(t *testing.T) {
	r := newDNSRig(t)
	d := twoPeers()
	d.DNS = testDNS("100.127.255.254")
	r.dns.err = errors.New("resolver files: read-only")
	if _, err := r.apply(d); err == nil || !strings.Contains(err.Error(), "reconciler: DNS: resolver files: read-only") {
		t.Fatalf("failing SetDNS: %v", err)
	}
	r.dns.err = nil
	if log, err := r.apply(d); err != nil || !slices.Equal(log, []string{"dns 100.127.255.254"}) {
		t.Fatalf("retry: %v, %v", log, err)
	}
	r.dns.err = errors.New("restore failed")
	d.DNS, d.Peers = nil, nil
	log, err := r.apply(d)
	if err == nil || !strings.Contains(err.Error(), "restore failed") || !slices.Equal(log, []string{"dns off", "dataplane", "router"}) {
		t.Fatalf("failing off: %v, %v", log, err)
	}
	r.dns.err = nil
	if log, err := r.apply(d); err != nil || !slices.Equal(log, []string{"dns off"}) {
		t.Fatalf("off retry: %v, %v", log, err)
	}
	// An invalid DNS config is refused before any port.
	d.DNS = &wire.DNSConfig{}
	if log, err := r.apply(d); err == nil || !strings.Contains(err.Error(), "reconciler: DNS: suffix") || len(log) != 0 {
		t.Fatalf("invalid DNS: %v, %v", log, err)
	}
	d.DNS, d.ExtraRoutes = nil, []netip.Prefix{{}}
	if _, err := r.apply(d); err == nil || !strings.Contains(err.Error(), "invalid extra route") {
		t.Fatalf("invalid extra route: %v", err)
	}
	// A data plane failure while turning DNS on leaves DNS for the retry.
	r.dp.dpErr = errors.New("tun gone")
	d.ExtraRoutes, d.DNS, d.Peers = nil, testDNS("100.127.255.254"), twoPeers().Peers
	if log, err := r.apply(d); err == nil || slices.Contains(log, "dns 100.127.255.254") {
		t.Fatalf("data plane failure: %v, %v", log, err)
	}
}

func TestEqualDNS(t *testing.T) {
	a := testDNS("100.127.255.254")
	for name, edit := range map[string]func(c *wire.DNSConfig){
		"suffix":    func(c *wire.DNSConfig) { c.Suffix = "x.example" },
		"addr":      func(c *wire.DNSConfig) { c.ServiceAddr = netip.MustParseAddr("10.0.0.1") },
		"search":    func(c *wire.DNSConfig) { c.SearchDomains = nil },
		"upstreams": func(c *wire.DNSConfig) { c.Upstreams = []netip.Addr{netip.MustParseAddr("192.0.2.53")} },
		"records":   func(c *wire.DNSConfig) { c.Records = map[string][]netip.Addr{"b.lochness.internal": nil} },
	} {
		b := testDNS("100.127.255.254")
		edit(b)
		if equalDNS(a, b) {
			t.Errorf("%s: equal", name)
		}
	}
	if !equalDNS(a, testDNS("100.127.255.254")) || !equalDNS(nil, nil) || equalDNS(a, nil) || equalDNS(nil, a) {
		t.Error("equalDNS wrong on equal or nil configs")
	}
}

// DW-5.4: a netmap's DNS reaches Desired.DNS and the route; after
// Backend.Down Desired.DNS is nil, the route is gone and the DNS port was
// turned off (the OS configuration restored).
func TestP3_DW_5_4_DownClearsDNS(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		var log []string
		router, dns := &routeRouter{log: &log}, &fakeDNS{log: &log}
		h.b = NewBackend(BackendDeps{Identity: h, Control: h, State: h, Endpoints: h,
			Reconciler: NewReconciler(ReconcilerDeps{DataPlane: h, Router: router, DNS: dns}), Clock: h.clk, Random: &xorshift{1}})
		h.set(func() {
			h.mapFn = func(context.Context) (*wire.MapResponse, error) {
				return &wire.MapResponse{Self: wire.Node{ID: 7, Name: "self", NodeKey: selfKey, Addresses: selfAddr}, DNS: testDNS("100.127.255.254")}, nil
			}
		})
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP}); err != nil {
			t.Fatal(err)
		}
		h.b.mu.Lock()
		got := h.b.desired.DNS
		h.b.mu.Unlock()
		if got == nil || got.ServiceAddr != netip.MustParseAddr("100.127.255.254") || !slices.Contains(router.last().Routes, pfx("100.127.255.254/32")) {
			t.Fatalf("after up: DNS %+v, routes %v", got, router.last().Routes)
		}
		// Review M1: a Down whose DNS restore fails reports it, and the
		// next Down asks the resolver to restore again.
		dns.err = errors.New("resolvectl revert: context canceled")
		if err := h.b.Down(context.Background()); err == nil || !strings.Contains(err.Error(), "resolvectl revert") {
			t.Fatalf("Down with a failing restore: %v", err)
		}
		dns.err = nil
		calls := len(dns.cfgs)
		if err := h.b.Down(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(dns.cfgs) != calls+1 {
			t.Fatalf("the second Down did not retry the restore: DNS calls %v", dns.cfgs)
		}
		h.b.mu.Lock()
		got, extra := h.b.desired.DNS, h.b.desired.ExtraRoutes
		h.b.mu.Unlock()
		if got != nil || extra != nil || slices.Contains(router.last().Routes, pfx("100.127.255.254/32")) || dns.cfgs[len(dns.cfgs)-1] != nil {
			t.Fatalf("after down: DNS %+v, extra %v, routes %v, DNS calls %v", got, extra, router.last().Routes, dns.cfgs)
		}
	})
}
