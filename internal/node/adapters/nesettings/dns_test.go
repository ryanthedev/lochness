package nesettings

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/node/core"
)

// rendered is the dns object of a settings JSON.
type rendered struct {
	IncludedRoutes []netip.Prefix `json:"included_routes"`
	DNS            *struct {
		Servers       []netip.Addr `json:"servers"`
		MatchDomains  []string     `json:"match_domains"`
		SearchDomains []string     `json:"search_domains"`
		Global        *bool        `json:"global"`
	} `json:"dns"`
}

func decodeSettings(t *testing.T, js string) rendered {
	t.Helper()
	var r rendered
	if err := json.Unmarshal([]byte(js), &r); err != nil {
		t.Fatalf("settings %s: %v", js, err)
	}
	return r
}

// noGlobalLeak fails t if any apply rendered the all-names match domain
// without "global": true (DW-9.1: [""] only in the exit-node case).
func noGlobalLeak(t *testing.T, a *applier) {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, js := range a.calls {
		s := decodeSettings(t, string(js))
		if s.DNS != nil && slices.Contains(s.DNS.MatchDomains, "") && (s.DNS.Global == nil || !*s.DNS.Global ||
			!slices.Contains(s.IncludedRoutes, netip.MustParsePrefix("0.0.0.0/0")) || !slices.Contains(s.IncludedRoutes, netip.MustParsePrefix("::/0"))) {
			t.Errorf(`[""] rendered without global and both default routes: %s`, js)
		}
	}
}

func dnsFor(svc string, global bool) *DNS {
	return &DNS{Servers: []netip.Addr{netip.MustParseAddr(svc)}, MatchDomains: []string{"lochness.internal"},
		SearchDomains: []string{"lochness.internal"}, Global: global}
}

var (
	defaults  = pfx("0.0.0.0/0", "::/0")
	cfgExit   = core.RouterConfig{Addresses: cfgA.Addresses, Routes: slices.Concat(defaults, cfgA.Routes)}
	cfgRoutes = core.RouterConfig{Addresses: cfgA.Addresses, Routes: pfx("10.1.0.0/16", "100.64.0.0/10", "100.127.255.254/32", "fd7a:115c:a1e0::/48")}
)

// DW-9.1: the dns object carries the netmap's ServiceAddr (two servers,
// two addresses, each its own) with match and search domains the suffix
// and "global": false.
func TestP4_DW_9_1_DNSGoldenPerServiceAddr(t *testing.T) {
	for _, svc := range []string{"100.127.255.254", "10.213.255.254"} {
		g := newRig(t)
		if err := g.r.Set(context.Background(), cfgA); err != nil {
			t.Fatal(err)
		}
		if err := g.r.SetDNS(context.Background(), dnsFor(svc, false)); err != nil {
			t.Fatal(err)
		}
		want := `{"v":1,"addresses":["100.64.0.5/32","fd7a:115c:a1e0::5/128"],` +
			`"included_routes":["100.64.0.0/10","fd7a:115c:a1e0::/48"],"excluded_routes":[],"mtu":1280,` +
			`"dns":{"servers":["` + svc + `"],"match_domains":["lochness.internal"],"search_domains":["lochness.internal"],"global":false}}`
		if got := g.a.last(); got != want {
			t.Fatalf("settings JSON\n got %s\nwant %s", got, want)
		}
		if g.a.n() != 2 || !g.r.State().Applied {
			t.Fatalf("applies %d, State %+v", g.a.n(), g.r.State())
		}
	}
}

// DW-9.1: with Global (an exit node chosen) and the default routes the
// dns object is match_domains [""] and "global": true; cleared, back to
// the suffix and false. The calls come in the reconciler's order: the
// router first, then DNS, on select and on clear.
func TestP4_DW_9_1_GlobalOnAndOff(t *testing.T) {
	g := newRig(t)
	ctx := context.Background()
	for _, step := range []func() error{
		func() error { return g.r.Set(ctx, cfgA) },
		func() error { return g.r.SetDNS(ctx, dnsFor("100.127.255.254", false)) },
		func() error { return g.r.Set(ctx, cfgExit) }, // select: routes first
		func() error { return g.r.SetDNS(ctx, dnsFor("100.127.255.254", true)) },
	} {
		if err := step(); err != nil {
			t.Fatal(err)
		}
	}
	s := decodeSettings(t, g.a.last())
	if !slices.Equal(s.DNS.MatchDomains, []string{""}) || !*s.DNS.Global || !slices.Equal(s.DNS.SearchDomains, []string{"lochness.internal"}) ||
		!slices.Contains(s.IncludedRoutes, defaults[0]) || !slices.Contains(s.IncludedRoutes, defaults[1]) {
		t.Fatalf("exit node chosen: %s", g.a.last())
	}
	// Clear: the router loses the default routes while DNS is still
	// Global. That render must be one Swift applies: the suffix, false.
	if err := g.r.Set(ctx, cfgA); err != nil {
		t.Fatal(err)
	}
	if s := decodeSettings(t, g.a.last()); !slices.Equal(s.DNS.MatchDomains, []string{"lochness.internal"}) || *s.DNS.Global {
		t.Fatalf("routes cleared, DNS still Global: %s", g.a.last())
	}
	n := g.a.n()
	if err := g.r.SetDNS(ctx, dnsFor("100.127.255.254", false)); err != nil {
		t.Fatal(err)
	}
	if g.a.n() != n {
		t.Fatalf("clearing Global after the routes rendered the same JSON and must not apply again (%d applies)", g.a.n()-n)
	}
	noGlobalLeak(t, g.a)
}

// DW-9.1: Global with only one default route (or none) never renders
// [""].
func TestP4_DW_9_1_GlobalNeedsBothDefaultRoutes(t *testing.T) {
	for _, routes := range [][]netip.Prefix{nil, pfx("0.0.0.0/0"), pfx("::/0"), cfgA.Routes} {
		g := newRig(t)
		ctx := context.Background()
		if err := g.r.Set(ctx, core.RouterConfig{Addresses: cfgA.Addresses, Routes: routes}); err != nil {
			t.Fatal(err)
		}
		if err := g.r.SetDNS(ctx, dnsFor("100.127.255.254", true)); err != nil {
			t.Fatal(err)
		}
		if s := decodeSettings(t, g.a.last()); s.DNS == nil || slices.Contains(s.DNS.MatchDomains, "") || *s.DNS.Global {
			t.Fatalf("routes %v: %s", routes, g.a.last())
		}
		noGlobalLeak(t, g.a)
	}
}

// DW-9.1: SetDNS(nil) renders dns null again; a suffix change is one new
// apply; a selected exit node yields both default routes and accepted
// routes appear in included_routes (an exit node and a subnet route that
// overlap both stay: the longer prefix wins in the OS).
func TestP4_DW_9_1_NullSuffixChangeAndRoutes(t *testing.T) {
	g := newRig(t)
	ctx := context.Background()
	if err := g.r.Set(ctx, core.RouterConfig{Addresses: cfgA.Addresses, Routes: slices.Concat(defaults, cfgRoutes.Routes)}); err != nil {
		t.Fatal(err)
	}
	s := decodeSettings(t, g.a.last())
	for _, p := range slices.Concat(defaults, pfx("10.1.0.0/16", "100.127.255.254/32")) {
		if !slices.Contains(s.IncludedRoutes, p) {
			t.Fatalf("included_routes %v lacks %v", s.IncludedRoutes, p)
		}
	}
	if !blocked(s) {
		t.Fatalf("dns before any SetDNS with the default routes: %s, want every name to the blocked address (row 89)", g.a.last())
	}
	if err := g.r.SetDNS(ctx, dnsFor("100.127.255.254", false)); err != nil {
		t.Fatal(err)
	}
	n := g.a.n()
	other := dnsFor("100.127.255.254", false)
	other.MatchDomains, other.SearchDomains = []string{"corp.internal"}, []string{"corp.internal"}
	if err := g.r.SetDNS(ctx, other); err != nil {
		t.Fatal(err)
	}
	if g.a.n() != n+1 || !strings.Contains(g.a.last(), `"match_domains":["corp.internal"]`) {
		t.Fatalf("suffix change: %d applies, last %s", g.a.n()-n, g.a.last())
	}
	if err := g.r.SetDNS(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if !blocked(decodeSettings(t, g.a.last())) {
		t.Fatalf("SetDNS(nil) with the default routes: %s", g.a.last())
	}
	if err := g.r.Set(ctx, cfgRoutes); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(g.a.last(), `"dns":null}`) {
		t.Fatalf("SetDNS(nil) without the default routes: %s", g.a.last())
	}
}

// blocked reports whether s sends every name to blockedDNS's address.
func blocked(s rendered) bool {
	return s.DNS != nil && *s.DNS.Global && slices.Equal(s.DNS.MatchDomains, []string{""}) &&
		slices.Equal(s.DNS.Servers, []netip.Addr{netip.MustParseAddr("192.0.2.53")})
}

// SetDNS shares Set's retry: a failed DNS apply is retried by the timer,
// and SetDNS after Close is refused without touching the settings.
func TestSetDNSRetriedAndClosed(t *testing.T) {
	g := newRig(t, reply{fd: -1, err: errors.New("swift says no")})
	ctx := context.Background()
	if err := g.r.SetDNS(ctx, dnsFor("100.127.255.254", false)); err == nil {
		t.Fatal("SetDNS succeeded with the apply failing")
	}
	g.clk.Advance(RetryBase)
	if g.a.n() != 2 || !g.r.State().Applied || !strings.Contains(g.a.last(), `"servers":["100.127.255.254"]`) {
		t.Fatalf("after the retry: %d applies, State %+v, last %s", g.a.n(), g.r.State(), g.a.last())
	}
	g.r.Close()
	if err := g.r.SetDNS(ctx, nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("SetDNS after Close = %v", err)
	}
	if g.r.dns == nil {
		t.Fatal("SetDNS after Close changed the settings")
	}
}

// StartDNS: before any SetDNS it is rendered, as all-names DNS, only
// with both default routes (a restart failing closed: routes and DNS in
// one apply); without them nothing; the first SetDNS replaces it for good.
func TestStartDNS(t *testing.T) {
	g := &rig{a: newApplier(), clk: nil}
	g.r = New(Options{Applier: g.a, StartDNS: dnsFor("100.127.255.254", false)})
	t.Cleanup(g.r.Close)
	ctx := context.Background()
	if err := g.r.Set(ctx, cfgA); err != nil {
		t.Fatal(err)
	}
	if s := decodeSettings(t, g.a.last()); s.DNS != nil {
		t.Fatalf("StartDNS without the default routes: %s", g.a.last())
	}
	if err := g.r.Set(ctx, cfgExit); err != nil {
		t.Fatal(err)
	}
	if s := decodeSettings(t, g.a.last()); s.DNS == nil || !*s.DNS.Global || !slices.Equal(s.DNS.MatchDomains, []string{""}) {
		t.Fatalf("StartDNS with the default routes: %s", g.a.last())
	}
	n := g.a.n()
	if err := g.r.SetDNS(ctx, dnsFor("100.127.255.254", true)); err != nil {
		t.Fatal(err)
	}
	if g.a.n() != n {
		t.Fatalf("the resolver's same settings applied again (%d)", g.a.n()-n)
	}
	if err := g.r.SetDNS(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if s := decodeSettings(t, g.a.last()); !blocked(s) {
		t.Fatalf("StartDNS came back after SetDNS(nil) (want the blocked DNS): %s", g.a.last())
	}
	noGlobalLeak(t, g.a)
}

// Finding E: "" in a DNS's MatchDomains is never rendered without the
// global render (Swift would refuse it and the router retry forever);
// routes holding both default routes with an address of one family only
// render no global DNS (Swift's guard needs both families) and no
// blocked DNS either, so nothing Swift refuses is ever rendered.
func TestRenderNeverWhatSwiftRefuses(t *testing.T) {
	g := newRig(t)
	ctx := context.Background()
	if err := g.r.Set(ctx, cfgA); err != nil {
		t.Fatal(err)
	}
	d := dnsFor("100.127.255.254", true)
	d.MatchDomains = []string{"", "lochness.internal", ""}
	if err := g.r.SetDNS(ctx, d); err != nil {
		t.Fatal(err)
	}
	if s := decodeSettings(t, g.a.last()); s.DNS == nil || !slices.Equal(s.DNS.MatchDomains, []string{"lochness.internal"}) || *s.DNS.Global {
		t.Fatalf("not default-routed: %s", g.a.last())
	}
	d.MatchDomains = []string{""}
	if err := g.r.SetDNS(ctx, d); err != nil {
		t.Fatal(err)
	}
	if s := decodeSettings(t, g.a.last()); s.DNS == nil || s.DNS.MatchDomains == nil || len(s.DNS.MatchDomains) != 0 {
		t.Fatalf(`only "" and not default-routed: %s`, g.a.last())
	}
	for _, addrs := range [][]netip.Prefix{pfx("100.64.0.5/32"), pfx("fd7a:115c:a1e0::5/128")} {
		if err := g.r.Set(ctx, core.RouterConfig{Addresses: addrs, Routes: cfgExit.Routes}); err != nil {
			t.Fatal(err)
		}
		if s := decodeSettings(t, g.a.last()); s.DNS == nil || *s.DNS.Global || slices.Contains(s.DNS.MatchDomains, "") {
			t.Fatalf("addresses %v: %s", addrs, g.a.last())
		}
		if err := g.r.SetDNS(ctx, nil); err != nil {
			t.Fatal(err)
		}
		if s := decodeSettings(t, g.a.last()); s.DNS != nil {
			t.Fatalf("addresses %v, no DNS: %s", addrs, g.a.last())
		}
		if err := g.r.SetDNS(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	noGlobalLeak(t, g.a)
}

// Task 95b: a DNS with no servers renders as none (Swift refuses a dns
// object without servers): no dns object off the default routes, the
// blocked DNS with them (never a leak to the LAN's resolver); and, as a
// SetDNS(nil) does, it ends StartDNS.
func TestBL_95b_DNSWithoutServersIsNone(t *testing.T) {
	ctx := context.Background()
	empty := &DNS{MatchDomains: []string{"lochness.internal"}, SearchDomains: []string{"lochness.internal"}, Global: true}
	g := newRig(t)
	for _, step := range []struct {
		cfg     core.RouterConfig
		blocked bool
	}{{cfgA, false}, {cfgRoutes, false}, {cfgExit, true}} {
		if err := g.r.Set(ctx, step.cfg); err != nil {
			t.Fatal(err)
		}
		if err := g.r.SetDNS(ctx, empty); err != nil {
			t.Fatal(err)
		}
		s := decodeSettings(t, g.a.last())
		if step.blocked != (s.DNS != nil) || (step.blocked && !blocked(s)) {
			t.Fatalf("routes %v: %s", step.cfg.Routes, g.a.last())
		}
	}
	noGlobalLeak(t, g.a)

	g = &rig{a: newApplier()}
	g.r = New(Options{Applier: g.a, StartDNS: &DNS{Global: true}})
	t.Cleanup(g.r.Close)
	if err := g.r.Set(ctx, cfgExit); err != nil {
		t.Fatal(err)
	}
	if s := decodeSettings(t, g.a.last()); !blocked(s) {
		t.Fatalf("a StartDNS without servers: %s", g.a.last())
	}
	g.r = New(Options{Applier: g.a, StartDNS: dnsFor("100.127.255.254", true)})
	t.Cleanup(g.r.Close)
	if err := g.r.SetDNS(ctx, empty); err != nil {
		t.Fatal(err)
	}
	if err := g.r.Set(ctx, cfgExit); err != nil {
		t.Fatal(err)
	}
	if s := decodeSettings(t, g.a.last()); !blocked(s) {
		t.Fatalf("StartDNS after a SetDNS without servers (want the blocked DNS): %s", g.a.last())
	}
}
