package core

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
)

type fakeDataPlane struct {
	calls []DataPlaneConfig
	err   error
}

func (f *fakeDataPlane) Apply(_ context.Context, cfg DataPlaneConfig) error {
	f.calls = append(f.calls, cfg)
	return f.err
}

type fakeRouter struct {
	calls []RouterConfig
	err   error
}

func (f *fakeRouter) Set(_ context.Context, cfg RouterConfig) error {
	f.calls = append(f.calls, cfg)
	return f.err
}

func nodeKey(b byte) keys.NodePublic { return keys.NodePublicFromRaw32([32]byte{b}) }

func pfx(s string) netip.Prefix  { return netip.MustParsePrefix(s) }
func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }
func pfxs(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = pfx(s)
	}
	return out
}

func twoPeers() Desired {
	return Desired{
		Addresses:  pfxs("100.64.0.1/32", "fd7a::1/128"),
		ListenPort: 41641,
		Peers: []PeerConfig{
			{NodeKey: nodeKey(2), AllowedIPs: pfxs("100.64.0.2/32", "fd7a::2/128"), Endpoints: []netip.AddrPort{ap("192.0.2.2:41641")}},
			{NodeKey: nodeKey(3), AllowedIPs: pfxs("100.64.0.3/32", "10.0.0.0/8"), Endpoints: []netip.AddrPort{ap("192.0.2.3:41641")}},
		},
	}
}

func dpConfig(d Desired) DataPlaneConfig {
	return DataPlaneConfig{Addresses: d.Addresses, ListenPort: d.ListenPort, Peers: d.Peers}
}

func newRec(t *testing.T) (*Reconciler, *fakeDataPlane, *fakeRouter) {
	t.Helper()
	dp, r := &fakeDataPlane{}, &fakeRouter{}
	return NewReconciler(ReconcilerDeps{DataPlane: dp, Router: r, Logf: t.Logf}), dp, r
}

// DW-3.3: an identical desired state makes no port call.
func TestDW_3_3_IdenticalDesiredNoPortCall(t *testing.T) {
	rec, dp, r := newRec(t)
	ctx := context.Background()
	if err := rec.Apply(ctx, twoPeers()); err != nil {
		t.Fatal(err)
	}
	if len(dp.calls) != 1 || len(r.calls) != 1 {
		t.Fatalf("first Apply: %d data plane, %d router calls, want 1 and 1", len(dp.calls), len(r.calls))
	}
	if err := rec.Apply(ctx, twoPeers()); err != nil {
		t.Fatal(err)
	}
	if len(dp.calls) != 1 || len(r.calls) != 1 {
		t.Fatalf("identical Apply: %d data plane, %d router calls, want no new call", len(dp.calls), len(r.calls))
	}
}

// DW-3.3: changed peers call DataPlane.Apply exactly once.
func TestDW_3_3_ChangedPeersApplyOnce(t *testing.T) {
	rec, dp, r := newRec(t)
	ctx := context.Background()
	if err := rec.Apply(ctx, twoPeers()); err != nil {
		t.Fatal(err)
	}
	d := twoPeers()
	d.Peers[0].Endpoints = []netip.AddrPort{ap("198.51.100.2:41641")} // endpoint only: routes unchanged
	if err := rec.Apply(ctx, d); err != nil {
		t.Fatal(err)
	}
	if len(dp.calls) != 2 {
		t.Fatalf("data plane calls = %d, want 2", len(dp.calls))
	}
	if got := dp.calls[1].Peers[0].Endpoints[0]; got != ap("198.51.100.2:41641") {
		t.Fatalf("applied endpoint %v", got)
	}
	if len(r.calls) != 1 {
		t.Fatalf("router calls = %d, want 1 (routes did not change)", len(r.calls))
	}

	d.Peers = d.Peers[:1] // a removed peer changes data plane and routes
	if err := rec.Apply(ctx, d); err != nil {
		t.Fatal(err)
	}
	if len(dp.calls) != 3 || len(r.calls) != 2 {
		t.Fatalf("after removal: %d data plane, %d router calls, want 3 and 2", len(dp.calls), len(r.calls))
	}
}

// DW-3.3: routes are the peers' allowed IPs, masked, sorted and deduped,
// passed to Router.Set with the node's own addresses.
func TestDW_3_3_RoutesDerived(t *testing.T) {
	rec, dp, r := newRec(t)
	d := twoPeers()
	d.Peers[1].AllowedIPs = append(d.Peers[1].AllowedIPs, pfx("10.1.2.3/8"), pfx("100.64.0.2/32"))
	if err := rec.Apply(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	want := RouterConfig{
		Addresses: pfxs("100.64.0.1/32", "fd7a::1/128"),
		Routes:    pfxs("10.0.0.0/8", "100.64.0.2/32", "100.64.0.3/32", "fd7a::2/128"),
	}
	if got := r.calls[0]; !equalRouter(got, want) {
		t.Fatalf("router config = %+v, want %+v", got, want)
	}
	if got := dp.calls[0]; !equalDataPlane(got, dpConfig(d)) {
		t.Fatalf("data plane config = %+v, want %+v", got, d)
	}
}

func TestRoutesSortByBitsWhenAddrEqual(t *testing.T) {
	rec, _, r := newRec(t)
	d := Desired{Addresses: pfxs("100.64.0.1/32"), Peers: []PeerConfig{
		{NodeKey: nodeKey(2), AllowedIPs: pfxs("10.0.0.0/16", "10.0.0.0/8")},
	}}
	if err := rec.Apply(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	if got, want := r.calls[0].Routes, pfxs("10.0.0.0/8", "10.0.0.0/16"); !slices.Equal(got, want) {
		t.Fatalf("routes = %v, want %v", got, want)
	}
}

func TestNoAddressesNoRoutes(t *testing.T) {
	rec, dp, r := newRec(t)
	d := twoPeers()
	d.Addresses = nil
	if err := rec.Apply(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	if len(dp.calls) != 1 || len(dp.calls[0].Peers) != 2 {
		t.Fatalf("data plane calls %+v, want one with both peers", dp.calls)
	}
	if len(r.calls) != 1 || len(r.calls[0].Addresses) != 0 || len(r.calls[0].Routes) != 0 {
		t.Fatalf("router calls %+v, want one empty config", r.calls)
	}
}

func TestDataPlaneFailureIsRetriedAndSkipsRouter(t *testing.T) {
	rec, dp, r := newRec(t)
	ctx := context.Background()
	if err := rec.Apply(ctx, twoPeers()); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	dp.err = boom
	d := twoPeers()
	d.Peers = d.Peers[:1]
	if err := rec.Apply(ctx, d); !errors.Is(err, boom) || !strings.Contains(err.Error(), "data plane") {
		t.Fatalf("Apply = %v, want the data plane error", err)
	}
	if len(r.calls) != 1 {
		t.Fatalf("router called after a data plane failure")
	}
	// The data plane state is unknown after a failure: even the config it
	// held before is sent again.
	dp.err = nil
	if err := rec.Apply(ctx, twoPeers()); err != nil {
		t.Fatal(err)
	}
	if len(dp.calls) != 3 {
		t.Fatalf("data plane calls = %d, want 3 (retry after failure)", len(dp.calls))
	}
	if len(r.calls) != 1 {
		t.Fatalf("router calls = %d, want 1 (its config never changed)", len(r.calls))
	}
}

func TestRouterFailureIsRetried(t *testing.T) {
	rec, dp, r := newRec(t)
	ctx := context.Background()
	boom := errors.New("boom")
	r.err = boom
	if err := rec.Apply(ctx, twoPeers()); !errors.Is(err, boom) || !strings.Contains(err.Error(), "router") {
		t.Fatalf("Apply = %v, want the router error", err)
	}
	r.err = nil
	if err := rec.Apply(ctx, twoPeers()); err != nil {
		t.Fatal(err)
	}
	if len(dp.calls) != 1 || len(r.calls) != 2 {
		t.Fatalf("%d data plane, %d router calls, want 1 and 2 (only the router retried)", len(dp.calls), len(r.calls))
	}
}

// The Reconciler keeps its own copy: a caller that edits its slices after
// Apply neither changes what was applied nor hides a real change.
func TestApplyCopiesInput(t *testing.T) {
	rec, dp, _ := newRec(t)
	ctx := context.Background()
	d := twoPeers()
	if err := rec.Apply(ctx, d); err != nil {
		t.Fatal(err)
	}
	d.Addresses[0] = pfx("100.64.0.9/32")
	d.Peers[0].AllowedIPs[0] = pfx("100.64.0.99/32")
	d.Peers[0].Endpoints[0] = ap("192.0.2.99:1")
	if got := dp.calls[0]; !equalDataPlane(got, dpConfig(twoPeers())) {
		t.Fatalf("applied config changed under the caller's edit: %+v", got)
	}
	if err := rec.Apply(ctx, d); err != nil {
		t.Fatal(err)
	}
	if len(dp.calls) != 2 {
		t.Fatalf("edited desired state not applied")
	}
}

func TestValidate(t *testing.T) {
	cases := map[string]func(*Desired){
		"invalid address":    func(d *Desired) { d.Addresses = append(d.Addresses, netip.Prefix{}) },
		"invalid overlay":    func(d *Desired) { d.OverlayPrefixes = []netip.Prefix{{}} },
		"zero node key":      func(d *Desired) { d.Peers[0].NodeKey = keys.NodePublic{} },
		"repeated node key":  func(d *Desired) { d.Peers[1].NodeKey = d.Peers[0].NodeKey },
		"invalid allowed IP": func(d *Desired) { d.Peers[1].AllowedIPs = []netip.Prefix{{}} },
		"invalid endpoint":   func(d *Desired) { d.Peers[0].Endpoints = []netip.AddrPort{{}} },
		"endpoint port 0":    func(d *Desired) { d.Peers[0].Endpoints = []netip.AddrPort{ap("192.0.2.2:0")} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			rec, dp, r := newRec(t)
			d := twoPeers()
			mutate(&d)
			err := rec.Apply(context.Background(), d)
			if err == nil || !strings.HasPrefix(err.Error(), "reconciler: ") {
				t.Fatalf("Apply = %v, want a validation error", err)
			}
			if len(dp.calls)+len(r.calls) != 0 {
				t.Fatal("ports called with an invalid desired state")
			}
		})
	}
	if err := twoPeers().Validate(); err != nil {
		t.Fatalf("valid state refused: %v", err)
	}
	if err := (Desired{}).Validate(); err != nil {
		t.Fatalf("empty state refused: %v", err)
	}
}

func TestEqualPeer(t *testing.T) {
	a := twoPeers().Peers[0]
	b := twoPeers().Peers[0]
	if !EqualPeer(a, b) {
		t.Fatal("equal peers reported different")
	}
	b.Endpoints = append(b.Endpoints, ap("192.0.2.9:1"))
	c := twoPeers().Peers[0]
	c.AllowedIPs = slices.Clone(c.AllowedIPs)
	slices.Reverse(c.AllowedIPs)
	for i, other := range []PeerConfig{b, c, twoPeers().Peers[1]} {
		if EqualPeer(a, other) {
			t.Fatalf("case %d: different peers reported equal", i)
		}
	}
}

func TestNilLogf(t *testing.T) {
	rec := NewReconciler(ReconcilerDeps{DataPlane: &fakeDataPlane{}, Router: &fakeRouter{}})
	if err := rec.Apply(context.Background(), twoPeers()); err != nil {
		t.Fatal(err)
	}
}
