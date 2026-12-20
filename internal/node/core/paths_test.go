package core

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// recorder logs the Paths and DataPlane calls in order.
type recorder struct {
	log     []string
	overlay []netip.Prefix
	peers   []PeerConfig
	dpErr   error
}

func (r *recorder) SetOverlay(p []netip.Prefix) {
	r.log = append(r.log, "overlay")
	r.overlay = p
}
func (r *recorder) SetPeers(p []PeerConfig) {
	r.log = append(r.log, fmt.Sprintf("peers %d", len(p)))
	r.peers = p
}
func (r *recorder) Status() []PeerPath      { return nil }
func (r *recorder) SetDERPMap(wire.DERPMap) {}
func (r *recorder) HomeDERP() int           { return 0 }
func (r *recorder) Rebind(context.Context, []netip.Prefix) error {
	return nil
}
func (r *recorder) Rekey(context.Context) error { return nil }
func (r *recorder) SetTLSRoots([]byte) error    { return nil }
func (r *recorder) Apply(context.Context, DataPlaneConfig) error {
	r.log = append(r.log, "dataplane")
	return r.dpErr
}

// Paths hears the overlay (netmap prefixes, then own addresses) and the
// peers before the data plane is applied, and again only when either
// changed.
func TestPathsBeforeDataPlane(t *testing.T) {
	rec := &recorder{}
	r := NewReconciler(ReconcilerDeps{DataPlane: rec, Router: &fakeRouter{}, Paths: rec})
	d := twoPeers()
	d.OverlayPrefixes = pfxs("100.64.0.0/10")
	d.Peers[0].DiscoKey = keys.DiscoPublicFromRaw32([32]byte{7})
	ctx := context.Background()
	if err := r.Apply(ctx, d); err != nil {
		t.Fatal(err)
	}
	if want := []string{"overlay", "peers 2", "dataplane"}; !slices.Equal(rec.log, want) {
		t.Fatalf("calls %v, want %v", rec.log, want)
	}
	// Then the peers' allowed IPs outside the overlay prefixes (subnet
	// routes, here also the v6 address no v6 prefix covers): a candidate
	// there would be routed into the tunnel.
	if want := pfxs("100.64.0.0/10", "100.64.0.1/32", "fd7a::1/128", "fd7a::2/128", "10.0.0.0/8"); !slices.Equal(rec.overlay, want) {
		t.Fatalf("overlay %v, want %v", rec.overlay, want)
	}
	if !slices.EqualFunc(rec.peers, d.Peers, EqualPeer) {
		t.Fatalf("peers %+v", rec.peers)
	}
	d.Peers[0].Endpoints[0] = ap("192.0.2.99:1") // the caller's edit must not reach Paths
	if rec.peers[0].Endpoints[0] == ap("192.0.2.99:1") {
		t.Fatal("Paths shares the caller's slices")
	}
	d = twoPeers()
	d.OverlayPrefixes = pfxs("100.64.0.0/10")
	d.Peers[0].DiscoKey = keys.DiscoPublicFromRaw32([32]byte{7})
	rec.log = nil
	if err := r.Apply(ctx, d); err != nil || len(rec.log) != 0 {
		t.Fatalf("unchanged state: %v, calls %v", err, rec.log)
	}
	for name, edit := range map[string]func(*Desired){
		"disco key": func(d *Desired) { d.Peers[0].DiscoKey = keys.DiscoPublic{} },
		"home DERP": func(d *Desired) { d.Peers[0].HomeDERP = 3 },
		"overlay":   func(d *Desired) { d.OverlayPrefixes = nil },
	} {
		rec.log = nil
		e := twoPeers()
		e.OverlayPrefixes = pfxs("100.64.0.0/10")
		e.Peers[0].DiscoKey = keys.DiscoPublicFromRaw32([32]byte{7})
		edit(&e)
		if err := r.Apply(ctx, e); err != nil || !slices.Equal(rec.log[:2], []string{"overlay", "peers 2"}) {
			t.Fatalf("%s change: %v, calls %v", name, err, rec.log)
		}
		if err := r.Apply(ctx, d); err != nil { // back to d
			t.Fatal(err)
		}
	}
	// Paths is told even when the data plane then fails, and not again
	// for the same state.
	rec.dpErr, rec.log = errors.New("dp down"), nil
	e := twoPeers()
	if err := r.Apply(ctx, e); err == nil || !slices.Equal(rec.log, []string{"overlay", "peers 2", "dataplane"}) {
		t.Fatalf("failing data plane: %v, calls %v", err, rec.log)
	}
	rec.log = nil
	if err := r.Apply(ctx, e); err == nil || !slices.Equal(rec.log, []string{"dataplane"}) {
		t.Fatalf("retry: %v, calls %v", err, rec.log)
	}
}

// A netmap's overlay prefixes and peer disco keys reach the desired
// state.
func TestDesiredFromOverlayAndDisco(t *testing.T) {
	dk := keys.DiscoPublicFromRaw32([32]byte{5})
	nm := &wire.MapResponse{OverlayPrefixes: pfxs("100.64.0.0/10"),
		Peers: []wire.Node{{NodeKey: nodeKey(2), DiscoKey: dk}}}
	var d Desired
	desiredFrom(&d, nm, nil, nodeKey(1), routing{})
	if !slices.Equal(d.OverlayPrefixes, nm.OverlayPrefixes) || d.Peers[0].DiscoKey != dk {
		t.Fatalf("desired %+v", d)
	}
}
