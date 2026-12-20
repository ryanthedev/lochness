package dns

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/core"
)

// Lookup answers tailnet names as a local query would: FQDNs (any case,
// trailing dot), bare labels through the suffix, the suffix itself with
// no address; an unknown name under the suffix, a name outside it and a
// resolver with MagicDNS off are errors.
func TestLookup(t *testing.T) {
	g := newRig(t, Options{})
	for _, tc := range []struct {
		name, fqdn string
		want       []netip.Addr
		err        error
	}{
		{"nodeb.lochness.internal", "nodeb.lochness.internal", []netip.Addr{peerB4, peerB6}, nil},
		{"NodeB.Lochness.Internal.", "nodeb.lochness.internal", []netip.Addr{peerB4, peerB6}, nil},
		{"nodeb", "nodeb.lochness.internal", []netip.Addr{peerB4, peerB6}, nil},
		{"lochness.internal", "lochness.internal", nil, nil},
		{"nobody.lochness.internal", "nobody.lochness.internal", nil, ErrNoName},
		{"nobody", "", nil, ErrNotTailnet},
		{"example.com", "", nil, ErrNotTailnet},
	} {
		fqdn, got, err := g.r.Lookup(tc.name)
		if fqdn != tc.fqdn || !slices.Equal(got, tc.want) || !errors.Is(err, tc.err) {
			t.Errorf("Lookup(%q) = %q %v %v, want %q %v %v", tc.name, fqdn, got, err, tc.fqdn, tc.want, tc.err)
		}
	}
	// The answer is a copy: changing it leaves the records alone.
	_, got, _ := g.r.Lookup("nodeb")
	got[0] = netip.Addr{}
	if _, again, _ := g.r.Lookup("nodeb"); again[0] != peerB4 {
		t.Fatal("Lookup returned the records' own slice")
	}
	// MagicDNS lost with an exit node chosen: no suffix, no tailnet name.
	if err := g.r.SetDNS(t.Context(), nil, selfPfx, core.ExitDNS{Active: true}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := g.r.Lookup("nodeb"); !errors.Is(err, ErrOff) {
		t.Fatalf("Lookup with the suffix gone = %v", err)
	}
	if err := g.r.SetDNS(t.Context(), (*wire.DNSConfig)(nil), nil, core.ExitDNS{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := g.r.Lookup("nodeb"); !errors.Is(err, ErrOff) {
		t.Fatalf("Lookup with MagicDNS off = %v", err)
	}
}
