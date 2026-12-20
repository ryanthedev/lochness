package wgdevice

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func lk(p string) string { return "endpoint=lk:" + p + "\n" }

// DW-2.5: with EndpointByKey the roaming-disable call comes right after
// the device is created and before its first IpcSet, and every peer is
// created with endpoint=lk:<key>, even one without candidates.
func TestDW_2_5_RoamingOffBeforeFirstSet(t *testing.T) {
	h := newHarness(t, Options{TUN: "lochness0", EndpointByKey: true})
	if err := h.dev.Apply(bg, cfgWith(peerB, peerC)); err != nil {
		t.Fatal(err)
	}
	f := h.last()
	if want := []string{"roaming-off", "set"}; !slices.Equal(f.events, want) {
		t.Fatalf("device calls = %v, want %v", f.events, want)
	}
	set := f.sets[0]
	for _, p := range []string{keyHex(peerB.NodeKey), keyHex(peerC.NodeKey)} {
		if !strings.Contains(set, "public_key="+p+"\n") || !strings.Contains(set, lk(p)) {
			t.Errorf("first IpcSet lacks peer %s with %q:\n%s", p, lk(p), set)
		}
	}
	if strings.Contains(set, "endpoint=192.0.2.2") {
		t.Errorf("first IpcSet names a candidate address:\n%s", set)
	}
}

// DW-2.5: a netstack address change re-creates the device; the new one
// also gets roaming off before its first IpcSet.
func TestDW_2_5_RoamingOffOnNetstackRecreate(t *testing.T) {
	h := newHarness(t, Options{TUN: Userspace, EndpointByKey: true})
	if err := h.dev.Apply(bg, cfgWith(peerB)); err != nil {
		t.Fatal(err)
	}
	cfg := cfgWith(peerB)
	cfg.Addresses = []netip.Prefix{netip.MustParsePrefix("100.64.0.9/32")}
	if err := h.dev.Apply(bg, cfg); err != nil {
		t.Fatal(err)
	}
	if len(h.created) != 2 {
		t.Fatalf("%d devices created, want 2", len(h.created))
	}
	for i, f := range h.created {
		if want := []string{"roaming-off", "set"}; !slices.Equal(f.events, want) {
			t.Errorf("device %d calls = %v, want %v", i, f.events, want)
		}
		if !strings.Contains(f.sets[0], lk(keyHex(peerB.NodeKey))) {
			t.Errorf("device %d first IpcSet lacks lk endpoint:\n%s", i, f.sets[0])
		}
	}
}

// DW-2.5: a peer added later is created with its lk endpoint in the same
// stanza; a changed peer (new candidates) keeps its endpoint (no
// endpoint= line); a full rewrite after a failed IpcSet re-creates every
// peer with its lk endpoint.
func TestDW_2_5_DeltaAndRewrite(t *testing.T) {
	h := newHarness(t, Options{TUN: "lochness0", EndpointByKey: true})
	if err := h.dev.Apply(bg, cfgWith(peerB)); err != nil {
		t.Fatal(err)
	}
	moved := peerB
	moved.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("198.51.100.7:1")}
	if err := h.dev.Apply(bg, cfgWith(moved, peerC)); err != nil {
		t.Fatal(err)
	}
	f := h.last()
	delta := f.sets[1]
	b, c := keyHex(peerB.NodeKey), keyHex(peerC.NodeKey)
	wantB := "public_key=" + b + "\nupdate_only=true\nreplace_allowed_ips=true\nallowed_ip=100.64.0.2/32\n"
	wantC := "public_key=" + c + "\nallowed_ip=100.64.0.3/32\n" + lk(c)
	if delta != wantB+wantC {
		t.Fatalf("delta =\n%s\nwant\n%s", delta, wantB+wantC)
	}
	f.setErrs = []error{errors.New("boom")}
	if err := h.dev.Apply(bg, cfgWith(peerB)); err == nil {
		t.Fatal("Apply with a failing IpcSet succeeded")
	}
	if err := h.dev.Apply(bg, cfgWith(peerB)); err != nil {
		t.Fatal(err)
	}
	full := f.sets[len(f.sets)-1]
	if !strings.Contains(full, "replace_peers=true\n") || !strings.Contains(full, lk(b)) {
		t.Fatalf("rewrite lacks replace_peers or lk endpoint:\n%s", full)
	}
}

// Without EndpointByKey nothing changes: roaming stays on and the first
// candidate is the endpoint.
func TestStockBindKeepsRoaming(t *testing.T) {
	h := newHarness(t, Options{TUN: "lochness0"})
	if err := h.dev.Apply(bg, cfgWith(peerB, peerC)); err != nil {
		t.Fatal(err)
	}
	f := h.last()
	if slices.Contains(f.events, "roaming-off") || strings.Contains(f.sets[0], "lk:") ||
		!strings.Contains(f.sets[0], "endpoint=192.0.2.2:41641\n") {
		t.Fatalf("stock bind: calls %v, set\n%s", f.events, f.sets[0])
	}
}
