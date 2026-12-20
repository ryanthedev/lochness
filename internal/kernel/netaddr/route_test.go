package netaddr

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// DW-6.4: the one refusal rule for advertised routes.
func TestP3_DW_6_4_ValidateAdvertisedRoute(t *testing.T) {
	overlay := []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fd7a:115c:a1e0::/48")}
	dns := netip.MustParseAddr("10.99.0.53")
	for _, tc := range []struct {
		route string
		want  string // a substring of the error; "" = accepted
	}{
		{"100.64.0.0/10", "overlaps the overlay range 100.64.0.0/10"},
		{"100.100.0.0/16", "overlaps the overlay range"}, // inside the pool
		{"100.0.0.0/8", "overlaps the overlay range"},    // holds the pool
		{"fd7a:115c:a1e0::/48", "overlaps the overlay range fd7a"},
		{"fd7a:115c:a1e0:1::/64", "overlaps the overlay range"},
		{"10.99.0.53/32", "holds the MagicDNS address 10.99.0.53"},
		{"10.99.0.0/24", "holds the MagicDNS address"},
		{"0.0.0.0/8", "this network"},
		{"127.0.0.0/8", "loopback"},
		{"127.0.0.1/32", "loopback"},
		{"169.254.0.0/16", "link-local"},
		{"224.0.0.0/4", "multicast"},
		{"240.0.0.0/4", "reserved"},
		{"::/128", "unspecified"},
		{"::1/128", "loopback"},
		{"::ffff:0:0/96", "IPv4-mapped"},
		{"::ffff:10.0.0.0/104", "IPv4-mapped"},
		{"fe80::/10", "link-local"},
		{"ff00::/8", "multicast"},
		{"0.0.0.0/1", "overlaps"},     // the pool, and 0.0.0.0/8
		{"128.0.0.0/1", "link-local"}, // first special range it holds
		{"::/1", "unspecified"},
		{"8000::/1", "overlaps"},
		{"0.0.0.0/0", "--advertise-exit-node"},
		{"::/0", "--advertise-exit-node"},
		{"10.0.1.5/24", "not a network address (did you mean 10.0.1.0/24?)"},
		{"10.0.1.0/24", ""},
		{"192.168.0.0/16", ""},
		{"fd12:3456::/64", ""},
		{"2001:db8::/32", ""},
		{"64:ff9b::/96", ""},
		{"32.0.0.0/3", ""},
	} {
		err := ValidateAdvertisedRoute(netip.MustParsePrefix(tc.route), overlay, dns)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: refused: %v", tc.route, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: error %v, want one containing %q", tc.route, err, tc.want)
		}
	}
	if err := ValidateAdvertisedRoute(netip.Prefix{}, nil, netip.Addr{}); err == nil {
		t.Error("the zero prefix was accepted")
	}
	for _, d := range []string{"0.0.0.0/0", "::/0"} {
		if err := ValidateAdvertisedRoute(netip.MustParsePrefix(d), nil, netip.Addr{}); !errors.Is(err, ErrDefaultRoute) {
			t.Errorf("%s: %v, want ErrDefaultRoute", d, err)
		}
	}
	// Without a netmap (no overlay, no DNS address) only the fixed lists
	// apply.
	if err := ValidateAdvertisedRoute(netip.MustParsePrefix("100.64.0.0/10"), nil, netip.Addr{}); err != nil {
		t.Errorf("no overlay given: %v", err)
	}
	// An invalid overlay entry is skipped, not a panic.
	if err := ValidateAdvertisedRoute(netip.MustParsePrefix("10.0.0.0/8"), []netip.Prefix{{}}, netip.Addr{}); err != nil {
		t.Errorf("invalid overlay entry: %v", err)
	}
}

func TestIsDefaultRoute(t *testing.T) {
	for p, want := range map[string]bool{"0.0.0.0/0": true, "::/0": true, "0.0.0.0/1": false, "::/1": false, "10.0.0.0/8": false} {
		if got := IsDefaultRoute(netip.MustParsePrefix(p)); got != want {
			t.Errorf("IsDefaultRoute(%s) = %v", p, got)
		}
	}
}

// The split default halves are refused by the fixed lists alone (no
// overlay known), as a node checks them at up.
func TestSplitDefaultsRefusedWithoutOverlay(t *testing.T) {
	for _, tc := range []struct{ route, want string }{
		{"0.0.0.0/1", "this network"}, {"128.0.0.0/1", "link-local"}, {"::/1", "unspecified"}, {"8000::/1", "link-local"},
	} {
		if err := ValidateAdvertisedRoute(netip.MustParsePrefix(tc.route), nil, netip.Addr{}); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.route, err, tc.want)
		}
	}
}

// DW-7.5 (kernel): the server's rule takes 0.0.0.0/0 and ::/0 together as
// the exit offer and refuses either alone; other prefixes are judged as
// subnet routes.
func TestP3_DW_7_5_ValidateOfferedRoute(t *testing.T) {
	overlay := []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")}
	v4, v6 := DefaultRouteV4, DefaultRouteV6
	pair := []netip.Prefix{v4, v6, netip.MustParsePrefix("10.0.1.0/24")}
	for _, tc := range []struct {
		p      netip.Prefix
		routes []netip.Prefix
		want   string
	}{
		{v4, pair, ""},
		{v6, pair, ""},
		{v4, []netip.Prefix{v4}, "0.0.0.0/0 alone"},
		{v6, []netip.Prefix{v6, netip.MustParsePrefix("10.0.1.0/24")}, "::/0 and"},
		{netip.MustParsePrefix("10.0.1.0/24"), pair, ""},
		{netip.MustParsePrefix("100.64.1.0/24"), pair, "overlay"},
	} {
		err := ValidateOfferedRoute(tc.p, tc.routes, overlay, netip.Addr{})
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s in %v: %v, want accepted", tc.p, tc.routes, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want) && !strings.Contains(err.Error(), "0.0.0.0/0 and ::/0")):
			t.Errorf("%s in %v: %v, want %q", tc.p, tc.routes, err, tc.want)
		case tc.want != "" && tc.want != "overlay" && !errors.Is(err, ErrDefaultRoute):
			t.Errorf("%s alone: %v does not match ErrDefaultRoute", tc.p, err)
		}
	}
	if !HasExitOffer(pair) || HasExitOffer([]netip.Prefix{v4}) || HasExitOffer(nil) {
		t.Error("HasExitOffer: want true only for both default routes")
	}
}
