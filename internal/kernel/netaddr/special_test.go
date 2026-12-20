package netaddr

import (
	"fmt"
	"net/netip"
	"testing"
)

func TestOverlappingAndWithin(t *testing.T) {
	for _, tc := range []struct {
		p       string
		special string // "" = none
		within  bool   // inside a non-public range
	}{
		{"0.0.0.0/8", "0.0.0.0/8 (this network)", false},
		{"127.0.0.0/24", "127.0.0.0/8 (loopback)", false},
		{"169.254.1.0/24", "169.254.0.0/16 (link-local)", false},
		{"224.0.0.0/8", "224.0.0.0/4 (multicast)", false},
		{"255.255.255.255/32", "240.0.0.0/4 (reserved)", false},
		{"0.0.0.0/1", "0.0.0.0/8 (this network)", false}, // contains a special range
		{"10.0.0.0/8", "", true},
		{"10.213.0.0/16", "", true},
		{"172.16.0.0/12", "", true},
		{"172.0.0.0/8", "", false}, // holds private space but also public
		{"100.64.0.0/10", "", true},
		{"198.18.0.0/15", "", true},
		{"8.8.0.0/16", "", false},
	} {
		p := netip.MustParsePrefix(tc.p)
		r, ok := Overlapping(SpecialIPv4, p)
		if got := map[bool]string{true: r.String()}[ok]; got != tc.special {
			t.Errorf("Overlapping(SpecialIPv4, %s) = %q, want %q", tc.p, got, tc.special)
		}
		if got := Within(NonPublicIPv4, p); got != tc.within {
			t.Errorf("Within(NonPublicIPv4, %s) = %v, want %v", tc.p, got, tc.within)
		}
	}
}

// Fix round 2 F6: a LAN prefix must lie inside a private, link-local or
// ULA range, not merely start in one; host prefixes and invalid ones are
// not LANs.
func TestP3F2_F6_IsLANPrefix(t *testing.T) {
	for p, want := range map[string]bool{
		"192.168.1.0/24": true, "192.168.1.5/24": true, "10.0.0.0/8": true, "172.20.0.0/16": true, "169.254.0.0/16": true,
		"fd00:1::/64": true, "fe80::/64": true,
		"192.168.1.5/12": false, "10.1.2.3/7": false, "8.8.8.0/24": false, "192.168.1.5/32": false, "fe80::1/128": false, "2001:db8::/32": false,
	} {
		if got := IsLANPrefix(netip.MustParsePrefix(p)); got != want {
			t.Errorf("IsLANPrefix(%s) = %t", p, got)
		}
	}
	if IsLANPrefix(netip.Prefix{}) {
		t.Error("the zero prefix is a LAN")
	}
}

// IPv6 forms that carry an IPv4 address give it back; others give none.
func TestEmbeddedIPv4(t *testing.T) {
	for in, want := range map[string]string{
		"64:ff9b::a9fe:a9fe": "[169.254.169.254]",
		"::a00:1":            "[10.0.0.1]",
		"::":                 "[0.0.0.0]",
		"2002:a00:1::1":      "[10.0.0.1]",
		// One address, read in the /48, /56, /64 and /96 layouts.
		"64:ff9b:1:a00:0:100::": "[10.0.0.1 0.0.1.0 0.1.0.0 0.0.0.0]",
		"64:ff9b:1::a00:1":      "[0.0.0.0 0.0.0.0 0.0.0.10 10.0.0.1]",
		"10.0.0.1":              "[]",
		"::ffff:10.0.0.1":       "[]",
		"2001:db8::a00:1":       "[]",
		"64:ff9b:2::a00:1":      "[]",
	} {
		if got := fmt.Sprint(EmbeddedIPv4(netip.MustParseAddr(in))); got != want {
			t.Errorf("EmbeddedIPv4(%s) = %s, want %s", in, got, want)
		}
	}
}
