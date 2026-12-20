package netaddr

import (
	"net/netip"
	"testing"
)

func TestP5_DW_2_3_UnmapAddrPort(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"[::ffff:192.0.2.1]:41641", "192.0.2.1:41641"}, // 4-in-6
		{"192.0.2.1:3478", "192.0.2.1:3478"},            // native v4
		{"[2001:db8::1]:443", "[2001:db8::1]:443"},      // native v6
		{"[fe80::1%en0]:7", "[fe80::1%en0]:7"},          // zone kept
		{"[::ffff:10.0.0.1]:0", "10.0.0.1:0"},           // port 0 kept
	} {
		if got := UnmapAddrPort(netip.MustParseAddrPort(tc.in)); got != netip.MustParseAddrPort(tc.want) {
			t.Errorf("UnmapAddrPort(%s) = %v, want %s", tc.in, got, tc.want)
		}
	}
	if got := UnmapAddrPort(netip.AddrPort{}); got.IsValid() || got != (netip.AddrPort{}) {
		t.Errorf("UnmapAddrPort(zero) = %v, want the zero AddrPort", got)
	}
}
