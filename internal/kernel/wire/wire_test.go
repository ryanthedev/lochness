package wire

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
)

func nodeKey(b byte) keys.NodePublic { return keys.NodePublicFromRaw32([32]byte{b}) }

var (
	pfx = netip.MustParsePrefix("100.64.0.1/32")
	ep  = netip.MustParseAddrPort("192.0.2.1:41641")
)

func validNode() Node {
	return Node{ID: 1, Name: "a", NodeKey: nodeKey(1), Addresses: []netip.Prefix{pfx},
		AllowedIPs: []netip.Prefix{pfx}, Endpoints: []netip.AddrPort{ep}}
}

func TestRoundTripJSON(t *testing.T) {
	in := MapResponse{
		Self: validNode(),
		Peers: []Node{{ID: 2, Name: "b", NodeKey: nodeKey(2), DiscoKey: keys.DiscoPublicFromRaw32([32]byte{9}),
			Endpoints: []netip.AddrPort{ep, netip.MustParseAddrPort("[2001:db8::1]:1")},
			KeyExpiry: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}},
		OverlayPrefixes: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")},
	}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out MapResponse
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%+v", in) != fmt.Sprintf("%+v", out) {
		t.Fatalf("round trip:\n in %+v\nout %+v", in, out)
	}
}

func TestZeroOptionalFieldsAreOmitted(t *testing.T) {
	b, _ := json.Marshal(RegisterRequest{NodeKey: nodeKey(1)})
	if s := string(b); strings.Contains(s, "disco_key") || strings.Contains(s, "old_node_key") || strings.Contains(s, "auth_key") {
		t.Fatalf("zero optional fields marshalled: %s", s)
	}
	b, _ = json.Marshal(validNode())
	if strings.Contains(string(b), "key_expiry") {
		t.Fatalf("zero key expiry marshalled: %s", b)
	}
}

func TestRegisterRequestValidate(t *testing.T) {
	ok := RegisterRequest{NodeKey: nodeKey(1), Hostname: "host-1", AuthKey: "lnauth-x"}
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid request: %v", err)
	}
	cases := map[string]func(*RegisterRequest){
		"zero node key":     func(r *RegisterRequest) { r.NodeKey = keys.NodePublic{} },
		"long hostname":     func(r *RegisterRequest) { r.Hostname = strings.Repeat("h", MaxHostnameLen+1) },
		"bad utf8 hostname": func(r *RegisterRequest) { r.Hostname = "\xff" },
		"control hostname":  func(r *RegisterRequest) { r.Hostname = "a\nb" },
		"long auth key":     func(r *RegisterRequest) { r.AuthKey = strings.Repeat("k", MaxAuthKeyLen+1) },
	}
	for name, mutate := range cases {
		r := ok
		mutate(&r)
		if err := r.Validate(); err == nil {
			t.Errorf("%s: Validate() = nil", name)
		}
	}
	long := strings.Repeat("s3cret", 100)
	if err := (RegisterRequest{NodeKey: nodeKey(1), AuthKey: long}).Validate(); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("auth key error %v echoes the key", err)
	}
}

func TestRegisterResponseValidate(t *testing.T) {
	if err := (RegisterResponse{NodeID: 1, Addresses: []netip.Prefix{pfx}, Authorized: true}).Validate(); err != nil {
		t.Fatalf("valid response: %v", err)
	}
	bad := []RegisterResponse{
		{Error: strings.Repeat("e", MaxErrorLen+1)},
		{Addresses: []netip.Prefix{{}}},
		{Addresses: make([]netip.Prefix, MaxAddresses+1)},
		{Authorized: true, NodeKeyExpired: true},
	}
	for i, r := range bad {
		if err := r.Validate(); err == nil {
			t.Errorf("case %d: Validate() = nil", i)
		}
	}
}

// An expired-key refusal is a valid response.
func TestP3_DW_1_11_NodeKeyExpiredResponseValid(t *testing.T) {
	if err := (RegisterResponse{Error: "node key expired", NodeKeyExpired: true}).Validate(); err != nil {
		t.Fatalf("expired-key refusal: %v", err)
	}
}

func TestMapRequestValidate(t *testing.T) {
	// A refused route (here the overlay range) is the server's to ignore:
	// Validate checks only the count and that each prefix is valid.
	routes := []netip.Prefix{netip.MustParsePrefix("10.0.1.0/24"), netip.MustParsePrefix("100.64.0.0/10")}
	if err := (MapRequest{NodeKey: nodeKey(1), Endpoints: []netip.AddrPort{ep}, AdvertiseRoutes: routes}).Validate(); err != nil {
		t.Fatalf("valid request: %v", err)
	}
	bad := map[string]MapRequest{
		"zero node key": {Endpoints: []netip.AddrPort{ep}},
		"port 0":        {NodeKey: nodeKey(1), Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:0")}},
		"invalid":       {NodeKey: nodeKey(1), Endpoints: []netip.AddrPort{{}}},
		"too many":      {NodeKey: nodeKey(1), Endpoints: make([]netip.AddrPort, MaxEndpoints+1)},
		"routes":        {NodeKey: nodeKey(1), AdvertiseRoutes: make([]netip.Prefix, MaxAdvertiseRoutes+1)},
		"bad route":     {NodeKey: nodeKey(1), AdvertiseRoutes: []netip.Prefix{{}}},
	}
	for name, r := range bad {
		if err := r.Validate(); err == nil {
			t.Errorf("%s: Validate() = nil", name)
		}
	}
}

func TestMapResponseValidate(t *testing.T) {
	good := MapResponse{Self: validNode(), Peers: []Node{validNode()}, OverlayPrefixes: []netip.Prefix{pfx}}
	if err := good.Validate(); err != nil {
		t.Fatalf("valid response: %v", err)
	}
	cases := map[string]func(*MapResponse){
		"self zero key":    func(r *MapResponse) { r.Self.NodeKey = keys.NodePublic{} },
		"self long name":   func(r *MapResponse) { r.Self.Name = strings.Repeat("n", MaxHostnameLen+1) },
		"self bad address": func(r *MapResponse) { r.Self.Addresses = []netip.Prefix{{}} },
		"self allowed IPs": func(r *MapResponse) { r.Self.AllowedIPs = make([]netip.Prefix, MaxAllowedIPs+1) },
		"self endpoints":   func(r *MapResponse) { r.Self.Endpoints = []netip.AddrPort{{}} },
		"self routes":      func(r *MapResponse) { r.Self.PrimaryRoutes = make([]netip.Prefix, MaxAdvertiseRoutes+1) },
		"bad peer":         func(r *MapResponse) { r.Peers = []Node{{}} },
		"too many peers":   func(r *MapResponse) { r.Peers = make([]Node, MaxPeers+1) },
		"overlay prefixes": func(r *MapResponse) { r.OverlayPrefixes = make([]netip.Prefix, MaxOverlayPrefs+1) },
	}
	for name, mutate := range cases {
		r := good
		r.Self = validNode()
		mutate(&r)
		if err := r.Validate(); err == nil {
			t.Errorf("%s: Validate() = nil", name)
		}
	}
}

func TestKeepAliveValidate(t *testing.T) {
	if err := (MapResponse{KeepAlive: true}).Validate(); err != nil {
		t.Fatalf("bare keepalive: %v", err)
	}
	for name, r := range map[string]MapResponse{
		"self":     {KeepAlive: true, Self: validNode()},
		"peers":    {KeepAlive: true, Peers: []Node{validNode()}},
		"prefixes": {KeepAlive: true, OverlayPrefixes: []netip.Prefix{pfx}},
	} {
		if err := r.Validate(); err == nil {
			t.Errorf("keepalive with %s accepted", name)
		}
	}
	if err := (MapResponse{}).Validate(); err == nil {
		t.Fatal("empty non-keepalive response accepted")
	}
}

func validDERPMap() DERPMap {
	return DERPMap{Regions: map[int]DERPRegion{900: {ID: 900, Code: "lochness", Nodes: []DERPNode{{
		Name: "900a", HostName: "relay.example", IPv4: netip.MustParseAddr("192.0.2.9"),
		IPv6: netip.MustParseAddr("2001:db8::9"), Scheme: "http", Port: 8080, STUNPort: 3478, PublicKey: nodeKey(9),
	}}}}}
}

func TestDW_3_4_DERPMapRoundTrip(t *testing.T) {
	in := MapResponse{Self: validNode(), DERPMap: validDERPMap()}
	in.Self.HomeDERP = 900
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out MapResponse
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%+v", in) != fmt.Sprintf("%+v", out) {
		t.Fatalf("round trip:\n in %+v\nout %+v", in, out)
	}
	if err := out.Validate(); err != nil {
		t.Fatalf("valid DERP map: %v", err)
	}
	// Empty optional DERP fields stay off the wire.
	b, _ = json.Marshal(MapResponse{Self: validNode()})
	if strings.Contains(string(b), "derp") {
		t.Fatalf("zero DERP fields marshalled: %s", b)
	}
	b, _ = json.Marshal(MapRequest{NodeKey: nodeKey(1), HomeDERP: 900})
	if !strings.Contains(string(b), `"home_derp":900`) {
		t.Fatalf("home DERP missing: %s", b)
	}
}

func TestDERPMapValidate(t *testing.T) {
	if err := (DERPMap{}).Validate(); err != nil {
		t.Fatalf("empty map: %v", err)
	}
	onlyIPv6 := validDERPMap()
	n := onlyIPv6.Regions[900].Nodes[0]
	n.HostName, n.IPv4 = "", netip.Addr{}
	onlyIPv6.Regions[900] = DERPRegion{ID: 900, Code: "x", Nodes: []DERPNode{n}}
	if err := onlyIPv6.Validate(); err != nil {
		t.Fatalf("address-only relay: %v", err)
	}
	node := func(f func(*DERPNode)) func(*DERPMap) {
		return func(m *DERPMap) {
			r := m.Regions[900]
			n := r.Nodes[0]
			f(&n)
			r.Nodes = []DERPNode{n}
			m.Regions[900] = r
		}
	}
	region := func(f func(*DERPRegion)) func(*DERPMap) {
		return func(m *DERPMap) {
			r := m.Regions[900]
			f(&r)
			m.Regions[900] = r
		}
	}
	cases := map[string]func(*DERPMap){
		"too many regions": func(m *DERPMap) {
			for i := 1; i <= MaxDERPRegions; i++ {
				m.Regions[i] = DERPRegion{ID: i, Nodes: m.Regions[900].Nodes}
			}
		},
		"region ID 0":        func(m *DERPMap) { m.Regions[0] = DERPRegion{Nodes: m.Regions[900].Nodes} },
		"negative region":    func(m *DERPMap) { m.Regions[-1] = DERPRegion{ID: -1, Nodes: m.Regions[900].Nodes} },
		"ID mismatch":        region(func(r *DERPRegion) { r.ID = 901 }),
		"long code":          region(func(r *DERPRegion) { r.Code = strings.Repeat("c", MaxHostnameLen+1) }),
		"no relays":          region(func(r *DERPRegion) { r.Nodes = nil }),
		"too many relays":    region(func(r *DERPRegion) { r.Nodes = make([]DERPNode, MaxDERPNodes+1) }),
		"zero key":           node(func(n *DERPNode) { n.PublicKey = keys.NodePublic{} }),
		"bad scheme":         node(func(n *DERPNode) { n.Scheme = "ws" }),
		"port 0":             node(func(n *DERPNode) { n.Port = 0 }),
		"no host":            node(func(n *DERPNode) { n.HostName, n.IPv4, n.IPv6 = "", netip.Addr{}, netip.Addr{} }),
		"IPv4 not v4":        node(func(n *DERPNode) { n.IPv4 = netip.MustParseAddr("2001:db8::1") }),
		"IPv6 not v6":        node(func(n *DERPNode) { n.IPv6 = netip.MustParseAddr("192.0.2.1") }),
		"IPv6 is 4in6":       node(func(n *DERPNode) { n.IPv6 = netip.MustParseAddr("::ffff:192.0.2.1") }),
		"control in name":    node(func(n *DERPNode) { n.Name = "a\nb" }),
		"long host name":     node(func(n *DERPNode) { n.HostName = strings.Repeat("h", MaxHostnameLen+1) }),
		"bad utf8 host name": node(func(n *DERPNode) { n.HostName = "\xff" }),
	}
	for name, mutate := range cases {
		m := validDERPMap()
		mutate(&m)
		if err := m.Validate(); err == nil {
			t.Errorf("%s: Validate() = nil", name)
		}
		if err := (MapResponse{Self: validNode(), DERPMap: m}).Validate(); err == nil {
			t.Errorf("%s: MapResponse.Validate() = nil", name)
		}
	}
}

func TestHomeDERPValidate(t *testing.T) {
	for _, id := range []int{0, 1, 900, MaxDERPRegionID} {
		if err := (MapRequest{NodeKey: nodeKey(1), HomeDERP: id}).Validate(); err != nil {
			t.Errorf("home DERP %d: %v", id, err)
		}
	}
	for _, id := range []int{-1, MaxDERPRegionID + 1} {
		if err := (MapRequest{NodeKey: nodeKey(1), HomeDERP: id}).Validate(); err == nil {
			t.Errorf("request with home DERP %d accepted", id)
		}
		n := validNode()
		n.HomeDERP = id
		if err := n.Validate(); err == nil {
			t.Errorf("node with home DERP %d accepted", id)
		}
	}
}

func TestKeepAliveWithDERPMapRefused(t *testing.T) {
	if err := (MapResponse{KeepAlive: true, DERPMap: validDERPMap()}).Validate(); err == nil {
		t.Fatal("keepalive with a DERP map accepted")
	}
}
