package core_test

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

func eps(s ...string) []netip.AddrPort {
	var out []netip.AddrPort
	for _, e := range s {
		out = append(out, netip.MustParseAddrPort(e))
	}
	return out
}

// threeNodes registers machines 1, 2, 3 (node keys 1, 2, 3) and has each
// report endpoints, in a deliberately unsorted order.
func threeNodes(t *testing.T, e *env) map[byte][]netip.AddrPort {
	t.Helper()
	reported := map[byte][]netip.AddrPort{
		1: eps("198.51.100.1:41641", "10.0.0.1:41641"),
		2: eps("[2001:db8::2]:5", "203.0.113.2:41641", "10.0.0.2:1"),
		3: eps("10.0.0.3:9", "198.51.100.3:41641"),
	}
	for i := byte(1); i <= 3; i++ {
		mustAuthorized(t, e.register(t, i, i, e.authKey(t, core.PreAuthKeyOptions{})))
	}
	for i := byte(1); i <= 3; i++ {
		if _, err := e.svc.Map(t.Context(), storetest.MachineKey(int(i)), wire.MapRequest{NodeKey: storetest.NodeKey(int(i)), DiscoKey: storetest.DiscoKey(int(i) + 10), Endpoints: reported[i]}); err != nil {
			t.Fatal(err)
		}
	}
	return reported
}

func TestDW_4_3_MapListsPeers(t *testing.T) {
	e := newEnv(t, "")
	reported := threeNodes(t, e)
	e.clock.Advance(time.Minute)
	resp, err := e.svc.Map(t.Context(), storetest.MachineKey(1), wire.MapRequest{NodeKey: storetest.NodeKey(1), DiscoKey: storetest.DiscoKey(11), Endpoints: reported[1]})
	if err != nil {
		t.Fatal(err)
	}
	if err := resp.Validate(); err != nil {
		t.Fatalf("map response fails wire validation: %v", err)
	}
	nodes := e.nodes(t)
	if resp.Self.ID != nodes[0].ID || resp.Self.NodeKey != storetest.NodeKey(1) || !slices.Equal(resp.Self.Endpoints, reported[1]) {
		t.Fatalf("self = %+v", resp.Self)
	}
	if len(resp.Peers) != 2 {
		t.Fatalf("peers = %+v, want B and C", resp.Peers)
	}
	for i, p := range resp.Peers {
		n := nodes[i+1]
		if p.ID != n.ID || p.NodeKey != n.NodeKey || p.DiscoKey != storetest.DiscoKey(i+12) || p.Name != n.Name ||
			!slices.Equal(p.Addresses, n.Addresses) || !slices.Equal(p.AllowedIPs, n.Addresses) ||
			!slices.Equal(p.Endpoints, reported[byte(i+2)]) || p.Online || !p.KeyExpiry.IsZero() {
			t.Errorf("peer %d = %+v, want node %+v with endpoints %v", i, p, n, reported[byte(i+2)])
		}
	}
	pool := netip.PrefixFrom(nodes[0].Addresses[1].Addr(), 48).Masked()
	if !slices.Equal(resp.OverlayPrefixes, []netip.Prefix{core.DefaultIPv4Pool, pool}) {
		t.Fatalf("overlay prefixes %v, want [%v %v]", resp.OverlayPrefixes, core.DefaultIPv4Pool, pool)
	}
	if !nodes[0].LastSeen.Equal(t0.Add(time.Minute)) {
		t.Fatalf("last seen %v, want the time of the map call", nodes[0].LastSeen)
	}

	// Deleted nodes are not peers.
	if err := e.svc.DeleteNode(t.Context(), nodes[1].ID); err != nil {
		t.Fatal(err)
	}
	resp, err = e.svc.Map(t.Context(), storetest.MachineKey(1), wire.MapRequest{DiscoKey: storetest.DiscoKey(0), NodeKey: storetest.NodeKey(1)})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Peers) != 1 || resp.Peers[0].NodeKey != storetest.NodeKey(3) {
		t.Fatalf("peers after deleting B: %+v", resp.Peers)
	}
	// An empty report clears the recorded endpoints.
	if len(resp.Self.Endpoints) != 0 || len(e.nodes(t)[0].Endpoints) != 0 {
		t.Fatalf("endpoints after an empty report: %v", resp.Self.Endpoints)
	}
}

func TestDW_4_3_MapRefusals(t *testing.T) {
	e := newEnv(t, "")
	threeNodes(t, e)
	// Machine 4 registers with a bad key (not authorized); machine 5 is
	// registered and then deleted.
	mustRefused(t, e.register(t, 4, 4, "lnauth-bogus"), "invalid auth key")
	r5 := e.register(t, 5, 5, e.authKey(t, core.PreAuthKeyOptions{}))
	if err := e.svc.DeleteNode(t.Context(), r5.NodeID); err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		m keys.MachinePublic
		k keys.NodePublic
	}{
		"unknown machine":          {storetest.MachineKey(9), storetest.NodeKey(9)},
		"unknown machine, A's key": {storetest.MachineKey(9), storetest.NodeKey(1)},
		"unauthorized machine":     {storetest.MachineKey(4), storetest.NodeKey(4)},
		"deleted machine":          {storetest.MachineKey(5), storetest.NodeKey(5)},
		"A with B's node key":      {storetest.MachineKey(1), storetest.NodeKey(2)},
		"A with nobody's node key": {storetest.MachineKey(1), storetest.NodeKey(42)},
		"zero machine key":         {keys.MachinePublic{}, storetest.NodeKey(1)},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			before := e.snapshot(t)
			e.clock.Advance(time.Second) // a recorded last-seen would differ
			resp, err := e.svc.Map(t.Context(), c.m, wire.MapRequest{NodeKey: c.k, DiscoKey: storetest.DiscoKey(99),
				Endpoints: eps("192.0.2.99:1")})
			if err != core.ErrNotAuthorized { // exactly the sentinel, nothing added
				t.Fatalf("err = %v, want core.ErrNotAuthorized", err)
			}
			if resp.Self.ID != 0 || resp.Peers != nil || resp.OverlayPrefixes != nil {
				t.Fatalf("refused Map returned data: %+v", resp)
			}
			if after := e.snapshot(t); after != before {
				t.Fatalf("refused Map changed the store:\nbefore %s\nafter  %s", before, after)
			}
		})
	}
}

func TestMapInvalidRequest(t *testing.T) {
	e := newEnv(t, "")
	threeNodes(t, e)
	before := e.snapshot(t)
	for _, req := range []wire.MapRequest{
		{},
		{NodeKey: storetest.NodeKey(1), Endpoints: eps("192.0.2.1:0")},
		{NodeKey: storetest.NodeKey(1), Endpoints: make([]netip.AddrPort, wire.MaxEndpoints+1)},
	} {
		_, err := e.svc.Map(t.Context(), storetest.MachineKey(1), req)
		if !errors.Is(err, core.ErrInvalidRequest) || !strings.Contains(err.Error(), "map") {
			t.Errorf("Map(%+v) = %v, want ErrInvalidRequest", req, err)
		}
	}
	if e.snapshot(t) != before {
		t.Fatal("invalid Map changed the store")
	}
}
