package core

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// fakePinger is a Paths that can ping: it answers every ping with pong
// (or err) and records the keys it was asked for.
type fakePinger struct {
	fakePaths
	pong  PingResult
	err   error
	asked []keys.NodePublic
}

func (f *fakePinger) Ping(_ context.Context, k keys.NodePublic) (PingResult, error) {
	f.asked = append(f.asked, k)
	return f.pong, f.err
}

// pingBackend is a Backend whose last netmap had peers p2 (100.64.0.2,
// fd7a::2), p3 (v6 only), p4 (no address) and two peers named twin, with
// MagicDNS suffix (none when "").
func pingBackend(paths Paths, suffix string) *Backend {
	b := &Backend{d: BackendDeps{Paths: paths}}
	b.status.Peers = []localapi.PeerStatus{
		{ID: 2, Name: "p2", NodeKey: nodeKey(2), Addresses: pfxs("fd7a::2/128", "100.64.0.2/32")},
		{ID: 3, Name: "p3", NodeKey: nodeKey(3), Addresses: pfxs("fd7a::3/128")},
		{ID: 4, Name: "p4", NodeKey: nodeKey(4)},
		{ID: 5, Name: "twin", NodeKey: nodeKey(5), Addresses: pfxs("100.64.0.5/32")},
		{ID: 6, Name: "twin", NodeKey: nodeKey(6), Addresses: pfxs("100.64.0.6/32")},
	}
	b.nm = &wire.MapResponse{}
	if suffix != "" {
		b.nm.DNS = &wire.DNSConfig{Suffix: suffix}
	}
	return b
}

// Ping resolves a peer by name, MagicDNS name or overlay address and
// returns the Pinger's pong with the latency in tenths of a millisecond.
func TestPingResolvesAndPings(t *testing.T) {
	f := &fakePinger{pong: PingResult{Kind: PathDirect, Addr: ap("192.0.2.2:41641"), Latency: 30 * time.Microsecond}}
	b := pingBackend(f, "ts.example")
	for target, ip := range map[string]string{
		"p2": "100.64.0.2", "P2.": "100.64.0.2", "p2.ts.example": "100.64.0.2", "p2.TS.example.": "100.64.0.2",
		"100.64.0.2": "100.64.0.2", "fd7a::2": "fd7a::2", "::ffff:100.64.0.2": "100.64.0.2",
		"p3": "fd7a::3", "p4": "invalid IP",
	} {
		res, err := b.Ping(context.Background(), target)
		if err != nil || res.PeerIP.String() != ip || res.Kind != localapi.PathDirect || res.Addr != ap("192.0.2.2:41641") || res.LatencyMS != 0.1 {
			t.Errorf("Ping(%q) = %+v, %v", target, res, err)
		}
	}
	f.pong = PingResult{Kind: PathDERP, Region: 900, Latency: 42 * time.Millisecond}
	if res, err := b.Ping(context.Background(), "p2"); err != nil || res != (localapi.PingResult{PeerName: "p2", PeerIP: netip.MustParseAddr("100.64.0.2"), Kind: localapi.PathDERP, Region: 900, LatencyMS: 42}) {
		t.Fatalf("derp: %+v, %v", res, err)
	}
	if f.asked[len(f.asked)-1] != nodeKey(2) {
		t.Fatalf("asked %v", f.asked)
	}
}

// A target naming no peer, or several, fails before any ping; without
// MagicDNS a name.suffix is no name; a Pinger's error comes back with the
// peer filled in; a Paths that cannot ping (or none) is refused.
func TestPingErrors(t *testing.T) {
	f := &fakePinger{}
	b := pingBackend(f, "")
	for _, target := range []string{"", ".", "nope", "p2.ts.example", "100.64.0.9", "twin"} {
		if res, err := b.Ping(context.Background(), target); !errors.Is(err, ErrNoSuchPeer) || res != (localapi.PingResult{}) {
			t.Errorf("Ping(%q) = %+v, %v", target, res, err)
		}
	}
	if _, err := b.Ping(context.Background(), "twin"); err == nil || !strings.Contains(err.Error(), "names 2 peers") {
		t.Fatalf("twin: %v", err)
	}
	if len(f.asked) != 0 {
		t.Fatalf("pinged %v", f.asked)
	}
	f.err = context.DeadlineExceeded
	if res, err := b.Ping(context.Background(), "p2"); !errors.Is(err, context.DeadlineExceeded) || res.PeerName != "p2" || res.Kind != "" {
		t.Fatalf("timeout: %+v, %v", res, err)
	}
	for _, paths := range []Paths{nil, &fakePaths{}} {
		if res, err := pingBackend(paths, "").Ping(context.Background(), "p2"); !errors.Is(err, ErrPingUnsupported) || res.PeerName != "p2" {
			t.Fatalf("%T: %+v, %v", paths, res, err)
		}
	}
	b.nm = nil // before any netmap: no suffix either
	if _, err := b.Ping(context.Background(), "p2.ts.example"); !errors.Is(err, ErrNoSuchPeer) {
		t.Fatalf("no netmap: %v", err)
	}
}
