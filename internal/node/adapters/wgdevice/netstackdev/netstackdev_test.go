package netstackdev_test

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/node/adapters/wgdevice"
	"github.com/ryanthedev/lochness/internal/node/adapters/wgdevice/netstackdev"
	"github.com/ryanthedev/lochness/internal/node/core"
)

type staticKey key.NodePrivate

func (k staticKey) NodePrivate() key.NodePrivate { return key.NodePrivate(k) }

func cfg(addrs ...string) core.DataPlaneConfig {
	var c core.DataPlaneConfig
	for _, a := range addrs {
		c.Addresses = append(c.Addresses, netip.MustParsePrefix(a))
	}
	return c
}

// The Stack behind a real wgdevice: no Net before the first device, a new
// Net after an address change, and after Close a Net whose calls fail
// instead of a nil.
func TestStackBehindDevice(t *testing.T) {
	var s netstackdev.Stack
	if s.Net() != nil {
		t.Fatal("Net before the first TUN")
	}
	dev, err := wgdevice.New(wgdevice.Options{TUN: wgdevice.Userspace, NewStackTUN: s.NewTUN, Keys: staticKey(key.NewNode())})
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	ctx := context.Background()
	if err := dev.Apply(ctx, cfg("100.64.0.1/32")); err != nil {
		t.Fatal(err)
	}
	first := s.Net()
	if first == nil {
		t.Fatal("no Net after the first device")
	}
	if ln, err := first.ListenTCPAddrPort(netip.MustParseAddrPort("100.64.0.1:9000")); err != nil {
		t.Fatalf("listen on the stack's address: %v", err)
	} else {
		ln.Close()
	}
	if err := dev.Apply(ctx, cfg("100.64.0.1/32", "fd7a::1/128")); err != nil {
		t.Fatal(err)
	}
	second := s.Net()
	if second == nil || second == first {
		t.Fatal("address change kept the old stack")
	}
	dev.Close()
	if s.Net() != second {
		t.Fatal("Close changed Net")
	}
	if c, err := second.Dial("ping4", "100.64.0.2"); err == nil {
		c.Close()
		t.Fatal("dial on a closed stack succeeded")
	}
}

// A stack netstack refuses (duplicate address) is an error, and Net keeps
// the stack it had.
func TestNewTUNError(t *testing.T) {
	var s netstackdev.Stack
	a := netip.MustParseAddr("100.64.0.1")
	if _, err := s.NewTUN([]netip.Addr{a, a}, 1280); err == nil || !strings.Contains(err.Error(), "duplicate address") {
		t.Fatalf("NewTUN = %v, want a duplicate-address error", err)
	}
	if s.Net() != nil {
		t.Fatal("a failed NewTUN set Net")
	}
}
