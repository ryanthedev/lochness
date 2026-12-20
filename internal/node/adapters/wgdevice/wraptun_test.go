package wgdevice

// Options.WrapTUN (plan 3 Phase 4, DW-4.7): the packet filter's wrapper
// on every TUN the device creates, innermost.

import (
	"net/netip"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

// feedTUN is a WrapTUN wrapper whose Read hands out n packets to peer B,
// all consumed (size 0, as the filter's LocalService does) or not.
type feedTUN struct {
	tun.Device
	n       int
	consume bool
}

func (f *feedTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	p := udp4(selfV4.Addr(), netip.MustParseAddr("100.64.0.2"))
	n := min(f.n, len(bufs))
	for i := range n {
		sizes[i] = copy(bufs[i][offset:], p)
		if f.consume {
			sizes[i] = 0
		}
	}
	return n, nil
}

// DW-4.7: WrapTUN wraps the TUN of every create (the netstack TUN, again
// after an address change re-creates it), and wireguard-go gets the
// wrapper; with StagedBudget > 0 it sits inside the counting TUN, so a
// packet the wrapper consumes is not counted as staged.
func TestP3_DW_4_7_WrapTUNOnEveryCreate(t *testing.T) {
	for _, consume := range []bool{false, true} {
		var inner []tun.Device
		var feed *feedTUN
		h := newHarness(t, Options{TUN: Userspace, StagedBudget: 2, WrapTUN: func(d tun.Device) tun.Device {
			inner = append(inner, d)
			feed = &feedTUN{Device: d, n: 3, consume: consume}
			return feed
		}})
		var got tun.Device
		saved := h.dev.hooks.newDevice
		h.dev.hooks.newDevice = func(tt tun.Device, b conn.Bind, l *device.Logger) wgDevice { got = tt; return saved(tt, b, l) }
		check(t, h.dev.Apply(bg, cfgWith(peerB)))
		ct, ok := got.(countingTUN)
		if !ok || ct.Device != feed || len(inner) != 1 || inner[0] != h.dev.tunDev {
			t.Fatalf("wireguard-go got %T (inner %v), want the counting TUN around the wrapper around the TUN made", got, ct.Device)
		}
		bufs, sizes := [][]byte{make([]byte, 64), make([]byte, 64), make([]byte, 64)}, make([]int, 3)
		for range 2 { // a peer whose whole count is in one batch is not flushed
			if _, err := ct.Read(bufs, sizes, 16); err != nil {
				t.Fatal(err)
			}
		}
		want := uint64(1) // 6 packets to B over two batches at budget 2: one flush
		if consume {
			want = 0
		}
		if h.dev.StagedFlushes() != want {
			t.Fatalf("consume %v: flushes %d, want %d", consume, h.dev.StagedFlushes(), want)
		}
		moved := cfgWith(peerB)
		moved.Addresses = []netip.Prefix{netip.MustParsePrefix("100.64.0.7/32")}
		check(t, h.dev.Apply(bg, moved)) // netstack re-created
		if len(inner) != 2 || inner[1] == inner[0] || inner[1] != h.dev.tunDev {
			t.Fatalf("after the address change WrapTUN saw %d TUNs", len(inner))
		}
	}
}

// Without a staged budget, wireguard-go gets the wrapper itself.
func TestWrapTUNWithoutBudget(t *testing.T) {
	var w tun.Device
	h := newHarness(t, Options{TUN: Userspace, WrapTUN: func(d tun.Device) tun.Device { w = &feedTUN{Device: d}; return w }})
	var got tun.Device
	saved := h.dev.hooks.newDevice
	h.dev.hooks.newDevice = func(tt tun.Device, b conn.Bind, l *device.Logger) wgDevice { got = tt; return saved(tt, b, l) }
	check(t, h.dev.Apply(bg, cfgWith(peerB)))
	if got != w {
		t.Fatalf("wireguard-go got %T, want the wrapper", got)
	}
}
