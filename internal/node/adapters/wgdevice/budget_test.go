package wgdevice

// The staged-packet budget (plan 4 Phase 5, DW-5.4) on a real wireguard-go
// device over a channel TUN, and its wiring through the hooks seam.

import (
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/tuntest"
	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/node/core"
)

// lookupRecorder is a real device that records the keys LookupPeer was
// asked for and whether the peer existed.
type lookupRecorder struct {
	*device.Device
	mu    sync.Mutex
	found map[device.NoisePublicKey]int
}

func (r *lookupRecorder) LookupPeer(pk device.NoisePublicKey) *device.Peer {
	p := r.Device.LookupPeer(pk)
	if p != nil {
		r.mu.Lock()
		r.found[pk]++
		r.mu.Unlock()
	}
	return p
}

func (r *lookupRecorder) flushedFor(k keys.NodePublic) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.found[device.NoisePublicKey(k.Raw32())]
}

// udp4 is an IPv4 UDP packet src -> dst with a small payload.
func udp4(src, dst netip.Addr) []byte {
	p := make([]byte, 28+8)
	p[0], p[3], p[8], p[9] = 0x45, byte(len(p)), 64, 17
	copy(p[12:16], src.AsSlice())
	copy(p[16:20], dst.AsSlice())
	return p
}

// DW-5.4: on a real device with StagedBudget 8, packets to a configured
// peer that never answers make StagedFlushes rise, and the flushes reach
// that peer's FlushStagedPackets.
func TestP4_DW_5_4_RealDeviceFlushes(t *testing.T) {
	ch := tuntest.NewChannelTUN()
	var rec *lookupRecorder
	hk := hooks{
		newDevice: func(tt tun.Device, b conn.Bind, l *device.Logger) wgDevice {
			if _, ok := tt.(countingTUN); !ok {
				t.Errorf("wireguard-go got %T, want the counting TUN", tt)
			}
			rec = &lookupRecorder{Device: device.NewDevice(tt, b, l), found: map[device.NoisePublicKey]int{}}
			return rec
		},
		newBind: conn.NewDefaultBind,
	}
	d, err := newDevice(Options{TUN: "utun", NewTUN: func(string, int) (tun.Device, error) { return ch.TUN(), nil },
		Keys: staticKey(key.NewNode()), StagedBudget: 8}, hk)
	check(t, err)
	t.Cleanup(func() { d.Close() })
	silent := keys.NodePublicFromRaw32(key.NewNode().Public().Raw32())
	peerIP := netip.MustParseAddr("100.64.0.9")
	cfg := core.DataPlaneConfig{
		Addresses: []netip.Prefix{selfV4},
		Peers: []core.PeerConfig{{NodeKey: silent, AllowedIPs: []netip.Prefix{netip.PrefixFrom(peerIP, 32)},
			Endpoints: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:9")}}}, // discard: nothing answers
	}
	check(t, d.Apply(bg, cfg))
	pkt := udp4(selfV4.Addr(), peerIP)
	deadline := time.Now().Add(10 * time.Second)
	for sent := 0; d.StagedFlushes() < 3; sent++ {
		if time.Now().After(deadline) {
			t.Fatalf("StagedFlushes %d after %d packets", d.StagedFlushes(), sent)
		}
		select {
		case ch.Outbound <- pkt:
		case <-time.After(10 * time.Second):
			t.Fatal("the device stopped reading its TUN")
		}
	}
	if n := rec.flushedFor(silent); n < 3 {
		t.Fatalf("FlushStaged reached the silent peer %d times, want >= 3", n)
	}
}

// DW-5.4: StagedBudget 0 installs no wrapper: wireguard-go gets the TUN
// NewTUN made, and StagedFlushes is 0.
func TestP4_DW_5_4_NoBudgetNoWrapper(t *testing.T) {
	var got tun.Device
	made := tuntest.NewChannelTUN().TUN()
	h := newHarness(t, Options{TUN: "utun", NewTUN: func(string, int) (tun.Device, error) { return made, nil }})
	saved := h.dev.hooks.newDevice
	h.dev.hooks.newDevice = func(tt tun.Device, b conn.Bind, l *device.Logger) wgDevice { got = tt; return saved(tt, b, l) }
	h.dev.FlushStaged(peerKey) // no device yet: a no-op
	check(t, h.dev.Apply(bg, cfgWith(peerB)))
	if got != made || h.dev.budget != nil || h.dev.StagedFlushes() != 0 {
		t.Fatalf("wireguard-go got %T (budget %v, flushes %d), want the TUN as made", got, h.dev.budget, h.dev.StagedFlushes())
	}
}

// The budget follows Apply: a created device, a changed peer set, a failed
// write (the union of old and new peers, so nothing staged goes
// uncounted) and a re-created netstack device (no counts) each set the
// budget's peers.
func TestBudgetFollowsApply(t *testing.T) {
	h := newHarness(t, Options{TUN: Userspace, StagedBudget: 4})
	var wrapped tun.Device
	saved := h.dev.hooks.newDevice
	h.dev.hooks.newDevice = func(tt tun.Device, b conn.Bind, l *device.Logger) wgDevice { wrapped = tt; return saved(tt, b, l) }
	check(t, h.dev.Apply(bg, cfgWith(peerB)))
	ct, ok := wrapped.(countingTUN)
	if !ok {
		t.Fatalf("wireguard-go got %T", wrapped)
	}
	toB, toC := udp4(selfV4.Addr(), netip.MustParseAddr("100.64.0.2")), udp4(selfV4.Addr(), netip.MustParseAddr("100.64.0.3"))
	count := func(p []byte, n int) {
		for range n {
			buf := make([]byte, 16+len(p))
			copy(buf[16:], p)
			ct.b.Count([][]byte{buf}, []int{len(p)}, 16)
		}
	}
	count(toB, 3)
	count(toC, 3) // C is no peer yet: not counted
	if h.dev.StagedFlushes() != 0 {
		t.Fatalf("flushes %d below the budget", h.dev.StagedFlushes())
	}
	count(toB, 1) // 4 = the budget: B flushed (the fake device has no such peer: skipped)
	if h.dev.StagedFlushes() != 1 || h.last().lookups.Load() != 1 {
		t.Fatalf("flushes %d, lookups %d", h.dev.StagedFlushes(), h.last().lookups.Load())
	}

	h.last().setErrs = []error{errors.New("uapi: no")}
	if err := h.dev.Apply(bg, cfgWith(peerC)); err == nil {
		t.Fatal("Apply with a failing write succeeded")
	}
	count(toB, 2)
	count(toC, 2) // B and C both counted after the failed write: 4
	if h.dev.StagedFlushes() != 2 {
		t.Fatalf("flushes %d after the failed write, want 2", h.dev.StagedFlushes())
	}
	check(t, h.dev.Apply(bg, cfgWith(peerC)))
	count(toB, 4) // B removed for good: never counted
	if h.dev.StagedFlushes() != 2 {
		t.Fatalf("flushes %d after B's removal", h.dev.StagedFlushes())
	}

	count(toC, 1) // C at 3
	moved := cfgWith(peerC)
	moved.Addresses = []netip.Prefix{netip.MustParsePrefix("100.64.0.7/32")}
	check(t, h.dev.Apply(bg, moved)) // netstack re-created: counts start again
	count(toC, 3)
	if h.dev.StagedFlushes() != 2 {
		t.Fatalf("flushes %d after re-creation, want 2 (C's 3 before it dropped)", h.dev.StagedFlushes())
	}
}

// Packets the TUN reader stages while an IpcSet runs are counted: the
// budget gets the new peers before the write (create and delta), and a
// write after a failed one still counts the failed config's peers, which
// the device may hold. With budget 2, two counted packets during the write
// reach the limit and flush; uncounted ones flush nothing.
func TestBudgetCountsDuringWrite(t *testing.T) {
	h := newHarness(t, Options{TUN: "utun", StagedBudget: 2})
	var ct countingTUN
	saved := h.dev.hooks.newDevice
	h.dev.hooks.newDevice = func(tt tun.Device, b conn.Bind, l *device.Logger) wgDevice {
		ct = tt.(countingTUN)
		return saved(tt, b, l)
	}
	var during []byte // the packet sent twice inside the next IpcSet
	h.next = func(f *fakeWG) {
		f.onSet = func() {
			for range 2 {
				buf := slices.Clone(during)
				ct.b.Count([][]byte{buf}, []int{len(buf)}, 0)
			}
		}
	}
	toB := udp4(selfV4.Addr(), netip.MustParseAddr("100.64.0.2"))
	toC := udp4(selfV4.Addr(), netip.MustParseAddr("100.64.0.3"))
	peerD := core.PeerConfig{NodeKey: keys.NodePublicFromRaw32([32]byte{0xd}), AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.4/32")}}
	toD := udp4(selfV4.Addr(), netip.MustParseAddr("100.64.0.4"))
	step := func(what string, pkt []byte, cfg core.DataPlaneConfig, fail, counted bool) {
		t.Helper()
		during = pkt
		before := h.dev.StagedFlushes()
		if fail {
			h.last().setErrs = []error{errors.New("uapi: no")}
		}
		if err := h.dev.Apply(bg, cfg); (err != nil) != fail {
			t.Fatalf("%s: Apply = %v", what, err)
		}
		if got := h.dev.StagedFlushes(); (got > before) != counted {
			t.Fatalf("%s: flushes %d -> %d", what, before, got)
		}
	}
	step("create's write counts B", toB, cfgWith(peerB), false, true)
	step("a delta's write counts the new peer C", toC, cfgWith(peerB, peerC), false, true)
	step("a failing write counts the new peer D", toD, cfgWith(peerD), true, true)
	step("the next write still counts D", toD, cfgWith(peerB), false, true)
	step("D is not counted once a write without it succeeded", toD, cfgWith(peerC), false, false)
}

// The budget's set after repeated failed writes stays one entry per key:
// a key listed again merges its allowed IPs.
func TestUnionPeersBounded(t *testing.T) {
	moved := core.PeerConfig{NodeKey: peerC.NodeKey, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.9/32")}}
	got := unionPeers([]core.PeerConfig{peerB, peerC}, []core.PeerConfig{moved, peerC})
	want := []core.PeerConfig{
		{NodeKey: peerB.NodeKey, AllowedIPs: peerB.AllowedIPs},
		{NodeKey: peerC.NodeKey, AllowedIPs: append(slices.Clone(peerC.AllowedIPs), moved.AllowedIPs...)},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("union %v, want %v", got, want)
	}
	h := newHarness(t, Options{TUN: "utun", StagedBudget: 4})
	check(t, h.dev.Apply(bg, cfgWith(peerB)))
	for range 3 {
		h.last().setErrs = []error{errors.New("uapi: no")}
		if err := h.dev.Apply(bg, cfgWith(peerC)); err == nil {
			t.Fatal("a failing write succeeded")
		}
	}
	if len(h.dev.counted) != 2 {
		t.Fatalf("counted %v after 3 failed writes, want B and C", h.dev.counted)
	}
}

// The budget never flushes through a device d closed: flushDev is nil
// after Close, after a failed create, and while a netstack re-creation
// that failed left no device.
func TestFlushDevNilWithoutDevice(t *testing.T) {
	h := newHarness(t, Options{TUN: Userspace, StagedBudget: 4})
	h.next = func(f *fakeWG) { f.upErr = errors.New("up: no") }
	if err := h.dev.Apply(bg, cfgWith(peerB)); err == nil || h.dev.flushDev.Load() != nil {
		t.Fatalf("failed create: %v, flushDev %v", err, h.dev.flushDev.Load())
	}
	h.next = nil
	check(t, h.dev.Apply(bg, cfgWith(peerB)))
	if h.dev.flushDev.Load() == nil {
		t.Fatal("no flushDev with a device")
	}
	h.tunErr = errors.New("netstack: no")
	moved := cfgWith(peerB)
	moved.Addresses = []netip.Prefix{netip.MustParsePrefix("100.64.0.7/32")}
	if err := h.dev.Apply(bg, moved); err == nil || h.dev.flushDev.Load() != nil {
		t.Fatalf("failed re-creation: %v, flushDev %v", err, h.dev.flushDev.Load())
	}
	h.tunErr = nil
	check(t, h.dev.Apply(bg, moved))
	check(t, h.dev.Close())
	if h.dev.flushDev.Load() != nil {
		t.Fatal("flushDev kept after Close")
	}
	h.dev.FlushStaged(peerKey) // no device: a no-op
}

func TestNegativeStagedBudget(t *testing.T) {
	if _, err := New(Options{TUN: "utun", Keys: staticKey(key.NewNode()), StagedBudget: -1}); err == nil {
		t.Fatal("StagedBudget -1 accepted")
	}
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
