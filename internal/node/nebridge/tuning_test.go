package nebridge

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/adapters/wgdevice"
	"github.com/ryanthedev/lochness/internal/node/core"
)

// iosLike is the iOS tuning's shape with a scripted pool cap.
func iosLike(c int) poolTuning { return poolTuning{PoolCap: c, StagedBudget: 64, Headroom: 512} }

// withTuning makes Bridges built in this test use p.
func withTuning(t *testing.T, p poolTuning) {
	saved := tuning
	tuning = func() poolTuning { return p }
	t.Cleanup(func() { tuning = saved })
}

// fakePeers are n netmap peers 100.64.1.x.
func fakePeers(n int) []wire.Node {
	out := make([]wire.Node, n)
	for i := range n {
		var raw [32]byte
		raw[0], raw[1] = 0xee, byte(i+1)
		a := netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, 1, byte(i + 1)}), 32)
		out[i] = wire.Node{ID: uint64(100 + i), Name: fmt.Sprint("p", i), NodeKey: keys.NodePublicFromRaw32(raw), Addresses: []netip.Prefix{a}, AllowedIPs: []netip.Prefix{a}}
	}
	return out
}

func TestPermanentHolders(t *testing.T) {
	for _, c := range []struct{ b, r, want int }{{1, 1, 4}, {8, 1, 32}, {1, 2, 6}, {0, 1, 1}} {
		if got := permanentHolders(c.b, c.r); got != c.want {
			t.Errorf("permanentHolders(%d, %d) = %d, want %d", c.b, c.r, got, c.want)
		}
	}
	// The plan's bounds: at C = 1024, G = 64, H = 512 the netmap may hold
	// 444 peers with the iOS F = 4, 416 with F = 32.
	if h := iosLike(1024).headroom(444, 4); h != 0 {
		t.Errorf("headroom at N = 444, F = 4: %d", h)
	}
	if h := iosLike(1024).headroom(416, 32); h != 0 {
		t.Errorf("headroom at N = 416, F = 32: %d", h)
	}
	if h := (poolTuning{}).headroom(10_000, 4); h != 0 {
		t.Errorf("uncapped headroom %d", h)
	}
}

// DW-5.3: nebridge refuses a device when C < G + F + H: the start fails
// for good (start_error, no device made).
func TestP4_DW_5_3_RefusesSmallPool(t *testing.T) {
	newFakeServer(t)
	withTuning(t, iosLike(64+4+512-1))
	var made atomic.Int32
	saved := newDevice
	newDevice = func(o wgdevice.Options) (*wgdevice.Device, error) { made.Add(1); return saved(o) }
	t.Cleanup(func() { newDevice = saved })
	b, _, _ := testBridge(t, Options{})
	h := startT(t, b, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)
	st := statusOf(t, b, h)
	e := st.Bridge.StartError
	if e == nil || e.Kind != StartFailed || !strings.Contains(e.Message, "buffer pool cap 579 is below staged budget 64 + permanent holders 4 + headroom 512 (short by 1)") {
		t.Fatalf("start_error %+v", e)
	}
	if made.Load() != 0 || st.BackendState != "Stopped" || st.Bridge.PoolCap != 579 || st.Bridge.PoolHeadroom != -1 {
		t.Fatalf("devices made %d, status %+v", made.Load(), st.Bridge)
	}
}

// DW-5.3: an Apply whose N breaks the inequality flags pool_headroom < 0
// and a warning (logged once), without crashing; a netmap that fits again
// clears both. At exactly C = G + F + H + N the headroom is 0.
func TestP4_DW_5_3_HeadroomBelowZero(t *testing.T) {
	f := newFakeServer(t)
	const c = 64 + 4 + 512 + 2 // room for two peers
	withTuning(t, iosLike(c))
	f.set(func(f *fakeServer) { f.peers = fakePeers(2) })
	b, host, _ := testBridge(t, Options{})
	dir := t.TempDir()
	h := startT(t, b, fakeURL, dir, `,"auth_key":"`+testAuthKey+`"`)
	st := waitStatus(t, b, h, "Running with 2 peers", func(st status) bool { return running(st) && len(st.Peers) == 2 })
	if st.Bridge.PoolHeadroom != 0 || st.Warning != "" || st.Bridge.StagedBudget != 64 || st.Bridge.PoolCap != c {
		t.Fatalf("at the bound: %+v warning %q", st.Bridge, st.Warning)
	}
	f.set(func(f *fakeServer) { f.peers = fakePeers(5) })
	check(t, b.Stop(h))
	h = startT(t, b, fakeURL, dir, "")
	st = waitStatus(t, b, h, "Running with 5 peers", func(st status) bool { return running(st) && len(st.Peers) == 5 && st.Bridge.PoolHeadroom != 0 })
	if st.Bridge.PoolHeadroom != -3 || !strings.Contains(st.Warning, "5 peers exceed the 2 this tunnel's buffer pools (cap 582) are sized for (headroom -3)") {
		t.Fatalf("over the bound: %+v warning %q", st.Bridge, st.Warning)
	}
	if !host.has("5 peers exceed the 2") {
		t.Fatal("the pool warning was not logged")
	}
}

// recPlane is a DataPlane that records Applies and can fail.
type recPlane struct {
	applies int
	err     error
}

func (r *recPlane) Apply(context.Context, core.DataPlaneConfig) error { r.applies++; return r.err }

func peersCfg(ps ...wire.Node) core.DataPlaneConfig {
	var c core.DataPlaneConfig
	for _, p := range ps {
		c.Peers = append(c.Peers, core.PeerConfig{NodeKey: p.NodeKey, AllowedIPs: p.AllowedIPs})
	}
	return c
}

// DW-5.3: the FreeOSMemory decorator fires once for a burst of 10
// changed Applies within 10 s (fake clock), not for an unchanged or
// failed one, and again once 10 s have passed.
func TestP4_DW_5_3_FreeOSMemoryOncePerBurst(t *testing.T) {
	var frees int
	saved := freeOSMemory
	freeOSMemory = func() { frees++ }
	t.Cleanup(func() { freeOSMemory = saved })
	clk := clock.NewFake(time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC))
	inner := &recPlane{}
	var logs []string
	p := &tunedPlane{DataPlane: inner, pool: iosLike(1024), f: 4, clk: clk, logf: func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }}
	ps := fakePeers(12)
	ctx := context.Background()
	for i := range 10 {
		check(t, p.Apply(ctx, peersCfg(ps[:i+1]...)))
		clk.Advance(900 * time.Millisecond)
	}
	if frees != 1 || inner.applies != 10 {
		t.Fatalf("%d frees for a burst of 10 changed applies (%d applied), want 1", frees, inner.applies)
	}
	clk.Advance(2 * time.Second) // 10.1 s after the first
	check(t, p.Apply(ctx, peersCfg(ps[:10]...)))
	if frees != 1 {
		t.Fatalf("an unchanged peer set freed: %d", frees)
	}
	inner.err = errors.New("device: no")
	if err := p.Apply(ctx, peersCfg(ps[:11]...)); err == nil || frees != 1 {
		t.Fatalf("a failed apply: %v, frees %d", err, frees)
	}
	inner.err = nil
	check(t, p.Apply(ctx, peersCfg(ps[:12]...)))
	if frees != 2 {
		t.Fatalf("after 10 s a changed apply freed %d times in all, want 2", frees)
	}
	// A key listed twice is one peer; the order of peers is not a change.
	check(t, p.Apply(ctx, peersCfg(append([]wire.Node{ps[11], ps[11]}, ps[:11]...)...)))
	if n, h := p.headroom(); n != 12 || h != 1024-(64+12+4+512) || len(logs) != 0 {
		t.Fatalf("N %d headroom %d logs %q", n, h, logs)
	}
}

// A failed Apply of a new peer set is not recorded as the device's: the
// successful retry of the same set is the change, and frees once.
func TestFreeOSMemoryAfterFailedApplyRetried(t *testing.T) {
	var frees int
	saved := freeOSMemory
	freeOSMemory = func() { frees++ }
	t.Cleanup(func() { freeOSMemory = saved })
	inner := &recPlane{}
	p := &tunedPlane{DataPlane: inner, pool: iosLike(1024), f: 4, clk: clock.NewFake(time.Unix(1_700_000_000, 0)), logf: func(string, ...any) {}}
	ps := fakePeers(2)
	ctx := context.Background()
	inner.err = errors.New("device: no")
	if err := p.Apply(ctx, peersCfg(ps...)); err == nil || frees != 0 {
		t.Fatalf("a failed apply: %v, frees %d", err, frees)
	}
	inner.err = nil
	check(t, p.Apply(ctx, peersCfg(ps...)))
	if frees != 1 {
		t.Fatalf("the successful retry of the same set freed %d times, want 1", frees)
	}
}

// The pool warning is logged once per crossing, not per Apply.
func TestPoolWarningLoggedOncePerCrossing(t *testing.T) {
	var logs []string
	p := &tunedPlane{DataPlane: &recPlane{}, pool: iosLike(64 + 4 + 512 + 1), f: 4, clk: clock.NewFake(time.Time{}),
		logf: func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }}
	ps := fakePeers(3)
	ctx := context.Background()
	for _, n := range []int{2, 3, 1, 2} { // over, over, fits, over
		check(t, p.Apply(ctx, peersCfg(ps[:n]...)))
	}
	if len(logs) != 2 || !strings.Contains(logs[0], "2 peers exceed the 1") || !strings.Contains(logs[1], "2 peers exceed the 1") {
		t.Fatalf("logs %q", logs)
	}
}

// The pool warning comes after the core's own warning, never in its place.
func TestPoolWarningAfterCoreWarning(t *testing.T) {
	f := newFakeServer(t)
	withTuning(t, iosLike(64+4+512))
	f.set(func(f *fakeServer) { f.peers = fakePeers(1) })
	b, _, _ := testBridge(t, Options{})
	dir := t.TempDir()
	h := startT(t, b, fakeURL, dir, `,"auth_key":"`+testAuthKey+`"`)
	waitStatus(t, b, h, "Running with 1 peer", func(st status) bool { return running(st) && len(st.Peers) == 1 })
	check(t, b.Stop(h))
	f.set(func(f *fakeServer) { f.key = mkey(2) }) // the server's key changes: the core warns and retries
	h = startT(t, b, fakeURL, dir, "")
	waitStatus(t, b, h, "the key change warning", func(st status) bool { return st.OfferedServerKey == mkey(2) })
	b.mu.Lock()
	n := b.tunnels[h].n.Load()
	b.mu.Unlock()
	check(t, n.plane.Apply(context.Background(), peersCfg(fakePeers(1)...)))
	st := statusOf(t, b, h)
	pool := poolWarning(iosLike(64+4+512), 1, 4, -1)
	if !strings.HasPrefix(st.Warning, "the server at "+fakeURL+" now offers key") || !strings.HasSuffix(st.Warning, "; "+pool) {
		t.Fatalf("warning %q", st.Warning)
	}
}
