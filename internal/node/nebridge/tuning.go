package nebridge

import (
	"bytes"
	"context"
	"fmt"
	"runtime/debug"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/node/core"
)

// poolTuning is the bridge's wireguard-go memory tuning (MEMORY.md): set
// by tune_ios.go under GOOS=ios, none elsewhere (tune_other.go).
type poolTuning struct {
	PoolCap      int // C, wireguard-go's PreallocatedBuffersPerPool; 0 = uncapped (pools never block)
	StagedBudget int // G, wgdevice's staged-packet budget; 0 = off
	Headroom     int // H, the buffers in motion the pools keep in reserve
}

// tuning applies the tuning once per process, before the first
// wireguard-go device (Bridge's New calls it); tests replace it.
var tuning = sync.OnceValue(tune)

// permanentHolders is F: the buffers wireguard-go holds for good, b per
// receive function (r = one per reader per address family plus DERP's)
// and max(b, 1) for the TUN reader (device.BatchSize is max(bind, TUN),
// and the utun's batch is 1).
func permanentHolders(batch, readersPerFamily int) int {
	return (2*readersPerFamily+1)*batch + max(batch, 1)
}

// headroom is C - (G + N + F + H) for n netmap peers (each can hold one
// staged keepalive outside the budget); 0 when the pools are uncapped.
func (p poolTuning) headroom(n, f int) int {
	if p.PoolCap == 0 {
		return 0
	}
	return p.PoolCap - (p.StagedBudget + n + f + p.Headroom)
}

// check refuses a device whose pools cannot hold the budget, the
// permanent holders and the reserve with no peer at all.
func (p poolTuning) check(f int) error {
	if h := p.headroom(0, f); h < 0 {
		return fmt.Errorf("buffer pool cap %d is below staged budget %d + permanent holders %d + headroom %d (short by %d)",
			p.PoolCap, p.StagedBudget, f, p.Headroom, -h)
	}
	return nil
}

// iosMaxFlows is the packet filter's flow table size on the phone
// (packetfilter.Options.MaxFlows; the desktop uses 4096). The table is
// allocated once at start: 65,633 bytes at 1024 flows (MEMORY.md).
const iosMaxFlows = 1024

// freeEvery is how often at most tunedPlane returns memory to the OS.
const freeEvery = 10 * time.Second

// freeOSMemory is debug.FreeOSMemory; tests count calls.
var freeOSMemory = debug.FreeOSMemory

// tunedPlane is the DataPlane the Reconciler drives: the device, plus the
// pool inequality for each netmap and a FreeOSMemory after an Apply that
// changed the peer set, at most once per freeEvery, as Tailscale does
// before a netmap rebuild (controlclient/map.go).
type tunedPlane struct {
	core.DataPlane
	pool poolTuning
	f    int
	clk  clock.Clock
	logf lf.Func
	// routes gets the AllowedIPs of every successful Apply (nil = none).
	routes *peerRoutes

	peers atomic.Int64 // N, the peers of the last Apply

	mu       sync.Mutex
	last     []keys.NodePublic // the last successful Apply's peer set, sorted
	lastFree time.Time         // zero before the first
	short    bool              // the last Apply broke the inequality (logged once per crossing)
}

func (p *tunedPlane) Apply(ctx context.Context, cfg core.DataPlaneConfig) error {
	err := p.DataPlane.Apply(ctx, cfg)
	if err == nil && p.routes != nil {
		p.routes.set(cfg.Peers)
	}
	set := make([]keys.NodePublic, len(cfg.Peers))
	for i, pc := range cfg.Peers {
		set[i] = pc.NodeKey
	}
	slices.SortFunc(set, func(a, b keys.NodePublic) int { ra, rb := a.Raw32(), b.Raw32(); return bytes.Compare(ra[:], rb[:]) })
	set = slices.Compact(set)
	p.peers.Store(int64(len(set)))
	h := p.pool.headroom(len(set), p.f)

	p.mu.Lock()
	changed := !slices.Equal(set, p.last)
	if err == nil { // a failed Apply's set is not the device's: its successful retry is still a change
		p.last = set
	}
	free := err == nil && changed && (p.lastFree.IsZero() || p.clk.Now().Sub(p.lastFree) >= freeEvery)
	if free {
		p.lastFree = p.clk.Now()
	}
	newlyShort := h < 0 && !p.short
	p.short = h < 0
	p.mu.Unlock()

	if newlyShort {
		p.logf("%s", poolWarning(p.pool, len(set), p.f, h))
	}
	if free {
		freeOSMemory()
	}
	return err
}

// headroom is the last Apply's netmap peers n and the pool headroom h at
// them, from one read of n.
func (p *tunedPlane) headroom() (n, h int) {
	n = int(p.peers.Load())
	return n, p.pool.headroom(n, p.f)
}

// poolWarning is Status's warning (and the log line) for a netmap that
// breaks the pool inequality.
func poolWarning(pool poolTuning, n, f, h int) string {
	return fmt.Sprintf("%d peers exceed the %d this tunnel's buffer pools (cap %d) are sized for (headroom %d): "+
		"traffic may stall while many peers are offline", n, n+h, pool.PoolCap, h)
}
