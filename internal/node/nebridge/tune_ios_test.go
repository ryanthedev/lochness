//go:build ios

package nebridge

import (
	"runtime/debug"
	"testing"

	"golang.zx2c4.com/wireguard/device"
)

// DW-5.3 (simulator): New applies the iOS tuning before any device, so
// wireguard-go's queue vars and PreallocatedBuffersPerPool hold the tuned
// values when the first NewDevice reads them, and the Bridge reports C, G
// and H; tune is idempotent.
func TestP4_DW_5_3_IOSTuning(t *testing.T) {
	b := newBridge()
	if b.pool != (poolTuning{PoolCap: 1024, StagedBudget: 64, Headroom: 512}) {
		t.Fatalf("pool %+v", b.pool)
	}
	check := func() {
		t.Helper()
		if device.QueueStagedSize != 64 || device.QueueOutboundSize != 64 || device.QueueInboundSize != 64 || device.QueueHandshakeSize != 64 ||
			device.PreallocatedBuffersPerPool != 1024 {
			t.Fatalf("queues %d/%d/%d/%d, pool %d", device.QueueStagedSize, device.QueueOutboundSize, device.QueueInboundSize,
				device.QueueHandshakeSize, device.PreallocatedBuffersPerPool)
		}
		if lim := debug.SetMemoryLimit(-1); lim != 24<<20 {
			t.Fatalf("memory limit %d", lim)
		}
	}
	check()
	if tune() != b.pool {
		t.Fatal("tune changed its result")
	}
	check()
}
