//go:build ios

package nebridge

import (
	"runtime/debug"

	"golang.zx2c4.com/wireguard/device"
)

// The iOS tuning (MEMORY.md has the measurements behind it). Queue depths
// and the staged budget are Tailscale's (wgengine/wgcfg/mem_ios.go); the
// pool cap is upstream wireguard-go's iOS value, a cap on outstanding
// buffers per pool (each a lazily filled sync.Pool), not an allocation;
// the memory limit is a GC-pressure target for the Go runtime's mapped
// memory, not a cap.
const (
	iosQueueSize    = 64
	iosStagedBudget = 64
	iosPoolCap      = 1024
	iosHeadroom     = 512
	iosMemoryLimit  = 24 << 20
)

// tune sets wireguard-go's iOS package vars and the Go memory limit. It
// runs before the first device.NewDevice (Bridge's New), since devices
// read the vars when they are made.
func tune() poolTuning {
	device.QueueStagedSize = iosQueueSize
	device.QueueOutboundSize = iosQueueSize
	device.QueueInboundSize = iosQueueSize
	device.QueueHandshakeSize = iosQueueSize
	device.PreallocatedBuffersPerPool = iosPoolCap
	debug.SetMemoryLimit(iosMemoryLimit)
	return poolTuning{PoolCap: iosPoolCap, StagedBudget: iosStagedBudget, Headroom: iosHeadroom}
}
