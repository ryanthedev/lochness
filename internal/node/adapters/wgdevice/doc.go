// Package wgdevice is the driven adapter implementing the node core
// DataPlane port on a wireguard-go device, over an OS TUN or the userspace
// netstack (rootless). It renders the core's config into UAPI, writing only
// what changed so unchanged peers keep their sessions, and creates the TUN
// lazily on the first config with addresses. With Options.EndpointByKey
// (cmd/lochnessd, with connmgr as the Bind) peers are named by node key
// and wireguard-go's roaming is off, so the Bind picks every path. The
// node core's EndpointSource is connmgr, in both composition roots
// (cmd/lochnessd and the e2e harness); wgdevice reports no endpoints.
//
// Layer: node adapter. Imports: node/core/**, kernel/**, platform/**,
// stdlib, golang.zx2c4.com/wireguard/... (not tun/netstack: the netstack is
// netstackdev's, so this package links no gvisor),
// tailscale.com/types/key, golang.org/x/sys/....
package wgdevice
