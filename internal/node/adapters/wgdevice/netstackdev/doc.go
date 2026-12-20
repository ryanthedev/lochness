// Package netstackdev makes the userspace network stack (wireguard-go's
// tun/netstack on gvisor) for wgdevice's Userspace mode: Stack.NewTUN is
// wgdevice.Options.NewStackTUN, and Stack.Net is the current stack's
// net API (dial, listen, ping). It lives apart from wgdevice so that
// importing wgdevice links no gvisor (the iOS extension must not).
//
// Layer: node adapter (part of wgdevice). Imports: stdlib,
// golang.zx2c4.com/wireguard/..., gvisor.dev/gvisor/... (through
// tun/netstack). Never wgdevice itself: wgdevice's tests import this.
package netstackdev
