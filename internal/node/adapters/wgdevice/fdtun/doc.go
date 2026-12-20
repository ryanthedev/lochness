// Package fdtun is a tun.Device that exists before its file descriptor
// does. On iOS the utun fd appears only after the Network Extension has
// applied its settings, while wgdevice creates its TUN on the first
// config with addresses; a Device bridges the gap. Until Attach, Read
// blocks, Write drops (counted), MTU is the one given to New and Name
// fails; after Attach every call goes to a tun.Device made from a dup of
// the fd (tun.CreateTUNFromFile, as wireguard-apple does). A later Attach
// with another fd swaps the inner device without surfacing the old one's
// errors or events, so wireguard-go (which closes itself on any TUN read
// error) stays up across the swap.
//
// Layer: node adapter (a subpackage of wgdevice). Imports: stdlib,
// golang.zx2c4.com/wireguard/tun, golang.org/x/sys/unix. It imports no
// other adapter and has no build tag.
package fdtun
