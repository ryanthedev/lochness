package netstackdev

import (
	"net/netip"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// Stack makes the netstack TUNs of one wgdevice.Device and holds the
// newest one's Net. The zero Stack is ready. Safe for concurrent use.
type Stack struct {
	mu  sync.Mutex
	net *netstack.Net // nil before the first TUN
}

// NewTUN creates a netstack TUN with addrs (no DNS servers) and makes its
// Net the current one. Its signature fits wgdevice.Options.NewStackTUN.
func (s *Stack) NewTUN(addrs []netip.Addr, mtu int) (tun.Device, error) {
	dev, tnet, err := netstack.CreateNetTUN(addrs, nil, mtu)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.net = tnet
	s.mu.Unlock()
	return dev, nil
}

// Net is the newest stack's network API, nil before the first TUN. An
// address change in wgdevice replaces the stack, so fetch it again after
// such an Apply. Once wgdevice closed that stack (Close, a re-creation in
// progress, a failed creation) Net still returns it and its calls fail
// ("network is unreachable"), so a caller racing a re-creation gets an
// error, never a nil.
func (s *Stack) Net() *netstack.Net {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.net
}
