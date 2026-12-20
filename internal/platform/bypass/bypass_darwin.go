package bypass

import (
	"fmt"
	"net/netip"
	"strings"

	"golang.org/x/sys/unix"
)

var setsockopt = unix.SetsockoptInt

// apply binds the socket to the default interface: IPV6_BOUND_IF for an
// IPv6 socket (network ending in 6), else IP_BOUND_IF. A loopback address
// is never bound (lo0 is not the default interface, and loopback never
// enters the tunnel). With no default interface known nothing is bound,
// unless a default route is in the tunnel: then the socket is refused.
func (h *Hook) apply(fd int, network, address string) error {
	idx, exit := h.binding()
	switch {
	case isLoopback(address):
		return nil
	case idx == 0 && exit:
		// Review major 3: unbound, the socket would follow the exit node's
		// default routes into the tunnel; it fails (its caller retries)
		// until the link monitor names a default interface again.
		return ErrNoDefaultInterface
	case idx == 0:
		return nil
	}
	level, opt, name := unix.IPPROTO_IP, unix.IP_BOUND_IF, "IP_BOUND_IF"
	if strings.HasSuffix(network, "6") {
		level, opt, name = unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, "IPV6_BOUND_IF"
	}
	if err := h.o.Setsockopt(fd, level, opt, idx); err != nil {
		return fmt.Errorf("bypass: %s to interface %d: %w", name, idx, err)
	}
	return nil
}

// isLoopback reports whether address (the ip:port Go hands Control) is
// a loopback address; a listen address such as ":0" is not.
func isLoopback(address string) bool {
	ap, err := netip.ParseAddrPort(address)
	return err == nil && ap.Addr().IsLoopback()
}
