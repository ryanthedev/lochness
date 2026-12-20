//go:build darwin && !ios

package linkmon

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// fetchRIB reads the routing table; tests replace it.
var fetchRIB = route.FetchRIB

// openRouteSocket opens a PF_ROUTE socket (no privilege needed); its
// reads are the routing messages, address changes included.
func openRouteSocket() (io.ReadCloser, error) {
	fd, err := socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return nil, fmt.Errorf("route socket: %w", err)
	}
	unix.CloseOnExec(fd)
	unix.SetNonblock(fd, true)                   // drop: fails only on a bad fd
	return os.NewFile(uintptr(fd), "route"), nil // non-blocking: Close ends a Read
}

// defaultInterface is the interface of the unscoped IPv4 default route,
// else of the IPv6 one ("" = none), from the PF_ROUTE RIB, and the count
// of route messages skipped as unparsable.
func defaultInterface() (string, int, error) {
	b, err := fetchRIB(unix.AF_UNSPEC, route.RIBTypeRoute, 0)
	if err != nil {
		return "", 0, fmt.Errorf("route table: %w", err)
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, b)
	if err != nil {
		return "", 0, fmt.Errorf("route table: %w", err)
	}
	idx, skipped := defaultIndex(msgs)
	name, err := interfaceName(idx)
	return name, skipped, err
}

// defaultIndex picks the default route's interface index (0 = none):
// an up, unscoped route to 0.0.0.0/0, else to ::/0 (an IPv6-only uplink),
// never one without an interface (index 0). skipped counts the
// route messages with too few addresses to hold a netmask (x/net/route
// fails a whole dump it cannot parse, so these are the only unparsable
// messages that reach here).
func defaultIndex(msgs []route.Message) (idx, skipped int) {
	v4, v6 := 0, 0
	for _, m := range msgs {
		if rm, ok := m.(*route.RouteMessage); ok {
			if rm.Flags&unix.RTF_HOST != 0 {
				continue
			}
			if len(rm.Addrs) <= unix.RTAX_NETMASK {
				skipped++
				continue
			}
		}
		rm := slashZero(m)
		if rm == nil {
			continue
		}
		if rm.Index == 0 { // no interface: never the default's (and never hides the IPv6 one)
			continue
		}
		switch dst := rm.Addrs[unix.RTAX_DST].(type) {
		case *route.Inet4Addr:
			if dst.IP == [4]byte{} && v4 == 0 {
				v4 = rm.Index
			}
		case *route.Inet6Addr:
			if dst.IP == [16]byte{} && v6 == 0 {
				v6 = rm.Index
			}
		}
	}
	if v4 != 0 {
		return v4, skipped
	}
	return v6, skipped // an IPv6-only uplink
}

// slashZero returns m when it is an up, unscoped route with a /0
// netmask, else nil. A route message must hold a netmask slot (see
// defaultIndex).
func slashZero(m route.Message) *route.RouteMessage {
	rm, ok := m.(*route.RouteMessage)
	if !ok || rm.Flags&unix.RTF_UP == 0 || rm.Flags&unix.RTF_IFSCOPE != 0 || !zeroAddr(rm.Addrs[unix.RTAX_NETMASK]) {
		return nil
	}
	return rm
}

// zeroAddr reports whether a netmask is absent or all zeros (a /0).
func zeroAddr(a route.Addr) bool {
	switch a := a.(type) {
	case nil:
		return true
	case *route.Inet4Addr:
		return a.IP == [4]byte{}
	case *route.Inet6Addr:
		return a.IP == [16]byte{}
	}
	return false
}
