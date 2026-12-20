//go:build linux

package linkmon

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"slices"
	"syscall"

	"golang.org/x/sys/unix"
)

// The rtnetlink reads (the dump and its parsers are the stdlib's,
// syscall; x/sys/unix has none); tests replace them.
var (
	netlinkRIB = syscall.NetlinkRIB
	bind       = unix.Bind
)

// openRouteSocket subscribes to rtnetlink's link, address and route
// groups (no privilege needed); its reads are the change messages.
func openRouteSocket() (io.ReadCloser, error) {
	fd, err := socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err == nil {
		groups := uint32(unix.RTMGRP_LINK | unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV6_IFADDR | unix.RTMGRP_IPV4_ROUTE | unix.RTMGRP_IPV6_ROUTE)
		if err = bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups}); err != nil {
			unix.Close(fd) // drop: the bind error is the one returned; the socket is gone either way
		}
	}
	if err != nil {
		return nil, fmt.Errorf("rtnetlink socket: %w", err)
	}
	return os.NewFile(uintptr(fd), "rtnetlink"), nil // non-blocking: Close ends a Read
}

// defaultInterface is the interface of the main table's default route
// with the lowest metric, IPv4 before IPv6 ("" = none), from an
// rtnetlink route dump, and the count of route messages skipped as
// unparsable.
func defaultInterface() (string, int, error) {
	b, err := netlinkRIB(unix.RTM_GETROUTE, unix.AF_UNSPEC)
	if err != nil {
		return "", 0, fmt.Errorf("rtnetlink route dump: %w", err)
	}
	idx, skipped, err := defaultIndex(b)
	if err != nil {
		return "", 0, err
	}
	name, err := interfaceName(idx)
	return name, skipped, err
}

// defaultIndex picks the default route's output interface from a route
// dump (0 = none): the main table's IPv4 default with the lowest metric,
// else the IPv6 one. skipped counts the default routes whose attributes
// do not parse.
func defaultIndex(b []byte) (idx, skipped int, err error) {
	msgs, err := syscall.ParseNetlinkMessage(b)
	if err != nil {
		return 0, 0, fmt.Errorf("rtnetlink route dump: %w", err)
	}
	best, bestKey := 0, [2]uint32{}
	for i := range msgs {
		m := &msgs[i]
		if !isMainDefault(m) {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(m)
		if err != nil {
			skipped++
			continue
		}
		oif, prio := routeOIF(attrs)
		key := [2]uint32{1, prio} // family (IPv4 first), then metric
		if m.Data[0] == unix.AF_INET {
			key[0] = 0
		}
		if oif != 0 && (best == 0 || slices.Compare(key[:], bestKey[:]) < 0) {
			best, bestKey = oif, key
		}
	}
	return best, skipped, nil
}

// isMainDefault reports whether m is a unicast default route of the main
// table. struct rtmsg: family, dst_len, src_len, tos, table, protocol,
// scope, type.
func isMainDefault(m *syscall.NetlinkMessage) bool {
	return m.Header.Type == unix.RTM_NEWROUTE && len(m.Data) >= unix.SizeofRtMsg &&
		m.Data[1] == 0 && m.Data[4] == unix.RT_TABLE_MAIN && m.Data[7] == unix.RTN_UNICAST
}

// routeOIF is a route's output interface and metric (0 when absent).
func routeOIF(attrs []syscall.NetlinkRouteAttr) (oif int, prio uint32) {
	for _, a := range attrs {
		if len(a.Value) < 4 {
			continue
		}
		switch v := binary.NativeEndian.Uint32(a.Value); a.Attr.Type {
		case unix.RTA_OIF:
			oif = int(v)
		case unix.RTA_PRIORITY:
			prio = v
		}
	}
	return oif, prio
}
