//go:build linux

package linkmon

import (
	"encoding/binary"
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

// The real rtnetlink socket opens without privilege and closes; socket
// and bind errors are reported (and the socket closed).
func TestOpenRouteSocket(t *testing.T) {
	r, err := openRouteSocket()
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	os, ob := socket, bind
	defer func() { socket, bind = os, ob }()
	socket = func(int, int, int) (int, error) { return -1, unix.EMFILE }
	if _, err := openRouteSocket(); !errors.Is(err, unix.EMFILE) {
		t.Fatalf("socket error: %v", err)
	}
	socket = os
	bind = func(int, unix.Sockaddr) error { return unix.EPERM }
	if _, err := openRouteSocket(); !errors.Is(err, unix.EPERM) {
		t.Fatalf("bind error: %v", err)
	}
}

// The real route dump reads (the lab container has no default route, a
// host usually has one); dump and parse errors are reported.
func TestDefaultInterfaceLinux(t *testing.T) {
	if _, skipped, err := defaultInterface(); err != nil || skipped != 0 {
		t.Fatal(skipped, err)
	}
	old := netlinkRIB
	defer func() { netlinkRIB = old }()
	netlinkRIB = func(int, int) ([]byte, error) { return nil, errors.New("boom") }
	if _, _, err := defaultInterface(); err == nil {
		t.Fatal("dump error")
	}
	netlinkRIB = func(int, int) ([]byte, error) { return append([]byte{0xff, 0, 0, 0}, make([]byte, 12)...), nil } // claims 255 bytes
	if _, _, err := defaultInterface(); err == nil {
		t.Fatal("parse error")
	}
	netlinkRIB = func(int, int) ([]byte, error) { return nil, nil }
	if n, skipped, err := defaultInterface(); n != "" || skipped != 0 || err != nil {
		t.Fatalf("empty dump: %q %d %v", n, skipped, err)
	}
	broken := rtm(unix.RTM_NEWROUTE, byte(unix.AF_INET), 0, byte(unix.RT_TABLE_MAIN), byte(unix.RTN_UNICAST), []byte{2, 0, 0, 0})
	netlinkRIB = func(int, int) ([]byte, error) { return broken, nil }
	if n, skipped, err := defaultInterface(); n != "" || skipped != 1 || err != nil {
		t.Fatalf("unparsable route: %q %d %v", n, skipped, err)
	}
}

// rtm is one netlink message: a header, a struct rtmsg and attributes.
func rtm(typ uint16, fam, dstLen, table, rtype byte, attrs ...[]byte) []byte {
	body := []byte{fam, dstLen, 0, 0, table, 0, 0, rtype, 0, 0, 0, 0}
	for _, a := range attrs {
		body = append(body, a...)
	}
	h := make([]byte, unix.NLMSG_HDRLEN)
	binary.NativeEndian.PutUint32(h, uint32(len(h)+len(body)))
	binary.NativeEndian.PutUint16(h[4:], typ)
	return append(h, body...)
}

// attr is a 4-byte-value route attribute, or a short one when short.
func attr(typ uint16, v uint32, short bool) []byte {
	if short {
		b := make([]byte, 8) // 2-byte value, padded
		binary.NativeEndian.PutUint16(b, 6)
		binary.NativeEndian.PutUint16(b[2:], typ)
		return b
	}
	b := make([]byte, 8)
	binary.NativeEndian.PutUint16(b, 8)
	binary.NativeEndian.PutUint16(b[2:], typ)
	binary.NativeEndian.PutUint32(b[4:], v)
	return b
}

// defaultIndex: the main table's unicast default route with the lowest
// metric, IPv4 before IPv6; other messages, routes and malformed
// attributes are skipped, and a default route whose attributes do not
// parse is counted.
func TestDefaultIndexLinux(t *testing.T) {
	main, uni := byte(unix.RT_TABLE_MAIN), byte(unix.RTN_UNICAST)
	v4, v6 := byte(unix.AF_INET), byte(unix.AF_INET6)
	oif := func(i uint32) []byte { return attr(unix.RTA_OIF, i, false) }
	prio := func(p uint32) []byte { return attr(unix.RTA_PRIORITY, p, false) }
	broken := []byte{2, 0, 0, 0} // attribute length 2: malformed
	var dump []byte
	for _, m := range [][]byte{
		rtm(unix.RTM_NEWLINK, v4, 0, main, uni, oif(9)),
		rtm(unix.RTM_NEWROUTE, v4, 24, main, uni, oif(9)),
		rtm(unix.RTM_NEWROUTE, v4, 0, 255, uni, oif(9)),
		rtm(unix.RTM_NEWROUTE, v4, 0, main, byte(unix.RTN_LOCAL), oif(9)),
		rtm(unix.RTM_NEWROUTE, v4, 0, main, uni, broken),
		rtm(unix.RTM_NEWROUTE, v4, 0, main, uni, prio(1)), // no interface
		rtm(unix.RTM_NEWROUTE, v6, 0, main, uni, oif(5), prio(100)),
		rtm(unix.RTM_NEWROUTE, v6, 0, main, uni, oif(6), prio(50)),
		rtm(unix.RTM_NEWROUTE, v4, 0, main, uni, oif(3), prio(200), attr(unix.RTA_TABLE, 0, true)),
		rtm(unix.RTM_NEWROUTE, v4, 0, main, uni, oif(2), prio(100)),
		rtm(unix.RTM_NEWROUTE, v4, 0, main, uni, oif(4), prio(300)),
		rtm(unix.RTM_NEWROUTE, v6, 0, main, uni, oif(7), prio(1)),
	} {
		dump = append(dump, m...)
	}
	if got, skipped, err := defaultIndex(dump); got != 2 || skipped != 1 || err != nil {
		t.Fatalf("defaultIndex = %d, %d, %v; want 2, 1", got, skipped, err)
	}
	short := rtm(unix.RTM_NEWROUTE, v4, 0, main, uni)[:unix.NLMSG_HDRLEN+4]
	binary.NativeEndian.PutUint32(short, uint32(len(short)))
	if got, skipped, err := defaultIndex(short); got != 0 || skipped != 0 || err != nil {
		t.Fatalf("short rtmsg: %d %v", got, err)
	}
}
