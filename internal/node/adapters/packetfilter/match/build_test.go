package match

import (
	"encoding/binary"
	"net/netip"
)

// Packet builders for the tests: headers only, no checksums (the filter
// reads none).

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

// ip4 is an IPv4 packet; frag is the flags+offset field (0x2000 = more
// fragments, low 13 bits the offset in 8-byte units).
func ip4(src, dst string, proto byte, frag, id uint16, payload []byte) []byte {
	b := make([]byte, 20, 20+len(payload))
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(20+len(payload)))
	binary.BigEndian.PutUint16(b[4:6], id)
	binary.BigEndian.PutUint16(b[6:8], frag)
	b[8], b[9] = 64, proto
	s, d := addr(src).As4(), addr(dst).As4()
	copy(b[12:16], s[:])
	copy(b[16:20], d[:])
	return append(b, payload...)
}

// ip6 is an IPv6 packet whose first next-header is next; payload holds
// any extension headers and the upper-layer header.
func ip6(src, dst string, next byte, payload []byte) []byte {
	b := make([]byte, 40, 40+len(payload))
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:6], uint16(len(payload)))
	b[6], b[7] = next, 64
	s, d := addr(src).As16(), addr(dst).As16()
	copy(b[8:24], s[:])
	copy(b[24:40], d[:])
	return append(b, payload...)
}

// ext6 is an 8-byte IPv6 option-style extension header (hop-by-hop,
// routing, destination options) followed by rest.
func ext6(next byte, rest []byte) []byte { return append([]byte{next, 0, 0, 0, 0, 0, 0, 0}, rest...) }

// frag6 is an IPv6 fragment header (offset in 8-byte units) and rest.
func frag6(next byte, off uint16, more bool, id uint32, rest []byte) []byte {
	b := []byte{next, 0, 0, 0, 0, 0, 0, 0}
	f := off << 3
	if more {
		f |= 1
	}
	binary.BigEndian.PutUint16(b[2:4], f)
	binary.BigEndian.PutUint32(b[4:8], id)
	return append(b, rest...)
}

func tcp(sport, dport uint16, flags byte) []byte {
	b := make([]byte, 20)
	binary.BigEndian.PutUint16(b[0:2], sport)
	binary.BigEndian.PutUint16(b[2:4], dport)
	b[12], b[13] = 5<<4, flags
	return b
}

func udp(sport, dport uint16) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint16(b[0:2], sport)
	binary.BigEndian.PutUint16(b[2:4], dport)
	binary.BigEndian.PutUint16(b[4:6], 8)
	return b
}

func sctp(sport, dport uint16) []byte { return append(udp(sport, dport), 0, 0, 0, 0) }

// icmp is an ICMP header: type, code and the 4-byte rest (the echo
// identifier in its first two bytes), then quoted.
func icmp(typ, code byte, id uint16, quoted []byte) []byte {
	b := []byte{typ, code, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(b[4:6], id)
	return append(b, quoted...)
}

func mustParse(pkt []byte) Packet {
	p, ok := Parse(pkt)
	if !ok {
		panic("test packet does not parse")
	}
	return p
}
