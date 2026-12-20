package dns

import (
	"encoding/binary"
	"net/netip"
)

// IP protocol numbers.
const (
	protoTCP = 6
	protoUDP = 17
	dnsPort  = 53
)

// udp4 is a parsed IPv4 packet; payload is the UDP payload when proto is
// UDP and the packet is not a fragment.
type udp4 struct {
	src, dst     netip.Addr
	proto        byte
	frag         bool
	sport, dport uint16
	payload      []byte
}

// parseUDP4 parses an IPv4 packet (header checks only; the UDP checksum
// of packets from the host is not checked). false: not a well-formed
// IPv4 packet, or a UDP header that does not fit.
func parseUDP4(pkt []byte) (p udp4, ok bool) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return p, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(pkt[2:4]))
	if ihl < 20 || total < ihl || total > len(pkt) {
		return p, false
	}
	p.src, p.dst = netip.AddrFrom4([4]byte(pkt[12:16])), netip.AddrFrom4([4]byte(pkt[16:20]))
	p.proto = pkt[9]
	p.frag = pkt[6]&0x20 != 0 || binary.BigEndian.Uint16(pkt[6:8])&0x1fff != 0
	if p.proto != protoUDP || p.frag {
		return p, true
	}
	u := pkt[ihl:total]
	if len(u) < 8 {
		return p, false
	}
	ulen := int(binary.BigEndian.Uint16(u[4:6]))
	if ulen < 8 || ulen > len(u) {
		return p, false
	}
	p.sport, p.dport, p.payload = binary.BigEndian.Uint16(u[0:2]), binary.BigEndian.Uint16(u[2:4]), u[8:ulen]
	return p, true
}

// buildUDP4 is an IPv4 UDP packet from src:sport to dst:dport carrying
// payload, with both checksums (TTL 64, don't fragment).
func buildUDP4(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	ulen := 8 + len(payload)
	pkt := make([]byte, 20+ulen)
	pkt[0], pkt[6], pkt[8], pkt[9] = 0x45, 0x40, 64, protoUDP
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	s, d := src.As4(), dst.As4()
	copy(pkt[12:16], s[:])
	copy(pkt[16:20], d[:])
	binary.BigEndian.PutUint16(pkt[10:12], ^fold(sum(0, pkt[:20])))
	u := pkt[20:]
	binary.BigEndian.PutUint16(u[0:2], sport)
	binary.BigEndian.PutUint16(u[2:4], dport)
	binary.BigEndian.PutUint16(u[4:6], uint16(ulen))
	copy(u[8:], payload)
	// Pseudo header: addresses, protocol, UDP length.
	acc := sum(sum(0, pkt[12:20]), u) + protoUDP + uint32(ulen)
	c := ^fold(acc)
	if c == 0 {
		c = 0xffff // 0 means "no checksum" in UDP over IPv4
	}
	binary.BigEndian.PutUint16(u[6:8], c)
	return pkt
}

// sum adds b to acc as big-endian 16-bit words (a trailing odd byte is
// the high byte of a word).
func sum(acc uint32, b []byte) uint32 {
	for len(b) >= 2 {
		acc += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		acc += uint32(b[0]) << 8
	}
	return acc
}

// fold is the ones' complement sum of acc's 16-bit halves.
func fold(acc uint32) uint16 {
	for acc>>16 != 0 {
		acc = acc&0xffff + acc>>16
	}
	return uint16(acc)
}

// rewriteAddr replaces the IPv4 address at offset at (12: source, 16:
// destination) of pkt, a packet parseUDP4 accepted as UDP, with to and
// updates the header and UDP checksums incrementally (RFC 1624), so the
// packet stays as valid as it was.
func rewriteAddr(pkt []byte, at int, to netip.Addr) {
	old := [4]byte(pkt[at : at+4])
	n := to.As4()
	adjust := func(off int, zeroMeansNone bool) {
		c := binary.BigEndian.Uint16(pkt[off:])
		if zeroMeansNone && c == 0 {
			return // no UDP checksum: none to update
		}
		acc := uint32(^c) + uint32(^binary.BigEndian.Uint16(old[0:2])) + uint32(^binary.BigEndian.Uint16(old[2:4])) +
			uint32(binary.BigEndian.Uint16(n[0:2])) + uint32(binary.BigEndian.Uint16(n[2:4]))
		c = ^fold(acc)
		if zeroMeansNone && c == 0 {
			c = 0xffff
		}
		binary.BigEndian.PutUint16(pkt[off:], c)
	}
	adjust(10, false)
	adjust(int(pkt[0]&0x0f)*4+6, true)
	copy(pkt[at:at+4], n[:])
}
