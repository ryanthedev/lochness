// Package match is the packet filter's pure part: it parses IP packet
// headers, compiles the netmap's filter rules, keeps the bounded flow and
// fragment tables, and decides each inbound packet (Policy). It does no
// I/O and allocates nothing per packet; the packetfilter adapter wraps the
// TUN, locks the tables and counts the verdicts.
//
// Decisions (plan 3 Phase 4, Decision 20 and Decided During Build rows
// 57+):
//   - TCP is stateless. An inbound segment to one of the node's own
//     addresses passes without a rule unless it is a SYN without ACK (the
//     host stack drops or resets segments of connections it does not
//     have); a SYN without ACK, and every segment to any other address
//     (forwarded: an approved route, an exit node's internet side), must
//     match a rule. While an in-tunnel service owns a port (Policy.Port,
//     plan 8's SSH), a SYN without ACK to an own address on it passes
//     only from Policy.From, whatever the rules say, and never in a form
//     the service does not take (a fragment, IPv6 extension headers),
//     which would reach the OS's listener on that port instead.
//   - UDP flows and ICMP echo identifiers the node sends are tracked
//     (Flows); a reply to a tracked flow passes and refreshes it.
//   - An unfragmented ICMP error passes when it quotes a packet the node sent on a
//     tracked flow, or a TCP segment from the address the error is sent
//     to when that is the node's own (stateless TCP: the same segment's
//     peer could send any non-SYN segment anyway); other errors need a
//     rule.
//   - Fragments: a first fragment is decided like a whole packet, except
//     that the stateless TCP pass never applies to it and its transport
//     header must be complete; an accepted first fragment is recorded
//     (Frags) and later fragments pass only when theirs was. A later
//     fragment that arrives before its first is dropped.
//   - Protocols other than TCP, UDP, SCTP and ICMP match a rule on the
//     destination address and protocol number alone, and only a rule
//     whose destination allows every port; a packet that does not parse
//     (bad version, length or header) is dropped.
package match

import (
	"encoding/binary"
	"net/netip"
)

// IP protocol numbers the filter reads.
const (
	ProtoICMP   = 1
	ProtoTCP    = 6
	ProtoUDP    = 17
	ProtoICMPv6 = 58
	ProtoSCTP   = 132
)

// TCP flags.
const (
	TCPSyn = 0x02
	TCPAck = 0x10
)

// Frag says where a packet sits in a fragmented datagram.
type Frag uint8

const (
	NotFragment   Frag = iota
	FirstFragment      // offset 0, more fragments follow: carries the transport header
	LaterFragment      // offset > 0: no transport header
)

// maxExtHeaders bounds the IPv6 extension headers Parse walks (8 pass);
// a packet with more is malformed.
const maxExtHeaders = 8

// Inner is the header of the packet an ICMP error quotes.
type Inner struct {
	Valid            bool
	Src, Dst         netip.Addr
	Proto            uint8
	SrcPort, DstPort uint16 // TCP, UDP, SCTP
	EchoID           uint16 // ICMP echo request
}

// Packet is a parsed IP packet header. Ports are set for TCP, UDP and
// SCTP (HasPorts); ICMPType, ICMPCode and EchoID for ICMP and ICMPv6;
// Inner for ICMP errors. A LaterFragment has no transport fields. Ext:
// IPv6 extension headers (a fragment header included) came before the
// upper layer.
type Packet struct {
	Src, Dst         netip.Addr
	Proto            uint8
	Frag             Frag
	FragID           uint32
	Ext              bool
	HasPorts         bool
	SrcPort, DstPort uint16
	TCPFlags         uint8
	ICMPType         uint8
	ICMPCode         uint8
	EchoID           uint16
	Inner            Inner
}

// Parse reads the IP header of pkt (IPv4 or IPv6, header first) and its
// transport header. ok is false when pkt is not a well-formed packet: a
// version other than 4 or 6, a length field longer than pkt, too many
// IPv6 extension headers, a second IPv6 fragment header, an extension
// header after a first fragment's fragment header, or a transport header
// too short for the fields the filter reads (also in a first fragment).
func Parse(pkt []byte) (p Packet, ok bool) {
	if len(pkt) < 1 {
		return p, false
	}
	var l4 []byte
	switch pkt[0] >> 4 {
	case 4:
		l4, ok = parse4(&p, pkt)
	case 6:
		l4, ok = parse6(&p, pkt)
	}
	if !ok || p.Frag == LaterFragment {
		return p, ok
	}
	return p, parseL4(&p, l4)
}

// parse4 fills p from an IPv4 header and returns the payload.
func parse4(p *Packet, pkt []byte) ([]byte, bool) {
	if len(pkt) < 20 {
		return nil, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(pkt[2:4]))
	if ihl < 20 || total < ihl || total > len(pkt) {
		return nil, false
	}
	p.Src = netip.AddrFrom4([4]byte(pkt[12:16]))
	p.Dst = netip.AddrFrom4([4]byte(pkt[16:20]))
	p.Proto = pkt[9]
	fo := binary.BigEndian.Uint16(pkt[6:8])
	switch {
	case fo&0x1fff != 0:
		p.Frag = LaterFragment
	case fo&0x2000 != 0:
		p.Frag = FirstFragment
	}
	p.FragID = uint32(binary.BigEndian.Uint16(pkt[4:6]))
	return pkt[ihl:total], true
}

// parse6 fills p from an IPv6 header and its extension headers and
// returns the upper-layer payload.
func parse6(p *Packet, pkt []byte) ([]byte, bool) {
	if len(pkt) < 40 {
		return nil, false
	}
	total := 40 + int(binary.BigEndian.Uint16(pkt[4:6]))
	if total > len(pkt) {
		return nil, false
	}
	p.Src = netip.AddrFrom16([16]byte(pkt[8:24]))
	p.Dst = netip.AddrFrom16([16]byte(pkt[24:40]))
	next, rest := pkt[6], pkt[40:total]
	frag := false                 // a fragment header was read
	for range maxExtHeaders + 1 { // up to maxExtHeaders, then the upper-layer header
		switch next {
		case 0, 43, 60: // hop-by-hop, routing, destination options
			if p.Frag == FirstFragment || len(rest) < 8 {
				// After a first fragment's fragment header only the upper
				// layer may follow: an extension header there would put
				// the transport header the filter judges at an offset
				// reassembly can overlap.
				return nil, false
			}
			n := (int(rest[1]) + 1) * 8
			if n > len(rest) {
				return nil, false
			}
			next, rest, p.Ext = rest[0], rest[n:], true
		case 44: // fragment
			if frag || len(rest) < 8 {
				return nil, false // a second fragment header is malformed
			}
			frag, p.Ext = true, true
			off, more := binary.BigEndian.Uint16(rest[2:4])>>3, rest[3]&1 != 0
			p.FragID = binary.BigEndian.Uint32(rest[4:8])
			switch {
			case off != 0:
				p.Frag = LaterFragment
			case more:
				p.Frag = FirstFragment
			}
			next, rest = rest[0], rest[8:]
			if p.Frag == LaterFragment {
				p.Proto = next // must match its first fragment's (FragKey)
				return nil, true
			}
		default:
			p.Proto = next
			return rest, true
		}
	}
	return nil, false
}

// parseL4 fills p's transport fields from b; false when b is too short
// for them.
func parseL4(p *Packet, b []byte) bool {
	switch p.Proto {
	case ProtoTCP:
		if len(b) < 20 {
			return false
		}
		p.TCPFlags = b[13]
		return ports(p, b)
	case ProtoUDP:
		return len(b) >= 8 && ports(p, b)
	case ProtoSCTP:
		return len(b) >= 12 && ports(p, b)
	case ProtoICMP, ProtoICMPv6:
		if len(b) < 8 {
			return false
		}
		p.ICMPType, p.ICMPCode = b[0], b[1]
		switch {
		case p.isEcho():
			p.EchoID = binary.BigEndian.Uint16(b[4:6])
		case p.IsICMPError():
			p.Inner = parseInner(b[8:], p.Proto == ProtoICMPv6)
		}
	}
	return true
}

func ports(p *Packet, b []byte) bool {
	p.HasPorts = true
	p.SrcPort, p.DstPort = binary.BigEndian.Uint16(b[0:2]), binary.BigEndian.Uint16(b[2:4])
	return true
}

// ICMP types.
const (
	icmp4EchoReply   = 0
	icmp4Unreachable = 3
	icmp4EchoRequest = 8
	icmp4TimeExc     = 11
	icmp4ParamProb   = 12
	icmp6EchoRequest = 128
	icmp6EchoReply   = 129
)

func (p *Packet) isEcho() bool { return p.IsEchoRequest() || p.IsEchoReply() }

// IsEchoRequest reports an ICMP or ICMPv6 echo request.
func (p *Packet) IsEchoRequest() bool {
	return (p.Proto == ProtoICMP && p.ICMPType == icmp4EchoRequest) || (p.Proto == ProtoICMPv6 && p.ICMPType == icmp6EchoRequest)
}

// IsEchoReply reports an ICMP or ICMPv6 echo reply.
func (p *Packet) IsEchoReply() bool {
	return (p.Proto == ProtoICMP && p.ICMPType == icmp4EchoReply) || (p.Proto == ProtoICMPv6 && p.ICMPType == icmp6EchoReply)
}

// IsICMPError reports an ICMP error that quotes a packet: destination
// unreachable, time exceeded, parameter problem (and ICMPv6 packet too
// big).
func (p *Packet) IsICMPError() bool {
	switch p.Proto {
	case ProtoICMP:
		return p.ICMPType == icmp4Unreachable || p.ICMPType == icmp4TimeExc || p.ICMPType == icmp4ParamProb
	case ProtoICMPv6:
		return p.ICMPType >= 1 && p.ICMPType <= 4
	}
	return false
}

// parseInner reads the quoted header of an ICMP error: the IP header of
// the family the error belongs to (IPv6 without extension headers) and
// the first 8 bytes of its transport header. Invalid when anything is
// missing.
func parseInner(b []byte, v6 bool) (in Inner) {
	var l4 []byte
	switch {
	case !v6 && len(b) >= 20 && b[0]>>4 == 4:
		ihl := int(b[0]&0x0f) * 4
		if ihl < 20 || len(b) < ihl+8 || binary.BigEndian.Uint16(b[6:8])&0x1fff != 0 {
			return Inner{}
		}
		in.Src, in.Dst, in.Proto, l4 = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20])), b[9], b[ihl:]
	case v6 && len(b) >= 48 && b[0]>>4 == 6:
		in.Src, in.Dst, in.Proto, l4 = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40])), b[6], b[40:]
	default:
		return Inner{}
	}
	switch in.Proto {
	case ProtoTCP, ProtoUDP, ProtoSCTP:
		in.SrcPort, in.DstPort = binary.BigEndian.Uint16(l4[0:2]), binary.BigEndian.Uint16(l4[2:4])
	case ProtoICMP, ProtoICMPv6:
		if (in.Proto == ProtoICMP && l4[0] != icmp4EchoRequest) || (in.Proto == ProtoICMPv6 && l4[0] != icmp6EchoRequest) {
			return Inner{}
		}
		in.EchoID = binary.BigEndian.Uint16(l4[4:6])
	default:
		return Inner{}
	}
	in.Valid = true
	return in
}
