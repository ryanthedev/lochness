package match

import (
	"net/netip"
	"slices"
)

// Verdict is Policy.Inbound's decision.
type Verdict uint8

const (
	Accept       Verdict = iota
	DropDenied           // no rule allows it and it answers no tracked flow
	DropFragment         // a later fragment whose first fragment was not accepted
)

// Policy decides inbound packets from compiled Rules and the node's own
// addresses (Self). While Port is not 0 (an in-tunnel service owns that
// TCP port: plan 8's SSH), a TCP SYN to Self on Port passes only from an
// address in From, whatever Rules say, and never as a fragment or behind
// IPv6 extension headers (the service takes neither, so it would reach
// the OS's listener). Immutable; the
// tables it reads and updates belong to the caller, who serialises their
// use.
type Policy struct {
	Rules *Rules
	Self  []netip.Addr
	Port  uint16
	From  []netip.Addr
}

func (pol *Policy) isSelf(a netip.Addr) bool {
	for _, s := range pol.Self {
		if s == a {
			return true
		}
	}
	return false
}

// Inbound decides a parsed inbound packet (from WireGuard toward the
// host), refreshing the flow it answers and recording an accepted first
// fragment (see the package comment for the rules). A first fragment is
// only ever accepted by a rule or a tracked flow (neither the stateless
// TCP pass nor the ICMP-error pass applies to fragments), so only those
// record into Frags.
func (pol *Policy) Inbound(p *Packet, flows *Flows, frags *Frags) Verdict {
	if p.Frag == LaterFragment {
		if frags.Has(FragOf(p)) {
			return Accept
		}
		return DropFragment
	}
	if !pol.inbound(p, flows) {
		return DropDenied
	}
	if p.Frag == FirstFragment {
		frags.Add(FragOf(p))
	}
	return Accept
}

func (pol *Policy) inbound(p *Packet, flows *Flows) bool {
	switch {
	case p.Proto == ProtoTCP:
		if pol.Port != 0 && p.HasPorts && p.DstPort == pol.Port && p.TCPFlags&TCPSyn != 0 && p.TCPFlags&TCPAck == 0 && pol.isSelf(p.Dst) {
			return p.Frag == NotFragment && !p.Ext && slices.Contains(pol.From, p.Src) // only what the service takes
		}
		if p.Frag == NotFragment && pol.isSelf(p.Dst) && (p.TCPFlags&TCPSyn == 0 || p.TCPFlags&TCPAck != 0) {
			return true
		}
	case p.Proto == ProtoUDP:
		if flows.Hit(flowKey(p.Proto, p.Src, p.Dst, p.SrcPort, p.DstPort)) {
			return true
		}
	case p.IsEchoReply():
		if flows.Hit(flowKey(p.Proto, p.Src, p.Dst, p.EchoID, 0)) {
			return true
		}
	case p.IsICMPError():
		// Only a whole error: a fragmented one could fill Frags with
		// datagrams no rule or flow allowed.
		if p.Frag == NotFragment && pol.quotesOwn(p, flows) {
			return true
		}
	}
	return pol.Rules.Allows(p)
}

// quotesOwn reports whether ICMP error p quotes a packet the node sent
// from the address p is sent to: on a tracked UDP or echo flow, or a TCP
// segment from one of the node's own addresses.
func (pol *Policy) quotesOwn(p *Packet, flows *Flows) bool {
	in := &p.Inner
	if !in.Valid || in.Src != p.Dst {
		return false
	}
	switch in.Proto {
	case ProtoTCP:
		return pol.isSelf(in.Src)
	case ProtoUDP:
		return flows.Has(flowKey(in.Proto, in.Dst, in.Src, in.DstPort, in.SrcPort))
	case ProtoICMP, ProtoICMPv6:
		return flows.Has(flowKey(in.Proto, in.Dst, in.Src, in.EchoID, 0))
	}
	return false
}

// Outbound records the flow of a parsed outbound packet (from the host
// toward WireGuard): UDP and ICMP echo requests are tracked, everything
// else is not (TCP is stateless; other protocols need a rule both ways).
// A later fragment records nothing.
func Outbound(p *Packet, flows *Flows) {
	switch {
	case p.Frag == LaterFragment:
	case p.Proto == ProtoUDP:
		flows.Touch(flowKey(p.Proto, p.Dst, p.Src, p.DstPort, p.SrcPort))
	case p.IsEchoRequest():
		flows.Touch(flowKey(p.Proto, p.Dst, p.Src, p.EchoID, 0))
	}
}
