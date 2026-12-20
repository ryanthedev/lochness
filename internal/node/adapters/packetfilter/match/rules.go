package match

import (
	"net/netip"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// Rules are compiled filter rules: a packet is allowed when one rule
// allows it. The zero value (no rules) allows nothing. Immutable once
// compiled; safe for concurrent use.
type Rules struct{ rules []rule }

type rule struct {
	hosts    map[netip.Addr]struct{} // single-address sources (/32, /128)
	prefixes []netip.Prefix          // the other sources
	anyProto bool                    // Proto empty: every protocol
	protos   [4]uint64               // bit n: protocol n
	dsts     []wire.NetPortRange
}

// Compile turns the netmap's rules (valid by wire.FilterRule.Validate)
// into Rules.
func Compile(rs []wire.FilterRule) *Rules {
	out := &Rules{rules: make([]rule, len(rs))}
	for i, r := range rs {
		c := rule{hosts: make(map[netip.Addr]struct{}), anyProto: len(r.Proto) == 0, dsts: r.Dsts}
		for _, p := range r.SrcPrefixes {
			if p.IsSingleIP() {
				c.hosts[p.Addr()] = struct{}{}
			} else {
				c.prefixes = append(c.prefixes, p.Masked())
			}
		}
		for _, n := range r.Proto {
			c.protos[n/64] |= 1 << (n % 64)
		}
		out.rules[i] = c
	}
	return out
}

// Allows reports whether a rule allows p: its protocol, a source prefix
// holding p.Src, and a destination holding p.Dst whose ports hold
// p.DstPort (for TCP, UDP and SCTP) or allow every port (any other
// protocol, and fragments after the first, which carry no ports).
func (r *Rules) Allows(p *Packet) bool {
	for i := range r.rules {
		if r.rules[i].allows(p) {
			return true
		}
	}
	return false
}

func (r *rule) allows(p *Packet) bool {
	if !r.anyProto && r.protos[p.Proto/64]&(1<<(p.Proto%64)) == 0 {
		return false
	}
	if _, ok := r.hosts[p.Src]; !ok && !containsAny(r.prefixes, p.Src) {
		return false
	}
	for _, d := range r.dsts {
		if !d.Net.Contains(p.Dst) {
			continue
		}
		if p.HasPorts {
			if d.Ports.First <= p.DstPort && p.DstPort <= d.Ports.Last {
				return true
			}
		} else if d.Ports.First == 0 && d.Ports.Last == 65535 {
			return true
		}
	}
	return false
}

func containsAny(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
