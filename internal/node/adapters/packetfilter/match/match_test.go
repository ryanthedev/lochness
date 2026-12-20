package match

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

const (
	self4  = "100.64.0.1"
	self6  = "fd7a::1"
	peerA  = "100.64.0.2"
	peerB  = "100.64.0.3"
	peerA6 = "fd7a::2"
	inet   = "93.184.216.34" // an internet host (exit-node replies)
	route  = "192.168.1.10"  // a host behind a subnet router
)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

// fr is one filter rule from sources to dst (a prefix) on ports
// first-last for protos (none = any).
func fr(src []string, dst string, first, last uint16, protos ...int) wire.FilterRule {
	r := wire.FilterRule{Dsts: []wire.NetPortRange{{Net: pfx(dst), Ports: wire.PortRange{First: first, Last: last}}}, Proto: protos}
	for _, s := range src {
		r.SrcPrefixes = append(r.SrcPrefixes, pfx(s))
	}
	return r
}

func policy(rules ...wire.FilterRule) *Policy {
	return &Policy{Rules: Compile(rules), Self: []netip.Addr{addr(self4), addr(self6)}}
}

// tables is a flow and fragment table pair.
type tables struct {
	flows *Flows
	frags *Frags
}

func newTables(max int) tables { return tables{NewFlows(max, 42), &Frags{}} }

func (t tables) in(pol *Policy, pkt []byte) Verdict {
	p := mustParse(pkt)
	return pol.Inbound(&p, t.flows, t.frags)
}

func (t tables) out(pkt []byte) {
	p := mustParse(pkt)
	Outbound(&p, t.flows)
}

func TestParse(t *testing.T) {
	v4tcp := ip4(peerA, self4, ProtoTCP, 0, 7, tcp(1000, 22, TCPSyn))
	withOpts := ip4(peerA, self4, ProtoUDP, 0, 0, append(make([]byte, 4), udp(53, 5353)...))
	withOpts[0] = 0x46 // IHL 6: one 4-byte option word
	for name, tc := range map[string]struct {
		pkt  []byte
		ok   bool
		want func(Packet) bool
	}{
		"empty":            {nil, false, nil},
		"bad version":      {[]byte{0x50, 0, 0, 0}, false, nil},
		"short v4":         {v4tcp[:19], false, nil},
		"v4 ihl below 20":  {func() []byte { b := clone(v4tcp); b[0] = 0x44; return b }(), false, nil},
		"v4 total too big": {v4tcp[:30], false, nil},
		"v4 total < ihl": {func() []byte {
			b := clone(v4tcp)
			b[2], b[3] = 0, 10
			return b
		}(), false, nil},
		"v4 tcp": {v4tcp, true, func(p Packet) bool {
			return p.Src == addr(peerA) && p.Dst == addr(self4) && p.Proto == ProtoTCP && p.HasPorts && p.SrcPort == 1000 &&
				p.DstPort == 22 && p.TCPFlags == TCPSyn && p.Frag == NotFragment && p.FragID == 7
		}},
		"v4 trailing bytes trimmed": {append(clone(v4tcp), 1, 2, 3), true, func(p Packet) bool { return p.DstPort == 22 }},
		"v4 options":                {withOpts, true, func(p Packet) bool { return p.Proto == ProtoUDP && p.SrcPort == 53 && p.DstPort == 5353 }},
		"v4 tcp short":              {ip4(peerA, self4, ProtoTCP, 0, 0, tcp(1, 2, 0)[:19]), false, nil},
		"v4 udp short":              {ip4(peerA, self4, ProtoUDP, 0, 0, udp(1, 2)[:7]), false, nil},
		"v4 sctp":                   {ip4(peerA, self4, ProtoSCTP, 0, 0, sctp(5, 6)), true, func(p Packet) bool { return p.HasPorts && p.DstPort == 6 }},
		"v4 sctp short":             {ip4(peerA, self4, ProtoSCTP, 0, 0, sctp(5, 6)[:11]), false, nil},
		"v4 icmp short":             {ip4(peerA, self4, ProtoICMP, 0, 0, make([]byte, 7)), false, nil},
		"v4 echo request": {ip4(peerA, self4, ProtoICMP, 0, 0, icmp(8, 0, 99, nil)), true, func(p Packet) bool {
			return p.IsEchoRequest() && !p.IsEchoReply() && p.EchoID == 99 && !p.HasPorts
		}},
		"v4 other icmp":                         {ip4(peerA, self4, ProtoICMP, 0, 0, icmp(13, 0, 0, nil)), true, func(p Packet) bool { return p.ICMPType == 13 && !p.IsICMPError() }},
		"v4 gre":                                {ip4(peerA, self4, 47, 0, 0, nil), true, func(p Packet) bool { return p.Proto == 47 && !p.HasPorts }},
		"v4 first fragment":                     {ip4(peerA, self4, ProtoUDP, 0x2000, 5, udp(1, 2)), true, func(p Packet) bool { return p.Frag == FirstFragment && p.FragID == 5 && p.HasPorts }},
		"v4 later fragment":                     {ip4(peerA, self4, ProtoUDP, 0x0003, 5, []byte{1, 2}), true, func(p Packet) bool { return p.Frag == LaterFragment && !p.HasPorts }},
		"v4 first fragment too short for ports": {ip4(peerA, self4, ProtoUDP, 0x2000, 5, []byte{1, 2, 3}), false, nil},
		"v6 short":                              {make([]byte, 39), false, nil},
		"v6 payload too big":                    {ip6(peerA6, self6, ProtoUDP, udp(1, 2))[:47], false, nil},
		"v6 udp": {ip6(peerA6, self6, ProtoUDP, udp(1, 53)), true, func(p Packet) bool {
			return p.Src == addr(peerA6) && p.Dst == addr(self6) && p.DstPort == 53 && p.Src.Is6()
		}},
		"v6 hop-by-hop, routing, dest opts": {ip6(peerA6, self6, 0, ext6(43, ext6(60, ext6(ProtoTCP, tcp(1, 22, TCPAck))))), true, func(p Packet) bool {
			return p.Proto == ProtoTCP && p.DstPort == 22 && p.TCPFlags == TCPAck
		}},
		"v6 long ext header": {ip6(peerA6, self6, 60, func() []byte { e := ext6(ProtoUDP, make([]byte, 8)); e[1] = 1; return append(e, udp(1, 2)...) }()), true,
			func(p Packet) bool { return p.Proto == ProtoUDP && p.DstPort == 2 }},
		"v6 ext header short":                   {ip6(peerA6, self6, 0, make([]byte, 7)), false, nil},
		"v6 ext header past end":                {ip6(peerA6, self6, 0, []byte{17, 4, 0, 0, 0, 0, 0, 0}), false, nil},
		"v6 nine ext headers":                   {ip6(peerA6, self6, 60, chain6(9, udp(1, 2))), false, nil},
		"v6 eight ext headers":                  {ip6(peerA6, self6, 60, chain6(8, udp(1, 2))), true, func(p Packet) bool { return p.Proto == ProtoUDP }},
		"v6 two fragment headers":               {ip6(peerA6, self6, 44, frag6(44, 0, true, 1, frag6(ProtoUDP, 3, false, 2, udp(1, 2)))), false, nil},
		"v6 two fragment headers, first atomic": {ip6(peerA6, self6, 44, frag6(44, 0, false, 1, frag6(ProtoUDP, 3, false, 2, udp(1, 2)))), false, nil},
		"v6 ext header after a first fragment":  {ip6(peerA6, self6, 44, frag6(60, 0, true, 1, ext6(ProtoUDP, udp(1, 22)))), false, nil},
		"v6 ext header after an atomic fragment": {ip6(peerA6, self6, 44, frag6(60, 0, false, 1, ext6(ProtoUDP, udp(1, 22)))), true,
			func(p Packet) bool { return p.Frag == NotFragment && p.DstPort == 22 }},
		"v6 ext header before a first fragment": {ip6(peerA6, self6, 0, ext6(44, frag6(ProtoUDP, 0, true, 1, udp(1, 22)))), true,
			func(p Packet) bool { return p.Frag == FirstFragment && p.DstPort == 22 }},
		"v6 fragment header short":        {ip6(peerA6, self6, 44, make([]byte, 7)), false, nil},
		"v6 first fragment":               {ip6(peerA6, self6, 44, frag6(ProtoUDP, 0, true, 77, udp(1, 2))), true, func(p Packet) bool { return p.Frag == FirstFragment && p.FragID == 77 && p.DstPort == 2 }},
		"v6 atomic fragment":              {ip6(peerA6, self6, 44, frag6(ProtoUDP, 0, false, 77, udp(1, 2))), true, func(p Packet) bool { return p.Frag == NotFragment && p.DstPort == 2 }},
		"v6 later fragment":               {ip6(peerA6, self6, 44, frag6(ProtoUDP, 3, false, 77, []byte{1})), true, func(p Packet) bool { return p.Frag == LaterFragment && p.Proto == ProtoUDP }},
		"v6 echo reply":                   {ip6(peerA6, self6, ProtoICMPv6, icmp(129, 0, 3, nil)), true, func(p Packet) bool { return p.IsEchoReply() && p.EchoID == 3 }},
		"v6 no next header":               {ip6(peerA6, self6, 59, nil), true, func(p Packet) bool { return p.Proto == 59 }},
		"v6 tcp first fragment too short": {ip6(peerA6, self6, 44, frag6(ProtoTCP, 0, true, 1, tcp(1, 2, 0)[:10])), false, nil},
	} {
		t.Run(name, func(t *testing.T) {
			p, ok := Parse(tc.pkt)
			if ok != tc.ok {
				t.Fatalf("ok %v, want %v (%+v)", ok, tc.ok, p)
			}
			if tc.want != nil && !tc.want(p) {
				t.Fatalf("parsed %+v", p)
			}
		})
	}
}

// chain6 is n destination-options headers before a UDP header.
func chain6(n int, l4 []byte) []byte {
	b := l4
	next := byte(ProtoUDP)
	for range n {
		b = ext6(next, b)
		next = 60
	}
	return b
}

func clone(b []byte) []byte { return append([]byte(nil), b...) }

func TestParseICMPErrorInner(t *testing.T) {
	quotedUDP := ip4(self4, peerA, ProtoUDP, 0, 0, udp(4000, 53))
	quotedEcho := ip4(self4, peerA, ProtoICMP, 0, 0, icmp(8, 0, 9, nil))
	for name, tc := range map[string]struct {
		pkt  []byte
		want Inner
	}{
		"v4 unreachable quoting udp": {ip4(peerA, self4, ProtoICMP, 0, 0, icmp(3, 3, 0, quotedUDP)),
			Inner{Valid: true, Src: addr(self4), Dst: addr(peerA), Proto: ProtoUDP, SrcPort: 4000, DstPort: 53}},
		"v4 time exceeded quoting echo": {ip4(peerA, self4, ProtoICMP, 0, 0, icmp(11, 0, 0, quotedEcho)),
			Inner{Valid: true, Src: addr(self4), Dst: addr(peerA), Proto: ProtoICMP, EchoID: 9}},
		"v4 parameter problem quoting a reply": {ip4(peerA, self4, ProtoICMP, 0, 0, icmp(12, 0, 0, ip4(self4, peerA, ProtoICMP, 0, 0, icmp(0, 0, 9, nil)))), Inner{}},
		"v4 quoting a later fragment":          {ip4(peerA, self4, ProtoICMP, 0, 0, icmp(3, 0, 0, ip4(self4, peerA, ProtoUDP, 0x0001, 0, udp(1, 2)))), Inner{}},
		"v4 quoting gre":                       {ip4(peerA, self4, ProtoICMP, 0, 0, icmp(3, 0, 0, ip4(self4, peerA, 47, 0, 0, make([]byte, 8)))), Inner{}},
		"v4 quote truncated":                   {ip4(peerA, self4, ProtoICMP, 0, 0, icmp(3, 0, 0, quotedUDP[:27])), Inner{}},
		"v4 quote with a bad ihl":              {ip4(peerA, self4, ProtoICMP, 0, 0, icmp(3, 0, 0, func() []byte { b := clone(quotedUDP); b[0] = 0x41; return b }())), Inner{}},
		"v4 error quoting v6":                  {ip4(peerA, self4, ProtoICMP, 0, 0, icmp(3, 0, 0, ip6(self6, peerA6, ProtoUDP, udp(1, 2)))), Inner{}},
		"v6 packet too big quoting udp":        {ip6(peerA6, self6, ProtoICMPv6, icmp(2, 0, 0, ip6(self6, peerA6, ProtoUDP, udp(4000, 53)))), Inner{Valid: true, Src: addr(self6), Dst: addr(peerA6), Proto: ProtoUDP, SrcPort: 4000, DstPort: 53}},
		"v6 unreachable quoting echo":          {ip6(peerA6, self6, ProtoICMPv6, icmp(1, 0, 0, ip6(self6, peerA6, ProtoICMPv6, icmp(128, 0, 4, nil)))), Inner{Valid: true, Src: addr(self6), Dst: addr(peerA6), Proto: ProtoICMPv6, EchoID: 4}},
		"v6 quoting an echo reply":             {ip6(peerA6, self6, ProtoICMPv6, icmp(1, 0, 0, ip6(self6, peerA6, ProtoICMPv6, icmp(129, 0, 4, nil)))), Inner{}},
		"v6 quote truncated":                   {ip6(peerA6, self6, ProtoICMPv6, icmp(1, 0, 0, ip6(self6, peerA6, ProtoUDP, udp(1, 2))[:47])), Inner{}},
	} {
		t.Run(name, func(t *testing.T) {
			p := mustParse(tc.pkt)
			if !p.IsICMPError() || p.Inner != tc.want {
				t.Fatalf("inner %+v, want %+v", p.Inner, tc.want)
			}
		})
	}
	if p := mustParse(ip4(peerA, self4, ProtoUDP, 0, 0, udp(1, 2))); p.IsICMPError() || p.IsEchoReply() || p.IsEchoRequest() {
		t.Fatal("UDP read as ICMP")
	}
}

func TestRules(t *testing.T) {
	r := Compile([]wire.FilterRule{
		fr([]string{peerA + "/32", "10.0.0.0/8"}, self4+"/32", 22, 22, ProtoTCP),
		fr([]string{peerA6 + "/128"}, self6+"/128", 0, 65535),
		fr([]string{"0.0.0.0/0"}, self4+"/32", 5000, 5010, ProtoUDP, ProtoSCTP),
		fr([]string{peerB + "/32"}, self4+"/32", 7, 7, 47), // a port range on a port-less protocol never matches
		fr([]string{"100.64.0.0/10"}, "100.64.0.0/10", 0, 65535, 47, 255),
	})
	for name, tc := range map[string]struct {
		pkt  []byte
		want bool
	}{
		"host source, port":          {ip4(peerA, self4, ProtoTCP, 0, 0, tcp(1, 22, TCPSyn)), true},
		"host source, other port":    {ip4(peerA, self4, ProtoTCP, 0, 0, tcp(1, 80, TCPSyn)), false},
		"prefix source":              {ip4("10.9.8.7", self4, ProtoTCP, 0, 0, tcp(1, 22, TCPSyn)), true},
		"unknown source":             {ip4(peerB, self4, ProtoTCP, 0, 0, tcp(1, 22, TCPSyn)), false},
		"wrong protocol":             {ip4(peerA, self4, ProtoUDP, 0, 0, udp(1, 22)), false},
		"other destination":          {ip4(peerA, "100.64.0.9", ProtoTCP, 0, 0, tcp(1, 22, TCPSyn)), false},
		"any protocol, v6":           {ip6(peerA6, self6, ProtoTCP, tcp(1, 8080, TCPSyn)), true},
		"any protocol, v6 gre":       {ip6(peerA6, self6, 47, nil), true},
		"v6 rule does not match v4":  {ip4("203.0.113.1", self4, ProtoTCP, 0, 0, tcp(1, 8080, TCPSyn)), false},
		"udp range low":              {ip4(peerB, self4, ProtoUDP, 0, 0, udp(1, 5000)), true},
		"udp range high":             {ip4(peerB, self4, ProtoUDP, 0, 0, udp(1, 5010)), true},
		"udp range above":            {ip4(peerB, self4, ProtoUDP, 0, 0, udp(1, 5011)), false},
		"sctp in range":              {ip4(peerB, self4, ProtoSCTP, 0, 0, sctp(1, 5005)), true},
		"port range on gre":          {ip4(peerB, self4, 47, 0, 0, nil), true}, // matched by the last rule (all ports), not the port-7 one
		"port range on gre only":     {ip4("10.1.1.1", self4, 47, 0, 0, nil), false},
		"protocol 255":               {ip4(peerB, "100.64.0.9", 255, 0, 0, nil), true},
		"v4 mapped source is not v4": {ip6("::ffff:"+peerA, self6, ProtoTCP, tcp(1, 22, TCPSyn)), false},
	} {
		t.Run(name, func(t *testing.T) {
			p := mustParse(tc.pkt)
			if got := r.Allows(&p); got != tc.want {
				t.Fatalf("Allows = %v, want %v", got, tc.want)
			}
		})
	}
	if p := mustParse(ip4(peerB, self4, 47, 0, 0, nil)); Compile([]wire.FilterRule{fr([]string{peerB + "/32"}, self4+"/32", 7, 7, 47)}).Allows(&p) {
		t.Fatal("a restricted port range matched a port-less protocol")
	}
	if p := mustParse(ip4(peerA, self4, ProtoTCP, 0, 0, tcp(1, 22, TCPSyn))); Compile(nil).Allows(&p) || (&Rules{}).Allows(&p) {
		t.Fatal("no rules allowed a packet")
	}
}

// DW-4.9 (TCP cases): stateless TCP. Local delivery passes non-SYN and
// SYN-ACK segments without a rule; a SYN without ACK needs one; every
// forwarded segment (an approved route, an exit node's internet side)
// needs one whatever its flags.
func TestP3_DW_4_9_StatelessTCP(t *testing.T) {
	none := policy()
	ssh := policy(
		fr([]string{peerA + "/32"}, self4+"/32", 22, 22, ProtoTCP),
		fr([]string{peerA + "/32"}, route+"/32", 0, 65535, ProtoTCP),
		fr([]string{peerA + "/32"}, "0.0.0.0/0", 443, 443, ProtoTCP),
	)
	tb := newTables(4)
	for name, tc := range map[string]struct {
		pol  *Policy
		pkt  []byte
		want Verdict
	}{
		"SYN to self, no rule":              {none, ip4(peerB, self4, ProtoTCP, 0, 0, tcp(1, 22, TCPSyn)), DropDenied},
		"SYN to self v6, no rule":           {none, ip6(peerA6, self6, ProtoTCP, tcp(1, 22, TCPSyn)), DropDenied},
		"SYN to self, rule":                 {ssh, ip4(peerA, self4, ProtoTCP, 0, 0, tcp(1, 22, TCPSyn)), Accept},
		"SYN to self, rule, other port":     {ssh, ip4(peerA, self4, ProtoTCP, 0, 0, tcp(1, 80, TCPSyn)), DropDenied},
		"SYN-ACK to self, no rule":          {none, ip4(peerB, self4, ProtoTCP, 0, 0, tcp(22, 40000, TCPSyn|TCPAck)), Accept},
		"ACK to self, no rule":              {none, ip4(peerB, self4, ProtoTCP, 0, 0, tcp(22, 40000, TCPAck)), Accept},
		"ACK to self v6, no rule":           {none, ip6(peerA6, self6, ProtoTCP, tcp(22, 40000, TCPAck)), Accept},
		"bare segment to self, no rule":     {none, ip4(peerB, self4, ProtoTCP, 0, 0, tcp(22, 40000, 0)), Accept},
		"forwarded SYN, no rule":            {none, ip4(peerA, route, ProtoTCP, 0, 0, tcp(1, 80, TCPSyn)), DropDenied},
		"forwarded SYN-ACK, no rule":        {none, ip4(peerA, route, ProtoTCP, 0, 0, tcp(1, 80, TCPSyn|TCPAck)), DropDenied},
		"forwarded ACK, no rule":            {none, ip4(peerA, route, ProtoTCP, 0, 0, tcp(1, 80, TCPAck)), DropDenied},
		"internet SYN-ACK, no rule":         {none, ip4(peerA, inet, ProtoTCP, 0, 0, tcp(1, 443, TCPSyn|TCPAck)), DropDenied},
		"internet ACK, no rule":             {none, ip4(peerA, inet, ProtoTCP, 0, 0, tcp(1, 443, TCPAck)), DropDenied},
		"forwarded SYN, rule":               {ssh, ip4(peerA, route, ProtoTCP, 0, 0, tcp(1, 80, TCPSyn)), Accept},
		"forwarded SYN-ACK, rule":           {ssh, ip4(peerA, route, ProtoTCP, 0, 0, tcp(1, 80, TCPSyn|TCPAck)), Accept},
		"forwarded ACK, rule":               {ssh, ip4(peerA, route, ProtoTCP, 0, 0, tcp(1, 80, TCPAck)), Accept},
		"internet ACK, rule":                {ssh, ip4(peerA, inet, ProtoTCP, 0, 0, tcp(1, 443, TCPAck)), Accept},
		"forwarded from a peer without one": {ssh, ip4(peerB, route, ProtoTCP, 0, 0, tcp(1, 80, TCPAck)), DropDenied},
	} {
		t.Run(name, func(t *testing.T) {
			if got := tb.in(tc.pol, tc.pkt); got != tc.want {
				t.Fatalf("verdict %v, want %v", got, tc.want)
			}
		})
	}
	tb.out(ip4(self4, peerA, ProtoTCP, 0, 0, tcp(40000, 22, TCPSyn)))
	tb.out(ip6(self6, peerA6, ProtoTCP, tcp(40000, 22, TCPSyn)))
	if tb.flows.Len() != 0 {
		t.Fatalf("outbound TCP created %d flow entries", tb.flows.Len())
	}
}

// DW-4.4 (ICMP replies and errors): an echo reply to an echo the node
// sent passes and refreshes the flow; one the node did not send needs a
// rule; an error quoting a tracked flow, or TCP from the node's own
// address, passes; any other error needs a rule.
func TestP3_DW_4_4_ICMP(t *testing.T) {
	pol := policy()
	allowICMP := policy(fr([]string{peerB + "/32"}, self4+"/32", 0, 65535, ProtoICMP))
	tb := newTables(8)
	tb.out(ip4(self4, peerA, ProtoICMP, 0, 0, icmp(8, 0, 9, nil)))
	tb.out(ip6(self6, peerA6, ProtoICMPv6, icmp(128, 0, 9, nil)))
	tb.out(ip4(self4, inet, ProtoUDP, 0, 0, udp(4000, 53)))
	if tb.flows.Len() != 3 {
		t.Fatalf("%d flows, want 3", tb.flows.Len())
	}
	for name, tc := range map[string]struct {
		pol  *Policy
		pkt  []byte
		want Verdict
	}{
		"echo reply":                           {pol, ip4(peerA, self4, ProtoICMP, 0, 0, icmp(0, 0, 9, nil)), Accept},
		"echo reply v6":                        {pol, ip6(peerA6, self6, ProtoICMPv6, icmp(129, 0, 9, nil)), Accept},
		"echo reply, other id":                 {pol, ip4(peerA, self4, ProtoICMP, 0, 0, icmp(0, 0, 10, nil)), DropDenied},
		"echo reply, other peer":               {pol, ip4(peerB, self4, ProtoICMP, 0, 0, icmp(0, 0, 9, nil)), DropDenied},
		"echo request, no rule":                {pol, ip4(peerB, self4, ProtoICMP, 0, 0, icmp(8, 0, 1, nil)), DropDenied},
		"echo request, rule":                   {allowICMP, ip4(peerB, self4, ProtoICMP, 0, 0, icmp(8, 0, 1, nil)), Accept},
		"error quoting a tracked udp flow":     {pol, ip4(peerA, self4, ProtoICMP, 0, 0, icmp(3, 3, 0, ip4(self4, inet, ProtoUDP, 0, 0, udp(4000, 53)))), Accept},
		"error quoting an untracked flow":      {pol, ip4(peerA, self4, ProtoICMP, 0, 0, icmp(3, 3, 0, ip4(self4, inet, ProtoUDP, 0, 0, udp(4001, 53)))), DropDenied},
		"error quoting a tracked echo":         {pol, ip4(peerB, self4, ProtoICMP, 0, 0, icmp(11, 0, 0, ip4(self4, peerA, ProtoICMP, 0, 0, icmp(8, 0, 9, nil)))), Accept},
		"error quoting a tracked echo v6":      {pol, ip6(peerA6, self6, ProtoICMPv6, icmp(3, 0, 0, ip6(self6, peerA6, ProtoICMPv6, icmp(128, 0, 9, nil)))), Accept},
		"error quoting own tcp":                {pol, ip4(peerA, self4, ProtoICMP, 0, 0, icmp(3, 4, 0, ip4(self4, peerA, ProtoTCP, 0, 0, tcp(40000, 22, TCPSyn)))), Accept},
		"error quoting tcp of another host":    {pol, ip4(peerA, route, ProtoICMP, 0, 0, icmp(3, 4, 0, ip4(route, peerA, ProtoTCP, 0, 0, tcp(40000, 22, TCPSyn)))), DropDenied},
		"error to an address it did not quote": {pol, ip4(peerA, self4, ProtoICMP, 0, 0, icmp(3, 3, 0, ip4(peerB, inet, ProtoUDP, 0, 0, udp(4000, 53)))), DropDenied},
		"error quoting gre":                    {pol, ip4(peerA, self4, ProtoICMP, 0, 0, icmp(3, 3, 0, ip4(self4, inet, 47, 0, 0, make([]byte, 8)))), DropDenied},
		"error with an invalid quote":          {pol, ip4(peerA, self4, ProtoICMP, 0, 0, icmp(3, 3, 0, nil)), DropDenied},
		"error with an invalid quote, rule":    {allowICMP, ip4(peerB, self4, ProtoICMP, 0, 0, icmp(3, 3, 0, nil)), Accept},
		"other icmp, no rule":                  {pol, ip4(peerB, self4, ProtoICMP, 0, 0, icmp(13, 0, 0, nil)), DropDenied},
		"error quoting sctp (untracked)":       {pol, ip4(peerA, self4, ProtoICMP, 0, 0, icmp(3, 3, 0, ip4(self4, inet, ProtoSCTP, 0, 0, sctp(1, 2)))), DropDenied},
	} {
		t.Run(name, func(t *testing.T) {
			if got := tb.in(tc.pol, tc.pkt); got != tc.want {
				t.Fatalf("verdict %v, want %v", got, tc.want)
			}
		})
	}
	// An error quoting a flow does not refresh it; a reply does.
	small := newTables(2)
	small.out(ip4(self4, peerA, ProtoUDP, 0, 0, udp(1, 1)))
	small.out(ip4(self4, peerA, ProtoUDP, 0, 0, udp(2, 2)))
	small.in(pol, ip4(peerA, self4, ProtoICMP, 0, 0, icmp(3, 3, 0, ip4(self4, peerA, ProtoUDP, 0, 0, udp(1, 1)))))
	small.out(ip4(self4, peerA, ProtoUDP, 0, 0, udp(3, 3))) // evicts flow 1, the least recently used
	if small.in(pol, ip4(peerA, self4, ProtoUDP, 0, 0, udp(1, 1))) != DropDenied {
		t.Fatal("an ICMP error refreshed the flow it quoted")
	}
}

// DW-4.4 (fragments): an accepted first fragment lets its later
// fragments through; a later fragment without one is dropped; a first
// fragment never takes the stateless TCP pass.
func TestP3_DW_4_4_Fragments(t *testing.T) {
	pol := policy(fr([]string{peerA + "/32"}, self4+"/32", 5000, 5000, ProtoUDP), fr([]string{peerA6 + "/128"}, self6+"/128", 5000, 5000, ProtoUDP))
	tb := newTables(4)
	first := ip4(peerA, self4, ProtoUDP, 0x2000, 11, udp(1, 5000))
	later := ip4(peerA, self4, ProtoUDP, 0x2003, 11, make([]byte, 16))
	last := ip4(peerA, self4, ProtoUDP, 0x0005, 11, make([]byte, 16))
	if v := tb.in(pol, later); v != DropFragment {
		t.Fatalf("a later fragment before its first: %v", v)
	}
	if v := tb.in(pol, first); v != Accept {
		t.Fatalf("first fragment: %v", v)
	}
	for _, p := range [][]byte{later, last} {
		if v := tb.in(pol, p); v != Accept {
			t.Fatalf("later fragment after an accepted first: %v", v)
		}
	}
	for name, p := range map[string][]byte{
		"other id":       ip4(peerA, self4, ProtoUDP, 0x0003, 12, nil),
		"other source":   ip4(peerB, self4, ProtoUDP, 0x0003, 11, nil),
		"other protocol": ip4(peerA, self4, ProtoTCP, 0x0003, 11, nil),
	} {
		if v := tb.in(pol, p); v != DropFragment {
			t.Errorf("%s: %v", name, v)
		}
	}
	if v := tb.in(pol, ip4(peerA, self4, ProtoUDP, 0x2000, 13, udp(1, 5001))); v != DropDenied {
		t.Fatalf("a denied first fragment: %v", v)
	}
	if v := tb.in(pol, ip4(peerA, self4, ProtoUDP, 0x0003, 13, nil)); v != DropFragment {
		t.Fatalf("a later fragment of a denied first: %v", v)
	}
	// TCP: a fragmented ACK to self needs a rule (overlapping fragments
	// could rewrite its flags into a SYN).
	if v := tb.in(pol, ip4(peerB, self4, ProtoTCP, 0x2000, 14, tcp(22, 40000, TCPAck))); v != DropDenied {
		t.Fatalf("fragmented TCP ACK to self without a rule: %v", v)
	}
	// IPv6 fragments.
	if v := tb.in(pol, ip6(peerA6, self6, 44, frag6(ProtoUDP, 0, true, 99, udp(1, 5000)))); v != Accept {
		t.Fatalf("v6 first fragment: %v", v)
	}
	if v := tb.in(pol, ip6(peerA6, self6, 44, frag6(ProtoUDP, 2, false, 99, []byte{1}))); v != Accept {
		t.Fatalf("v6 later fragment: %v", v)
	}
	// A later fragment must name its first fragment's protocol (FragKey).
	if v := tb.in(pol, ip6(peerA6, self6, 44, frag6(60, 2, false, 99, []byte{1}))); v != DropFragment {
		t.Fatalf("v6 later fragment with another next header: %v", v)
	}
	if v := tb.in(pol, ip6(peerA6, self6, 44, frag6(ProtoUDP, 2, false, 98, []byte{1}))); v != DropFragment {
		t.Fatalf("v6 later fragment of an unknown datagram: %v", v)
	}
	// A fragmented ICMP error never takes the ICMP-error pass, so a peer
	// with no rule cannot record datagrams into Frags with it.
	fragErr := ip4(peerB, self4, ProtoICMP, 0x2000, 21, icmp(3, 3, 0, ip4(self4, peerA, ProtoUDP, 0, 0, udp(4000, 53))))
	tb.out(ip4(self4, peerA, ProtoUDP, 0, 0, udp(4000, 53)))
	if v := tb.in(pol, fragErr); v != DropDenied {
		t.Fatalf("fragmented ICMP error quoting a tracked flow: %v", v)
	}
	if v := tb.in(pol, ip4(peerB, self4, ProtoICMP, 0x0003, 21, nil)); v != DropFragment {
		t.Fatalf("a later fragment of a denied ICMP error: %v", v)
	}
	if v := tb.in(pol, ip4(peerB, self4, ProtoICMP, 0, 0, icmp(3, 3, 0, ip4(self4, peerA, ProtoUDP, 0, 0, udp(4000, 53))))); v != Accept {
		t.Fatalf("the same error, unfragmented: %v", v)
	}
	// The ring keeps the last fragsCap datagrams; a repeated datagram
	// takes one slot.
	var d Frags
	for range fragsCap {
		d.Add(FragKey{ID: 7})
	}
	d.Add(FragKey{ID: 8})
	if !d.Has(FragKey{ID: 7}) || !d.Has(FragKey{ID: 8}) {
		t.Fatal("re-adding a datagram pushed others out")
	}
	var f Frags
	for i := range fragsCap + 1 {
		f.Add(FragKey{ID: uint32(i)})
	}
	if f.Has(FragKey{ID: 0}) || !f.Has(FragKey{ID: 1}) || !f.Has(FragKey{ID: fragsCap}) {
		t.Fatal("the fragment ring did not drop the oldest")
	}
	f.Reset()
	if f.Has(FragKey{ID: 1}) {
		t.Fatal("Reset kept a datagram")
	}
	// An outbound later fragment records no flow.
	tb2 := newTables(4)
	tb2.out(ip4(self4, peerA, ProtoUDP, 0x0003, 1, nil))
	if tb2.flows.Len() != 0 {
		t.Fatal("an outbound later fragment recorded a flow")
	}
}

// DW-4.4 (IPv6): rules, flows and the stateless TCP pass work on IPv6
// addresses as on IPv4.
func TestP3_DW_4_4_IPv6(t *testing.T) {
	pol := policy(fr([]string{"fd7a::/48"}, self6+"/128", 22, 22, ProtoTCP))
	tb := newTables(4)
	for name, tc := range map[string]struct {
		pkt  []byte
		want Verdict
	}{
		"ssh SYN":             {ip6(peerA6, self6, ProtoTCP, tcp(1, 22, TCPSyn)), Accept},
		"ssh SYN via ext hdr": {ip6(peerA6, self6, 0, ext6(ProtoTCP, tcp(1, 22, TCPSyn))), Accept},
		"http SYN":            {ip6(peerA6, self6, ProtoTCP, tcp(1, 80, TCPSyn)), DropDenied},
		"outside source":      {ip6("fd7b::1", self6, ProtoTCP, tcp(1, 22, TCPSyn)), DropDenied},
		"udp no flow":         {ip6(peerA6, self6, ProtoUDP, udp(53, 4000)), DropDenied},
	} {
		if got := tb.in(pol, tc.pkt); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	tb.out(ip6(self6, peerA6, ProtoUDP, udp(4000, 53)))
	if v := tb.in(pol, ip6(peerA6, self6, ProtoUDP, udp(53, 4000))); v != Accept {
		t.Fatalf("v6 UDP reply: %v", v)
	}
	if v := tb.in(pol, ip4(peerA, self4, ProtoUDP, 0, 0, udp(53, 4000))); v != DropDenied {
		t.Fatalf("a v4 packet matched a v6 flow: %v", v)
	}
}

// udpOut is an outbound UDP packet from the node on local port lport to
// peerA's port 9; udpIn is its reply.
func udpOut(lport uint16) []byte { return ip4(self4, peerA, ProtoUDP, 0, 0, udp(lport, 9)) }
func udpIn(lport uint16) []byte  { return ip4(peerA, self4, ProtoUDP, 0, 0, udp(9, lport)) }

// DW-4.4 (LRU): with MaxFlows 4, a fifth flow evicts the least recently
// used one, by last use (an outbound packet or a matched reply), not by
// creation; the evicted flow's reply is dropped; the table never holds
// more than 4.
func TestP3_DW_4_4_LRUByLastUse(t *testing.T) {
	pol := policy()
	tb := newTables(4)
	for p := uint16(1); p <= 4; p++ {
		tb.out(udpOut(p))
	}
	tb.out(udpOut(1))                           // flow 1 refreshed by an outbound packet
	if v := tb.in(pol, udpIn(2)); v != Accept { // flow 2 refreshed by a matched reply
		t.Fatalf("reply to flow 2: %v", v)
	}
	tb.out(udpOut(5)) // evicts flow 3, the least recently used (not 1, the oldest)
	if tb.flows.Len() != 4 || tb.flows.Evictions() != 1 {
		t.Fatalf("len %d evictions %d, want 4 and 1", tb.flows.Len(), tb.flows.Evictions())
	}
	if v := tb.in(pol, udpIn(3)); v != DropDenied {
		t.Fatalf("the evicted flow's reply: %v", v)
	}
	for _, p := range []uint16{1, 2, 4, 5} {
		if v := tb.in(pol, udpIn(p)); v != Accept {
			t.Fatalf("reply to flow %d: %v", p, v)
		}
	}
	for p := uint16(10); p < 100; p++ {
		tb.out(udpOut(p))
		if tb.flows.Len() > 4 {
			t.Fatalf("table grew to %d", tb.flows.Len())
		}
	}
	tb.flows.Reset()
	if tb.flows.Len() != 0 || tb.flows.Has(flowKey(ProtoUDP, addr(peerA), addr(self4), 9, 99)) || tb.flows.Cap() != 4 {
		t.Fatal("Reset kept a flow")
	}
	tb.out(udpOut(1))
	if tb.in(pol, udpIn(1)) != Accept {
		t.Fatal("no flow after Reset")
	}
}

// Hash chains: a two-bucket table with many keys still finds, refreshes
// and evicts correctly (eviction unlinks entries from the middle and end
// of chains).
func TestFlowsChains(t *testing.T) {
	f := NewFlows(1, 7)
	f.Touch(FlowKey{RemotePort: 1})
	f.Touch(FlowKey{RemotePort: 2})
	if f.Has(FlowKey{RemotePort: 1}) || !f.Has(FlowKey{RemotePort: 2}) || f.Len() != 1 {
		t.Fatal("single-entry table")
	}
	g := NewFlows(64, 1)
	g.buckets = g.buckets[:1] // every key in one chain
	for i := range 200 {
		g.Touch(FlowKey{RemotePort: uint16(i)})
		if !g.Hit(FlowKey{RemotePort: uint16(i)}) {
			t.Fatalf("key %d lost right after its insert", i)
		}
	}
	for i := range 200 {
		if want := i >= 136; g.Has(FlowKey{RemotePort: uint16(i)}) != want {
			t.Fatalf("key %d held %v, want %v", i, !want, want)
		}
	}
	g.Hit(FlowKey{RemotePort: 140})
	g.Touch(FlowKey{RemotePort: 500}) // evicts 136
	if g.Has(FlowKey{RemotePort: 136}) || !g.Has(FlowKey{RemotePort: 140}) {
		t.Fatal("chain eviction")
	}
}

// DW-4.9: 10000 distinct outbound UDP flows at the iOS MaxFlows (1024),
// one long-lived flow sending a packet every 100 flows: the table never
// holds more than 1024, evictions are counted, the active flow's replies
// always pass, and a reply to an evicted flow is dropped.
func TestP3_DW_4_9_TenThousandFlows(t *testing.T) {
	const maxFlows, n = 1024, 10000
	pol := policy()
	tb := newTables(maxFlows)
	active := ip4(self4, inet, ProtoUDP, 0, 0, udp(443, 443))
	activeReply := ip4(inet, self4, ProtoUDP, 0, 0, udp(443, 443))
	tb.out(active)
	for i := range n {
		tb.out(ip4(self4, fmt.Sprintf("10.%d.%d.1", i/256, i%256), ProtoUDP, 0, 0, udp(uint16(1024+i%60000), 53)))
		if tb.flows.Len() > maxFlows {
			t.Fatalf("table holds %d after %d flows", tb.flows.Len(), i+1)
		}
		if i%100 == 0 {
			tb.out(active)
			if v := tb.in(pol, activeReply); v != Accept {
				t.Fatalf("the active flow's reply was dropped after %d flows: %v", i+1, v)
			}
		}
	}
	if got, want := tb.flows.Evictions(), uint64(n+1-maxFlows); got != want {
		t.Fatalf("evictions %d, want %d", got, want)
	}
	if v := tb.in(pol, ip4("10.0.0.1", self4, ProtoUDP, 0, 0, udp(53, 1024))); v != DropDenied {
		t.Fatalf("reply to the first, evicted flow: %v", v)
	}
	last := n - 1
	if v := tb.in(pol, ip4(fmt.Sprintf("10.%d.%d.1", last/256, last%256), self4, ProtoUDP, 0, 0, udp(53, uint16(1024+last%60000)))); v != Accept {
		t.Fatalf("reply to the newest flow: %v", v)
	}
}

// DW-4.9 (memory): the table at 1024 and 4096 entries, as allocated by
// NewFlows (the slab, the buckets and the struct), measured; at most
// 512 KiB at the iOS 1024 (recorded in nebridge/MEMORY.md).
func TestP3_DW_4_9_TableBytes(t *testing.T) {
	for _, tc := range []struct {
		n     int
		limit int64
	}{{1024, 512 << 10}, {4096, 2 << 20}} {
		var sink *Flows
		res := testing.Benchmark(func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				sink = NewFlows(tc.n, 1)
			}
		})
		bytes := res.AllocedBytesPerOp()
		t.Logf("flow table at %d entries: %d bytes (%d B/entry), %d allocs", tc.n, bytes, bytes/int64(tc.n), res.AllocsPerOp())
		if bytes <= 0 || bytes > tc.limit || sink.Cap() != tc.n {
			t.Fatalf("flow table at %d entries: %d bytes, limit %d", tc.n, bytes, tc.limit)
		}
	}
}

// DW-4.9: inserting into a full table allocates nothing.
func TestP3_DW_4_9_FullTableInsertAllocatesNothing(t *testing.T) {
	f := NewFlows(1024, 3)
	k := FlowKey{Proto: ProtoUDP}
	for i := range 1024 {
		k.LocalPort = uint16(i)
		f.Touch(k)
	}
	i := 0
	if n := testing.AllocsPerRun(10000, func() {
		k.LocalPort = uint16(2000 + i%60000)
		i++
		f.Touch(k)
	}); n != 0 {
		t.Fatalf("insert into a full table: %v allocs", n)
	}
	if f.Len() != 1024 {
		t.Fatalf("len %d", f.Len())
	}
}

func BenchmarkP3_DW_4_9_FullTableInsert(b *testing.B) {
	f := NewFlows(1024, 3)
	k := FlowKey{Proto: ProtoUDP, Remote: addr(inet).As16(), Local: addr(self4).As16()}
	for i := range 1024 {
		k.LocalPort = uint16(i)
		f.Touch(k)
	}
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		k.LocalPort = uint16(2000 + i%60000)
		i++
		f.Touch(k)
	}
}

// DW-4.4: fuzz the parser (30 s in the gate run: go test -fuzz
// FuzzP3_DW_4_4_Parse -fuzztime 30s); Parse never panics, and neither
// does deciding or recording what it parsed.
func FuzzP3_DW_4_4_Parse(f *testing.F) {
	for _, s := range [][]byte{
		ip4(peerA, self4, ProtoTCP, 0, 1, tcp(1, 22, TCPSyn)),
		ip4(peerA, self4, ProtoUDP, 0x2000, 1, udp(1, 2)),
		ip4(peerA, self4, ProtoUDP, 0x0003, 1, nil),
		ip4(peerA, self4, ProtoICMP, 0, 0, icmp(3, 3, 0, ip4(self4, peerA, ProtoUDP, 0, 0, udp(1, 2)))),
		ip6(peerA6, self6, 0, ext6(44, frag6(ProtoTCP, 0, true, 5, tcp(1, 22, TCPAck)))),
		ip6(peerA6, self6, ProtoICMPv6, icmp(1, 0, 0, ip6(self6, peerA6, ProtoICMPv6, icmp(128, 0, 4, nil)))),
		{0x45}, {0x60},
	} {
		f.Add(s)
	}
	pol := policy(fr([]string{"0.0.0.0/0", "::/0"}, self4+"/32", 22, 22, ProtoTCP), fr([]string{"fd7a::/16"}, "::/0", 0, 65535))
	tb := newTables(16)
	f.Fuzz(func(t *testing.T, pkt []byte) {
		p, ok := Parse(pkt)
		if !ok {
			return
		}
		pol.Inbound(&p, tb.flows, tb.frags)
		Outbound(&p, tb.flows)
		if tb.flows.Len() > 16 {
			t.Fatalf("table grew to %d", tb.flows.Len())
		}
	})
}

// A service port (Policy.Port, plan 8's SSH): a SYN to Self on it passes
// only from From, whatever the rules say, a first fragment never; other
// segments to it, and SYNs to other ports or addresses, follow the usual
// rules.
func TestServicePort(t *testing.T) {
	pol := policy(fr([]string{"0.0.0.0/0", "::/0"}, "0.0.0.0/0", 0, 65535), fr([]string{"::/0"}, "::/0", 0, 65535))
	pol.Port, pol.From = 22, []netip.Addr{addr(peerA), addr(peerA6)}
	tb := newTables(8)
	for _, c := range []struct {
		name string
		pkt  []byte
		want Verdict
	}{
		{"SYN from From", ip4(peerA, self4, ProtoTCP, 0, 1, tcp(1000, 22, TCPSyn)), Accept},
		{"SYN from elsewhere", ip4("100.64.0.3", self4, ProtoTCP, 0, 2, tcp(1000, 22, TCPSyn)), DropDenied},
		{"first-fragment SYN from From", ip4(peerA, self4, ProtoTCP, 0x2000, 3, tcp(1000, 22, TCPSyn)), DropDenied},
		{"IPv6 SYN from From", ip6(peerA6, self6, ProtoTCP, tcp(1000, 22, TCPSyn)), Accept},
		{"IPv6 SYN from From behind hop-by-hop", ip6(peerA6, self6, 0, ext6(ProtoTCP, tcp(1000, 22, TCPSyn))), DropDenied},
		{"IPv6 SYN from From in an atomic fragment", ip6(peerA6, self6, 44, frag6(ProtoTCP, 0, false, 9, tcp(1000, 22, TCPSyn))), DropDenied},
		{"ACK from elsewhere", ip4("100.64.0.3", self4, ProtoTCP, 0, 4, tcp(1000, 22, TCPAck)), Accept},
		{"SYN to another port", ip4("100.64.0.3", self4, ProtoTCP, 0, 5, tcp(1000, 23, TCPSyn)), Accept},
		{"SYN to another address", ip4("100.64.0.3", "10.0.0.9", ProtoTCP, 0, 6, tcp(1000, 22, TCPSyn)), Accept},
	} {
		if got := tb.in(pol, c.pkt); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
