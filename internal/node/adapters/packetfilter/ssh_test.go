package packetfilter

import (
	"net/netip"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/core"
)

// DW-3.3 and plan 8's admission: while the node serves SSH
// (FilterSpec.SSH), a SYN to an own address on port 22 passes only from
// SSHFrom, even when a rule allows everyone, and a fragmented one never;
// the rest of port 22's traffic (non-SYN segments) and other ports are
// decided as before. With SSH off the rules decide port 22: a node that
// does not serve SSH admits by its rules alone (mesh :22 goes to the OS,
// for a host sshd), and SSHFrom without SSH admits nothing extra.
func TestP8_DW_3_3_SSHAdmission(t *testing.T) {
	everyone := tcpRule(22, "0.0.0.0/0", "::/0")
	other := tcpRule(80, "0.0.0.0/0")
	routed := wire.FilterRule{SrcPrefixes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, Proto: []int{6}, // a subnet behind the node
		Dsts: []wire.NetPortRange{{Net: netip.MustParsePrefix("100.64.0.9/32"), Ports: wire.PortRange{First: 22, Last: 22}}}}
	from := []netip.Addr{netip.MustParseAddr(peerA), netip.MustParseAddr(peerA6)}
	f := New(Options{})
	dev := &fakeTUN{}
	w := f.Wrap(dev)
	f.SetRules(core.FilterSpec{Enforce: true, Rules: []wire.FilterRule{everyone, other, routed}, SSH: true, SSHFrom: from}, self)
	for _, c := range []struct {
		name string
		pkt  []byte
		pass bool
	}{
		{"granted peer's SYN", ip4(peerA, self4, 6, 0, tcp(40000, 22, syn)), true},
		{"granted peer's SYN, IPv6", ip6(peerA6, self6, 6, tcp(40000, 22, syn)), true},
		{"other peer's SYN (a rule allows it)", ip4(peerB, self4, 6, 0, tcp(40000, 22, syn)), false},
		{"granted peer's fragmented SYN", ip4(peerA, self4, 6, 0x2000, tcp(40000, 22, syn)), false},
		{"other peer's ACK (stateless)", ip4(peerB, self4, 6, 0, tcp(40000, 22, ack)), true},
		{"other peer's SYN+ACK (stateless)", ip4(peerB, self4, 6, 0, tcp(40000, 22, syn|ack)), true},
		{"other peer's SYN to another port", ip4(peerB, self4, 6, 0, tcp(40000, 80, syn)), true},
		{"other peer's SYN to port 22 of another address", ip4(peerB, "100.64.0.9", 6, 0, tcp(40000, 22, syn)), true},
	} {
		if got := write(t, w, dev, c.pkt); (len(got) == 1) != c.pass {
			t.Errorf("SSH on: %s: passed %v, want %v", c.name, len(got) == 1, c.pass)
		}
	}
	f.SetRules(core.FilterSpec{Enforce: true, Rules: []wire.FilterRule{everyone}, SSHFrom: from}, self)
	if got := write(t, w, dev, ip4(peerB, self4, 6, 0, tcp(40000, 22, syn))); len(got) != 1 {
		t.Error("SSH off: a SYN the rules allow was dropped")
	}
	f.SetRules(core.FilterSpec{Enforce: true, SSHFrom: from}, self)
	if got := write(t, w, dev, ip4(peerA, self4, 6, 0, tcp(40000, 22, syn))); len(got) != 0 {
		t.Error("SSH off: SSHFrom admitted a SYN no rule allows")
	}
}
