package match

import "testing"

// DW-6.1 (node filter): on a subnet router R whose netmap allows A only
// 10.0.1.0/24 TCP 80, a forwarded SYN from A to a LAN host on 80 is
// accepted, on 22 dropped, and a SYN to R's own overlay address on 80
// dropped; the rest of the forwarded connection (ACKs to the LAN host,
// not R's own address) needs the rule too, and has it on 80 only.
func TestP3_DW_6_1_ForwardedDestination(t *testing.T) {
	pol := policy(fr([]string{peerA + "/32"}, "10.0.1.0/24", 80, 80, ProtoTCP))
	tb := newTables(16)
	const host = "10.0.1.5"
	for _, c := range []struct {
		name string
		pkt  []byte
		want Verdict
	}{
		{"SYN to the LAN host :80", ip4(peerA, host, ProtoTCP, 0, 1, tcp(40000, 80, TCPSyn)), Accept},
		{"ACK to the LAN host :80", ip4(peerA, host, ProtoTCP, 0, 2, tcp(40000, 80, TCPAck)), Accept},
		{"SYN to the LAN host :22", ip4(peerA, host, ProtoTCP, 0, 3, tcp(40001, 22, TCPSyn)), DropDenied},
		{"ACK to the LAN host :22", ip4(peerA, host, ProtoTCP, 0, 4, tcp(40001, 22, TCPAck)), DropDenied},
		{"SYN to R itself :80", ip4(peerA, self4, ProtoTCP, 0, 5, tcp(40002, 80, TCPSyn)), DropDenied},
		{"SYN to another LAN :80", ip4(peerA, "10.0.2.5", ProtoTCP, 0, 6, tcp(40003, 80, TCPSyn)), DropDenied},
	} {
		if got := tb.in(pol, c.pkt); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
