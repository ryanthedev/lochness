package dns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/ryanthedev/lochness/internal/node/core"
)

var (
	via    = netip.MustParseAddr("100.64.0.9")
	lanDNS = netip.MustParseAddr("192.168.1.1")
)

// exitRig is a rig whose OS configuration and injected outbound
// (toward WireGuard) packets are recorded, and whose sockets fail the
// test unless allowed.
type exitRig struct {
	*rig
	os    *fakeOS
	toWG  chan []byte
	dials []string
	mu    sync.Mutex
}

func newExitRig(t *testing.T, hosts []netip.Addr, ups map[netip.Addr]*upstream) *exitRig {
	x := &exitRig{os: &fakeOS{}, toWG: make(chan []byte, 256)}
	dial := dialer(ups, &x.dials)
	x.rig = newRig(t, Options{OS: x.os, Timeout: 2 * time.Second, HostResolvers: func() []netip.Addr { return hosts },
		InjectOut: func(p []byte) error { x.toWG <- slices.Clone(p); return nil },
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			x.mu.Lock()
			defer x.mu.Unlock()
			return dial(ctx, network, address)
		}})
	return x
}

func (x *exitRig) dialed() []string {
	x.mu.Lock()
	defer x.mu.Unlock()
	return slices.Clone(x.dials)
}

func (x *exitRig) set(t *testing.T, e core.ExitDNS) {
	t.Helper()
	must(t, x.r.SetDNS(t.Context(), testConfig(), selfPfx, e))
}

// DW-7.6 (resolver): with an exit node chosen the OS gets the global
// capture (Global: true, the service address as its nameserver), and the
// split setting again once it is cleared; a name outside the tailnet is
// rewritten in place to Via:53 and passed on through the tunnel (no
// socket opened, no host resolver asked), with valid checksums, and the
// exit node's answer comes back to the host as from the service address;
// an answer that matches no query sent is left as it is.
func TestP3_DW_7_6_ForwardThroughExitNode(t *testing.T) {
	x := newExitRig(t, []netip.Addr{up1}, nil)
	x.set(t, core.ExitDNS{Active: true, Via: via})
	if last := x.os.sets[len(x.os.sets)-1]; !last.Global || !slices.Equal(last.Nameservers, []netip.Addr{svcAddr}) {
		t.Fatalf("OS config %+v", last)
	}
	q := queryMsg(t, "example.com.", dnsmessage.TypeA, qopt{id: 77})
	pkt := buildUDP4(self4, svcAddr, 40000, dnsPort, q)
	if x.r.Outbound(pkt) {
		t.Fatal("a query for the exit node was taken: it must go on into the tunnel")
	}
	p, ok := parseUDP4(pkt)
	if !ok || p.src != self4 || p.dst != via || p.dport != dnsPort || p.sport != 40000 || !checksumsOK(pkt) || !slices.Equal(p.payload, q) {
		t.Fatalf("rewritten %+v (checksums %v)", p, checksumsOK(pkt))
	}
	if len(x.dialed()) != 0 {
		t.Fatalf("a socket was opened: %v", x.dialed())
	}
	ans := answerWith(t, q, 0, ext, 0)
	reply := buildUDP4(via, self4, dnsPort, 40000, ans)
	if x.r.Inbound(reply) {
		t.Fatal("the exit node's answer was taken: it must go on to the host")
	}
	if p, _ := parseUDP4(reply); p.src != svcAddr || p.sport != dnsPort || !checksumsOK(reply) {
		t.Fatalf("answer to the host %+v (checksums %v)", p, checksumsOK(reply))
	}
	// Answered once only: a repeat is the exit node's own, left alone.
	again := buildUDP4(via, self4, dnsPort, 40000, ans)
	x.r.Inbound(again)
	if p, _ := parseUDP4(again); p.src != via {
		t.Fatalf("a second answer was rewritten: %+v", p)
	}
	for _, pkt := range [][]byte{buildUDP4(via, self4, 5353, 40000, ans), buildUDP4(via, self4, dnsPort, 40000, []byte{1}), ip4Proto(via, self4, 1)} {
		if x.r.Inbound(pkt) || [4]byte(pkt[12:16]) != via.As4() {
			t.Fatalf("an unrelated packet from the exit node was changed or taken: %x", pkt)
		}
	}
	if st := x.r.Stats(); st.ViaSent != 1 || st.ViaAnswered != 1 {
		t.Fatalf("stats %+v", st)
	}
	// Tailnet names stay local.
	if m := x.mustAsk(t, queryMsg(t, "nodeb.lochness.internal.", dnsmessage.TypeA, qopt{})); !slices.Equal(addrsOf(m), []netip.Addr{peerB4}) {
		t.Fatalf("tailnet name %+v", m)
	}
	x.set(t, core.ExitDNS{})
	if last := x.os.sets[len(x.os.sets)-1]; last.Global {
		t.Fatalf("OS config after the exit node: %+v", last)
	}
}

// ip4Proto is a bare IPv4 header of protocol proto.
func ip4Proto(src, dst netip.Addr, proto byte) []byte {
	pkt := buildUDP4(src, dst, 1, 1, nil)
	pkt[9] = proto
	return pkt
}

// The queries awaiting the exit node are bounded: the oldest is forgotten
// first; a repeat of one awaited is recorded once.
func TestViaPendingBounded(t *testing.T) {
	x := newExitRig(t, nil, nil)
	x.set(t, core.ExitDNS{Active: true, Via: via})
	for i := range maxPendingVia + 1 {
		q := queryMsg(t, "example.com.", dnsmessage.TypeA, qopt{id: uint16(i)})
		x.r.Outbound(buildUDP4(self4, svcAddr, 40000, dnsPort, q))
		x.r.Outbound(buildUDP4(self4, svcAddr, 40000, dnsPort, q))
	}
	if len(x.r.pend) != maxPendingVia || x.r.pend[0].id != 1 {
		t.Fatalf("%d pending, oldest %+v", len(x.r.pend), x.r.pend[0])
	}
}

// DW-7.6: with the exit peer absent (no Via) a name outside the tailnet
// gets SERVFAIL at once and no host resolver is asked.
func TestP3_DW_7_6_ExitAbsentServFail(t *testing.T) {
	host := newUpstream(t, func(q []byte) [][]byte { return [][]byte{answerWith(t, q, 0, ext, 0)} })
	x := newExitRig(t, []netip.Addr{up1}, map[netip.Addr]*upstream{up1: host})
	x.set(t, core.ExitDNS{Active: true})
	if m := x.mustAsk(t, queryMsg(t, "example.com.", dnsmessage.TypeA, qopt{})); m.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("answer %+v", m.Header)
	}
	if host.queries() != 0 || len(x.dialed()) != 0 {
		t.Fatalf("a host resolver was asked: %d, %v", host.queries(), x.dialed())
	}
}

// DW-7.6: with --exit-node-allow-lan a LAN-range host resolver is asked
// directly (through Dial, the bypass hook); with only public host
// resolvers the query goes to Via in the tunnel instead.
func TestP3_DW_7_6_AllowLAN(t *testing.T) {
	lan := newUpstream(t, func(q []byte) [][]byte { return [][]byte{answerWith(t, q, 0, ext, 0)} })
	x := newExitRig(t, []netip.Addr{up1, lanDNS}, map[netip.Addr]*upstream{lanDNS: lan})
	x.set(t, core.ExitDNS{Active: true, Via: via, AllowLAN: true})
	if m := x.mustAsk(t, queryMsg(t, "example.com.", dnsmessage.TypeA, qopt{})); !slices.Equal(addrsOf(m), []netip.Addr{ext}) {
		t.Fatalf("answer %+v", m)
	}
	if d := x.dialed(); !slices.Equal(d, []string{"192.168.1.1:53"}) {
		t.Fatalf("dials %v, want only the LAN resolver", d)
	}
	pub := newExitRig(t, []netip.Addr{up1}, nil)
	pub.set(t, core.ExitDNS{Active: true, Via: via, AllowLAN: true})
	pkt := buildUDP4(self4, svcAddr, 40000, dnsPort, queryMsg(t, "example.com.", dnsmessage.TypeA, qopt{}))
	if pub.r.Outbound(pkt) || [4]byte(pkt[16:20]) != via.As4() || len(pub.dialed()) != 0 {
		t.Fatalf("public host resolvers only: not sent to Via (dials %v)", pub.dialed())
	}
}

// Review major 1: --exit-node-allow-lan never opens a way around fail
// closed. With the exit node absent (no Via) a name outside the tailnet
// gets SERVFAIL, not the LAN resolver; with MagicDNS lost too every name,
// tailnet ones included, gets SERVFAIL and the LAN resolver sees nothing.
func TestP3F_1_AllowLANFailsClosed(t *testing.T) {
	lan := newUpstream(t, func(q []byte) [][]byte { return [][]byte{answerWith(t, q, 0, ext, 0)} })
	x := newExitRig(t, []netip.Addr{lanDNS}, map[netip.Addr]*upstream{lanDNS: lan})
	x.set(t, core.ExitDNS{Active: true, AllowLAN: true}) // the exit node absent
	if m := x.mustAsk(t, queryMsg(t, "example.com.", dnsmessage.TypeA, qopt{})); m.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("exit node absent: %+v", m.Header)
	}
	x.set(t, core.ExitDNS{Active: true, Via: via, AllowLAN: true})
	must(t, x.r.SetDNS(t.Context(), nil, selfPfx, core.ExitDNS{Active: true, Via: via, AllowLAN: true}))
	for _, name := range []string{"example.com.", "nodeb.lochness.internal."} {
		if m := x.mustAsk(t, queryMsg(t, name, dnsmessage.TypeA, qopt{})); m.RCode != dnsmessage.RCodeServerFailure {
			t.Fatalf("MagicDNS lost, %s: %+v", name, m.Header)
		}
	}
	if lan.queries() != 0 || len(x.dialed()) != 0 {
		t.Fatalf("the LAN resolver was asked (%d, dials %v)", lan.queries(), x.dialed())
	}
}

// DW-7.6: the host-resolver list never yields the service address; with
// an exit node chosen (the OS points every name at the service address)
// not a loopback stub either, which would send the query back. Without
// one a stub such as systemd-resolved's 127.0.0.53 stays an upstream
// (phase 5: on a resolved host it is the only one).
func TestP3_DW_7_6_HostResolversNoStub(t *testing.T) {
	good := newUpstream(t, func(q []byte) [][]byte { return [][]byte{answerWith(t, q, 0, ext, 0)} })
	hosts := []netip.Addr{netip.MustParseAddr("127.0.0.53"), svcAddr, netip.MustParseAddr("::ffff:" + svcAddr.String()), netip.MustParseAddr("::1"), up1}
	x := newExitRig(t, hosts, map[netip.Addr]*upstream{up1: good})
	if m := x.mustAsk(t, queryMsg(t, "example.com.", dnsmessage.TypeA, qopt{})); !slices.Equal(addrsOf(m), []netip.Addr{ext}) {
		t.Fatalf("answer %+v", m)
	}
	if d := x.dialed(); !slices.Equal(d, []string{"127.0.0.53:53", "[::1]:53", "192.0.2.1:53"}) {
		t.Fatalf("dials %v: want the stubs, then the uplink, never the service address", d)
	}
	exit := newConfig(testConfig(), selfPfx, core.ExitDNS{Active: true, Via: via, AllowLAN: true})
	if got := x.r.hostResolvers(exit); !slices.Equal(got, []netip.Addr{up1}) {
		t.Fatalf("with an exit node chosen: %v", got)
	}
}

// DW-7.6: MagicDNS lost while an exit node is chosen: no Restore, the
// global capture stays, the service address the OS points at answers
// every name SERVFAIL and no host resolver is asked; once the exit node
// is cleared too, DNS goes off and the OS is restored. With no capture
// ever set there is nothing to answer.
func TestP3_DW_7_6_MagicDNSLostKeepsCapture(t *testing.T) {
	host := newUpstream(t, func(q []byte) [][]byte { return [][]byte{answerWith(t, q, 0, ext, 0)} })
	x := newExitRig(t, []netip.Addr{up1}, map[netip.Addr]*upstream{up1: host})
	x.set(t, core.ExitDNS{Active: true, Via: via})
	sets := len(x.os.sets)
	must(t, x.r.SetDNS(t.Context(), nil, selfPfx, core.ExitDNS{Active: true, Via: via, Serve: true}))
	if x.os.restores != 0 || len(x.os.sets) != sets {
		t.Fatalf("OS touched: %d restores, %d sets", x.os.restores, len(x.os.sets)-sets)
	}
	for _, name := range []string{"example.com.", "nodeb.lochness.internal."} {
		if m := x.mustAsk(t, queryMsg(t, name, dnsmessage.TypeA, qopt{})); m.RCode != dnsmessage.RCodeServerFailure {
			t.Fatalf("%s: %+v", name, m.Header)
		}
	}
	if host.queries() != 0 || len(x.dialed()) != 0 || !x.logs.Has("dns: MagicDNS is off on the server; the OS still points every name at 100.127.255.254, which answers SERVFAIL") {
		t.Fatalf("host asked %d, dials %v, logs %q", host.queries(), x.dialed(), x.logs.Lines())
	}
	must(t, x.r.SetDNS(t.Context(), nil, nil, core.ExitDNS{}))
	if x.os.restores != 1 || x.r.Outbound(buildUDP4(self4, svcAddr, 40000, dnsPort, queryMsg(t, "a.", dnsmessage.TypeA, qopt{}))) {
		t.Fatalf("after the exit node is cleared: %d restores", x.os.restores)
	}
	fresh := newExitRig(t, nil, nil)
	must(t, fresh.r.SetDNS(t.Context(), nil, nil, core.ExitDNS{}))
	must(t, fresh.r.SetDNS(t.Context(), nil, selfPfx, core.ExitDNS{Active: true}))
	if fresh.r.Outbound(buildUDP4(self4, svcAddr, 40000, dnsPort, queryMsg(t, "a.", dnsmessage.TypeA, qopt{}))) {
		t.Fatal("answered with no capture ever set")
	}
}

// exitQuery is a client's query to this exit node's DNS endpoint.
func exitQuery(t *testing.T, from netip.Addr, sport uint16, name string, id uint16) []byte {
	return buildUDP4(from, self4, sport, dnsPort, queryMsg(t, name, dnsmessage.TypeA, qopt{id: id}))
}

// toWG waits for the next answer injected toward WireGuard.
func (x *exitRig) answerOut(t *testing.T) (udp4, dnsmessage.Message) {
	t.Helper()
	select {
	case pkt := <-x.toWG:
		p, ok := parseUDP4(pkt)
		if !ok || !checksumsOK(pkt) {
			t.Fatalf("answer packet %x", pkt)
		}
		var m dnsmessage.Message
		must(t, m.Unpack(p.payload))
		return p, m
	case <-time.After(10 * time.Second):
		t.Fatal("no answer toward WireGuard")
	}
	return udp4{}, dnsmessage.Message{}
}

// DW-7.7 (exit node side): an approved exit node answers UDP 53 to its
// own IPv4 overlay address from its host's resolvers, back through
// WireGuard from its address:53; a tailnet name gets REFUSED; TCP 53 is
// dropped; other packets to it go on; without Serve (no approved offer)
// the same query goes on to the OS.
func TestP3_DW_7_7_ExitNodeAnswers(t *testing.T) {
	host := newUpstream(t, func(q []byte) [][]byte { return [][]byte{answerWith(t, q, 0, ext, 0)} })
	x := newExitRig(t, []netip.Addr{up1}, map[netip.Addr]*upstream{up1: host})
	q := exitQuery(t, peerB4, 41000, "example.com.", 9)
	if x.r.Inbound(q) {
		t.Fatal("taken without an approved exit offer")
	}
	x.set(t, core.ExitDNS{Serve: true})
	if !x.r.Inbound(q) {
		t.Fatal("the exit node's DNS endpoint did not take the query")
	}
	p, m := x.answerOut(t)
	if p.src != self4 || p.dst != peerB4 || p.sport != dnsPort || p.dport != 41000 || m.ID != 9 || !slices.Equal(addrsOf(m), []netip.Addr{ext}) {
		t.Fatalf("answer %+v %+v", p, m)
	}
	if !x.r.Inbound(exitQuery(t, peerB4, 41001, "nodeb.lochness.internal.", 10)) {
		t.Fatal("tailnet name not taken")
	}
	if _, m := x.answerOut(t); m.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("tailnet name %+v", m.Header)
	}
	tcp := ip4Proto(peerB4, self4, protoTCP)
	tcp = append(tcp[:20], 0x9c, 0x40, 0, 53, 0, 0, 0, 0)
	if !x.r.Inbound(tcp) {
		t.Fatal("TCP 53 not dropped")
	}
	shortTCP := ip4Proto(peerB4, self4, protoTCP)[:20]
	shortTCP[3] = 20 // total length: the header alone
	for _, c := range []struct {
		pkt   []byte
		taken bool
	}{
		{buildUDP4(peerB4, self4, 41000, 80, []byte{1}), false},
		{ip4Proto(peerB4, self4, 1), false},
		{shortTCP, false},
		{append(ip4Proto(peerB4, self4, protoTCP)[:20], 0, 1, 0, 80, 0, 0, 0, 0), false},
		{buildUDP4(peerB4, self4, 41000, dnsPort, []byte{1}), true}, // not a query: dropped
		{cutIPv4(exitQuery(t, peerB4, 41000, "example.com.", 1), 24), false},
	} {
		if taken := x.r.Inbound(c.pkt); taken != c.taken {
			t.Fatalf("packet %x: taken %v", c.pkt, taken)
		}
	}
	if st := x.r.Stats(); st.ExitServed != 2 || st.Dropped != 2 {
		t.Fatalf("stats %+v", st)
	}
}

// DW-7.7: more than MaxExitInFlight queries in flight from one source get
// SERVFAIL at once, counted; another source still gets through; after
// the answers the source may ask again. Formerr and opcode answers go
// back through WireGuard too, and Serve is ignored without InjectOut.
func TestP3_DW_7_7_ExitNodeInFlightCap(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	slow := newUpstream(t, func(q []byte) [][]byte { <-release; return [][]byte{answerWith(t, q, 0, ext, 0)} })
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	x := newExitRig(t, []netip.Addr{up1}, map[netip.Addr]*upstream{up1: slow})
	x.set(t, core.ExitDNS{Serve: true})
	for i := range MaxExitInFlight {
		x.r.Inbound(exitQuery(t, peerB4, uint16(42000+i), "example.com.", uint16(i)))
	}
	x.r.Inbound(exitQuery(t, peerB4, 43000, "example.com.", 999))
	if p, m := x.answerOut(t); m.RCode != dnsmessage.RCodeServerFailure || p.dport != 43000 || x.r.Stats().ExitBusy != 1 {
		t.Fatalf("over the cap: %+v %+v %+v", p, m.Header, x.r.Stats())
	}
	x.r.Inbound(exitQuery(t, peerB6v4, 44000, "example.com.", 7)) // another source is not capped by this one
	once.Do(func() { close(release) })
	got := 0
	for got < MaxExitInFlight+1 {
		if _, m := x.answerOut(t); m.RCode == dnsmessage.RCodeSuccess {
			got++
		}
	}
	deadline := time.Now().Add(10 * time.Second)
	for x.inFlight() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if n := x.inFlight(); n != 0 {
		t.Fatalf("%d still counted in flight", n)
	}
	bad := buildUDP4(peerB4, self4, 41000, dnsPort, append(queryMsg(t, "a.", dnsmessage.TypeA, qopt{}), 0)) // trailing junk: no single question
	bad[20+8+5] = 2                                                                                         // QDCOUNT 2
	x.r.Inbound(bad)
	if _, m := x.answerOut(t); m.RCode != dnsmessage.RCodeFormatError {
		t.Fatalf("formerr %+v", m.Header)
	}
	x.r.Inbound(buildUDP4(peerB4, self4, 41000, dnsPort, queryMsg(t, "a.", dnsmessage.TypeA, qopt{opcode: 2})))
	if _, m := x.answerOut(t); m.RCode != dnsmessage.RCodeNotImplemented {
		t.Fatalf("opcode %+v", m.Header)
	}
	plain := newRig(t, Options{})
	must(t, plain.r.SetDNS(t.Context(), testConfig(), selfPfx, core.ExitDNS{Serve: true}))
	if plain.r.Inbound(exitQuery(t, peerB4, 41000, "example.com.", 1)) {
		t.Fatal("served without InjectOut")
	}
}

var peerB6v4 = netip.MustParseAddr("100.64.0.6")

func (x *exitRig) inFlight() int {
	x.r.pendMu.Lock()
	defer x.r.pendMu.Unlock()
	return x.r.exitT
}

// An exit node's answers that WireGuard does not take are counted and
// logged; a query arriving as the resolver closes is dropped; the
// upstreams failing gives SERVFAIL back through WireGuard.
func TestExitNodeFailures(t *testing.T) {
	x := newExitRig(t, []netip.Addr{up2}, nil) // up2: no route
	x.r.o.InjectOut = func([]byte) error { return errors.New("no tun") }
	x.set(t, core.ExitDNS{Serve: true})
	x.r.Inbound(exitQuery(t, peerB4, 41000, "nodeb.lochness.internal.", 1))
	if st := x.r.Stats(); st.InjectFails != 1 || !x.logs.Has("dns: writing an exit node answer to 100.64.0.2: no tun (failure 1)") {
		t.Fatalf("stats %+v, logs %q", st, x.logs.Lines())
	}
	y := newExitRig(t, []netip.Addr{up2}, nil)
	y.set(t, core.ExitDNS{Serve: true})
	y.r.Inbound(exitQuery(t, peerB4, 41000, "example.com.", 1))
	if _, m := y.answerOut(t); m.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("no upstream %+v", m.Header)
	}
	y.r.Inbound(buildUDP4(peerB4, self4, 41000, dnsPort, []byte{1, 2})) // not even a header
	z := newExitRig(t, nil, nil)
	z.set(t, core.ExitDNS{Serve: true})
	must(t, z.r.Close())
	z.r.cfg.Store(newConfig(testConfig(), selfPfx, core.ExitDNS{Serve: true})) // a query racing Close
	z.r.Inbound(exitQuery(t, peerB4, 41000, "example.com.", 1))
	if st := z.r.Stats(); st.Dropped != 1 || z.inFlight() != 0 {
		t.Fatalf("stats %+v", st)
	}
}

// rewriteAddr keeps a packet's checksums valid, leaves a zero ("none")
// UDP checksum zero, and writes a UDP checksum that comes out zero as
// 0xffff.
func TestRewriteAddr(t *testing.T) {
	pkt := buildUDP4(self4, svcAddr, 40000, dnsPort, []byte("query"))
	rewriteAddr(pkt, 16, via)
	if !checksumsOK(pkt) || [4]byte(pkt[16:20]) != via.As4() {
		t.Fatalf("rewritten %x", pkt)
	}
	none := buildUDP4(self4, svcAddr, 40000, dnsPort, []byte("query"))
	none[26], none[27] = 0, 0
	rewriteAddr(none, 16, via)
	if none[26] != 0 || none[27] != 0 || fold(sum(0, none[:20])) != 0xffff {
		t.Fatalf("no UDP checksum: %x", none)
	}
	for i := range 1 << 16 {
		to := netip.AddrFrom4([4]byte{100, 64, byte(i >> 8), byte(i)})
		p := buildUDP4(self4, svcAddr, 40000, dnsPort, []byte("query"))
		rewriteAddr(p, 16, to)
		if p[26] == 0xff && p[27] == 0xff {
			if !checksumsOK(p) {
				t.Fatalf("a zero UDP checksum written as 0xffff is invalid: %x", p)
			}
			return
		}
	}
	t.Fatal("no address gives a zero UDP checksum")
}

// A client query of an exit node still in flight when the resolver
// closes gets no answer.
func TestExitForwardCutByClose(t *testing.T) {
	silent := newUpstream(t, func([]byte) [][]byte { return nil })
	x := newExitRig(t, []netip.Addr{up1}, map[netip.Addr]*upstream{up1: silent})
	x.set(t, core.ExitDNS{Serve: true})
	x.r.Inbound(exitQuery(t, peerB4, 41000, "example.com.", 1))
	deadline := time.Now().Add(10 * time.Second)
	for silent.queries() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	must(t, x.r.Close())
	select {
	case p := <-x.toWG:
		t.Fatalf("answered after Close: %x", p)
	default:
	}
}
