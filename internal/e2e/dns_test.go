package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/adapters/dns"
	"github.com/ryanthedev/lochness/internal/node/adapters/packetfilter"
	nodecore "github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/poll"
)

// dnsQuery is a DNS query for name and typ with ID id.
func dnsQuery(t testing.TB, id uint16, name string, typ dnsmessage.Type) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	check(t, b.StartQuestions())
	check(t, b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}))
	msg, err := b.Finish()
	check(t, err)
	return msg
}

// dnsAnswers parses an answer: its rcode and addresses.
func dnsAnswers(t testing.TB, msg []byte) (dnsmessage.RCode, []netip.Addr) {
	t.Helper()
	var m dnsmessage.Message
	check(t, m.Unpack(msg))
	var out []netip.Addr
	for _, a := range m.Answers {
		switch b := a.Body.(type) {
		case *dnsmessage.AResource:
			out = append(out, netip.AddrFrom4(b.A))
		case *dnsmessage.AAAAResource:
			out = append(out, netip.AddrFrom16(b.AAAA))
		}
	}
	return m.RCode, out
}

// serviceAddr is the cluster server's MagicDNS address, as stored.
func serviceAddr(t *testing.T, c *Cluster) netip.Addr {
	t.Helper()
	p, err := c.Server().EnsureDNS(t.Context())
	check(t, err)
	if !p.DNSAddr.IsValid() {
		t.Fatal("the cluster server has MagicDNS off")
	}
	return p.DNSAddr
}

// lookup asks the service address over n's own stack (the host side of
// its TUN) and returns the rcode and addresses.
func lookup(t *testing.T, n *Node, svc netip.Addr, name string, typ dnsmessage.Type) (dnsmessage.RCode, []netip.Addr, error) {
	t.Helper()
	conn, err := n.Net().DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(svc, 53))
	if err != nil {
		return 0, nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second)) // drop: a deadline on a fresh netstack conn cannot fail
	if _, err := conn.Write(dnsQuery(t, 0x5150, name, typ)); err != nil {
		return 0, nil, err
	}
	buf := make([]byte, 1500)
	k, err := conn.Read(buf)
	if err != nil {
		return 0, nil, err
	}
	rcode, addrs := dnsAnswers(t, buf[:k])
	return rcode, addrs, nil
}

func peerByName(t *testing.T, st localapi.Status, name string) localapi.PeerStatus {
	t.Helper()
	for _, p := range st.Peers {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("no peer %q in %+v", name, st.Peers)
	return localapi.PeerStatus{}
}

func addrsOf(ps []netip.Prefix) []netip.Addr {
	out := make([]netip.Addr, len(ps))
	for i, p := range ps {
		out[i] = p.Addr()
	}
	return out
}

// DW-5.1 (e2e half; lab/run.sh dns runs it on real TUNs): three nodes
// with unique names; one resolves a peer by full and short name (case
// ignored), and itself, at the server's DNS address (the stored one, not
// a fixed address) over its own stack; an unknown name is NXDOMAIN; and
// after Backend.Down nothing answers there any more.
func TestP3_DW_5_1_NamesResolveOverTheTunnel(t *testing.T) {
	c := Start(t, Options{Nodes: 3})
	waitPeers(t, c, 2, 15*time.Second)
	svc := serviceAddr(t, c)
	if svc != netip.MustParseAddr("100.127.255.254") {
		t.Fatalf("service address %v, want the default pool's top host", svc)
	}
	a := c.Node(0)
	st := a.Backend().Status()
	var names []string
	for _, p := range st.Peers {
		names = append(names, p.Name)
	}
	names = append(names, st.Self.Name)
	slices.Sort(names)
	if !slices.Equal(names, slices.Compact(slices.Clone(names))) || len(names) != 3 {
		t.Fatalf("names %v are not unique", names)
	}
	peer := st.Peers[0]
	want := addrsOf(peer.Addresses)
	var rcode dnsmessage.RCode
	var got []netip.Addr
	poll.Until(t, 10*time.Second, "a's resolver answers "+peer.Name, func() bool {
		var err error
		rcode, got, err = lookup(t, a, svc, peer.Name+".lochness.internal.", dnsmessage.TypeA)
		return err == nil
	}, func() string { return fmt.Sprintf("dns stats %+v, filter %+v", a.DNSStats(), a.FilterStats()) })
	if rcode != dnsmessage.RCodeSuccess || !slices.Equal(got, want[:1]) {
		t.Fatalf("A %s: %v %v, want %v", peer.Name, rcode, got, want[:1])
	}
	for _, q := range []struct {
		name  string
		typ   dnsmessage.Type
		rcode dnsmessage.RCode
		want  []netip.Addr
	}{
		{strings.ToUpper(peer.Name) + ".lochness.internal.", dnsmessage.TypeAAAA, dnsmessage.RCodeSuccess, want[1:]},
		{peer.Name + ".", dnsmessage.TypeA, dnsmessage.RCodeSuccess, want[:1]},
		{st.Self.Name + ".lochness.internal.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, addrsOf(st.Self.Addresses)[:1]},
		{"nobody.lochness.internal.", dnsmessage.TypeA, dnsmessage.RCodeNameError, nil},
	} {
		rcode, got, err := lookup(t, a, svc, q.name, q.typ)
		if err != nil || rcode != q.rcode || !slices.Equal(got, q.want) {
			t.Errorf("%s %v: %v %v %v, want %v %v", q.name, q.typ, rcode, got, err, q.rcode, q.want)
		}
	}
	// Every one was answered by a's own resolver, none forwarded.
	if s := a.DNSStats(); s.Answered < 5 || s.Forwarded != 0 || s.PeerDropped != 0 {
		t.Fatalf("a's resolver stats %+v", s)
	}
	check(t, a.Backend().Down(context.Background()))
	if _, _, err := lookup(t, a, svc, peer.Name+".lochness.internal.", dnsmessage.TypeA); err == nil {
		t.Fatal("the resolver answered after Down")
	}
}

// discardTUN is a TUN whose OS side drops everything (counted).
type discardTUN struct {
	tun.Device
	mu     sync.Mutex
	writes int
}

func (d *discardTUN) Write(bufs [][]byte, _ int) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.writes += len(bufs)
	return len(bufs), nil
}

// DW-5.3: a DNS query a peer sends to the service address (it arrives
// from WireGuard, the filter's Write) is neither delivered to the host
// nor answered, whether the filter enforces a policy or passes all; the
// same query from the host is answered.
func TestP3_DW_5_3_PeerQueryUnanswered(t *testing.T) {
	svc, self, peer := netip.MustParseAddr("100.127.255.254"), netip.MustParsePrefix("100.64.0.1/32"), netip.MustParseAddr("100.64.0.2")
	var answers [][]byte
	var mu sync.Mutex
	res := dns.New(dns.Options{Inject: func(p []byte) error {
		mu.Lock()
		defer mu.Unlock()
		answers = append(answers, p)
		return nil
	}})
	defer res.Close()
	f := packetfilter.New(packetfilter.Options{LocalService: res})
	osTUN := &discardTUN{}
	w := f.Wrap(osTUN)
	cfg := &wire.DNSConfig{Suffix: "lochness.internal", ServiceAddr: svc, Records: map[string][]netip.Addr{"a.lochness.internal": {self.Addr()}}}
	check(t, res.SetDNS(t.Context(), cfg, []netip.Prefix{self}, nodecore.ExitDNS{}))
	q := udpPacket(peer, svc, 40000, 53, dnsQuery(t, 1, "a.lochness.internal.", dnsmessage.TypeA))
	allowAll := nodecore.FilterSpec{Enforce: true, Rules: []wire.FilterRule{{SrcPrefixes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		Dsts: []wire.NetPortRange{{Net: netip.MustParsePrefix("0.0.0.0/0"), Ports: wire.PortRange{Last: 65535}}}}}}
	for _, spec := range []nodecore.FilterSpec{{}, allowAll, {Enforce: true}} {
		f.SetRules(spec, []netip.Prefix{self})
		buf := append(make([]byte, 16), q...)
		if _, err := w.Write([][]byte{buf}, 16); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	got := len(answers)
	mu.Unlock()
	if osTUN.writes != 0 || got != 0 || res.Stats().PeerDropped != 2 { // deny-all drops the third before the resolver
		t.Fatalf("delivered %d, answered %d, stats %+v", osTUN.writes, got, res.Stats())
	}
	// From the host (the TUN's Read side) the same query is answered:
	// the injected answer is the only thing written to the OS.
	if !res.Outbound(udpPacket(self.Addr(), svc, 40000, 53, dnsQuery(t, 2, "a.lochness.internal.", dnsmessage.TypeA))) {
		t.Fatal("the host's query was not taken")
	}
	if err := f.Inject([]byte{0x45}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(answers) != 1 || osTUN.writes != 1 {
		t.Fatalf("host query: %d answers, %d writes", len(answers), osTUN.writes)
	}
}

// udpPacket is an IPv4 UDP packet (checksums left zero: no receiver here
// checks them).
func udpPacket(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	p := make([]byte, 28+len(payload))
	p[0], p[8], p[9] = 0x45, 64, 17
	p[2], p[3] = byte(len(p)>>8), byte(len(p))
	s, d := src.As4(), dst.As4()
	copy(p[12:16], s[:])
	copy(p[16:20], d[:])
	p[20], p[21], p[22], p[23] = byte(sport>>8), byte(sport), byte(dport>>8), byte(dport)
	p[24], p[25] = byte((8+len(payload))>>8), byte(8+len(payload))
	copy(p[28:], payload)
	return p
}

// DW-5.8: the iOS bridge node runs the resolver with no OSConfigurator:
// a query for <peer>.<suffix> written to its TUN is answered on the TUN,
// and ServiceAddr/32 reaches nesettings as an included route.
func TestP3_DW_5_8_BridgeAnswersQuery(t *testing.T) {
	c := Start(t, Options{Nodes: 1})
	bn := newBridgeNode(t, c)
	h := bn.start(c.URL, `,"auth_key":"`+c.AuthKey+`"`)
	st := bn.waitRunning(h, 1)
	svc := serviceAddr(t, c)
	self, peer := v4(t, st.Self.Addresses), st.Peers[0]
	poll.Until(t, 10*time.Second, "the service route in apply_settings", func() bool {
		bn.host.mu.Lock()
		defer bn.host.mu.Unlock()
		for _, js := range bn.host.applies {
			var s struct {
				IncludedRoutes []netip.Prefix `json:"included_routes"`
			}
			if json.Unmarshal([]byte(js), &s) == nil && slices.Contains(s.IncludedRoutes, netip.PrefixFrom(svc, 32)) {
				return true
			}
		}
		return false
	}, func() string { bn.host.mu.Lock(); defer bn.host.mu.Unlock(); return fmt.Sprint(bn.host.applies) })
	tunDev := bn.tuns.current()
	q := dnsQuery(t, 0x4242, peer.Name+".lochness.internal.", dnsmessage.TypeA)
	deadline := time.After(10 * time.Second)
	select {
	case tunDev.ch.Outbound <- udpPacket(self, svc, 40001, 53, q):
	case <-deadline:
		t.Fatal("the bridge's TUN read no packet")
	}
	for {
		select {
		case p := <-tunDev.replies:
			if len(p) < 28 || p[9] != 17 || netip.AddrFrom4([4]byte(p[12:16])) != svc {
				continue
			}
			rcode, got := dnsAnswers(t, p[28:])
			if want := addrsOf(peer.Addresses)[:1]; rcode != dnsmessage.RCodeSuccess || !slices.Equal(got, want) {
				t.Fatalf("answer %v %v, want %v", rcode, got, want)
			}
			return
		case <-deadline:
			t.Fatal("no DNS answer on the bridge's TUN")
		}
	}
}
