package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/core"
)

var (
	svcAddr = netip.MustParseAddr("100.127.255.254")
	self4   = netip.MustParseAddr("100.64.0.1")
	self6   = netip.MustParseAddr("fd7a::1")
	peerB4  = netip.MustParseAddr("100.64.0.2")
	peerB6  = netip.MustParseAddr("fd7a::2")
	selfPfx = []netip.Prefix{netip.PrefixFrom(self4, 32), netip.PrefixFrom(self6, 128)}
)

func testConfig() *wire.DNSConfig {
	return &wire.DNSConfig{Suffix: "lochness.internal", ServiceAddr: svcAddr, SearchDomains: []string{"lochness.internal"},
		Records: map[string][]netip.Addr{
			"nodea.lochness.internal":  {self4, self6},
			"nodeb.lochness.internal":  {peerB4, peerB6},
			"v4only.lochness.internal": {netip.MustParseAddr("100.64.0.3")},
		}}
}

// rig is a resolver whose injected answers arrive on out.
type rig struct {
	r    *Resolver
	out  chan []byte
	logs logtest.Recorder
	fail error // Inject fails with it
	mu   sync.Mutex
}

func newRig(t *testing.T, o Options) *rig {
	g := &rig{out: make(chan []byte, 256)}
	o.Inject = func(p []byte) error {
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.fail != nil {
			return g.fail
		}
		g.out <- slices.Clone(p)
		return nil
	}
	if o.Logf == nil {
		o.Logf = g.logs.Logf
	}
	g.r = New(o)
	t.Cleanup(func() {
		if err := g.r.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	if err := g.r.SetDNS(t.Context(), testConfig(), selfPfx, core.ExitDNS{}); err != nil {
		t.Fatal(err)
	}
	return g
}

type qopt struct {
	id     uint16
	class  dnsmessage.Class
	edns   int // OPT record with this UDP size; 0 = none
	opcode dnsmessage.OpCode
}

// queryMsg is a query for name and type.
func queryMsg(t testing.TB, name string, typ dnsmessage.Type, o qopt) []byte {
	if o.class == 0 {
		o.class = dnsmessage.ClassINET
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: o.id, RecursionDesired: true, OpCode: o.opcode})
	must(t, b.StartQuestions())
	must(t, b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: typ, Class: o.class}))
	if o.edns > 0 {
		var rh dnsmessage.ResourceHeader
		must(t, rh.SetEDNS0(o.edns, dnsmessage.RCodeSuccess, false))
		must(t, b.StartAdditionals())
		must(t, b.OPTResource(rh, dnsmessage.OPTResource{}))
	}
	msg, err := b.Finish()
	must(t, err)
	return msg
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// ask sends msg from self4:40000 to the service address and returns the
// parsed answer (zero Message, false when nothing came within limit).
func (g *rig) ask(t *testing.T, msg []byte, limit time.Duration) (dnsmessage.Message, int, bool) {
	t.Helper()
	if !g.r.Outbound(buildUDP4(self4, svcAddr, 40000, dnsPort, msg)) {
		t.Fatal("Outbound did not take a query to the service address")
	}
	select {
	case pkt := <-g.out:
		p, ok := parseUDP4(pkt)
		if !ok || p.src != svcAddr || p.dst != self4 || p.sport != dnsPort || p.dport != 40000 || !checksumsOK(pkt) {
			t.Fatalf("answer packet %+v (checksums ok %v)", p, checksumsOK(pkt))
		}
		var m dnsmessage.Message
		must(t, m.Unpack(p.payload))
		return m, len(p.payload), true
	case <-time.After(limit):
		return dnsmessage.Message{}, 0, false
	}
}

func (g *rig) mustAsk(t *testing.T, msg []byte) dnsmessage.Message {
	t.Helper()
	m, _, ok := g.ask(t, msg, 10*time.Second)
	if !ok {
		t.Fatal("no answer")
	}
	return m
}

// checksumsOK verifies the IPv4 header and UDP checksums of pkt.
func checksumsOK(pkt []byte) bool {
	u := pkt[20:]
	return fold(sum(0, pkt[:20])) == 0xffff && fold(sum(sum(0, pkt[12:20]), u)+protoUDP+uint32(len(u))) == 0xffff
}

func addrsOf(m dnsmessage.Message) []netip.Addr {
	var out []netip.Addr
	for _, a := range m.Answers {
		switch b := a.Body.(type) {
		case *dnsmessage.AResource:
			out = append(out, netip.AddrFrom4(b.A))
		case *dnsmessage.AAAAResource:
			out = append(out, netip.AddrFrom16(b.AAAA))
		}
	}
	return out
}

// DW-5.2: A and AAAA for a tailnet name (case-insensitive, short or
// full), NODATA for a type it does not have, NXDOMAIN for an unknown name
// under the suffix, NOERROR for the suffix itself, REFUSED for another
// class; every local answer is authoritative and has TTL recordTTL.
func TestP3_DW_5_2_LocalAnswers(t *testing.T) {
	g := newRig(t, Options{})
	for _, c := range []struct {
		name  string
		typ   dnsmessage.Type
		class dnsmessage.Class
		rcode dnsmessage.RCode
		want  []netip.Addr
	}{
		{"nodeb.lochness.internal.", dnsmessage.TypeA, 0, dnsmessage.RCodeSuccess, []netip.Addr{peerB4}},
		{"NodeB.Lochness.Internal.", dnsmessage.TypeAAAA, 0, dnsmessage.RCodeSuccess, []netip.Addr{peerB6}},
		{"nodeb.", dnsmessage.TypeA, 0, dnsmessage.RCodeSuccess, []netip.Addr{peerB4}},
		{"v4only.lochness.internal.", dnsmessage.TypeAAAA, 0, dnsmessage.RCodeSuccess, nil},
		{"nodeb.lochness.internal.", dnsmessage.TypeMX, 0, dnsmessage.RCodeSuccess, nil},
		{"nobody.lochness.internal.", dnsmessage.TypeA, 0, dnsmessage.RCodeNameError, nil},
		{"a.b.lochness.internal.", dnsmessage.TypeA, 0, dnsmessage.RCodeNameError, nil},
		{"lochness.internal.", dnsmessage.TypeA, 0, dnsmessage.RCodeSuccess, nil},
		{"nodeb.lochness.internal.", dnsmessage.TypeA, dnsmessage.ClassCHAOS, dnsmessage.RCodeRefused, nil},
	} {
		m := g.mustAsk(t, queryMsg(t, c.name, c.typ, qopt{id: 77, class: c.class}))
		if m.ID != 77 || !m.Response || m.RCode != c.rcode || !slices.Equal(addrsOf(m), c.want) || len(m.Questions) != 1 ||
			!strings.EqualFold(m.Questions[0].Name.String(), c.name) || m.Authoritative != (c.rcode != dnsmessage.RCodeRefused) || !m.RecursionAvailable {
			t.Errorf("%s %v: %+v", c.name, c.typ, m)
		}
		for _, a := range m.Answers {
			if a.Header.TTL != recordTTL || !strings.EqualFold(a.Header.Name.String(), c.name) {
				t.Errorf("%s: answer header %+v", c.name, a.Header)
			}
		}
	}
	if st := g.r.Stats(); st.Answered != 9 {
		t.Fatalf("stats %+v", st)
	}
}

// DW-5.2: malformed queries never panic: no header is dropped, a broken
// or second question gets FORMERR, a response is dropped, another opcode
// gets NOTIMP; a broken IPv4 or UDP header to the service address is
// dropped.
func TestP3_DW_5_2_Malformed(t *testing.T) {
	g := newRig(t, Options{})
	good := queryMsg(t, "nodeb.lochness.internal.", dnsmessage.TypeA, qopt{id: 5})
	two := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 6})
	must(t, two.StartQuestions())
	for range 2 {
		must(t, two.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("nodeb.lochness.internal."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}))
	}
	twoMsg, err := two.Finish()
	must(t, err)
	resp := slices.Clone(good)
	resp[2] |= 0x80 // QR
	badAdditional := append(slices.Clone(queryMsg(t, "nodeb.lochness.internal.", dnsmessage.TypeA, qopt{id: 8})), 0xff)
	badAdditional[11] = 1 // ARCOUNT 1, then one stray byte
	// An OPT header whose data runs past the message.
	badOPT := queryMsg(t, "nodeb.lochness.internal.", dnsmessage.TypeA, qopt{id: 10, edns: 1232})
	badOPT[len(badOPT)-1] = 9 // RDLENGTH 9, no data
	badAnswer := slices.Clone(good)
	badAnswer[7] = 1 // ANCOUNT 1, nothing there
	for name, c := range map[string]struct {
		msg   []byte
		rcode dnsmessage.RCode
		drop  bool
	}{
		"short":          {good[:5], 0, true},
		"response":       {resp, 0, true},
		"no question":    {good[:12], dnsmessage.RCodeFormatError, false},
		"cut question":   {good[:20], dnsmessage.RCodeFormatError, false},
		"two questions":  {twoMsg, dnsmessage.RCodeFormatError, false},
		"bad answer":     {badAnswer, dnsmessage.RCodeFormatError, false},
		"bad additional": {badAdditional, dnsmessage.RCodeFormatError, false},
		"bad OPT data":   {badOPT, dnsmessage.RCodeFormatError, false},
		"opcode":         {queryMsg(t, "nodeb.lochness.internal.", dnsmessage.TypeA, qopt{id: 9, opcode: 2}), dnsmessage.RCodeNotImplemented, false},
	} {
		m, _, ok := g.ask(t, c.msg, 200*time.Millisecond)
		if c.drop != !ok || ok && (m.RCode != c.rcode || len(m.Answers) != 0) {
			t.Errorf("%s: answered %v, %+v", name, ok, m.Header)
		}
	}
	// IPv4/UDP problems: dropped, no answer.
	pkt := buildUDP4(self4, svcAddr, 40000, dnsPort, good)
	for name, p := range map[string][]byte{
		"bad ihl":     append([]byte{0x41}, pkt[1:]...),
		"long total":  append(append([]byte{}, pkt[:2]...), append([]byte{0xff, 0xff}, pkt[4:]...)...),
		"udp len":     setUDPLen(pkt, 7),
		"udp long":    setUDPLen(pkt, 2000),
		"cut udp":     cutIPv4(pkt, 24),
		"fragment":    append(append(append([]byte{}, pkt[:6]...), 0x20, 0), pkt[8:]...),
		"tcp":         append(append(append([]byte{}, pkt[:9]...), 6), pkt[10:]...),
		"port 54":     buildUDP4(self4, svcAddr, 40000, 54, good),
		"peer source": buildUDP4(peerB4, svcAddr, 40000, dnsPort, good),
	} {
		before := g.r.Stats().Dropped
		if !g.r.Outbound(p) || g.r.Stats().Dropped != before+1 {
			t.Errorf("%s: not taken and dropped", name)
		}
	}
	select {
	case a := <-g.out:
		t.Fatalf("answered a broken packet: %x", a)
	default:
	}
}

func setUDPLen(pkt []byte, n uint16) []byte {
	p := slices.Clone(pkt)
	p[24], p[25] = byte(n>>8), byte(n)
	return p
}

// cutIPv4 is pkt cut to n bytes with its total length saying so.
func cutIPv4(pkt []byte, n int) []byte {
	p := slices.Clone(pkt[:n])
	p[2], p[3] = byte(n>>8), byte(n)
	return p
}

// EDNS0: an answer carries an OPT record when the query did; a local
// answer bigger than the client takes is truncated (TC, no records).
func TestEDNSAndTruncation(t *testing.T) {
	g := newRig(t, Options{})
	m := g.mustAsk(t, queryMsg(t, "nodeb.lochness.internal.", dnsmessage.TypeA, qopt{edns: 4096}))
	if len(m.Additionals) != 1 || m.Additionals[0].Header.Type != dnsmessage.TypeOPT || m.Additionals[0].Header.Class != MaxUDPSize {
		t.Fatalf("EDNS answer additionals %+v", m.Additionals)
	}
	// A record set larger than 512 bytes (more addresses than a netmap
	// carries; built past Validate).
	big := testConfig()
	var many []netip.Addr
	for i := range 40 {
		many = append(many, netip.AddrFrom16([16]byte{0xfd, 15: byte(i)}))
	}
	big.Records["big.lochness.internal"] = many
	must(t, g.r.SetDNS(t.Context(), big, selfPfx, core.ExitDNS{}))
	m, n, _ := g.ask(t, queryMsg(t, "big.lochness.internal.", dnsmessage.TypeAAAA, qopt{}), 10*time.Second)
	if !m.Truncated || len(m.Answers) != 0 || n > minUDPSize {
		t.Fatalf("512-byte client: TC %v, %d answers, %d bytes", m.Truncated, len(m.Answers), n)
	}
	m, n, _ = g.ask(t, queryMsg(t, "big.lochness.internal.", dnsmessage.TypeAAAA, qopt{edns: 4096}), 10*time.Second)
	if m.Truncated || len(m.Answers) != 40 || n > MaxUDPSize {
		t.Fatalf("EDNS client: TC %v, %d answers, %d bytes", m.Truncated, len(m.Answers), n)
	}
	m, _, _ = g.ask(t, queryMsg(t, "big.lochness.internal.", dnsmessage.TypeAAAA, qopt{edns: 100}), 10*time.Second)
	if !m.Truncated { // an OPT size under 512 counts as 512
		t.Fatal("tiny EDNS size not truncated")
	}
}

// DW-5.3 (resolver half): a packet from a peer to the service address is
// taken and answered by nobody; other inbound packets pass on.
func TestP3_DW_5_3_PeerQueryDropped(t *testing.T) {
	g := newRig(t, Options{})
	q := buildUDP4(peerB4, svcAddr, 40000, dnsPort, queryMsg(t, "nodea.lochness.internal.", dnsmessage.TypeA, qopt{}))
	if !g.r.Inbound(q) || g.r.Stats().PeerDropped != 1 {
		t.Fatal("a peer's query to the service address was not dropped")
	}
	if g.r.Inbound(buildUDP4(peerB4, self4, 40000, dnsPort, []byte("x"))) || g.r.Inbound([]byte{0x60}) {
		t.Fatal("Inbound took a packet not addressed to the service address")
	}
	select {
	case a := <-g.out:
		t.Fatalf("answered a peer: %x", a)
	default:
	}
	// Off: nothing is the service's.
	must(t, g.r.SetDNS(t.Context(), nil, nil, core.ExitDNS{}))
	if g.r.Inbound(q) || g.r.Outbound(buildUDP4(self4, svcAddr, 1, dnsPort, nil)) {
		t.Fatal("an off resolver took a packet")
	}
}

// upstream is a fake resolver on a loopback UDP socket; answer builds its
// reply (nil = silence).
type upstream struct {
	conn   *net.UDPConn
	answer func(q []byte) [][]byte
	mu     sync.Mutex
	got    int
}

func newUpstream(t *testing.T, answer func(q []byte) [][]byte) *upstream {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(t, err)
	u := &upstream{conn: c, answer: answer}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			u.mu.Lock()
			u.got++
			u.mu.Unlock()
			for _, r := range u.answer(slices.Clone(buf[:n])) {
				c.WriteToUDP(r, from)
			}
		}
	}()
	t.Cleanup(func() {
		c.Close()
		<-done
	})
	return u
}

func (u *upstream) queries() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.got
}

// answerWith is an upstream reply to q: the same ID and question, rcode
// success and one A record, padded to pad bytes of TXT when pad > 0.
func answerWith(t testing.TB, q []byte, id uint16, a netip.Addr, pad int) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	must(t, err)
	qs, err := p.Question()
	must(t, err)
	if id == 0 {
		id = h.ID
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: true, RecursionAvailable: true})
	must(t, b.StartQuestions())
	must(t, b.Question(qs))
	must(t, b.StartAnswers())
	must(t, b.AResource(dnsmessage.ResourceHeader{Name: qs.Name, Class: dnsmessage.ClassINET, TTL: 30}, dnsmessage.AResource{A: a.As4()}))
	for ; pad > 0; pad -= 200 {
		must(t, b.TXTResource(dnsmessage.ResourceHeader{Name: qs.Name, Class: dnsmessage.ClassINET, TTL: 30}, dnsmessage.TXTResource{TXT: []string{strings.Repeat("x", 200)}}))
	}
	msg, err := b.Finish()
	must(t, err)
	return msg
}

// dialer sends every upstream query for an address in to to that fake
// upstream's socket (the resolver always asks port 53).
func dialer(to map[netip.Addr]*upstream, dials *[]string) func(ctx context.Context, network, address string) (net.Conn, error) {
	var mu sync.Mutex
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		mu.Lock()
		*dials = append(*dials, address)
		mu.Unlock()
		ap := netip.MustParseAddrPort(address)
		u, ok := to[ap.Addr()]
		if !ok || ap.Port() != dnsPort || network != "udp" {
			return nil, fmt.Errorf("no route to %s %s", network, address)
		}
		return (&net.Dialer{}).DialContext(ctx, network, u.conn.LocalAddr().String())
	}
}

var (
	up1 = netip.MustParseAddr("192.0.2.1")
	up2 = netip.MustParseAddr("192.0.2.2")
	ext = netip.MustParseAddr("203.0.113.7")
)

// Other names go to the upstreams: the DNSConfig's, else the host's (the
// service address itself never); a stray datagram with another ID is
// ignored; a failing or silent upstream is skipped for the next; nobody
// answering gives SERVFAIL; an answer larger than the client takes is
// truncated.
func TestForwarding(t *testing.T) {
	good := newUpstream(t, func(q []byte) [][]byte {
		return [][]byte{answerWith(t, q, 999, netip.MustParseAddr("192.0.2.99"), 0), answerWith(t, q, 0, ext, 0)}
	})
	big := newUpstream(t, func(q []byte) [][]byte { return [][]byte{answerWith(t, q, 0, ext, 1600)} })
	silent := newUpstream(t, func([]byte) [][]byte { return nil })
	var dials []string
	hosts := []netip.Addr{svcAddr, netip.AddrFrom16(svcAddr.As16()), up1} // review M2: ::ffff:<service> is the service too
	g := newRig(t, Options{Timeout: 200 * time.Millisecond, HostResolvers: func() []netip.Addr { return hosts },
		Dial: dialer(map[netip.Addr]*upstream{up1: good, up2: silent, ext: big}, &dials)})

	m := g.mustAsk(t, queryMsg(t, "example.com.", dnsmessage.TypeA, qopt{id: 4}))
	if m.RCode != dnsmessage.RCodeSuccess || !slices.Equal(addrsOf(m), []netip.Addr{ext}) || m.ID != 4 {
		t.Fatalf("forwarded answer %+v", m)
	}
	if !slices.Equal(dials, []string{"192.0.2.1:53"}) {
		t.Fatalf("dials %v (the service address must be skipped)", dials)
	}
	// The DNSConfig's upstreams win; silent and unroutable ones are
	// skipped, each failure logged at 1, 2, 4, ...
	cfg := testConfig()
	cfg.Upstreams = []netip.Addr{up2, netip.MustParseAddr("192.0.2.200"), up1}
	must(t, g.r.SetDNS(t.Context(), cfg, selfPfx, core.ExitDNS{}))
	dials = nil
	m = g.mustAsk(t, queryMsg(t, "example.com.", dnsmessage.TypeA, qopt{id: 5}))
	if !slices.Equal(addrsOf(m), []netip.Addr{ext}) || !slices.Equal(dials, []string{"192.0.2.2:53", "192.0.2.200:53", "192.0.2.1:53"}) {
		t.Fatalf("answer %+v, dials %v", m, dials)
	}
	if !g.logs.Has("dns: upstream 192.0.2.2: no matching answer within 200ms (failure 1)") || !g.logs.Has("dns: upstream 192.0.2.200: no route to udp 192.0.2.200:53 (failure 2)") ||
		!g.logs.Has("dns: upstreams answer again after 2 failures") {
		t.Fatalf("logs %q", g.logs.Lines())
	}
	// Nobody answers: SERVFAIL.
	cfg.Upstreams = []netip.Addr{up2}
	must(t, g.r.SetDNS(t.Context(), cfg, selfPfx, core.ExitDNS{}))
	if m := g.mustAsk(t, queryMsg(t, "example.com.", dnsmessage.TypeA, qopt{})); m.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("all silent: %+v", m.Header)
	}
	// A big answer is truncated for a 512-byte client, whole for EDNS.
	cfg.Upstreams = []netip.Addr{ext}
	must(t, g.r.SetDNS(t.Context(), cfg, selfPfx, core.ExitDNS{}))
	if m, n, _ := g.ask(t, queryMsg(t, "big.example.", dnsmessage.TypeA, qopt{}), 10*time.Second); !m.Truncated || n > minUDPSize {
		t.Fatalf("big answer: TC %v, %d bytes", m.Truncated, n)
	}
	if m, n, _ := g.ask(t, queryMsg(t, "big.example.", dnsmessage.TypeA, qopt{edns: 1232}), 10*time.Second); !m.Truncated || n > MaxUDPSize {
		t.Fatalf("big answer over 1232: TC %v, %d bytes", m.Truncated, n)
	}
	if st := g.r.Stats(); st.Forwarded != 4 || st.ServFail != 1 {
		t.Fatalf("stats %+v", st)
	}
	if silent.queries() == 0 || big.queries() != 2 {
		t.Fatalf("upstream queries: silent %d, big %d", silent.queries(), big.queries())
	}
}

// An upstream whose socket fails to write, or whose port is closed (the
// connected socket's read is refused), is skipped like a silent one.
func TestUpstreamSocketErrors(t *testing.T) {
	closed, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(t, err)
	refused := closed.LocalAddr().String()
	closed.Close()
	g := newRig(t, Options{Timeout: 5 * time.Second, HostResolvers: func() []netip.Addr { return []netip.Addr{up1, up2} },
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address == "192.0.2.1:53" {
				a, b := net.Pipe()
				b.Close()
				return a, nil
			}
			return (&net.Dialer{}).DialContext(ctx, network, refused)
		}})
	if m := g.mustAsk(t, queryMsg(t, "example.com.", dnsmessage.TypeA, qopt{})); m.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("%+v", m.Header)
	}
	if !g.logs.Has("dns: upstream 192.0.2.1: io: read/write on closed pipe (failure 1)") || !g.logs.Has("dns: upstream 192.0.2.2: read udp") {
		t.Fatalf("logs %q", g.logs.Lines())
	}
}

// No upstream at all (iOS: no HostResolvers, none configured): SERVFAIL.
func TestNoUpstreams(t *testing.T) {
	g := newRig(t, Options{})
	if m := g.mustAsk(t, queryMsg(t, "example.com.", dnsmessage.TypeA, qopt{})); m.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("%+v", m.Header)
	}
}

// fitUpstream ignores answers that do not match the query.
func TestFitUpstream(t *testing.T) {
	qmsg := queryMsg(t, "example.com.", dnsmessage.TypeA, qopt{id: 3})
	qq, ok, formErr := parseQuery(qmsg)
	if !ok || formErr {
		t.Fatal("query did not parse")
	}
	other := func(name string, typ dnsmessage.Type) []byte {
		return answerWith(t, queryMsg(t, name, typ, qopt{id: 3}), 0, ext, 0)
	}
	for name, resp := range map[string][]byte{
		"garbage":    {1, 2},
		"query":      qmsg,
		"other ID":   answerWith(t, qmsg, 4, ext, 0),
		"other name": other("example.org.", dnsmessage.TypeA),
		"other type": other("example.com.", dnsmessage.TypeAAAA),
		"no question": func() []byte {
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 3, Response: true})
			msg, err := b.Finish()
			must(t, err)
			return msg
		}(),
	} {
		if _, ok := fitUpstream(qq, resp); ok {
			t.Errorf("%s accepted", name)
		}
	}
	if _, ok := fitUpstream(qq, other("EXAMPLE.com.", dnsmessage.TypeA)); !ok {
		t.Error("a case-changed name (0x20) was refused")
	}
}

// MaxInFlight forwards at once: the next query is dropped (Busy); Close
// ends the forwards in flight and waits for them.
func TestForwardBoundAndClose(t *testing.T) {
	silent := newUpstream(t, func([]byte) [][]byte { return nil })
	var dials []string
	g := newRig(t, Options{Timeout: time.Minute, HostResolvers: func() []netip.Addr { return []netip.Addr{up2} },
		Dial: dialer(map[netip.Addr]*upstream{up2: silent}, &dials)})
	for i := range MaxInFlight + 1 {
		g.r.Outbound(buildUDP4(self4, svcAddr, 40000, dnsPort, queryMsg(t, "example.com.", dnsmessage.TypeA, qopt{id: uint16(i)})))
	}
	if st := g.r.Stats(); st.Busy != 1 {
		t.Fatalf("stats %+v", st)
	}
	start := time.Now()
	must(t, g.r.Close())
	if time.Since(start) > 10*time.Second {
		t.Fatal("Close waited for the upstream timeout")
	}
	// Review minor 6: the forwards cut short by Close neither count a
	// SERVFAIL nor write one into the closing TUN.
	if st := g.r.Stats(); st.ServFail != 0 || len(g.out) != 0 {
		t.Fatalf("after Close: stats %+v, %d answers written", st, len(g.out))
	}
	// Closed: queries are dropped, SetDNS refused.
	g.r.forward(g.r.cfgForTest(), udp4{}, query{}, nil)
	if st := g.r.Stats(); st.Dropped != 1 {
		t.Fatalf("forward after Close: %+v", st)
	}
	if err := g.r.SetDNS(t.Context(), testConfig(), selfPfx, core.ExitDNS{}); !errors.Is(err, errClosed) {
		t.Fatalf("SetDNS after Close: %v", err)
	}
}

func (r *Resolver) cfgForTest() *config { return newConfig(testConfig(), selfPfx, core.ExitDNS{}) }

// Answers the TUN does not take are counted and logged at 1, 2, 4, ...
// and their recovery logged once.
func TestInjectFailures(t *testing.T) {
	g := newRig(t, Options{})
	g.fail = errors.New("tun gone")
	q := buildUDP4(self4, svcAddr, 40000, dnsPort, queryMsg(t, "nodeb.lochness.internal.", dnsmessage.TypeA, qopt{}))
	for range 3 {
		g.r.Outbound(q)
	}
	g.fail = nil
	g.r.Outbound(q)
	<-g.out
	if st := g.r.Stats(); st.InjectFails != 3 || !g.logs.Has("dns: writing an answer to 100.64.0.1: tun gone (failure 2)") ||
		g.logs.Has("(failure 3)") || !g.logs.Has("dns: writing answers works again after 3 failures") {
		t.Fatalf("stats %+v, logs %q", st, g.logs.Lines())
	}
	// A nil answer (a builder failure) is dropped.
	before := g.r.Stats().Dropped
	g.r.reply(udp4{}, nil)
	g.r.exitAnswer(udp4{}, nil) // review minor 14: an exit node's too, never injected
	if st := g.r.Stats(); st.Dropped != before+2 || st.ExitServed != 0 {
		t.Fatalf("a nil answer was not dropped: %+v", st)
	}
}

func TestBuildFailure(t *testing.T) {
	// A question name the parser never produces (no trailing dot) does
	// not pack: nil, dropped by the caller.
	c := newConfig(testConfig(), selfPfx, core.ExitDNS{})
	if b := c.answerLocal(query{q: dnsmessage.Question{Name: dnsmessage.Name{Length: 3, Data: [255]byte{'a', 'b', 'c'}}}}, "nodeb.lochness.internal"); b != nil {
		t.Fatalf("answer with a bad name = %x", b)
	}
}

// fakeOS records Set and Restore.
type fakeOS struct {
	mu              sync.Mutex
	sets            []OSConfig
	restores        int
	setErr, restErr error
}

func (f *fakeOS) Set(_ context.Context, c OSConfig) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sets = append(f.sets, c)
	return f.setErr
}

func (f *fakeOS) Restore(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.restores++
	return f.restErr
}

// SetDNS points the OS at the service address (once per change), turns
// it back on nil and on Close, retries a failed Set, and reports a failed
// Restore; with a nil OSConfigurator it only answers (DW-5.4).
func TestP3_DW_5_4_OSConfiguration(t *testing.T) {
	os := &fakeOS{}
	r := New(Options{OS: os, Inject: func([]byte) error { return nil }})
	ctx := t.Context()
	must(t, r.SetDNS(ctx, testConfig(), selfPfx, core.ExitDNS{}))
	must(t, r.SetDNS(ctx, testConfig(), selfPfx, core.ExitDNS{}))
	want := OSConfig{Nameservers: []netip.Addr{svcAddr}, MatchDomains: []string{"lochness.internal"}, SearchDomains: []string{"lochness.internal"}}
	if len(os.sets) != 1 || !os.sets[0].equal(want) {
		t.Fatalf("sets %+v", os.sets)
	}
	os.setErr = errors.New("read-only /etc")
	moved := testConfig()
	moved.ServiceAddr = netip.MustParseAddr("10.0.0.53")
	if err := r.SetDNS(ctx, moved, selfPfx, core.ExitDNS{}); err == nil || !strings.Contains(err.Error(), "dns: pointing the OS resolver at 10.0.0.53: read-only /etc") {
		t.Fatalf("failing Set: %v", err)
	}
	os.setErr = nil
	must(t, r.SetDNS(ctx, moved, selfPfx, core.ExitDNS{})) // retried
	if len(os.sets) != 3 {
		t.Fatalf("sets %d", len(os.sets))
	}
	os.restErr = errors.New("busy")
	if err := r.SetDNS(ctx, nil, nil, core.ExitDNS{}); err == nil || !strings.Contains(err.Error(), "dns: restoring the OS resolver configuration: busy") {
		t.Fatalf("failing Restore: %v", err)
	}
	os.restErr = nil
	must(t, r.SetDNS(ctx, nil, nil, core.ExitDNS{}))
	must(t, r.SetDNS(ctx, nil, nil, core.ExitDNS{})) // nothing to restore
	if os.restores != 2 {
		t.Fatalf("restores %d", os.restores)
	}
	must(t, r.SetDNS(ctx, testConfig(), selfPfx, core.ExitDNS{}))
	must(t, r.Close())
	must(t, r.Close())
	if os.restores != 3 {
		t.Fatalf("Close restored %d times in all", os.restores)
	}
	// A nil OSConfigurator: the resolver answers, SetDNS and Close succeed.
	g := newRig(t, Options{})
	if m := g.mustAsk(t, queryMsg(t, "nodeb.lochness.internal.", dnsmessage.TypeA, qopt{})); !slices.Equal(addrsOf(m), []netip.Addr{peerB4}) {
		t.Fatalf("nil OS: %+v", m)
	}
	must(t, g.r.SetDNS(ctx, nil, nil, core.ExitDNS{}))
}

func TestPacketHelpers(t *testing.T) {
	p := buildUDP4(self4, svcAddr, 1, 2, []byte{1, 2, 3})
	if !checksumsOK(p) {
		t.Fatal("bad checksums")
	}
	if fold(0x1ffff) != 1 || sum(0, []byte{1}) != 0x100 {
		t.Fatal("sum/fold")
	}
	// A UDP checksum that sums to 0 is sent as 0xffff.
	for i := range 65536 {
		p := buildUDP4(self4, svcAddr, uint16(i), 53, nil)
		if p[26] == 0 && p[27] == 0 {
			t.Fatal("UDP checksum 0 sent")
		}
	}
	for name, pkt := range map[string][]byte{"short": {0x45}, "v6": make([]byte, 40)} {
		if _, ok := parseUDP4(pkt); ok {
			t.Errorf("%s parsed", name)
		}
	}
	if p, ok := parseUDP4(append(buildUDP4(self4, svcAddr, 1, 2, []byte{9}), 0xee)); !ok || !slices.Equal(p.payload, []byte{9}) {
		t.Fatal("trailing bytes after the total length are not ignored")
	}
}

// FuzzP3_DW_5_2_Outbound feeds arbitrary bytes as a query payload and as
// a whole packet to the service address: no input may panic, and an
// answer is always a well-formed packet to the sender.
func FuzzP3_DW_5_2_Outbound(f *testing.F) {
	for _, s := range [][]byte{queryMsg(f, "nodeb.lochness.internal.", dnsmessage.TypeA, qopt{edns: 1232}), queryMsg(f, "x.", dnsmessage.TypeAAAA, qopt{}), {}, {0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0}} {
		f.Add(s, true)
		f.Add(buildUDP4(self4, svcAddr, 1, 53, s), false)
	}
	r := New(Options{Inject: func(pkt []byte) error {
		if p, ok := parseUDP4(pkt); !ok || p.src != svcAddr || !checksumsOK(pkt) || len(p.payload) > MaxUDPSize {
			panic(fmt.Sprintf("bad answer packet %x", pkt))
		}
		return nil
	}})
	if err := r.SetDNS(context.Background(), testConfig(), selfPfx, core.ExitDNS{}); err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, b []byte, payload bool) {
		if payload {
			b = buildUDP4(self4, svcAddr, 40000, dnsPort, b)
		} else if len(b) >= 20 {
			copy(b[16:20], svcAddr.AsSlice())
		}
		r.Outbound(b)
		r.Inbound(b)
	})
}

// Packets not addressed to the service address cost a load and a few
// compares: nothing is allocated (they are every packet the host sends).
func TestOtherPacketsAllocateNothing(t *testing.T) {
	r := New(Options{Inject: func([]byte) error { return nil }})
	must(t, r.SetDNS(t.Context(), testConfig(), selfPfx, core.ExitDNS{}))
	pkt := buildUDP4(self4, peerB4, 40000, 443, make([]byte, 1200))
	if n := testing.AllocsPerRun(1000, func() { r.Outbound(pkt); r.Inbound(pkt) }); n != 0 {
		t.Fatalf("%v allocs per packet", n)
	}
}

func BenchmarkOutboundOtherPacket(b *testing.B) {
	r := New(Options{Inject: func([]byte) error { return nil }})
	must(b, r.SetDNS(context.Background(), testConfig(), selfPfx, core.ExitDNS{}))
	pkt := buildUDP4(self4, peerB4, 40000, 443, make([]byte, 1200))
	b.ReportAllocs()
	for b.Loop() {
		r.Outbound(pkt)
	}
}
