package packetfilter

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/core"
)

// offset is wireguard-go's MessageTransportOffsetContent (the headroom
// before each packet in Write's buffers).
const offset = 16

const (
	self4  = "100.64.0.1"
	self6  = "fd7a::1"
	peerA  = "100.64.0.2"
	peerB  = "100.64.0.3"
	peerA6 = "fd7a::2"
)

var self = []netip.Prefix{netip.MustParsePrefix(self4 + "/32"), netip.MustParsePrefix(self6 + "/128")}

// fakeTUN serves queued packets to Read and records Write.
type fakeTUN struct {
	mu       sync.Mutex
	in       [][]byte // what Read returns next, one batch
	readErr  error
	writes   [][]byte // each written packet (from offset), copied
	writeErr error
	writeN   int // packets Write reports written on error
	calls    int // Write calls
	closed   bool
}

func (t *fakeTUN) File() *os.File           { return nil }
func (t *fakeTUN) MTU() (int, error)        { return 1280, nil }
func (t *fakeTUN) Name() (string, error)    { return "fake", nil }
func (t *fakeTUN) Events() <-chan tun.Event { return nil }
func (t *fakeTUN) BatchSize() int           { return 8 }
func (t *fakeTUN) Close() error             { t.closed = true; return nil }
func (t *fakeTUN) Read(bufs [][]byte, sizes []int, off int) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for i, p := range t.in {
		if i >= len(bufs) {
			break
		}
		sizes[i] = copy(bufs[i][off:], p)
		n++
	}
	t.in = nil
	return n, t.readErr
}
func (t *fakeTUN) Write(bufs [][]byte, off int) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.calls++
	if t.writeErr != nil {
		return t.writeN, t.writeErr
	}
	for _, b := range bufs {
		t.writes = append(t.writes, slices.Clone(b[min(off, len(b)):]))
	}
	return len(bufs), nil
}

// Packet builders (headers only, no checksums).

func ip4(src, dst string, proto byte, frag uint16, l4 []byte) []byte {
	b := make([]byte, 20, 20+len(l4))
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(20+len(l4)))
	binary.BigEndian.PutUint16(b[6:8], frag)
	b[9] = proto
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(b[12:16], s[:])
	copy(b[16:20], d[:])
	return append(b, l4...)
}

func ip6(src, dst string, proto byte, l4 []byte) []byte {
	b := make([]byte, 40, 40+len(l4))
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:6], uint16(len(l4)))
	b[6] = proto
	s, d := netip.MustParseAddr(src).As16(), netip.MustParseAddr(dst).As16()
	copy(b[8:24], s[:])
	copy(b[24:40], d[:])
	return append(b, l4...)
}

func tcp(sport, dport uint16, flags byte) []byte {
	b := make([]byte, 20)
	binary.BigEndian.PutUint16(b[0:2], sport)
	binary.BigEndian.PutUint16(b[2:4], dport)
	b[13] = flags
	return b
}

func udp(sport, dport uint16) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint16(b[0:2], sport)
	binary.BigEndian.PutUint16(b[2:4], dport)
	return b
}

const (
	syn = 0x02
	ack = 0x10
)

// bufs puts each packet behind offset bytes of headroom, as wireguard-go
// does.
func bufs(pkts ...[]byte) [][]byte {
	out := make([][]byte, len(pkts))
	for i, p := range pkts {
		out[i] = append(make([]byte, offset), p...)
	}
	return out
}

// tcpRule allows src to this node's IPv4 and IPv6 addresses on TCP port.
func tcpRule(port uint16, src ...string) wire.FilterRule {
	r := wire.FilterRule{Proto: []int{6}}
	for _, s := range src {
		r.SrcPrefixes = append(r.SrcPrefixes, netip.MustParsePrefix(s))
	}
	for _, p := range self {
		r.Dsts = append(r.Dsts, wire.NetPortRange{Net: p, Ports: wire.PortRange{First: port, Last: port}})
	}
	return r
}

func enforce(rs ...wire.FilterRule) core.FilterSpec { return core.FilterSpec{Enforce: true, Rules: rs} }

// write sends pkts through w.Write and returns the packets the TUN got.
func write(t *testing.T, w tun.Device, dev *fakeTUN, pkts ...[]byte) [][]byte {
	t.Helper()
	before := len(dev.writes)
	n, err := w.Write(bufs(pkts...), offset)
	if err != nil || n != len(pkts) {
		t.Fatalf("Write = %d, %v; want %d, nil", n, err, len(pkts))
	}
	return dev.writes[before:]
}

// read queues pkts as packets from the OS and reads them through w.
func read(t *testing.T, w tun.Device, dev *fakeTUN, pkts ...[]byte) []int {
	t.Helper()
	dev.in = pkts
	b := make([][]byte, 8)
	for i := range b {
		b[i] = make([]byte, offset+1500)
	}
	sizes := make([]int, 8)
	n, err := w.Read(b, sizes, offset)
	if err != nil || n != len(pkts) {
		t.Fatalf("Read = %d, %v", n, err)
	}
	return sizes[:n]
}

// DW-4.8: a new Filter, and the zero FilterSpec (Down, static peers),
// pass every packet, even malformed ones; an enforced spec with no rules
// denies all inbound (counted).
func TestP3_DW_4_8_PassAllAndDenyAll(t *testing.T) {
	f := New(Options{})
	dev := &fakeTUN{}
	w := f.Wrap(dev)
	pkts := [][]byte{ip4(peerA, self4, 6, 0, tcp(1, 22, syn)), {0xff}, ip6(peerA6, self6, 17, udp(1, 2))}
	if got := write(t, w, dev, pkts...); len(got) != 3 {
		t.Fatalf("pass all wrote %d of 3", len(got))
	}
	f.SetRules(enforce(), self)
	if got := write(t, w, dev, pkts...); len(got) != 0 {
		t.Fatalf("deny all wrote %d", len(got))
	}
	if s := f.Stats(); s.Dropped != 3 || s.DroppedDenied != 2 || s.DroppedMalformed != 1 {
		t.Fatalf("stats %+v", s)
	}
	f.SetRules(core.FilterSpec{}, nil)
	if got := write(t, w, dev, pkts...); len(got) != 3 {
		t.Fatalf("the zero spec wrote %d of 3", len(got))
	}
	if s := f.Stats(); s.MaxFlows != DefaultMaxFlows || s.Flows != 0 {
		t.Fatalf("stats %+v", s)
	}
}

// DW-4.1 (unit): with a policy allowing A->B:22 only, B's filter passes
// A's SYN to 22 and drops one to 80; A's filter (no rule for B) drops a
// SYN from B and passes B's replies on 22.
func TestP3_DW_4_1_OneWayPortRule(t *testing.T) {
	bNode := New(Options{})
	bNode.SetRules(enforce(tcpRule(22, peerA+"/32")), self) // the node at self4 plays B
	devB := &fakeTUN{}
	wB := bNode.Wrap(devB)
	if got := write(t, wB, devB, ip4(peerA, self4, 6, 0, tcp(40000, 22, syn))); len(got) != 1 {
		t.Fatal("A's SYN to B:22 dropped")
	}
	if got := write(t, wB, devB, ip4(peerA, self4, 6, 0, tcp(40000, 80, syn))); len(got) != 0 {
		t.Fatal("A's SYN to B:80 passed")
	}
	aNode := New(Options{})
	aNode.SetRules(enforce(), self) // A is granted nothing inbound
	devA := &fakeTUN{}
	wA := aNode.Wrap(devA)
	if got := write(t, wA, devA, ip4(peerB, self4, 6, 0, tcp(40000, 22, syn))); len(got) != 0 {
		t.Fatal("B initiated to A")
	}
	if got := write(t, wA, devA, ip4(peerB, self4, 6, 0, tcp(22, 40000, syn|ack)), ip4(peerB, self4, 6, 0, tcp(22, 40000, ack))); len(got) != 2 {
		t.Fatalf("B's replies: %d of 2 passed", len(got))
	}
}

// Read records UDP flows while enforcing, so their replies pass; a reply
// to a flow nobody started is dropped. A re-wrapped TUN (an address
// change) keeps the rules and drops the flows.
func TestUDPRepliesAndRewrap(t *testing.T) {
	f := New(Options{MaxFlows: 4})
	f.SetRules(enforce(tcpRule(22, peerA+"/32")), self)
	dev := &fakeTUN{}
	w := f.Wrap(dev)
	read(t, w, dev, ip4(self4, peerA, 17, 0, udp(5000, 53)), ip6(self6, peerA6, 17, udp(5000, 53)), []byte{0x45}, nil)
	if s := f.Stats(); s.Flows != 2 {
		t.Fatalf("flows %d, want 2", s.Flows)
	}
	got := write(t, w, dev, ip4(peerA, self4, 17, 0, udp(53, 5000)), ip6(peerA6, self6, 17, udp(53, 5000)), ip4(peerA, self4, 17, 0, udp(53, 5001)))
	if len(got) != 2 {
		t.Fatalf("%d replies passed, want 2", len(got))
	}
	dev2 := &fakeTUN{}
	w2 := f.Wrap(dev2)
	if s := f.Stats(); s.Flows != 0 {
		t.Fatalf("a new TUN kept %d flows", s.Flows)
	}
	if got := write(t, w2, dev2, ip4(peerA, self4, 17, 0, udp(53, 5000))); len(got) != 0 {
		t.Fatal("a flow of the old TUN answered on the new one")
	}
	if got := write(t, w2, dev2, ip4(peerA, self4, 6, 0, tcp(1, 22, syn))); len(got) != 1 {
		t.Fatal("the rules did not survive the re-wrap")
	}
	// Not enforcing: Read records nothing.
	f.SetRules(core.FilterSpec{}, nil)
	read(t, w2, dev2, ip4(self4, peerA, 17, 0, udp(6000, 53)))
	if s := f.Stats(); s.Flows != 0 {
		t.Fatal("a flow recorded while passing all")
	}
	if err := w2.Close(); err != nil || !dev2.closed {
		t.Fatal("Close did not reach the TUN")
	}
}

// Write keeps the accepted packets in order behind their offset, skips
// the OS write when every packet is dropped, counts dropped packets as
// written, and passes the OS's error through. Out-of-bounds buffers and
// later fragments are counted.
func TestWriteMechanics(t *testing.T) {
	f := New(Options{})
	f.SetRules(enforce(tcpRule(22, peerA+"/32")), self)
	dev := &fakeTUN{}
	w := f.Wrap(dev)
	ok1, ok2 := ip4(peerA, self4, 6, 0, tcp(1, 22, syn)), ip4(peerB, self4, 6, 0, tcp(1, 2, ack))
	got := write(t, w, dev, ip4(peerB, self4, 6, 0, tcp(1, 22, syn)), ok1, ip4(peerA, self4, 17, 0x0003, nil), ok2)
	if len(got) != 2 || !slices.Equal(got[0], ok1) || !slices.Equal(got[1], ok2) {
		t.Fatalf("wrote %x", got)
	}
	calls := dev.calls
	if n, err := w.Write([][]byte{make([]byte, 4)}, offset); n != 1 || err != nil || dev.calls != calls {
		t.Fatalf("all dropped: %d %v, OS writes %d->%d", n, err, calls, dev.calls)
	}
	if s := f.Stats(); s.DroppedDenied != 1 || s.DroppedFragment != 1 || s.DroppedMalformed != 1 || s.Dropped != 3 {
		t.Fatalf("stats %+v", s)
	}
	boom := errors.New("boom")
	dev.writeErr, dev.writeN = boom, 0
	if n, err := w.Write(bufs(ok1), offset); !errors.Is(err, boom) || n != 0 {
		t.Fatalf("OS error: %d %v", n, err)
	}
	f.SetRules(core.FilterSpec{}, nil)
	if n, err := w.Write(bufs(ok1), offset); !errors.Is(err, boom) || n != 0 {
		t.Fatalf("pass-through OS error: %d %v", n, err)
	}
}

// Read passes the OS's error and an empty read through.
func TestReadErrors(t *testing.T) {
	f := New(Options{LocalService: &svc{}})
	f.SetRules(enforce(), self)
	boom := errors.New("boom")
	dev := &fakeTUN{readErr: boom}
	w := f.Wrap(dev)
	if n, err := w.Read(make([][]byte, 1), make([]int, 1), offset); n != 0 || !errors.Is(err, boom) {
		t.Fatalf("Read = %d, %v", n, err)
	}
}

// svc is a LocalService taking packets to port 53 and recording them.
type svc struct {
	mu      sync.Mutex
	out, in int
}

func dport(pkt []byte) uint16 {
	if len(pkt) < 24 || pkt[0]>>4 != 4 {
		return 0
	}
	return binary.BigEndian.Uint16(pkt[22:24])
}

func (s *svc) Outbound(pkt []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if dport(pkt) == 53 {
		s.out++
		return true
	}
	return false
}

func (s *svc) Inbound(pkt []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if dport(pkt) == 53 {
		s.in++
		return true
	}
	return false
}

// The LocalService takes packets in both directions, enforcing or not: a
// taken outbound packet's size becomes 0 (wireguard-go skips it) and
// records no flow; a taken inbound packet never reaches the OS; inbound
// it sees only packets the filter accepted.
func TestLocalService(t *testing.T) {
	s := &svc{}
	f := New(Options{LocalService: s})
	dev := &fakeTUN{}
	w := f.Wrap(dev)
	for _, enforcing := range []bool{false, true} {
		spec := core.FilterSpec{}
		if enforcing {
			spec = enforce(wire.FilterRule{SrcPrefixes: []netip.Prefix{netip.MustParsePrefix(peerA + "/32")},
				Dsts: []wire.NetPortRange{{Net: self[0], Ports: wire.PortRange{First: 0, Last: 65535}}}, Proto: []int{17}})
		}
		f.SetRules(spec, self)
		sizes := read(t, w, dev, ip4(self4, peerA, 17, 0, udp(5000, 53)), ip4(self4, peerA, 17, 0, udp(5000, 54)))
		if sizes[0] != 0 || sizes[1] == 0 {
			t.Fatalf("enforcing %v: sizes %v", enforcing, sizes)
		}
		got := write(t, w, dev, ip4(peerA, self4, 17, 0, udp(1, 53)), ip4(peerA, self4, 17, 0, udp(1, 54)), ip4(peerB, self4, 17, 0, udp(1, 53)))
		want := 1 // the port-54 packet; the service takes peerA's (and, passing all, peerB's) port-53 packet
		if len(got) != want || dport(got[0]) != 54 {
			t.Fatalf("enforcing %v: wrote %d packets", enforcing, len(got))
		}
	}
	if s.out != 2 || s.in != 3 || f.Stats().Consumed != 5 { // enforcing, peerB's port-53 packet is dropped before the service sees it
		t.Fatalf("service out %d in %d, consumed %d", s.out, s.in, f.Stats().Consumed)
	}
	if f.Stats().Flows != 1 { // the port-54 packet, while enforcing
		t.Fatalf("flows %d", f.Stats().Flows)
	}
	// A buffer shorter than the offset is never offered.
	f.SetRules(core.FilterSpec{}, nil)
	if n, err := w.Write([][]byte{make([]byte, 4)}, offset); n != 1 || err != nil {
		t.Fatalf("short buffer: %d %v", n, err)
	}
}

// Concurrent writers (one per peer in wireguard-go) and the reader share
// the flow table safely (run with -race).
func TestConcurrentWriters(t *testing.T) {
	f := New(Options{MaxFlows: 64})
	f.SetRules(enforce(tcpRule(22, "0.0.0.0/0")), self)
	dev := &fakeTUN{}
	w := f.Wrap(dev)
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Go(func() {
			for i := range 200 {
				w.Write(bufs(ip4(fmt.Sprintf("100.64.1.%d", g), self4, 17, 0, udp(53, uint16(i))), ip4(peerA, self4, 6, 0, tcp(1, 22, syn))), offset) // drop: the fake TUN never fails here
			}
		})
	}
	wg.Go(func() {
		for i := range 200 {
			b, sizes := [][]byte{make([]byte, 1600)}, []int{0}
			dev.mu.Lock()
			dev.in = [][]byte{ip4(self4, "100.64.1.1", 17, 0, udp(uint16(i), 53))}
			dev.mu.Unlock()
			w.Read(b, sizes, offset) // drop: the fake TUN never fails here
		}
	})
	wg.Wait()
	if s := f.Stats(); s.Flows > 64 {
		t.Fatalf("flows %d", s.Flows)
	}
}

// realistic is a filter with 100 rules of 50 host sources each (a
// tailnet of a few thousand nodes), the allowed packet's rule last.
func realistic(t testing.TB) *Filter {
	var rs []wire.FilterRule
	for i := range 100 {
		var src []string
		for j := range 50 {
			src = append(src, fmt.Sprintf("100.65.%d.%d/32", i, j), fmt.Sprintf("fd7b::%x:%x/128", i, j))
		}
		rs = append(rs, tcpRule(uint16(1000+i), src...))
	}
	rs = append(rs, tcpRule(22, peerA+"/32", peerA6+"/128"))
	f := New(Options{})
	f.SetRules(enforce(rs...), self)
	return f
}

// The allow path's packets: a SYN matched by a rule, a UDP reply to a
// tracked flow and a stateless ACK, for IPv4 and IPv6.
func allowPath(f *Filter, w tun.Device, dev *fakeTUN, v6 bool) [][]byte {
	if v6 {
		dev.in = [][]byte{ip6(self6, peerA6, 17, udp(5000, 53))}
	} else {
		dev.in = [][]byte{ip4(self4, peerA, 17, 0, udp(5000, 53))}
	}
	w.Read([][]byte{make([]byte, 1600)}, []int{0}, offset) // drop: the fake TUN never fails here
	if v6 {
		return bufs(ip6(peerA6, self6, 6, tcp(1, 22, syn)), ip6(peerA6, self6, 17, udp(53, 5000)), ip6(peerA6, self6, 6, tcp(1, 2, ack)))
	}
	return bufs(ip4(peerA, self4, 6, 0, tcp(1, 22, syn)), ip4(peerA, self4, 17, 0, udp(53, 5000)), ip4(peerA, self4, 6, 0, tcp(1, 2, ack)))
}

// discardTUN is a TUN whose Write keeps nothing (for allocation counts).
type discardTUN struct{ fakeTUN }

func (*discardTUN) Write(bufs [][]byte, _ int) (int, error) { return len(bufs), nil }

// DW-4.2: the allow path (Write of accepted packets, IPv4 and IPv6, at
// one rule and at 101 rules of 100 sources) allocates nothing.
func TestP3_DW_4_2_AllowPathAllocatesNothing(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		for name, f := range map[string]*Filter{"one rule": oneRule(), "101 rules": realistic(t)} {
			dev := &discardTUN{}
			w := f.Wrap(dev)
			b := allowPath(f, w, &dev.fakeTUN, v6)
			if n := testing.AllocsPerRun(1000, func() {
				if n, err := w.Write(b, offset); n != 3 || err != nil {
					t.Fatal(n, err)
				}
			}); n != 0 {
				t.Fatalf("v6 %v, %s: %v allocs per Write", v6, name, n)
			}
			if s := f.Stats(); s.Dropped != 0 {
				t.Fatalf("v6 %v, %s: the allow path dropped %d", v6, name, s.Dropped)
			}
		}
	}
}

func oneRule() *Filter {
	f := New(Options{})
	f.SetRules(enforce(tcpRule(22, peerA+"/32", peerA6+"/128")), self)
	return f
}

// DW-4.9 (wrapper): a Read that inserts into a full flow table allocates
// nothing.
func TestP3_DW_4_9_FullTableReadAllocatesNothing(t *testing.T) {
	f := New(Options{MaxFlows: 1024})
	f.SetRules(enforce(), self)
	dev := &fakeTUN{}
	w := f.Wrap(dev)
	pkts := make([][]byte, 2048)
	for i := range pkts {
		pkts[i] = ip4(self4, peerA, 17, 0, udp(uint16(1000+i), 53))
	}
	b, sizes := [][]byte{make([]byte, 1600)}, []int{0}
	i := 0
	next := func() {
		dev.in = pkts[i%len(pkts) : i%len(pkts)+1]
		i++
		w.Read(b, sizes, offset) // drop: the fake TUN never fails here
	}
	for range 1024 {
		next()
	}
	if n := testing.AllocsPerRun(1000, next); n != 0 {
		t.Fatalf("%v allocs per Read into a full table", n)
	}
	if s := f.Stats(); s.Flows != 1024 || s.FlowEvictions == 0 {
		t.Fatalf("stats %+v", s)
	}
}

func benchAllow(b *testing.B, f *Filter, v6 bool) {
	dev := &discardTUN{}
	w := f.Wrap(dev)
	pk := allowPath(f, w, &dev.fakeTUN, v6)
	b.ReportAllocs()
	for b.Loop() {
		w.Write(pk, offset) // drop: discardTUN never fails
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/3, "ns/pkt")
}

// DW-4.2: the allow path, three packets per op (a rule match, a flow
// reply, a stateless ACK).
func BenchmarkP3_DW_4_2_AllowIPv4OneRule(b *testing.B)   { benchAllow(b, oneRule(), false) }
func BenchmarkP3_DW_4_2_AllowIPv6OneRule(b *testing.B)   { benchAllow(b, oneRule(), true) }
func BenchmarkP3_DW_4_2_AllowIPv4Realistic(b *testing.B) { benchAllow(b, realistic(b), false) }
func BenchmarkP3_DW_4_2_AllowIPv6Realistic(b *testing.B) { benchAllow(b, realistic(b), true) }

// BenchmarkPassAll is the cost of the wrapper with no rules (static
// peers, before the first netmap).
func BenchmarkPassAll(b *testing.B) {
	f := New(Options{})
	dev := &discardTUN{}
	w := f.Wrap(dev)
	pk := bufs(ip4(peerA, self4, 6, 0, tcp(1, 22, syn)))
	b.ReportAllocs()
	for b.Loop() {
		w.Write(pk, offset) // drop: discardTUN never fails
	}
}

// DW-4.4 (wrapper): with MaxFlows 4, a fifth outbound flow evicts the
// least recently used one (counted), the table stays at 4, and the
// evicted flow's reply is dropped and counted as denied.
func TestP3_DW_4_4_EvictedReplyDroppedAndCounted(t *testing.T) {
	f := New(Options{MaxFlows: 4})
	f.SetRules(enforce(), self)
	dev := &fakeTUN{}
	w := f.Wrap(dev)
	for p := uint16(1); p <= 4; p++ {
		read(t, w, dev, ip4(self4, peerA, 17, 0, udp(p, 9)))
	}
	read(t, w, dev, ip4(self4, peerA, 17, 0, udp(1, 9))) // flow 1 used again: flow 2 is now the oldest
	read(t, w, dev, ip4(self4, peerA, 17, 0, udp(5, 9)))
	if s := f.Stats(); s.Flows != 4 || s.FlowEvictions != 1 {
		t.Fatalf("stats %+v", s)
	}
	if got := write(t, w, dev, ip4(peerA, self4, 17, 0, udp(9, 2)), ip4(peerA, self4, 17, 0, udp(9, 1))); len(got) != 1 {
		t.Fatalf("%d replies passed, want 1 (flow 1's)", len(got))
	}
	if s := f.Stats(); s.DroppedDenied != 1 || s.Dropped != 1 {
		t.Fatalf("stats %+v", s)
	}
}

// statsSvc is a LocalService that reads the filter's Stats on every
// packet (Stats takes the filter's lock).
type statsSvc struct{ f *Filter }

func (s *statsSvc) Outbound([]byte) bool { s.f.Stats(); return false }
func (s *statsSvc) Inbound([]byte) bool  { s.f.Stats(); return false }

// Read never calls the LocalService while holding the filter's lock: a
// service that calls back into the filter (Stats) does not deadlock on a
// batch whose earlier packet recorded a flow.
func TestReadLocalServiceOutsideLock(t *testing.T) {
	svc := &statsSvc{}
	f := New(Options{LocalService: svc})
	svc.f = f
	f.SetRules(enforce(), self)
	dev := &fakeTUN{}
	w := f.Wrap(dev)
	done := make(chan []int, 1)
	go func() {
		done <- read(t, w, dev, ip4(self4, peerA, 17, 0, udp(1, 9)), ip4(self4, peerA, 17, 0, udp(2, 9)))
	}()
	select {
	case sizes := <-done:
		if sizes[0] == 0 || sizes[1] == 0 || f.Stats().Flows != 2 {
			t.Fatalf("sizes %v, flows %d", sizes, f.Stats().Flows)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Read deadlocked: the LocalService ran under the filter's lock")
	}
	if got := write(t, w, dev, ip4(peerA, self4, 17, 0, udp(9, 1))); len(got) != 1 {
		t.Fatal("the reply to a recorded flow was dropped")
	}
}

// SetRules forgets remembered first fragments: a later fragment needs a
// first fragment accepted under the rules in force.
func TestSetRulesForgetsFragments(t *testing.T) {
	f := New(Options{})
	rule := enforce(wire.FilterRule{SrcPrefixes: []netip.Prefix{netip.MustParsePrefix(peerA + "/32")},
		Dsts: []wire.NetPortRange{{Net: self[0], Ports: wire.PortRange{First: 0, Last: 65535}}}, Proto: []int{17}})
	f.SetRules(rule, self)
	dev := &fakeTUN{}
	w := f.Wrap(dev)
	if got := write(t, w, dev, ip4(peerA, self4, 17, 0x2000, udp(1, 2))); len(got) != 1 {
		t.Fatal("first fragment dropped")
	}
	f.SetRules(rule, self)
	if got := write(t, w, dev, ip4(peerA, self4, 17, 0x0003, nil)); len(got) != 0 || f.Stats().DroppedFragment != 1 {
		t.Fatalf("a later fragment passed on a first fragment from before SetRules: %d, %+v", len(got), f.Stats())
	}
}

// TestBL_82_AllowedAndEnforcingCounters: Allowed counts inbound packets
// the rules or a tracked flow accepted while enforcing, beside the drop
// counters; Enforcing follows SetRules. Pass-all counts nothing.
func TestBL_82_AllowedAndEnforcingCounters(t *testing.T) {
	f := New(Options{})
	dev := &fakeTUN{}
	w := f.Wrap(dev)
	pkts := [][]byte{ip4(peerA, self4, 6, 0, tcp(1, 22, syn)), ip4(peerA, self4, 6, 0, tcp(1, 80, syn)), {0xff}}
	write(t, w, dev, pkts...)
	if s := f.Stats(); s.Enforcing || s.Allowed != 0 || s.Dropped != 0 {
		t.Fatalf("pass all: %+v", s)
	}
	f.SetRules(enforce(tcpRule(22, peerA+"/32")), self)
	if got := write(t, w, dev, pkts...); len(got) != 1 {
		t.Fatalf("enforcing wrote %d, want 1", len(got))
	}
	write(t, w, dev, pkts[0], pkts[0])
	if s := f.Stats(); !s.Enforcing || s.Allowed != 3 || s.DroppedDenied != 1 || s.DroppedMalformed != 1 || s.Dropped != 2 {
		t.Fatalf("enforcing: %+v", s)
	}
	f.SetRules(core.FilterSpec{}, nil)
	write(t, w, dev, pkts...)
	if s := f.Stats(); s.Enforcing || s.Allowed != 3 || s.Dropped != 2 {
		t.Fatalf("pass all again: %+v", s)
	}
}
