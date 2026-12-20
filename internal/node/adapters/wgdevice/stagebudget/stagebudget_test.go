package stagebudget

import (
	"math"
	"net/netip"
	"slices"
	"sync"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
)

// fakeFlusher records the peers flushed, in order.
type fakeFlusher struct {
	mu      sync.Mutex
	flushed []keys.NodePublic
}

func (f *fakeFlusher) FlushStaged(k keys.NodePublic) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.flushed = append(f.flushed, k)
}

func (f *fakeFlusher) take() []keys.NodePublic {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.flushed
	f.flushed = nil
	return out
}

func key(b byte) keys.NodePublic { return keys.NodePublicFromRaw32([32]byte{b}) }

func pfx(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, v := range s {
		out[i] = netip.MustParsePrefix(v)
	}
	return out
}

const off = 16 // wireguard-go's MessageTransportHeaderSize

// packet is one TUN slot holding an IP packet to dst at off.
func packet(dst string) []byte {
	a := netip.MustParseAddr(dst)
	if a.Is4() {
		b := make([]byte, off+ipv4HeaderLen)
		b[off] = 0x45
		copy(b[off+ipv4Dst:], a.AsSlice())
		return b
	}
	b := make([]byte, off+ipv6HeaderLen)
	b[off] = 0x60
	copy(b[off+ipv6Dst:], a.AsSlice())
	return b
}

// batch is n packets to dst as Count gets them.
func batch(dst string, n int) ([][]byte, []int) {
	bufs, sizes := make([][]byte, n), make([]int, n)
	for i := range n {
		bufs[i] = packet(dst)
		sizes[i] = len(bufs[i]) - off
	}
	return bufs, sizes
}

func send(b *Budget, dst string, n int) {
	bufs, sizes := batch(dst, n)
	b.Count(bufs, sizes, off)
}

// peerIP is peer i's overlay address, 100.64.0.i.
func peerIP(i int) string { return netip.AddrFrom4([4]byte{100, 64, 0, byte(i)}).String() }

func peers(n int) []Peer {
	out := make([]Peer, n)
	for i := range n {
		out[i] = Peer{Key: key(byte(i + 1)), AllowedIPs: pfx(peerIP(i+1) + "/32")}
	}
	return out
}

func (b *Budget) countOf(k keys.NodePublic) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if i := slices.Index(b.tab.keys, k); i >= 0 {
		return b.counts[i].n
	}
	return 0
}

func (b *Budget) totalNow() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.total
}

// DW-5.4: after every Count the total is below limit + batch size, and no
// peer's count is below its packets counted since its last flush.
func TestP4_DW_5_4_InvariantsUnderRandomLoad(t *testing.T) {
	f := &fakeFlusher{}
	const limit, n = 64, 50
	b := New(limit, f)
	b.SetPeers(peers(n))
	since := map[keys.NodePublic]int{} // packets counted since the peer's last flush
	seed := uint32(1)
	next := func(m int) int { seed = seed*1664525 + 1013904223; return int(seed>>8) % m }
	for range 5000 {
		size := 1 + next(8)
		bufs, sizes := make([][]byte, size), make([]int, size)
		inBatch := map[keys.NodePublic]int{}
		for i := range size {
			p := 1 + next(n)
			bufs[i] = packet(peerIP(p))
			sizes[i] = len(bufs[i]) - off
			inBatch[key(byte(p))]++
		}
		b.Count(bufs, sizes, off)
		for k, c := range inBatch {
			since[k] += c
		}
		for _, k := range f.take() {
			since[k] = inBatch[k] // a flushed peer keeps its packets of this batch
		}
		if tot := b.totalNow(); tot >= limit+size {
			t.Fatalf("total %d after a batch of %d, limit %d", tot, size, limit)
		}
		for k, want := range since {
			if got := b.countOf(k); got < want {
				t.Fatalf("peer %v count %d, below its %d packets since the last flush", k, got, want)
			}
		}
	}
	if b.Flushes() == 0 {
		t.Fatal("no flush in 5000 batches")
	}
}

// DW-5.4: ten peers at count 6 counted earlier, then a new peer's
// 10-packet burst crosses the limit: the earliest are flushed first down
// to <= limit/2, and the new peer is not flushed.
func TestP4_DW_5_4_OldestFirst(t *testing.T) {
	f := &fakeFlusher{}
	b := New(64, f)
	b.SetPeers(peers(11))
	for p := 1; p <= 10; p++ {
		send(b, peerIP(p), 6)
	}
	if got := f.take(); len(got) != 0 || b.totalNow() != 60 {
		t.Fatalf("flushed %v, total %d before the limit", got, b.totalNow())
	}
	send(b, peerIP(11), 10)
	got := f.take()
	want := []keys.NodePublic{key(1), key(2), key(3), key(4), key(5), key(6), key(7)}
	if !slices.Equal(got, want) {
		t.Fatalf("flushed %v, want %v", got, want)
	}
	if tot := b.totalNow(); tot > 32 || tot != 28 {
		t.Fatalf("total %d, want 28 (<= 32)", tot)
	}
	if b.countOf(key(11)) != 10 || b.countOf(key(8)) != 6 || b.countOf(key(1)) != 0 {
		t.Fatalf("counts new %d, peer 8 %d, peer 1 %d", b.countOf(key(11)), b.countOf(key(8)), b.countOf(key(1)))
	}
	if b.Flushes() != 7 {
		t.Fatalf("Flushes %d, want 7", b.Flushes())
	}
}

// A flushed peer that also has packets in the crossing batch keeps their
// count, and its age restarts at its first packet of that batch.
func TestFlushedPeerKeepsBatchPackets(t *testing.T) {
	f := &fakeFlusher{}
	b := New(10, f)
	b.SetPeers(peers(2))
	send(b, peerIP(1), 6)
	bufs, sizes := batch(peerIP(1), 2)
	b2, s2 := batch(peerIP(2), 3)
	b.Count(append(bufs, b2...), append(sizes, s2...), off) // 6+2+3 = 11 >= 10
	if got := f.take(); !slices.Equal(got, []keys.NodePublic{key(1)}) {
		t.Fatalf("flushed %v", got)
	}
	if b.countOf(key(1)) != 2 || b.countOf(key(2)) != 3 || b.totalNow() != 5 {
		t.Fatalf("counts %d %d total %d", b.countOf(key(1)), b.countOf(key(2)), b.totalNow())
	}
	// Peer 1's age restarted at its first packet of that batch, which came
	// before peer 2's, so peer 1 goes first again.
	send(b, peerIP(2), 5) // 2+8 = 10
	if got := f.take(); !slices.Equal(got, []keys.NodePublic{key(1), key(2)}) {
		t.Fatalf("second flush %v", got)
	}
	if b.totalNow() != 5 || b.countOf(key(2)) != 5 {
		t.Fatalf("total %d, peer 2 %d", b.totalNow(), b.countOf(key(2)))
	}
}

// A batch larger than the limit to one peer: nothing to flush (all of it
// is staged after the Read), the total stays below limit + batch.
func TestBatchOverLimitOnePeer(t *testing.T) {
	f := &fakeFlusher{}
	b := New(4, f)
	b.SetPeers(peers(1))
	send(b, peerIP(1), 9)
	if got := f.take(); len(got) != 0 || b.totalNow() != 9 {
		t.Fatalf("flushed %v total %d", got, b.totalNow())
	}
	send(b, peerIP(1), 1)
	if got := f.take(); len(got) != 1 || b.totalNow() != 1 {
		t.Fatalf("flushed %v total %d", got, b.totalNow())
	}
}

// DW-5.4: a packet with no matching peer, an empty slot, short headers and
// other IP versions are not counted.
func TestP4_DW_5_4_NotCounted(t *testing.T) {
	b := New(64, &fakeFlusher{})
	b.SetPeers(peers(1))
	short4 := packet(peerIP(1))[:off+ipv4HeaderLen-1]
	short6 := packet("fd00::1")[:off+ipv6HeaderLen-1]
	other := packet(peerIP(1))
	other[off] = 0x55
	bufs := [][]byte{packet("100.64.9.9"), packet(peerIP(1)), short4, short6, other, packet(peerIP(1))}
	sizes := []int{ipv4HeaderLen, 0, len(short4) - off, len(short6) - off, ipv4HeaderLen, 1 << 20}
	b.Count(bufs, sizes, off)
	b.Count([][]byte{packet(peerIP(1))}, []int{ipv4HeaderLen}, -1)
	b.Count([][]byte{packet(peerIP(1))}, []int{math.MaxInt}, off) // offset+size overflows to a negative
	b.Count([][]byte{packet(peerIP(1))}, []int{1}, math.MaxInt)
	if b.totalNow() != 0 {
		t.Fatalf("total %d, want 0", b.totalNow())
	}
}

// DW-5.4: IPv4 and IPv6 destinations of one peer share its count; a key
// listed twice is one peer.
func TestP4_DW_5_4_DualStackOneCount(t *testing.T) {
	b := New(64, &fakeFlusher{})
	b.SetPeers([]Peer{
		{Key: key(1), AllowedIPs: pfx("100.64.0.1/32")},
		{Key: key(1), AllowedIPs: pfx("fd7a::1/128", "fd7a:1::/64")},
	})
	send(b, "100.64.0.1", 1)
	send(b, "fd7a::1", 1)
	send(b, "fd7a:1::5", 1)
	if b.countOf(key(1)) != 3 || b.totalNow() != 3 || len(b.tab.keys) != 1 {
		t.Fatalf("count %d total %d peers %d", b.countOf(key(1)), b.totalNow(), len(b.tab.keys))
	}
}

// DW-5.4: SetPeers without a peer drops its count (even the largest);
// peers still present keep theirs.
func TestP4_DW_5_4_SetPeersDropsRemoved(t *testing.T) {
	f := &fakeFlusher{}
	b := New(64, f)
	b.SetPeers(peers(3))
	send(b, peerIP(1), 20)
	send(b, peerIP(2), 5)
	b.SetPeers(peers(3)[1:])
	if b.totalNow() != 5 || b.countOf(key(1)) != 0 || b.countOf(key(2)) != 5 {
		t.Fatalf("total %d, removed %d, kept %d", b.totalNow(), b.countOf(key(1)), b.countOf(key(2)))
	}
	send(b, peerIP(1), 1) // no longer anyone's
	if b.totalNow() != 5 {
		t.Fatalf("total %d after a packet to a removed peer", b.totalNow())
	}
	if len(f.take()) != 0 {
		t.Fatal("SetPeers flushed")
	}
}

// DW-5.4: the exit node's default route is the only match: the packet
// counts against the exit peer; a more specific route wins over it.
func TestP4_DW_5_4_DefaultRoute(t *testing.T) {
	b := New(64, &fakeFlusher{})
	b.SetPeers([]Peer{
		{Key: key(1), AllowedIPs: pfx("100.64.0.1/32", "0.0.0.0/0", "::/0")},
		{Key: key(2), AllowedIPs: pfx("100.64.0.2/32", "10.0.0.0/8", "10.1.0.0/16")},
		{Key: key(3), AllowedIPs: pfx("10.1.2.0/24", "100.64.0.2/32", "10.1.2.3/24")},
		{Key: key(4), AllowedIPs: pfx("10.1.0.0/16")},
	})
	// A route listed for two peers goes to the last, as in wireguard-go's
	// allowedips: 100.64.0.2/32 to peer 3, 10.1.0.0/16 to peer 4.
	send(b, "8.8.8.8", 2)
	send(b, "2001:db8::1", 1)
	send(b, "10.9.9.9", 1)
	send(b, "10.1.2.9", 1)
	send(b, "100.64.0.2", 1)
	send(b, "10.1.9.9", 1)
	if b.countOf(key(1)) != 3 || b.countOf(key(2)) != 1 || b.countOf(key(3)) != 2 || b.countOf(key(4)) != 1 {
		t.Fatalf("exit %d, subnet %d, specific %d, later /16 %d", b.countOf(key(1)), b.countOf(key(2)), b.countOf(key(3)), b.countOf(key(4)))
	}
}

// An invalid prefix is skipped.
func TestInvalidPrefixSkipped(t *testing.T) {
	b := New(64, &fakeFlusher{})
	b.SetPeers([]Peer{{Key: key(1), AllowedIPs: []netip.Prefix{{}}}})
	if len(b.tab.hosts) != 0 || len(b.tab.prefixes) != 0 {
		t.Fatalf("table %+v", b.tab)
	}
}

// A netmap swap between reads and concurrent Counts are race-free (-race).
func TestSwapBetweenReads(t *testing.T) {
	f := &fakeFlusher{}
	b := New(8, f)
	b.SetPeers(peers(4))
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 2000 {
			send(b, peerIP(1+i%4), 1)
		}
	}()
	for i := range 200 {
		b.SetPeers(peers(1 + i%4))
	}
	<-done
	if tot := b.totalNow(); tot >= 8+1 {
		t.Fatalf("total %d", tot)
	}
}

// nopFlusher counts flushes without keeping them.
type nopFlusher struct{ n int }

func (f *nopFlusher) FlushStaged(keys.NodePublic) { f.n++ }

// warm is a Budget at steady state for the allocation checks.
func warm() (*Budget, [][]byte, []int) {
	b := New(64, &nopFlusher{})
	b.SetPeers(append(peers(200), Peer{Key: key(250), AllowedIPs: pfx("0.0.0.0/0")}))
	bufs, sizes := make([][]byte, 8), make([]int, 8)
	for i := range bufs {
		bufs[i] = packet(peerIP(1 + i*7))
		sizes[i] = ipv4HeaderLen
	}
	bufs[7] = packet("8.8.8.8")
	for range 200 { // grows touched and victims to their size
		b.Count(bufs, sizes, off)
	}
	return b, bufs, sizes
}

// DW-5.4: Count makes no allocation, flushes included.
func TestP4_DW_5_4_CountNoAlloc(t *testing.T) {
	b, bufs, sizes := warm()
	if n := testing.AllocsPerRun(1000, func() { b.Count(bufs, sizes, off) }); n != 0 {
		t.Fatalf("Count: %v allocs/op, want 0", n)
	}
	if b.Flushes() == 0 {
		t.Fatal("the allocation check never flushed")
	}
}

func BenchmarkCount(b *testing.B) {
	bud, bufs, sizes := warm()
	b.ReportAllocs()
	for b.Loop() {
		bud.Count(bufs, sizes, off)
	}
}
