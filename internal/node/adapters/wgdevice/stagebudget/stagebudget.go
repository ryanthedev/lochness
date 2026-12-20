// Package stagebudget bounds the packets wireguard-go holds staged for
// peers without a session, from outside the device (plan 4 Phase 5).
//
// wireguard-go stages every packet read from the TUN for its peer until a
// handshake completes, and under GOOS=ios its buffer pools block when
// their cap is reached, so packets to offline peers can starve the whole
// device. A Budget sees every packet at the TUN seam: Count maps each
// packet's destination to the peer whose allowed IPs hold it and counts
// it; once the total reaches the limit, the peers counted earliest are
// flushed (Flusher, which calls the peer's FlushStagedPackets) until the
// total is at most limit/2. A peer's count is never below the data
// packets staged for it (a flush empties its queue, and only packets read
// from the TUN are staged), so the staged total stays at most the limit
// plus one keepalive per peer.
//
// Layer: node adapter (internal/node/adapters/**). Imports: kernel/keys
// and stdlib.
package stagebudget

import (
	"cmp"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
)

// Flusher drops the packets staged for peer (wgdevice: the wireguard-go
// peer's FlushStagedPackets). It is called on Count's goroutine with no
// Budget lock held.
type Flusher interface {
	FlushStaged(peer keys.NodePublic)
}

// Peer is one WireGuard peer as the device is configured with it.
type Peer struct {
	Key        keys.NodePublic
	AllowedIPs []netip.Prefix
}

// The IP header offsets wireguard-go reads (device/send.go): version in
// the first nibble, destination at 16 (IPv4) or 24 (IPv6).
const (
	ipv4HeaderLen = 20
	ipv6HeaderLen = 40
	ipv4Dst       = 16
	ipv6Dst       = 24
)

// table is an immutable lookup of destination to peer index.
type table struct {
	keys     []keys.NodePublic
	hosts    map[netip.Addr]int // /32 and /128 routes
	prefixes []route            // the others, longest first
}

type route struct {
	p   netip.Prefix
	idx int
}

// lookup returns the peer index for dst, or -1.
func (t *table) lookup(dst netip.Addr) int {
	if i, ok := t.hosts[dst]; ok {
		return i
	}
	for _, r := range t.prefixes {
		if r.p.Contains(dst) {
			return r.idx
		}
	}
	return -1
}

// count is one peer's state.
type count struct {
	n          int    // packets counted since the last flush (never below its staged data packets)
	since      uint64 // sequence number of the packet that took n from 0 to 1
	batchN     int    // packets in the current batch
	batchFirst uint64 // sequence number of the first of them
}

// Budget counts packets per peer and flushes peers at the limit. Safe for
// concurrent use; Count is meant for the one TUN reader goroutine.
type Budget struct {
	limit int
	f     Flusher

	mu      sync.Mutex
	tab     *table
	counts  []count
	total   int
	seq     uint64
	touched []int // peers with packets in the current batch
	victims []keys.NodePublic

	flushes atomic.Uint64
}

// New returns a Budget of limit packets (> 0) over f, with no peers.
func New(limit int, f Flusher) *Budget {
	return &Budget{limit: limit, f: f, tab: &table{hosts: map[netip.Addr]int{}}}
}

// SetPeers replaces the peer table. A peer still present keeps its
// count; a removed peer's count is dropped (wireguard-go flushes a
// removed peer itself). A key listed twice is one peer with the union of
// its allowed IPs; an address goes to the longest prefix that holds it,
// and a prefix listed for two peers to the last one, as wireguard-go's
// allowedips does (an insert of an existing prefix replaces its peer).
func (b *Budget) SetPeers(peers []Peer) {
	t := &table{hosts: map[netip.Addr]int{}}
	index := make(map[keys.NodePublic]int, len(peers))
	owner := map[netip.Prefix]int{} // non-host prefixes; the last peer listed wins
	for _, p := range peers {
		i, ok := index[p.Key]
		if !ok {
			i = len(t.keys)
			index[p.Key] = i
			t.keys = append(t.keys, p.Key)
		}
		for _, a := range p.AllowedIPs {
			a = a.Masked()
			switch {
			case !a.IsValid():
			case a.IsSingleIP():
				t.hosts[a.Addr()] = i
			default:
				owner[a] = i
			}
		}
	}
	for p, i := range owner {
		t.prefixes = append(t.prefixes, route{p, i})
	}
	slices.SortFunc(t.prefixes, func(x, y route) int { return cmp.Compare(y.p.Bits(), x.p.Bits()) })

	b.mu.Lock()
	defer b.mu.Unlock()
	counts := make([]count, len(t.keys))
	b.total = 0
	for old, c := range b.counts {
		if i, ok := index[b.tab.keys[old]]; ok {
			counts[i] = count{n: c.n, since: c.since}
			b.total += c.n
		}
	}
	b.tab, b.counts = t, counts
}

// Count counts the packets bufs[i][offset:offset+sizes[i]] (one TUN Read's
// batch) against their peers, the way wireguard-go's TUN reader picks
// them: an empty slot, a short IPv4 or IPv6 header, another IP version or
// a destination no peer holds is not counted (wireguard-go drops it
// without holding a buffer). Then, if the total is at the limit, the peers
// counted earliest are flushed until it is at most limit/2; a flushed
// peer keeps the count of its packets in this batch, which are staged
// after the Read returns. Count allocates nothing.
func (b *Budget) Count(bufs [][]byte, sizes []int, offset int) {
	b.mu.Lock()
	for i := range min(len(bufs), len(sizes)) {
		if dst, ok := destination(bufs[i], sizes[i], offset); ok {
			b.add(dst)
		}
	}
	victims := b.victims[:0]
	if b.total >= b.limit {
		victims = b.pick(victims)
	}
	for _, i := range b.touched {
		b.counts[i].batchN = 0
	}
	b.touched = b.touched[:0]
	b.victims = victims
	b.mu.Unlock()
	for _, k := range victims {
		b.f.FlushStaged(k)
	}
	b.flushes.Add(uint64(len(victims)))
}

// destination is the destination address of one TUN packet, or false
// when wireguard-go would not stage it.
func destination(buf []byte, size, offset int) (netip.Addr, bool) {
	if size < 1 || offset < 0 || offset > len(buf) || size > len(buf)-offset { // not offset+size: it can overflow
		return netip.Addr{}, false
	}
	pkt := buf[offset : offset+size]
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) >= ipv4HeaderLen {
			return netip.AddrFrom4([4]byte(pkt[ipv4Dst : ipv4Dst+4])), true
		}
	case 6:
		if len(pkt) >= ipv6HeaderLen {
			return netip.AddrFrom16([16]byte(pkt[ipv6Dst : ipv6Dst+16])), true
		}
	}
	return netip.Addr{}, false
}

// add counts one packet to dst. b.mu is held.
func (b *Budget) add(dst netip.Addr) {
	i := b.tab.lookup(dst)
	if i < 0 {
		return
	}
	b.seq++
	c := &b.counts[i]
	if c.n == 0 {
		c.since = b.seq
	}
	if c.batchN == 0 {
		c.batchFirst = b.seq
		b.touched = append(b.touched, i)
	}
	c.n++
	c.batchN++
	b.total++
}

// pick flushes, in its books, the peers counted earliest until the total
// is at most limit/2, appending their keys to victims. A peer whose whole
// count is in this batch gains nothing from a flush and is skipped. b.mu
// is held.
func (b *Budget) pick(victims []keys.NodePublic) []keys.NodePublic {
	for b.total > b.limit/2 {
		oldest := -1
		for i := range b.counts {
			c := &b.counts[i]
			if c.n > c.batchN && (oldest < 0 || c.since < b.counts[oldest].since) {
				oldest = i
			}
		}
		if oldest < 0 {
			break
		}
		c := &b.counts[oldest]
		b.total -= c.n - c.batchN
		c.n, c.since = c.batchN, c.batchFirst
		victims = append(victims, b.tab.keys[oldest])
	}
	return victims
}

// Flushes is the number of peer flushes so far.
func (b *Budget) Flushes() uint64 { return b.flushes.Load() }
