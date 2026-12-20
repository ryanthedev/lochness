package match

import (
	"encoding/binary"
	"math/bits"
	"net/netip"
)

// FlowKey names a flow the node started, from the node's side: the
// remote and local addresses (16-byte form) and ports, the protocol and
// the family. An ICMP echo flow has the echo identifier as RemotePort
// and LocalPort 0.
type FlowKey struct {
	Remote, Local         [16]byte
	RemotePort, LocalPort uint16
	Proto                 uint8
	V6                    bool
}

// flowKey builds a key from the remote and local ends.
func flowKey(proto uint8, remote, local netip.Addr, rport, lport uint16) FlowKey {
	return FlowKey{Remote: remote.As16(), Local: local.As16(), RemotePort: rport, LocalPort: lport, Proto: proto, V6: remote.Is6()}
}

// none is the end of a chain or list.
const none = -1

// flow is one slab entry: its key, its hash chain link and its place in
// the least-recently-used list (prev is toward the most recent end).
type flow struct {
	key        FlowKey
	chain      int32
	prev, next int32
}

// Flows is a fixed-capacity flow table: a slab of entries allocated once
// by NewFlows, hash buckets, and a least-recently-used list. Inserting
// into a full table evicts the least recently used flow (counted), and
// nothing allocates after NewFlows. Not safe for concurrent use.
type Flows struct {
	seed      uint64
	buckets   []int32 // first entry of each chain
	slab      []flow
	head      int32 // most recently used
	tail      int32 // least recently used, evicted first
	free      int32 // unused entries, linked through next
	n         int
	evictions uint64
}

// NewFlows returns an empty table for at most max flows (max >= 1),
// hashing with seed (callers pass a random one: on an exit node remote
// hosts choose the remote half of every key).
func NewFlows(max int, seed uint64) *Flows {
	nb := 1 << bits.Len(uint(2*max-1)) // a power of two >= 2*max
	f := &Flows{seed: seed, buckets: make([]int32, nb), slab: make([]flow, max)}
	f.Reset()
	return f
}

// Reset empties the table (the eviction count is kept).
func (f *Flows) Reset() {
	for i := range f.buckets {
		f.buckets[i] = none
	}
	for i := range f.slab {
		f.slab[i] = flow{chain: none, prev: none, next: int32(i + 1)}
	}
	f.slab[len(f.slab)-1].next = none
	f.head, f.tail, f.free, f.n = none, none, 0, 0
}

// Len is the number of flows held.
func (f *Flows) Len() int { return f.n }

// Cap is the table's capacity.
func (f *Flows) Cap() int { return len(f.slab) }

// Evictions counts the flows evicted to make room.
func (f *Flows) Evictions() uint64 { return f.evictions }

// Touch records k as used now: a known flow moves to the most recent
// end, a new one is inserted there, evicting the least recently used
// flow when the table is full.
func (f *Flows) Touch(k FlowKey) {
	b := f.bucket(k)
	if i := f.find(b, k); i != none {
		f.toFront(i)
		return
	}
	i := f.free
	if i == none {
		i = f.tail
		f.unlink(i)
		f.unchain(i)
		f.n--
		f.evictions++
	} else {
		f.free = f.slab[i].next
	}
	f.slab[i] = flow{key: k, chain: f.buckets[b], prev: none, next: none}
	f.buckets[b] = i
	f.pushFront(i)
	f.n++
}

// Hit reports whether k is held, and if so marks it used now.
func (f *Flows) Hit(k FlowKey) bool {
	i := f.find(f.bucket(k), k)
	if i != none {
		f.toFront(i)
	}
	return i != none
}

// Has reports whether k is held, without marking it used.
func (f *Flows) Has(k FlowKey) bool { return f.find(f.bucket(k), k) != none }

func (f *Flows) find(b int, k FlowKey) int32 {
	for i := f.buckets[b]; i != none; i = f.slab[i].chain {
		if f.slab[i].key == k {
			return i
		}
	}
	return none
}

// unchain removes entry i from its hash chain.
func (f *Flows) unchain(i int32) {
	p := &f.buckets[f.bucket(f.slab[i].key)]
	for *p != i {
		p = &f.slab[*p].chain
	}
	*p = f.slab[i].chain
}

func (f *Flows) toFront(i int32) {
	if f.head != i {
		f.unlink(i)
		f.pushFront(i)
	}
}

func (f *Flows) unlink(i int32) {
	e := &f.slab[i]
	if e.prev != none {
		f.slab[e.prev].next = e.next
	} else {
		f.head = e.next
	}
	if e.next != none {
		f.slab[e.next].prev = e.prev
	} else {
		f.tail = e.prev
	}
	e.prev, e.next = none, none
}

func (f *Flows) pushFront(i int32) {
	f.slab[i].next = f.head
	if f.head != none {
		f.slab[f.head].prev = i
	} else {
		f.tail = i
	}
	f.head = i
}

// bucket hashes k with the seed (a multiply-xorshift mix of its words).
func (f *Flows) bucket(k FlowKey) int {
	h := f.seed
	for _, w := range [...]uint64{
		binary.LittleEndian.Uint64(k.Remote[:8]), binary.LittleEndian.Uint64(k.Remote[8:]),
		binary.LittleEndian.Uint64(k.Local[:8]), binary.LittleEndian.Uint64(k.Local[8:]),
		uint64(k.RemotePort) | uint64(k.LocalPort)<<16 | uint64(k.Proto)<<32 | b2u(k.V6)<<40,
	} {
		h = mix(h ^ w)
	}
	return int(h & uint64(len(f.buckets)-1))
}

func b2u(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}

// mix is the splitmix64 finalizer.
func mix(x uint64) uint64 {
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	return x ^ x>>31
}

// fragsCap is the number of accepted first fragments Frags remembers.
const fragsCap = 64

// FragKey names a fragmented datagram: its addresses, protocol and IP
// identification.
type FragKey struct {
	Src, Dst [16]byte
	ID       uint32
	Proto    uint8
	V6       bool
}

// FragOf is p's datagram.
func FragOf(p *Packet) FragKey {
	return FragKey{Src: p.Src.As16(), Dst: p.Dst.As16(), ID: p.FragID, Proto: p.Proto, V6: p.Src.Is6()}
}

// Frags remembers the datagrams whose first fragment was accepted, the
// last fragsCap of them (a ring). Not safe for concurrent use.
type Frags struct {
	keys [fragsCap]FragKey
	set  [fragsCap]bool
	next int
}

// Add records k, overwriting the oldest record when full; a k already
// recorded takes no second slot.
func (f *Frags) Add(k FragKey) {
	if f.Has(k) {
		return
	}
	f.keys[f.next], f.set[f.next] = k, true
	f.next = (f.next + 1) % fragsCap
}

// Has reports whether k is recorded.
func (f *Frags) Has(k FragKey) bool {
	for i := range f.keys {
		if f.set[i] && f.keys[i] == k {
			return true
		}
	}
	return false
}

// Reset forgets every datagram.
func (f *Frags) Reset() { *f = Frags{} }
