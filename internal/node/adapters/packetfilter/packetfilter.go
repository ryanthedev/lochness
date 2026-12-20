// Package packetfilter is the node's inbound packet filter: a long-lived
// Filter (the node core's PacketFilter port) holding the compiled rules
// and a bounded flow table, and the tun.Device wrapper (Filter.Wrap) that
// sits between the TUN and wireguard-go. Packets from WireGuard (Write,
// inbound) are decided by packetfilter/match and the rest dropped and
// counted; packets from the OS (Read, outbound) record the flows their
// replies match. Nothing is logged per packet; Stats has the counters.
package packetfilter

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/ryanthedev/lochness/internal/node/adapters/packetfilter/match"
	"github.com/ryanthedev/lochness/internal/node/core"
)

// DefaultMaxFlows is the flow table's size when Options.MaxFlows is 0
// (the desktop); the iOS bridge passes its own (nebridge/tuning.go).
const DefaultMaxFlows = 4096

// LocalService answers packets addressed to a service on the node itself
// (MagicDNS, Phase 5) instead of the OS or WireGuard. Each method is
// offered one packet (IP header first; valid only during the call, so a
// service copies what it keeps) and returns true when it took it: a taken
// packet goes no further. Outbound sees every packet the OS sends,
// before WireGuard; Inbound every packet from WireGuard the filter
// accepted, before the OS. Outbound runs on the TUN's one reader,
// Inbound on wireguard-go's per-peer receivers, concurrently.
type LocalService interface {
	Outbound(pkt []byte) bool
	Inbound(pkt []byte) bool
}

// Chain is one LocalService offering each packet to services in order
// until one takes it (nil entries are skipped): MagicDNS first, then the
// in-tunnel TCP services, so each keeps the packets it answers.
func Chain(services ...LocalService) LocalService {
	return chain(slices.DeleteFunc(slices.Clone(services), func(s LocalService) bool { return s == nil }))
}

type chain []LocalService

func (c chain) Outbound(pkt []byte) bool {
	return slices.ContainsFunc(c, func(s LocalService) bool { return s.Outbound(pkt) })
}

func (c chain) Inbound(pkt []byte) bool {
	return slices.ContainsFunc(c, func(s LocalService) bool { return s.Inbound(pkt) })
}

// Options configure New.
type Options struct {
	MaxFlows     int          // flow table size; 0 = DefaultMaxFlows
	LocalService LocalService // nil = none
	// OutboundInject lets InjectOutbound write packets toward WireGuard
	// (an exit node's DNS answers to its clients). It costs a reader
	// goroutine per TUN and a copy of every packet the OS sends, so only
	// a node that can be an exit node turns it on; MTU sizes that reader's
	// buffers (0 = 65535).
	OutboundInject bool
	// InjectOnDemand makes outbound injection available only while a
	// HoldOutbound is held (an in-tunnel TCP service with a listener or a
	// connection): the reader goroutine and the copies run only then.
	// OutboundInject, when also set, keeps it on all the time.
	InjectOnDemand bool
	MTU            int
}

// Stats are the filter's counters since New.
type Stats struct {
	Enforcing        bool   // rules from the server are in force (false: every packet passes, uncounted)
	Allowed          uint64 // inbound packets the rules or a tracked flow accepted while enforcing
	Dropped          uint64 // every dropped inbound packet (the sum of the three below)
	DroppedDenied    uint64 // no rule allowed it and it answered no tracked flow
	DroppedMalformed uint64 // it did not parse (or its buffer was out of bounds)
	DroppedFragment  uint64 // a later fragment whose first was not accepted
	Consumed         uint64 // taken by the LocalService, either way
	Flows            int    // flows in the table now
	MaxFlows         int    // the table's size
	FlowEvictions    uint64 // flows evicted to make room
}

// WakeStats count HoldOutbound's wakes of a Read parked in the TUN since
// New (kept apart from Stats, which the local API shows field by field).
type WakeStats struct {
	Woken  uint64 // woken by a past read deadline
	Failed uint64 // not woken: the TUN has no File or refused the deadline, so the OS's next packet wakes it
}

// WakeStats reads the wake counters.
func (f *Filter) WakeStats() WakeStats {
	return WakeStats{Woken: f.wakes.Load(), Failed: f.wakeFailed.Load()}
}

// state is one SetRules: replaced whole, read without a lock.
type state struct {
	enforce bool
	pol     match.Policy
}

// Filter is the packet filter. The zero rules (New, and SetRules with a
// zero FilterSpec) pass every packet. Safe for concurrent use.
type Filter struct {
	local  LocalService
	inject bool // Options.OutboundInject or InjectOnDemand: Wrap makes the queue
	pump   bool // Options.OutboundInject: injection on without a hold
	holds  atomic.Int64
	mtu    int
	st     atomic.Pointer[state]
	cur    atomic.Pointer[wrapped] // the TUN Inject writes to (the last Wrap)

	mu    sync.Mutex // guards flows and frags
	flows *match.Flows
	frags match.Frags

	allowed, denied, malformed, fragment, consumed atomic.Uint64
	wakes, wakeFailed                              atomic.Uint64
}

// New returns a Filter passing all, with its flow table allocated now
// (never grown).
func New(o Options) *Filter {
	n := o.MaxFlows
	if n <= 0 {
		n = DefaultMaxFlows
	}
	var seed [8]byte
	rand.Read(seed[:]) // never fails (crypto/rand)
	mtu := o.MTU
	if mtu <= 0 {
		mtu = 65535
	}
	f := &Filter{local: o.LocalService, inject: o.OutboundInject || o.InjectOnDemand, pump: o.OutboundInject, mtu: mtu, flows: match.NewFlows(n, binary.LittleEndian.Uint64(seed[:]))}
	f.st.Store(&state{})
	return f
}

// SetRules implements core.PacketFilter: packets read after it returns
// are decided by spec. Tracked flows are kept; remembered first fragments
// are not (a Write already deciding under the old rules may still record
// one, as packets in flight may see either set).
func (f *Filter) SetRules(spec core.FilterSpec, self []netip.Prefix) {
	st := &state{enforce: spec.Enforce}
	if spec.Enforce {
		st.pol = match.Policy{Rules: match.Compile(spec.Rules), Self: make([]netip.Addr, len(self))}
		for i, p := range self {
			st.pol.Self[i] = p.Addr()
		}
		if spec.SSH { // SYNs to the node's SSH port: only from the peers SSH lets in
			st.pol.Port, st.pol.From = core.SSHPort, slices.Clone(spec.SSHFrom)
		}
	}
	f.mu.Lock()
	f.frags.Reset() // first fragments accepted under the old rules let no later fragment through
	f.st.Store(st)
	f.mu.Unlock()
}

// Stats reads the counters.
func (f *Filter) Stats() Stats {
	s := Stats{Enforcing: f.st.Load().enforce, Allowed: f.allowed.Load(), DroppedDenied: f.denied.Load(), DroppedMalformed: f.malformed.Load(), DroppedFragment: f.fragment.Load(), Consumed: f.consumed.Load()}
	s.Dropped = s.DroppedDenied + s.DroppedMalformed + s.DroppedFragment
	f.mu.Lock()
	s.Flows, s.MaxFlows, s.FlowEvictions = f.flows.Len(), f.flows.Cap(), f.flows.Evictions()
	f.mu.Unlock()
	return s
}

// Wrap returns dev behind the filter (wgdevice.Options.WrapTUN). A new
// TUN starts with no tracked flows: the flows of the one before it end
// with it. Closing the wrapper closes dev.
func (f *Filter) Wrap(dev tun.Device) tun.Device {
	f.mu.Lock()
	f.flows.Reset()
	f.frags.Reset()
	f.mu.Unlock()
	w := &wrapped{Device: dev, f: f}
	if f.inject {
		w.out, w.answers = make(chan []byte, outQueue), make(chan []byte, answerQueue)
		w.reads, w.req, w.done = make(chan pumpRead), make(chan struct{}, 1), make(chan struct{})
		if d, ok := dev.(interface{ File() *os.File }); ok {
			w.file = d.File()
		}
	}
	f.cur.Store(w)
	return w
}

// outQueue bounds the packets InjectOutboundWait holds for the next
// Read; more are waited for. It holds a TCP burst of an in-tunnel service
// (a gVisor sender's window of 1280-byte segments) between two Reads;
// about 1.3 MB when full.
const outQueue = 1024

// answerQueue bounds the packets InjectOutbound holds (MagicDNS answers
// to peers); more are refused (ErrOutboundFull). Its own queue, which
// Read empties first, so a bulk sender filling outQueue never starves
// them.
const answerQueue = 256

// HoldOutbound turns outbound injection on (Options.InjectOnDemand) until
// release is called; holds nest. The first hold wakes a Read parked in
// the device (a TUN with a File, by a read deadline in the past) so the
// next Read already returns injected packets while the OS sends nothing;
// a TUN without one (the userspace netstack) switches at its next packet.
// After the last release Read goes back to reading the device directly,
// once the read the pump has out returns. release is idempotent.
func (f *Filter) HoldOutbound() (release func()) {
	if f.holds.Add(1) == 1 && !f.pump { // with OutboundInject the pump runs already
		if w := f.cur.Load(); w != nil {
			w.wake()
		}
	}
	var once sync.Once
	return func() { once.Do(func() { f.holds.Add(-1) }) }
}

// pumping reports whether Read is to run the pump: injection is on.
func (f *Filter) pumping() bool { return f.pump || f.holds.Load() > 0 }

// Outbound injection errors.
var (
	ErrNoOutboundInject = errors.New("packetfilter: outbound injection is off (Options.OutboundInject)")
	ErrOutboundFull     = errors.New("packetfilter: outbound queue full")
)

// InjectOutbound writes pkt (an IP packet, copied) toward WireGuard
// through the TUN the filter wraps now, as if the OS had sent it but past
// the LocalService and the flow table: how a local service answers a
// peer (an exit node's DNS endpoint). It never blocks: the next Read
// returns it, even while the OS sends nothing. Safe from any goroutine.
func (f *Filter) InjectOutbound(pkt []byte) error {
	w, err := f.outTUN()
	if err != nil {
		return err
	}
	select {
	case w.answers <- slices.Clone(pkt):
		return nil
	default:
		return ErrOutboundFull
	}
}

// InjectOutboundWait is InjectOutbound waiting while the queue is full,
// until ctx ends (its error) or the TUN closes (ErrNoTUN): the bounded
// backpressure of a sender with its own goroutine and queue (an in-tunnel
// TCP stack), never called on the packet path.
func (f *Filter) InjectOutboundWait(ctx context.Context, pkt []byte) error {
	w, err := f.outTUN()
	if err != nil {
		return err
	}
	select {
	case w.out <- slices.Clone(pkt):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-w.done:
		return ErrNoTUN
	}
}

// outTUN is the TUN outbound injection writes to now, or why there is
// none.
func (f *Filter) outTUN() (*wrapped, error) {
	w := f.cur.Load()
	switch {
	case !f.inject || !f.pumping():
		return nil, ErrNoOutboundInject
	case w == nil:
		return nil, ErrNoTUN
	}
	return w, nil
}

// InjectOffset is the headroom Inject leaves before a packet, as
// wireguard-go does for its writes (device.MessageTransportOffsetContent):
// the TUN may write its own header there (utun's family, a virtio
// header).
const InjectOffset = 16

// ErrNoTUN is Inject's error before the first Wrap.
var ErrNoTUN = errors.New("packetfilter: no TUN to inject into yet")

// Inject writes pkt (an IP packet, copied) to the OS through the TUN the
// filter wraps now, past the rules and the LocalService: it is how a
// local service (the MagicDNS resolver) answers the host. Safe to call
// from any goroutine; it takes no filter lock.
func (f *Filter) Inject(pkt []byte) error {
	w := f.cur.Load()
	if w == nil {
		return ErrNoTUN
	}
	buf := make([]byte, InjectOffset+len(pkt))
	copy(buf[InjectOffset:], pkt)
	if _, err := w.Device.Write([][]byte{buf}, InjectOffset); err != nil {
		return fmt.Errorf("packetfilter: inject: %w", err)
	}
	return nil
}

// wrapped is a TUN behind the filter. With outbound injection a pump
// goroutine reads the OS's packets into its own buffers, so a Read can
// return injected packets while the OS sends nothing.
type wrapped struct {
	tun.Device
	f *Filter

	out     chan []byte   // injected packets (InjectOutboundWait)
	answers chan []byte   // injected packets (InjectOutbound), read first
	file    *os.File      // the device's, when it has one: wake's read deadline
	req     chan struct{} // asks the idle pump for one device Read
	reads   chan pumpRead // the pump's read; its packets are in pbufs until the next req
	done    chan struct{} // closed by Close: the pump stops
	once    sync.Once     // starts the pump, at the first Read
	closing sync.Once
	pending bool // a req is out and its read not taken yet (Read's goroutine only)
	pbufs   [][]byte
	psizes  []int
}

// wake makes a device Read parked now (or the next one) return at once
// with os.ErrDeadlineExceeded, which Read takes as "look again at the
// mode": a deadline in the past, cleared by Read. Without a File, or
// when the device refuses deadlines, the parked Read returns only with
// the OS's next packet: counted (WakeStats.Failed), never an error,
// since injection still works once the OS sends.
func (w *wrapped) wake() {
	if w.file == nil || w.file.SetReadDeadline(time.Unix(1, 0)) != nil {
		w.f.wakeFailed.Add(1)
		return
	}
	w.f.wakes.Add(1)
}

// woken reports whether a device Read's result is wake's deadline, and
// clears it.
func (w *wrapped) woken(n int, err error) bool {
	if n != 0 || w.file == nil || !errors.Is(err, os.ErrDeadlineExceeded) {
		return false
	}
	w.file.SetReadDeadline(time.Time{}) // drop: wake set it on this same file; a failure shows as the next Read's error
	return true
}

// pumpRead is one Read of the pump: the device's packets in pbufs.
type pumpRead struct {
	n   int
	err error
}

// Close stops the pump (if any) and closes the TUN.
func (w *wrapped) Close() error {
	if w.done != nil {
		w.closing.Do(func() { close(w.done) })
	}
	return w.Device.Close()
}

// pumpLoop reads the device once per req until Close, handing each read
// to Read; between a read and the next req it does not touch pbufs.
func (w *wrapped) pumpLoop(offset int) {
	for {
		select {
		case <-w.req:
		case <-w.done:
			return
		}
		n, err := w.Device.Read(w.pbufs, w.psizes, offset)
		select {
		case w.reads <- pumpRead{n, err}:
		case <-w.done:
			return
		}
	}
}

// pumped is Read with outbound injection: injected packets first (they
// skip the LocalService and the flow table: injected is false then),
// InjectOutbound's before InjectOutboundWait's, else the pump's next
// read, copied into bufs.
func (w *wrapped) pumped(bufs [][]byte, sizes []int, offset int) (n int, injected bool, err error) {
	w.once.Do(func() {
		w.pbufs, w.psizes = make([][]byte, len(bufs)), make([]int, len(bufs))
		for i := range w.pbufs {
			w.pbufs[i] = make([]byte, offset+w.f.mtu)
		}
		go w.pumpLoop(offset)
	})
	if !w.pending {
		w.pending = true
		w.req <- struct{}{} // the pump is idle: buffered, never blocks
	}
	take := func(p []byte) bool {
		if len(p) > len(bufs[n])-offset {
			return false // larger than the caller's buffer: dropped
		}
		sizes[n] = copy(bufs[n][offset:], p)
		n++
		return true
	}
	select {
	case p := <-w.answers: // a waiting answer goes before any bulk packet
		take(p)
	default:
		select {
		case p := <-w.answers:
			take(p)
		case p := <-w.out:
			take(p)
		case r := <-w.reads:
			w.pending = false
			for i := range min(r.n, len(bufs)) {
				if !take(w.pbufs[i][offset : offset+w.psizes[i]]) {
					sizes[n], n = 0, n+1 // keeps the count; wireguard-go skips a size 0
				}
			}
			return n, false, r.err
		case <-w.done:
			return 0, false, os.ErrClosed
		}
	}
	for n < len(bufs) { // the rest of the batch: answers first
		select {
		case p := <-w.answers:
			take(p)
		default:
			select {
			case p := <-w.out:
				take(p)
			default:
				return n, true, nil
			}
		}
	}
	return n, true, nil
}

// Read reads packets from the OS, offers each to the LocalService (a
// taken packet's size becomes 0, which wireguard-go skips) and, while
// enforcing, records the flows the rest start. With outbound injection
// it also returns injected packets, which skip both.
func (w *wrapped) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	var n int
	var err error
	for {
		if w.out != nil && (w.pending || w.f.pumping()) {
			var injected bool
			if n, injected, err = w.pumped(bufs, sizes, offset); injected {
				return n, err
			}
		} else {
			n, err = w.Device.Read(bufs, sizes, offset)
		}
		if !w.woken(n, err) {
			break
		}
	}
	f := w.f
	st := f.st.Load()
	if n <= 0 || (!st.enforce && f.local == nil) {
		return n, err
	}
	if f.local != nil { // first, and never under f.mu: the service may call back into f
		var consumed uint64
		for i := range n {
			if pkt, ok := packet(bufs[i], sizes[i], offset); ok && f.local.Outbound(pkt) {
				sizes[i] = 0
				consumed++
			}
		}
		f.consumed.Add(consumed)
	}
	if !st.enforce {
		return n, err
	}
	f.mu.Lock()
	for i := range n {
		if pkt, ok := packet(bufs[i], sizes[i], offset); ok {
			if p, ok := match.Parse(pkt); ok {
				match.Outbound(&p, f.flows)
			}
		}
	}
	f.mu.Unlock()
	return n, err
}

// Write decides each packet from WireGuard, offers the accepted ones to
// the LocalService and writes the rest to the OS. It compacts bufs in
// place (wireguard-go frees its buffers through its own elements, not
// bufs) and skips the OS write when nothing is left. A dropped or taken
// packet counts as written.
func (w *wrapped) Write(bufs [][]byte, offset int) (int, error) {
	f := w.f
	st := f.st.Load()
	if !st.enforce && f.local == nil {
		return w.Device.Write(bufs, offset)
	}
	kept := bufs[:0]
	if st.enforce {
		var allowed, denied, malformed, fragment uint64
		f.mu.Lock()
		for _, b := range bufs {
			pkt, ok := packet(b, len(b)-offset, offset)
			var p match.Packet
			if ok {
				p, ok = match.Parse(pkt)
			}
			switch {
			case !ok:
				malformed++
			default:
				switch st.pol.Inbound(&p, f.flows, &f.frags) {
				case match.Accept:
					kept = append(kept, b)
					allowed++
				case match.DropFragment:
					fragment++
				default:
					denied++
				}
			}
		}
		f.mu.Unlock()
		f.allowed.Add(allowed)
		f.denied.Add(denied)
		f.malformed.Add(malformed)
		f.fragment.Add(fragment)
	} else {
		kept = bufs
	}
	if f.local != nil {
		all := kept
		kept = kept[:0]
		var consumed uint64
		for _, b := range all {
			if pkt, ok := packet(b, len(b)-offset, offset); ok && f.local.Inbound(pkt) {
				consumed++
			} else {
				kept = append(kept, b)
			}
		}
		f.consumed.Add(consumed)
	}
	if len(kept) == 0 {
		return len(bufs), nil
	}
	n, err := w.Device.Write(kept, offset)
	if err != nil {
		return n, err
	}
	return n + len(bufs) - len(kept), nil
}

// packet is buf's packet at offset with size bytes; false when that is
// empty or outside buf.
func packet(buf []byte, size, offset int) ([]byte, bool) {
	if size < 1 || offset < 0 || offset > len(buf) || size > len(buf)-offset {
		return nil, false
	}
	return buf[offset : offset+size], true
}
