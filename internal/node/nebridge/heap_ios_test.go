//go:build ios

package nebridge

// The iOS memory tier (plan 4 Phase 5, DW-5.2 and DW-5.5), run on a pool
// simulator by scripts/ios/heap.sh (make test-ios-heap) against the Mac
// fixture (internal/e2e TestIOSHeapFixture), and skipped without it. The
// bridge runs with the real GOOS=ios wireguard-go vars and this package's
// iOS tuning over a channel TUN; the test writes raw IPv4 packets into the
// TUN and reads the replies from it (no TCP stack: gvisor would distort
// the heap). Steps: (a) a UDP stream to peer 0, (b) netmap churn, (c) a
// DERP flood into a stalled TUN reader, (d) a flood to 50 offline peers
// with ICMP echo to peer 1 and (a)'s stream; then the negative control,
// (d) on a second handle with StagedBudget 0, which must stall.

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"runtime/metrics"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/ryanthedev/lochness/internal/platform/poll"
)

// The iOS-tier budgets (MEMORY.md records the runs that fixed them).
const (
	iosLiveHeapBudget   = 12 << 20 // live heap after GC at the end
	iosMappedBudget     = 24 << 20 // peak total - heap/released during (a)-(e)
	iosGoroutineSlack   = 16       // goroutines <= B + 2*N + slack
	iosPerPeerHeap      = 64 << 10 // marginal heap per netmap peer (21 vs 201)
	iosPerPeerGoroutine = 2        // marginal goroutines per netmap peer
)

// The traffic of the steps.
const (
	streamPPS   = 500 // (a): to peer 0's sink, which echoes every 10th
	offlinePPS  = 200 // (d): in all, over 50 offline peers
	offlineN    = 50
	icmpPPS     = 10 // (d): to peer 1
	derpPPS     = 2000
	streamPort  = 40000
	heapFakes   = 180
	onlinePeers = 21 // the fixture's 20 netstack peers and its DERP-only one
)

// scaled is d times LOCHNESS_IOS_HEAP_SCALE (default 1; a smaller value
// shortens the traffic for a quick look and is never recorded).
func scaled(d time.Duration) time.Duration {
	if f, err := strconv.ParseFloat(os.Getenv("LOCHNESS_IOS_HEAP_SCALE"), 64); err == nil && f > 0 {
		return time.Duration(float64(d) * f)
	}
	return d
}

type heapFixture struct {
	URL     string   `json:"url"`
	AuthKey string   `json:"auth_key"`
	Control string   `json:"control"`
	Peers   []string `json:"peers"`
}

// fixtureClient talks to the fixture with no kept-alive connection, whose
// two goroutines would count in the goroutine samples.
var fixtureClient = &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}

func (f *heapFixture) post(t *testing.T, path string, v url.Values, out any) {
	t.Helper()
	resp, err := fixtureClient.PostForm(f.Control+path, v)
	if err != nil {
		t.Fatalf("fixture %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("fixture %s: %s %q %v", path, resp.Status, body, err)
	}
	if out != nil {
		check(t, json.Unmarshal(body, out))
	}
}

func (f *heapFixture) received(t *testing.T, peer int) int64 {
	t.Helper()
	resp, err := fixtureClient.Get(f.Control + "/stats")
	if err != nil {
		t.Fatalf("fixture stats: %v", err)
	}
	defer resp.Body.Close()
	var st struct{ Received []int64 }
	check(t, json.NewDecoder(resp.Body).Decode(&st))
	return st.Received[peer]
}

// heapTUN makes the bridge's TUNs: the test writes packets into the
// current one and a reader goroutine per TUN sorts the replies.
type heapTUN struct {
	cur     atomic.Pointer[tuntest.ChannelTUN]
	icmpID  uint16
	done    chan struct{}
	stalled atomic.Pointer[chan struct{}] // set: the reader stops reading until it is closed

	streamEchoes atomic.Int64
	mu           sync.Mutex
	replies      []time.Time // ICMP echo replies, in arrival order
	answered     map[uint16]bool
}

func newHeapTUN() *heapTUN {
	return &heapTUN{icmpID: 0x4c4e, done: make(chan struct{}), answered: map[uint16]bool{}}
}

func (h *heapTUN) newTUN(int) (tun.Device, func(int) error, error) {
	ch := tuntest.NewChannelTUN()
	h.cur.Store(ch)
	go h.read(ch)
	return ch.TUN(), func(int) error { return nil }, nil
}

func (h *heapTUN) read(ch *tuntest.ChannelTUN) {
	for {
		var p []byte
		select {
		case <-h.done:
			return
		case p = <-ch.Inbound:
		}
		if s := h.stalled.Load(); s != nil {
			select {
			case <-*s:
			case <-h.done:
				return
			}
		}
		if len(p) < 28 || p[0]>>4 != 4 {
			continue
		}
		ihl := int(p[0]&0xf) * 4
		switch {
		case p[9] == 1 && p[ihl] == 0 && binary.BigEndian.Uint16(p[ihl+4:]) == h.icmpID:
			h.mu.Lock()
			h.replies = append(h.replies, time.Now())
			h.answered[binary.BigEndian.Uint16(p[ihl+6:])] = true
			h.mu.Unlock()
		case p[9] == 17 && binary.BigEndian.Uint16(p[ihl:]) == sinkPort && binary.BigEndian.Uint16(p[ihl+2:]) == streamPort:
			h.streamEchoes.Add(1)
		}
	}
}

// resetICMP forgets the echo replies seen so far.
func (h *heapTUN) resetICMP() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.replies, h.answered = nil, map[uint16]bool{}
}

// icmpStats is the replies since resetICMP: the fewest in any 1 s window
// of [start, end), the longest gap with none, and how many of seqs
// requests were answered.
func (h *heapTUN) icmpStats(start, end time.Time, seqs int) (minPerSec int, gap time.Duration, answered int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	windows := make([]int, int(end.Sub(start)/time.Second))
	last := start
	for _, r := range h.replies {
		if i := int(r.Sub(start) / time.Second); i >= 0 && i < len(windows) {
			windows[i]++
		}
		gap, last = max(gap, r.Sub(last)), r
	}
	gap = max(gap, end.Sub(last))
	minPerSec = seqs
	for _, w := range windows {
		minPerSec = min(minPerSec, w)
	}
	return minPerSec, gap, len(h.answered)
}

// lastReply is when the latest echo reply came (zero: none yet).
func (h *heapTUN) lastReply() time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.replies) == 0 {
		return time.Time{}
	}
	return h.replies[len(h.replies)-1]
}

// sender writes packets into the TUN; a write the device does not take
// within 1 s is counted as not sent (the device may be stalled).
type sender struct {
	h       *heapTUN
	timer   *time.Timer
	sent    int
	blocked int
}

func (h *heapTUN) newSender() *sender { return &sender{h: h, timer: time.NewTimer(time.Hour)} }

func (s *sender) send(p []byte) {
	s.timer.Reset(time.Second)
	select {
	case s.h.cur.Load().Outbound <- p:
		s.sent++
	case <-s.timer.C:
		s.blocked++
	case <-s.h.done:
	}
}

// every runs f each period until stop closes, then reports its sender.
func every(period time.Duration, stop <-chan struct{}, s *sender, f func(*sender)) <-chan *sender {
	out := make(chan *sender, 1)
	go func() {
		tick := time.NewTicker(period)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				out <- s
				return
			case <-tick.C:
				f(s)
			}
		}
	}()
	return out
}

// ipv4 is an IPv4 packet src -> dst of proto with payload.
func ipv4(proto byte, src, dst netip.Addr, payload []byte) []byte {
	p := make([]byte, 20+len(payload))
	p[0], p[8], p[9] = 0x45, 64, proto
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	s4, d4 := src.As4(), dst.As4()
	copy(p[12:], s4[:])
	copy(p[16:], d4[:])
	binary.BigEndian.PutUint16(p[10:], ^csum(p[:20]))
	copy(p[20:], payload)
	return p
}

func udp(src, dst netip.Addr, sport, dport uint16, size int) []byte {
	u := make([]byte, 8+size)
	binary.BigEndian.PutUint16(u[0:], sport)
	binary.BigEndian.PutUint16(u[2:], dport)
	binary.BigEndian.PutUint16(u[4:], uint16(len(u))) // checksum 0: none (IPv4)
	return ipv4(17, src, dst, u)
}

func icmpEcho(src, dst netip.Addr, id, seq uint16) []byte {
	m := make([]byte, 8+32)
	m[0] = 8
	binary.BigEndian.PutUint16(m[4:], id)
	binary.BigEndian.PutUint16(m[6:], seq)
	binary.BigEndian.PutUint16(m[2:], ^csum(m))
	return ipv4(1, src, dst, m)
}

func csum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	return uint16(s)
}

const sinkPort = 7

// memSample is the process's memory and goroutines at one point.
type memSample struct {
	mapped     uint64 // /memory/classes/total - /memory/classes/heap/released
	goroutines int
}

func sampleMem() memSample {
	s := []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"}}
	metrics.Read(s)
	return memSample{mapped: s[0].Value.Uint64() - s[1].Value.Uint64(), goroutines: runtime.NumGoroutine()}
}

// liveHeap is the live heap after two GCs (membudget_test.go).
func liveHeap() uint64 {
	var ms runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&ms)
	return ms.HeapAlloc
}

// sampler records the peak mapped memory and how far the goroutines
// went over B + 2*N, every 100 ms.
type sampler struct {
	stop       chan struct{}
	done       chan struct{}
	peakMapped atomic.Uint64
	peakG      atomic.Int64
	overBound  atomic.Int64 // max goroutines - (B + 2*N)
}

func startSampler(b int, peers func() int) *sampler {
	s := &sampler{stop: make(chan struct{}), done: make(chan struct{})}
	s.overBound.Store(-1 << 31)
	go func() {
		defer close(s.done)
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		for {
			m := sampleMem()
			if m.mapped > s.peakMapped.Load() {
				s.peakMapped.Store(m.mapped)
			}
			if int64(m.goroutines) > s.peakG.Load() {
				s.peakG.Store(int64(m.goroutines))
			}
			if over := int64(m.goroutines - (b + 2*peers())); over > s.overBound.Load() {
				s.overBound.Store(over)
			}
			select {
			case <-s.stop:
				return
			case <-tick.C:
			}
		}
	}()
	return s
}

func (s *sampler) end() { close(s.stop); <-s.done }

// heapResult is what the run measured (written for MEMORY.md).
type heapResult struct {
	lines []string
}

func (r *heapResult) add(format string, args ...any) {
	r.lines = append(r.lines, fmt.Sprintf(format, args...))
}

func mib(v uint64) string { return fmt.Sprintf("%.2f MiB", float64(v)/(1<<20)) }

// offlineFlood is step (d)'s traffic on top of the stream: UDP to the
// offline peers and ICMP echo to peer 1. It returns the echo requests sent.
type offlineFlood struct {
	stop    chan struct{}
	udp     <-chan *sender
	icmp    <-chan *sender
	seqs    atomic.Int64
	started time.Time
}

func startOfflineFlood(h *heapTUN, self, echoPeer netip.Addr, offline []netip.Addr) *offlineFlood {
	f := &offlineFlood{stop: make(chan struct{}), started: time.Now()}
	pkts := make([][]byte, len(offline))
	for i, a := range offline {
		pkts[i] = udp(self, a, streamPort+1, 9, 200)
	}
	next := 0
	f.udp = every(10*time.Millisecond, f.stop, h.newSender(), func(s *sender) {
		for range offlinePPS / 100 {
			s.send(pkts[next%len(pkts)])
			next++
		}
	})
	f.icmp = every(time.Second/icmpPPS, f.stop, h.newSender(), func(s *sender) {
		s.send(icmpEcho(self, echoPeer, h.icmpID, uint16(f.seqs.Add(1))))
	})
	return f
}

func (f *offlineFlood) end() (udp, icmp *sender) { close(f.stop); return <-f.udp, <-f.icmp }

func startStream(h *heapTUN, self, dst netip.Addr) (stop chan struct{}, done <-chan *sender) {
	stop = make(chan struct{})
	pkt := udp(self, dst, streamPort, sinkPort, 200)
	return stop, every(10*time.Millisecond, stop, h.newSender(), func(s *sender) {
		for range streamPPS / 100 {
			s.send(pkt)
		}
	})
}

func TestP4_DW_5_2_IOSHeap(t *testing.T) {
	fixturePath := os.Getenv("LOCHNESS_IOS_HEAP_FIXTURE")
	if fixturePath == "" {
		t.Skip("the iOS heap test runs only under scripts/ios/heap.sh (LOCHNESS_IOS_HEAP_FIXTURE)")
	}
	raw, err := os.ReadFile(fixturePath)
	check(t, err)
	var fx heapFixture
	check(t, json.Unmarshal(raw, &fx))
	if len(fx.Peers) != onlinePeers {
		t.Fatalf("fixture has %d peers, want %d", len(fx.Peers), onlinePeers)
	}
	res := &heapResult{}
	defer func() {
		if out := os.Getenv("LOCHNESS_IOS_HEAP_OUT"); out != "" {
			if err := os.WriteFile(out, []byte(strings.Join(res.lines, "\n")+"\n"), 0o644); err != nil {
				t.Errorf("writing %s: %v", out, err)
			}
		}
	}()
	res.add("- Simulator runtime %s, %s, NumCPU %d, GOMAXPROCS %d", cmpEnv("SIMULATOR_RUNTIME_VERSION"), runtime.Version(), runtime.NumCPU(), runtime.GOMAXPROCS(0))

	ht := newHeapTUN()
	defer close(ht.done)
	host := &testHost{secrets: map[string][]byte{}}
	host.fd.Store(7)
	b := New(host, Options{NewTUN: ht.newTUN})
	host.b.Store(b)
	f := permanentHolders(iosBatchSize, iosReadersPerFamily)
	res.add("- Tuning: C %d, G %d, F %d (connmgr BatchSize %d, ReadersPerFamily %d, DERPQueueLen %d, DERPSlotSize %d), H %d; queues 64; memory limit 24 MiB",
		b.pool.PoolCap, b.pool.StagedBudget, f, iosBatchSize, iosReadersPerFamily, iosDERPQueueLen, iosDERPSlotSize, b.pool.Headroom)
	dir := t.TempDir()
	cfg := fmt.Appendf(nil, `{"v":1,"server_url":%q,"state_dir":%q,"auth_key":%q,"hostname":"sim"}`, fx.URL, dir, fx.AuthKey)
	h, err := b.Start(cfg)
	check(t, err)
	stopped := false
	defer func() {
		if !stopped {
			b.Stop(h)
		}
	}()
	plane := func() *tunedPlane {
		b.mu.Lock()
		defer b.mu.Unlock()
		if tn := b.tunnels[h]; tn != nil {
			if n := tn.n.Load(); n != nil {
				return n.plane
			}
		}
		return nil
	}
	peersNow := func() int {
		if p := plane(); p != nil {
			return int(p.peers.Load())
		}
		return 0
	}
	runningWith := func(h int32, n int, what string) status {
		var st status
		poll.Until(t, 60*time.Second, what, func() bool {
			st = statusOf(t, b, h)
			return st.BackendState == "Running" && len(st.Peers) >= n && len(st.Self.Addresses) > 0
		}, func() string { r, _ := b.Status(h); return string(r) })
		return st
	}
	st := runningWith(h, onlinePeers, "Running with the fixture's 21 peers")
	self := st.Self.Addresses[0].Addr()
	peer0, peer1 := netip.MustParseAddr(fx.Peers[0]), netip.MustParseAddr(fx.Peers[1])
	ping := func(dst netip.Addr, what string) {
		ht.resetICMP()
		s := ht.newSender()
		seq := uint16(0)
		poll.Until(t, 60*time.Second, what, func() bool {
			seq++
			s.send(icmpEcho(self, dst, ht.icmpID, seq))
			return !ht.lastReply().IsZero()
		}, nil)
	}
	ping(peer0, "an echo reply from peer 0")
	ping(peer1, "an echo reply from peer 1")

	settle(t)
	profile(t, "goroutines-21")
	h21, s21 := liveHeap(), sampleMem()
	n21 := peersNow()
	base := s21.goroutines - 2*n21
	res.add("- At %d netmap peers: live heap %s, total - heap/released %s (idle), goroutines %d, so B = %d", n21, mib(h21), mib(s21.mapped), s21.goroutines, base)

	var fakes []struct {
		ID uint64 `json:"id"`
		IP string `json:"ip"`
	}
	fx.post(t, "/fakes", url.Values{"n": {strconv.Itoa(heapFakes)}}, &fakes)
	runningWith(h, onlinePeers+heapFakes, "Running with 201 peers")
	poll.Until(t, 60*time.Second, "the device holding 201 peers", func() bool { return peersNow() == onlinePeers+heapFakes }, nil)
	settle(t)
	profile(t, "goroutines-201")
	h201, s201 := liveHeap(), sampleMem()
	n201 := peersNow()
	perPeerHeap := (int64(h201) - int64(h21)) / int64(n201-n21)
	perPeerG := float64(s201.goroutines-s21.goroutines) / float64(n201-n21)
	res.add("- At %d netmap peers: live heap %s, total - heap/released %s, goroutines %d; marginal per peer: heap %d B (budget %d), goroutines %.2f (budget %d)",
		n201, mib(h201), mib(s201.mapped), s201.goroutines, perPeerHeap, iosPerPeerHeap, perPeerG, iosPerPeerGoroutine)
	if perPeerHeap > iosPerPeerHeap {
		t.Errorf("per-peer heap %d B over %d", perPeerHeap, iosPerPeerHeap)
	} else if perPeerHeap < 0 {
		t.Logf("per-peer heap below 0 (GC noise): not judged")
	}
	if perPeerG > iosPerPeerGoroutine {
		t.Errorf("per-peer goroutines %.2f over %d", perPeerG, iosPerPeerGoroutine)
	}
	if _, hd := plane().headroom(); hd < 0 {
		t.Errorf("pool headroom %d at %d peers", hd, n201)
	}

	smp := startSampler(base, peersNow)
	// (a) the stream alone.
	rx0 := fx.received(t, 0)
	stopA, doneA := startStream(ht, self, peer0)
	aStart := time.Now()
	time.Sleep(scaled(30 * time.Second)) // traffic duration, not a wait for a condition
	rxA := fx.received(t, 0) - rx0
	rateA := float64(rxA) / time.Since(aStart).Seconds()
	close(stopA)
	sa := <-doneA
	res.add("- Paths: peer 0 %s, peer 1 %s, the DERP-only peer %s", pathOf(t, b, h, peer0), pathOf(t, b, h, peer1), pathOf(t, b, h, netip.MustParseAddr(fx.Peers[onlinePeers-1])))
	res.add("- (a) stream %d/s for %s: sent %d (blocked %d), peer 0 got %d (%.0f/s), echoes %d", streamPPS, scaled(30*time.Second), sa.sent, sa.blocked, rxA, rateA, ht.streamEchoes.Load())
	if sa.blocked > 0 || rateA < 0.9*streamPPS {
		t.Errorf("(a) baseline: %d blocked writes, %.0f/s delivered of %d/s", sa.blocked, rateA, streamPPS)
	}

	// (b) a netmap change every second.
	var churn struct{ Steps int }
	fx.post(t, "/churn", url.Values{"seconds": {strconv.Itoa(int(scaled(30*time.Second) / time.Second))}}, &churn)
	res.add("- (b) churn: %d netmap changes, 1 s apart", churn.Steps)

	// (c) a DERP flood into the stalled TUN reader.
	resume := make(chan struct{})
	ht.stalled.Store(&resume)
	var flood struct{ Sent, Failed int }
	fx.post(t, "/flood", url.Values{"dst": {self.String()}, "pps": {strconv.Itoa(derpPPS)}, "seconds": {strconv.Itoa(int(scaled(10*time.Second) / time.Second))}}, &flood)
	ht.stalled.Store(nil)
	close(resume)
	res.add("- (c) DERP flood %d/s from the DERP-only peer with the TUN reader stalled: sent %d (failed %d)", derpPPS, flood.Sent, flood.Failed)
	ping(peer1, "an echo reply after the DERP stall")

	// (d) offline-peer flood, echo and the stream.
	offline := make([]netip.Addr, offlineN)
	for i := range offline {
		offline[i] = netip.MustParseAddr(fakes[i].IP)
	}
	flushes0 := statusOf(t, b, h).Bridge.StagedFlushes
	ht.resetICMP()
	rx0 = fx.received(t, 0)
	stopD, doneD := startStream(ht, self, peer0)
	fl := startOfflineFlood(ht, self, peer1, offline)
	time.Sleep(scaled(60 * time.Second)) // traffic duration
	end := time.Now()
	rxD := fx.received(t, 0) - rx0
	rateD := float64(rxD) / end.Sub(fl.started).Seconds()
	su, si := fl.end()
	close(stopD)
	sd := <-doneD
	minPerSec, gap, answered := ht.icmpStats(fl.started, end, int(fl.seqs.Load()))
	flushes := statusOf(t, b, h).Bridge.StagedFlushes - flushes0
	ratio := float64(answered) / float64(max(si.sent, 1))
	res.add("- (d) %d/s to %d offline peers (sent %d, blocked %d) + echo %d/s to peer 1 (sent %d, answered %d = %.1f%%, fewest per 1 s window %d, longest gap %s) + stream (sent %d, blocked %d, %.0f/s delivered vs %.0f/s in (a)); staged_flushes +%d",
		offlinePPS, offlineN, su.sent, su.blocked, icmpPPS, si.sent, answered, 100*ratio, minPerSec, gap.Round(time.Millisecond), sd.sent, sd.blocked, rateD, rateA, flushes)
	if minPerSec < 1 || ratio < 0.95 || flushes == 0 || rateD < 0.9*rateA || rateD > 1.1*rateA {
		t.Errorf("(d) liveness: fewest replies per second %d, answered %.1f%%, flushes %d, stream %.0f/s vs %.0f/s", minPerSec, 100*ratio, flushes, rateD, rateA)
	}
	// (e) the packet filter's flow table filled to the iOS MaxFlows (plan
	// 3 DW-4.9): twice iosMaxFlows distinct outbound UDP flows to peer 0.
	se := ht.newSender()
	for i := range 2 * iosMaxFlows {
		se.send(udp(self, peer0, uint16(20000+i), streamPort, 32))
	}
	var fb BridgeStatus
	poll.Until(t, 30*time.Second, "the flow table full", func() bool {
		fb = statusOf(t, b, h).Bridge
		return fb.FilterFlows == iosMaxFlows && fb.FilterFlowEvictions > 0
	}, func() string { return fmt.Sprintf("%+v", fb) })
	res.add("- (e) flow table: %d outbound UDP flows (sent %d, blocked %d): %d of %d held, %d evicted, %d dropped inbound",
		2*iosMaxFlows, se.sent, se.blocked, fb.FilterFlows, fb.FilterMaxFlows, fb.FilterFlowEvictions, fb.FilterDropped)
	smp.end()

	hEnd := liveHeap()
	res.add("- During (a)-(e): peak total - heap/released %s (budget %s), peak goroutines %d, most over B + 2N %d (slack %d); live heap at the end %s (budget %s)",
		mib(smp.peakMapped.Load()), mib(iosMappedBudget), smp.peakG.Load(), smp.overBound.Load(), iosGoroutineSlack, mib(hEnd), mib(iosLiveHeapBudget))
	if smp.peakMapped.Load() > iosMappedBudget {
		t.Errorf("peak total - heap/released %s over %s", mib(smp.peakMapped.Load()), mib(iosMappedBudget))
	}
	if smp.overBound.Load() > iosGoroutineSlack {
		t.Errorf("goroutines went %d over B + 2N, slack %d", smp.overBound.Load(), iosGoroutineSlack)
	}
	if hEnd > iosLiveHeapBudget {
		t.Errorf("live heap %s at the end, over %s", mib(hEnd), mib(iosLiveHeapBudget))
	}
	check(t, b.Stop(h))
	stopped = true

	// Negative control: (d) on a second handle with no staged budget.
	b.pool.StagedBudget = 0
	h2, err := b.Start(fmt.Appendf(nil, `{"v":1,"server_url":%q,"state_dir":%q,"hostname":"sim"}`, fx.URL, dir))
	check(t, err)
	h = h2
	runningWith(h2, onlinePeers+heapFakes-1, "the control handle Running")
	ping(peer1, "an echo reply on the control handle")
	ht.resetICMP()
	ctl := startOfflineFlood(ht, self, peer1, offline)
	var stall time.Duration
	poll.Until(t, scaled(60*time.Second)+5*time.Second, "a 5 s window with no echo reply (StagedBudget 0)", func() bool {
		stall = time.Since(ht.lastReply())
		if ht.lastReply().IsZero() {
			stall = time.Since(ctl.started)
		}
		return stall >= 5*time.Second
	}, func() string { return fmt.Sprint("longest silence so far ", stall) })
	ctlStatus := statusOf(t, b, h2).Bridge
	go ctl.end() // its senders may wait 1 s each on a stalled device
	stopDone := make(chan error, 1)
	go func() { stopDone <- b.Stop(h2) }()
	select {
	case err := <-stopDone:
		res.add("- Negative control (StagedBudget 0, same tuning): no echo reply for %s after %s of (d)'s flood (staged_flushes %d); Stop returned (%v)", stall.Round(time.Millisecond), time.Since(ctl.started).Round(time.Second), ctlStatus.StagedFlushes, err)
	case <-time.After(10 * time.Second):
		res.add("- Negative control (StagedBudget 0, same tuning): no echo reply for %s after %s of (d)'s flood; **finding: Stop did not return within 10 s** (wireguard-go's TUN reader waits in a pool Get that nothing will satisfy)", stall.Round(time.Millisecond), time.Since(ctl.started).Round(time.Second))
	}
	stopped = true
	t.Logf("results:\n%s", strings.Join(res.lines, "\n"))
}

// settle waits until the goroutine count holds still for a second, so a
// sample does not count goroutines of a netmap change still in flight.
func settle(t *testing.T) {
	t.Helper()
	last, since := -1, time.Now()
	poll.Until(t, 30*time.Second, "the goroutine count to settle", func() bool {
		if g := runtime.NumGoroutine(); g != last {
			last, since = g, time.Now()
		}
		return time.Since(since) >= time.Second
	}, func() string { return fmt.Sprint(runtime.NumGoroutine(), " goroutines") })
}

// profile writes the goroutine profile (grouped by stack) to
// $LOCHNESS_IOS_HEAP_PROFILES/name.txt when that is set.
func profile(t *testing.T, name string) {
	dir := os.Getenv("LOCHNESS_IOS_HEAP_PROFILES")
	if dir == "" {
		return
	}
	f, err := os.Create(dir + "/" + name + ".txt")
	check(t, err)
	defer f.Close()
	check(t, pprof.Lookup("goroutine").WriteTo(f, 1))
}

// pathOf is the status path of the peer with address a.
func pathOf(t *testing.T, b *Bridge, h int32, a netip.Addr) string {
	for _, p := range statusOf(t, b, h).Peers {
		for _, pa := range p.Addresses {
			if pa.Addr() == a {
				return fmt.Sprintf("%s%s", p.Path.Kind, map[bool]string{true: " " + p.Path.Addr.String(), false: ""}[p.Path.Addr.IsValid()])
			}
		}
	}
	return "not in the netmap"
}

func cmpEnv(k string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return "unknown"
}
