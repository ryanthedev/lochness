package connmgr

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"tailscale.com/derp"
	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/batchconn"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/derpclient/derpfake"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/memnet"
	"github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
)

// DERP tests run in synctest bubbles: the relay is a derpfake over
// net.Pipe, UDP is memnet, time is virtual.

func derpRegion(id int, relay key.NodePublic) wire.DERPRegion {
	return wire.DERPRegion{ID: id, Code: "t", Nodes: []wire.DERPNode{{Name: "a", HostName: "derp.test", Scheme: "http", Port: 80, PublicKey: tskey.FromNode(relay)}}}
}

func derpMapOf(rs ...wire.DERPRegion) wire.DERPMap {
	m := wire.DERPMap{Regions: map[int]wire.DERPRegion{}}
	for _, r := range rs {
		m.Regions[r.ID] = r
	}
	return m
}

// rig is an open Conn on memnet whose DERP relay is a derpfake.
type rig struct {
	t        *testing.T
	net      *memnet.Network
	c        *Conn
	fns      []conn.ReceiveFunc
	relay    key.NodePrivate
	sessions chan *derpfake.Session
	logs     logtest.Recorder
}

func newRig(t *testing.T, mod ...func(*Options)) *rig {
	t.Helper()
	r := &rig{t: t, net: memnet.New(), relay: key.NewNode(), sessions: make(chan *derpfake.Session, 8)}
	mod = append([]func(*Options){func(o *Options) {
		o.Dial = derpfake.Pipe(func(_ int, nc net.Conn) {
			s, err := derpfake.Relay{Key: r.relay}.Accept(nc)
			if err != nil {
				nc.Close()
				return
			}
			r.sessions <- s
		})
		o.Logf = r.logs.Logf
	}}, mod...)
	r.c, r.fns = open(t, r.net, hostA4, netip.Addr{}, 41641, mod...)
	return r
}

// derp is the DERP receive function.
func (r *rig) derp() conn.ReceiveFunc { return r.fns[len(r.fns)-1] }

func (r *rig) connect() *derpfake.Session {
	r.t.Helper()
	r.c.SetDERPMap(derpMapOf(derpRegion(900, r.relay.Public())))
	s := <-r.sessions
	synctest.Wait()
	return s
}

// wgPacket is a WireGuard transport message carrying seq.
func wgPacket(seq uint64) []byte {
	b := transport()
	binary.BigEndian.PutUint64(b[8:], seq)
	return b
}

func ts(k keys.NodePublic) key.NodePublic { return tskey.ToNode(k) }

func (r *rig) endpoint(k keys.NodePublic) conn.Endpoint {
	r.t.Helper()
	ep, err := r.c.ParseEndpoint(lkOf(k))
	if err != nil {
		r.t.Fatal(err)
	}
	return ep
}

// pathOf is k's entry in Status.
func (r *rig) pathOf(k keys.NodePublic) core.PeerPath {
	for _, p := range r.c.Status() {
		if p.NodeKey == k {
			return p
		}
	}
	r.t.Fatalf("no status for %v", k)
	return core.PeerPath{}
}

// Packets for a peer with no candidate go to the relay; packets from the
// relay reach wireguard-go with the sender's endpoint; packets from no
// peer, too long for the buffer or not WireGuard are dropped and counted.
func TestDERPSendAndReceive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.c.SetPeers([]core.PeerConfig{{NodeKey: peer1}})
		if p := r.pathOf(peer1); p.Kind != core.PathNone {
			t.Fatalf("before DERP: %+v", p)
		}
		if err := r.c.Send([][]byte{[]byte("x")}, r.endpoint(peer1)); !errors.Is(err, errNoPath) {
			t.Fatalf("no DERP, no candidate: %v", err)
		}
		s := r.connect()
		go s.Discard()
		if p := r.pathOf(peer1); p != (core.PeerPath{NodeKey: peer1, Kind: core.PathDERP, Region: 900}) {
			t.Fatalf("on DERP: %+v", p)
		}
		if r.c.HomeDERP() != 900 {
			t.Fatal(r.c.HomeDERP())
		}
		for _, p := range [][]byte{packet(9, 64), wgPacket(1), make([]byte, 3000)} {
			if err := s.Packet(ts(peer1), p); err != nil {
				t.Fatal(err)
			}
		}
		s.Packet(key.NewNode().Public(), wgPacket(2)) // from no peer
		synctest.Wait()
		sizes, eps := recv(t, r.derp(), 4)
		if len(sizes) != 1 || sizes[0] != 64 || eps[0] != r.endpoint(peer1) {
			t.Fatalf("received %v %v", sizes, eps)
		}
		if st := r.c.Stats(); st.Malformed != 1 || st.DERPTooLong != 1 || st.DERPUnknown != 1 {
			t.Fatalf("stats %+v", st)
		}
	})
}

// Sends reach the relay; Send returns nil without a candidate.
func TestDERPSendReachesRelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.c.SetPeers([]core.PeerConfig{{NodeKey: peer1}})
		s := r.connect()
		if err := r.c.Send([][]byte{[]byte("a"), []byte("b")}, r.endpoint(peer1)); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"a", "b"} {
			if dst, data, err := s.NextPacket(); err != nil || dst != ts(peer1) || string(data) != want {
				t.Fatalf("relay got %v %q %v", dst, data, err)
			}
		}
	})
}

// A peer whose direct path is not confirmed gets each packet over DERP
// and over UDP to its first candidate (a UDP error is not returned); a
// packet from one of its candidates confirms the direct path, which then
// gets the UDP copy until trustDirect passes without another, or a
// SetPeers rebuilds the table. The relay copy continues while confirmed
// (a received packet proves only the peer-to-us direction).
func TestDirectConfirmation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		p2 := ap("192.0.2.2:5000")
		sock, err := r.net.Listen(p2)
		if err != nil {
			t.Fatal(err)
		}
		peers := []core.PeerConfig{{NodeKey: peer1}, {NodeKey: peer2, Endpoints: aps("192.0.2.99:1", "192.0.2.2:5000")}}
		r.c.SetPeers(peers)
		s := r.connect()
		ep2 := r.endpoint(peer2)
		if err := r.c.Send([][]byte{wgPacket(1)}, ep2); err != nil {
			t.Fatal(err)
		}
		if dst, _, _ := s.NextPacket(); dst != ts(peer2) {
			t.Fatal("unconfirmed peer's packet not relayed")
		}
		if p := r.pathOf(peer2); p.Kind != core.PathDERP || ep2.DstIP() != netip.MustParseAddr("192.0.2.99") {
			t.Fatalf("unconfirmed: %+v, dst %v", p, ep2.DstIP())
		}
		// peer2 answers from its second candidate.
		r.net.Deliver(p2, ap("192.0.2.1:41641"), wgPacket(2))
		if sizes, eps := recv(t, r.fns[0], 4); len(sizes) != 1 || eps[0] != ep2 {
			t.Fatalf("direct receive %v %v", sizes, eps)
		}
		if p := r.pathOf(peer2); p.Kind != core.PathDirect || p.Addr != p2 || ep2.DstIP() != p2.Addr() {
			t.Fatalf("confirmed: %+v, dst %v", p, ep2.DstIP())
		}
		if err := r.c.Send([][]byte{wgPacket(3)}, ep2); err != nil {
			t.Fatal(err)
		}
		if dst, data, _ := s.NextPacket(); dst != ts(peer2) || binary.BigEndian.Uint64(data[8:]) != 3 {
			t.Fatalf("confirmed peer's packet not relayed: %v %q", dst, data)
		}
		if n := queued(sock); n != 1 { // the unconfirmed packet went to the first candidate
			t.Fatalf("%d packets at the confirmed address, want 1", n)
		}
		time.Sleep(trustDirect + time.Second)
		if p := r.pathOf(peer2); p.Kind != core.PathDERP {
			t.Fatalf("after %v without a packet: %+v", trustDirect, p)
		}
		// Confirmed again, then a SetPeers: unconfirmed.
		r.net.Deliver(p2, ap("192.0.2.1:41641"), wgPacket(4))
		recv(t, r.fns[0], 4)
		r.c.SetPeers(peers)
		if p := r.pathOf(peer2); p.Kind != core.PathDERP {
			t.Fatalf("after SetPeers: %+v", p)
		}
		// The relay drops a peer: its path is no longer derp, until a
		// packet from it comes in.
		s.PeerGone(ts(peer2))
		s.PeerGone(key.NewNode().Public()) // no peer: ignored
		synctest.Wait()
		if p := r.pathOf(peer2); p.Kind != core.PathDirect || p.Addr != ap("192.0.2.99:1") {
			t.Fatalf("gone peer with a candidate: %+v", p)
		}
		s.Packet(ts(peer2), wgPacket(5))
		synctest.Wait()
		if p := r.pathOf(peer2); p.Kind != core.PathDERP {
			t.Fatalf("after a relayed packet: %+v", p)
		}
		// A UDP error on the probe copy is not returned while DERP is up.
		r.c.cur.Load().sock(0).Close()
		if err := r.c.Send([][]byte{wgPacket(6)}, ep2); err != nil {
			t.Fatalf("UDP error returned although relayed: %v", err)
		}
	})
}

// Status shows derp only while the home region's client is connected:
// not while it dials or backs off after the relay hung up, when the
// relay carries nothing.
func TestStatusDERPOnlyWhileConnected(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.c.SetPeers([]core.PeerConfig{{NodeKey: peer1}, {NodeKey: peer2, Endpoints: aps("192.0.2.2:5000")}})
		r.c.SetDERPMap(derpMapOf(derpRegion(900, r.relay.Public())))
		// The dial is accepted but the relay has not answered yet.
		if p := r.pathOf(peer1); p.Kind != core.PathNone {
			t.Fatalf("connecting, no candidate: %+v", p)
		}
		if p := r.pathOf(peer2); p.Kind != core.PathDirect || p.Addr != ap("192.0.2.2:5000") {
			t.Fatalf("connecting, a candidate: %+v", p)
		}
		s := <-r.sessions
		synctest.Wait()
		if p := r.pathOf(peer1); p.Kind != core.PathDERP || p.Region != 900 {
			t.Fatalf("connected: %+v", p)
		}
		s.Close()
		synctest.Wait() // disconnected, backing off before the next dial
		if p := r.pathOf(peer1); p.Kind != core.PathNone {
			t.Fatalf("relay hung up: %+v", p)
		}
		<-r.sessions
		synctest.Wait()
		if p := r.pathOf(peer1); p.Kind != core.PathDERP {
			t.Fatalf("reconnected: %+v", p)
		}
	})
}

// A relayed packet longer than DERP carries (derp.MaxPacketSize; the
// derp client reads frames up to 1 MiB) is dropped before the receive
// queue, so a relay cannot grow the queue's slots past that size.
func TestDERPOversizeDroppedBeforeQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.c.SetPeers([]core.PeerConfig{{NodeKey: peer1}})
		s := r.connect()
		go s.Discard()
		big := make([]byte, derp.MaxPacketSize+1)
		big[0] = device.MessageTransportType
		for _, p := range [][]byte{big, wgPacket(1)} {
			if err := s.Packet(ts(peer1), p); err != nil {
				t.Fatal(err)
			}
		}
		synctest.Wait()
		if n := r.c.derpRecv.Len(); n != 1 {
			t.Fatalf("receive queue holds %d packets, want only the small one", n)
		}
		sizes, _ := recv(t, r.derp(), 4)
		if len(sizes) != 1 || sizes[0] != 64 {
			t.Fatalf("received %v", sizes)
		}
		if st := r.c.Stats(); st.DERPTooLong != 1 {
			t.Fatalf("stats %+v", st)
		}
		// Exactly derp.MaxPacketSize is queued (and then too long for a
		// 64 KiB WireGuard buffer, counted at pop).
		s.Packet(ts(peer1), big[:derp.MaxPacketSize])
		synctest.Wait()
		if n := r.c.derpRecv.Len(); n != 1 {
			t.Fatalf("a packet of derp.MaxPacketSize was not queued: %d", n)
		}
	})
}

// A confirmed direct peer's relay copies only fill free slots of the
// shared DERP send queue: a flood to it never pushes a relay-only peer's
// packets out (they are its only path), and the skipped copies are
// counted.
func TestConfirmedCopiesDoNotEvictRelayOnly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, func(o *Options) { o.DERPQueueLen = 4 })
		p2 := ap("192.0.2.2:5000")
		if _, err := r.net.Listen(p2); err != nil {
			t.Fatal(err)
		}
		r.c.SetPeers([]core.PeerConfig{{NodeKey: peer1}, {NodeKey: peer2, Endpoints: []netip.AddrPort{p2}}})
		s := r.connect()
		r.net.Deliver(p2, ap("192.0.2.1:41641"), wgPacket(0))
		recv(t, r.fns[0], 1) // peer2 confirmed direct
		ep1, ep2 := r.endpoint(peer1), r.endpoint(peer2)
		r.c.Send([][]byte{wgPacket(100)}, ep1) // the DERP writer takes it and blocks: the relay is not reading
		synctest.Wait()
		r.c.Send([][]byte{wgPacket(101)}, ep1) // queued
		for i := range 50 {
			if err := r.c.Send([][]byte{wgPacket(uint64(i))}, ep2); err != nil {
				t.Fatal(err)
			}
		}
		if st := r.c.Stats(); st.DERPCopySkips != 47 || st.DERPSendDrops != 0 {
			t.Fatalf("stats %+v, want 47 copies skipped and nothing dropped", st)
		}
		var got []uint64
		for range 5 {
			dst, data, err := s.NextPacket()
			if err != nil {
				t.Fatal(err)
			}
			if dst == ts(peer1) {
				got = append(got, binary.BigEndian.Uint64(data[8:]))
			}
		}
		if !slices.Equal(got, []uint64{100, 101}) {
			t.Fatalf("relay-only peer's packets at the relay: %v", got)
		}
	})
}

// queued reads and counts the datagrams waiting at sock, then closes it.
func queued(sock *memnet.Conn) int {
	msgs := []batchconn.Msg{{Buf: make([]byte, 1500)}}
	n := 0
	for {
		got := make(chan struct{})
		go func() {
			sock.ReadBatch(msgs)
			close(got)
		}()
		synctest.Wait()
		select {
		case <-got:
			n++
		default:
			sock.Close()
			<-got
			return n
		}
	}
}

// DW-4.6: a relay that stops reading stalls only the DERP writer: Send
// returns at once (packets queue, the oldest dropped), a direct-path peer
// keeps delivering, and the DERP conn is closed at DERPWriteTimeout and
// reconnected.
func TestDW_4_6_WriteStallDirectUnaffected(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, func(o *Options) { o.DERPWriteTimeout = 2 * time.Second; o.DERPQueueLen = 8 })
		p2 := ap("192.0.2.2:5000")
		sock, err := r.net.Listen(p2)
		if err != nil {
			t.Fatal(err)
		}
		r.c.SetPeers([]core.PeerConfig{{NodeKey: peer1}, {NodeKey: peer2, Endpoints: []netip.AddrPort{p2}}})
		r.connect() // never read: the first DERP write blocks
		r.net.Deliver(p2, ap("192.0.2.1:41641"), wgPacket(0))
		recv(t, r.fns[0], 1) // peer2 confirmed direct
		start := time.Now()
		ep1, ep2 := r.endpoint(peer1), r.endpoint(peer2)
		for i := range 50 {
			if err := r.c.Send([][]byte{wgPacket(uint64(i))}, ep1); err != nil {
				t.Fatal(err)
			}
			if err := r.c.Send([][]byte{wgPacket(uint64(i))}, ep2); err != nil {
				t.Fatal(err)
			}
		}
		if took := time.Since(start); took != 0 {
			t.Fatalf("Send blocked for %v", took)
		}
		if delivered := queued(sock); delivered != 50 {
			t.Fatalf("direct peer got %d of 50 packets during the DERP stall", delivered)
		}
		s2 := <-r.sessions // reconnected
		if took := time.Since(start); took < 2*time.Second || took > 2*time.Second+derpRetryMax {
			t.Fatalf("reconnected %v after the stall", took)
		}
		synctest.Wait()
		if st := r.c.Stats(); st.DERPSendDrops == 0 {
			t.Fatalf("stats %+v", st)
		}
		// The queue kept the newest packets for the new connection.
		if _, data, err := s2.NextPacket(); err != nil || binary.BigEndian.Uint64(data[8:]) < 40 {
			t.Fatalf("first packet after the reconnect: %v %v", data, err)
		}
		r.c.Close()
		if st := r.c.Stats(); st.DERPSendDrops == 0 {
			t.Fatalf("drops lost when the client closed: %+v", st)
		}
	})
}

// derpRetryMax bounds the first reconnect wait (1 s plus a quarter).
const derpRetryMax = 1250 * time.Millisecond

// DW-4.3: with nobody reading relayed packets for 60 s of offered load
// (1,000 packets/s), the receive queue never holds more than its slots,
// the heap stays flat, the drop counter keeps rising, and what is left is
// the newest packets (the oldest were dropped).
func TestDW_4_3_StalledConsumer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const qlen, rate, secs = 64, 1000, 60
		r := newRig(t, func(o *Options) { o.DERPQueueLen = qlen })
		r.c.SetPeers([]core.PeerConfig{{NodeKey: peer1}})
		s := r.connect()
		go s.Discard()
		go func() {
			for i := range rate * secs {
				if s.Packet(ts(peer1), wgPacket(uint64(i))) != nil {
					return
				}
				time.Sleep(time.Second / rate)
			}
		}()
		var heaps []uint64
		var drops []uint64
		for range secs / 5 {
			time.Sleep(5 * time.Second)
			synctest.Wait()
			if n := r.c.derpRecv.Len(); n > qlen {
				t.Fatalf("queue holds %d packets, cap %d", n, qlen)
			}
			runtime.GC()
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			heaps = append(heaps, ms.HeapAlloc)
			drops = append(drops, r.c.Stats().DERPRecvDrops)
		}
		t.Logf("heap after GC every 5 s: %v; drops: %v", heaps, drops)
		for i := 1; i < len(drops); i++ {
			if drops[i] <= drops[i-1] {
				t.Fatalf("drop counter did not rise: %v", drops)
			}
		}
		lo, hi := heaps[1], heaps[1]
		for _, h := range heaps[1:] {
			lo, hi = min(lo, h), max(hi, h)
		}
		if hi-lo > 1<<20 {
			t.Fatalf("heap grew by %d bytes under a stalled consumer: %v", hi-lo, heaps)
		}
		total := uint64(rate * secs)
		if got := drops[len(drops)-1]; got != total-qlen {
			t.Fatalf("%d drops, want %d", got, total-qlen)
		}
		bufs := make([][]byte, qlen)
		for i := range bufs {
			bufs[i] = make([]byte, 1500)
		}
		n, err := r.derp()(bufs, make([]int, qlen), make([]conn.Endpoint, qlen))
		if err != nil || n != qlen || binary.BigEndian.Uint64(bufs[0][8:]) != total-qlen || binary.BigEndian.Uint64(bufs[qlen-1][8:]) != total-1 {
			t.Fatalf("kept %d packets from seq %d, err %v", n, binary.BigEndian.Uint64(bufs[0][8:]), err)
		}
	})
}

// The home region is the current one while the map has it, else the
// lowest ID; a change of home or of its relays reconnects, the same map
// does not; an empty map disconnects; a map set while closed is used by
// the next Open; a region without relays connects nowhere.
func TestSetDERPMapHome(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		if r.c.HomeDERP() != 0 {
			t.Fatal("home before any map")
		}
		r.c.SetPeers([]core.PeerConfig{{NodeKey: peer1}})
		a, b := derpRegion(900, r.relay.Public()), derpRegion(901, r.relay.Public())
		r.c.SetDERPMap(derpMapOf(b, a))
		s := <-r.sessions
		if r.c.HomeDERP() != 900 {
			t.Fatalf("home %d, want the lowest ID", r.c.HomeDERP())
		}
		r.c.SetDERPMap(derpMapOf(b, a))
		moved := a
		moved.Nodes = append([]wire.DERPNode(nil), a.Nodes...)
		moved.Nodes[0].Port = 8080
		r.c.SetDERPMap(derpMapOf(b, moved))
		s2 := <-r.sessions
		if err := s.Packet(ts(peer1), wgPacket(1)); err == nil {
			t.Fatal("old relay connection still open after the relays changed")
		}
		if r.c.HomeDERP() != 900 {
			t.Fatal(r.c.HomeDERP())
		}
		r.c.SetDERPMap(derpMapOf(b))
		<-r.sessions
		synctest.Wait() // the client reads ServerInfo: connected
		if r.c.HomeDERP() != 901 || r.pathOf(peer1).Region != 901 {
			t.Fatalf("home %d, status %+v", r.c.HomeDERP(), r.pathOf(peer1))
		}
		if err := s2.Packet(ts(peer1), wgPacket(2)); err == nil {
			t.Fatal("connection to the old home region still open")
		}
		r.c.SetDERPMap(wire.DERPMap{})
		synctest.Wait()
		if r.c.HomeDERP() != 0 || r.pathOf(peer1).Kind != core.PathNone {
			t.Fatalf("empty map: home %d, status %+v", r.c.HomeDERP(), r.pathOf(peer1))
		}
		select {
		case <-r.sessions:
			t.Fatal("connected with an empty map")
		default:
		}
		r.c.Close()
		r.c.SetDERPMap(derpMapOf(a))
		if _, _, err := r.c.Open(41641); err != nil {
			t.Fatal(err)
		}
		<-r.sessions
		r.c.SetDERPMap(derpMapOf(wire.DERPRegion{ID: 5}))
		synctest.Wait()
		const want = "connmgr: starting the DERP client: derpclient: region 5 has no relays"
		if r.c.HomeDERP() != 5 || r.c.derp.Load() != nil || !slices.Contains(r.logs.Lines(), want) {
			t.Fatalf("region without relays: home %d, link %v, logs %q", r.c.HomeDERP(), r.c.derp.Load(), r.logs.Lines())
		}
	})
}

// The DERP receive function returns net.ErrClosed when its Open is
// closed, waiting or not.
func TestDERPReceiveClosed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		fn := r.derp()
		done := make(chan error, 1)
		go func() {
			_, err := fn(make([][]byte, 1), make([]int, 1), make([]conn.Endpoint, 1))
			done <- err
		}()
		synctest.Wait()
		r.c.Close()
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("waiting receive after Close: %v", err)
		}
		if _, err := fn(make([][]byte, 1), make([]int, 1), make([]conn.Endpoint, 1)); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("receive after Close: %v", err)
		}
	})
}

// A relayed packet whose sender left the peers while it was queued is
// dropped as from no peer.
func TestDERPSenderLeftWhileQueued(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.c.SetPeers([]core.PeerConfig{{NodeKey: peer1}, {NodeKey: peer2}})
		s := r.connect()
		go s.Discard()
		s.Packet(ts(peer1), wgPacket(1))
		s.Packet(ts(peer2), wgPacket(2))
		synctest.Wait()
		r.c.SetPeers([]core.PeerConfig{{NodeKey: peer2}})
		if sizes, eps := recv(t, r.derp(), 4); len(sizes) != 1 || eps[0] != r.endpoint(peer2) || r.c.Stats().DERPUnknown != 1 {
			t.Fatalf("received %v %v, stats %+v", sizes, eps, r.c.Stats())
		}
	})
}

// A handshake message that arrives over UDP and again over DERP (or the
// other way round) is delivered once; a different handshake message, and
// any transport message, is delivered every time.
func TestDuplicateHandshakeDropped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		p1 := ap("192.0.2.2:5000")
		r.c.SetPeers([]core.PeerConfig{{NodeKey: peer1, Endpoints: []netip.AddrPort{p1}}})
		s := r.connect()
		go s.Discard()
		init1 := packet(device.MessageInitiationType, device.MessageInitiationSize)
		init1[4] = 1
		init2 := packet(device.MessageInitiationType, device.MessageInitiationSize)
		init2[4] = 2
		us := ap("192.0.2.1:41641")
		r.net.Deliver(p1, us, init1)
		if sizes, _ := recv(t, r.fns[0], 1); sizes[0] != device.MessageInitiationSize {
			t.Fatalf("first copy over UDP: %v", sizes)
		}
		s.Packet(ts(peer1), init1) // the relayed copy
		s.Packet(ts(peer1), init2) // a new initiation
		synctest.Wait()
		if sizes, _ := recv(t, r.derp(), 4); len(sizes) != 1 || r.c.Stats().Duplicates != 1 {
			t.Fatalf("relayed: %v, stats %+v", sizes, r.c.Stats())
		}
		r.net.Deliver(p1, us, init2) // its UDP copy, after the relayed one
		if sizes, _ := recv(t, r.fns[0], 1); sizes[0] != 0 || r.c.Stats().Duplicates != 2 {
			t.Fatalf("UDP copy after the relayed one: %v, stats %+v", sizes, r.c.Stats())
		}
		// A copy that comes after other handshake messages is still caught.
		resp := packet(device.MessageResponseType, device.MessageResponseSize)
		init3 := packet(device.MessageInitiationType, device.MessageInitiationSize)
		init3[4] = 3
		for _, m := range [][]byte{init3, resp} {
			r.net.Deliver(p1, us, m)
			if sizes, _ := recv(t, r.fns[0], 1); sizes[0] == 0 {
				t.Fatal("new handshake message dropped")
			}
		}
		s.Packet(ts(peer1), init3)
		synctest.Wait()
		r.net.Deliver(p1, us, wgPacket(8)) // something to return with
		if sizes, _ := recv(t, r.fns[0], 1); sizes[0] != 64 || r.c.Stats().Duplicates != 2 {
			t.Fatalf("sizes %v, stats %+v", sizes, r.c.Stats())
		}
		s.Packet(ts(peer1), wgPacket(9))
		synctest.Wait()
		if sizes, _ := recv(t, r.derp(), 4); len(sizes) != 1 || r.c.Stats().Duplicates != 3 {
			t.Fatalf("relayed copy after a response: %v, stats %+v", sizes, r.c.Stats())
		}
		for range 2 {
			r.net.Deliver(p1, us, wgPacket(7))
			if sizes, _ := recv(t, r.fns[0], 1); sizes[0] != 64 {
				t.Fatalf("transport copy dropped: %v", sizes)
			}
		}
	})
}

// The dedupe compares whole messages: a forged copy that shares a real
// initiation's first 64 bytes (type, sender index, ephemeral key) but not
// its tail (MACs) arrives first and does not get the real message dropped
// as its copy; the real message's own copy still is.
func TestHandshakeForgedTailNotADuplicate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		p1 := ap("192.0.2.2:5000")
		r.c.SetPeers([]core.PeerConfig{{NodeKey: peer1, Endpoints: []netip.AddrPort{p1}}})
		s := r.connect()
		go s.Discard()
		real := packet(device.MessageInitiationType, device.MessageInitiationSize)
		for i := 4; i < len(real); i++ {
			real[i] = byte(i)
		}
		forged := append([]byte(nil), real...)
		forged[len(forged)-1] ^= 0xff // a bad MAC2
		us := ap("192.0.2.1:41641")
		r.net.Deliver(p1, us, forged)
		if sizes, _ := recv(t, r.fns[0], 1); sizes[0] != device.MessageInitiationSize {
			t.Fatalf("forged copy: %v", sizes)
		}
		s.Packet(ts(peer1), real)
		s.Packet(ts(peer1), wgPacket(1)) // so a wrongly dropped message cannot leave recv waiting
		synctest.Wait()
		if sizes, _ := recv(t, r.derp(), 4); !slices.Equal(sizes, []int{device.MessageInitiationSize, 64}) || r.c.Stats().Duplicates != 0 {
			t.Fatalf("real initiation after a forged prefix: %v, stats %+v", sizes, r.c.Stats())
		}
		r.net.Deliver(p1, us, real) // the real message's UDP copy
		if sizes, _ := recv(t, r.fns[0], 1); sizes[0] != 0 || r.c.Stats().Duplicates != 1 {
			t.Fatalf("real copy: %v, stats %+v", sizes, r.c.Stats())
		}
		// A cookie reply and a response, each shorter than the slot,
		// are told apart from each other and caught as copies.
		cookie := packet(device.MessageCookieReplyType, device.MessageCookieReplySize)
		resp := packet(device.MessageResponseType, device.MessageResponseSize)
		for _, m := range [][]byte{cookie, resp} {
			r.net.Deliver(p1, us, m)
			if sizes, _ := recv(t, r.fns[0], 1); sizes[0] != len(m) {
				t.Fatalf("type %d dropped: %v", m[0], sizes)
			}
			r.net.Deliver(p1, us, m)
			if sizes, _ := recv(t, r.fns[0], 1); sizes[0] != 0 {
				t.Fatalf("copy of type %d delivered: %v", m[0], sizes)
			}
		}
	})
}

// DW-15.1: the counters of a DERP client replaced by SetDERPMap (and of
// the last one, at Close) stay in Stats. DERPSendTooLong counts packets
// for the relay too long to send; DERPTooLong still counts only relayed
// packets too long to receive.
func TestP5_DW_15_1_DERPCountersFold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		r.c.SetPeers([]core.PeerConfig{{NodeKey: peer1}}) // relay only
		big := make([]byte, derp.MaxPacketSize+1)
		big[0] = device.MessageTransportType
		sendBig := func() {
			t.Helper()
			if err := r.c.Send([][]byte{big}, r.endpoint(peer1)); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		s1 := r.connect()
		go s1.Discard()
		cl1 := r.c.derp.Load().cl
		sendBig()
		s1.Packet(ts(peer1), big) // too long to receive
		synctest.Wait()
		if st := r.c.Stats(); st.DERPConnects != 1 || st.DERPSendTooLong != 1 || st.DERPTooLong != 1 {
			t.Fatalf("first client: %+v", st)
		}

		// A new home region: the client is replaced.
		r.c.SetDERPMap(derpMapOf(derpRegion(901, r.relay.Public())))
		s2 := <-r.sessions
		go s2.Discard()
		synctest.Wait()
		cl2 := r.c.derp.Load().cl
		if cl2 == cl1 {
			t.Fatal("SetDERPMap kept the client")
		}
		sendBig()
		sendBig()
		check := func(when string) {
			t.Helper()
			a, b, st := cl1.Stats(), cl2.Stats(), r.c.Stats()
			got := [6]uint64{st.DERPConnects, st.DERPConnectFailures, st.DERPDisconnects, st.DERPWriteErrors, st.DERPRedials, st.DERPSendTooLong}
			want := [6]uint64{a.Connects + b.Connects, a.ConnectFailures + b.ConnectFailures, a.Disconnects + b.Disconnects,
				a.WriteErrors + b.WriteErrors, a.Redials + b.Redials, a.TooLong + b.TooLong}
			if got != want || st.DERPSendDrops != a.SendDrops+b.SendDrops {
				t.Fatalf("%s: stats %+v, want the sums %v (clients %+v, %+v)", when, st, want, a, b)
			}
			if st.DERPConnects != 2 || st.DERPSendTooLong != 3 || st.DERPTooLong != 1 {
				t.Fatalf("%s: %d connects, %d sent too long, %d received too long; want 2, 3, 1", when, st.DERPConnects, st.DERPSendTooLong, st.DERPTooLong)
			}
		}
		check("two clients")
		r.c.Close()
		check("closed")
	})
}

// A Stats reader racing SetDERPMap's client replacement never sees a
// DERP counter fall (the fold and the client swap are one step for it).
func TestStatsMonotonicDuringDERPReplace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		stop := watchStats(t, r.c)
		for i := range 20 {
			r.c.SetDERPMap(derpMapOf(derpRegion(900+i%2, r.relay.Public())))
			go (<-r.sessions).Discard()
			for !r.c.derp.Load().cl.Connected() { // no synctest.Wait: the reader never blocks
				runtime.Gosched()
			}
		}
		stop()
		if st := r.c.Stats(); st.DERPConnects != 20 || st.DERPDisconnects != 19 {
			t.Fatalf("want 20 connects and 19 disconnects: %+v", st)
		}
	})
}
