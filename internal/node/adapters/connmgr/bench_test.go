package connmgr

import (
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"tailscale.com/derp"
	"tailscale.com/disco"
	"tailscale.com/net/stun"
	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/batchconn"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/derpclient/derpfake"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/memnet"
	"github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
)

// BenchmarkReceive is DW-2.2: connmgr's receive function (socket read,
// WireGuard check, source-to-peer lookup) over a loopback UDP pair, one
// call per op; it must report 0 allocs/op. The sender, a batchconn socket
// of its own (GSO on Linux, so a GRO receiver gets coalesced reads),
// allocates nothing per batch either.
func BenchmarkReceive(b *testing.B) { benchReceive(b, false) }

// BenchmarkReceiveDisco is DW-5.3: the same with the STUN and disco
// stages of the demux in play: the sender is a disco peer whose source a
// real pong verified (so its packets are attributed by pong, as after
// path selection), and a STUN probe is outstanding, so every datagram is
// checked as a possible STUN answer and as disco before WireGuard. It
// must report 0 allocs/op too.
func BenchmarkReceiveDisco(b *testing.B) { benchReceive(b, true) }

func benchReceive(b *testing.B, withDisco bool) {
	o := baseOpts()
	o.ListenConfig = &net.ListenConfig{}
	c, err := New(o)
	if err != nil {
		b.Fatal(err)
	}
	fns, port, err := c.Open(0)
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close()
	tx, err := batchconn.Listen(bg, nil, "udp4", 0, batchconn.Options{BatchSize: 64})
	if err != nil {
		b.Fatal(err)
	}
	defer tx.Close()
	src := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), tx.LocalAddr().Port())
	dst := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	if withDisco {
		verifyOverUDP(b, c, fns[0], tx, src, dst)
	} else {
		c.SetPeers([]core.PeerConfig{{NodeKey: peer1, Endpoints: []netip.AddrPort{src}}})
	}
	msgs := make([]batchconn.Msg, 64)
	for i := range msgs {
		msgs[i] = batchconn.Msg{Buf: packet(4, 1200), Addr: dst}
	}
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				tx.WriteBatch(msgs)
			}
		}
	}()
	batch := c.BatchSize()
	bufs := make([][]byte, batch)
	for i := range bufs {
		bufs[i] = make([]byte, 1<<16-1) // wireguard-go's MaxMessageSize buffers
	}
	sizes, eps := make([]int, batch), make([]conn.Endpoint, batch)
	pkts, delivered := 0, 0
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		n, err := fns[0](bufs, sizes, eps)
		if err != nil {
			b.Fatal(err)
		}
		pkts += n
		for _, s := range sizes[:n] {
			if s > 0 {
				delivered++
			}
		}
	}
	b.StopTimer()
	if delivered == 0 || delivered != pkts {
		b.Fatalf("delivered %d of %d packets", delivered, pkts)
	}
	b.ReportMetric(float64(pkts)/float64(b.N), "pkts/op")
}

// BenchmarkDERPReceive is DW-4.4: relayed packets from a relay (a
// derpfake on loopback TCP, writing one prebuilt RecvPacket frame per
// packet) through derp.Client.Recv, the hand-off queue and the DERP
// receive function, one call per op. Allocations are stated, not
// required to be 0: Recv boxes each ReceivedPacket in an interface.
func BenchmarkDERPReceive(b *testing.B) {
	relay := key.NewNode()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	sessions := make(chan *derpfake.Session, 1)
	go func() {
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		if s, err := (derpfake.Relay{Key: relay}).Accept(nc); err == nil {
			sessions <- s
		}
	}()
	o := baseOpts()
	o.Listen = memnet.New().Host(hostA4, netip.Addr{})
	c, err := New(o)
	if err != nil {
		b.Fatal(err)
	}
	c.SetPeers([]core.PeerConfig{{NodeKey: peer1}})
	r := derpRegion(900, relay.Public())
	lap := netip.MustParseAddrPort(ln.Addr().String())
	r.Nodes[0].IPv4, r.Nodes[0].Port = lap.Addr(), lap.Port()
	c.SetDERPMap(derpMapOf(r))
	fns, _, err := c.Open(0)
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close()
	s := <-sessions
	go s.Discard()
	frame := append(tskey.ToNode(peer1).AppendTo(nil), packet(4, 1200)...)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				if s.Frame(derp.FrameRecvPacket, frame) != nil {
					return
				}
			}
		}
	}()
	derpFn := fns[len(fns)-1]
	bufs := make([][]byte, c.BatchSize())
	for i := range bufs {
		bufs[i] = make([]byte, 1<<16-1)
	}
	sizes, eps := make([]int, len(bufs)), make([]conn.Endpoint, len(bufs))
	pkts := 0
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		n, err := derpFn(bufs, sizes, eps)
		if err != nil {
			b.Fatal(err)
		}
		pkts += n
	}
	b.StopTimer()
	b.ReportMetric(float64(pkts)/float64(b.N), "pkts/op")
	b.ReportMetric(float64(c.Stats().DERPRecvDrops)/float64(pkts), "drops/pkt")
}

// BenchmarkSend measures what the relay copy costs the sender: one Send
// of one 1,200-byte packet per op to a peer whose direct path is
// confirmed, with no DERP region ("udp") and with a home region whose
// derpfake relay on loopback TCP discards what it gets ("udp+derp"; the
// copy into a free slot of the send queue, plus the DERP writer
// goroutine's frame write competing for CPU). peer2 has no disco key (a
// static peer), so with a home region Send keeps a relay copy of every
// packet beside the UDP send even on its confirmed path, queued only into
// a free slot; the bytes on the wire double by construction. A disco peer
// with a pong-verified path would get UDP alone (sendDisco).
func BenchmarkSend(b *testing.B) {
	for _, withDERP := range []bool{false, true} {
		name := "udp"
		if withDERP {
			name = "udp+derp"
		}
		b.Run(name, func(b *testing.B) {
			o := baseOpts()
			n := memnet.New()
			o.Listen = n.Host(hostA4, netip.Addr{})
			c, err := New(o)
			if err != nil {
				b.Fatal(err)
			}
			p2 := netip.MustParseAddrPort("192.0.2.2:5000")
			sink, err := n.Listen(p2)
			if err != nil {
				b.Fatal(err)
			}
			go func() { // drain the peer's socket
				msgs := []batchconn.Msg{{Buf: make([]byte, 1500)}}
				for {
					if _, err := sink.ReadBatch(msgs); err != nil {
						return
					}
				}
			}()
			defer sink.Close()
			c.SetPeers([]core.PeerConfig{{NodeKey: peer2, Endpoints: []netip.AddrPort{p2}}})
			sessions := make(chan *derpfake.Session, 1)
			if withDERP {
				relay := key.NewNode()
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					b.Fatal(err)
				}
				defer ln.Close()
				go func() {
					nc, err := ln.Accept()
					if err != nil {
						return
					}
					if s, err := (derpfake.Relay{Key: relay}).Accept(nc); err == nil {
						sessions <- s
					}
				}()
				r := derpRegion(900, relay.Public())
				lap := netip.MustParseAddrPort(ln.Addr().String())
				r.Nodes[0].IPv4, r.Nodes[0].Port = lap.Addr(), lap.Port()
				c.SetDERPMap(derpMapOf(r))
			}
			fns, _, err := c.Open(41641)
			if err != nil {
				b.Fatal(err)
			}
			defer c.Close()
			if withDERP {
				s := <-sessions
				defer s.Close()
				go s.Discard()
				for !c.derp.Load().cl.Connected() {
					runtime.Gosched()
				}
			}
			n.Deliver(p2, netip.AddrPortFrom(hostA4, 41641), transport()) // confirms peer2's direct path
			bufs := [][]byte{make([]byte, 1500)}
			if _, err := fns[0](bufs, make([]int, 1), make([]conn.Endpoint, 1)); err != nil {
				b.Fatal(err)
			}
			ep := c.eps[peer2]
			if ep.confirmed(c.tab.Load()) == nil {
				b.Fatal("direct path not confirmed")
			}
			pkt := [][]byte{packet(4, 1200)}
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if err := c.Send(pkt, ep); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			st := c.Stats()
			b.ReportMetric(float64(st.DERPSendDrops+st.DERPCopySkips)/float64(b.N), "relaycopieslost/op")
		})
	}
}

// verifyOverUDP makes a disco peer at src (the socket tx) whose path the
// Conn verifies: it answers the Conn's first ping with a pong, which the
// receive function fn processes. It then leaves a STUN probe outstanding
// (an hour from expiring).
func verifyOverUDP(b *testing.B, c *Conn, fn conn.ReceiveFunc, tx batchconn.Conn, src, dst netip.AddrPort) {
	p := &sim{node: key.NewNode(), disco: key.NewDisco()}
	p.shared = p.disco.Shared(c.discoPub)
	c.SetPeers([]core.PeerConfig{p.peer(src)})
	in := []batchconn.Msg{{Buf: make([]byte, 2048)}}
	var ping *disco.Ping
	for ping == nil {
		if _, err := tx.ReadBatch(in); err != nil {
			b.Fatal(err)
		}
		if clear, ok := p.shared.Open(in[0].Buf[discoHeaderLen:in[0].N]); ok {
			m, _ := disco.Parse(clear)
			ping, _ = m.(*disco.Ping)
		}
	}
	if _, err := tx.WriteBatch([]batchconn.Msg{{Buf: p.seal(&disco.Pong{TxID: ping.TxID, Src: dst}), Addr: dst}}); err != nil {
		b.Fatal(err)
	}
	bufs, sizes, eps := [][]byte{make([]byte, 2048)}, make([]int, 1), make([]conn.Endpoint, 1)
	if _, err := fn(bufs, sizes, eps); err != nil {
		b.Fatal(err)
	}
	if st := c.Status(); st[0].Kind != core.PathDirect || st[0].Addr != src {
		b.Fatalf("not verified: %+v", st)
	}
	s := c.cur.Load()
	s.stun.mu.Lock()
	s.stun.pending = map[stun.TxID]stunProbe{stun.NewTxID(): {server: netip.MustParseAddrPort("127.0.0.1:9"), sent: time.Now().Add(time.Hour)}}
	s.stun.n.Store(1)
	s.stun.mu.Unlock()
}
