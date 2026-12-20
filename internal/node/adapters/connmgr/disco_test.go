package connmgr

import (
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"tailscale.com/disco"
	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/batchconn"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/memnet"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/pathsel"
	"github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
)

// Disco tests run in synctest bubbles on memnet: a sim is a scripted peer
// with its own node and disco keys that seals, sends and reads disco
// messages; the Conn under test sits at self (open's 192.0.2.1:41641).

var self = ap("192.0.2.1:41641")

// probeTick is a test-only slack duration kept for existing timing tests.
const probeTick = time.Second

type dgram struct {
	src, dst netip.AddrPort
	b        []byte
}

// pump keeps a receive function reading, as wireguard-go's reader would,
// and records the datagrams it delivers (size > 0).
type pump struct {
	mu  sync.Mutex
	got []delivery
}

type delivery struct {
	size int
	ep   conn.Endpoint
}

func startPump(fn conn.ReceiveFunc) *pump {
	p := &pump{}
	go func() {
		bufs := [][]byte{make([]byte, 2048), make([]byte, 2048), make([]byte, 2048), make([]byte, 2048)}
		sizes, eps := make([]int, 4), make([]conn.Endpoint, 4)
		for {
			n, err := fn(bufs, sizes, eps)
			if err != nil {
				return
			}
			p.mu.Lock()
			for i := range n {
				if sizes[i] > 0 {
					p.got = append(p.got, delivery{sizes[i], eps[i]})
				}
			}
			p.mu.Unlock()
		}
	}()
	return p
}

// take returns and forgets what was delivered.
func (p *pump) take() []delivery {
	synctest.Wait()
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.got
	p.got = nil
	return out
}

// sim is a scripted disco peer. Its sockets record what reaches them.
type sim struct {
	t      *testing.T
	net    *memnet.Network
	node   key.NodePrivate
	disco  key.DiscoPrivate
	shared key.DiscoShared // with the Conn's disco key

	mu   sync.Mutex
	got  []dgram
	cand netip.AddrPort // its first socket
}

func newSim(t *testing.T, n *memnet.Network, c *Conn, at ...netip.AddrPort) *sim {
	t.Helper()
	s := &sim{t: t, net: n, node: key.NewNode(), disco: key.NewDisco()}
	s.shared = s.disco.Shared(c.discoPub)
	for _, a := range at {
		s.listen(a)
	}
	if len(at) > 0 {
		s.cand = at[0]
	}
	return s
}

// listen opens a socket of the sim at a that records what it receives.
func (s *sim) listen(a netip.AddrPort) {
	s.t.Helper()
	sock, err := s.net.Listen(a)
	if err != nil {
		s.t.Fatal(err)
	}
	s.t.Cleanup(func() { sock.Close() })
	go func() {
		msgs := []batchconn.Msg{{Buf: make([]byte, 2048)}}
		for {
			if _, err := sock.ReadBatch(msgs); err != nil {
				return
			}
			s.mu.Lock()
			s.got = append(s.got, dgram{src: msgs[0].Addr, dst: a, b: slices.Clone(msgs[0].Buf[:msgs[0].N])})
			s.mu.Unlock()
		}
	}()
}

func (s *sim) key() keys.NodePublic { return tskey.FromNode(s.node.Public()) }

// peer is the sim's netmap entry with candidates eps.
func (s *sim) peer(eps ...netip.AddrPort) core.PeerConfig {
	return core.PeerConfig{NodeKey: s.key(), DiscoKey: tskey.FromDisco(s.disco.Public()), Endpoints: eps}
}

// seal frames m as a disco datagram from the sim.
func (s *sim) seal(m disco.Message) []byte {
	return sealAs(s.disco.Public(), s.shared, m)
}

func sealAs(sender key.DiscoPublic, shared key.DiscoShared, m disco.Message) []byte {
	b := append([]byte(disco.Magic), sender.AppendTo(nil)...)
	return append(b, shared.Seal(m.AppendMarshal(nil))...)
}

// send delivers b to the Conn as if from src.
func (s *sim) send(src netip.AddrPort, b []byte) {
	s.net.Deliver(src, self, b)
	synctest.Wait()
}

func (s *sim) ping(src netip.AddrPort, tx [12]byte) {
	s.send(src, s.seal(&disco.Ping{TxID: tx, NodeKey: s.node.Public()}))
}

// open opens a disco datagram from the Conn; nil if it is none.
func (s *sim) open(b []byte) disco.Message {
	if !disco.LooksLikeDiscoWrapper(b) {
		return nil
	}
	clear, ok := s.shared.Open(b[discoHeaderLen:])
	if !ok {
		s.t.Fatal("a disco message from the Conn does not open")
	}
	m, err := disco.Parse(clear)
	if err != nil {
		s.t.Fatal(err)
	}
	return m
}

// take returns and forgets what the sim's sockets received.
func (s *sim) take() []dgram {
	synctest.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.got
	s.got = nil
	return out
}

// pings are the Conn's pings among ds, keyed by the address they went to.
func (s *sim) pings(ds []dgram) map[netip.AddrPort]*disco.Ping {
	out := map[netip.AddrPort]*disco.Ping{}
	for _, d := range ds {
		if p, ok := s.open(d.b).(*disco.Ping); ok {
			if p.NodeKey.IsZero() || d.src != self {
				s.t.Fatalf("ping %+v from %v", p, d.src)
			}
			out[d.dst] = p
		}
	}
	return out
}

// pongs are the Conn's pongs among ds, keyed by the address they went to.
func (s *sim) pongs(ds []dgram) map[netip.AddrPort]*disco.Pong {
	out := map[netip.AddrPort]*disco.Pong{}
	for _, d := range ds {
		if p, ok := s.open(d.b).(*disco.Pong); ok {
			out[d.dst] = p
		}
	}
	return out
}

// verify answers the Conn's next ping to the sim's address to with a
// pong sent from from.
func (s *sim) verify(to, from netip.AddrPort) {
	s.t.Helper()
	p := s.pings(s.take())[to]
	if p == nil {
		time.Sleep(pathsel.DefaultPingInterval)
		p = s.pings(s.take())[to]
	}
	if p == nil {
		s.t.Fatalf("no ping to %v", to)
	}
	s.send(from, s.seal(&disco.Pong{TxID: p.TxID, Src: self}))
}

// The Conn pings a disco peer's candidates as soon as it is set; a pong
// verifies the path: Status shows it direct with the pong's time, Send
// then goes over UDP only (no relay copy), and a WireGuard packet from it
// is attributed to the peer. Before the pong Send goes through the relay
// only and a packet from the candidate is accepted but delivered with a
// fixed-address endpoint (attribution is pong-only).
func TestDiscoVerifiesDirectPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		in := startPump(r.fns[0])
		cand := ap("192.0.2.2:5000")
		p := newSim(t, r.net, r.c, cand)
		r.c.SetPeers([]core.PeerConfig{p.peer(cand)})
		s := r.connect()
		ep := r.endpoint(p.key())
		if pp := r.pathOf(p.key()); pp.Kind != core.PathDERP || !pp.LastPong.IsZero() {
			t.Fatalf("before a pong: %+v", pp)
		}
		if ep.DstIP() != cand.Addr() {
			t.Fatalf("dst before a pong %v", ep.DstIP())
		}
		if err := r.c.Send([][]byte{wgPacket(1)}, ep); err != nil {
			t.Fatal(err)
		}
		pkt := nextRelayed(t, s, p)
		if seq := pkt[8]; len(pkt) != 64 {
			t.Fatalf("relayed %d bytes, seq %d", len(pkt), seq)
		}
		r.net.Deliver(cand, self, wgPacket(2))
		if got := in.take(); len(got) != 1 || got[0].size != 64 || got[0].ep == ep {
			t.Fatalf("unverified candidate: %v", got)
		}
		if st := r.c.Stats(); st.Ambiguous != 0 || st.NonCandidate != 0 {
			t.Fatalf("stats %+v", st)
		}
		p.verify(cand, cand)
		pp := r.pathOf(p.key())
		if pp.Kind != core.PathDirect || pp.Addr != cand || pp.LastPong.IsZero() || ep.DstIP() != cand.Addr() {
			t.Fatalf("after the pong: %+v, dst %v", pp, ep.DstIP())
		}
		if err := r.c.Send([][]byte{wgPacket(3)}, ep); err != nil {
			t.Fatal(err)
		}
		got := p.take()
		if len(got) != 1 || len(got[0].b) != 64 || got[0].b[8] != 0 {
			t.Fatalf("UDP after the pong: %v", got)
		}
		r.net.Deliver(cand, self, wgPacket(4))
		if got := in.take(); len(got) != 1 || got[0].ep != ep {
			t.Fatalf("verified source: %v", got)
		}
		// Nothing more reached the relay but disco.
		synctest.Wait()
		r.c.Close()
		if pp := r.pathOf(p.key()); pp.Kind != core.PathNone {
			t.Fatalf("closed: %+v", pp)
		}
		if ep.DstIP() != cand.Addr() {
			t.Fatalf("dst when closed %v", ep.DstIP())
		}
	})
}

// nextRelayed is the next relayed packet to p that is not disco; disco
// pings to p are answered through the relay on the way.
func nextRelayed(t *testing.T, s interface {
	NextPacket() (key.NodePublic, []byte, error)
}, p *sim) []byte {
	t.Helper()
	for {
		dst, data, err := s.NextPacket()
		if err != nil {
			t.Fatal(err)
		}
		if dst != p.node.Public() {
			t.Fatalf("relayed to %v", dst)
		}
		if !disco.LooksLikeDiscoWrapper(data) {
			return data
		}
	}
}

// Disco through the relay: a relayed ping from the peer is answered
// through the relay; the Conn's relayed ping, answered, dates the derp
// path in Status; a relayed disco message under another peer's disco key
// is dropped as unknown.
func TestDiscoOverRelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		p := newSim(t, r.net, r.c)
		q := newSim(t, r.net, r.c)
		r.c.SetPeers([]core.PeerConfig{p.peer(), q.peer()})
		s := r.connect()
		var ourPing *disco.Ping
		for ourPing == nil { // the Conn pings both through the relay
			dst, data, err := s.NextPacket()
			if err != nil {
				t.Fatal(err)
			}
			if dst == p.node.Public() {
				ourPing, _ = p.open(data).(*disco.Ping)
			}
		}
		s.Packet(p.node.Public(), p.seal(&disco.Pong{TxID: ourPing.TxID}))
		s.Packet(p.node.Public(), p.seal(&disco.Ping{TxID: [12]byte{7}, NodeKey: p.node.Public()}))
		var pong *disco.Pong
		for pong == nil {
			dst, data, _ := s.NextPacket()
			if dst == p.node.Public() {
				pong, _ = p.open(data).(*disco.Pong)
			}
		}
		if pong.TxID != [12]byte{7} || !pong.Src.Addr().IsUnspecified() || pong.Src.Port() != 0 {
			t.Fatalf("relayed pong %+v", pong)
		}
		if pp := r.pathOf(p.key()); pp.Kind != core.PathDERP || pp.Region != 900 || pp.LastPong.IsZero() {
			t.Fatalf("derp path %+v", pp)
		}
		s.Packet(p.node.Public(), q.seal(&disco.Ping{TxID: [12]byte{8}, NodeKey: q.node.Public()}))
		synctest.Wait()
		if st := r.c.Stats(); st.DiscoUnknownKey != 1 {
			t.Fatalf("stats %+v", st)
		}
		r.c.Close() // a relayed disco message with the Bind closed is ignored
		r.c.deliverDERP(p.node.Public(), p.seal(&disco.Ping{TxID: [12]byte{9}, NodeKey: p.node.Public()}))
	})
}

// DW-5.3: disco from a key no peer has, with a forged sender key (the
// peer's key in the header, sealed by someone else), with a tampered box,
// a pong with an unknown TxID, a ping naming another node key, a
// CallMeMaybe over UDP (phase 6: refused, it is accepted only through the
// relay), an unparsable one and one from an overlay address are all
// dropped, counted, never answered and never delivered to WireGuard.
func TestDW_5_3_DiscoDrops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := memnet.New()
		c, fns := open(t, n, hostA4, netip.Addr{}, 41641)
		in := startPump(fns[0])
		cand := ap("192.0.2.2:5000")
		p := newSim(t, n, c, cand)
		c.SetOverlay([]netip.Prefix{pfx("100.64.0.0/10")})
		c.SetPeers([]core.PeerConfig{p.peer(cand)})
		p.take()
		stranger := key.NewDisco()
		attacker := key.NewDisco()
		tampered := p.seal(&disco.Ping{TxID: [12]byte{1}, NodeKey: p.node.Public()})
		tampered[len(tampered)-1] ^= 1
		badMsg := append([]byte(disco.Magic), p.disco.Public().AppendTo(nil)...)
		badMsg = append(badMsg, p.shared.Seal([]byte{0xee, 0})...)
		for _, b := range [][]byte{
			sealAs(stranger.Public(), stranger.Shared(c.discoPub), &disco.Ping{TxID: [12]byte{1}, NodeKey: p.node.Public()}),
			sealAs(p.disco.Public(), attacker.Shared(c.discoPub), &disco.Ping{TxID: [12]byte{2}, NodeKey: p.node.Public()}),
			tampered,
			p.seal(&disco.Pong{TxID: [12]byte{3}, Src: self}),
			p.seal(&disco.Ping{TxID: [12]byte{4}, NodeKey: key.NewNode().Public()}),
			p.seal(&disco.CallMeMaybe{MyNumber: []netip.AddrPort{cand}}),
			badMsg,
		} {
			n.Deliver(cand, self, b)
		}
		n.Deliver(ap("100.64.0.7:1"), self, p.seal(&disco.Ping{TxID: [12]byte{5}, NodeKey: p.node.Public()}))
		if got := in.take(); len(got) != 0 {
			t.Fatalf("delivered %v", got)
		}
		st := c.Stats()
		if st.DiscoUnknownKey != 1 || st.DiscoDropped != 5 || st.CallMeMaybeRefused != 1 || st.PongsUnknown != 1 || st.Malformed != 0 {
			t.Fatalf("stats %+v", st)
		}
		if pongs := p.pongs(p.take()); len(pongs) != 0 {
			t.Fatalf("answered: %v", pongs)
		}
	})
}

// DW-5.6 at the Conn: a pong from a source the netmap does not list
// verifies it, and it becomes the direct path whose WireGuard packets are
// attributed and never dropped; a ping from another unlisted source is
// answered (to that source), admits it so its WireGuard packets are
// delivered, and the Conn pings it back; the same ping replayed from a
// third address gets no pong, and that address stays unaccepted.
func TestDW_5_6_AcceptedSources(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := memnet.New()
		c, fns := open(t, n, hostA4, netip.Addr{}, 41641)
		in := startPump(fns[0])
		cand, x, y, z := ap("192.0.2.2:5000"), ap("198.51.100.9:30001"), ap("198.51.100.9:30002"), ap("192.0.2.66:7")
		p := newSim(t, n, c, cand, x, y, z)
		c.SetPeers([]core.PeerConfig{p.peer(cand)})
		p.verify(cand, x) // the pong leaves from x
		ep, _ := c.ParseEndpoint(lkOf(p.key()))
		if pp := c.Status()[0]; pp.Kind != core.PathDirect || pp.Addr != x {
			t.Fatalf("path %+v, want direct to %v", pp, x)
		}
		n.Deliver(x, self, wgPacket(1))
		if got := in.take(); len(got) != 1 || got[0].ep != ep {
			t.Fatalf("from x: %v", got)
		}
		p.ping(y, [12]byte{1, 1})
		got := p.take()
		if pg := p.pongs(got)[y]; pg == nil || pg.TxID != [12]byte{1, 1} || pg.Src != y {
			t.Fatalf("pong to y: %+v in %v", pg, got)
		}
		if p.pings(got)[y] == nil {
			t.Fatal("y not pinged back")
		}
		n.Deliver(y, self, wgPacket(2))
		if got := in.take(); len(got) != 1 || got[0].ep == ep {
			t.Fatalf("from y (accepted, not verified): %v", got)
		}
		p.ping(z, [12]byte{1, 1}) // the replay
		n.Deliver(z, self, wgPacket(3))
		if got := in.take(); len(got) != 0 {
			t.Fatalf("from z: %v", got)
		}
		if got := p.take(); len(got) != 0 {
			t.Fatalf("answered the replay: %v", got)
		}
		st := c.Stats()
		if st.NonCandidate != 1 || st.PingsRefused != 1 {
			t.Fatalf("stats %+v", st)
		}
	})
}

// DW-5.6: after the peer's disco key changes its learned sources are
// gone (their packets are dropped again), and the shared key of the old
// disco key is forgotten.
func TestDW_5_6_DiscoKeyChangeForgets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := memnet.New()
		c, fns := open(t, n, hostA4, netip.Addr{}, 41641)
		in := startPump(fns[0])
		cand, y := ap("192.0.2.2:5000"), ap("198.51.100.9:30002")
		p := newSim(t, n, c, cand, y)
		c.SetPeers([]core.PeerConfig{p.peer(cand)})
		p.ping(y, [12]byte{2})
		n.Deliver(y, self, wgPacket(1))
		if got := in.take(); len(got) != 1 {
			t.Fatalf("learned source: %v", got)
		}
		old := p.disco.Public()
		p.disco = key.NewDisco()
		p.shared = p.disco.Shared(c.discoPub)
		c.SetPeers([]core.PeerConfig{p.peer(cand)})
		n.Deliver(y, self, wgPacket(1))
		if got := in.take(); len(got) != 0 {
			t.Fatal("a source learned under the old disco key still accepted")
		}
		c.tabMu.Lock()
		_, kept := c.shared[old]
		c.tabMu.Unlock()
		if kept {
			t.Fatal("old shared key kept")
		}
	})
}

// DW-5.6: the learned sources never exceed MaxLearnedSources, and a flood
// of ping-only sources never evicts the pong-verified one.
func TestDW_5_6_LearnedBoundAtConn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := memnet.New()
		c, fns := open(t, n, hostA4, netip.Addr{}, 41641, func(o *Options) { o.MaxLearnedSources = 2 })
		in := startPump(fns[0])
		cand, x := ap("192.0.2.2:5000"), ap("198.51.100.9:30001")
		p := newSim(t, n, c, cand, x)
		c.SetPeers([]core.PeerConfig{p.peer(cand)})
		p.verify(cand, x)
		var flood []netip.AddrPort
		for i := range 20 {
			src := netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(i + 1)}), 9)
			flood = append(flood, src)
			p.ping(src, [12]byte{3, byte(i)})
		}
		acc, _ := c.cur.Load().sel.Sources(p.key())
		if len(acc) != 1+2 || !slices.Contains(acc, x) || !slices.Contains(acc, flood[19]) {
			t.Fatalf("accepted %v", acc)
		}
		for _, src := range []netip.AddrPort{x, flood[0]} {
			n.Deliver(src, self, wgPacket(1))
		}
		if got := in.take(); len(got) != 1 || c.Stats().NonCandidate != 1 {
			t.Fatalf("x then an evicted source: %v %+v", got, c.Stats())
		}
	})
}

// With no relay at all a disco peer's packets go to its first candidate
// until a pong verifies a path (Status: direct, unverified), and a peer
// with no candidate has no path; the probe loop pings on its tick.
func TestDiscoWithoutRelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := memnet.New()
		c, _ := open(t, n, hostA4, netip.Addr{}, 41641)
		cand := ap("192.0.2.2:5000")
		p := newSim(t, n, c, cand)
		q := newSim(t, n, c)
		c.SetPeers([]core.PeerConfig{p.peer(cand), q.peer()})
		if st := c.Status(); st[0].Kind != core.PathDirect || st[0].Addr != cand || !st[0].LastPong.IsZero() || st[1].Kind != core.PathNone {
			t.Fatalf("status %+v", st)
		}
		ep, _ := c.ParseEndpoint(lkOf(p.key()))
		if err := c.Send([][]byte{wgPacket(1)}, ep); err != nil {
			t.Fatal(err)
		}
		if got := p.take(); len(got) != 2 { // the ping and the packet
			t.Fatalf("at the candidate: %d datagrams", len(got))
		}
		eq, _ := c.ParseEndpoint(lkOf(q.key()))
		if err := c.Send([][]byte{wgPacket(1)}, eq); err != errNoPath {
			t.Fatalf("Send without a path: %v", err)
		}
		time.Sleep(pathsel.DefaultPingInterval)
		if pings := p.pings(p.take()); pings[cand] == nil {
			t.Fatal("no ping after the interval")
		}
	})
}

// A disco peer with no disco key on the other side and a stock peer can
// share a source: neither is attributed, it counts as ambiguous.
func TestSharedSourceDiscoAndStock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := memnet.New()
		c, fns := open(t, n, hostA4, netip.Addr{}, 41641)
		in := startPump(fns[0])
		shared := ap("192.0.2.2:5000")
		p := newSim(t, n, c, shared)
		c.SetPeers([]core.PeerConfig{p.peer(shared), {NodeKey: peer1, Endpoints: []netip.AddrPort{shared}}})
		n.Deliver(shared, self, wgPacket(1))
		got := in.take()
		if len(got) != 1 || c.Stats().Ambiguous != 1 {
			t.Fatalf("%v %+v", got, c.Stats())
		}
		if _, raw := got[0].ep.(*rawEndpoint); !raw {
			t.Fatalf("endpoint %#v", got[0].ep)
		}
	})
}
