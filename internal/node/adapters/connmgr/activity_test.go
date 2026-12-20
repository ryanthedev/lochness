package connmgr

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/disco"

	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/memnet"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/pathsel"
	"github.com/ryanthedev/lochness/internal/node/core"
)

// A disco peer's packets never confirm a path per packet (its paths are
// trusted only through pongs): a verified packet leaves direct and
// lastDirect unset, and it does not mark the peer active either (gate
// review: a spoofed WireGuard-looking packet from an attributed source
// made the peer heartbeat). A packet sent to the peer marks it active,
// which lasts activeTimeout. A peer without a disco key is still
// confirmed and never active.
func TestDiscoPeerNotConfirmedPerPacket(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := memnet.New()
		c, fns := open(t, n, hostA4, netip.Addr{}, 41641)
		in := startPump(fns[0])
		cand, stock := ap("192.0.2.2:5000"), ap("192.0.2.3:5000")
		p := newSim(t, n, c, cand)
		c.SetPeers([]core.PeerConfig{p.peer(cand), {NodeKey: peer2, Endpoints: []netip.AddrPort{stock}}})
		if c.active(p.key()) || c.active(peer2) {
			t.Fatal("active before any packet")
		}
		p.verify(cand, cand)
		n.Deliver(cand, self, wgPacket(1))
		if got := in.take(); len(got) != 1 {
			t.Fatalf("delivered %v", got)
		}
		e := c.tab.Load().disco[p.key()].ep
		if e.direct.Load() != nil || e.lastDirect.Load() != 0 {
			t.Fatal("a disco peer's packet confirmed its path")
		}
		if c.active(p.key()) {
			t.Fatal("active after a received packet")
		}
		pe, _ := c.ParseEndpoint(lkOf(p.key()))
		if err := c.Send([][]byte{wgPacket(3)}, pe); err != nil {
			t.Fatal(err)
		}
		if !c.active(p.key()) {
			t.Fatal("not active after a packet sent to it")
		}
		n.Deliver(stock, self, wgPacket(2))
		in.take()
		ep, _ := c.ParseEndpoint(lkOf(peer2))
		if se := ep.(*peerEndpoint); se.direct.Load() == nil {
			t.Fatal("a peer without a disco key was not confirmed")
		}
		if c.active(peer2) {
			t.Fatal("a peer without a disco key counts as active")
		}
		time.Sleep(activeTimeout)
		if c.active(p.key()) {
			t.Fatal("still active after activeTimeout")
		}
	})
}

// noteActive writes at most once per activeSpacing, and always the first
// time.
func TestNoteActiveSpacing(t *testing.T) {
	var e peerEndpoint
	e.noteActive(-5) // nanotime is relative and may be anything but 0
	if e.lastActive.Load() != -5 {
		t.Fatalf("first note %d", e.lastActive.Load())
	}
	e.noteActive(-5 + int64(activeSpacing) - 1)
	if e.lastActive.Load() != -5 {
		t.Fatal("noted within activeSpacing")
	}
	e.noteActive(-5 + int64(activeSpacing))
	if e.lastActive.Load() != -5+int64(activeSpacing) {
		t.Fatal("not noted after activeSpacing")
	}
}

// Replay hardening (pre-merge): a ping captured from the peer and
// replayed from another address after 32 newer pings (the old ring's
// size) gets no pong and admits nothing: the spoofed source's packets are
// dropped. The replay memory outlives a Close and Open, so the same
// replay to the reopened Conn is refused too.
func TestReplayAfterManyPingsRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := memnet.New()
		c, fns := open(t, n, hostA4, netip.Addr{}, 41641)
		in := startPump(fns[0])
		cand, z := ap("192.0.2.2:5000"), ap("192.0.2.66:7")
		p := newSim(t, n, c, cand, z)
		c.SetPeers([]core.PeerConfig{p.peer(cand)})
		captured := stampedTx(1)
		p.verify(cand, cand) // a verified source: no reply rate limit for the pings below
		p.ping(cand, captured)
		for i := range 32 {
			time.Sleep(10 * time.Millisecond)
			p.ping(cand, stampedTx(uint32(100+i)))
		}
		synctest.Wait()
		p.take()
		p.ping(z, captured) // the captured datagram, resealed: the same TxID and sender
		synctest.Wait()
		if got := p.take(); len(got) != 0 {
			t.Fatalf("answered the replay: %v", got)
		}
		n.Deliver(z, self, wgPacket(1))
		if got := in.take(); len(got) != 0 {
			t.Fatalf("replayed source accepted: %v", got)
		}
		if st := c.Stats(); st.NonCandidate != 1 || st.PingsRefused != 1 {
			t.Fatalf("stats %+v", st)
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		fns, _, err := c.Open(41641)
		if err != nil {
			t.Fatal(err)
		}
		startPump(fns[0])
		p.ping(z, captured)
		synctest.Wait()
		if got := p.take(); p.pongs(got)[z] != nil || p.pings(got)[z] != nil {
			t.Fatalf("answered the replay after a Close and Open: %v", got)
		}
		if st := c.Stats(); st.PingsRefused != 2 {
			t.Fatalf("stats after re-Open %+v", st)
		}
	})
}

// stampedTx is the TxID of a ping the peer sends now: n, then its stamp
// (the bubble's clock in nanoseconds), as pathsel lays it out.
func stampedTx(n uint32) [12]byte {
	var tx [12]byte
	binary.BigEndian.PutUint32(tx[:4], n)
	binary.BigEndian.PutUint64(tx[4:], uint64(time.Now().UnixNano()))
	return tx
}

// The gate's byte-exact probe: 33 sealed pings are captured as sent and
// replayed unchanged from 40 spoofed sources after 40 newer pings, after
// 5 minutes of silence, and every 10 s for 300 s while the peer keeps
// pinging (its newer pings push the captures out of the replay memory's
// seen set, so from then on only the stamp window refuses them). None is
// answered, no spoofed source is pinged, and no spoofed source's packets
// are accepted.
func TestSealedReplayRefusedLater(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := memnet.New()
		c, fns := open(t, n, hostA4, netip.Addr{}, 41641)
		in := startPump(fns[0])
		cand := ap("192.0.2.2:5000")
		var spoofs []netip.AddrPort
		for i := range 40 {
			spoofs = append(spoofs, netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, 0, byte(i + 1)}), 7000))
		}
		p := newSim(t, n, c, append([]netip.AddrPort{cand}, spoofs...)...)
		c.SetPeers([]core.PeerConfig{p.peer(cand)})
		p.verify(cand, cand)
		ping := func(n uint32) []byte { return p.seal(&disco.Ping{TxID: stampedTx(n), NodeKey: p.node.Public()}) }
		var caps [][]byte
		for i := range 33 {
			caps = append(caps, ping(uint32(i+1)))
			p.send(cand, caps[i])
		}
		for i := range 40 {
			time.Sleep(10 * time.Millisecond)
			p.send(cand, ping(uint32(100+i)))
		}
		p.take()
		replayed := func(what string) {
			t.Helper()
			for i, b := range caps {
				p.send(spoofs[i%len(spoofs)], b)
			}
			got := p.take()
			pongs, pings := p.pongs(got), p.pings(got)
			for _, z := range spoofs {
				if pongs[z] != nil || pings[z] != nil {
					t.Fatalf("%s: spoofed %v answered or pinged", what, z)
				}
				n.Deliver(z, self, wgPacket(1))
			}
			if got := in.take(); len(got) != 0 {
				t.Fatalf("%s: %d spoofed packets accepted", what, len(got))
			}
		}
		replayed("after 40 newer pings")
		time.Sleep(5 * time.Minute)
		replayed("after 5 min of silence")
		for i := range 30 {
			time.Sleep(10 * time.Second)
			p.send(cand, ping(uint32(1000+i)))
			replayed("sustained")
		}
		if st := c.Stats(); st.PingsRefused != 32*33 {
			t.Fatalf("PingsRefused %d, want %d", st.PingsRefused, 32*33)
		}
	})
}

// Add-on (b): a source admitted by a genuine ping from an unlisted
// address, which never answers our pings and from which the peer stops
// pinging, expires within pathsel.DefaultLearnedTTL plus a probe round and
// its packets are dropped again (the probe loop rebuilds the table).
func TestPingOnlySourceExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := memnet.New()
		c, fns := open(t, n, hostA4, netip.Addr{}, 41641)
		in := startPump(fns[0])
		cand, y := ap("192.0.2.2:5000"), ap("198.51.100.9:30002")
		p := newSim(t, n, c, cand)
		c.SetPeers([]core.PeerConfig{p.peer(cand)})
		p.ping(y, [12]byte{9, 9})
		synctest.Wait()
		n.Deliver(y, self, wgPacket(1))
		if got := in.take(); len(got) != 1 {
			t.Fatalf("admitted source before expiry: %v", got)
		}
		time.Sleep(pathsel.DefaultLearnedTTL + 2*probeTick)
		n.Deliver(y, self, wgPacket(2))
		if got := in.take(); len(got) != 0 {
			t.Fatalf("admitted source after expiry: %v", got)
		}
		if st := c.Stats(); st.NonCandidate != 1 {
			t.Fatalf("stats %+v", st)
		}
	})
}

// No CallMeMaybe goes out while this node has no endpoint a peer would
// accept, or when its endpoints cannot be listed (logged); pings still do.
func TestCallMeMaybeWithoutEndpoints(t *testing.T) {
	for _, tc := range []struct {
		name string
		list func() ([]net.Interface, error)
		log  string
	}{
		{"only loopback", func() ([]net.Interface, error) { return []net.Interface{{Index: 1, Name: "lo"}}, nil }, ""},
		{"listing fails", func() ([]net.Interface, error) { return nil, errors.New("boom") }, "connmgr: CallMeMaybe: listing interfaces: boom"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				setList(t, tc.list)
				setAddrs(t, func(*net.Interface) ([]net.Addr, error) { return []net.Addr{ipnet("127.0.0.1/8")}, nil })
				r := newRig(t) // its logs Recorder keeps the lines
				startPump(r.fns[0])
				cand := ap("192.0.2.2:5000")
				p := newSim(t, r.net, r.c, cand)
				r.c.SetPeers([]core.PeerConfig{p.peer(cand)})
				s := r.connect()
				var cmm, pings int
				done := make(chan struct{})
				go func() {
					defer close(done)
					for {
						_, data, err := s.NextPacket()
						if err != nil {
							return
						}
						switch p.open(data).(type) {
						case *disco.CallMeMaybe:
							cmm++
						case *disco.Ping:
							pings++
						}
					}
				}()
				time.Sleep(2 * pathsel.DefaultPingInterval)
				synctest.Wait()
				r.c.Close()
				<-done
				if cmm != 0 || pings == 0 {
					t.Fatalf("%d CallMeMaybes, %d relayed pings", cmm, pings)
				}
				if tc.log != "" && !slices.Contains(r.logs.Lines(), tc.log) {
					t.Fatalf("logs:\n%s", strings.Join(r.logs.Lines(), "\n"))
				}
			})
		})
	}
}

// Rebind keeps a family the Conn had no socket for at Open closed: it has
// no receive function to serve one.
func TestRebindKeepsFamilies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := memnet.New()
		c, fns := open(t, n, hostA4, netip.Addr{}, 41641)
		if err := c.Rebind(t.Context(), nil); err != nil {
			t.Fatal(err)
		}
		if s := c.cur.Load(); s.sock(0) == nil || s.sock(1) != nil || len(fns) != 2 { // IPv4 and DERP
			t.Fatalf("after Rebind: v4 %v v6 %v, %d receive functions", s.sock(0), s.sock(1), len(fns))
		}
	})
}
