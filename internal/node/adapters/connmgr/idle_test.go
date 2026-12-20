package connmgr

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/derpclient/derpfake"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/memnet"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/pathsel"
	"github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
)

// DW-4.2: an idle peer stops receiving periodic disco pings after
// IdleSleepAfter; an unauthenticated spoofed UDP WireGuard packet does NOT
// wake it; an outbound Send wakes it immediately; an authenticated
// DERP-relayed WireGuard packet wakes it immediately; negative
// IdleSleepAfter disables idle-sleep (legacy always-probe); and a custom
// IdleSleepAfter shorter than activeSpacing still wakes cleanly.
func TestDW_4_2_IdleSleepAndNextDueTimer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := memnet.New()
		c, fns := open(t, n, hostA4, netip.Addr{}, 41641)
		in := startPump(fns[0])
		cand := ap("192.0.2.2:5000")
		p := newSim(t, n, c, cand)
		c.SetPeers([]core.PeerConfig{p.peer(cand)})
		synctest.Wait()

		// Initial pings arrive.
		if got := p.pings(p.take()); got[cand] == nil {
			t.Fatalf("no initial ping to %v", cand)
		}

		// Sleep past default IdleSleepAfter (60s): pings stop completely.
		time.Sleep(pathsel.DefaultIdleSleepAfter + pathsel.DefaultPingInterval)
		synctest.Wait()
		p.take() // drain any pings sent before IdleSleepAfter
		time.Sleep(3 * pathsel.DefaultPingInterval)
		synctest.Wait()
		if got := p.take(); len(got) != 0 {
			t.Fatalf("pings sent while idle-sleeping: %d", len(got))
		}

		// Unauthenticated spoofed UDP WireGuard packet MUST NOT wake probing.
		n.Deliver(cand, self, wgPacket(1))
		if d := in.take(); len(d) != 1 {
			t.Fatalf("expected delivery of candidate WG packet, got %d", len(d))
		}
		time.Sleep(2 * pathsel.DefaultPingInterval)
		synctest.Wait()
		if got := p.take(); len(got) != 0 {
			t.Fatalf("unauthenticated UDP packet woke idle-sleeping peer: %d", len(got))
		}

		// Outbound Send wakes probing immediately.
		ep, err := c.ParseEndpoint(lkOf(p.key()))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Send([][]byte{wgPacket(2)}, ep); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if got := p.pings(p.take()); got[cand] == nil {
			t.Fatal("outbound Send did not wake idle-sleeping peer")
		}
	})

	// Authenticated DERP-relayed WireGuard packet wakes idle-sleeping peer.
	t.Run("derp_wake", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newRig(t)
			r.c.Close()
			r.c.idleSleepAfter = 10 * time.Second
			fns, _, err := r.c.Open(41641)
			if err != nil {
				t.Fatal(err)
			}
			r.fns = fns
			startPump(r.fns[0])
			startPump(r.fns[len(r.fns)-1])
			cand := ap("192.0.2.2:5000")
			p := newSim(t, r.net, r.c, cand)
			r.c.SetPeers([]core.PeerConfig{p.peer(cand)})
			s := r.connect()
			go s.Discard()
			synctest.Wait()
			p.take()

			time.Sleep(10*time.Second + pathsel.DefaultPingInterval)
			synctest.Wait()
			p.take()
			time.Sleep(2 * pathsel.DefaultPingInterval)
			synctest.Wait()
			if got := p.take(); len(got) != 0 {
				t.Fatalf("not idle-sleeping: %d pings", len(got))
			}

			// Authenticated DERP-relayed WireGuard packet wakes probing immediately;
			// a second packet within activeSpacing is throttled by noteDERPActive.
			if err := s.Packet(p.node.Public(), wgPacket(3)); err != nil {
				t.Fatal(err)
			}
			if err := s.Packet(p.node.Public(), wgPacket(4)); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if got := p.pings(p.take()); got[cand] == nil {
				t.Fatal("DERP-relayed WG packet did not wake idle-sleeping peer")
			}
		})
	})

	// Negative IdleSleepAfter disables idle-sleep (legacy always-probe).
	t.Run("disabled", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n := memnet.New()
			o := baseOpts()
			o.BatchSize = 4
			o.Listen = n.Host(hostA4, netip.Addr{})
			o.IdleSleepAfter = -1
			c, err := New(o)
			if err != nil {
				t.Fatal(err)
			}
			fns, _, err := c.Open(41641)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { c.Close() })
			startPump(fns[0])
			cand := ap("192.0.2.2:5000")
			p := newSim(t, n, c, cand)
			c.SetPeers([]core.PeerConfig{p.peer(cand)})
			synctest.Wait()
			time.Sleep(pathsel.DefaultIdleSleepAfter + pathsel.DefaultPingInterval)
			synctest.Wait()
			p.take()
			time.Sleep(pathsel.DefaultPingInterval)
			synctest.Wait()
			if got := p.pings(p.take()); got[cand] == nil {
				t.Fatal("disabled idle-sleep stopped probing")
			}
		})
	})

	// Custom IdleSleepAfter shorter than activeSpacing still wakes on Send and DERP.
	t.Run("short_custom", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n := memnet.New()
			o := baseOpts()
			o.BatchSize = 4
			o.Listen = n.Host(hostA4, netip.Addr{})
			o.IdleSleepAfter = 200 * time.Millisecond
			c, err := New(o)
			if err != nil {
				t.Fatal(err)
			}
			fns, _, err := c.Open(41641)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { c.Close() })
			startPump(fns[0])
			cand := ap("192.0.2.2:5000")
			p := newSim(t, n, c, cand)
			c.SetPeers([]core.PeerConfig{p.peer(cand)})
			synctest.Wait()
			p.take()
			time.Sleep(500 * time.Millisecond)
			synctest.Wait()
			ep, _ := c.ParseEndpoint(lkOf(p.key()))
			if err := c.Send([][]byte{wgPacket(4)}, ep); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if got := p.pings(p.take()); got[cand] == nil {
				t.Fatal("short custom IdleSleepAfter did not wake on Send")
			}
		})
	})
}

// DW-4.3: SetSleeping(true) quiets STUN and disco probing while asleep,
// idempotent repeated calls are harmless, and SetSleeping(false) resumes
// probing cleanly. Safe before Open and after Close.
func TestDW_4_3_SetSleepingQuietsProbing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sr := newSTUNRig(t)
		// Idempotent false when already awake.
		sr.c.SetSleeping(false)
		cand := ap("192.0.2.2:5000")
		p := newSim(t, sr.net, sr.c, cand)
		sr.c.SetPeers([]core.PeerConfig{p.peer(cand)})
		sr.c.SetDERPMap(derpMapOf(stunRegion(sr.relay.Public())))
		<-sr.sessions
		synctest.Wait()
		p.take()
		sr.requests()

		// Enter sleep (idempotent second call too).
		sr.c.SetSleeping(true)
		sr.c.SetSleeping(true)
		if !sr.c.Sleeping() {
			t.Fatal("Sleeping() = false after SetSleeping(true)")
		}
		synctest.Wait()

		// Even after multiple STUN and ping intervals, zero probes go out.
		time.Sleep(stunInterval + 2*pathsel.DefaultPingInterval)
		synctest.Wait()
		if got := p.take(); len(got) != 0 {
			t.Fatalf("disco pings while sleeping: %d", len(got))
		}
		if reqs := sr.requests(); len(reqs) != 0 {
			t.Fatalf("STUN probes while sleeping: %d", len(reqs))
		}

		// Wake resumes both STUN and disco probing immediately.
		sr.c.SetSleeping(false)
		if sr.c.Sleeping() {
			t.Fatal("Sleeping() = true after SetSleeping(false)")
		}
		synctest.Wait()
		if got := p.pings(p.take()); got[cand] == nil {
			t.Fatal("disco probing did not resume after SetSleeping(false)")
		}
		if reqs := sr.requests(); len(reqs) == 0 {
			t.Fatal("STUN probing did not resume after SetSleeping(false)")
		}

		// Close while sleeping exits probeLoop cleanly; SetSleeping is safe after Close.
		sr.c.SetSleeping(true)
		synctest.Wait()
		sr.c.Close()
		sr.c.SetSleeping(false)
	})
}

// DW-4.4: bilateral idle -> NAT expiry -> wake recovery between two real
// connmgr.Conn peers over memnet + derpfake. Both peers reach Direct, go
// idle past IdleSleepAfter + IdleTrust (stopping pings bilaterally), their
// NAT mappings expire, and then:
//   (1) outbound Send from A recovers Direct bilaterally via DERP + CallMeMaybe,
//   (2) after a second idle + NAT expiry, a DERP-relayed WG packet wakes B
//       and recovers Direct bilaterally.
func TestDW_4_4_BilateralIdleNATExpiryWakeRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		netw := memnet.New()
		innerA := netip.MustParseAddr("10.0.0.1")
		innerB := netip.MustParseAddr("10.0.0.2")
		pubA := netip.MustParseAddr("203.0.113.1")
		pubB := netip.MustParseAddr("203.0.113.2")
		// Address-dependent filtering NATs: inbound UDP is dropped until an
		// outbound packet from the inner host punches a hole; calling
		// AddNAT again wipes the NAT mapping table (simulating NAT expiry).
		expireNAT := func() {
			netw.AddNAT(pubA, memnet.EIM, memnet.AddrPortFiltering, innerA)
			netw.AddNAT(pubB, memnet.EIM, memnet.AddrPortFiltering, innerB)
		}
		expireNAT()
		// EIM keeps the inner port (41641) when free.
		mappedA := netip.AddrPortFrom(pubA, 41641)
		mappedB := netip.AddrPortFrom(pubB, 41641)

		// In-memory DERP relay bridging A and B.
		relayKey := key.NewNode()
		var sessMu sync.Mutex
		sessions := map[key.NodePublic]*derpfake.Session{}
		dial := func(context.Context, string, string) (net.Conn, error) {
			c, s := net.Pipe()
			go func() {
				sess, err := (derpfake.Relay{Key: relayKey}).Accept(s)
				if err != nil {
					s.Close()
					return
				}
				sessMu.Lock()
				sessions[sess.Client] = sess
				sessMu.Unlock()
				for {
					dst, data, err := sess.NextPacket()
					if err != nil {
						return
					}
					sessMu.Lock()
					peerSess := sessions[dst]
					sessMu.Unlock()
					if peerSess != nil {
						_ = peerSess.Packet(sess.Client, data)
					}
				}
			}()
			return c, nil
		}

		makePeer := func(ip netip.Addr) (*Conn, key.NodePrivate, key.DiscoPrivate) {
			nk, dk := key.NewNode(), key.NewDisco()
			c, err := New(Options{
				NodeKey:        nodeKeys{nk},
				Disco:          discoKeys{dk},
				BatchSize:      4,
				Listen:         netw.Host(ip, netip.Addr{}),
				Dial:           dial,
				IdleSleepAfter: 15 * time.Second,
			})
			if err != nil {
				t.Fatal(err)
			}
			c.SetDERPMap(derpMapOf(derpRegion(900, relayKey.Public())))
			fns, _, err := c.Open(41641)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { c.Close() })
			for _, fn := range fns {
				startPump(fn)
			}
			return c, nk, dk
		}

		cA, nkA, dkA := makePeer(innerA)
		cB, nkB, dkB := makePeer(innerB)
		kA, kB := tskey.FromNode(nkA.Public()), tskey.FromNode(nkB.Public())
		cA.SetPeers([]core.PeerConfig{{NodeKey: kB, DiscoKey: tskey.FromDisco(dkB.Public()), Endpoints: []netip.AddrPort{mappedB}}})
		cB.SetPeers([]core.PeerConfig{{NodeKey: kA, DiscoKey: tskey.FromDisco(dkA.Public()), Endpoints: []netip.AddrPort{mappedA}}})

		// Helper to wait for both sides to report Direct.
		waitDirect := func(label string) {
			t.Helper()
			for range 10 {
				synctest.Wait()
				if cA.Status()[0].Kind == core.PathDirect && cB.Status()[0].Kind == core.PathDirect {
					return
				}
				time.Sleep(pathsel.DefaultHeartbeatInterval)
			}
			t.Fatalf("%s: not direct: A=%+v B=%+v", label, cA.Status()[0], cB.Status()[0])
		}

		waitDirect("initial")

		// Go bilaterally idle past IdleSleepAfter + IdleTrust and expire NAT.
		time.Sleep(15*time.Second + pathsel.DefaultIdleTrust + pathsel.DefaultPingInterval)
		synctest.Wait()
		expireNAT()
		// Verify neither side sends any UDP while idle-sleeping.
		var udpCount atomic.Int64
		netw.Tap(func(src, dst netip.AddrPort, _ []byte) {
			if src.Addr() == innerA || src.Addr() == innerB || src.Addr() == pubA || src.Addr() == pubB {
				udpCount.Add(1)
			}
		})
		time.Sleep(3 * pathsel.DefaultPingInterval)
		synctest.Wait()
		netw.Tap(nil)
		if got := udpCount.Load(); got != 0 {
			t.Fatalf("bilateral idle sent %d UDP packets, want 0", got)
		}
		if cA.Status()[0].Kind != core.PathDERP || cB.Status()[0].Kind != core.PathDERP {
			t.Fatalf("expected DERP fallback after idle: A=%+v B=%+v", cA.Status()[0], cB.Status()[0])
		}

		// Recovery 1: Outbound Send from A wakes A (sends WG via DERP + disco
		// pings + CallMeMaybe), which wakes B via DERP, punching both NATs
		// and recovering Direct bilaterally.
		epB, err := cA.ParseEndpoint(lkOf(kB))
		if err != nil {
			t.Fatal(err)
		}
		if err := cA.Send([][]byte{wgPacket(10)}, epB); err != nil {
			t.Fatal(err)
		}
		waitDirect("after outbound wake")

		// Recovery 2: Go bilaterally idle again past activeTimeout + IdleSleepAfter,
		// expire NAT, and inject an authenticated DERP-relayed WG packet to B.
		time.Sleep(activeTimeout + 15*time.Second + pathsel.DefaultIdleTrust + pathsel.DefaultPingInterval)
		synctest.Wait()
		expireNAT()
		if cA.Status()[0].Kind != core.PathDERP || cB.Status()[0].Kind != core.PathDERP {
			t.Fatalf("expected second DERP fallback: A=%+v B=%+v", cA.Status()[0], cB.Status()[0])
		}
		sessMu.Lock()
		sessB := sessions[nkB.Public()]
		sessMu.Unlock()
		if err := sessB.Packet(nkA.Public(), wgPacket(11)); err != nil {
			t.Fatal(err)
		}
		waitDirect("after DERP-relayed inbound wake")
	})
}
