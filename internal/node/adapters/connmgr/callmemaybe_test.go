package connmgr

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/disco"

	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/pathsel"
	"github.com/ryanthedev/lochness/internal/node/core"
)

// DW-6.4: a CallMeMaybe through the relay from the peer's own key is
// accepted: its entries become accepted sources (WireGuard from them is
// delivered) and are pinged at once. A CallMeMaybe over UDP, one with 17
// entries, one with a loopback, an unspecified, a multicast or an
// overlay candidate is refused whole; a flood within the per-peer
// spacing is rate-limited, so a peer naming third parties' addresses
// gets at most 16 pings per spacing, never more.
func TestDW_6_4_CallMeMaybe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		in := startPump(r.fns[0])
		cand := ap("192.0.2.2:5000")
		e1, e2 := ap("203.0.113.5:7001"), ap("203.0.113.6:7002")
		p := newSim(t, r.net, r.c, cand, e1, e2)
		r.c.SetOverlay([]netip.Prefix{pfx("100.64.0.0/10")})
		r.c.SetPeers([]core.PeerConfig{p.peer(cand)})
		s := r.connect()
		go s.Discard()
		p.take()
		cmm := func(eps ...netip.AddrPort) {
			s.Packet(p.node.Public(), p.seal(&disco.CallMeMaybe{MyNumber: eps}))
			synctest.Wait()
		}
		cmm(e1, e2)
		if st := r.c.Stats(); st.CallMeMaybes != 1 {
			t.Fatalf("stats %+v", st)
		}
		got := p.pings(p.take())
		if got[e1] == nil || got[e2] == nil {
			t.Fatalf("entries not pinged at once: %v", got)
		}
		r.net.Deliver(e1, self, wgPacket(1))
		if d := in.take(); len(d) != 1 {
			t.Fatalf("WireGuard from an entry: %v", d)
		}
		// Refused whole: over UDP, 17 entries, unusable entries.
		p.send(cand, p.seal(&disco.CallMeMaybe{MyNumber: []netip.AddrPort{e1}}))
		var many []netip.AddrPort
		for i := range pathsel.MaxCallMeMaybe + 1 {
			many = append(many, netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, 0, byte(i)}), 9))
		}
		time.Sleep(pathsel.DefaultCallMeMaybeSpacing)
		cmm(many...)
		for _, bad := range []string{"127.0.0.1:9", "0.0.0.0:9", "224.0.0.1:9", "100.64.0.7:9", "[::1]:9", "203.0.113.9:0", "[fe80::1]:9"} {
			cmm(e1, ap(bad))
		}
		if st := r.c.Stats(); st.CallMeMaybeRefused != 9 || st.CallMeMaybes != 1 {
			t.Fatalf("refused: %+v", st)
		}
		if acc, _ := r.c.cur.Load().sel.Sources(p.key()); slices.Contains(acc, many[0]) {
			t.Fatalf("a refused entry accepted: %v", acc)
		}
		// A flood: one accepted per spacing, at most 16 probes each.
		p.take()
		var third []netip.AddrPort
		for i := range pathsel.MaxCallMeMaybe {
			third = append(third, netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}), 80))
		}
		var probes int
		r.net.Tap(func(src, dst netip.AddrPort, b []byte) {
			if src == self && slices.Contains(third, dst) {
				probes++
			}
		})
		for range 50 {
			cmm(third...)
		}
		if st := r.c.Stats(); st.CallMeMaybes != 2 || st.CallMeMaybeLimited != 49 {
			t.Fatalf("flood: %+v", st)
		}
		synctest.Wait()
		if probes != pathsel.MaxCallMeMaybe {
			t.Fatalf("%d probes for one CallMeMaybe of %d third-party entries", probes, len(third))
		}
		r.net.Tap(nil)
	})
}

// A peer pinged without a direct path gets a CallMeMaybe through the
// relay with this node's usable endpoints (no loopback, overlay or
// link-local; at most 16, interface addresses here); once direct it gets
// none.
func TestCallMeMaybeSent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var addrs []net.Addr
		for i := range 20 {
			addrs = append(addrs, ipnet(fmt.Sprintf("192.0.2.%d/24", i+10)))
		}
		addrs = append(addrs, ipnet("100.64.0.1/32"), ipnet("fe80::1/64"))
		fakeIfaces(t, []string{"lo", "eth0"}, map[string][]net.Addr{"lo": {ipnet("127.0.0.1/8")}, "eth0": addrs})
		r := newRig(t)
		startPump(r.fns[0])
		cand := ap("192.0.2.2:5000")
		p := newSim(t, r.net, r.c, cand)
		r.c.SetOverlay([]netip.Prefix{pfx("100.64.0.0/10")})
		r.c.SetPeers([]core.PeerConfig{p.peer(cand)})
		s := r.connect()
		var got *disco.CallMeMaybe
		deadline := time.Now().Add(2 * pathsel.DefaultPingInterval)
		for got == nil && time.Now().Before(deadline) {
			_, data, err := s.NextPacket()
			if err != nil {
				t.Fatal(err)
			}
			got, _ = p.open(data).(*disco.CallMeMaybe)
		}
		if got == nil || len(got.MyNumber) != pathsel.MaxCallMeMaybe {
			t.Fatalf("CallMeMaybe %+v", got)
		}
		for _, ap := range got.MyNumber {
			if !strings.HasPrefix(ap.String(), "192.0.2.") || ap.Port() != 41641 {
				t.Fatalf("entry %v", ap)
			}
		}
		var mu sync.Mutex
		later := 0
		go func() {
			for {
				_, data, err := s.NextPacket()
				if err != nil {
					return
				}
				if _, ok := p.open(data).(*disco.CallMeMaybe); ok {
					mu.Lock()
					later++
					mu.Unlock()
				}
			}
		}()
		p.take() // pings of earlier rounds: their TxIDs may have lapsed
		p.verify(cand, cand)
		mu.Lock()
		later = 0
		mu.Unlock()
		time.Sleep(2 * pathsel.DefaultPingInterval)
		synctest.Wait()
		mu.Lock()
		defer mu.Unlock()
		if later != 0 || r.pathOf(p.key()).Kind != core.PathDirect {
			t.Fatalf("%d CallMeMaybes to a direct peer, path %+v", later, r.pathOf(p.key()))
		}
	})
}
