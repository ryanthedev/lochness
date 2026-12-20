package connmgr

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/pathsel"
	"github.com/ryanthedev/lochness/internal/node/core"
)

// swapKeys is a node key holder that a rotation swaps, as keystore and
// keychainid do.
type swapKeys struct {
	p atomic.Pointer[key.NodePrivate]
}

func newSwapKeys() *swapKeys {
	s := &swapKeys{}
	s.swap()
	return s
}

func (s *swapKeys) NodePrivate() key.NodePrivate { return *s.p.Load() }

// swap installs a fresh key and returns its public half.
func (s *swapKeys) swap() key.NodePublic {
	k := key.NewNode()
	s.p.Store(&k)
	return k.Public()
}

// DW-1.12: Rekey closes the home DERP client and starts a new one whose
// key is the new node key (a new ClientInfo, not a redial under the old
// key), and disco pings carry the new public key.
func TestP3_DW_1_12_RekeyRestartsDERP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ks := newSwapKeys()
		old := ks.NodePrivate().Public()
		r := newRig(t, func(o *Options) { o.NodeKey = ks })
		s1 := r.connect()
		if s1.Client != old {
			t.Fatalf("first session under %v, want %v", s1.Client, old)
		}
		next := ks.swap()
		if err := r.c.Rekey(t.Context()); err != nil {
			t.Fatal(err)
		}
		s2 := <-r.sessions
		synctest.Wait()
		if s2.Client != next || *r.c.nodePub.Load() != next {
			t.Fatalf("after Rekey: session under %v, nodePub %v, want %v", s2.Client, *r.c.nodePub.Load(), next)
		}
		if err := s1.Packet(old, wgPacket(1)); err == nil {
			t.Fatal("the old key's DERP connection is still open")
		}
		if !r.logs.Has("rekeyed to node key " + next.ShortString()) {
			t.Fatalf("logs %q", r.logs.Lines())
		}
	})
}

// DW-1.12 (-race): Rekey swaps the key the probe loop's pings carry while
// the loop pings; once it returns, every ping carries the new key.
func TestP3_DW_1_12_RekeyDuringPings(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ks := newSwapKeys()
		r := newRig(t, func(o *Options) { o.NodeKey = ks })
		cand := ap("192.0.2.2:5000")
		p := newSim(t, r.net, r.c, cand)
		r.c.SetPeers([]core.PeerConfig{p.peer(cand)})
		var wg sync.WaitGroup
		var next key.NodePublic
		wg.Go(func() {
			for range 20 {
				next = ks.swap()
				if err := r.c.Rekey(t.Context()); err != nil {
					t.Error(err)
				}
			}
		})
		for range 5 { // pings run while the rekeys do
			time.Sleep(pathsel.DefaultPingInterval)
		}
		wg.Wait()
		p.take()
		time.Sleep(pathsel.DefaultPingInterval)
		ping := p.pings(p.take())[cand]
		if ping == nil || ping.NodeKey != next {
			t.Fatalf("ping after Rekey: %+v, want node key %v", ping, next)
		}
	})
}

// DW-1.12: Rekey on a closed Conn starts no DERP client and returns an
// error matching net.ErrClosed; the key is taken anyway, and the next
// Open uses it.
func TestP3_DW_1_12_RekeyAfterClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ks := newSwapKeys()
		r := newRig(t, func(o *Options) { o.NodeKey = ks })
		r.connect()
		r.c.Close()
		next := ks.swap()
		if err := r.c.Rekey(t.Context()); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Rekey after Close: %v", err)
		}
		synctest.Wait()
		select {
		case <-r.sessions:
			t.Fatal("Rekey after Close started a DERP client")
		default:
		}
		if *r.c.nodePub.Load() != next {
			t.Fatal("cached key not refreshed")
		}
		later := ks.swap() // a rotation while closed and no Rekey: Open reads it
		if _, _, err := r.c.Open(41641); err != nil {
			t.Fatal(err)
		}
		if s := <-r.sessions; s.Client != later || *r.c.nodePub.Load() != later {
			t.Fatalf("Open after a rotation: session under %v", s.Client)
		}
	})
}
