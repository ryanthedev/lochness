package connmgr

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/disco"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/derpclient/derpfake"
	"github.com/ryanthedev/lochness/internal/node/core"
)

type pingOut struct {
	r   core.PingResult
	err error
}

// goPing runs c.Ping(ctx, k) and delivers its outcome.
func goPing(ctx context.Context, c *Conn, k keys.NodePublic) <-chan pingOut {
	out := make(chan pingOut, 1)
	go func() {
		r, err := c.Ping(ctx, k)
		out <- pingOut{r, err}
	}()
	return out
}

// done is the outcome on out once every goroutine settled, if any.
func done(out <-chan pingOut) (pingOut, bool) {
	synctest.Wait()
	select {
	case o := <-out:
		return o, true
	default:
		return pingOut{}, false
	}
}

// nextRelayedPing is the next disco ping the relay carries to p.
func nextRelayedPing(t *testing.T, s *derpfake.Session, p *sim) *disco.Ping {
	t.Helper()
	for {
		dst, data, err := s.NextPacket()
		if err != nil {
			t.Fatal(err)
		}
		if ping, ok := p.open(data).(*disco.Ping); ok && dst == p.node.Public() {
			return ping
		}
	}
}

// A peer without a direct path is pinged through the relay; the pong
// that answers it resolves Ping with the relay's region and the round
// trip; a replay of that pong resolves nothing more and counts as unknown.
func TestPingOverRelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		p := newSim(t, r.net, r.c)
		r.c.SetPeers([]core.PeerConfig{p.peer()})
		s := r.connect()
		out := goPing(context.Background(), r.c, p.key())
		var res pingOut
		var last *disco.Ping
		for ok := false; !ok; res, ok = done(out) {
			last = nextRelayedPing(t, s, p) // the probe loop's or ours: each is answered
			time.Sleep(7 * time.Millisecond)
			s.Packet(p.node.Public(), p.seal(&disco.Pong{TxID: last.TxID}))
		}
		if res.err != nil || res.r != (core.PingResult{Kind: core.PathDERP, Region: 900, Latency: 7 * time.Millisecond}) {
			t.Fatalf("Ping = %+v, %v", res.r, res.err)
		}
		if pp := r.pathOf(p.key()); pp.Kind != core.PathDERP || pp.Latency != 7*time.Millisecond {
			t.Fatalf("status %+v", pp)
		}
		unknown := r.c.Stats().PongsUnknown
		s.Packet(p.node.Public(), p.seal(&disco.Pong{TxID: last.TxID}))
		synctest.Wait()
		if got := r.c.Stats().PongsUnknown; got != unknown+1 {
			t.Fatalf("replayed pong: PongsUnknown %d, was %d", got, unknown)
		}
		if len(r.c.pings) != 0 {
			t.Fatalf("waiters left: %v", r.c.pings)
		}
	})
}

// A direct peer is pinged on its path; the UDP pong resolves Ping as
// direct from its source.
func TestPingDirect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		startPump(r.fns[0])
		cand := ap("192.0.2.2:5000")
		p := newSim(t, r.net, r.c, cand)
		r.c.SetPeers([]core.PeerConfig{p.peer(cand)})
		r.connect()
		p.verify(cand, cand)
		if pp := r.pathOf(p.key()); pp.Kind != core.PathDirect {
			t.Fatalf("not direct: %+v", pp)
		}
		p.take()
		out := goPing(context.Background(), r.c, p.key())
		ping := p.pings(p.take())[cand]
		if ping == nil {
			t.Fatal("no ping to the direct path")
		}
		time.Sleep(time.Millisecond)
		p.send(cand, p.seal(&disco.Pong{TxID: ping.TxID, Src: self}))
		res, ok := done(out)
		if !ok || res.err != nil || res.r != (core.PingResult{Kind: core.PathDirect, Addr: cand, Latency: time.Millisecond}) {
			t.Fatalf("Ping = %+v, %v (%v)", res.r, res.err, ok)
		}
	})
}

// A pong that comes after its outstanding ping expired in path
// selection still resolves the Ping waiting for it, and is not counted
// as unknown.
func TestPingLatePong(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		p := newSim(t, r.net, r.c)
		r.c.SetPeers([]core.PeerConfig{p.peer()})
		s := r.connect()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		// Every ping the relay carries is held: Ping's and the probe
		// loop's round it wakes, all sent now.
		var mu sync.Mutex
		var pings []*disco.Ping
		go func() {
			for {
				dst, data, err := s.NextPacket()
				if err != nil {
					return
				}
				if ping, ok := p.open(data).(*disco.Ping); ok && dst == p.node.Public() {
					mu.Lock()
					pings = append(pings, ping)
					mu.Unlock()
				}
			}
		}()
		synctest.Wait()
		out := goPing(ctx, r.c, p.key())
		synctest.Wait()
		mu.Lock()
		sent := slices.Clone(pings)
		mu.Unlock()
		time.Sleep(6 * time.Second) // past PingInterval: every one of them expired in path selection
		unknown := r.c.Stats().PongsUnknown
		for _, ping := range sent {
			s.Packet(p.node.Public(), p.seal(&disco.Pong{TxID: ping.TxID}))
		}
		res, ok := done(out)
		if !ok || res.err != nil || res.r.Kind != core.PathDERP || res.r.Latency != 6*time.Second {
			t.Fatalf("Ping = %+v, %v (%v)", res.r, res.err, ok)
		}
		if got := r.c.Stats().PongsUnknown; got != unknown+uint64(len(sent))-1 {
			t.Fatalf("PongsUnknown %d, was %d, %d pongs: want all but Ping's counted", got, unknown, len(sent))
		}
	})
}

// Ping fails at once on a closed Conn, for a peer it does not know or
// that has no disco key, without a direct path or a relay, and for a
// peer MaxPingWaiters pings already wait for; a waiting Ping ends with
// its context, or when the Conn closes.
func TestPingErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		cand := ap("192.0.2.2:5000")
		p := newSim(t, r.net, r.c, cand)
		stock := keys.NodePublicFromRaw32([32]byte{3})
		r.c.SetPeers([]core.PeerConfig{p.peer(cand), {NodeKey: stock, Endpoints: []netip.AddrPort{ap("192.0.2.3:1")}}})
		ctx := context.Background()
		for _, k := range []keys.NodePublic{stock, keys.NodePublicFromRaw32([32]byte{4})} {
			if _, err := r.c.Ping(ctx, k); !errors.Is(err, ErrNotPingable) {
				t.Fatalf("Ping(%v) = %v", k, err)
			}
		}
		// No relay yet and no pong on the candidate: no path; the
		// candidate is probed though.
		p.take()
		if _, err := r.c.Ping(ctx, p.key()); !errors.Is(err, ErrNoPingPath) {
			t.Fatalf("no path: %v", err)
		}
		r.connect()
		tctx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		if _, err := r.c.Ping(tctx, p.key()); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("no pong: %v", err)
		}
		wctx, stop := context.WithCancel(ctx)
		var outs []<-chan pingOut
		for range MaxPingWaiters {
			outs = append(outs, goPing(wctx, r.c, p.key()))
		}
		synctest.Wait()
		if _, err := r.c.Ping(ctx, p.key()); !errors.Is(err, ErrTooManyPings) {
			t.Fatalf("17th: %v", err)
		}
		stop()
		for _, o := range outs {
			if res := <-o; !errors.Is(res.err, context.Canceled) {
				t.Fatalf("canceled: %v", res.err)
			}
		}
		out := goPing(ctx, r.c, p.key())
		synctest.Wait()
		r.c.Close()
		if res := <-out; !errors.Is(res.err, ErrClosedWaiting) {
			t.Fatalf("closed while waiting: %v", res.err)
		}
		if _, err := r.c.Ping(ctx, p.key()); !errors.Is(err, ErrNotOpen) {
			t.Fatalf("closed: %v", err)
		}
	})
}
