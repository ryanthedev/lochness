package connmgr

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"tailscale.com/disco"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/pathsel"
	"github.com/ryanthedev/lochness/internal/node/core"
)

var _ core.Pinger = (*Conn)(nil)

// MaxPingWaiters is how many Ping calls may wait for one peer's pong at
// once; another is refused with ErrTooManyPings.
const MaxPingWaiters = 16

// Ping's errors.
var (
	ErrNotOpen       = errors.New("connmgr: not open")
	ErrNotPingable   = errors.New("connmgr: no such peer with a disco key")
	ErrNoPingPath    = errors.New("connmgr: no direct path and no DERP relay")
	ErrTooManyPings  = fmt.Errorf("connmgr: %d pings of this peer already wait for their pongs", MaxPingWaiters)
	ErrClosedWaiting = errors.New("connmgr: closed while waiting for the pong")
)

// pingWaiter is a Ping waiting for the pong to its TxID.
type pingWaiter struct {
	sent time.Time
	ch   chan core.PingResult // buffered: the one resolvePing that takes the waiter never blocks
}

// Ping implements core.Pinger: a fresh disco ping to peer k over its
// selected direct path, else through the relay, answered by the pong with
// its TxID. The ping also wakes the peer from idle sleep and, without a
// direct path, makes its candidates and a CallMeMaybe due (see
// pathsel.ActivePing), so a later Ping may go direct. The result's Kind
// and Addr (or Region) are the path the pong came by, Latency the time
// since this ping was sent. It fails at once when the Conn is not open,
// k is no disco peer, there is no path, or MaxPingWaiters pings of k
// already wait; else with ctx's error when no pong comes in time.
func (c *Conn) Ping(ctx context.Context, k keys.NodePublic) (core.PingResult, error) {
	s := c.cur.Load()
	if s == nil {
		return core.PingResult{}, ErrNotOpen
	}
	dp := c.tab.Load().disco[k]
	w := &pingWaiter{ch: make(chan core.PingResult, 1)}
	c.pingMu.Lock()
	if len(c.pings[k]) >= MaxPingWaiters {
		c.pingMu.Unlock()
		return core.PingResult{}, ErrTooManyPings
	}
	var p pathsel.Ping
	ok := dp != nil
	if ok {
		p, ok = s.sel.ActivePing(k)
	}
	if ok && (p.To.IsValid() || c.derp.Load() != nil) {
		w.sent = c.clock.Now()
		if c.pings == nil {
			c.pings = map[keys.NodePublic]map[pathsel.TxID]*pingWaiter{}
		}
		if c.pings[k] == nil {
			c.pings[k] = map[pathsel.TxID]*pingWaiter{}
		}
		c.pings[k][p.TxID] = w
	}
	c.pingMu.Unlock()
	switch {
	case !ok:
		return core.PingResult{}, fmt.Errorf("%w: %v", ErrNotPingable, k)
	case w.sent.IsZero():
		s.wake() // the candidates ActivePing made due
		return core.PingResult{}, ErrNoPingPath
	}
	defer c.dropWaiter(k, p.TxID)
	c.sendDiscoMsg(s, dp, &disco.Ping{TxID: p.TxID, NodeKey: *c.nodePub.Load()}, p.To)
	s.wake() // the candidate probes and CallMeMaybe ActivePing made due
	select {
	case r := <-w.ch:
		return r, nil
	case <-s.done:
		return core.PingResult{}, ErrClosedWaiting
	case <-ctx.Done():
		return core.PingResult{}, fmt.Errorf("connmgr: no pong from %s: %w", dp.ep.ts.ShortString(), ctx.Err())
	}
}

// dropWaiter forgets the waiter for tx of peer k, if still there.
func (c *Conn) dropWaiter(k keys.NodePublic, tx pathsel.TxID) {
	c.pingMu.Lock()
	defer c.pingMu.Unlock()
	delete(c.pings[k], tx)
	if len(c.pings[k]) == 0 {
		delete(c.pings, k)
	}
}

// resolvePing hands a pong with tx from dp's peer, from src over UDP
// (invalid: through the relay), to the Ping waiting for it, and reports
// whether one was. A waiter is taken once, so a replayed pong resolves
// nothing.
func (c *Conn) resolvePing(dp *discoPeer, tx pathsel.TxID, src netip.AddrPort) bool {
	c.pingMu.Lock()
	w := c.pings[dp.ep.key][tx]
	if w != nil {
		delete(c.pings[dp.ep.key], tx)
	}
	c.pingMu.Unlock()
	if w == nil {
		return false
	}
	r := core.PingResult{Kind: core.PathDirect, Addr: src, Latency: c.clock.Now().Sub(w.sent)}
	if !src.IsValid() {
		r.Kind = core.PathDERP
		if l := c.derp.Load(); l != nil {
			r.Region = l.region
		}
	}
	w.ch <- r
	return true
}
