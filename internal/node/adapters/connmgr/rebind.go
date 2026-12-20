package connmgr

import (
	"cmp"
	"context"
	"net/netip"
	"slices"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/backoff"
)

// A Rebind that bound no socket is retried after rebindRetryBase, then
// twice as long each time, at most every rebindRetryMax.
const (
	rebindRetryBase = time.Second
	rebindRetryMax  = time.Minute
)

// Rebind implements core.Paths. After a local network change (addrs: the
// host's interface addresses now) it replaces the UDP sockets in place:
// it closes them (they hold the port) and listens again on the same port
// through Options.Listen / ListenConfig, or on any port when that fails,
// without device.BindUpdate, so the receive functions, the DERP receive
// function and its queue all keep running. What the old sockets proved
// is forgotten (path selection is reset and every path re-probed), a STUN
// round runs at once, and the new endpoints reach the node core through
// Changes. The home region's DERP connection is redialed at once when its
// local address is not one of addrs (or cannot be read), and otherwise
// pinged in the background and redialed when no pong comes within
// Options.DERPRebindPingTimeout. Rebind returns once the sockets are
// swapped; on a closed Conn it does nothing. An error means no socket
// could be bound: the receive functions then wait while binding is
// retried in the background (retryBind), or until the next Rebind.
func (c *Conn) Rebind(ctx context.Context, addrs []netip.Prefix) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.cur.Load()
	if s == nil {
		return nil
	}
	c.closeSockets(s, false) // drop: a close error leaves nothing to do: the socket is gone either way
	err := c.bind(s)
	if err != nil && !s.retrying {
		s.retrying = true
		go c.retryBind(s)
	}
	s.sel.Reset()
	c.rebuild(false) // the learned sources are gone
	s.restun()
	c.checkDERP(addrs)
	return err
}

// bind listens for s again on its port, or on any port when that fails,
// stores the sockets and wakes the receive functions waiting for them.
// c.mu must be held.
func (c *Conn) bind(s *sockets) error {
	port := uint16(s.port.Load())
	socks, p, err := c.listenBoth(c.listen, port, s.had)
	if err != nil && port != 0 {
		c.opts.Logf("connmgr: rebind on UDP port %d: %v; trying any port", port, err)
		socks, p, err = c.listenBoth(c.listen, 0, s.had)
	}
	if err == nil {
		s.store(socks, p)
		c.rebinds.Add(1)
		c.opts.Logf("connmgr: rebound UDP on port %d", p)
	} else {
		c.opts.Logf("connmgr: rebind: %v", err)
	}
	next := make(chan struct{})
	close(*s.swapped.Swap(&next)) // after store: woken readers find the new sockets
	return err
}

// retryBind binds s's sockets again after a Rebind that bound none:
// after rebindRetryBase, then twice as long each time up to
// rebindRetryMax, until a bind succeeds, a later Rebind brought sockets
// back, or s closes. It runs without a link change to wait for (a
// transient failure would otherwise leave the node on DERP only).
func (c *Conn) retryBind(s *sockets) {
	b := backoff.Backoff{Base: rebindRetryBase, Max: rebindRetryMax}
	for {
		t := time.NewTimer(b.Next())
		select {
		case <-s.done:
			t.Stop()
			return
		case <-t.C:
		}
		if c.rebindAgain(s) {
			return
		}
	}
}

// rebindAgain is one retryBind attempt; it reports whether retrying is
// over. A successful bind re-probes every path and runs a STUN round at
// once (path selection was reset by the failed Rebind).
func (c *Conn) rebindAgain(s *sockets) (over bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.cur.Load() != s, s.sock(0) != nil || s.sock(1) != nil:
		// s closed, or a later Rebind bound sockets
	case c.bind(s) != nil:
		return false
	default:
		s.sel.Reprobe()
		s.restun()
	}
	s.retrying = false
	return true
}

// checkDERP redials the home region's DERP connection when its local
// address is not one of addrs or cannot be read, and otherwise starts a
// ping check. c.mu must be held.
func (c *Conn) checkDERP(addrs []netip.Prefix) {
	l := c.derp.Load()
	if l == nil {
		return
	}
	switch la, err := l.cl.LocalAddr(); {
	case err != nil:
		c.opts.Logf("connmgr: DERP region %d: local address unknown after a link change (%v); redialing", l.region, err)
		l.cl.Redial()
	case !hasAddr(addrs, la.Addr()):
		c.opts.Logf("connmgr: DERP region %d: local address %v is gone; redialing", l.region, la.Addr())
		l.cl.Redial()
	default:
		l.cl.CheckAlive(cmp.Or(c.opts.DERPRebindPingTimeout, DefaultDERPRebindPingTimeout))
	}
}

// hasAddr reports whether ip is one of the addresses in addrs (an
// interface address, not merely inside its subnet: another host's
// address is too).
func hasAddr(addrs []netip.Prefix, ip netip.Addr) bool {
	ip = ip.Unmap()
	return slices.ContainsFunc(addrs, func(p netip.Prefix) bool { return p.Addr().Unmap() == ip })
}
