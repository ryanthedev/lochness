package connmgr

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/net/stun"

	"github.com/ryanthedev/lochness/internal/kernel/backoff"
	"github.com/ryanthedev/lochness/internal/kernel/netaddr"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// STUN timing: a probe unanswered after stunTimeout counts as lost; after
// an answer the next round comes stunInterval (plus up to a quarter more)
// later, after a round with no answer stunRetry later.
const (
	stunTimeout  = 3 * time.Second
	stunInterval = 20 * time.Second
	stunRetry    = 5 * time.Second
)

// lookupNetIP resolves a STUN server's host name; tests replace it.
var lookupNetIP = net.DefaultResolver.LookupNetIP

// stunState is one Open's STUN probes and the public addresses they
// found, one per family (index 0 IPv4, 1 IPv6).
type stunState struct {
	n atomic.Int32 // len(pending), so readers skip the STUN check when nothing is outstanding

	mu      sync.Mutex
	pending map[stun.TxID]stunProbe
	mapped  [2]netip.AddrPort
	next    time.Time // the next round; zero = at once
	// silent is, per family, the server whose last probe timed out with
	// no answer since: its "no answer" line was logged, and is logged again
	// only after an answer (or for another server).
	silent [2]netip.AddrPort
}

type stunProbe struct {
	server netip.AddrPort
	sent   time.Time
}

func family(a netip.Addr) int {
	if a.Is4() {
		return 0
	}
	return 1
}

// networks name the families as batchconn does, by family index.
var networks = [2]string{"udp4", "udp6"}

// network is a's family's name.
func network(a netip.Addr) string { return networks[family(a)] }

// stunRound forgets probes that timed out (logging a server that stopped
// answering once) and, when a round is due, probes the home region's
// STUN server from each socket of s, then checks whether the endpoints
// changed (an interface change shows here too). A probe whose send fails
// is forgotten at once: logged (throttled), not a timeout.
func (c *Conn) stunRound(s *sockets) {
	now := c.clock.Now()
	st := &s.stun
	var silenced []netip.AddrPort
	st.mu.Lock()
	for tx, p := range st.pending {
		if now.Sub(p.sent) >= stunTimeout {
			delete(st.pending, tx)
			c.stunTimeouts.Add(1)
			if f := family(p.server.Addr()); st.silent[f] != p.server {
				st.silent[f] = p.server
				silenced = append(silenced, p.server)
			}
		}
	}
	st.n.Store(int32(len(st.pending)))
	due := !now.Before(st.next)
	if due {
		st.next = now.Add(stunRetry) // until an answer moves it
	}
	st.mu.Unlock()
	for _, server := range silenced {
		c.opts.Logf("connmgr: STUN %v: no answer within %v", server, stunTimeout)
	}
	if !due {
		return
	}
	for _, server := range c.stunServers(s.ctx, *c.homeReg.Load()) {
		bc := s.sock(family(server.Addr()))
		if bc == nil {
			continue
		}
		tx := stun.NewTxID()
		st.mu.Lock()
		if st.pending == nil {
			st.pending = map[stun.TxID]stunProbe{}
		}
		st.pending[tx] = stunProbe{server: server, sent: now}
		st.n.Store(int32(len(st.pending)))
		st.mu.Unlock()
		if err := c.sendUDP(s, [][]byte{stun.Request(tx)}, server); err != nil {
			st.mu.Lock()
			delete(st.pending, tx)
			st.n.Store(int32(len(st.pending)))
			st.mu.Unlock()
			c.logDropped(&c.stunSendFails, err, server, "STUN probe")
		}
	}
	c.maybeSignal(s)
}

// restun makes s's next probe round come at once.
func (s *sockets) restun() {
	s.stun.mu.Lock()
	s.stun.next = time.Time{}
	s.stun.mu.Unlock()
	s.wake()
}

// hasSTUN reports whether r has any relay with a STUN port.
func hasSTUN(r wire.DERPRegion) bool {
	return slices.ContainsFunc(r.Nodes, func(n wire.DERPNode) bool { return n.STUNPort != 0 })
}

// stunNextDue returns the earliest time stunRound will next have work to do
// (a pending probe timeout or the next STUN round when the home region has
// a STUN server), or (zero, false) when nothing is scheduled.
func (c *Conn) stunNextDue(s *sockets) (time.Time, bool) {
	st := &s.stun
	st.mu.Lock()
	defer st.mu.Unlock()
	var due time.Time
	var ok bool
	add := func(t time.Time) {
		if !ok || t.Before(due) {
			due, ok = t, true
		}
	}
	for _, p := range st.pending {
		add(p.sent.Add(stunTimeout))
	}
	if hasSTUN(*c.homeReg.Load()) {
		add(st.next)
	}
	return due, ok
}

// stunServers are the STUN addresses of the first relay of r that has a
// STUN port: its IPv4 and IPv6 addresses, or, with neither, its host
// name's (one per family; the lookup ends with ctx, at Close, or after
// stunTimeout). A failed lookup is logged when its error changes.
func (c *Conn) stunServers(ctx context.Context, r wire.DERPRegion) []netip.AddrPort {
	for _, n := range r.Nodes {
		if n.STUNPort == 0 {
			continue
		}
		ips := []netip.Addr{n.IPv4, n.IPv6}
		if !n.IPv4.IsValid() && !n.IPv6.IsValid() {
			ctx, cancel := context.WithTimeout(ctx, stunTimeout)
			lookup := lookupNetIP
			if c.opts.LookupNetIP != nil {
				lookup = c.opts.LookupNetIP
			}
			found, err := lookup(ctx, "ip", n.HostName)
			cancel()
			if err != nil {
				c.logChanged(&c.lookupFail, fmt.Errorf("STUN server %s: %w", n.HostName, err))
			} else {
				c.logRecovered(&c.lookupFail, "STUN server lookup")
			}
			ips = found
		}
		var out []netip.AddrPort
		var seen [2]bool
		for _, ip := range ips {
			ip = ip.Unmap()
			if ip.IsValid() && !seen[family(ip)] {
				seen[family(ip)] = true
				out = append(out, netip.AddrPortFrom(ip, n.STUNPort))
			}
		}
		return out
	}
	return nil
}

// handleSTUN takes b, from src on s, as a STUN answer if its TxID is an
// outstanding probe's and src is the server that probe went to; it
// reports false otherwise, so the datagram goes on through the demux. A
// new public address (usableEndpoint, loopback refused) is kept and
// signalled; an unusable one is taken as the answer but not kept.
func (c *Conn) handleSTUN(s *sockets, b []byte, src netip.AddrPort) bool {
	tx, mapped, err := stun.ParseResponse(b)
	if err != nil {
		return false
	}
	src = netaddr.UnmapAddrPort(src)
	st := &s.stun
	st.mu.Lock()
	p, ok := st.pending[tx]
	if !ok || p.server != src {
		st.mu.Unlock()
		return false
	}
	delete(st.pending, tx)
	st.n.Store(int32(len(st.pending)))
	st.silent[family(src.Addr())] = netip.AddrPort{} // it answers again
	st.next = p.sent.Add(backoff.Jitter(stunInterval, rand.Uint64()))
	mapped = netaddr.UnmapAddrPort(mapped)
	changed := c.conf.Load().usableEndpoint(mapped, false) && st.mapped[family(src.Addr())] != mapped
	if changed {
		st.mapped[family(src.Addr())] = mapped
	}
	st.mu.Unlock()
	if changed {
		c.maybeSignal(s)
	}
	return true
}

// mappedEndpoints are the public addresses STUN found for s, IPv4 first.
func (s *sockets) mappedEndpoints() []netip.AddrPort {
	s.stun.mu.Lock()
	defer s.stun.mu.Unlock()
	var out []netip.AddrPort
	for _, ap := range s.stun.mapped {
		if ap.IsValid() {
			out = append(out, ap)
		}
	}
	return out
}

// Changes implements core.EndpointSource: it receives when the local
// endpoints or the home region differ from those last signalled.
func (c *Conn) Changes() <-chan struct{} { return c.changes }

// maybeSignal signals Changes when s's endpoints or the home region
// differ from those last signalled, and then makes every path due for a
// ping (and a CallMeMaybe where it is not direct). It takes no Conn lock
// but sigMu.
func (c *Conn) maybeSignal(s *sockets) {
	eps, err := c.endpoints(s)
	if err != nil {
		c.logChanged(&c.sigEpFail, fmt.Errorf("local endpoints: %w", err))
		return
	}
	c.logRecovered(&c.sigEpFail, "local endpoints")
	home := c.homeReg.Load().ID
	c.sigMu.Lock()
	same := home == c.sigHome && slices.Equal(eps, c.sigEps)
	c.sigEps, c.sigHome = eps, home
	c.sigMu.Unlock()
	if !same {
		s.sel.Reprobe() // peers may only now reach us at the new endpoints
		s.wake()
		select {
		case c.changes <- struct{}{}:
		default:
		}
	}
}
