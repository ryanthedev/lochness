package connmgr

import (
	"maps"
	"net"
	"net/netip"
	"slices"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"tailscale.com/derp"
	"tailscale.com/disco"
	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/derpclient"
)

// derpLink is the home region's DERP client while the Bind is open.
type derpLink struct {
	region int
	cl     *derpclient.Client
}

// regionFor is the region peer e is reachable through for Status and the
// path log: l's region while l (nil: no relay) is connected and the relay
// has not reported e gone, else 0. Send and sendDisco do not use it: they
// queue for the relay whenever there is a client, connected or not and gone
// or not, because the client delivers its queue once it reconnects, a gone
// notice ends at the peer's next packet, and dropping instead would lose
// the only path a peer without a direct one has.
func (l *derpLink) regionFor(e *peerEndpoint) int {
	if l == nil || !l.cl.Connected() || e.gone.Load() {
		return 0
	}
	return l.region
}

// SetDERPMap implements core.Paths. It picks the home region: the current one while the map still has it, else the lowest
// region ID (v1 has one region; latency-based choice comes later). While
// the Bind is open a change of the home region, or of its relays,
// reconnects.
func (c *Conn) SetDERPMap(m wire.DERPMap) {
	c.mu.Lock()
	defer c.mu.Unlock()
	home, ok := m.Regions[c.home.ID]
	if !ok && len(m.Regions) > 0 {
		home = m.Regions[slices.Min(slices.Collect(maps.Keys(m.Regions)))]
	}
	home.Nodes = slices.Clone(home.Nodes)
	if home.ID == c.home.ID && home.Code == c.home.Code && slices.Equal(home.Nodes, c.home.Nodes) {
		return
	}
	c.home = home
	c.homeReg.Store(&home)
	if s := c.cur.Load(); s != nil {
		c.stopDERP()
		c.startDERP()
		s.restun() // the STUN server comes with the relay; the round signals a home change
	}
}

// HomeDERP implements core.Paths: the home region's ID, 0 before a DERP
// map named one.
func (c *Conn) HomeDERP() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.home.ID
}

// startDERP starts the home region's client. c.mu must be held and the
// Bind open.
func (c *Conn) startDERP() {
	if c.home.ID == 0 {
		return
	}
	cl, err := derpclient.New(derpclient.Options{
		Key:            c.opts.NodeKey.NodePrivate(),
		Region:         c.home,
		Dial:           c.opts.Dial,
		RootCAs:        c.roots,
		ConnectTimeout: c.opts.DERPConnectTimeout,
		WriteTimeout:   c.opts.DERPWriteTimeout,
		QueueLen:       c.opts.DERPQueueLen,
		SlotSize:       c.opts.DERPSlotSize,
		Deliver:        c.deliverDERP,
		PeerGone:       c.peerGone,
		Connected:      c.derpConnected,
		Logf:           c.opts.Logf,
	})
	if err != nil { // a region without relays (a netmap's map is validated, so not from the core)
		c.opts.Logf("connmgr: starting the DERP client: %v", err) // err names the region
		return
	}
	c.derp.Store(&derpLink{region: c.home.ID, cl: cl})
}

// stopDERP closes the home region's client, if any, and keeps its
// counters for Stats. c.mu must be held.
func (c *Conn) stopDERP() {
	c.statsMu.Lock()
	defer c.statsMu.Unlock()
	if l := c.derp.Swap(nil); l != nil {
		l.cl.Close()
		c.derpDone = addDERPStats(c.derpDone, l.cl.Stats()) // after Close: its goroutines are done counting
	}
}

// deliverDERP handles a relayed disco message at once and queues any
// other relayed packet for the DERP receive function, dropping it at once when it is from no peer or longer than DERP
// carries: derp.Client.Recv takes frames up to 1 MiB, and a queue slot
// keeps the size of the largest packet it held, so this bounds each slot
// at derp.MaxPacketSize. It runs on the DERP reader goroutine and takes
// no lock.
func (c *Conn) deliverDERP(src key.NodePublic, pkt []byte) {
	t := c.tab.Load()
	e := t.byKey[src]
	switch {
	case e == nil:
		c.derpUnknown.Add(1)
		return
	case len(pkt) > derp.MaxPacketSize:
		c.derpTooLong.Add(1)
		return
	}
	e.gone.Store(false)
	if disco.LooksLikeDiscoWrapper(pkt) {
		if s := c.cur.Load(); s != nil {
			c.handleDisco(s, pkt, netip.AddrPort{}, e)
		}
		return
	}
	if t.disco[e.key] != nil && isWireGuard(pkt) {
		if s := c.cur.Load(); s != nil {
			if e.noteDERPActive(nanotime()) || (c.idleSleepAfter > 0 && c.idleSleepAfter < activeSpacing) {
				if s.sel.NoteActivity(e.key) {
					s.wake()
				}
			}
		}
	}
	c.derpRecv.Push(src, pkt)
}

// peerGone marks a peer's DERP path down (Status) until the next packet
// from it, a SetPeers or a reconnect.
func (c *Conn) peerGone(k key.NodePublic) {
	if e := c.tab.Load().byKey[k]; e != nil {
		e.gone.Store(true)
		if s := c.cur.Load(); s != nil {
			s.wake()
		}
	}
}

// derpConnected forgets peer-gone notices of an earlier connection.
func (c *Conn) derpConnected(up bool) {
	if up {
		for _, e := range c.tab.Load().byKey {
			e.gone.Store(false)
		}
	}
}

// derpReceive is the receive function for relayed packets of the Open
// that made s: it hands queued packets to wireguard-go with their
// peers' endpoints, and returns net.ErrClosed once s is closed.
func (c *Conn) derpReceive(s *sockets) conn.ReceiveFunc {
	return func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for {
			if s.closed.Load() {
				return 0, net.ErrClosed
			}
			if n := c.popDERP(bufs, sizes, eps); n > 0 {
				return n, nil
			}
			select {
			case <-c.derpRecv.Ready():
			case <-s.done:
			}
		}
	}
}

// popDERP fills bufs from the receive queue, skipping (and counting)
// packets from keys that are no peer, packets too long for their buffer,
// packets that are not WireGuard messages and copies of a handshake
// message already delivered over UDP.
func (c *Conn) popDERP(bufs [][]byte, sizes []int, eps []conn.Endpoint) int {
	t := c.tab.Load()
	n := 0
	for n < len(bufs) {
		k, size, ok := c.derpRecv.Pop(bufs[n])
		if !ok {
			break
		}
		e := t.byKey[k]
		switch {
		case size < 0:
			c.derpTooLong.Add(1)
		case e == nil:
			c.derpUnknown.Add(1)
		case !isWireGuard(bufs[n][:size]):
			c.malformed.Add(1)
		case bufs[n][0] != device.MessageTransportType && e.dupHandshake(bufs[n][:size]):
			c.duplicates.Add(1)
		default:
			sizes[n], eps[n] = size, e
			n++
		}
	}
	return n
}
