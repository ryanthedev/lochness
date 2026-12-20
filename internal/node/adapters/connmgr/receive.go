package connmgr

import (
	"net"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"tailscale.com/disco"
	"tailscale.com/net/stun"

	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/batchconn"
)

// readRetryDelay spaces retries after a socket read error.
const readRetryDelay = 10 * time.Millisecond

// reader is one receive function's state, allocated at Open: message
// headers over wireguard-go's buffers and a one-entry source cache. It
// reads whichever socket of its family s holds now.
type reader struct {
	c    *Conn
	s    *sockets
	fam  int
	msgs []batchconn.Msg

	lastTab *table
	lastSrc netip.AddrPort
	lastHit *source
}

func newReader(c *Conn, s *sockets, fam int) *reader {
	return &reader{c: c, s: s, fam: fam, msgs: make([]batchconn.Msg, c.opts.BatchSize)}
}

// receive is a conn.ReceiveFunc. It returns net.ErrClosed only once its
// Open was closed: wireguard-go stops a reader for good on other errors,
// so they are counted and retried. A read that fails because Rebind
// replaced the socket goes on with the new one at once, and while its
// family has no socket (between Rebind's close and listen, or after a
// failed listen) it waits for the next Rebind or Close. A dropped
// datagram has size 0.
func (r *reader) receive(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	msgs := r.msgs[:len(bufs)]
	for i := range msgs {
		msgs[i].Buf = bufs[i]
	}
	for {
		swapped := r.s.swapped.Load() // before the socket: a Rebind after this closes it
		u := r.s.udp[r.fam].Load()
		if u == nil {
			if r.s.closed.Load() {
				return 0, net.ErrClosed
			}
			select {
			case <-*swapped:
			case <-r.s.done:
			}
			continue
		}
		n, err := u.bc.ReadBatch(msgs)
		if err == nil {
			r.demux(msgs[:n], sizes, eps)
			return n, nil
		}
		if r.s.closed.Load() {
			return 0, net.ErrClosed
		}
		if r.s.udp[r.fam].Load() != u {
			continue // replaced by Rebind: not a read error
		}
		if k, log := r.c.readErrors.Fail(); log { // cumulative: no Recover on the receive path
			r.c.opts.Logf("connmgr: UDP read error %d on %s port %d (retrying): %v", k, networks[r.fam], u.bc.LocalAddr().Port(), err)
		}
		time.Sleep(readRetryDelay)
	}
}

// demux sorts each datagram into one of three stages, in order: a STUN
// answer to an outstanding probe (only checked while one is
// outstanding), a disco message (handled inline, never delivered), or
// WireGuard. A STUN-looking datagram that is no such answer falls
// through. At the WireGuard stage it keeps the messages from addresses a
// peer accepts and sets their endpoints; a packet from a source
// attributed to a peer without a disco key confirms that peer's direct
// path (a disco peer's path is trusted only through pongs, and its
// received packets do not mark it active: see noteActive), and a copy
// of a handshake message lately delivered for that peer is dropped. A
// WireGuard datagram allocates nothing.
func (r *reader) demux(msgs []batchconn.Msg, sizes []int, eps []conn.Endpoint) {
	tab := r.c.tab.Load()
	var now int64
	for i := range msgs {
		m := &msgs[i]
		b := m.Buf[:m.N]
		sizes[i], eps[i] = 0, nil
		if r.s.stun.n.Load() > 0 && stun.Is(b) && r.c.handleSTUN(r.s, b, m.Addr) {
			continue
		}
		if disco.LooksLikeDiscoWrapper(b) {
			r.c.handleDisco(r.s, b, m.Addr, nil)
			tab = r.c.tab.Load() // it may have admitted a source
			continue
		}
		if !isWireGuard(b) {
			r.c.malformed.Add(1)
			continue
		}
		src := r.lookup(tab, m.Addr)
		switch {
		case src == nil:
			r.c.nonCandidate.Add(1)
			continue
		case src.peer == nil:
			if src.shared {
				r.c.ambiguous.Add(1)
			}
		default:
			if b[0] != device.MessageTransportType && src.peer.dupHandshake(b) {
				r.c.duplicates.Add(1)
				continue
			}
			if src.stock {
				if now == 0 {
					now = nanotime()
				}
				src.peer.confirm(src, now)
			}
		}
		sizes[i], eps[i] = m.N, src.ep
	}
}

// lookup maps a source to its entry (nil: no peer claims it), through
// the one-entry cache.
func (r *reader) lookup(tab *table, src netip.AddrPort) *source {
	if tab != r.lastTab || src != r.lastSrc {
		r.lastTab, r.lastSrc, r.lastHit = tab, src, tab.bySrc[src]
	}
	return r.lastHit
}

// isWireGuard reports whether b has the type, reserved bytes and size of
// a WireGuard message.
func isWireGuard(b []byte) bool {
	if len(b) < 4 || b[1]|b[2]|b[3] != 0 {
		return false
	}
	switch b[0] {
	case device.MessageInitiationType:
		return len(b) == device.MessageInitiationSize
	case device.MessageResponseType:
		return len(b) == device.MessageResponseSize
	case device.MessageCookieReplyType:
		return len(b) == device.MessageCookieReplySize
	case device.MessageTransportType:
		return len(b) >= device.MessageTransportSize
	}
	return false
}
