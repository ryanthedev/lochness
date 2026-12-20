package linkapi

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/backoff"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/httpx"
	"github.com/ryanthedev/lochness/internal/platform/noise"
	"github.com/ryanthedev/lochness/internal/server/core"
)

// Link relay forwarding (plan 7 Phase 4) rides its own link channel
// connection, one per link and direction, not the feed: the feed's
// dialer sends nothing after its request and its frames are JSON under
// 50-a-second buckets and a stall timer, where relayed packets are
// binary, may come thousands a second, and must not wait behind a
// 300 KB snapshot chunk. Each server dials its peer to send (RouteLinkRelay;
// the sending side is the dialer) and serves the peer's connection to
// receive. Both are attached to the relay (Options.Relay) under the link
// identity they were authorized for, so the relay closes them when that
// link goes (core.LinkRelay). The relay holds the queues, admission,
// budgets and counters; this file only carries frames.

// keepAliveAnswerGap: the responder answers at most one keepalive per
// gap (plan 7 Phase 4 review 1): an honest dialer sends one every
// core.LinkKeepAlive, and a peer packing thousands into one message
// would otherwise get as many answers, each its own seal and write.
const keepAliveAnswerGap = time.Second

// relayBufSize is the size of a relay connection's write and read
// buffers.
const relayBufSize = 64 << 10

// errRelayRefused: the responder closed the relay connection without a
// frame.
var errRelayRefused = errors.New("closed the relay connection before sending anything")

// serveRelay serves peer's relay connection on nc (its request read):
// the link peer holds for the request's incarnation (core.RelayGate),
// attached to the relay as a receiving connection, whose packet frames
// it hands to the relay and whose keepalives it answers (at most one per
// keepAliveAnswerGap), until the
// connection fails, stays silent IdleTimeout, or the relay ends it.
func (l *Link) serveRelay(ctx context.Context, conn net.Conn, nc *noise.Conn, peer keys.MachinePublic, remote string, req wire.Request) {
	rr, err := wire.ParseLinkBody[wire.LinkFeedRequest](req.Body)
	if err == nil && !rr.Speaks(wire.LinkRelayVersion) {
		err = fmt.Errorf("relay versions %v, this server speaks %d", rr.Versions, wire.LinkRelayVersion)
	}
	if err != nil {
		l.n.badRequest.Add(1)
		l.fault(&l.requestFails, "link from %s (%s): relay request: %v", remote, peer, err)
		return
	}
	link, err := l.core.RelayGate(ctx, peer, rr.Incarnation)
	if err != nil {
		l.n.relayRefused.Add(1)
		l.fault(&l.relayFails, "link from %s (%s): relay refused: %v", remote, peer, err)
		return
	}
	l.n.relayServed.Add(1)
	l.wakeRelay(peer)                                                           // it is up: this server's relay to it need not wait out its backoff
	deliver, detach := l.relay.AttachLinkIn(link.ID(), func() { conn.Close() }) // drop: closing is the point; the read below ends on it
	defer detach()
	defer context.AfterFunc(ctx, func() { conn.Close() })() // drop: as above
	br := bufio.NewReaderSize(nc, relayBufSize)
	buf := make([]byte, wire.MaxRelayFrame)
	ka, _ := wire.AppendLinkRelayFrame(nil, wire.LinkRelayFrame{KeepAlive: true}) // drop: a keepalive always encodes
	var next time.Time                                                            // the next keepalive answered comes at or after it
	for {
		err := conn.SetReadDeadline(time.Now().Add(l.idle))
		var f wire.LinkRelayFrame
		if err == nil {
			f, err = wire.ReadLinkRelayFrame(br, buf)
		}
		switch {
		case err == nil && f.KeepAlive:
			now := l.clock.Now()
			if now.Before(next) {
				break
			}
			next = now.Add(keepAliveAnswerGap)
			if err = conn.SetWriteDeadline(time.Now().Add(l.writeTime)); err == nil {
				_, err = nc.Write(ka)
			}
		case err == nil:
			err = deliver(core.RelayFrame{Src: f.Src, Dst: f.Dst, Payload: f.Payload})
		}
		if err != nil {
			if ctx.Err() == nil {
				l.fault(&l.relayFails, "link %s: relay from %s: %v", link.Name, remote, err)
			}
			return
		}
	}
}

// keepRelay keeps link lk's sending relay connection up until ctx is
// done, redialing with backoff: only a connection that stayed up
// healthyFeed, and that the peer did not end by sending what a
// receiving side never sends (a packet, or a frame that does not parse),
// resets it and the failure throttle. A sign that the peer is up
// (wakeRelay: an authorized feed or relay served to it, or its snapshot
// imported) cuts the wait short, but never to less than minRedial after
// the last dial began; a link confirmed on the peer after this side's
// dials were refused (closed without a frame) thus gets its relay with
// its feed, not at the next backoff step (up to maxRedial later). After
// a connection the peer ended so, as keep does after a feed the peer
// ended, its connections here wake nothing and a wake-up that came
// meanwhile is dropped: it cannot make this server redial it faster
// than the backoff.
func (l *Link) keepRelay(ctx context.Context, lk core.Link) {
	b := backoff.Backoff{Base: minRedial, Max: maxRedial}
	var fails lf.Failures
	wake, done := l.wakeup(l.relayWakes, lk.PeerKey)
	defer done()
	for {
		start := l.clock.Now()
		err := l.relayOnce(ctx, lk)
		if ctx.Err() != nil {
			return
		}
		peerEnded := errors.Is(err, wire.ErrMalformed) || errors.Is(err, wire.ErrTooLarge)
		if !peerEnded && l.clock.Now().Sub(start) >= healthyFeed {
			b.Reset()
			fails.Recover()
		}
		if n, log := fails.Fail(); log {
			l.logf("linkapi: link %s: relay: %v; redialing (failure %d)", lk.Name, err, n)
		}
		w := wake
		if peerEnded {
			w = nil
		}
		t := l.clock.NewTimer(b.Next())
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-w:
			t.Stop()
			if !l.sleep(ctx, minRedial-l.clock.Now().Sub(start)) {
				return
			}
		case <-t.C():
		}
		if peerEnded {
			select {
			case <-wake:
			default:
			}
		}
	}
}

// relayOnce dials lk's peer once, asks for its relay (RouteLinkRelay,
// with lk's incarnation) and attaches the connection to the relay as
// lk's sending connection: what the relay queues for lk is written in
// batches, a keepalive every core.LinkKeepAlive, and the peer's answers
// read (keepalives only) until the connection fails, the peer stays
// silent IdleTimeout, the relay ends it or ctx is done.
func (l *Link) relayOnce(ctx context.Context, lk core.Link) error {
	l.n.relayDials.Add(1)
	conn, br, finish, err := l.upgrade(ctx, lk)
	if err != nil {
		l.n.relayDialFailed.Add(1)
		return err
	}
	defer conn.Close()                                      // drop: the connection is over
	defer context.AfterFunc(ctx, func() { conn.Close() })() // drop: closing is the point
	nc, err := finish(context.Background(), httpx.BufferedConn{Conn: conn, R: br})
	if err != nil {
		l.n.relayDialFailed.Add(1)
		return fmt.Errorf("handshake with %s failed (is %s its server key?): %w", lk.URL, lk.PeerKey, err)
	}
	if err := conn.SetWriteDeadline(time.Now().Add(l.writeTime)); err != nil {
		return err
	}
	if err := wire.WriteLinkRequest(nc, wire.RouteLinkRelay, wire.LinkFeedRequest{Incarnation: lk.Incarnation, Versions: []int{wire.LinkRelayVersion}}); err != nil {
		return fmt.Errorf("sending the request: %w", err)
	}
	w := &relayWriter{conn: conn, bw: bufio.NewWriterSize(nc, relayBufSize), timeout: l.writeTime}
	detach := l.relay.AttachLinkOut(lk.ID(), w.write, func() { conn.Close() }) // drop: closing is the point
	defer detach()
	// Deferred after detach, so it runs first: detach waits for a write
	// in flight, which a peer that stopped reading would hold until the
	// write timeout; closed, it fails at once.
	defer conn.Close() // drop: as above
	stop := make(chan struct{})
	defer close(stop)
	go l.relayKeepAlives(w, stop)
	buf := make([]byte, wire.MaxRelayFrame)
	got := false
	for {
		if err := conn.SetReadDeadline(time.Now().Add(l.idle)); err != nil {
			return err
		}
		f, err := wire.ReadLinkRelayFrame(nc, buf)
		switch {
		case err != nil && !got && errors.Is(err, io.EOF):
			return fmt.Errorf("%s %w (does it link this server, with this incarnation?)", lk.URL, errRelayRefused)
		case err != nil:
			return fmt.Errorf("reading the relay: %w", err)
		case !f.KeepAlive:
			return fmt.Errorf("reading the relay: %w: a packet from the receiving side", wire.ErrMalformed)
		}
		got = true
	}
}

// relayKeepAlives writes a keepalive through w every core.LinkKeepAlive
// until stop is closed (a failed write closes the connection: the read
// loop ends on it).
func (l *Link) relayKeepAlives(w *relayWriter, stop <-chan struct{}) {
	t := l.clock.NewTimer(core.LinkKeepAlive)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C():
		}
		w.keepAlive()
		t.Reset(core.LinkKeepAlive)
	}
}

// relayWriter writes a sending relay connection: the relay's batches and
// keepalives, one at a time, each flushed within the write timeout. A
// failed write closes the connection.
type relayWriter struct {
	conn    net.Conn
	timeout time.Duration
	mu      sync.Mutex
	bw      *bufio.Writer
	buf     []byte
}

// write writes batch (core.LinkRelay's write): a frame that does not
// encode (a payload over wire.MaxRelayPayload, which DERP never
// carries) is skipped.
func (w *relayWriter) write(batch []core.RelayFrame) error {
	frames := make([]wire.LinkRelayFrame, 0, len(batch))
	for _, f := range batch {
		frames = append(frames, wire.LinkRelayFrame{Dst: f.Dst, Src: f.Src, Payload: f.Payload})
	}
	return w.send(frames)
}

func (w *relayWriter) keepAlive() {
	w.send([]wire.LinkRelayFrame{{KeepAlive: true}}) // drop: a failed write closed the connection, which ends the read loop
}

func (w *relayWriter) send(frames []wire.LinkRelayFrame) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	err := w.conn.SetWriteDeadline(time.Now().Add(w.timeout))
	for i := 0; err == nil && i < len(frames); i++ {
		var e error
		if w.buf, e = wire.AppendLinkRelayFrame(w.buf[:0], frames[i]); e == nil {
			_, err = w.bw.Write(w.buf)
		}
	}
	if err == nil {
		err = w.bw.Flush()
	}
	if err != nil {
		w.conn.Close() // drop: the write's failure is the error returned
	}
	return err
}
