package derpclient

import (
	"bufio"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/derp"
	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/backoff"
	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/httpx"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
)

// Defaults for the zero Options fields.
const (
	DefaultConnectTimeout = 10 * time.Second
	DefaultWriteTimeout   = 5 * time.Second
	DefaultQueueLen       = 128
	DefaultSlotSize       = 2048
)

// Reconnect backoff: 1 s, doubling to 30 s, plus up to a quarter of
// jitter, and at least a refusal's Retry-After up to 30 s (retryWait). It
// resets once a connection was admitted (ServerInfo).
const retryBase, retryMax = time.Second, 30 * time.Second

// readBufSize is the bufio.Reader size: frames up to it are read in
// place; derp.Client allocates for larger ones.
const readBufSize = 4 << 10

// upgradeLimit bounds the bytes read before the relay's 101 is parsed:
// http.ReadResponse sets no limit of its own, and the relay is not yet
// authenticated then.
const upgradeLimit = 16 << 10

var errUpgradeTooLong = errors.New("upgrade response longer than 16 KiB")

// tlsConfig is the TLS config for an https relay. It is a test-only hook
// (tests add their root): production code never assigns it, since one
// process may hold Clients of nodes that trust different CAs (e2e);
// Options.RootCAs, when set, replaces its roots.
var tlsConfig = func(serverName string) *tls.Config { return &tls.Config{ServerName: serverName} }

// Options configure New.
type Options struct {
	Key    key.NodePrivate // the node's key; its public half is its DERP address
	Region wire.DERPRegion // relays tried in order, one per attempt
	// Dial opens TCP connections (nil = a net.Dialer).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// RootCAs are the CAs an https relay must chain to; nil = the system
	// roots.
	RootCAs *x509.CertPool
	// ConnectTimeout bounds a whole connect attempt: dial, TLS, upgrade,
	// the DERP handshake and the first ServerInfo (0 = 10 s).
	ConnectTimeout time.Duration
	// WriteTimeout bounds every write to the connection (0 = 5 s); a
	// write that takes longer closes it.
	WriteTimeout time.Duration
	// QueueLen packets wait to be sent (0 = 128); SlotSize is each slot's
	// initial capacity (0 = 2048).
	QueueLen, SlotSize int
	// Deliver is given every relayed packet, on the reader goroutine; pkt
	// is valid only during the call.
	Deliver func(src key.NodePublic, pkt []byte)
	// PeerGone hears that the relay no longer has a peer we sent to.
	PeerGone func(peer key.NodePublic)
	// Connected hears every connect (true, once admitted) and disconnect.
	Connected func(up bool)
	Logf      func(format string, args ...any)
}

// Stats are a Client's counters.
type Stats struct {
	Connects, ConnectFailures, Disconnects uint64
	SendDrops                              uint64 // queued packets dropped to make room
	WriteErrors                            uint64
	TooLong                                uint64 // packets larger than derp.MaxPacketSize, not sent
	Redials                                uint64 // connections dropped by Redial (or an unanswered CheckAlive)
}

// Client keeps one connection to a DERP region, reconnecting with
// backoff, and relays packets both ways. Send never blocks.
type Client struct {
	o      Options
	q      *Queue
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	up     atomic.Bool
	pings  chan [8]byte   // CheckAlive's pings for the writer
	kick   chan struct{}  // Redial: cut a backoff wait short
	checks sync.WaitGroup // CheckAlive timers

	mu     sync.Mutex
	dc     *derp.Client       // the admitted connection; nil while none
	nc     net.Conn           // its conn
	gen    uint64             // counts admitted connections
	abort  context.CancelFunc // ends the connect attempt in progress (nil: none)
	redial bool               // Redial was called: the next attempt comes at once
	check  *aliveCheck        // the CheckAlive in progress
	logf   lf.Func            // the admitted connection's relay-prefixed Logf

	connects, failures, disconnects, writeErrs, tooLong, redials atomic.Uint64
}

// aliveCheck is one CheckAlive: the ping payload, closed when its pong
// came, on connection gen.
type aliveCheck struct {
	data     [8]byte
	answered chan struct{}
	gen      uint64
}

// New starts a client; it connects in the background until Close.
func New(o Options) (*Client, error) {
	switch {
	case o.Key.IsZero():
		return nil, errors.New("derpclient: no node key")
	case len(o.Region.Nodes) == 0:
		return nil, fmt.Errorf("derpclient: region %d has no relays", o.Region.ID)
	}
	o.ConnectTimeout = cmp.Or(o.ConnectTimeout, DefaultConnectTimeout)
	o.WriteTimeout = cmp.Or(o.WriteTimeout, DefaultWriteTimeout)
	o.QueueLen = cmp.Or(o.QueueLen, DefaultQueueLen)
	o.SlotSize = cmp.Or(o.SlotSize, DefaultSlotSize)
	if o.Dial == nil {
		o.Dial = (&net.Dialer{}).DialContext
	}
	o.Logf = lf.Or(o.Logf)
	if o.PeerGone == nil {
		o.PeerGone = func(key.NodePublic) {}
	}
	if o.Deliver == nil {
		o.Deliver = func(key.NodePublic, []byte) {}
	}
	if o.Connected == nil {
		o.Connected = func(bool) {}
	}
	c := &Client{o: o, q: NewQueue(o.QueueLen, o.SlotSize), done: make(chan struct{}), pings: make(chan [8]byte, 1), kick: make(chan struct{}, 1)}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	go c.run()
	return c, nil
}

// Send queues pkt for dst; when the queue is full its oldest packet is
// dropped. It never blocks.
func (c *Client) Send(dst key.NodePublic, pkt []byte) { c.q.Push(dst, pkt) }

// SendIfRoom queues pkt for dst only when the queue has a free slot, so
// it never displaces a packet Send queued; it reports whether it did.
func (c *Client) SendIfRoom(dst key.NodePublic, pkt []byte) bool { return c.q.PushIfRoom(dst, pkt) }

// Connected reports whether a connection is up and admitted.
func (c *Client) Connected() bool { return c.up.Load() }

// QueueLen is the number of packets waiting to be sent.
func (c *Client) QueueLen() int { return c.q.Len() }

// Stats returns the counters.
func (c *Client) Stats() Stats {
	return Stats{Connects: c.connects.Load(), ConnectFailures: c.failures.Load(), Disconnects: c.disconnects.Load(),
		SendDrops: c.q.Drops(), WriteErrors: c.writeErrs.Load(), TooLong: c.tooLong.Load(), Redials: c.redials.Load()}
}

// Close disconnects and waits for the client's goroutines. Closing twice
// does nothing.
func (c *Client) Close() {
	c.cancel()
	<-c.done
	c.checks.Wait()
}

// LocalAddr is the local address of the admitted connection; it fails
// while there is none or when the conn's address is no ip:port.
func (c *Client) LocalAddr() (netip.AddrPort, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dc == nil {
		return netip.AddrPort{}, errors.New("derpclient: not connected")
	}
	return c.dc.LocalAddr()
}

// Redial drops the connection and connects again at once, without
// backoff, whatever the client is doing: an admitted connection is
// closed, a connect attempt in progress is abandoned, a backoff wait (one
// raised to a Retry-After too) is cut short. Send's queue is kept (a
// packet the writer had already taken off it when the connection closed
// is lost, like any write that fails); Deliver and the DERP receive side
// never notice but for the gap.
func (c *Client) Redial() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.redialLocked()
}

func (c *Client) redialLocked() {
	c.redial = true
	c.redials.Add(1)
	switch {
	case c.nc != nil:
		c.nc.Close()
	case c.abort != nil:
		c.abort()
	default:
		select {
		case c.kick <- struct{}{}:
		default:
		}
	}
}

// CheckAlive pings the relay over the admitted connection (through the
// writer, so the reader stays Recv's only caller) and redials when no
// pong comes within timeout. It returns at once; a check already in
// progress, or no connection, makes it do nothing. Close cancels it, and
// it never acts on a later connection.
func (c *Client) CheckAlive(timeout time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dc == nil || c.check != nil {
		return
	}
	ck := &aliveCheck{answered: make(chan struct{}), gen: c.gen}
	rand.Read(ck.data[:]) // never fails (crypto/rand)
	select {
	case <-c.pings: // a ping of an earlier connection's check, never sent
	default:
	}
	c.pings <- ck.data // room: drained above, and only CheckAlive sends, under c.mu
	c.check = ck
	c.checks.Add(1)
	go func() {
		defer c.checks.Done()
		t := time.NewTimer(timeout)
		defer t.Stop()
		select {
		case <-ck.answered:
		case <-c.ctx.Done():
		case <-t.C:
			c.mu.Lock()
			if c.gen == ck.gen && c.dc != nil {
				c.logf("no pong to a ping within %v; reconnecting", timeout)
				c.redialLocked()
			}
			c.mu.Unlock()
		}
		c.mu.Lock()
		if c.check == ck {
			c.check = nil
		}
		c.mu.Unlock()
	}()
}

// pong closes the pending check's channel when m answers it.
func (c *Client) pong(m derp.PongMessage) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ck := c.check; ck != nil && ck.data == m {
		select {
		case <-ck.answered:
		default:
			close(ck.answered)
		}
	}
}

// run connects, serves the connection until it breaks, and reconnects
// after a jittered backoff, until Close.
func (c *Client) run() {
	defer close(c.done)
	bo := backoff.Backoff{Base: retryBase, Max: retryMax}
	for attempt := 0; ; attempt++ {
		node := c.o.Region.Nodes[attempt%len(c.o.Region.Nodes)]
		logf := c.relayLogf(node)
		admitted, err := c.serve(node, logf)
		if c.ctx.Err() != nil {
			return
		}
		if admitted {
			bo.Reset()
		}
		c.mu.Lock()
		now := c.redial
		c.redial = false
		c.mu.Unlock()
		if now {
			select {
			case <-c.kick: // a Redial between attempts: this one is it
			default:
			}
			logf("%v; redialing", err)
			attempt-- // the same relay again
			continue
		}
		d := retryWait(backoff.Jitter(bo.Next(), mrand.Uint64()), err)
		logf("%v; reconnecting in %v (attempt %d)", err, d.Round(time.Millisecond), bo.Attempts())
		t := time.NewTimer(d)
		select {
		case <-t.C:
		case <-c.kick:
			t.Stop()
			c.mu.Lock()
			c.redial = false
			c.mu.Unlock()
		case <-c.ctx.Done():
			t.Stop()
			return
		}
	}
}

// retryWait is the jittered backoff d, raised to a refusal's Retry-After
// (capped at retryMax) when the relay sent one: a Retry-After of 0, or
// none, leaves d as it is.
func retryWait(d time.Duration, err error) time.Duration {
	var se *httpx.StatusError
	if errors.As(err, &se) && se.HasRetryAfter {
		return max(d, min(se.RetryAfter, retryMax))
	}
	return d
}

// relayLogf is Logf with node's region and name before every line.
func (c *Client) relayLogf(node wire.DERPNode) lf.Func {
	return lf.With(c.o.Logf, fmt.Sprintf("derp region %d (%s): ", c.o.Region.ID, node.Name))
}

// serve makes one connection to node and relays until it breaks; admitted
// reports whether the relay let the client in. logf is relayLogf(node).
func (c *Client) serve(node wire.DERPNode, logf lf.Func) (admitted bool, err error) {
	nc, dc, err := c.connect(node, logf)
	if err != nil {
		c.failures.Add(1)
		return false, fmt.Errorf("connect: %w", err)
	}
	c.connects.Add(1)
	if stale := c.q.DropOlderThan(15 * time.Second); stale > 0 {
		logf("connected (dropped %d stale queued packets)", stale)
	} else {
		logf("connected")
	}
	stop := context.AfterFunc(c.ctx, func() { nc.Close() })
	defer stop()
	c.up.Store(true)
	c.o.Connected(true)
	wctx, wcancel := context.WithCancel(c.ctx)
	wdone := make(chan struct{})
	go func() {
		defer close(wdone)
		c.write(wctx, nc, dc, logf)
	}()
	err = c.read(dc)
	nc.Close()
	wcancel()
	<-wdone
	c.mu.Lock()
	c.dc, c.nc = nil, nil
	c.mu.Unlock()
	c.up.Store(false)
	c.disconnects.Add(1)
	c.o.Connected(false)
	return true, err
}

// read handles frames until the connection fails: packets go to Deliver,
// pings are answered, peer-gone notices go to PeerGone. Liveness is
// derp.Client.Recv's own 120 s read deadline.
func (c *Client) read(dc *derp.Client) error {
	for {
		m, err := dc.Recv()
		if err != nil {
			return err
		}
		switch m := m.(type) {
		case derp.ReceivedPacket:
			c.o.Deliver(m.Source, m.Data)
		case derp.PingMessage:
			if err := dc.SendPong(m); err != nil {
				c.writeErrs.Add(1)
				return fmt.Errorf("pong: %w", err)
			}
		case derp.PeerGoneMessage:
			c.o.PeerGone(m.Peer)
		case derp.PongMessage:
			c.pong(m)
		}
	}
}

// write sends queued packets, and CheckAlive's pings ahead of them,
// until ctx ends or a write fails, which closes nc (and so ends read).
func (c *Client) write(ctx context.Context, nc net.Conn, dc *derp.Client, logf lf.Func) {
	buf := make([]byte, derp.MaxPacketSize)
	for {
		done, err := c.writeNext(ctx, dc, buf)
		if done {
			return
		}
		if err != nil {
			c.writeErrs.Add(1)
			logf("write failed: %v; closing the connection", err)
			nc.Close()
			return
		}
	}
}

// writeNext writes the next frame: a pending CheckAlive ping, else the
// next queued packet; with neither it waits for one (a queued packet is
// then written on the next call). done reports that ctx ended.
func (c *Client) writeNext(ctx context.Context, dc *derp.Client, buf []byte) (done bool, err error) {
	select {
	case data := <-c.pings:
		return false, dc.SendPing(data)
	default:
	}
	k, n, ok := c.q.Pop(buf)
	switch {
	case !ok:
		select {
		case <-c.q.Ready():
			return false, nil
		case data := <-c.pings:
			return false, dc.SendPing(data)
		case <-ctx.Done():
			return true, nil
		}
	case n < 0: // larger than DERP carries: derp.Client.Send would fail and drop the conn
		c.tooLong.Add(1)
		return false, nil
	}
	return false, dc.Send(k, buf[:n])
}

// connect makes one connect attempt within ConnectTimeout and returns the
// connection once the relay admitted the client: its first frame is a
// ServerInfo, which opens only with the pinned key when there is one.
// The attempt's context is passed to Dial and the TLS handshake, a conn
// deadline at the same instant bounds the upgrade and derp.NewClient, and
// the conn is closed when the context ends before the first frame
// (Recv resets the read deadline to 120 s on every call).
// logf is kept with the admitted connection, for CheckAlive's line.
func (c *Client) connect(node wire.DERPNode, logf lf.Func) (net.Conn, *derp.Client, error) {
	ctx, cancel := context.WithTimeout(c.ctx, c.o.ConnectTimeout)
	defer cancel()
	c.mu.Lock()
	c.abort = cancel
	c.mu.Unlock()
	nc, err := c.o.Dial(ctx, "tcp", dialAddr(node))
	if err != nil {
		c.mu.Lock()
		c.abort = nil
		c.mu.Unlock()
		return nil, nil, err
	}
	stop := context.AfterFunc(ctx, func() { nc.Close() })
	conn, dc, err := c.handshake(ctx, nc, node)
	// Under c.mu a Redial finds either this attempt (abort) or its
	// admitted connection (dc), never neither.
	c.mu.Lock()
	defer c.mu.Unlock()
	c.abort = nil
	if !stop() {
		nc.Close()
		if err == nil { // the first frame came just as the time ran out
			return nil, nil, fmt.Errorf("not admitted within %v: %w", c.o.ConnectTimeout, context.Cause(ctx))
		}
		return nil, nil, fmt.Errorf("not admitted within %v: %w (%w)", c.o.ConnectTimeout, context.Cause(ctx), err)
	}
	if err != nil {
		nc.Close()
		return nil, nil, err
	}
	c.dc, c.nc, c.logf = dc, conn, logf
	c.gen++
	return conn, dc, nil
}

// handshake runs TLS (https), the HTTP upgrade and the DERP handshake on
// nc and reads the first frame; conn is nc or its TLS conn.
func (c *Client) handshake(ctx context.Context, nc net.Conn, node wire.DERPNode) (conn net.Conn, dc *derp.Client, err error) {
	conn = nc
	if node.Scheme == "https" {
		cfg := tlsConfig(cmp.Or(node.HostName, dialHost(node))) // an address-only relay is verified by IP
		if c.o.RootCAs != nil {
			cfg.RootCAs = c.o.RootCAs
		}
		tc := tls.Client(nc, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			return nil, nil, fmt.Errorf("TLS: %w", err)
		}
		conn = tc
	}
	// Deadline errors are not checked: they mean the conn is closed, and
	// the next read or write reports that.
	dl, _ := ctx.Deadline()
	conn.SetDeadline(dl)
	wc := &writeTimeoutConn{Conn: conn}
	cr := &cappedReader{r: conn, left: upgradeLimit, capped: true}
	brw := bufio.NewReadWriter(bufio.NewReaderSize(cr, readBufSize), bufio.NewWriter(wc))
	u := &url.URL{Scheme: node.Scheme, Host: hostPort(cmp.Or(node.HostName, dialHost(node)), node.Port), Path: "/derp"}
	req := &http.Request{Method: http.MethodGet, URL: u, Host: u.Host, Header: http.Header{"Upgrade": {"DERP"}, "Connection": {"Upgrade"}}}
	if err := req.Write(brw); err != nil {
		return nil, nil, fmt.Errorf("upgrade request: %w", err)
	}
	if err := brw.Flush(); err != nil {
		return nil, nil, fmt.Errorf("upgrade request: %w", err)
	}
	resp, err := http.ReadResponse(brw.Reader, req)
	if err != nil {
		return nil, nil, fmt.Errorf("upgrade response: %w", err)
	}
	r := *resp
	if r.ContentLength < 0 {
		// A body of unknown length (close-delimited or chunked) can be held
		// open, so it is not read and the refusal fails at once, as before.
		r.Body = nil // CheckStatus reads no body when Body is nil
	}
	if r.StatusCode != http.StatusSwitchingProtocols {
		// A refusal fails promptly even when the relay sends fewer body
		// bytes than its Content-Length and holds the connection: the body
		// read stops at this deadline, keeping what came. The connect
		// context's end still closes the conn, should it come first.
		conn.SetReadDeadline(time.Now().Add(httpx.ErrorBodyWait))
	}
	if err := httpx.CheckStatus(&r, http.StatusSwitchingProtocols); err != nil {
		return nil, nil, fmt.Errorf("upgrade refused: %w", err) // run waits at least its Retry-After
	}
	cr.capped = false // DERP frames are bounded by derp.Client (1 MiB)
	dc, err = derp.NewClient(c.o.Key, conn, brw, c.relayLogf(node), derp.ServerPublicKey(tskey.ToNode(node.PublicKey)))
	if err != nil {
		return nil, nil, fmt.Errorf("DERP handshake: %w", err)
	}
	conn.SetDeadline(time.Time{})
	wc.timeout = c.o.WriteTimeout // armed before any other goroutine writes
	m, err := dc.Recv()
	if err != nil {
		return nil, nil, fmt.Errorf("first frame: %w", err)
	}
	if _, ok := m.(derp.ServerInfoMessage); !ok {
		return nil, nil, fmt.Errorf("first frame is %T, not ServerInfo", m)
	}
	return conn, dc, nil
}

// cappedReader fails a read past left bytes while capped.
type cappedReader struct {
	r      io.Reader
	left   int
	capped bool
}

func (c *cappedReader) Read(p []byte) (int, error) {
	if !c.capped {
		return c.r.Read(p)
	}
	if c.left <= 0 {
		return 0, errUpgradeTooLong
	}
	n, err := c.r.Read(p[:min(len(p), c.left)])
	c.left -= n
	return n, err
}

// writeTimeoutConn sets a write deadline before every Write once timeout
// is set.
type writeTimeoutConn struct {
	net.Conn
	timeout time.Duration
}

func (w *writeTimeoutConn) Write(p []byte) (int, error) {
	if w.timeout > 0 {
		w.Conn.SetWriteDeadline(time.Now().Add(w.timeout)) // fails only on a closed conn, as Write then does
	}
	return w.Conn.Write(p)
}

// dialAddr is the TCP address of node: its IPv4, else its IPv6, else its
// host name, skipping DNS when an address is given.
func dialAddr(node wire.DERPNode) string { return hostPort(dialHost(node), node.Port) }

func dialHost(node wire.DERPNode) string {
	for _, a := range []netip.Addr{node.IPv4, node.IPv6} {
		if a.IsValid() {
			return a.String()
		}
	}
	return node.HostName
}

func hostPort(host string, port uint16) string {
	return net.JoinHostPort(host, strconv.Itoa(int(port)))
}
