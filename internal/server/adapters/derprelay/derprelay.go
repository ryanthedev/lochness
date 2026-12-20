package derprelay

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go4.org/mem"
	"tailscale.com/derp"
	"tailscale.com/derp/derpserver"
	"tailscale.com/types/key"

	kclock "github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/platform/clock"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
)

// Options configure New.
type Options struct {
	// Key is the relay's DERP key. Its public half is the relay's identity
	// in the DERP map, and it must be unique among the relays of the
	// process (it names the relay in the admission dispatch table).
	Key key.NodePrivate
	// Admit decides whether a client's node key may use the relay. It is
	// asked during the DERP handshake and asked again once the connection
	// is registered (a refusal then closes it), so a node deleted while
	// its handshake was in flight cannot keep a connection. Required.
	Admit func(ctx context.Context, k keys.NodePublic) bool
	// MaxConns caps concurrent client connections, from the upgrade until
	// they close; beyond it /derp answers 503. 0 = no cap.
	MaxConns int
	Logf     func(format string, args ...any) // nil discards
	// LinkPackets and LinkBytes are each link's inbound relay budget:
	// frames and payload bytes per second its peer may have injected,
	// with a burst of two seconds' worth (0 = DefaultLinkPackets and
	// DefaultLinkBytes; link.go).
	LinkPackets, LinkBytes float64
}

// Stats are the relay's refusal counters since New. Full and Closed count
// both Handler's 503s and the refusals of trackingWriter.Hijack, which
// catches upgrades that passed Handler's checks together; only Hijack's
// are logged (a cumulative logf.Failures, with the remote address).
type Stats struct {
	Full       uint64 // 503: Options.MaxConns connections open
	Closed     uint64 // 503: the relay is closed
	BadUpgrade uint64 // 426: no "Upgrade: DERP" header
}

// Relay is an embedded DERP relay: a derpserver.Server whose admission is
// asked of Options.Admit through an in-process URL (it fails closed), and
// whose clients can be evicted by node key through an in-process mesh
// client. The mesh client also watches registrations and has every
// registered key admitted again, which closes the gap between a
// handshake's admission and its registration. Safe for concurrent use.
type Relay struct {
	srv      *derpserver.Server
	host     string // admission dispatch-table host: hex of the public key
	admit    func(context.Context, keys.NodePublic) bool
	logf     func(format string, args ...any)
	meshKey  key.DERPMesh
	meshPriv key.NodePrivate
	maxConns int
	ctx      context.Context // canceled by Close
	cancel   context.CancelFunc
	// recheckTimeout bounds one post-registration admission (copied from
	// the package seam at New, so a test may shorten it).
	recheckTimeout time.Duration
	clock          kclock.Clock // mesh retry and stability timers (copied from meshClock at New)

	// Link forwarding (link.go): its state, counters, the injector's
	// queue, key, and exit (closed when runInjector returns), and each
	// link's inbound budget.
	link                   linkState
	ln                     linkCounters
	inj                    injector
	injPriv                key.NodePrivate
	injDone                chan struct{}
	linkPackets, linkBytes float64

	nFull, nClosed, nBadUpgrade atomic.Uint64
	fullFails, closedFails      lf.Failures // refused hijacks, per reason: cumulative, never Recovered (clients drive them)
	meshFails                   lf.Failures // mesh link failures: Recovered once a connection stays up meshStable

	mu          sync.Mutex
	closed      bool
	pending     map[key.NodePublic]struct{} // keys to evict, sent by the mesh manager
	rechecks    map[key.NodePublic]struct{} // registered keys to admit again
	conns       map[*trackedConn]struct{}   // hijacked client connections not yet closed
	meshConn    net.Conn                    // the mesh client's end of the current pipe
	kick        chan struct{}               // wakes the mesh manager (capacity 1)
	recheckKick chan struct{}               // wakes the recheck loop (capacity 1)
	done        chan struct{}               // closed when the mesh manager has exited
	recheckDone chan struct{}               // closed when the recheck loop has exited
}

// Seams, replaced by tests.
var (
	// newPipe makes the mesh client's connection: client end, server end.
	newPipe = func() (net.Conn, net.Conn, error) {
		c, s := net.Pipe()
		return c, s, nil
	}
	// defaultTransport is where the admission scheme is registered.
	defaultTransport = func() http.RoundTripper { return http.DefaultTransport }
	// meshClock times the mesh client's retries and stability window; New
	// copies it into the Relay.
	meshClock kclock.Clock = clock.Real{}
	// newDERPServer is derpserver.New; a test sees the logger it gets.
	newDERPServer = func(k key.NodePrivate, logf lf.Func) *derpserver.Server { return derpserver.New(k, logf) }
)

const (
	// meshRetry is the pause before the mesh client reconnects.
	meshRetry = 100 * time.Millisecond
	// meshStable is how long a mesh connection must stay up to end an
	// outage. A link that connects and dies sooner, every time, is one
	// outage logged at attempts 1, 2, 4, ..., not a lost line and a
	// recovered line per meshRetry.
	meshStable = 10 * time.Second
	// Upstream derpserver's lines: at most one per format per
	// upstreamLogPeriod after the first (plan 3 DW-2.8), tracking up to
	// upstreamLogFormats formats.
	upstreamLogPeriod  = 10 * time.Second
	upstreamLogFormats = 256
)

// recheckTimeout bounds one post-registration admission, like
// derpserver's own 5 s bound on the handshake's. A var only so tests can
// shorten it; New copies it into the Relay.
var recheckTimeout = 5 * time.Second

// New starts a relay on o.Key. It fails if another open relay of this
// process has the same key, if Admit is nil, or if the mesh client cannot
// connect.
func New(o Options) (*Relay, error) {
	if o.Admit == nil {
		return nil, errors.New("derprelay: Options.Admit is required")
	}
	if o.Key.IsZero() {
		return nil, errors.New("derprelay: Options.Key is zero")
	}
	logf := lf.Or(o.Logf)
	// The mesh key is random per relay and never leaves the process.
	var mk [32]byte
	rand.Read(mk[:]) // never fails (crypto/rand)
	meshKey := key.DERPMeshFromRaw32(mem.B(mk[:]))
	meshPriv := key.NewNode()
	ctx, cancel := context.WithCancel(context.Background())
	r := &Relay{
		host: o.Key.Public().UntypedHexString(), admit: o.Admit, logf: logf,
		meshKey: meshKey, meshPriv: meshPriv, maxConns: o.MaxConns, ctx: ctx, cancel: cancel, recheckTimeout: recheckTimeout, clock: meshClock,
		pending: map[key.NodePublic]struct{}{}, rechecks: map[key.NodePublic]struct{}{}, conns: map[*trackedConn]struct{}{},
		kick: make(chan struct{}, 1), recheckKick: make(chan struct{}, 1),
		done: make(chan struct{}), recheckDone: make(chan struct{}),
		link:    linkState{fwds: map[key.NodePublic]*linkFwd{}, outs: map[string]*linkOut{}, ins: map[*linkConn]struct{}{}, budgets: map[string]*budget{}},
		inj:     injector{kick: make(chan struct{}, 1)},
		injPriv: key.NewNode(), injDone: make(chan struct{}),
		linkPackets: cmp.Or(o.LinkPackets, DefaultLinkPackets), linkBytes: cmp.Or(o.LinkBytes, DefaultLinkBytes),
	}
	if err := register(r.host, r.answer); err != nil {
		cancel()
		return nil, err
	}
	// Upstream derpserver logs every mesh connect and loss: a peer that
	// flaps 10 times a second would write about 10 lines a second (plan 5
	// row 56), so its lines are limited per format.
	r.srv = newDERPServer(o.Key, lf.PerFormat(logf, r.clock, upstreamLogPeriod, upstreamLogFormats))
	r.srv.SetMeshKey(meshKey.String()) // drop: meshKey.String is the hex form SetMeshKey parses
	r.srv.SetVerifyClientURL(admitScheme + "://" + r.host + "/admit")
	r.srv.SetVerifyClientURLFailOpen(false)

	first := make(chan error, 1)
	go r.runInjector()
	go r.recheckLoop()
	go r.manage(first)
	if err := <-first; err != nil {
		r.Close() // drop: Relay.Close always returns nil; the mesh error is the one returned
		return nil, fmt.Errorf("derprelay: mesh client: %w", err)
	}
	return r, nil
}

// PublicKey is the relay's DERP public key (Options.Key's public half).
func (r *Relay) PublicKey() keys.NodePublic { return tskey.FromNode(r.srv.PublicKey()) }

// Stats returns the refusal counters.
func (r *Relay) Stats() Stats {
	return Stats{Full: r.nFull.Load(), Closed: r.nClosed.Load(), BadUpgrade: r.nBadUpgrade.Load()}
}

// Handler serves the DERP protocol: mount it at /derp. Only a plain
// "Upgrade: DERP" request is served (no WebSocket in v1); after Close,
// and while Options.MaxConns connections are open, requests get 503.
// Each refusal is counted in Stats.
func (r *Relay) Handler() http.Handler {
	h := derpserver.Handler(r.srv)
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch {
		case r.isClosed():
			r.nClosed.Add(1)
			http.Error(w, "DERP relay is closed", http.StatusServiceUnavailable)
		case !strings.EqualFold(req.Header.Get("Upgrade"), "derp"):
			r.nBadUpgrade.Add(1)
			http.Error(w, "DERP requires Upgrade: DERP", http.StatusUpgradeRequired)
		case r.full():
			r.nFull.Add(1)
			http.Error(w, "too many DERP connections, try again later", http.StatusServiceUnavailable)
		default:
			h.ServeHTTP(&trackingWriter{w, r}, req)
		}
	})
}

// Evict closes every relay connection of node key k, now or, while the
// mesh client reconnects, as soon as it is back. It never blocks. After
// Close it does nothing.
func (r *Relay) Evict(k keys.NodePublic) { r.enqueue(r.pending, r.kick, tskey.ToNode(k)) }

// enqueue adds k to set and wakes its loop, unless the relay is closed.
func (r *Relay) enqueue(set map[key.NodePublic]struct{}, kick chan struct{}, k key.NodePublic) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	set[k] = struct{}{}
	select {
	case kick <- struct{}{}:
	default:
	}
}

// Close disconnects every client, ends every attached link connection
// (through its gone), stops the mesh clients and frees the relay's key
// for a new relay. It is idempotent and always returns nil.
func (r *Relay) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	// Marked first, so the mesh manager does not reconnect into a closed
	// server when its pipe fails below.
	r.closed = true
	r.cancel()
	conns := make([]*trackedConn, 0, len(r.conns))
	for c := range r.conns {
		conns = append(conns, c)
	}
	if r.meshConn != nil {
		r.meshConn.Close()
	}
	r.mu.Unlock()
	r.inj.mu.Lock()
	if r.inj.conn != nil {
		r.inj.conn.Close()
	}
	r.inj.mu.Unlock()
	// A connection hijacked just before Close may not be registered with
	// the server yet, so it is closed here too.
	for _, c := range conns {
		c.Close()
	}
	r.endLinks()
	r.srv.Close() // closes the registered connections and waits for each
	<-r.done
	<-r.recheckDone
	<-r.injDone
	unregister(r.host)
	return nil
}

func (r *Relay) isClosed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closed
}

// full reports whether Options.MaxConns client connections are open.
func (r *Relay) full() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.fullLocked()
}

func (r *Relay) fullLocked() bool { return r.maxConns > 0 && len(r.conns) >= r.maxConns }

// manage runs the mesh client for the relay's life: connect, send the
// pending evictions, and reconnect after meshRetry when the pipe fails.
// The first connect's result goes to first. A lost connection, each
// failed reconnect and each connection that dies within meshStable are
// one outage, logged with its cause through meshFails (attempts 1, 2,
// 4, ...) until a connection stays up meshStable (serveMesh logs the
// recovery); nothing is logged once the relay is closing.
func (r *Relay) manage(first chan<- error) {
	defer close(r.done)
	for {
		c, dead, err := r.connectMesh()
		if first != nil {
			first <- err
			if err != nil {
				return
			}
			first = nil
		}
		if err == nil {
			err = r.serveMesh(c, dead)
		} else {
			err = fmt.Errorf("connecting: %w", err)
		}
		if r.ctx.Err() == nil { // else Close ended the connection: not a failure
			if n, log := r.meshFails.Fail(); log {
				r.logf("derprelay: mesh connection lost: %v; reconnecting (attempt %d, %d evictions pending)", err, n, r.pendingLen())
			}
		}
		retry := r.clock.NewTimer(meshRetry)
		select {
		case <-r.ctx.Done():
			retry.Stop()
			return
		case <-retry.C():
		}
	}
}

var (
	errClosed = errors.New("relay closed")
	errFull   = errors.New("derprelay: too many DERP connections")
)

// connectMesh connects a mesh client to the server over a new pipe,
// starts its drain loop and subscribes it to registrations. The drain
// loop reads every frame (the pipe is synchronous: the server's
// ServerInfo and keepalives would otherwise block it), hands each
// registered key but its own to the recheck loop, discards the rest and,
// when the connection fails, sends the Recv error on dead and closes it
// (so every receive after the first returns at once). The subscription
// replays every key already registered, so a reconnect rechecks them all.
func (r *Relay) connectMesh() (*derp.Client, <-chan error, error) {
	cc, sc, err := newPipe()
	if err != nil {
		return nil, nil, err
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		cc.Close()
		sc.Close()
		return nil, nil, errClosed
	}
	r.meshConn = cc
	r.mu.Unlock()
	// The server writes first (its key), so it must be running before
	// NewClient reads.
	go r.srv.Accept(context.Background(), sc, bufio.NewReadWriter(bufio.NewReader(sc), nil), "mesh")
	c, err := derp.NewClient(r.meshPriv, cc, bufio.NewReadWriter(bufio.NewReader(cc), bufio.NewWriter(cc)), r.logf,
		derp.MeshKey(r.meshKey))
	if err != nil {
		cc.Close()
		return nil, nil, err
	}
	dead := make(chan error, 1)
	self, inj := r.meshPriv.Public(), r.injPriv.Public()
	go func() {
		defer close(dead)
		for {
			m, err := c.Recv()
			if err != nil {
				dead <- err // already says "derp.Recv: ..."
				return
			}
			// Neither mesh client is a node: the injector is never rechecked
			// (it would be evicted).
			if p, ok := m.(derp.PeerPresentMessage); ok && p.Key != self && p.Key != inj {
				r.enqueue(r.rechecks, r.recheckKick, p.Key)
			}
		}
	}()
	// Sent after the drain loop starts: the server's ServerInfo write
	// would otherwise block the pipe against this one.
	if err := c.WatchConnectionChanges(); err != nil {
		cc.Close()
		<-dead
		return nil, nil, err
	}
	return c, dead, nil
}

// serveMesh sends pending evictions on c until its connection dies or the
// relay closes; a failed send keeps the key pending and ends the
// connection, so the next one retries it. Once the connection has stayed
// up meshStable, it ends the outage in progress, if any, and logs its
// recovery. It returns why the connection ended: the Recv error, the
// failed ClosePeer, or nil when the relay closes.
func (r *Relay) serveMesh(c *derp.Client, dead <-chan error) error {
	stable := r.clock.NewTimer(meshStable)
	defer stable.Stop() // a connection that died sooner ends no outage
	defer func() {
		r.mu.Lock()
		conn := r.meshConn
		r.meshConn = nil
		r.mu.Unlock()
		conn.Close()
		<-dead
	}()
	for {
		ks := r.takePending()
		for i, k := range ks {
			if err := c.ClosePeer(k); err != nil {
				for _, q := range ks[i:] {
					r.Evict(tskey.FromNode(q))
				}
				return fmt.Errorf("ClosePeer %s: %w (%d keys re-queued)", k.ShortString(), err, len(ks)-i)
			}
		}
		select {
		case err := <-dead:
			return err
		case <-r.ctx.Done():
			return nil
		case <-r.kick:
		case <-stable.C():
			if n := r.meshFails.Recover(); n > 0 {
				r.logf("derprelay: mesh client: recovered after %d failures", n)
			}
		}
	}
}

func (r *Relay) takePending() []key.NodePublic { return r.take(r.pending) }

// pendingLen is the number of evictions waiting for the mesh client.
func (r *Relay) pendingLen() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.pending)
}

// take empties set and returns its keys.
func (r *Relay) take(set map[key.NodePublic]struct{}) []key.NodePublic {
	r.mu.Lock()
	defer r.mu.Unlock()
	ks := make([]key.NodePublic, 0, len(set))
	for k := range set {
		ks = append(ks, k)
	}
	clear(set)
	return ks
}

// recheckLoop admits every newly registered key again, for the relay's
// life, and evicts the ones now refused. derpserver asks for admission
// only before it registers a connection; the eviction of a node deleted
// in between finds no connection to close, but the deletion committed
// before that eviction, so this second look, which starts after the
// registration, sees it. Admit runs here, never on the mesh client's
// drain loop, which must keep reading the synchronous pipe.
func (r *Relay) recheckLoop() {
	defer close(r.recheckDone)
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-r.recheckKick:
		}
		for _, k := range r.take(r.rechecks) {
			ok, err := r.admitAgain(k)
			switch {
			case r.ctx.Err() != nil:
				return // Close: neither log nor evict
			case err != nil:
				r.logf("derprelay: admission recheck of %s timed out after %v; evicting", k.ShortString(), r.recheckTimeout)
			case ok:
				continue
			default:
				r.logf("derprelay: %s is no longer admitted; closing its connections", k.ShortString())
			}
			r.Evict(tskey.FromNode(k))
		}
	}
}

// admitAgain asks Admit about k within the recheck timeout. An answer
// given after its context ended, true or false, is not an answer: the
// context's error is returned instead (DeadlineExceeded for a timeout,
// Canceled when the relay closes).
func (r *Relay) admitAgain(k key.NodePublic) (bool, error) {
	ctx, cancel := context.WithTimeout(r.ctx, r.recheckTimeout)
	defer cancel()
	ok := r.admit(ctx, tskey.FromNode(k))
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return ok, nil
}

// trackingWriter records the connection derpserver's handler hijacks.
type trackingWriter struct {
	http.ResponseWriter
	r *Relay
}

// Hijack hijacks the connection and tracks it, or refuses it (closes it
// and returns errClosed or errFull) when the relay closed or filled up
// since Handler's checks. A refusal is counted in Stats and logged here,
// because derpserver.Handler reports Hijack's error only through the
// global log package ("Hijack failed: ..."), which still prints it.
func (w *trackingWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("derprelay: connection cannot be hijacked")
	}
	nc, brw, err := h.Hijack()
	if err != nil {
		return nil, nil, err
	}
	c := &trackedConn{Conn: nc, r: w.r}
	if err := w.r.track(c); err != nil {
		nc.Close()
		return nil, nil, err
	}
	return c, brw, nil
}

// track adds c to the relay's connections, or counts and logs why not:
// errClosed, or errFull for upgrades that passed Handler's full check
// together.
func (r *Relay) track(c *trackedConn) error {
	r.mu.Lock()
	var err error
	switch {
	case r.closed:
		err = errClosed
	case r.fullLocked():
		err = errFull
	default:
		r.conns[c] = struct{}{}
	}
	r.mu.Unlock()
	why, count, fails := "the relay is closed", &r.nClosed, &r.closedFails
	switch err {
	case nil:
		return nil
	case errFull:
		why, count, fails = fmt.Sprintf("%d open, the cap", r.maxConns), &r.nFull, &r.fullFails
	}
	count.Add(1)
	if n, log := fails.Fail(); log {
		r.logf("derprelay: refused a DERP connection from %v: %s (refusal %d)", c.RemoteAddr(), why, n)
	}
	return err
}

// trackedConn is a hijacked client connection that leaves the relay's set
// when closed.
type trackedConn struct {
	net.Conn
	r    *Relay
	once sync.Once
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		c.r.mu.Lock()
		delete(c.r.conns, c)
		c.r.mu.Unlock()
	})
	return err
}

// NetConn returns the underlying connection (derpserver reads TCP stats
// through it).
func (c *trackedConn) NetConn() net.Conn { return c.Conn }

// The admission scheme: derpserver POSTs every handshaking client to its
// verify URL through http.DefaultClient. The scheme is registered once per
// process on http.DefaultTransport (a second RegisterProtocol panics) and
// dispatches by URL host to the relay that owns it, so no admission
// endpoint is reachable from the network.
const admitScheme = "lochness-derp-admit"

// maxAdmitRequest bounds the admission request body read.
const maxAdmitRequest = 4 << 10

var (
	tableMu    sync.Mutex
	registered bool
	table      = map[string]func(*http.Request) (*http.Response, error){}
)

// register adds host's answer function, registering the scheme first if
// needed. A host already in the table is an error.
func register(host string, answer func(*http.Request) (*http.Response, error)) error {
	tableMu.Lock()
	defer tableMu.Unlock()
	if _, dup := table[host]; dup {
		return fmt.Errorf("derprelay: a relay with key %s is already open in this process", host)
	}
	if !registered {
		t, ok := defaultTransport().(*http.Transport)
		if !ok {
			return fmt.Errorf("derprelay: http.DefaultTransport is a %T, not an *http.Transport", defaultTransport())
		}
		t.RegisterProtocol(admitScheme, admitTransport{})
		registered = true
	}
	table[host] = answer
	return nil
}

func unregister(host string) {
	tableMu.Lock()
	defer tableMu.Unlock()
	delete(table, host)
}

// admitTransport answers admission requests in process.
type admitTransport struct{}

func (admitTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		defer req.Body.Close() // drop: an in-process request body: closing it frees nothing that can fail
	}
	tableMu.Lock()
	answer := table[req.URL.Host]
	tableMu.Unlock()
	if answer == nil {
		return nil, fmt.Errorf("derprelay: no open relay %q", req.URL.Host)
	}
	return answer(req)
}

// admitRequest and admitResponse mirror tailcfg.DERPAdmitClientRequest
// and DERPAdmitClientResponse (tailcfg is not imported).
type admitRequest struct {
	NodePublic key.NodePublic
	Source     netip.Addr
}

type admitResponse struct {
	Allow bool
}

// answer decides an admission request with Options.Admit. A body that
// does not decode is an error, which derpserver treats as a refusal.
func (r *Relay) answer(req *http.Request) (*http.Response, error) {
	var ar admitRequest
	if req.Body == nil {
		return nil, errors.New("derprelay: admission request without a body")
	}
	if err := json.NewDecoder(io.LimitReader(req.Body, maxAdmitRequest)).Decode(&ar); err != nil {
		return nil, fmt.Errorf("derprelay: admission request: %w", err)
	}
	allow := !ar.NodePublic.IsZero() && r.admit(req.Context(), tskey.FromNode(ar.NodePublic))
	// derpserver's client does not look at its context once the round
	// trip returns, so an answer that came too late must fail here.
	if err := req.Context().Err(); err != nil {
		return nil, fmt.Errorf("derprelay: admission of %s: %w", ar.NodePublic.ShortString(), err)
	}
	if !allow {
		r.logf("derprelay: refused %s from %s", ar.NodePublic.ShortString(), ar.Source)
	}
	body, _ := json.Marshal(admitResponse{Allow: allow}) // drop: cannot fail
	return &http.Response{
		Status: "200 OK", StatusCode: http.StatusOK, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header:        http.Header{"Content-Type": {"application/json"}},
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)), Request: req,
	}, nil
}
