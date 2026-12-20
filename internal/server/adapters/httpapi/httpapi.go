package httpapi

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
	"tailscale.com/types/key"

	kclock "github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/clock"
	"github.com/ryanthedev/lochness/internal/platform/noise"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
	"github.com/ryanthedev/lochness/internal/server/core"
)

// Defaults for zero Options fields.
const (
	DefaultTimeout        = 10 * time.Second
	DefaultMaxTrackedIPs  = 10000
	DefaultLimiterIdleTTL = 10 * time.Minute
)

const (
	// msg1Len is the Noise IK msg1 with an empty payload (Phase 5 pins it
	// to exactly 96 bytes). Checking it before the upgrade answers a
	// malformed header with a 400 instead of taking a connection slot.
	msg1Len        = 96
	idleTimeout    = 60 * time.Second // keep-alive /key connections
	maxHeaderBytes = 64 << 10
	upgradeReply   = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: " + wire.UpgradeProtocol + "\r\nConnection: Upgrade\r\n\r\n"
)

// Options configure a Server. Zero values mean the documented default.
type Options struct {
	Core *core.Service
	Key  key.MachinePrivate // the server's Noise static key
	// PerIPRate is the request rate per source (IPv4 address or IPv6 /64)
	// on /key, on upgrades and on routes mounted with Handle, in requests
	// per second, with a burst of
	// max(1, ceil(PerIPRate)). 0 (or negative) turns rate limiting off.
	PerIPRate float64
	// MaxTrackedIPs bounds the limiter table (0 = 10000); once it is full,
	// new sources share one overflow limiter.
	MaxTrackedIPs int
	// LimiterIdleTTL: limiter entries idle this long are evicted (0 =
	// 10 min).
	LimiterIdleTTL time.Duration
	// MaxConns caps concurrent control connections; an upgraded
	// connection counts until it closes. 0 = no cap.
	MaxConns int
	// WriteTimeout bounds the 101 + Noise response and each response
	// envelope write, a map stream's included (0 = 10 s); a write that
	// hits it closes the connection.
	WriteTimeout time.Duration
	// ReadTimeout bounds the request headers (http.Server
	// ReadHeaderTimeout) and, after the handshake, the request envelope
	// (0 = 10 s).
	ReadTimeout time.Duration
	Clock       kclock.Clock                     // limiter time; nil = wall clock
	Logf        func(format string, args ...any) // nil discards
}

// Stats are the Server's refusal counters since New. What is logged:
//   - RateLimited, BadUpgrade and BadHandshake (before the handshake, from
//     unauthenticated clients): nothing.
//   - ConnCapRefused, StreamLimited and HandshakeFailed: a line throttled
//     by a cumulative logf.Failures (1, 2, 4, ...), with the remote address
//     (and the cap).
//   - The others, after the handshake: a line with the remote address, the
//     machine, the route and the refusal, throttled by a cumulative
//     logf.Failures per counter (any machine key can finish a handshake),
//     except PoolExhausted and a refused Register (counted in
//     NotAuthorized), which the core logs.
//
// A connection the client breaks after the handshake (it hangs up, stalls
// or truncates the request, or resets before a response with nothing else
// to log is written) is no refusal and is not counted, but logs the same
// way: through a cumulative throttle for request reads and one for
// response writes.
type Stats struct {
	RateLimited     uint64 // 429: over the per-source rate (any route)
	BadUpgrade      uint64 // 426: no Upgrade or Connection: upgrade header
	BadHandshake    uint64 // 400: missing or malformed handshake header
	ConnCapRefused  uint64 // 503: MaxConns connections open
	BadRequest      uint64 // malformed, oversized or invalid request, or a malformed body
	BadVersion      uint64 // unsupported protocol version
	UnknownRoute    uint64
	NotAuthorized   uint64 // not authorized (map, stream, telemetry), or a refused Register
	StreamLimited   uint64 // the core's stream cap
	PoolExhausted   uint64 // Register with the address pool exhausted
	NoDiscoKey      uint64 // a zero disco key
	HandshakeFailed uint64 // the Noise handshake failed (bad msg1, or writing msg2)
}

// counters are Stats, updated concurrently.
type counters struct {
	rateLimited, badUpgrade, badHandshake, connCapRefused, badRequest, badVersion,
	unknownRoute, notAuthorized, streamLimited, poolExhausted, noDiscoKey, handshakeFailed atomic.Uint64
}

// Server is the control API: GET /key and the Noise control channel on
// POST /control, plus any handler mounted with Handle.
type Server struct {
	core         *core.Service
	key          key.MachinePrivate
	logf         func(format string, args ...any)
	limit        *limiters     // nil = no rate limit
	slots        chan struct{} // nil = no connection cap
	readTimeout  time.Duration
	writeTimeout time.Duration
	mux          *http.ServeMux

	n counters
	// Cumulative throttles (never Recovered: clients drive them).
	connCapFails, streamCapFails, handshakeFails, preFails lf.Failures
	// One per refusal counter after the handshake (clientFault.fails).
	badRequestFails, badVersionFails, unknownRouteFails, notAuthorizedFails, noDiscoKeyFails lf.Failures
	// A request read, and a response write with nothing else to log, that
	// failed after the handshake (clientFault).
	readFails, writeFails lf.Failures
	// After OpenStream: the node sent data, or its stream broke
	// (clientFault).
	streamDataFails, streamFails lf.Failures
	// http.Server.ErrorLog lines (TLS handshake errors, bad requests):
	// clients drive them.
	errorLogFails lf.Failures

	mu     sync.Mutex
	conns  map[net.Conn]struct{} // upgraded connections
	closed bool                  // set by Serve on shutdown
	active sync.WaitGroup        // control calls past the upgrade
}

// New returns a Server for o.
func New(o Options) *Server {
	s := &Server{
		core: o.Core, key: o.Key, logf: lf.Or(o.Logf),
		readTimeout: orDefault(o.ReadTimeout, DefaultTimeout), writeTimeout: orDefault(o.WriteTimeout, DefaultTimeout),
		mux: http.NewServeMux(), conns: map[net.Conn]struct{}{},
	}
	if o.PerIPRate > 0 {
		if o.Clock == nil {
			o.Clock = clock.Real{}
		}
		s.limit = newLimiters(o.PerIPRate, orDefault(o.MaxTrackedIPs, DefaultMaxTrackedIPs),
			orDefault(o.LimiterIdleTTL, DefaultLimiterIdleTTL), o.Clock)
	}
	if o.MaxConns > 0 {
		s.slots = make(chan struct{}, o.MaxConns)
	}
	s.mux.HandleFunc("GET "+wire.KeyPath, s.limited(s.serveKey))
	s.mux.HandleFunc("POST "+wire.ControlPath, s.limited(s.serveControl))
	return s
}

// orDefault is v, or def when v is zero or negative. It is not cmp.Or,
// which keeps a negative v: a negative timeout, limiter size or idle TTL
// would make no sense, so it gets the default as zero does.
func orDefault[T int | time.Duration](v, def T) T {
	if v <= 0 {
		return def
	}
	return v
}

// Stats returns the refusal counters.
func (s *Server) Stats() Stats {
	n := &s.n
	return Stats{
		RateLimited: n.rateLimited.Load(), BadUpgrade: n.badUpgrade.Load(), BadHandshake: n.badHandshake.Load(),
		ConnCapRefused: n.connCapRefused.Load(), BadRequest: n.badRequest.Load(), BadVersion: n.badVersion.Load(),
		UnknownRoute: n.unknownRoute.Load(), NotAuthorized: n.notAuthorized.Load(), StreamLimited: n.streamLimited.Load(),
		PoolExhausted: n.poolExhausted.Load(), NoDiscoKey: n.noDiscoKey.Load(), HandshakeFailed: n.handshakeFailed.Load(),
	}
}

// Handler returns the handler serving every route.
func (s *Server) Handler() http.Handler { return s.mux }

// Handle mounts h at pattern (http.ServeMux syntax) next to the control
// routes, on the same listener, under the same per-source rate limit
// (h is typically another upgrade, such as the DERP relay). h's
// connections do not count toward MaxConns: h bounds its own.
func (s *Server) Handle(pattern string, h http.Handler) {
	s.mux.Handle(pattern, s.limited(h.ServeHTTP))
}

// Serve serves on ln until ctx is done (nil) or ln fails (the error). On
// return every connection is closed, upgraded ones included, and every
// control call has finished, so the caller may close the store. Serve may
// be called once.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	hs := &http.Server{
		Handler:           s.mux,
		ReadHeaderTimeout: s.readTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ErrorLog:          log.New(lf.ThrottledWriter(s.logf, &s.errorLogFails), "httpapi: ", 0),
	}
	defer context.AfterFunc(ctx, func() { hs.Close() })()
	err := hs.Serve(ln)
	hs.Close() // http.Server forgets upgraded connections; close those too
	s.mu.Lock()
	s.closed = true
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	s.active.Wait()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// limited applies the per-source rate limit to h.
func (s *Server) limited(h http.HandlerFunc) http.HandlerFunc {
	if s.limit == nil {
		return h
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if ok, wait := s.limit.allow(r.RemoteAddr); !ok {
			s.n.rateLimited.Add(1)
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		}
		h(w, r)
	}
}

func (s *Server) serveKey(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(wire.ServerKey{MachineKey: tskey.FromMachine(s.key.Public())}); err != nil {
		s.logf("httpapi: %s: %v", wire.KeyPath, err)
	}
}

// serveControl answers what it can through w (wrong headers, a full
// connection table, no Hijacker) and otherwise upgrades the connection
// and serves one control call on it. It counts every refusal and decides
// what reaches the log (Stats).
func (s *Server) serveControl(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), wire.UpgradeProtocol) || !hasToken(r.Header.Values("Connection"), "upgrade") {
		s.n.badUpgrade.Add(1)
		w.Header().Set("Upgrade", wire.UpgradeProtocol)
		http.Error(w, "this endpoint needs Upgrade: "+wire.UpgradeProtocol, http.StatusUpgradeRequired)
		return
	}
	msg1, err := base64.StdEncoding.DecodeString(r.Header.Get(wire.HandshakeHeader))
	if err != nil || len(msg1) != msg1Len {
		s.n.badHandshake.Add(1)
		http.Error(w, "missing or malformed "+wire.HandshakeHeader+" header", http.StatusBadRequest)
		return
	}
	if !s.acquire() {
		s.n.connCapRefused.Add(1)
		if n, ok := s.connCapFails.Fail(); ok {
			s.logf("httpapi: refused a control connection from %s: %d open, the cap (refusal %d)", r.RemoteAddr, cap(s.slots), n)
		}
		http.Error(w, "too many control connections, try again later", http.StatusServiceUnavailable)
		return
	}
	defer s.release()
	conn, err := hijack(w)
	if err != nil {
		s.preFailed(r.RemoteAddr, err)
		return
	}
	if !s.track(conn) {
		conn.Close()
		return
	}
	defer s.untrack(conn)
	s.call(r.Context(), conn, msg1, r.RemoteAddr)
}

// preFailed logs a failure before the handshake, which the client may
// have caused, through a cumulative throttle.
func (s *Server) preFailed(remote string, err error) {
	if n, ok := s.preFails.Fail(); ok {
		s.logf("httpapi: control from %s: %v (failure %d)", remote, err, n)
	}
}

// hasToken reports whether a comma-separated header has token (any case).
func hasToken(values []string, token string) bool {
	for _, v := range values {
		for t := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

func (s *Server) acquire() bool {
	if s.slots == nil {
		return true
	}
	select {
	case s.slots <- struct{}{}:
		return true
	default:
		return false
	}
}

func (s *Server) release() {
	if s.slots != nil {
		<-s.slots
	}
}

// track records an upgraded connection so Serve can close it; false means
// Serve is shutting down.
func (s *Server) track(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.conns[c] = struct{}{}
	s.active.Add(1)
	return true
}

func (s *Server) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
	c.Close()
	s.active.Done()
}

// hijack takes the connection over from net/http. Nothing has been
// written through w, so the Flush is a no-op unless a future change
// buffers something; the returned conn reads what net/http had already
// buffered before reading the socket.
func hijack(w http.ResponseWriter) (net.Conn, error) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "this connection cannot be upgraded (HTTP/1.1 is needed)", http.StatusInternalServerError)
		return nil, errors.New("httpapi: the ResponseWriter cannot hijack its connection")
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return nil, fmt.Errorf("httpapi: hijack: %w", err)
	}
	if err := brw.Flush(); err != nil {
		conn.Close()
		return nil, fmt.Errorf("httpapi: flushing before the upgrade: %w", err)
	}
	return &drainConn{Conn: conn, r: brw.Reader}, nil
}

// drainConn reads the bytes left in r before reading Conn.
type drainConn struct {
	net.Conn
	r *bufio.Reader // nil once drained
}

func (c *drainConn) Read(p []byte) (int, error) {
	if c.r != nil {
		if c.r.Buffered() > 0 {
			return c.r.Read(p) // only buffered bytes: no read from Conn
		}
		c.r = nil
	}
	return c.Conn.Read(p)
}

// call serves one control call on an upgraded connection from remote:
// 101, the Noise handshake (msg1 came in the header), one request envelope
// and one response envelope, or for a map stream the envelopes the core's
// hub pushes until either side closes. Each step and every write has its
// own deadline, so a stalled peer is dropped and its connection slot
// freed. It logs what went wrong: a refusal or connection failure the
// client caused through its class's throttle (clientFault), anything else
// (a store failure, an internal error) every time.
func (s *Server) call(ctx context.Context, conn net.Conn, msg1 []byte, remote string) {
	if err := conn.SetWriteDeadline(time.Now().Add(s.writeTimeout)); err != nil {
		s.preFailed(remote, fmt.Errorf("setting the write deadline: %w", err))
		return
	}
	if _, err := io.WriteString(conn, upgradeReply); err != nil {
		s.preFailed(remote, fmt.Errorf("writing the 101: %w", err))
		return
	}
	// ctx has no deadline, so Respond keeps the write deadline (row 53).
	nc, err := noise.Respond(ctx, conn, msg1, noise.ServerOptions{Key: s.key, Prologue: []byte(wire.NoisePrologue)})
	if err != nil {
		// Any Respond error, a msg2 write included: the peer is not known.
		s.n.handshakeFailed.Add(1)
		if n, ok := s.handshakeFails.Fail(); ok {
			s.logf("httpapi: control from %s: %v (failure %d)", remote, err, n)
		}
		return
	}
	route, err := s.exchange(ctx, conn, nc)
	if err == nil {
		return
	}
	at := "machine " + nc.Peer().ShortString()
	if route != "" {
		at += ": " + routeLabel(route)
	}
	var cf *clientFault
	switch {
	case errors.Is(err, core.ErrStreamLimit):
		if n, ok := s.streamCapFails.Fail(); ok {
			s.logf("httpapi: control from %s: %s: %v: the cap is %d streams (refusal %d)", remote, at, err, s.core.MaxStreams(), n)
		}
	case errors.As(err, &cf): // also a refusal whose answer then failed to write
		if n, ok := cf.fails.Fail(); ok {
			s.logf("httpapi: control from %s: %s: %v (%s %d)", remote, at, err, cf.count, n)
		}
	default:
		s.logf("httpapi: control from %s: %s: %v", remote, at, err)
	}
}

// routeLabel is route for the log: a known route as is, another one
// quoted (wire.Request.Validate bounds it to MaxRouteLen bytes of
// printable UTF-8).
func routeLabel(route string) string {
	if route == wire.RouteRegister || route == wire.RouteMap || route == wire.RouteTelemetry {
		return route
	}
	return fmt.Sprintf("route %q", route)
}

// exchange reads the request on a handshaken connection and answers it.
// It returns the request's route ("" when no valid envelope was read) and
// what to log for the connection: nil when the call was served, or when
// the refusal is the core's to log (a refused Register, pool exhaustion).
// A decode error is never in it, since it can quote the sender's bytes. A
// read that fails (the client hung up, stalled or truncated the frame) is
// a clientFault.
func (s *Server) exchange(ctx context.Context, conn net.Conn, nc *noise.Conn) (route string, err error) {
	if err := conn.SetReadDeadline(time.Now().Add(s.readTimeout)); err != nil {
		return "", fmt.Errorf("setting the request deadline: %w", err)
	}
	req, err := wire.ReadRequest(nc)
	switch {
	case errors.Is(err, wire.ErrTooLarge):
		s.n.badRequest.Add(1)
		return "", s.refuse(nc, "", &s.badRequestFails, fmt.Sprintf("request too large (at most %d bytes)", wire.MaxRequestSize))
	case errors.Is(err, wire.ErrMalformed):
		s.n.badRequest.Add(1)
		return "", s.refuse(nc, "", &s.badRequestFails, "malformed request")
	case err != nil:
		return "", failed(&s.readFails, fmt.Errorf("reading the request: %w", err))
	case req.V != wire.Version:
		s.n.badVersion.Add(1)
		return req.Route, s.refuse(nc, req.Route, &s.badVersionFails, fmt.Sprintf("unsupported protocol version %d (this server speaks %d)", req.V, wire.Version))
	}
	machine := tskey.FromMachine(nc.Peer())
	if mr, ok := streamRequest(req); ok {
		return req.Route, s.stream(ctx, conn, nc, machine, mr)
	}
	body, errText, logErr := s.dispatch(ctx, machine, req)
	return req.Route, s.reply(nc, req.Route, body, errText, logErr)
}

// streamRequest reports whether req asks for a map stream (a malformed
// body is left to dispatch to answer).
func streamRequest(req wire.Request) (wire.MapRequest, bool) {
	var mr wire.MapRequest
	ok := req.Route == wire.RouteMap && json.Unmarshal(req.Body, &mr) == nil && mr.Stream
	return mr, ok
}

// stream serves a map stream. After the handshake and request it is the
// connection's only goroutine: it hands the core a sink and blocks reading
// to notice the close (the node sends nothing more), while the hub writes
// from its own goroutine only while it has something to send. A refused
// stream gets one error envelope (not authorized, stream limit) and the
// connection closes.
func (s *Server) stream(ctx context.Context, conn net.Conn, nc *noise.Conn, machine keys.MachinePublic, mr wire.MapRequest) error {
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		return fmt.Errorf("clearing the read deadline: %w", err)
	}
	sink := &streamSink{nc: nc, conn: conn, timeout: s.writeTimeout}
	end, err := s.core.OpenStream(ctx, machine, mr, sink)
	if err != nil {
		_, errText, logErr := s.answer(nil, err)
		return s.reply(nc, wire.RouteMap, nil, errText, logErr)
	}
	defer end()
	var b [1]byte
	n, err := nc.Read(b[:])
	sink.Close()
	if n > 0 {
		return failed(&s.streamDataFails, errors.New("the node sent data on its map stream"))
	}
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return nil // the node or the hub closed the stream
	}
	return failed(&s.streamFails, fmt.Errorf("map stream: %w", err))
}

// streamSink is a stream's core.StreamSink: one envelope per Send, each
// under its own write deadline.
type streamSink struct {
	nc      *noise.Conn
	conn    net.Conn
	timeout time.Duration
}

func (k *streamSink) Send(nm *wire.MapResponse) error {
	if err := k.nc.SetWriteDeadline(time.Now().Add(k.timeout)); err != nil {
		return err
	}
	return wire.WriteResponse(k.nc, wire.RouteMap, nm, "")
}

func (k *streamSink) Close() { k.conn.Close() }

// refuse answers with errText, which is also what is logged (through
// fails).
func (s *Server) refuse(nc *noise.Conn, route string, fails *lf.Failures, errText string) error {
	return s.reply(nc, route, nil, errText, refused(fails, errText))
}

// clientFault is a log error the client caused after the handshake (any
// machine key can finish one), logged through fails, the cumulative
// throttle of its class: a fixed set, never keyed by what the client sent.
// count names the throttle's count in the line: "refusal" for a refusal
// (refused), "failure" for a connection the client broke (failed).
type clientFault struct {
	err   error
	fails *lf.Failures
	count string
}

func (f *clientFault) Error() string { return f.err.Error() }
func (f *clientFault) Unwrap() error { return f.err }

// refused is the refusal answered with errText (a server text: it never
// quotes the request), logged through fails, one per Stats counter.
func refused(fails *lf.Failures, errText string) error {
	return &clientFault{errors.New("refused: " + errText), fails, "refusal"}
}

// failed is err, a connection failure the client can cause at will,
// logged through fails.
func failed(fails *lf.Failures, err error) error { return &clientFault{err, fails, "failure"} }

// reply writes the response envelope and returns what to log for the
// call: logErr, the write's failure, or both. A failed write with nothing
// else to log is the client's doing (it reset or stalled), so it is a
// clientFault; after logErr the call keeps logErr's class, so a refusal
// stays throttled and a store failure still logs every time.
func (s *Server) reply(nc *noise.Conn, route string, body any, errText string, logErr error) error {
	err := nc.SetWriteDeadline(time.Now().Add(s.writeTimeout))
	if err != nil {
		err = fmt.Errorf("setting the response write deadline: %w", err)
	} else if err = wire.WriteResponse(nc, route, body, errText); err != nil {
		err = fmt.Errorf("writing the %q response: %w", route, err)
	}
	switch {
	case err == nil:
		return logErr
	case logErr == nil:
		return failed(&s.writeFails, err)
	}
	return fmt.Errorf("%w; then %w", logErr, err)
}

// dispatch runs a request on the core as machine, the key the handshake
// authenticated. It adds no check of its own: the core decides who is
// served. It returns the response and what to log (answer).
func (s *Server) dispatch(ctx context.Context, machine keys.MachinePublic, req wire.Request) (body any, errText string, logErr error) {
	switch req.Route {
	case wire.RouteRegister:
		var rr wire.RegisterRequest
		if err := json.Unmarshal(req.Body, &rr); err != nil {
			s.n.badRequest.Add(1)
			return nil, "malformed register request", refused(&s.badRequestFails, "malformed register request")
		}
		resp, err := s.core.Register(ctx, machine, rr)
		if err == nil && !resp.Authorized {
			s.n.notAuthorized.Add(1) // the core logs the refusal
		}
		return s.answer(resp, err)
	case wire.RouteMap:
		var mr wire.MapRequest
		if err := json.Unmarshal(req.Body, &mr); err != nil {
			s.n.badRequest.Add(1)
			return nil, "malformed map request", refused(&s.badRequestFails, "malformed map request")
		}
		resp, err := s.core.Map(ctx, machine, mr)
		return s.answer(resp, err)
	case wire.RouteTelemetry:
		var tr wire.TelemetryRequest
		if err := json.Unmarshal(req.Body, &tr); err != nil {
			s.n.badRequest.Add(1)
			return nil, "malformed telemetry request", refused(&s.badRequestFails, "malformed telemetry request")
		}
		resp, err := s.core.RecordTelemetry(ctx, machine, tr)
		return s.answer(resp, err)
	}
	s.n.unknownRoute.Add(1)
	return nil, "unknown route", refused(&s.unknownRouteFails, "unknown route")
}

// answer maps a core result onto the wire and counts a refusal. logErr is
// what the connection's log line reports: nil for an answer the core
// logs itself (pool exhaustion); a fixed refusal text for an invalid
// request, whose detail is neither sent nor logged (wire's endpoint check
// quotes the endpoint, and an IPv6 zone is free text the sender chooses);
// the core's error for store failures and other unexpected errors, which
// are answered without their text.
func (s *Server) answer(body any, err error) (_ any, errText string, logErr error) {
	switch {
	case err == nil:
		return body, "", nil
	case errors.Is(err, core.ErrNotAuthorized):
		s.n.notAuthorized.Add(1)
		return nil, wire.ErrNotAuthorized, refused(&s.notAuthorizedFails, wire.ErrNotAuthorized)
	case errors.Is(err, core.ErrStreamLimit):
		s.n.streamLimited.Add(1)
		return nil, wire.ErrStreamLimit, err // logged throttled by call
	case errors.Is(err, core.ErrNoDiscoKey): // before ErrInvalidRequest, which it wraps
		s.n.noDiscoKey.Add(1)
		errText = "invalid request: a disco key is required (the node sent a zero one; update it)"
		return nil, errText, refused(&s.noDiscoKeyFails, errText)
	case errors.Is(err, core.ErrInvalidRequest):
		s.n.badRequest.Add(1)
		return nil, "invalid request", refused(&s.badRequestFails, "invalid request")
	case errors.Is(err, core.ErrPoolExhausted):
		s.n.poolExhausted.Add(1) // the core logs it
		return nil, "the server's address pool is exhausted", nil
	}
	return nil, "internal server error", err
}

// limiters is the per-source rate limiter table: one entry per IPv4
// address or IPv6 /64, at most max entries, entries idle for ttl evicted,
// new sources sharing one overflow limiter while the table is full. The
// table is swept at most once per ttl, so a lookup never scans it.
type limiters struct {
	mu        sync.Mutex
	rate      rate.Limit
	burst     int
	max       int
	ttl       time.Duration
	clock     kclock.Clock
	table     map[netip.Prefix]*limiterEntry
	overflow  *rate.Limiter
	lastSweep time.Time
}

type limiterEntry struct {
	lim  *rate.Limiter
	seen time.Time
}

func newLimiters(perSecond float64, max int, ttl time.Duration, c kclock.Clock) *limiters {
	l := &limiters{rate: rate.Limit(perSecond), burst: max1(perSecond), max: max, ttl: ttl, clock: c,
		table: map[netip.Prefix]*limiterEntry{}, lastSweep: c.Now()}
	l.overflow = rate.NewLimiter(l.rate, l.burst)
	return l
}

// max1 is max(1, ceil(r)), capped to an int.
func max1(r float64) int { return int(max(1, min(math.Ceil(r), math.MaxInt32))) }

// allow takes a token for the source remote (an http.Request RemoteAddr)
// or reports how long to wait for one.
func (l *limiters) allow(remote string) (bool, time.Duration) {
	now := l.clock.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.lastSweep) >= l.ttl {
		for k, e := range l.table {
			if now.Sub(e.seen) >= l.ttl {
				delete(l.table, k)
			}
		}
		l.lastSweep = now
	}
	res := l.lookup(remote, now).ReserveN(now, 1)
	if d := res.DelayFrom(now); d > 0 {
		res.CancelAt(now)
		return false, d
	}
	return true, 0
}

func (l *limiters) lookup(remote string, now time.Time) *rate.Limiter {
	k, ok := sourceKey(remote)
	if !ok {
		return l.overflow
	}
	if e := l.table[k]; e != nil {
		e.seen = now
		return e.lim
	}
	if len(l.table) >= l.max {
		return l.overflow
	}
	e := &limiterEntry{rate.NewLimiter(l.rate, l.burst), now}
	l.table[k] = e
	return e.lim
}

// sourceKey maps a RemoteAddr to its limiter key: the IPv4 address
// (4-in-6 unmapped) or the IPv6 /64, without zone. ok is false for an
// address that does not parse.
func sourceKey(remote string) (k netip.Prefix, ok bool) {
	ap, err := netip.ParseAddrPort(remote)
	if err != nil {
		return netip.Prefix{}, false
	}
	a, bits := ap.Addr().Unmap().WithZone(""), 64
	if a.Is4() {
		bits = 32
	}
	return netip.PrefixFrom(a, bits).Masked(), true
}
