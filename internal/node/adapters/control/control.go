package control

import (
	"bufio"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/kernel/netaddr"
	"github.com/ryanthedev/lochness/internal/kernel/redact"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/httpx"
	"github.com/ryanthedev/lochness/internal/platform/noise"
	"github.com/ryanthedev/lochness/internal/platform/tlsroots"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
)

const (
	// maxRateRetries is how often one call waits out a 429 before it
	// returns the rate-limit error.
	maxRateRetries = 3
	// maxRetryAfter: a longer Retry-After is returned as an error rather
	// than waited for.
	maxRetryAfter = time.Minute
	maxJitter     = 500 * time.Millisecond // added to every Retry-After wait
	maxKeyBody    = 4 << 10                // bytes of a /key answer
	// maxUpgradeAnswer bounds the status line and headers of the upgrade
	// answer: http.ReadResponse itself reads lines of any length.
	maxUpgradeAnswer = 64 << 10
)

// errHandshake marks a failed Noise handshake (after a 101), the one
// failure after which the server's key is re-fetched.
var errHandshake = errors.New("control: noise handshake with the server failed")

// sleep waits d or until ctx is done; tests replace it.
var sleep = func(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

// Options configure a Connector.
type Options struct {
	Machine key.MachinePrivate // the machine key the server authenticates
	// Dial opens every connection to a server. nil = net.Dialer; plan 3
	// supplies one that keeps the socket off the tunnel.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	Rand io.Reader                        // Noise ephemerals and retry jitter; nil = crypto/rand
	Logf func(format string, args ...any) // nil discards
}

// Connector implements core.ControlConnector over the Noise control
// channel, on plain HTTP or on verified TLS (an https server URL).
type Connector struct {
	machine key.MachinePrivate
	dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	rand    io.Reader
	logf    func(format string, args ...any)
	http    *http.Client

	rootsMu sync.Mutex
	roots   *x509.CertPool // SetTLSRoots; nil = the system roots
}

var _ core.ControlConnector = (*Connector)(nil)

// New returns a Connector for o.
func New(o Options) *Connector {
	c := &Connector{machine: o.Machine, dial: o.Dial, rand: o.Rand, logf: lf.Or(o.Logf)}
	if c.dial == nil {
		c.dial = (&net.Dialer{Timeout: 15 * time.Second}).DialContext
	}
	if c.rand == nil {
		c.rand = rand.Reader
	}
	c.http = &http.Client{
		// /key over https dials through tlsDial, as the upgrade does, so
		// both verify against the same roots.
		Transport:     &http.Transport{DialContext: c.dial, DialTLSContext: c.tlsDial, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c
}

// SetTLSRoots implements core.ControlConnector: the roots every later
// https dial verifies the server against (nil = the system roots). A PEM
// that tlsroots refuses changes nothing.
func (c *Connector) SetTLSRoots(pem []byte) error {
	pool, err := tlsroots.Parse(pem)
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	c.rootsMu.Lock()
	defer c.rootsMu.Unlock()
	c.roots = pool
	return nil
}

// tlsDial dials addr (host:port) and runs a TLS handshake that verifies
// the server's certificate for host against the roots SetTLSRoots set.
// Only HTTP/1.1 is offered: the control upgrade hijacks the connection.
func (c *Connector) tlsDial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("control: %w", err)
	}
	conn, err := c.dial(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	c.rootsMu.Lock()
	roots := c.roots
	c.rootsMu.Unlock()
	tc := tls.Client(conn, &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
	if err := tc.HandshakeContext(ctx); err != nil {
		conn.Close() // drop: the handshake error is what is returned; the conn is unusable either way
		return nil, fmt.Errorf("TLS: %w", err)
	}
	return tc, nil
}

// dialServer opens the connection of one control call: TCP to the
// server, then TLS for an https URL.
func (c *Connector) dialServer(ctx context.Context, u *url.URL) (net.Conn, error) {
	if u.Scheme == "https" {
		return c.tlsDial(ctx, "tcp", hostport(u))
	}
	return c.dial(ctx, "tcp", hostport(u))
}

// CanonicalURL accepts only http:// or https://host[:port] with nothing
// after the host but an optional "/". It lowercases scheme and host and
// drops the scheme's default port (80, 443) and the trailing slash, so
// every spelling of one server compares equal; http and https stay
// distinct.
func (c *Connector) CanonicalURL(raw string) (string, error) {
	u, err := canonical(raw)
	if err != nil {
		return "", err
	}
	return u.String(), nil
}

func canonical(raw string) (*url.URL, error) {
	// User info is refused, but neither url.Parse's error nor the parsed
	// URL may show it: a password holding '/', '?', '#' or '%' turns into
	// the port, the path or a bad escape that they quote, and Redacted
	// keeps the user name. So only raw without what could be user info is
	// parsed, and quoted.
	stripped, hadUserinfo := redact.StripUserinfo(raw)
	u, err := url.Parse(stripped) // lowercases the scheme
	if err != nil {
		return nil, fmt.Errorf("control: server URL: %w", urlCause(err))
	}
	shown := u.Redacted()
	if hadUserinfo {
		shown = redact.URL(raw)
	}
	bad := func(why string) (*url.URL, error) {
		return nil, fmt.Errorf("control: server URL %q: %s", shown, why)
	}
	defPort := map[string]string{"http": "80", "https": "443"}[u.Scheme]
	switch {
	case defPort == "":
		return bad("the scheme must be http or https")
	case u.Hostname() == "":
		return bad("missing host")
	case hadUserinfo:
		return bad("user info is not supported")
	case u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return bad("only scheme, host and port are allowed")
	}
	host := strings.ToLower(u.Hostname())
	n, err := strconv.ParseUint(cmp.Or(u.Port(), defPort), 10, 16)
	switch {
	case err != nil || n == 0:
		return bad("invalid port")
	case strconv.FormatUint(n, 10) != defPort:
		host = net.JoinHostPort(host, strconv.FormatUint(n, 10))
	case strings.Contains(host, ":"):
		host = "[" + host + "]"
	}
	return &url.URL{Scheme: u.Scheme, Host: host}, nil
}

// urlCause is err without its *url.Error wrapper, whose text quotes the
// whole URL, password included. Any other error is returned as is.
func urlCause(err error) error {
	if ue, ok := err.(*url.Error); ok {
		return ue.Err
	}
	return err
}

// hostport is u's (canonical) dial address.
func hostport(u *url.URL) string {
	if u.Port() != "" {
		return u.Host
	}
	if u.Scheme == "https" {
		return net.JoinHostPort(u.Hostname(), "443")
	}
	return net.JoinHostPort(u.Hostname(), "80")
}

// FetchServerKey fetches GET /key. A 429 is waited out (Retry-After plus
// jitter) up to maxRateRetries times.
func (c *Connector) FetchServerKey(ctx context.Context, serverURL string) (keys.MachinePublic, error) {
	u, err := canonical(serverURL)
	if err != nil {
		return keys.MachinePublic{}, err
	}
	var k keys.MachinePublic
	err = c.retry(ctx, wire.KeyPath, u.Host, func() (err error) {
		k, err = c.fetchKey(ctx, u)
		return err
	})
	return k, err
}

func (c *Connector) fetchKey(ctx context.Context, u *url.URL) (keys.MachinePublic, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	keyURL := *u
	keyURL.Path = wire.KeyPath
	req := (&http.Request{Method: http.MethodGet, URL: &keyURL, Header: http.Header{}}).WithContext(ctx)
	resp, err := c.http.Do(req)
	if err != nil {
		return keys.MachinePublic{}, fmt.Errorf("control: fetching the server key: %w", err)
	}
	defer resp.Body.Close() // drop: closing a response body frees its connection; the error says nothing about the reply
	if resp.StatusCode != http.StatusOK {
		// The body read of an unexpected answer ends within ErrorBodyWait,
		// keeping what came: cancelling the request aborts it.
		defer time.AfterFunc(httpx.ErrorBodyWait, cancel).Stop()
	}
	if err := statusError(resp, http.StatusOK); err != nil {
		return keys.MachinePublic{}, err
	}
	var sk wire.ServerKey
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxKeyBody)).Decode(&sk); err != nil {
		return keys.MachinePublic{}, fmt.Errorf("control: malformed server key answer: %w", err)
	}
	if sk.MachineKey.IsZero() {
		return keys.MachinePublic{}, errors.New("control: the server offers the zero key")
	}
	return sk.MachineKey, nil
}

// rateLimitedError is a 429 answer.
type rateLimitedError struct{ after time.Duration }

func (e *rateLimitedError) Error() string {
	return fmt.Sprintf("control: rate limited by the server (Retry-After %v)", e.after)
}

// statusError returns nil for the wanted status, a *rateLimitedError for
// 429, and otherwise an *answerError quoting the start of the answer's
// body. httpx.CheckStatus reads the body and parses Retry-After; the
// policy is control's: a 429 without a usable Retry-After waits 1 s, and a
// 429's body is never read, so a server that withholds it cannot delay the
// Retry-After wait.
func statusError(resp *http.Response, want int) error {
	r := *resp
	if r.StatusCode == http.StatusTooManyRequests {
		r.Body = nil // CheckStatus reads no body when Body is nil
	}
	var se *httpx.StatusError
	if err := httpx.CheckStatus(&r, want); !errors.As(err, &se) {
		return err // nil for the wanted status; any other error passes through
	}
	switch {
	case se.Code != http.StatusTooManyRequests:
		return &answerError{se}
	case se.HasRetryAfter:
		return &rateLimitedError{se.RetryAfter}
	}
	return &rateLimitedError{time.Second} // missing or an HTTP date: wait a second
}

// answerError is an unexpected answer other than 429. It reads as control's
// errors always have, from the status and body only (a Retry-After on it
// adds nothing), and unwraps to the *httpx.StatusError.
type answerError struct{ se *httpx.StatusError }

func (e *answerError) Error() string {
	return fmt.Sprintf("control: server answered %q: %q", e.se.Status, e.se.Body)
}

func (e *answerError) Unwrap() error { return e.se }

// retry runs fn, waiting out rate-limit answers; what (the route) and host
// name the call in its log line.
func (c *Connector) retry(ctx context.Context, what, host string, fn func() error) error {
	for attempt := 0; ; attempt++ {
		err := fn()
		var rl *rateLimitedError
		if !errors.As(err, &rl) || attempt == maxRateRetries {
			return err
		}
		if rl.after > maxRetryAfter {
			return fmt.Errorf("%w: not waiting longer than %v", err, maxRetryAfter)
		}
		var b [2]byte
		if _, err := io.ReadFull(c.rand, b[:]); err != nil {
			return fmt.Errorf("control: retry jitter: %w", err)
		}
		wait := rl.after + time.Duration(binary.BigEndian.Uint16(b[:]))*maxJitter/(1<<16)
		c.logf("control: %s to %s rate limited (attempt %d of %d), retrying in %v", what, host, attempt+1, maxRateRetries+1, wait)
		if err := sleep(ctx, wait); err != nil {
			return fmt.Errorf("control: waiting to retry: %w", err)
		}
	}
}

// Client returns a ControlClient for serverURL that authenticates the
// server as serverKey. An unusable URL fails every call.
func (c *Connector) Client(serverURL string, serverKey keys.MachinePublic) core.ControlClient {
	u, err := canonical(serverURL)
	return &client{c: c, url: u, urlErr: err, key: serverKey}
}

type client struct {
	c      *Connector
	url    *url.URL
	urlErr error
	key    keys.MachinePublic // the pinned server key

	streamMu   sync.Mutex
	stream     *net.Conn      // the open stream's connection (nil: none); one-shot calls never touch it
	streamAddr netip.AddrPort // its local address; invalid when it is no ip:port
}

// StreamLocalAddr is the local address of the open map stream's
// connection: false while no stream is open, or when the connection's
// local address is no ip:port (a custom Dial), so nothing would be
// restarted on a guess.
func (cl *client) StreamLocalAddr() (netip.AddrPort, bool) {
	cl.streamMu.Lock()
	defer cl.streamMu.Unlock()
	return cl.streamAddr, cl.stream != nil && cl.streamAddr.IsValid()
}

// trackStream records conn as the open stream's connection until the
// returned func is called.
func (cl *client) trackStream(conn net.Conn) (untrack func()) {
	ap, _ := netip.ParseAddrPort(conn.LocalAddr().String()) // drop: invalid unless ip:port
	cl.streamMu.Lock()
	defer cl.streamMu.Unlock()
	cl.stream, cl.streamAddr = &conn, netaddr.UnmapAddrPort(ap)
	mine := cl.stream
	return func() {
		cl.streamMu.Lock()
		defer cl.streamMu.Unlock()
		if cl.stream == mine {
			cl.stream, cl.streamAddr = nil, netip.AddrPort{}
		}
	}
}

// validator is a response body that checks its own field limits.
type validator interface{ Validate() error }

// decode unmarshals a response body into out and checks its limits.
func decode(route string, body []byte, out validator) error {
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("control: malformed %s response: %w", route, err)
	}
	if err := out.Validate(); err != nil {
		return fmt.Errorf("control: %s response: %w", route, err)
	}
	return nil
}

// TelemetryClient is an optional interface implemented by control clients
// that can send telemetry batches over wire.RouteTelemetry.
type TelemetryClient interface {
	SendTelemetry(ctx context.Context, req wire.TelemetryRequest) (wire.TelemetryResponse, error)
}

var _ TelemetryClient = (*client)(nil)

func (cl *client) Register(ctx context.Context, req wire.RegisterRequest) (wire.RegisterResponse, error) {
	var resp wire.RegisterResponse
	err := cl.call(ctx, wire.RouteRegister, req, false, func(b []byte) error { return decode(wire.RouteRegister, b, &resp) })
	if err != nil {
		return wire.RegisterResponse{}, err
	}
	return resp, nil
}

// SendTelemetry sends a validated batch of telemetry events over RouteTelemetry.
func (cl *client) SendTelemetry(ctx context.Context, req wire.TelemetryRequest) (wire.TelemetryResponse, error) {
	if err := req.Validate(); err != nil {
		return wire.TelemetryResponse{}, fmt.Errorf("control: telemetry: %w", err)
	}
	var resp wire.TelemetryResponse
	err := cl.call(ctx, wire.RouteTelemetry, req, false, func(b []byte) error { return decode(wire.RouteTelemetry, b, &resp) })
	if err != nil {
		return wire.TelemetryResponse{}, err
	}
	return resp, nil
}

// Map makes a one-shot map call, or with req.Stream holds the stream and
// calls onNetmap for every envelope (keepalives included) until it ends.
func (cl *client) Map(ctx context.Context, req wire.MapRequest, onNetmap func(*wire.MapResponse) error) error {
	var resp *wire.MapResponse
	err := cl.call(ctx, wire.RouteMap, req, req.Stream, func(b []byte) error {
		nm := new(wire.MapResponse)
		if err := decode(wire.RouteMap, b, nm); err != nil {
			return err
		}
		if !req.Stream {
			resp = nm
			return nil
		}
		return onNetmap(nm)
	})
	if err != nil {
		return err
	}
	return onNetmap(resp) // a one-shot netmap is applied after the call closed
}

// call makes one control call; handle gets each response body (one, or
// for a stream every envelope until the stream ends). A failed handshake
// re-fetches /key: a well-formed key other than the pin is a
// ServerKeyChangedError, anything else a retryable error.
func (cl *client) call(ctx context.Context, route string, body any, stream bool, handle func([]byte) error) error {
	if cl.urlErr != nil {
		return cl.urlErr
	}
	err := cl.c.retry(ctx, route, cl.url.Host, func() error { return cl.once(ctx, route, body, stream, handle) })
	if !errors.Is(err, errHandshake) || ctx.Err() != nil {
		return err
	}
	offered, ferr := cl.c.FetchServerKey(ctx, cl.url.String())
	switch {
	case ferr != nil:
		return fmt.Errorf("%w (checking %s for a key change failed too: %v)", err, wire.KeyPath, ferr)
	case offered != cl.key:
		return core.ServerKeyChangedError{Pinned: cl.key, Offered: offered}
	}
	return fmt.Errorf("%w; the server still offers the pinned key, so this looks transient", err)
}

// once makes one connection for one call. ctx bounds all of it: its
// deadline becomes the conn's and cancelling it closes the conn.
func (cl *client) once(ctx context.Context, route string, body any, stream bool, handle func([]byte) error) error {
	msg1, finish, err := noise.Initiate(noise.ClientOptions{
		Machine: cl.c.machine, Server: tskey.ToMachine(cl.key), Prologue: []byte(wire.NoisePrologue), Rand: cl.c.rand})
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	conn, err := cl.c.dialServer(ctx, cl.url)
	if err != nil {
		return fmt.Errorf("control: dial %s: %w", cl.url.Host, err)
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	if stream {
		defer cl.trackStream(conn)()
	}
	if dl, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(dl); err != nil {
			return fmt.Errorf("control: %w", err)
		}
	}
	err = cl.exchange(conn, msg1, finish, route, body, stream, handle)
	if err != nil && ctx.Err() != nil {
		return fmt.Errorf("%w: %w", context.Cause(ctx), err)
	}
	return err
}

func (cl *client) exchange(conn net.Conn, msg1 []byte, finish func(context.Context, net.Conn) (*noise.Conn, error),
	route string, body any, stream bool, handle func([]byte) error) error {
	req := &http.Request{
		Method: http.MethodPost, URL: &url.URL{Path: wire.ControlPath}, Host: cl.url.Host,
		ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{
			"Upgrade":            {wire.UpgradeProtocol},
			"Connection":         {"Upgrade"},
			wire.HandshakeHeader: {base64.StdEncoding.EncodeToString(msg1)},
		},
	}
	if err := req.Write(conn); err != nil {
		return fmt.Errorf("control: sending the upgrade request: %w", err)
	}
	lr := &io.LimitedReader{R: conn, N: maxUpgradeAnswer}
	br := bufio.NewReader(lr)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return fmt.Errorf("control: reading the upgrade answer: %w", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		// The body read of a refusal ends within ErrorBodyWait, keeping
		// what came, even when the server holds back part of its
		// Content-Length; the conn is closed after it either way.
		_ = conn.SetReadDeadline(time.Now().Add(httpx.ErrorBodyWait)) // drop: fails only on a closed conn, and the body read then ends at once
	}
	if err := statusError(resp, http.StatusSwitchingProtocols); err != nil {
		return err
	}
	if up := resp.Header.Get("Upgrade"); !strings.EqualFold(up, wire.UpgradeProtocol) {
		return fmt.Errorf("control: the server upgraded to %q, want %q", up, wire.UpgradeProtocol)
	}
	lr.N = math.MaxInt64 // the answer is read; Noise frames bound themselves
	// msg2 may already sit in br, so Noise reads through it. The ctx is
	// handled by once, so finish never touches the conn's deadline.
	nc, err := finish(context.Background(), httpx.BufferedConn{Conn: conn, R: br})
	if err != nil {
		return fmt.Errorf("%w: %w", errHandshake, err)
	}
	defer nc.Close()
	if err := wire.WriteRequest(nc, route, body); err != nil {
		return fmt.Errorf("control: sending the %s request: %w", route, err)
	}
	for {
		r, err := wire.ReadResponse(nc)
		if err != nil {
			return fmt.Errorf("control: reading the %s response: %w", route, err)
		}
		switch {
		case r.V != wire.Version:
			return fmt.Errorf("control: the server answered with protocol version %d, want %d", r.V, wire.Version)
		case r.Route != route:
			return fmt.Errorf("control: the server answered route %q (error %q) to a %q request", r.Route, r.Error, route)
		case r.Error == wire.ErrNotAuthorized:
			return fmt.Errorf("control: %s: %w", route, core.ErrNotAuthorized)
		case r.Error != "":
			return fmt.Errorf("control: the server refused the %s request: %q", route, r.Error)
		}
		if err := handle(r.Body); err != nil || !stream {
			return err
		}
	}
}
