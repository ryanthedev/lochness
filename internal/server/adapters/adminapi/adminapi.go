package adminapi

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/kernel/strictjson"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/policy"
)

// Server is the admin API over core: every request needs
// "Authorization: Bearer <API key>" (401 otherwise, refusals logged
// through a cumulative throttle, never the key).
type Server struct {
	svc   *core.Service
	logf  func(format string, args ...any)
	now   func() time.Time
	mux   *http.ServeMux
	fails lf.Failures // refused bearer keys: attacker-driven, never recovered
	// http.Server.ErrorLog lines (TLS handshake errors once it serves
	// TLS): clients drive them.
	errorLogFails lf.Failures

	// Requests Serve is answering, so it returns only after them; closed:
	// Serve is shutting down and admits no more.
	mu     sync.Mutex
	closed bool
	active sync.WaitGroup
}

// New returns the admin API of svc; logf may be nil.
func New(svc *core.Service, logf func(format string, args ...any)) *Server {
	s := &Server{svc: svc, logf: lf.Or(logf), now: time.Now, mux: http.NewServeMux()}
	s.mux.HandleFunc("GET "+wire.AdminPathNodes, s.listNodes)
	s.mux.HandleFunc("DELETE "+wire.AdminPathNodes+"/{id}", s.nodeOp("delete", func(ctx context.Context, id uint64, _ *http.Request) error {
		return s.svc.DeleteNode(ctx, id)
	}))
	s.mux.HandleFunc("POST "+wire.AdminPathNodes+"/{id}/expire", s.nodeOp("expire", func(ctx context.Context, id uint64, _ *http.Request) error {
		return s.svc.ExpireNode(ctx, id)
	}))
	s.mux.HandleFunc("POST "+wire.AdminPathNodes+"/{id}/expiry", s.nodeOp("set expiry", s.setExpiry))
	s.mux.HandleFunc("POST "+wire.AdminPathNodes+"/{id}/tags", s.nodeOp("set tags", s.setTags))
	s.mux.HandleFunc("GET "+wire.AdminPathRoutes, s.listRoutes)
	s.mux.HandleFunc("POST "+wire.AdminPathNodes+"/{id}/routes/approve", s.nodeOp("approve routes", s.routesOp(s.svc.ApproveRoutes)))
	s.mux.HandleFunc("POST "+wire.AdminPathNodes+"/{id}/routes/revoke", s.nodeOp("revoke routes", s.routesOp(s.svc.RevokeRoutes)))
	s.mux.HandleFunc("GET "+wire.AdminPathPreAuthKeys, s.listKeys)
	s.mux.HandleFunc("POST "+wire.AdminPathPreAuthKeys, s.createKey)
	s.mux.HandleFunc("GET "+wire.AdminPathPolicy, s.getPolicy)
	s.mux.HandleFunc("PUT "+wire.AdminPathPolicy, s.setPolicy)
	s.mux.HandleFunc("POST "+wire.AdminPathPolicyCheck, s.checkPolicy)
	s.mux.HandleFunc("GET "+wire.AdminPathTelemetry, s.listTelemetry)
	return s
}

// errBadRequest marks a request the caller got wrong (400).
type errBadRequest struct{ msg string }

func (e errBadRequest) Error() string { return e.msg }

// ServeHTTP checks the bearer key, then routes.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	text, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		s.refuse(w, r, "no bearer API key")
		return
	}
	if _, err := s.svc.CheckAPIKey(r.Context(), text); errors.Is(err, core.ErrBadAPIKey) {
		s.refuse(w, r, err.Error())
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) refuse(w http.ResponseWriter, r *http.Request, why string) {
	if n, log := s.fails.Fail(); log {
		s.logf("adminapi: %s %s from %s: refused: %s (refusal %d)", r.Method, r.URL.Path, r.RemoteAddr, why, n)
	}
	w.Header().Set("WWW-Authenticate", "Bearer")
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

// fail answers an error: 400 for a bad request, a refused policy or tag
// (the body names the field) or a refused route (the body says why), 404 for an unknown node, otherwise
// 500, logged (a store failure).
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	var bad errBadRequest
	switch {
	case errors.As(err, &bad):
		http.Error(w, bad.msg, http.StatusBadRequest)
	case errors.Is(err, core.ErrInvalidPolicy), errors.Is(err, core.ErrInvalidRoute):
		http.Error(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, core.ErrNotFound):
		http.Error(w, "not found", http.StatusNotFound)
	default:
		s.logf("adminapi: %s %s: %v", r.Method, r.URL.Path, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}

// reply writes v as JSON. A failed write is the client's (it hung up).
func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v) // drop: a failed write means the client hung up; there is no one left to tell
}

func (s *Server) listNodes(w http.ResponseWriter, r *http.Request) {
	ns, err := s.svc.ListNodes(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]wire.AdminNode, len(ns))
	for i, n := range ns {
		out[i] = wire.AdminNode{ID: n.ID, Name: n.Name, Machine: n.Machine, NodeKey: n.NodeKey, Addresses: n.Addresses,
			Ephemeral: n.Ephemeral, Created: n.Created, LastSeen: n.LastSeen, KeyExpiry: n.KeyExpiry, NoExpiry: n.NoExpiry,
			Expired: s.svc.Expired(n), Tags: n.Tags}
	}
	reply(w, out)
}

// nodeOp runs op on the node the path names and answers 204.
func (s *Server) nodeOp(what string, op func(context.Context, uint64, *http.Request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
		if err != nil || id == 0 {
			s.fail(w, r, errBadRequest{fmt.Sprintf("node ID %q is not a positive integer", r.PathValue("id"))})
			return
		}
		if err := op(r.Context(), id, r); err != nil {
			s.fail(w, r, err)
			return
		}
		s.logf("adminapi: %s node %d", what, id)
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) setExpiry(ctx context.Context, id uint64, r *http.Request) error {
	var req wire.AdminSetExpiry
	if err := decode(r, &req); err != nil {
		return err
	}
	if req.Never == !req.Expiry.IsZero() {
		return errBadRequest{"give exactly one of expiry and never"}
	}
	return s.svc.SetNodeExpiry(ctx, id, req.Expiry)
}

func (s *Server) listKeys(w http.ResponseWriter, r *http.Request) {
	ks, err := s.svc.ListPreAuthKeys(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]wire.AdminPreAuthKey, len(ks))
	for i, k := range ks {
		out[i] = preAuthKey(k)
	}
	reply(w, out)
}

func preAuthKey(k core.PreAuthKey) wire.AdminPreAuthKey {
	return wire.AdminPreAuthKey{ID: k.ID, Reusable: k.Reusable, Ephemeral: k.Ephemeral, Used: k.Used, Created: k.Created, Expires: k.Expires, Tags: k.Tags}
}

func (s *Server) createKey(w http.ResponseWriter, r *http.Request) {
	var req wire.AdminCreatePreAuthKey
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	d, err := time.ParseDuration(req.Expiry)
	if err != nil || d <= 0 {
		s.fail(w, r, errBadRequest{fmt.Sprintf("expiry %q is not a positive duration", req.Expiry)})
		return
	}
	text, k, err := s.svc.CreatePreAuthKey(r.Context(), core.PreAuthKeyOptions{Reusable: req.Reusable, Ephemeral: req.Ephemeral, Expiry: d, Tags: req.Tags})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.logf("adminapi: created pre-auth key %s", k.ID)
	reply(w, wire.AdminCreatedPreAuthKey{Key: text, PreAuthKey: preAuthKey(k)})
}

func (s *Server) setTags(ctx context.Context, id uint64, r *http.Request) error {
	var req wire.AdminSetTags
	if err := decode(r, &req); err != nil {
		return err
	}
	return s.svc.SetNodeTags(ctx, id, req.Tags)
}

func (s *Server) listRoutes(w http.ResponseWriter, r *http.Request) {
	ns, err := s.svc.ListRoutes(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	reply(w, adminRoutes(ns))
}

// adminRoutes is ns as the admin API lists them.
func adminRoutes(ns []core.NodeRoutes) []wire.AdminNodeRoutes {
	out := make([]wire.AdminNodeRoutes, len(ns))
	for i, n := range ns {
		out[i] = wire.AdminNodeRoutes{ID: n.ID, Name: n.Name, Expired: n.Expired, Routes: make([]wire.AdminRoute, len(n.Routes))}
		for j, rt := range n.Routes {
			out[i].Routes[j] = wire.AdminRoute{Prefix: rt.Prefix, Advertised: rt.Advertised, Approved: rt.Approved, Primary: rt.Primary, Refused: rt.Refused}
		}
	}
	return out
}

// routesOp is a node op that reads AdminRoutes and calls change.
func (s *Server) routesOp(change func(context.Context, uint64, []netip.Prefix) error) func(context.Context, uint64, *http.Request) error {
	return func(ctx context.Context, id uint64, r *http.Request) error {
		var req wire.AdminRoutes
		if err := decode(r, &req); err != nil {
			return err
		}
		return change(ctx, id, req.Routes)
	}
}

func (s *Server) getPolicy(w http.ResponseWriter, r *http.Request) {
	doc, err := s.svc.Policy(r.Context())
	switch {
	case errors.Is(err, core.ErrNotFound):
		w.WriteHeader(http.StatusNoContent)
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(doc) // drop: a failed write means the client hung up; there is no one left to tell
}

func (s *Server) setPolicy(w http.ResponseWriter, r *http.Request) {
	doc, err := readBody(r, policy.MaxSize)
	var set core.PolicySet
	if err == nil {
		set, err = s.svc.SetPolicy(r.Context(), doc)
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.logf("adminapi: set the policy (%d bytes)", len(doc))
	reply(w, wire.AdminPolicySet{AllowsNothing: set.AllowsNothing})
}

func (s *Server) checkPolicy(w http.ResponseWriter, r *http.Request) {
	doc, err := readBody(r, policy.MaxSize)
	if err == nil {
		err = core.CheckPolicy(doc)
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listTelemetry(w http.ResponseWriter, r *http.Request) {
	qv := r.URL.Query()
	q := core.TelemetryQuery{
		Node: qv.Get("node"),
		Kind: qv.Get("kind"),
	}
	if raw := qv.Get("since"); raw != "" {
		since, err := parseSince(raw, s.now())
		if err != nil {
			s.fail(w, r, err)
			return
		}
		q.Since = since
	}
	if raw := qv.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			s.fail(w, r, errBadRequest{fmt.Sprintf("limit %q is not a positive integer", raw)})
			return
		}
		q.Limit = n
	}
	events, err := s.svc.ListTelemetry(r.Context(), q)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	reply(w, events)
}

// parseSince parses a telemetry "since" parameter as either a positive Go
// duration before now (e.g. "24h") or an RFC 3339 timestamp.
func parseSince(raw string, now time.Time) (time.Time, error) {
	if d, err := time.ParseDuration(raw); err == nil {
		if d <= 0 {
			return time.Time{}, errBadRequest{fmt.Sprintf("since %q is not a positive duration or RFC 3339 time", raw)}
		}
		return now.Add(-d), nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, errBadRequest{fmt.Sprintf("since %q is not a positive duration or RFC 3339 time", raw)}
	}
	return t, nil
}

// readBody reads a body of at most max bytes.
func readBody(r *http.Request, max int) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r.Body, int64(max)+1))
	switch {
	case err != nil:
		return nil, errBadRequest{fmt.Sprintf("reading the body: %v", err)}
	case len(data) > max:
		return nil, errBadRequest{fmt.Sprintf("body over %d bytes", max)}
	}
	return data, nil
}

// decode reads a bounded, strict JSON body into v.
func decode(r *http.Request, v any) error {
	data, err := readBody(r, wire.AdminMaxRequestSize)
	if err != nil {
		return err
	}
	if err := strictjson.Decode(data, v); err != nil {
		return errBadRequest{fmt.Sprintf("malformed body: %v", err)}
	}
	return nil
}

// ErrNotLoopback refuses a TCP admin address that is not a loopback IP
// while the server serves no TLS: API keys must not cross a network in
// clear.
var ErrNotLoopback = errors.New("the admin API listens on a non-loopback address only with TLS (serve --tls-cert); use a unix socket or a loopback address")

// Addr is a parsed admin listen address: Network "unix" with a socket
// path, "tcp" with a loopback host:port, or "tls" with an IP literal
// host:port served over TLS.
type Addr struct{ Network, Address string }

// ParseAddr parses "unix:PATH" or "HOST:PORT", refusing (ErrNotLoopback)
// a TCP host that is not a loopback IP literal, such as 0.0.0.0, ::, a
// public address or a name.
func ParseAddr(s string) (Addr, error) { return ParseListenAddr(s, false) }

// ParseListenAddr is ParseAddr, except that with withTLS (the server has
// a certificate) a non-loopback IP literal is accepted as Network "tls".
// A host name is refused either way: what it binds is not known here.
func ParseListenAddr(s string, withTLS bool) (Addr, error) {
	if p, ok := strings.CutPrefix(s, "unix:"); ok {
		if p == "" {
			return Addr{}, errors.New("unix: needs a socket path")
		}
		return Addr{"unix", p}, nil
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return Addr{}, fmt.Errorf("admin address %q: want unix:PATH or HOST:PORT: %w", s, err)
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return Addr{}, fmt.Errorf("admin address %q: port %q is not a number from 0 to 65535", s, port)
	}
	ip, err := netip.ParseAddr(host)
	switch {
	case err == nil && ip.Unmap().IsLoopback():
		return Addr{"tcp", s}, nil
	case err == nil && withTLS:
		return Addr{"tls", s}, nil
	}
	return Addr{}, fmt.Errorf("admin address %q: %w", s, ErrNotLoopback)
}

// Listen binds a. A unix socket is refused while another process
// listens on it; one left by an earlier run (a socket file nobody
// answers, nothing else) is removed first. The new socket is bound in a
// private (0700) directory beside it, made mode 0600 there and renamed
// into place, so it is never reachable with the umask's mode; closing the
// listener removes it. A socket whose bind directory's path would not
// fit in a socket address is refused before anything else (never bound
// in place, which would expose it with the umask's mode, and nothing at
// the path is probed or removed). A "tls" address is served with
// cfg, which it needs.
func Listen(a Addr, cfg *tls.Config) (net.Listener, error) {
	switch a.Network {
	case "tcp":
		if _, err := ParseAddr(a.Address); err != nil { // never bind a non-loopback address in clear, however a was made
			return nil, err
		}
		return net.Listen("tcp", a.Address)
	case "tls":
		if _, err := ParseListenAddr(a.Address, true); err != nil || cfg == nil {
			return nil, fmt.Errorf("admin address %s: %w", a.Address, cmp.Or(err, ErrNotLoopback))
		}
		ln, err := net.Listen("tcp", a.Address)
		if err != nil {
			return nil, err
		}
		return tls.NewListener(ln, cfg), nil
	}
	// The length is checked first, so an over-long path never touches the
	// filesystem (no probe, no stale-socket removal).
	if n := max(len(a.Address), len(filepath.Dir(a.Address))+len(bindSuffix)); n > maxSocketPath {
		return nil, fmt.Errorf("admin socket %s (%d bytes): binding it needs a %d-byte path, over the %d-byte socket path limit "+
			"(its directory may be at most %d bytes); use a shorter --state, or a shorter --admin-listen unix:PATH",
			a.Address, len(a.Address), n, maxSocketPath, maxSocketPath-len(bindSuffix))
	}
	if c, err := net.Dial("unix", a.Address); err == nil {
		c.Close() // drop: a probe connection; the refusal below is the result
		return nil, fmt.Errorf("admin socket %s: another process is listening there", a.Address)
	}
	if fi, err := os.Lstat(a.Address); err == nil {
		if fi.Mode().Type() != fs.ModeSocket {
			return nil, fmt.Errorf("admin socket %s: the path exists and is not a socket; move it aside", a.Address)
		}
		if err := removeFile(a.Address); err != nil {
			return nil, fmt.Errorf("removing the stale admin socket %s: %w", a.Address, err)
		}
	}
	dir, err := mkdirTemp(filepath.Dir(a.Address), bindDirPrefix+"*")
	if err != nil {
		return nil, fmt.Errorf("admin socket %s: %w", a.Address, err)
	}
	ln, err := bindPrivate(filepath.Join(dir, "s"), a.Address)
	if rerr := removeFile(dir); rerr != nil {
		err = errors.Join(err, fmt.Errorf("removing the bind directory %s: %w", dir, rerr))
		if ln != nil {
			ln.Close()
			ln = nil
		}
	}
	if err != nil {
		return nil, fmt.Errorf("admin socket %s: %w", a.Address, err)
	}
	return ln, nil
}

// bindDirPrefix names Listen's private bind directory (short: socket
// addresses are limited); bindSuffix is the longest the bind directory
// and socket add to the final socket's directory; maxSocketPath is the
// longest socket path.
const (
	bindDirPrefix = ".adm-"
	bindSuffix    = "/" + bindDirPrefix + "4294967295/s"
	maxSocketPath = len(syscall.RawSockaddrUnix{}.Path) - 1
)

// bindPrivate listens on tmp (in a private directory), makes it 0600
// and renames it to path.
func bindPrivate(tmp, path string) (net.Listener, error) {
	ln, err := net.Listen("unix", tmp)
	if err != nil {
		return nil, err
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false) // the socket moves; unixListener.Close removes it
	err = chmodFile(tmp, 0o600)
	if err == nil {
		err = renameFile(tmp, path)
	}
	if err != nil {
		ln.Close()
		return nil, errors.Join(err, removeIfThere(tmp))
	}
	return &unixListener{Listener: ln, path: path}, nil
}

// removeIfThere removes path, which may be gone already.
func removeIfThere(path string) error {
	if err := removeFile(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// unixListener is the admin socket's listener: Close also removes the
// socket file.
type unixListener struct {
	net.Listener
	path string
	once sync.Once
	err  error
}

// Addr is the socket's final path (the embedded listener was bound at
// the temporary one).
func (l *unixListener) Addr() net.Addr { return &net.UnixAddr{Name: l.path, Net: "unix"} }

func (l *unixListener) Close() error {
	l.once.Do(func() { l.err = errors.Join(l.Listener.Close(), removeIfThere(l.path)) })
	return l.err
}

// File operations of Listen; tests make them fail.
var (
	removeFile = os.Remove
	chmodFile  = os.Chmod
	renameFile = os.Rename
	mkdirTemp  = os.MkdirTemp
)

// Serve serves the admin API on ln until ctx is done (nil) or ln fails.
// On return every request it admitted has finished (http.Server.Close
// does not wait for handlers), so the caller may close the store; a
// request that arrives during the shutdown gets 503 without reaching the
// service. Serve may be called once.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	hs := &http.Server{Handler: http.HandlerFunc(s.tracked), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: time.Minute,
		BaseContext: func(net.Listener) context.Context { return ctx },
		ErrorLog:    log.New(lf.ThrottledWriter(s.logf, &s.errorLogFails), "adminapi: ", 0)}
	defer context.AfterFunc(ctx, func() { hs.Close() })()
	err := hs.Serve(ln)
	hs.Close()
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	serveDraining()
	s.active.Wait()
	if !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("adminapi: %w", err)
	}
	return nil
}

// serveDraining runs when Serve starts waiting for its requests (a test
// hook).
var serveDraining = func() {}

// tracked is ServeHTTP for a request Serve counts.
func (s *Server) tracked(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		http.Error(w, "shutting down", http.StatusServiceUnavailable)
		return
	}
	s.active.Add(1)
	s.mu.Unlock()
	defer s.active.Done()
	s.ServeHTTP(w, r)
}
