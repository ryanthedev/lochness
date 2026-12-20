package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/kernel/strictjson"
	"github.com/ryanthedev/lochness/internal/node/core"
)

// Backend is what the local API drives: the node core's *core.Backend.
type Backend interface {
	Up(ctx context.Context, p core.Prefs) error
	Down(ctx context.Context) error
	Status() localapi.Status
	// Ping pings the peer target names once (core.Backend.Ping).
	Ping(ctx context.Context, target string) (localapi.PingResult, error)
}

// Options configure Listen, Serve and Handler (the last two use only
// Logf and FilterStats).
type Options struct {
	// Group is the socket's group: the socket is 0660 and owned by it, and
	// its members may use the local API. "" means no group (0600). A group
	// that cannot be looked up falls back to 0600 with a warning on Logf.
	Group string
	// Logf gets the startup warning, cleanup failures, denied callers,
	// failed up and down calls and net/http's own errors; never a request
	// body. nil discards.
	Logf func(format string, args ...any)
	// FilterStats, when set, adds the packet filter's counters to every
	// status the local API returns (localapi.Status.Filter).
	FilterStats func() localapi.FilterStats
}

// ops are the OS calls Listen, Accept and the access check make; tests
// replace them.
var ops = struct {
	dial        func(network, addr string) (net.Conn, error)
	lstat       func(name string) (fs.FileInfo, error)
	mkdirTemp   func(dir, pattern string) (string, error)
	listen      func(network, addr string) (net.Listener, error)
	chmod       func(name string, mode fs.FileMode) error
	chown       func(name string, uid, gid int) error
	rename      func(oldpath, newpath string) error
	removeAll   func(path string) error
	remove      func(path string) error
	lookupGroup func(name string) (*user.Group, error)
	geteuid     func() int
	peerUID     func(c net.Conn) (uint32, error)
	inGroup     func(uid uint32, gid int) (bool, error)
}{net.Dial, os.Lstat, os.MkdirTemp, net.Listen, os.Chmod, os.Chown, os.Rename, os.RemoveAll, os.Remove,
	user.LookupGroup, os.Geteuid, peerUID, inGroup}

// Listen returns a listener on the unix socket path for root, this
// process's user and, with opts.Group, that group's members: mode 0600
// owned by the daemon's euid, or 0660 with the group as its group. The
// socket is bound inside a fresh 0700 directory, chowned and chmodded
// there and only then renamed into place, so no other user can connect
// while its mode is still the umask's. A live socket at path (another
// lochnessd) is refused; a stale one is replaced; anything else at path is
// refused. Closing the listener removes the socket.
//
// The file mode is the first gate; Serve checks each connection's peer
// credentials as well (see access).
func Listen(path string, opts Options) (net.Listener, error) {
	logf := lf.Or(opts.Logf)
	if c, err := ops.dial("unix", path); err == nil {
		c.Close()
		return nil, fmt.Errorf("ipc: %s: another lochnessd is listening there", path)
	}
	if fi, err := ops.lstat(path); err == nil && fi.Mode().Type() != fs.ModeSocket {
		return nil, fmt.Errorf("ipc: %s exists and is not a socket; move it aside", path)
	}
	acc := access{euid: uint32(ops.geteuid()), gid: -1}
	mode := fs.FileMode(0o600)
	if opts.Group != "" {
		if name, gid, err := socketGroup(opts.Group); err != nil {
			logf("warning: socket group %q: %v; the local API socket is 0600, for root and this daemon's user only", opts.Group, err)
		} else {
			acc.group, acc.gid, mode = name, gid, 0o660
		}
	}
	dir, err := ops.mkdirTemp(filepath.Dir(path), ".lochnessd-sock-*")
	if err != nil {
		return nil, fmt.Errorf("ipc: %w", err)
	}
	defer func() {
		if err := ops.removeAll(dir); err != nil {
			logf("local API: removing the socket's bind directory %s: %v", dir, err)
		}
	}()
	tmp := filepath.Join(dir, "s")
	ln, err := ops.listen("unix", tmp)
	if err != nil {
		return nil, fmt.Errorf("ipc: %w", err)
	}
	if err := prepare(tmp, acc, mode); err != nil {
		ln.Close()
		return nil, err
	}
	if err := ops.rename(tmp, path); err != nil {
		ln.Close()
		return nil, fmt.Errorf("ipc: %w", err)
	}
	return &listener{Listener: ln, path: path, access: acc}, nil
}

// socketGroup resolves a group name to its name and numeric gid.
func socketGroup(name string) (string, int, error) {
	g, err := ops.lookupGroup(name)
	if err != nil {
		return "", 0, err
	}
	gid, err := strconv.Atoi(g.Gid)
	return g.Name, gid, err
}

// prepare gives the bound socket its group and mode.
func prepare(tmp string, acc access, mode fs.FileMode) error {
	if acc.gid >= 0 {
		if err := ops.chown(tmp, -1, acc.gid); err != nil {
			return fmt.Errorf("ipc: giving the socket to group %s: %w (lochnessd must run as root or as a member of %[1]s; --socket-group \"\" makes a 0600 socket)", acc.group, err)
		}
	}
	if err := ops.chmod(tmp, mode); err != nil {
		return fmt.Errorf("ipc: %w", err)
	}
	return nil
}

// listener removes its socket file on Close and tags each accepted
// connection with its peer's uid.
type listener struct {
	net.Listener
	path   string
	access access

	closeOnce sync.Once
	closeErr  error
}

func (l *listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	uid, err := ops.peerUID(c)
	return &peerConn{Conn: c, uid: uid, credErr: err, access: &l.access}, nil
}

// Close closes the listener and removes its socket file, once: every
// call returns the first one's error. Serve's http.Server closes the
// listener first and drops that error, so the owner's own Close (the
// daemon's, which logs it) still sees a failed removal. A socket that is
// already gone is no error.
func (l *listener) Close() error {
	l.closeOnce.Do(func() {
		l.closeErr = l.Listener.Close()
		if err := ops.remove(l.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			l.closeErr = errors.Join(l.closeErr, fmt.Errorf("ipc: removing the socket: %w", err))
		}
	})
	return l.closeErr
}

// Serve answers the local API on ln until ctx ends. Each request is
// checked against its connection's peer credentials first; a connection
// that did not come from Listen's listener is refused, and each refusal
// is logged (through a per-uid throttle) on opts.Logf. Request bodies
// (the auth key travels in /up) are never logged.
func Serve(ctx context.Context, ln net.Listener, b Backend, opts Options) error {
	logf := lf.Or(opts.Logf)
	d := &denials{logf: logf}
	srv := &http.Server{
		Handler:           guard(handler(b, opts, d), d),
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          log.New(lf.Writer(logf), "local API: ", 0),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			pc, _ := c.(*peerConn)
			return context.WithValue(ctx, peerKey{}, pc)
		},
	}
	defer context.AfterFunc(ctx, func() {
		_ = srv.Close() // drop: its only error is ln's Close, which ln's owner gets again from its own Close
	})()
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("ipc: %w", err)
	}
	return nil
}

// Handler is the local API: POST /up, POST /down, GET /status, POST
// /ping (a failed ping is a 200 whose PingResult.Error says why). A failed
// up or down is logged on opts.Logf with its error only, never the
// request (an up request holds the auth key). An up that sets any SSH
// setting is refused (403) unless its caller is root (rootOnly).
func Handler(b Backend, opts Options) http.Handler {
	return handler(b, opts, &denials{logf: lf.Or(opts.Logf)})
}

// handler is Handler logging its refusals through d (Serve shares d
// with guard: one throttle per uid).
func handler(b Backend, opts Options, d *denials) http.Handler {
	logf := lf.Or(opts.Logf)
	status := func() localapi.Status {
		st := b.Status()
		if opts.FilterStats != nil {
			fs := opts.FilterStats()
			st.Filter = &fs
		}
		return st
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+localapi.PathUp, func(w http.ResponseWriter, r *http.Request) {
		var req localapi.UpRequest
		if err := decode(w, r, &req); err != nil {
			http.Error(w, "malformed up request: "+err.Error(), http.StatusBadRequest)
			return
		}
		if req.ChangesSSH() {
			if err := rootOnly(r); err != nil {
				pc, _ := r.Context().Value(peerKey{}).(*peerConn)
				d.log(pc, err)
				http.Error(w, err.Error(), http.StatusForbidden)
				return
			}
		}
		err := b.Up(r.Context(), core.Prefs{ServerURL: req.ServerURL, ServerKey: req.ServerKey, AuthKey: req.AuthKey, Hostname: req.Hostname,
			ForceReauth: req.ForceReauth, TLSCA: req.TLSCA, SystemRoots: req.TLSCASystem,
			AdvertiseRoutes: req.AdvertiseRoutes, AcceptRoutes: req.AcceptRoutes, SNATSubnetRoutes: req.SNATSubnetRoutes,
			AdvertiseExitNode: req.AdvertiseExitNode, ExitNode: req.ExitNode, ExitNodeAllowLAN: req.ExitNodeAllowLAN,
			SSH: req.SSH, SSHUsers: req.SSHUsers, SSHAllowRoot: req.SSHAllowRoot, SSHAllowSFTP: req.SSHAllowSFTP})
		resp := localapi.UpResponse{Status: status()}
		if err != nil {
			logf("local API: up failed: %v", err)
			resp.Error, resp.ErrorKind = err.Error(), errorKind(err)
		}
		reply(w, resp)
	})
	mux.HandleFunc("POST "+localapi.PathDown, func(w http.ResponseWriter, r *http.Request) {
		if err := b.Down(r.Context()); err != nil {
			logf("local API: down failed: %v", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		reply(w, status())
	})
	mux.HandleFunc("GET "+localapi.PathStatus, func(w http.ResponseWriter, r *http.Request) { reply(w, status()) })
	mux.HandleFunc("POST "+localapi.PathPing, func(w http.ResponseWriter, r *http.Request) {
		var req localapi.PingRequest
		if err := decode(w, r, &req); err != nil {
			http.Error(w, "malformed ping request: "+err.Error(), http.StatusBadRequest)
			return
		}
		if req.TimeoutMS < 0 {
			http.Error(w, "malformed ping request: negative timeout_ms", http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), pingTimeout(req.TimeoutMS))
		defer cancel()
		res, err := b.Ping(ctx, req.Target)
		if err != nil {
			res.Error = err.Error()
		}
		reply(w, res)
	})
	return mux
}

// pingTimeout is a ping request's wait for the pong: ms milliseconds (0:
// localapi.DefaultPingTimeout), at most localapi.MaxPingTimeout.
func pingTimeout(ms int64) time.Duration {
	if ms == 0 {
		return localapi.DefaultPingTimeout
	}
	return time.Duration(min(ms, localapi.MaxPingTimeout.Milliseconds())) * time.Millisecond
}

func errorKind(err error) string {
	switch {
	case errors.Is(err, core.ErrServerChanged):
		return localapi.ErrorKindServerChanged
	case errors.Is(err, core.ErrNeedAuthKey):
		return localapi.ErrorKindNeedsAuthKey
	case errors.Is(err, core.ErrServerKeyChanged):
		return localapi.ErrorKindServerKeyChanged
	case errors.Is(err, core.ErrNoSubnetRouter), errors.Is(err, core.ErrExitNodeConflict), errors.Is(err, core.ErrNoSSH):
		return localapi.ErrorKindUsage
	}
	return ""
}

// decode reads one JSON object of at most localapi.MaxRequestSize bytes,
// with no unknown fields and nothing but white space after it (a stray
// '}' or ']' included).
func decode(w http.ResponseWriter, r *http.Request, v any) error {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, localapi.MaxRequestSize))
	if err != nil {
		return err
	}
	if err := strictjson.Decode(body, v); errors.Is(err, strictjson.ErrTrailing) {
		return errors.New("data after the request")
	} else if err != nil {
		return err
	}
	return nil
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v) // drop: the client is gone if this fails
}
