package ipc

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"os/user"
	"slices"
	"strconv"
	"sync"
	"syscall"

	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
)

// access is who may use the local API: root, the daemon's own user (a
// rootless daemon, as in tests; the socket is its own anyway, as
// Tailscale's ipnauth allows) and, when the socket has a group, the
// group's members.
type access struct {
	euid  uint32
	group string // the socket group's name; "" with gid -1
	gid   int    // -1: no group
}

// check returns nil if uid may use the local API, else an error starting
// "permission denied".
func (a *access) check(uid uint32) error {
	if uid == 0 || uid == a.euid {
		return nil
	}
	if a.gid < 0 {
		return fmt.Errorf("permission denied: uid %d is not root, and the socket has no group (lochnessd --socket-group)", uid)
	}
	ok, err := ops.inGroup(uid, a.gid)
	if err != nil {
		return fmt.Errorf("permission denied: uid %d: cannot read its groups: %v", uid, err)
	}
	if !ok {
		return fmt.Errorf("permission denied: uid %d is not root and not in group %s (add the user to %[2]s, or use sudo)", uid, a.group)
	}
	return nil
}

// peerConn is an accepted connection with its peer's uid, read once at
// accept time.
type peerConn struct {
	net.Conn
	uid     uint32
	credErr error
	access  *access
}

// authorize is the access decision for this connection; a nil peerConn
// (a connection that did not come from Listen's listener) is refused.
func (pc *peerConn) authorize() error {
	switch {
	case pc == nil:
		return errors.New("permission denied: not a lochnessd local API connection")
	case pc.credErr != nil:
		return fmt.Errorf("permission denied: cannot read the peer's credentials: %v", pc.credErr)
	}
	return pc.access.check(pc.uid)
}

type peerKey struct{}

// rootOnly allows a request only from root: uid 0 by the connection's
// peer credentials, not the daemon's own euid (so neither a socket group
// member nor a rootless daemon's own user qualifies). Turning on a
// service that starts shells as local users is root's choice alone
// (plan 8 M3). A request not from Listen's listener is refused.
func rootOnly(r *http.Request) error {
	pc, _ := r.Context().Value(peerKey{}).(*peerConn)
	switch {
	case pc == nil || pc.credErr != nil:
		return errors.New("permission denied: only root may change SSH settings, and the caller's uid is unknown")
	case pc.uid != 0:
		return fmt.Errorf("permission denied: only root may change SSH settings (uid %d; use sudo lochness up --ssh ...)", pc.uid)
	}
	return nil
}

// guard answers 403 to a request whose connection may not use the API,
// and logs the refusal through d.
func guard(h http.Handler, d *denials) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pc, _ := r.Context().Value(peerKey{}).(*peerConn)
		if err := pc.authorize(); err != nil {
			d.log(pc, err)
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// maxDeniedUIDs caps the per-uid denial throttles; denials of further
// uids share the throttle of callers with no known uid.
const maxDeniedUIDs = 1024

// denials logs refused callers, each uid through its own cumulative
// throttle (callers drive them, so a success never resets one:
// docs/errors-and-logging.md section 5). The line names the uid and the
// reason, never the request.
type denials struct {
	logf lf.Func

	mu    sync.Mutex
	byUID map[uint32]*lf.Failures
	other lf.Failures // callers with no known uid, and uids past the cap
}

func (d *denials) log(pc *peerConn, err error) {
	who, f := "a caller", &d.other
	if pc != nil && pc.credErr == nil {
		who, f = fmt.Sprintf("uid %d", pc.uid), d.forUID(pc.uid)
	}
	if n, log := f.Fail(); log {
		d.logf("local API: %s denied: %v (denial %d)", who, err, n)
	}
}

// forUID is uid's throttle, made on its first denial.
func (d *denials) forUID(uid uint32) *lf.Failures {
	d.mu.Lock()
	defer d.mu.Unlock()
	if f, ok := d.byUID[uid]; ok {
		return f
	}
	if len(d.byUID) >= maxDeniedUIDs {
		return &d.other
	}
	if d.byUID == nil {
		d.byUID = make(map[uint32]*lf.Failures)
	}
	f := new(lf.Failures)
	d.byUID[uid] = f
	return f
}

// peerUID reads the uid of the process at the other end of a unix socket
// connection (sockUID: SO_PEERCRED on Linux, LOCAL_PEERCRED on macOS).
func peerUID(c net.Conn) (uint32, error) {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return 0, fmt.Errorf("a %T is not a socket", c)
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var uid uint32
	var uerr error
	if err := rc.Control(func(fd uintptr) { uid, uerr = sockUID(int(fd)) }); err != nil {
		return 0, err
	}
	return uid, uerr
}

// inGroup reports whether the user uid is a member of group gid (primary
// or supplementary). On Linux with CGO_ENABLED=0, os/user reads only
// /etc/passwd and /etc/group (no NSS); on macOS it asks libc.
func inGroup(uid uint32, gid int) (bool, error) {
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return false, err
	}
	ids, err := u.GroupIds()
	return slices.Contains(ids, strconv.Itoa(gid)), err
}
