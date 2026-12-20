package core

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// Mesh SSH (plan 8): the node's own SSH settings, the SSH service port
// and the authorizer the service asks. The server grants SSH per peer
// (wire.MapResponse.SSH); the node allows a caller only when, at that
// moment, all of these hold:
//   - SSH runs: root enabled it here (SSHSettings), the daemon can serve
//     it (SSHDeps.Capable) and a netmap of the current server is in force
//     (none before the first, after Down, after a server or server key
//     change);
//   - the source address is exactly one of a single peer's own addresses
//     (never a route or an exit node's traffic), inside the netmap's
//     overlay prefixes, not the node's own, and that peer is neither
//     imported from a linked network nor expired, and holds a grant;
//   - the user is in the grant and in the node's own user list, and is
//     root (by name or by uid 0) only with AllowRoot;
//   - for a new session: the control stream showed life (a netmap or a
//     keepalive) within StreamTimeout, and, while the stream is not
//     open, the peer's key has not expired by the node's clock.

// SSHPort is the port SSH is served on, inside the tunnel.
const SSHPort = 22

// importedIDBase is where the IDs of nodes imported from linked networks
// start: the server's policy.ImportedIDBase (a node core cannot import
// the server's packages). Such a peer never gets SSH.
const importedIDBase = 1 << 62

// SessionID names one SSH session of the SSH service.
type SessionID uint64

// PeerInfo is the peer a caller is: its ID, name and node key
// (keys.NodePublic.String).
type PeerInfo struct {
	ID      int64
	Name    string
	NodeKey string
}

// Decision is Authorize's answer: whether the user may log in, as which
// peer, and whether sftp is allowed (the grant's and the node's).
type Decision struct {
	Allow bool
	Peer  PeerInfo
	SFTP  bool
}

// ActiveSession is a live SSH session as the service reports it to
// Recheck: what Authorize allowed it as.
type ActiveSession struct {
	ID      SessionID
	Src     netip.AddrPort
	User    string
	SFTP    bool
	NodeKey string
}

// SSHAuthorizer is what the SSH service asks (the Backend implements
// it). AllowPeer decides a TCP connection at accept, before any SSH byte:
// src is a peer allowed at least one user. Authorize decides a login as
// user. Recheck returns the sessions of active that are no longer
// allowed as they were (grant, peer, node key, user or sftp gone, SSH
// stopped, Down, a server change); the service closes them. Liveness
// and key expiry refuse new sessions only.
type SSHAuthorizer interface {
	AllowPeer(src netip.AddrPort) (PeerInfo, bool)
	Authorize(src netip.AddrPort, user string) Decision
	Recheck(active []ActiveSession) []SessionID
}

// HostKeyProvider gives the node's SSH host public keys ("TYPE BASE64",
// wire.CheckSSHHostKeys), sent to the server on every map request while
// SSH is enabled.
type HostKeyProvider interface {
	HostKeys() []string
}

// SSHSettings are the node's own SSH settings, which only root changes
// (lochness up --ssh, --ssh-users, --ssh-allow-root, --ssh-allow-sftp).
// Users are the local users a grant may name; none allows nobody.
type SSHSettings struct {
	Enabled   bool
	Users     []string
	AllowRoot bool
	AllowSFTP bool
}

// Check reports the first invalid user: each must pass
// wire.CheckSSHUser, none twice, at most wire.MaxSSHUsers.
func (s SSHSettings) Check() error {
	if len(s.Users) > wire.MaxSSHUsers {
		return fmt.Errorf("%d SSH users, at most %d allowed", len(s.Users), wire.MaxSSHUsers)
	}
	for i, u := range s.Users {
		if err := wire.CheckSSHUser(u); err != nil {
			return fmt.Errorf("SSH user %d: %w", i, err)
		}
		if slices.Contains(s.Users[:i], u) {
			return fmt.Errorf("SSH user %q is listed twice", u)
		}
	}
	return nil
}

func (s SSHSettings) equal(t SSHSettings) bool {
	return s.Enabled == t.Enabled && slices.Equal(s.Users, t.Users) && s.AllowRoot == t.AllowRoot && s.AllowSFTP == t.AllowSFTP
}

// SSHStore keeps SSHSettings. Load of a store that holds none yet
// returns the zero settings (SSH off).
type SSHStore interface {
	LoadSSH(ctx context.Context) (SSHSettings, error)
	SaveSSH(ctx context.Context, s SSHSettings) error
}

// SSHService serves SSH on mesh port SSHPort. Start opens it (only then
// does the filter admit SYNs to the port); Stop closes it and every
// session, so mesh port 22 goes to the OS again; Recheck has the service
// re-check its sessions now (SSHAuthorizer.Recheck). The Backend calls
// them under its apply lock, one at a time.
type SSHService interface {
	Start() error
	Stop()
	Recheck()
}

// SSHDeps are the Backend's SSH ports.
type SSHDeps struct {
	// Store keeps the settings; nil = this node has no SSH (an Up that
	// sets any SSH setting fails with ErrNoSSH).
	Store SSHStore
	// Capable: the daemon runs as root on an OS TUN, so it can serve SSH
	// (and switch users); else turning SSH on fails with ErrNoSSH.
	Capable bool
	// Service serves SSH; nil = none (no SSH server here yet): SSH never
	// serves, and no SYN to port 22 is ever admitted for it.
	Service SSHService
	// HostKeys are sent on map requests; nil = none.
	HostKeys HostKeyProvider
	// LookupUID resolves a local user name to its uid, for the root
	// check; nil = every login is refused.
	LookupUID func(user string) (uint32, error)
	// HostSSHD reports whether a host sshd listens on port 22 (a status
	// warning while SSH is on); nil = never.
	HostSSHD func() bool
	// ServeFailure is why the started service cannot accept connections
	// now ("" while it can: a status warning); nil = never fails.
	ServeFailure func() string
}

// ErrNoSSH is matched by Up's error when it sets SSH settings this node
// cannot have (a usage error at lochness up).
var ErrNoSSH = errors.New("this node cannot serve SSH: lochnessd must run as root with an OS TUN (not --tun=userspace)")

// sshState is the Backend's SSH state, under Backend.mu.
type sshState struct {
	set SSHSettings // as Up last loaded and saved them
	// nm is the netmap SSH decisions read: the latest received from the
	// current server (set before it is applied, so a revocation counts
	// at once); nil before the first, after Down and after a server or
	// server key change.
	nm       *wire.MapResponse
	life     time.Time // the control stream's last envelope (netmap or keepalive)
	stream   *run      // the run whose map stream is open now; nil while none is
	serving  bool      // the service was started and not stopped since
	startErr string    // the service's last Start failure ("" none)
	note     string    // why SSH was turned off on a server change, until Up sets --ssh
	keysErr  string    // the provider's last invalid host keys, as logged
}

// sshView is what SSH decisions read, copied at one moment.
type sshView struct {
	nm       *wire.MapResponse
	self     keys.NodePublic
	set      SSHSettings
	runs     bool // enabled, capable and a netmap in force
	now      time.Time
	life     time.Time
	streamUp bool
	lookup   func(string) (uint32, error)
}

// sshView copies the SSH state.
func (b *Backend) sshView() sshView {
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.ssh
	return sshView{nm: st.nm, self: b.d.Identity.NodePublic(), set: st.set, runs: st.set.Enabled && b.d.SSH.Capable && st.nm != nil,
		now: b.d.Clock.Now(), life: st.life, streamUp: st.stream != nil, lookup: b.d.SSH.LookupUID}
}

// AllowPeer implements SSHAuthorizer.
func (b *Backend) AllowPeer(src netip.AddrPort) (PeerInfo, bool) { return b.sshView().allowPeer(src) }

// Authorize implements SSHAuthorizer.
func (b *Backend) Authorize(src netip.AddrPort, user string) Decision {
	return b.sshView().authorize(src, user, true)
}

// Recheck implements SSHAuthorizer.
func (b *Backend) Recheck(active []ActiveSession) []SessionID { return b.sshView().recheck(active) }

var _ SSHAuthorizer = (*Backend)(nil)

// peer is the netmap peer that src is, with its grant: the one peer
// whose own addresses hold src exactly (never a route), src inside the
// overlay prefixes and not the node's own, the peer neither imported,
// nor expired, nor holding the node's key. ok is false for anything
// else, an address two peers claim included.
func (v sshView) peer(src netip.Addr) (wire.Node, wire.SSHGrant, bool) {
	a := src.Unmap()
	if v.nm == nil || !a.IsValid() || !slices.ContainsFunc(v.nm.OverlayPrefixes, func(p netip.Prefix) bool { return p.Contains(a) }) {
		return wire.Node{}, wire.SSHGrant{}, false
	}
	host := netip.PrefixFrom(a, a.BitLen())
	if slices.Contains(v.nm.Self.Addresses, host) {
		return wire.Node{}, wire.SSHGrant{}, false
	}
	var owner *wire.Node
	for i := range v.nm.Peers {
		if slices.Contains(v.nm.Peers[i].Addresses, host) {
			if owner != nil {
				return wire.Node{}, wire.SSHGrant{}, false // two peers claim it
			}
			owner = &v.nm.Peers[i]
		}
	}
	if owner == nil || owner.ID == 0 || owner.ID >= importedIDBase || owner.Expired || owner.NodeKey == v.self {
		return wire.Node{}, wire.SSHGrant{}, false
	}
	i := slices.IndexFunc(v.nm.SSH, func(g wire.SSHGrant) bool { return g.PeerID == int64(owner.ID) })
	if i < 0 {
		return wire.Node{}, wire.SSHGrant{}, false
	}
	return *owner, v.nm.SSH[i], true
}

// admit is src's peer and grant while SSH runs; fresh (a new session)
// also needs a live control stream (life within StreamTimeout) and,
// while the stream is not open, the peer's key unexpired by the node's
// clock (expired at KeyExpiry itself).
func (v sshView) admit(src netip.Addr, fresh bool) (wire.Node, wire.SSHGrant, bool) {
	if !v.runs {
		return wire.Node{}, wire.SSHGrant{}, false
	}
	p, g, ok := v.peer(src)
	if !ok || fresh && (v.life.IsZero() || v.now.Sub(v.life) > StreamTimeout ||
		!v.streamUp && !p.KeyExpiry.IsZero() && !v.now.Before(p.KeyExpiry)) {
		return wire.Node{}, wire.SSHGrant{}, false
	}
	return p, g, true
}

// userAllowed reports whether g and the node's own list both name user,
// and, for root by name, whether root is allowed here.
func (v sshView) userAllowed(g wire.SSHGrant, user string) bool {
	return slices.Contains(g.Users, user) && slices.Contains(v.set.Users, user) && (user != "root" || v.set.AllowRoot)
}

func (v sshView) allowPeer(src netip.AddrPort) (PeerInfo, bool) {
	p, g, ok := v.admit(src.Addr(), true)
	if !ok || !slices.ContainsFunc(g.Users, func(u string) bool { return v.userAllowed(g, u) }) {
		return PeerInfo{}, false
	}
	return peerInfo(p), true
}

// authorize decides user from src (fresh: a new session); root, by uid
// 0 after the lookup, needs AllowRoot, and a user the lookup cannot
// resolve is refused.
func (v sshView) authorize(src netip.AddrPort, user string, fresh bool) Decision {
	p, g, ok := v.admit(src.Addr(), fresh)
	if !ok || !v.userAllowed(g, user) || v.lookup == nil {
		return Decision{}
	}
	if uid, err := v.lookup(user); err != nil || uid == 0 && !v.set.AllowRoot {
		return Decision{}
	}
	return Decision{Allow: true, Peer: peerInfo(p), SFTP: g.SFTP && v.set.AllowSFTP}
}

// recheck is the sessions of active no longer allowed as they were:
// refused now (liveness aside), as another node key, or with sftp lost.
func (v sshView) recheck(active []ActiveSession) []SessionID {
	var out []SessionID
	for _, s := range active {
		d := v.authorize(s.Src, s.User, false)
		if !d.Allow || d.Peer.NodeKey != s.NodeKey || s.SFTP && !d.SFTP {
			out = append(out, s.ID)
		}
	}
	return out
}

func peerInfo(p wire.Node) PeerInfo {
	return PeerInfo{ID: int64(p.ID), Name: p.Name, NodeKey: p.NodeKey.String()}
}

// admitted are the addresses of the peers SSH lets in by the netmap and
// the settings (allowPeer without the liveness checks: those refuse at
// accept), sorted: FilterSpec.SSHFrom. Only while v.runs.
func (v sshView) admitted() []netip.Addr {
	var out []netip.Addr
	for _, p := range v.nm.Peers {
		for _, a := range p.Addresses {
			if q, g, ok := v.admit(a.Addr(), false); ok && q.ID == p.ID && slices.ContainsFunc(g.Users, func(u string) bool { return v.userAllowed(g, u) }) {
				out = append(out, a.Addr())
			}
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out
}

// sshPrefs resolves p's SSH settings against the stored ones, checks
// them, turns SSH off on a server change unless p turns it on (T1: a
// new server must not inherit a shell service) and saves a change. off
// reports that turn-off, changed any change saved.
func (b *Backend) sshPrefs(ctx context.Context, p Prefs, serverChanged bool) (set SSHSettings, off, changed bool, err error) {
	given := p.SSH != nil || p.SSHUsers != nil || p.SSHAllowRoot != nil || p.SSHAllowSFTP != nil
	store := b.d.SSH.Store
	switch {
	case store == nil && given, p.SSH != nil && *p.SSH && !b.d.SSH.Capable:
		return SSHSettings{}, false, false, fmt.Errorf("backend: SSH: %w", ErrNoSSH)
	case store == nil:
		return SSHSettings{}, false, false, nil
	}
	old, err := store.LoadSSH(ctx)
	if err != nil {
		return SSHSettings{}, false, false, fmt.Errorf("backend: loading the SSH settings: %w", err)
	}
	set = old
	set.Users = slices.Clone(old.Users)
	if p.SSH != nil {
		set.Enabled = *p.SSH
	}
	if p.SSHUsers != nil {
		set.Users = slices.Clone(p.SSHUsers)
	}
	if p.SSHAllowRoot != nil {
		set.AllowRoot = *p.SSHAllowRoot
	}
	if p.SSHAllowSFTP != nil {
		set.AllowSFTP = *p.SSHAllowSFTP
	}
	if err := set.Check(); err != nil {
		return SSHSettings{}, false, false, fmt.Errorf("backend: --ssh-users: %w", err)
	}
	if off = serverChanged && p.SSH == nil && set.Enabled; off {
		set.Enabled = false
		b.d.Logf("SSH: turned off: the node moves to another server or server key (sudo lochness up --ssh turns it on again)")
	}
	if set.equal(old) {
		return set, off, false, nil
	}
	if err := store.SaveSSH(ctx, set); err != nil {
		return SSHSettings{}, false, false, fmt.Errorf("backend: saving the SSH settings: %w", err)
	}
	return set, off, true, nil
}

// RestoreSSH loads the stored SSH settings at daemon start (plan 8 row
// 17), before any Up: the status shows them from the start, and a node
// that comes up again after a restart serves SSH as it did, with no
// lochness up (its first netmap starts the service). A node without an
// SSH store has nothing to load; a store that fails is the error (the
// settings stay off until an Up loads them).
func (b *Backend) RestoreSSH(ctx context.Context) error {
	store := b.d.SSH.Store
	if store == nil {
		return nil
	}
	b.upMu.Lock()
	defer b.upMu.Unlock()
	set, err := store.LoadSSH(ctx)
	if err != nil {
		return fmt.Errorf("backend: loading the SSH settings: %w", err)
	}
	b.mu.Lock()
	b.ssh.set = set
	b.mu.Unlock()
	return nil
}

// sshReapply applies the desired state again after an SSH settings or
// server change, so the admission and the service follow at once (the
// service even when the apply fails: apply). Without an enforced netmap
// nothing is applied (SSH neither admits nor serves), but a service
// still serving re-checks its sessions. A failure is logged: the next
// netmap's apply catches up.
func (b *Backend) sshReapply(ctx context.Context) {
	b.mu.Lock()
	enforced := b.desired.Filter.Enforce
	b.mu.Unlock()
	if !enforced {
		b.sshRecheck()
		return
	}
	if err := b.apply(ctx, func(*Desired) {}); err != nil {
		b.d.Logf("SSH: applying the new settings: %v (the next netmap applies them)", err)
	}
}

// sshAdmit sets d's SSH admission (FilterSpec.SSH and SSHFrom): on only
// while the service serves, which it starts first when SSH should run
// under d (SSH runs, there is a service, d enforces a netmap). It
// reports whether SSH should run. A Start failure is logged when it
// changes and shown in the status; the next apply tries again.
func (b *Backend) sshAdmit(d *Desired) bool {
	d.Filter.SSH, d.Filter.SSHFrom = false, nil
	svc, v := b.d.SSH.Service, b.sshView()
	if !v.runs || svc == nil || !d.Filter.Enforce {
		return false
	}
	b.mu.Lock()
	serving, last := b.ssh.serving, b.ssh.startErr
	b.mu.Unlock()
	if !serving {
		msg := ""
		if err := svc.Start(); err != nil {
			msg = err.Error()
		}
		b.mu.Lock()
		b.ssh.serving, b.ssh.startErr = msg == "", msg
		b.mu.Unlock()
		switch {
		case msg == "":
			b.d.Logf("SSH: serving mesh port %d", SSHPort)
		case msg != last:
			b.d.Logf("SSH: starting the service: %s (retried at the next netmap)", msg)
		}
		if msg != "" {
			return true
		}
	}
	d.Filter.SSH, d.Filter.SSHFrom = true, v.admitted()
	return true
}

// sshSettle follows an apply: it stops the service when SSH should not
// run (the apply took its admission away, so mesh port 22 goes to the OS
// again), else has a serving one re-check its sessions (applyMu held).
func (b *Backend) sshSettle(want bool) {
	b.mu.Lock()
	stop := b.ssh.serving && !want
	if stop {
		b.ssh.serving = false
	}
	b.mu.Unlock()
	if !stop {
		b.sshRecheckLocked()
		return
	}
	b.d.SSH.Service.Stop()
	b.d.Logf("SSH: stopped; mesh port %d goes to the OS again", SSHPort)
}

// sshNodeGone ends SSH as Down does when the server no longer knows the
// node (deleted, expired: the loop stops in NeedsAuthKey): SSH allows
// nobody from here on, its sessions are re-checked (all flagged), and a
// serving service loses its admission and stops (apply, then
// sshSettle; a failed apply keeps it serving and refusing everyone, as
// at Down, row 19). Nothing is applied while SSH does not serve: the
// last netmap stays in force. (A Down, Close or Up racing it has stopped
// this loop and clears or replaces the same state itself.)
func (b *Backend) sshNodeGone(ctx context.Context) {
	b.mu.Lock()
	b.ssh.nm, b.ssh.stream = nil, nil
	serving := b.ssh.serving
	b.mu.Unlock()
	b.sshRecheck()
	if serving {
		b.sshReapply(ctx)
	}
}

// sshStop stops a serving service (its sessions end) without an apply:
// Close, at a daemon shutdown, just before the tunnel device closes.
func (b *Backend) sshStop() {
	b.applyMu.Lock()
	defer b.applyMu.Unlock()
	b.sshSettle(false)
}

// sshRecheck has a serving service re-check its sessions now.
func (b *Backend) sshRecheck() {
	b.applyMu.Lock()
	defer b.applyMu.Unlock()
	b.sshRecheckLocked()
}

// sshRecheckLocked is sshRecheck with applyMu held.
func (b *Backend) sshRecheckLocked() {
	b.mu.Lock()
	serving := b.ssh.serving
	b.mu.Unlock()
	if serving {
		b.d.SSH.Service.Recheck()
	}
}

// sshHostKeys are the host keys a map request carries: the provider's
// while SSH is enabled on a node that can serve it, else none (which
// clears them on the server). Keys the server would refuse (and with
// them the whole request) are not sent; that is logged when it changes.
func (b *Backend) sshHostKeys() []string {
	hk := b.d.SSH.HostKeys
	b.mu.Lock()
	on := b.ssh.set.Enabled
	b.mu.Unlock()
	if hk == nil || !on || !b.d.SSH.Capable {
		return nil
	}
	ks := hk.HostKeys()
	msg := ""
	if err := wire.CheckSSHHostKeys(ks); err != nil {
		msg = err.Error()
	}
	b.mu.Lock()
	changed := msg != b.ssh.keysErr
	b.ssh.keysErr = msg
	b.mu.Unlock()
	if msg == "" {
		return slices.Clone(ks)
	}
	if changed {
		b.d.Logf("SSH: not publishing the host keys, which are invalid: %s", msg)
	}
	return nil
}

// sshStatus is the status's SSH part: whether SSH is enabled, the local
// users it allows and the warnings about it.
func (b *Backend) sshStatus() (enabled bool, users, warnings []string) {
	b.mu.Lock()
	st := b.ssh
	b.mu.Unlock()
	if st.note != "" {
		warnings = append(warnings, st.note)
	}
	if !st.set.Enabled {
		return false, slices.Clone(st.set.Users), warnings
	}
	serves := b.d.SSH.Capable && b.d.SSH.Service != nil
	switch {
	case !b.d.SSH.Capable:
		warnings = append(warnings, "SSH is on but this lochnessd cannot serve it: it needs root and an OS TUN (not --tun=userspace)")
	case !serves:
		warnings = append(warnings, "SSH is on but this lochnessd has no SSH server: mesh port 22 still goes to the OS")
	}
	if len(st.set.Users) == 0 {
		warnings = append(warnings, "SSH is on but allows no local user: sudo lochness up --ssh-users NAME[,NAME...]")
	}
	if st.startErr != "" {
		warnings = append(warnings, "SSH did not start: "+st.startErr)
	} else if serves && b.d.SSH.ServeFailure != nil {
		if why := b.d.SSH.ServeFailure(); why != "" {
			warnings = append(warnings, "SSH cannot accept connections (retrying): "+why)
		}
	}
	if serves && b.d.SSH.HostSSHD != nil && b.d.SSH.HostSSHD() {
		warnings = append(warnings, "a host sshd listens on port 22: lochness SSH answers mesh port 22 in its place (the LAN still reaches the host sshd)")
	}
	return true, slices.Clone(st.set.Users), warnings
}
