package sshserver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/core"
)

// Limits bound what peers can make the server hold (threats.md T9). A
// zero field takes its default (DefaultLimits).
type Limits struct {
	Handshake   time.Duration // key exchange and login, from accept (10 s)
	Conns       int           // connections at once, all peers (32); one counts until its sessions' processes were waited for
	PeerConns   int           // connections at once from one peer, all its addresses (4)
	AcceptBurst int           // accepts one peer may make at once (16) ...
	AcceptEvery time.Duration // ... then one per AcceptEvery (1 s)
	Sessions    int           // session channels open at once on a connection (10)
	Unused      time.Duration // a logged-in connection with no session open is closed after this (60 s)
	Env         int           // LANG and LC_* variables a session may set (16)
	Refusals    int           // refusal audit lines a minute; more are counted, not logged (30)
}

// DefaultLimits are the limits a zero Limits field takes.
var DefaultLimits = Limits{Handshake: 10 * time.Second, Conns: 32, PeerConns: 4, AcceptBurst: 16, AcceptEvery: time.Second,
	Sessions: 10, Unused: time.Minute, Env: 16, Refusals: 30}

func (l Limits) orDefaults() Limits {
	d := DefaultLimits
	pick := func(v, def int) int {
		if v > 0 {
			return v
		}
		return def
	}
	pickD := func(v, def time.Duration) time.Duration {
		if v > 0 {
			return v
		}
		return def
	}
	return Limits{Handshake: pickD(l.Handshake, d.Handshake), Conns: pick(l.Conns, d.Conns), PeerConns: pick(l.PeerConns, d.PeerConns),
		AcceptBurst: pick(l.AcceptBurst, d.AcceptBurst), AcceptEvery: pickD(l.AcceptEvery, d.AcceptEvery), Sessions: pick(l.Sessions, d.Sessions),
		Unused: pickD(l.Unused, d.Unused), Env: pick(l.Env, d.Env), Refusals: pick(l.Refusals, d.Refusals)}
}

// UserLookup resolves a local user name to the account a session runs
// as, refusing the accounts no one may log in as (Users.Lookup).
type UserLookup interface {
	Lookup(ctx context.Context, name string) (Account, error)
}

// Deps are a Server's ports.
type Deps struct {
	// Auth decides connections, logins and live sessions (the Backend).
	Auth core.SSHAuthorizer
	// HostKey is the server's host key (LoadHostKey).
	HostKey ssh.Signer
	// Users resolves login names.
	Users UserLookup
	// Runner starts sessions (HelperRunner).
	Runner Runner
	// Listen opens Start's listener (servicestack's port 22); nil: Start
	// fails, only Serve serves.
	Listen func() (net.Listener, error)
	// Logf gets the audit lines and the server's own failures.
	Logf lf.Func
	// SysLog also gets the audit lines; nil: none.
	SysLog SystemLog
	// Limits; zero fields take DefaultLimits.
	Limits Limits
	// Now is the clock of the accept rate and the audit rate (deadlines
	// and timers run on real time); nil: time.Now.
	Now func() time.Time
	// LookupTimeout bounds one login's user lookups (5 s when zero).
	LookupTimeout time.Duration
}

// Server is the mesh SSH server. Safe for concurrent use.
type Server struct {
	d     Deps
	lim   Limits
	logf  lf.Func
	audit *audit

	mu       sync.Mutex
	ln       net.Listener // Start's; nil while stopped
	conns    map[*conn]bool
	perPeer  map[int64]int     // open connections by peer ID
	buckets  map[int64]*bucket // accept rate by peer ID; full ones are dropped
	nextID   core.SessionID
	checking bool // a recheck runs
	again    bool // another recheck was asked for while one ran
	// failLn's accept failed last at failAt with failErr (serveLoop);
	// failLn nil: no failure since Start.
	failLn  net.Listener
	failErr string
	failAt  time.Time
}

var (
	_ core.SSHService      = (*Server)(nil)
	_ core.HostKeyProvider = (*Server)(nil)
)

// New returns a Server over d; it serves nothing until Start or Serve.
func New(d Deps) *Server {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.LookupTimeout <= 0 {
		d.LookupTimeout = 5 * time.Second
	}
	lim := d.Limits.orDefaults()
	logf := lf.Or(d.Logf)
	return &Server{d: d, lim: lim, logf: logf, audit: newAudit(logf, d.SysLog, d.Now, lim.Refusals),
		conns: map[*conn]bool{}, perPeer: map[int64]int{}, buckets: map[int64]*bucket{}}
}

// HostKeys implements core.HostKeyProvider: the host key's public half
// as "TYPE BASE64" (wire.CheckSSHHostKeys).
func (s *Server) HostKeys() []string {
	return []string{strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.d.HostKey.PublicKey())))}
}

// ErrNoListener is Start's error when Deps.Listen is nil.
var ErrNoListener = errors.New("sshserver: no listener to serve")

// Start implements core.SSHService: it opens Deps.Listen and serves it
// until Stop (serveLoop). Starting a started server does nothing.
func (s *Server) Start() error {
	if s.d.Listen == nil {
		return ErrNoListener
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln != nil {
		return nil
	}
	ln, err := s.d.Listen()
	if err != nil {
		return fmt.Errorf("sshserver: listening: %w", err)
	}
	s.ln, s.failLn = ln, nil
	go s.serveLoop(ln, retryFirst, retryMax) // read here: a loop outliving its Stop reads no setting a later test sets
	return nil
}

// Serving pauses after an accept failure: the first, doubling to the
// last.
var (
	retryFirst = 5 * time.Millisecond
	retryMax   = time.Second
)

// serveLoop serves Start's ln until Stop. An accept failure other than
// the close does not end it (the core believes the service serves, and
// asks Start no more): it is logged when it differs from the last,
// recorded for ServeFailure, and serving resumes after a pause (first,
// doubling up to last), so the port, still held, is served again once
// the failure passes.
func (s *Server) serveLoop(ln net.Listener, first, last time.Duration) {
	pause, lastErr := first, ""
	for {
		err := s.Serve(ln)
		s.mu.Lock()
		stopped := s.ln != ln
		s.mu.Unlock()
		if err == nil || stopped {
			return
		}
		if err.Error() != lastErr {
			lastErr = err.Error()
			s.logf("ssh: serving %v: %v (retrying)", ln.Addr(), err)
		}
		s.mu.Lock()
		s.failLn, s.failErr, s.failAt = ln, err.Error(), s.d.Now()
		s.mu.Unlock()
		time.Sleep(pause)
		pause = min(2*pause, last)
	}
}

// failCurrent is how long after an accept failure ServeFailure still
// reports it: a failing listener fails again at least every retryMax,
// one that recovered blocks in Accept and fails no more.
func failCurrent() time.Duration { return 3 * retryMax }

// ServeFailure is the core's SSHDeps.ServeFailure: the error of Start's
// listener while its accepts keep failing (the last within failCurrent,
// on Deps.Now), else "". Stop and Start clear it.
func (s *Server) ServeFailure() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil || s.failLn != s.ln || s.d.Now().Sub(s.failAt) > failCurrent() {
		return ""
	}
	return s.failErr
}

// Stop implements core.SSHService: it closes Start's listener (new
// connections to the port go to the OS again) and every connection and
// session (end reason "stopped"). It does not wait for the sessions'
// processes, which are hung up.
func (s *Server) Stop() {
	s.mu.Lock()
	ln := s.ln
	s.ln = nil
	conns := s.connList()
	s.mu.Unlock()
	if ln != nil {
		ln.Close() // drop: closing only stops new accepts; Serve returns
	}
	for _, c := range conns {
		c.close("stopped")
	}
}

// Recheck implements core.SSHService: it asks the authorizer about every
// logged-in connection and session and closes those it flags (end reason
// "revoked"). The check runs in the background (user lookups may take a
// while and the caller holds the core's apply lock); asks while one runs
// make one more run after it.
func (s *Server) Recheck() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.checking {
		s.again = true
		return
	}
	s.checking = true
	go s.recheckLoop()
}

func (s *Server) recheckLoop() {
	for {
		s.CloseSessions(s.d.Auth.Recheck(s.active()))
		s.mu.Lock()
		if !s.again {
			s.checking = false
			s.mu.Unlock()
			return
		}
		s.again = false
		s.mu.Unlock()
	}
}

// active is every logged-in connection and session as the authorizer
// sees them: a connection as its login (no sftp), a session with
// whether it runs sftp.
func (s *Server) active() []core.ActiveSession {
	s.mu.Lock()
	conns := s.connList()
	s.mu.Unlock()
	var out []core.ActiveSession
	for _, c := range conns {
		out = append(out, c.active()...)
	}
	return out
}

// CloseSessions closes the connections and sessions with these IDs (end
// reason "revoked"): a connection's with all its sessions.
func (s *Server) CloseSessions(ids []core.SessionID) {
	if len(ids) == 0 {
		return
	}
	s.mu.Lock()
	conns := s.connList()
	s.mu.Unlock()
	for _, c := range conns {
		c.closeIDs(ids, "revoked")
	}
}

// connList is the connections (s.mu held).
func (s *Server) connList() []*conn {
	out := make([]*conn, 0, len(s.conns))
	for c := range s.conns {
		out = append(out, c)
	}
	return out
}

func (s *Server) newID() core.SessionID {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID++
	return s.nextID
}

// Serve accepts connections on ln until it is closed (then nil) or fails.
func (s *Server) Serve(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			return err
		}
		go s.handle(c)
	}
}

// remote is c's peer as an unmapped address and port; ok false when it
// is no TCP address.
func remote(c net.Conn) (netip.AddrPort, bool) {
	a, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}, false
	}
	ap := a.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), ap.Addr().IsValid()
}

// admit decides a TCP connection at accept, before any SSH byte: a
// granted peer within its accept rate and the connection caps, both
// counted by peer ID (a peer's addresses share them). It returns the
// peer and the release of its connection slots, or the refusal's
// reason.
func (s *Server) admit(src netip.AddrPort) (core.PeerInfo, func(), string) {
	peer, ok := s.d.Auth.AllowPeer(src)
	if !ok {
		return core.PeerInfo{}, nil, "no SSH grant"
	}
	a, now := peer.ID, s.d.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, b := range s.buckets {
		if b.full(now) { // as good as a new one: dropped, so the map holds only peers still limited
			delete(s.buckets, id)
		}
	}
	b := s.buckets[a]
	if b == nil {
		b = newBucket(s.lim.AcceptBurst, s.lim.AcceptEvery, now)
		s.buckets[a] = b
	}
	switch {
	case !b.take(now):
		return core.PeerInfo{}, nil, "accept rate"
	case s.total() >= s.lim.Conns:
		return core.PeerInfo{}, nil, fmt.Sprintf("%d connections open", s.lim.Conns)
	case s.perPeer[a] >= s.lim.PeerConns:
		return core.PeerInfo{}, nil, fmt.Sprintf("%d connections open from the peer", s.lim.PeerConns)
	}
	s.perPeer[a]++
	return peer, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.perPeer[a]--; s.perPeer[a] == 0 {
			delete(s.perPeer, a)
		}
	}, ""
}

// total is the connections holding slots (s.mu held).
func (s *Server) total() int {
	n := 0
	for _, k := range s.perPeer {
		n += k
	}
	return n
}

// errDenied is every refused login's error: the client sees the same
// banner and the same end for an unknown user, a refused account and an
// unauthorized one.
var errDenied = &ssh.BannerError{Err: errors.New("sshserver: login refused"), Message: "lochness: permission denied\r\n"}

// handle serves one TCP connection.
func (s *Server) handle(nc net.Conn) {
	src, ok := remote(nc)
	if !ok {
		nc.Close() // drop: refused before any byte; nothing to report to the client
		s.audit.refuse("deny src=%v reason=%q", nc.RemoteAddr(), "not a TCP peer")
		return
	}
	peer, release, why := s.admit(src)
	if why != "" {
		nc.Close() // drop: refused before any byte; nothing to report to the client
		s.audit.refuse("deny src=%v reason=%q", src, why)
		return
	}
	defer release()
	c := &conn{s: s, nc: nc, src: src, peer: peer, sessions: map[*session]bool{}}
	s.mu.Lock()
	s.conns[c] = true // from here Stop closes it, even mid-handshake
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
	}()
	nc.SetDeadline(time.Now().Add(s.lim.Handshake)) // drop: a conn that cannot take a deadline fails its first read instead
	cfg := &ssh.ServerConfig{NoClientAuth: true, NoClientAuthCallback: c.login, MaxAuthTries: 1, ServerVersion: "SSH-2.0-lochness"}
	cfg.AddHostKey(s.d.HostKey)
	sc, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		nc.Close() // drop: the handshake's error is the one audited
		if c.denied == "" {
			s.audit.refuse("deny %s reason=%q", c.who(), "handshake: "+err.Error())
		}
		return
	}
	nc.SetDeadline(time.Time{}) // drop: as above
	// A close since the handshake ended closed nc: sc's channels end at
	// once and serve audits the close's reason.
	c.mu.Lock()
	c.sc, c.id = sc, s.newID()
	c.mu.Unlock()
	s.audit.log("login %s uid=%d", c.who(), c.acct.UID)
	go c.globalRequests(reqs)
	stopKeepalive := startKeepalive(sc, nc)
	c.serve(chans)
	stopKeepalive()
	// The slots are released only once every session's process was
	// waited for: a hung-up process that ignores SIGHUP lives on until
	// the SIGKILL, and a peer must not churn connections past the caps
	// meanwhile.
	c.sessionsDone.Wait()
}

// resolve is the account user logs in as from src, when allowed: a
// valid name, authorized, a resolvable account, authorized again and
// resolved the same again (so the account the core's root check saw is the one a session
// runs as). why is the refusal, for the audit line only.
func (s *Server) resolve(src netip.AddrPort, user string) (acct Account, dec core.Decision, why string) {
	if err := wire.CheckSSHUser(user); err != nil {
		return Account{}, core.Decision{}, "invalid user name"
	}
	// Authorize first: a name outside the grant and the node's list is
	// refused before any lookup, so its timing tells nothing about the
	// local accounts.
	if !s.d.Auth.Authorize(src, user).Allow {
		return Account{}, core.Decision{}, "not authorized"
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.d.LookupTimeout)
	defer cancel()
	acct, err := s.d.Users.Lookup(ctx, user)
	if err != nil {
		return Account{}, core.Decision{}, err.Error()
	}
	if dec = s.d.Auth.Authorize(src, user); !dec.Allow {
		return Account{}, core.Decision{}, "not authorized"
	}
	again, err := s.d.Users.Lookup(ctx, user)
	if err != nil || !again.equal(acct) {
		return Account{}, core.Decision{}, "account changed during login"
	}
	return acct, dec, ""
}

// conn is one TCP connection's SSH state.
type conn struct {
	s    *Server
	nc   net.Conn
	src  netip.AddrPort
	peer core.PeerInfo
	// set by login, before the handshake returns
	user   string
	acct   Account
	dec    core.Decision
	denied string // the login's refusal, once audited
	// set once logged in
	sc ssh.Conn
	id core.SessionID

	mu       sync.Mutex
	sessions map[*session]bool
	ended    string // the end reason, once closing
	idle     *time.Timer
	// sessionsDone counts the session goroutines and their processes'
	// waits: added by channel (serve's goroutine, before handle waits)
	// and by a session's serve while it is counted itself.
	sessionsDone sync.WaitGroup
}

// who is the conn's audit identity: the peer and, once given, the user.
func (c *conn) who() string {
	w := fmt.Sprintf("peer=%d name=%q key=%s src=%v", c.peer.ID, trunc(c.peer.Name, 64), shortKey(c.peer.NodeKey), c.src)
	if c.user != "" {
		w += fmt.Sprintf(" user=%q", trunc(c.user, 32))
	}
	return w
}

// login is the "none" auth callback: the uniform refusal unless resolve
// allows the user as the peer admitted at accept (the same node ID and
// node key: the address may have passed to another node, or the node's
// key rotated, since).
func (c *conn) login(meta ssh.ConnMetadata) (*ssh.Permissions, error) {
	c.user = meta.User()
	acct, dec, why := c.s.resolve(c.src, c.user)
	if why == "" && (dec.Peer.ID != c.peer.ID || dec.Peer.NodeKey != c.peer.NodeKey) {
		why = "peer changed since the connection was accepted"
	}
	if why != "" {
		c.denied = why
		c.s.audit.refuse("deny %s reason=%q", c.who(), why)
		return nil, errDenied
	}
	c.acct, c.dec = acct, dec
	return nil, nil
}

// active is the conn and its sessions for Recheck.
func (c *conn) active() []core.ActiveSession {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended != "" || c.sc == nil { // closing, or not logged in yet
		return nil
	}
	out := []core.ActiveSession{{ID: c.id, Src: c.src, User: c.user, NodeKey: c.peer.NodeKey}}
	for ss := range c.sessions {
		out = append(out, core.ActiveSession{ID: ss.id, Src: c.src, User: c.user, SFTP: ss.isSFTP(), NodeKey: c.peer.NodeKey})
	}
	return out
}

// closeIDs closes the conn when ids name it, else its sessions they name.
func (c *conn) closeIDs(ids []core.SessionID, reason string) {
	c.mu.Lock()
	id := c.id
	c.mu.Unlock()
	if id != 0 && slices.Contains(ids, id) {
		c.close(reason)
		return
	}
	c.mu.Lock()
	var hit []*session
	for ss := range c.sessions {
		if slices.Contains(ids, ss.id) {
			hit = append(hit, ss)
		}
	}
	c.mu.Unlock()
	for _, ss := range hit {
		ss.close(reason)
	}
}

// close ends the connection and its sessions with reason (the first
// reason wins).
func (c *conn) close(reason string) {
	c.mu.Lock()
	if c.ended == "" {
		c.ended = reason
	}
	all := make([]*session, 0, len(c.sessions))
	for ss := range c.sessions {
		all = append(all, ss)
	}
	sc := c.sc
	c.mu.Unlock()
	for _, ss := range all {
		ss.close(reason)
	}
	if sc != nil {
		sc.Close() // drop: closing tears the connection down; its end is audited by serve
	} else {
		c.nc.Close() // drop: as above, before the handshake ended (handle closes the SSH conn when it ends)
	}
}

// globalRequests refuses every global request: forwarding (tcpip-forward,
// streamlocal-forward@openssh.com and their cancels) and anything else;
// all but keepalives are audited.
func (c *conn) globalRequests(reqs <-chan *ssh.Request) {
	for r := range reqs {
		if !quietRequest(r.Type) {
			c.s.audit.refuse("refuse %s request=%q", c.who(), trunc(r.Type, 64))
		}
		r.Reply(false, nil) // drop: a peer gone mid-reply ends the conn, which serve audits
	}
}

// quietRequest reports requests refused without an audit line: keepalives
// and end-of-write notices clients send on their own.
func quietRequest(t string) bool {
	return t == "keepalive@openssh.com" || t == "eow@openssh.com" || t == "no-more-sessions@openssh.com"
}

// refusedChannel is the audit name of a channel type served by no one
// here ("" for one unknown).
var refusedChannel = map[string]bool{
	"direct-tcpip": true, "forwarded-tcpip": true, "direct-streamlocal@openssh.com": true,
	"forwarded-streamlocal@openssh.com": true, "tun@openssh.com": true, "x11": true, "auth-agent@openssh.com": true,
}

// serve takes the conn's channels until it ends, then closes its
// sessions and audits the end.
func (c *conn) serve(chans <-chan ssh.NewChannel) {
	c.armIdle()
	for nc := range chans {
		c.channel(nc)
	}
	c.close("client closed")
	c.mu.Lock()
	reason := c.ended
	if c.idle != nil {
		c.idle.Stop()
	}
	c.mu.Unlock()
	c.s.audit.log("logout %s reason=%q", c.who(), reason)
}

// channel decides one channel open.
func (c *conn) channel(nc ssh.NewChannel) {
	t := nc.ChannelType()
	if t != "session" {
		why, reason := "prohibited", ssh.Prohibited
		if !refusedChannel[t] {
			why, reason = "unknown channel type", ssh.UnknownChannelType
		}
		c.s.audit.refuse("refuse %s channel=%q", c.who(), trunc(t, 64))
		nc.Reject(reason, why) // drop: a peer gone mid-reply ends the conn, which serve audits
		return
	}
	dec := c.s.d.Auth.Authorize(c.src, c.user)
	c.mu.Lock()
	full := len(c.sessions) >= c.s.lim.Sessions
	c.mu.Unlock()
	switch {
	case !dec.Allow || dec.Peer.NodeKey != c.peer.NodeKey:
		c.s.audit.refuse("refuse %s channel=session reason=%q", c.who(), "not authorized")
		nc.Reject(ssh.Prohibited, "permission denied") // drop: as above
		return
	case full:
		c.s.audit.refuse("refuse %s channel=session reason=%q", c.who(), fmt.Sprintf("%d sessions open", c.s.lim.Sessions))
		nc.Reject(ssh.ResourceShortage, "too many sessions") // drop: as above
		return
	}
	ch, reqs, err := nc.Accept()
	if err != nil {
		return // the conn is going: serve audits its end
	}
	ss := &session{c: c, id: c.s.newID(), ch: ch, sftpOK: dec.SFTP}
	c.mu.Lock()
	if c.ended != "" {
		c.mu.Unlock()
		ch.Close() // drop: the conn is closing
		return
	}
	c.sessions[ss] = true
	if c.idle != nil {
		c.idle.Stop()
	}
	c.mu.Unlock()
	c.sessionsDone.Add(1)
	go func() {
		defer c.sessionsDone.Done()
		ss.serve(reqs)
		c.mu.Lock()
		delete(c.sessions, ss)
		c.mu.Unlock()
		c.armIdle()
	}()
}

// armIdle closes the conn after Limits.Unused with no session open. Only
// the timer armed last decides, and it decides under c.mu, marking the
// conn ended there: a timer that fired as a session opened, or one
// replaced since, closes nothing, and a channel opened after the mark is
// refused (channel checks ended).
func (c *conn) armIdle() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.sessions) > 0 || c.ended != "" {
		return
	}
	if c.idle != nil {
		c.idle.Stop()
	}
	var t *time.Timer
	t = time.AfterFunc(c.s.lim.Unused, func() {
		c.mu.Lock()
		unused := c.idle == t && len(c.sessions) == 0 && c.ended == ""
		if unused {
			c.ended = "unused"
		}
		c.mu.Unlock()
		if unused {
			c.close("unused")
		}
	})
	c.idle = t
}

// trunc is s cut to n bytes (audit fields a peer chooses).
func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// shortKey is a node key's short form for the audit: its first 8 hex
// digits in brackets.
func shortKey(k string) string {
	k = strings.TrimPrefix(k, "nodekey:")
	return "[" + k[:min(len(k), 8)] + "]"
}

const (
	sshKeepaliveEvery   = 30 * time.Second
	sshKeepaliveTimeout = 15 * time.Second
	sshKeepaliveMaxMiss = 3
)

// startKeepalive probes an open SSH connection periodically with
// keepalive@openssh.com so silently vanished clients (rebooted laptops,
// killed phone apps) do not hold peer slots forever over gVisor TCP.
// Requires sshKeepaliveMaxMiss consecutive timeouts (like OpenSSH's
// ClientAliveCountMax 3) so brief Wi-Fi hiccups do not drop live sessions.
func startKeepalive(sc *ssh.ServerConn, nc net.Conn) func() {
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(sshKeepaliveEvery)
		defer t.Stop()
		misses := 0
		for {
			select {
			case <-done:
				return
			case <-t.C:
				ack := make(chan error, 1)
				go func() {
					_, _, err := sc.SendRequest("keepalive@openssh.com", true, nil)
					ack <- err
				}()
				timer := time.NewTimer(sshKeepaliveTimeout)
				select {
				case <-done:
					timer.Stop()
					return
				case err := <-ack:
					timer.Stop()
					if err != nil {
						nc.Close() // drop: keepalive failed; connection is dead
						return
					}
					misses = 0
				case <-timer.C:
					misses++
					if misses >= sshKeepaliveMaxMiss {
						nc.Close() // drop: keepalive timed out; connection is dead
						return
					}
				}
			}
		}
	}()
	return func() { close(done) }
}
