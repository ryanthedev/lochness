package sshserver

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ryanthedev/lochness/internal/node/core"
)

// pipeListener is an injected listener: each dial hands the server one
// end of a net.Pipe that reports the dialer's chosen source address.
type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(100, 64, 0, 1), Port: 22} }

// dial connects from src (an address and port).
func (l *pipeListener) dial(t testing.TB, src string) net.Conn {
	t.Helper()
	ap := netip.MustParseAddrPort(src)
	client, server := tcpPair(t)
	select {
	case l.conns <- addrConn{Conn: server, remote: net.TCPAddrFromAddrPort(ap), local: &net.TCPAddr{IP: net.IPv4(100, 64, 0, 1), Port: 22}}:
	case <-time.After(5 * time.Second):
		t.Fatal("the server did not accept")
	}
	return client
}

// tcpPair is a connected loopback TCP pair (net.Pipe would deadlock the
// SSH version exchange: both sides write first).
func tcpPair(t testing.TB) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if server, err = ln.Accept(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	return client, server
}

// addrConn is a conn reporting chosen addresses.
type addrConn struct {
	net.Conn
	remote, local net.Addr
}

func (c addrConn) RemoteAddr() net.Addr { return c.remote }
func (c addrConn) LocalAddr() net.Addr  { return c.local }

// fakeAuth is the core's authorizer: peers by address, users allowed.
type fakeAuth struct {
	mu      sync.Mutex
	peers   map[netip.Addr]core.PeerInfo
	users   map[string]bool
	sftp    bool
	revoked map[core.SessionID]bool // Recheck flags these, and any session of a revoked user
	gone    map[string]bool         // users Recheck flags
	asked   [][]core.ActiveSession
	authN   int
	// afterAuth, when set, runs after an Authorize decided (outside the
	// lock): a revocation landing between a decision and its use.
	afterAuth func()
}

func (f *fakeAuth) AllowPeer(src netip.AddrPort) (core.PeerInfo, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.peers[src.Addr()]
	return p, ok
}

func (f *fakeAuth) Authorize(src netip.AddrPort, user string) core.Decision {
	f.mu.Lock()
	f.authN++
	p, ok := f.peers[src.Addr()]
	d := core.Decision{Allow: true, Peer: p, SFTP: f.sftp}
	if !ok || !f.users[user] {
		d = core.Decision{}
	}
	after := f.afterAuth
	f.mu.Unlock()
	if after != nil {
		after()
	}
	return d
}

func (f *fakeAuth) Recheck(active []core.ActiveSession) []core.SessionID {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, active)
	var out []core.SessionID
	for _, a := range active {
		if f.revoked[a.ID] || f.gone[a.User] || a.SFTP && !f.sftp {
			out = append(out, a.ID)
		}
	}
	return out
}

func (f *fakeAuth) set(fn func(f *fakeAuth)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

// fakeUsers resolves the accounts it holds; change, when set, runs
// before every lookup.
type fakeUsers struct {
	mu     sync.Mutex
	accts  map[string]Account
	calls  int
	change func(n int, a Account) (Account, error)
}

func (u *fakeUsers) Lookup(_ context.Context, name string) (Account, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.calls++
	a, ok := u.accts[name]
	if !ok {
		return Account{}, refused("no user %s", name)
	}
	if u.change != nil {
		return u.change(u.calls, a)
	}
	return a, nil
}

// fakeRunner runs commands in process: "echo WORDS" prints them,
// "exit N" exits N, "stderr WORDS" prints to stderr, "signal NAME" dies
// of it, "env" prints the environment, "block" waits for Hangup,
// "stubborn" ignores it and waits for release to close; a shell or sftp
// echoes its input back until its end, then exits 0.
type fakeRunner struct {
	mu      sync.Mutex
	specs   []Spec
	fail    error
	procs   []*fakeProc
	starts  chan Spec
	release chan struct{}
}

func (r *fakeRunner) Start(spec Spec, sio Stdio) (Process, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail != nil {
		return nil, r.fail
	}
	r.specs = append(r.specs, spec)
	p := &fakeProc{done: make(chan Exit, 1), hup: make(chan struct{}), release: r.release}
	r.procs = append(r.procs, p)
	if r.starts != nil {
		r.starts <- spec
	}
	go p.run(spec, sio)
	return p, nil
}

func (r *fakeRunner) last() *fakeProc {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.procs[len(r.procs)-1]
}

type fakeProc struct {
	done    chan Exit
	hup     chan struct{}
	release chan struct{}
	hupOnce sync.Once
	mu      sync.Mutex
	sizes   [][2]uint32
	exit    *Exit
}

func (p *fakeProc) run(spec Spec, sio Stdio) {
	verb, rest, _ := strings.Cut(spec.Command, " ")
	exit := Exit{}
	switch {
	case spec.Kind != KindExec:
		io.Copy(sio.Out, sio.In)
	case verb == "echo":
		fmt.Fprintln(sio.Out, rest)
	case verb == "stderr":
		fmt.Fprintln(sio.Err, rest)
	case verb == "exit":
		fmt.Sscan(rest, &exit.Code)
	case verb == "signal":
		exit = Exit{Code: -1, Signal: rest}
	case verb == "env":
		fmt.Fprintln(sio.Out, strings.Join(spec.Env, "\n"))
	case verb == "block":
		<-p.hup
		exit = Exit{Code: -1, Signal: "HUP"}
	case verb == "stubborn":
		<-p.release
		exit = Exit{Code: -1, Signal: "KILL"}
	}
	p.mu.Lock()
	p.exit = &exit
	p.mu.Unlock()
	p.done <- exit
}

func (p *fakeProc) Resize(cols, rows uint32) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sizes = append(p.sizes, [2]uint32{cols, rows})
	return nil
}

func (p *fakeProc) Wait() Exit { return <-p.done }

func (p *fakeProc) Hangup() { p.hupOnce.Do(func() { close(p.hup) }) }

func (p *fakeProc) hungUp() bool {
	select {
	case <-p.hup:
		return true
	default:
		return false
	}
}

// lines collects log lines.
type lines struct {
	mu sync.Mutex
	l  []string
}

func (l *lines) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.l = append(l.l, fmt.Sprintf(format, args...))
}

func (l *lines) Write(line string) error {
	l.logf("%s", line)
	return nil
}

func (l *lines) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.l)
}

// has reports whether some line contains every part.
func (l *lines) has(parts ...string) bool {
	for _, s := range l.all() {
		if !slices.ContainsFunc(parts, func(p string) bool { return !strings.Contains(s, p) }) {
			return true
		}
	}
	return false
}

// wait waits for a line with every part.
func (l *lines) wait(t testing.TB, parts ...string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !l.has(parts...) {
		if time.Now().After(deadline) {
			t.Fatalf("no line with %q in:\n%s", parts, strings.Join(l.all(), "\n"))
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Test peers: alice's laptop is granted, mallory's address is not.
const (
	granted   = "100.64.0.2:40000"
	ungranted = "100.64.0.9:40000"
)

var alice = Account{Name: "alice", UID: 1001, GID: 1001, Groups: []uint32{1001, 20}, Home: "/home/alice", Shell: "/bin/sh"}

// rig is a Server on a pipe listener with fakes.
type rig struct {
	s      *Server
	ln     *pipeListener
	auth   *fakeAuth
	users  *fakeUsers
	run    *fakeRunner
	log    *lines
	sys    *lines
	hostPK ssh.PublicKey
	now    *fakeNow
}

type fakeNow struct {
	mu sync.Mutex
	t  time.Time
}

func (n *fakeNow) Now() time.Time {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.t
}

func (n *fakeNow) add(d time.Duration) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.t = n.t.Add(d)
}

func newRig(t testing.TB, lim Limits) *rig {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{ln: newPipeListener(), log: &lines{}, sys: &lines{}, run: &fakeRunner{}, hostPK: signer.PublicKey(),
		now: &fakeNow{t: time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)},
		auth: &fakeAuth{peers: map[netip.Addr]core.PeerInfo{netip.MustParseAddrPort(granted).Addr(): {ID: 7, Name: "laptop", NodeKey: "nodekey:0123456789abcdef"}},
			users: map[string]bool{"alice": true, "root": true}, revoked: map[core.SessionID]bool{}, gone: map[string]bool{}},
		users: &fakeUsers{accts: map[string]Account{"alice": alice, "bob": {Name: "bob", UID: 1002, GID: 1002, Groups: []uint32{1002}, Home: "/home/bob", Shell: "/bin/sh"}}},
	}
	r.s = New(Deps{Auth: r.auth, HostKey: signer, Users: r.users, Runner: r.run, Logf: r.log.logf, SysLog: r.sys, Limits: lim, Now: r.now.Now,
		Listen: func() (net.Listener, error) { return r.ln, nil }})
	served := make(chan error, 1)
	go func() { served <- r.s.Serve(r.ln) }()
	t.Cleanup(func() {
		r.ln.Close()
		r.s.Stop()
		if err := <-served; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return r
}

// login dials from src and logs in as user: the client, the banner
// shown, and the handshake's error.
func (r *rig) login(t testing.TB, src, user string) (*ssh.Client, string, error) {
	t.Helper()
	nc := r.ln.dial(t, src)
	var banner string
	cfg := &ssh.ClientConfig{User: user, HostKeyCallback: ssh.FixedHostKey(r.hostPK), Timeout: 5 * time.Second,
		BannerCallback: func(m string) error { banner += m; return nil }}
	sc, chans, reqs, err := ssh.NewClientConn(nc, "mesh:22", cfg)
	if err != nil {
		nc.Close()
		return nil, banner, err
	}
	c := ssh.NewClient(sc, chans, reqs)
	t.Cleanup(func() { c.Close() })
	return c, banner, nil
}

func (r *rig) mustLogin(t testing.TB, user string) *ssh.Client {
	t.Helper()
	c, _, err := r.login(t, granted, user)
	if err != nil {
		t.Fatalf("login as %s: %v", user, err)
	}
	return c
}

// exitOf is the exit code of a session's Run error (0 for nil).
func exitOf(t testing.TB, err error) int {
	t.Helper()
	var ee *ssh.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &ee):
		return ee.ExitStatus()
	}
	t.Fatalf("session: %v", err)
	return 0
}
