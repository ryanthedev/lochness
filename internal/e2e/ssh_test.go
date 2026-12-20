package e2e

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ryanthedev/lochness/internal/node/adapters/sshserver"
	nodecore "github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/poll"
)

// injected is the SSH server's injected listener (no packet path): each
// Listen makes a new one on the same queue of dialed connections, whose
// RemoteAddr is the dialer's chosen source.
type injected struct {
	conns chan net.Conn
}

func newInjected() *injected { return &injected{conns: make(chan net.Conn)} }

func (in *injected) listen() (net.Listener, error) {
	return &injectedLn{in: in, closed: make(chan struct{})}, nil
}

type injectedLn struct {
	in     *injected
	closed chan struct{}
	once   sync.Once
}

func (l *injectedLn) Accept() (net.Conn, error) {
	select {
	case c := <-l.in.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *injectedLn) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *injectedLn) Addr() net.Addr { return &net.TCPAddr{Port: 22} }

// dial connects to the server as src would (a loopback TCP pair whose
// server end reports src).
func (in *injected) dial(t *testing.T, src netip.Addr) net.Conn {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	defer ln.Close()
	client, err := net.Dial("tcp", ln.Addr().String())
	check(t, err)
	server, err := ln.Accept()
	check(t, err)
	t.Cleanup(func() { client.Close(); server.Close() })
	select {
	case in.conns <- srcConn{Conn: server, src: net.TCPAddrFromAddrPort(netip.AddrPortFrom(src, 40000))}:
	case <-time.After(10 * time.Second):
		t.Fatal("the SSH server did not accept")
	}
	return client
}

type srcConn struct {
	net.Conn
	src net.Addr
}

func (c srcConn) RemoteAddr() net.Addr { return c.src }

// sshUsers are the target's accounts.
type sshUsers map[string]sshserver.Account

func (u sshUsers) Lookup(_ context.Context, name string) (sshserver.Account, error) {
	if a, ok := u[name]; ok {
		return a, nil
	}
	return sshserver.Account{}, fmt.Errorf("%w: no user %s", sshserver.ErrRefused, name)
}

// sshRunner runs commands in process: "echo WORDS", "exit N", and
// "block" (until hung up).
type sshRunner struct {
	mu      sync.Mutex
	started chan struct{}
}

type runProc struct {
	hup  chan struct{}
	once sync.Once
	done chan sshserver.Exit
}

func (r *sshRunner) Start(spec sshserver.Spec, sio sshserver.Stdio) (sshserver.Process, error) {
	p := &runProc{hup: make(chan struct{}), done: make(chan sshserver.Exit, 1)}
	go func() {
		verb, rest, _ := strings.Cut(spec.Command, " ")
		switch verb {
		case "echo":
			fmt.Fprintf(sio.Out, "%s as uid %d\n", rest, spec.Account.UID)
			p.done <- sshserver.Exit{}
		case "exit":
			var code int
			fmt.Sscan(rest, &code)
			p.done <- sshserver.Exit{Code: code}
		default:
			r.started <- struct{}{}
			<-p.hup
			p.done <- sshserver.Exit{Code: -1, Signal: "HUP"}
		}
	}()
	return p, nil
}

func (p *runProc) Resize(uint32, uint32) error { return nil }
func (p *runProc) Wait() sshserver.Exit        { return <-p.done }
func (p *runProc) Hangup()                     { p.once.Do(func() { close(p.hup) }) }

// sshLines collects the target's SSH log lines.
type sshLines struct {
	mu sync.Mutex
	l  []string
}

func (s *sshLines) logf(format string, args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.l = append(s.l, fmt.Sprintf(format, args...))
}

func (s *sshLines) has(parts ...string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.l {
		all := true
		for _, p := range parts {
			all = all && strings.Contains(l, p)
		}
		if all {
			return true
		}
	}
	return false
}

// sshTarget is a cluster of three nodes: node 0 serves SSH (alice and
// bob exist there; only alice is in its own user list), node 1 is
// granted alice, bob and carol by the policy, node 2 nothing.
type sshTarget struct {
	c                   *Cluster
	in                  *injected
	run                 *sshRunner
	log                 *sshLines
	target, peer, other *Node
	peerAddr, otherAddr netip.Addr
	hostKey             ssh.PublicKey
}

func startSSH(t *testing.T) *sshTarget {
	t.Helper()
	s := &sshTarget{in: newInjected(), run: &sshRunner{started: make(chan struct{}, 4)}, log: &sshLines{}}
	users := sshUsers{
		"alice": {Name: "alice", UID: 1001, GID: 1001, Groups: []uint32{1001}, Home: "/home/alice", Shell: "/bin/sh"},
		"bob":   {Name: "bob", UID: 1002, GID: 1002, Groups: []uint32{1002}, Home: "/home/bob", Shell: "/bin/sh"},
	}
	s.c = Start(t, Options{Nodes: 3, SSH: func(i int) *sshserver.Deps {
		if i != 0 {
			return nil
		}
		return &sshserver.Deps{Users: users, Runner: s.run, Listen: s.in.listen, Logf: s.log.logf}
	}})
	s.target, s.peer, s.other = s.c.Node(0), s.c.Node(1), s.c.Node(2)
	s.peerAddr = s.peer.Backend().Status().Self.Addresses[0].Addr()
	s.otherAddr = s.other.Backend().Status().Self.Addresses[0].Addr()
	check(t, s.c.SetPolicyCLI(s.policy(true)))
	yes := true
	check(t, s.target.Backend().Up(context.Background(), nodecore.Prefs{SSH: &yes, SSHUsers: []string{"alice"}}))
	poll.Until(t, 15*time.Second, "the target to admit the granted peer", func() bool {
		_, ok := s.target.Backend().AllowPeer(netip.AddrPortFrom(s.peerAddr, 1))
		return ok
	}, func() string { return fmt.Sprintf("status %+v", s.target.Backend().Status().SSHWarnings) })
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s.target.SSH().HostKeys()[0]))
	check(t, err)
	s.hostKey = key
	return s
}

// policy is everyone reaching everyone, with (grant) node 1's SSH rule
// to node 0.
func (s *sshTarget) policy(grant bool) string {
	doc := `{"rules": [{"src": ["*"], "dst": ["*"]}]`
	if grant {
		doc += fmt.Sprintf(`, "ssh": [{"src": [%q], "dst": [%q], "users": ["alice", "bob", "carol"]}]`, nodeSel(s.peer), nodeSel(s.target))
	}
	return doc + "}"
}

// login logs in from src as user: the client, the banner and the error.
func (s *sshTarget) login(t *testing.T, src netip.Addr, user string) (*ssh.Client, string, error) {
	t.Helper()
	nc := s.in.dial(t, src)
	var banner string
	cfg := &ssh.ClientConfig{User: user, HostKeyCallback: ssh.FixedHostKey(s.hostKey), Timeout: 10 * time.Second,
		BannerCallback: func(m string) error { banner += m; return nil }}
	sc, chans, reqs, err := ssh.NewClientConn(nc, "target:22", cfg)
	if err != nil {
		return nil, banner, err
	}
	c := ssh.NewClient(sc, chans, reqs)
	t.Cleanup(func() { c.Close() })
	return c, banner, nil
}

// DW-4.1: through a real cluster (server, policy, netmaps, the target's
// backend as authorizer) with an injected listener and a fake runner:
// the granted peer gets its exec's output and exit status; the peer with
// no grant is closed at accept before any SSH byte; an unknown user, a
// user the node does not list and a user the policy does not grant all
// get the identical refusal.
func TestP8_DW_4_1_ExecGrantedDeniedUniform(t *testing.T) {
	s := startSSH(t)
	c, _, err := s.login(t, s.peerAddr, "alice")
	if err != nil {
		t.Fatalf("granted login: %v", err)
	}
	for cmd, want := range map[string]struct {
		out  string
		code int
	}{"echo hello": {"hello as uid 1001\n", 0}, "exit 42": {"", 42}} {
		sess, err := c.NewSession()
		check(t, err)
		out, err := sess.Output(cmd)
		code := 0
		var ee *ssh.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitStatus()
		} else if err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
		if string(out) != want.out || code != want.code {
			t.Errorf("%s: %q exit %d; want %q exit %d", cmd, out, code, want.out, want.code)
		}
	}

	nc := s.in.dial(t, s.otherAddr)
	nc.SetDeadline(time.Now().Add(10 * time.Second))
	if b, err := io.ReadAll(nc); len(b) != 0 || err != nil {
		t.Fatalf("ungranted peer read %q, %v; want nothing", b, err)
	}

	type refusal struct{ banner, err string }
	var got []refusal
	for _, user := range []string{"nosuchuser", "bob", "carol", "root"} {
		_, banner, err := s.login(t, s.peerAddr, user)
		if err == nil {
			t.Fatalf("%s logged in", user)
		}
		got = append(got, refusal{banner, err.Error()})
	}
	for i, r := range got[1:] {
		if r != got[0] {
			t.Errorf("refusal %d: %+v, want %+v", i+1, r, got[0])
		}
	}
	if got[0].banner != "lochness: permission denied\r\n" {
		t.Errorf("banner %q", got[0].banner)
	}
	poll.Until(t, 5*time.Second, "the audit lines", func() bool {
		return s.log.has("ssh: login", `user="alice"`, "uid=1001") && s.log.has("ssh: deny", s.otherAddr.String(), `reason="no SSH grant"`) &&
			s.log.has("ssh: deny", `user="bob"`, `reason="not authorized"`) && s.log.has("ssh: end", `reason="exit"`, "exit=42")
	}, func() string { return strings.Join(s.log.l, "\n") })
}

// DW-4.4: removing the policy's SSH rule closes a live session (its
// process hung up) and the connection within one netmap, and a new
// login is refused.
func TestP8_DW_4_4_RevokeClosesSession(t *testing.T) {
	s := startSSH(t)
	c, _, err := s.login(t, s.peerAddr, "alice")
	check(t, err)
	sess, err := c.NewSession()
	check(t, err)
	check(t, sess.Start("block"))
	select {
	case <-s.run.started:
	case <-time.After(10 * time.Second):
		t.Fatal("the session did not start")
	}
	start := time.Now()
	check(t, s.c.SetPolicyCLI(s.policy(false)))
	ended := make(chan error, 1)
	go func() { ended <- sess.Wait() }()
	select {
	case err := <-ended:
		var ee *ssh.ExitError
		if errors.As(err, &ee) {
			t.Fatalf("the revoked session reported an exit: %v", err)
		}
	case <-time.After(nodecore.StreamTimeout):
		t.Fatal("the session outlived the revocation")
	}
	t.Logf("the session closed %v after the policy change", time.Since(start))
	if err := c.Wait(); err == nil {
		t.Fatal("the connection ended cleanly")
	}
	poll.Until(t, 5*time.Second, "the revocation's audit lines", func() bool {
		return s.log.has("ssh: end", "exit=signal HUP", `reason="revoked"`) && s.log.has("ssh: logout", `reason="revoked"`)
	}, func() string { return strings.Join(s.log.l, "\n") })
	nc := s.in.dial(t, s.peerAddr)
	nc.SetDeadline(time.Now().Add(10 * time.Second))
	if b, _ := io.ReadAll(nc); len(b) != 0 {
		t.Fatalf("a revoked peer read %q", b)
	}
}
