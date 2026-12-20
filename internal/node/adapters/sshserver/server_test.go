package sshserver

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/core"
)

// DW-4.1 (unit): a granted peer's exec gets its output and exit status;
// the session runs as the resolved account with the built environment.
func TestP8_DW_4_1_ExecOutputAndStatus(t *testing.T) {
	r := newRig(t, Limits{})
	c := r.mustLogin(t, "alice")
	for _, tc := range []struct {
		cmd, out string
		code     int
	}{{"echo hello mesh", "hello mesh\n", 0}, {"exit 3", "", 3}, {"exit 127", "", 127}} {
		s, err := c.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		out, err := s.Output(tc.cmd)
		if string(out) != tc.out || exitOf(t, err) != tc.code {
			t.Errorf("%q: %q, exit %d; want %q, %d", tc.cmd, out, exitOf(t, err), tc.out, tc.code)
		}
	}
	spec := r.run.specs[0]
	if !spec.Account.equal(alice) || spec.Kind != KindExec || spec.PTY != nil || spec.Remote.String() != granted {
		t.Errorf("spec %+v", spec)
	}
	r.log.wait(t, "ssh: end", "session=", `exit=3`, `reason="exit"`)
	r.log.wait(t, "ssh: login peer=7", `name="laptop"`, "key=[01234567]", "src="+granted, `user="alice"`, "uid=1001")
	r.log.wait(t, "ssh: start", "uid=1001", "pty=false", `exec command="echo hello mesh"`)
}

// DW-4.1 (unit): an ungranted peer is closed at accept before any SSH
// byte: the client reads nothing, not even the server's version line.
func TestP8_DW_4_1_UngrantedClosedAtAccept(t *testing.T) {
	r := newRig(t, Limits{})
	nc := r.ln.dial(t, ungranted)
	nc.SetDeadline(time.Now().Add(5 * time.Second))
	b, err := io.ReadAll(nc)
	if len(b) != 0 || err != nil {
		t.Fatalf("read %q, %v; want nothing and EOF", b, err)
	}
	r.log.wait(t, "ssh: deny", "src="+ungranted, `reason="no SSH grant"`)
	if r.auth.authN != 0 {
		t.Error("an ungranted peer reached a login")
	}
}

// DW-4.1 (unit): an unknown user, a user the core refuses, a refused
// account and an invalid name all get the identical refusal.
func TestP8_DW_4_1_UniformDenial(t *testing.T) {
	r := newRig(t, Limits{})
	r.auth.set(func(f *fakeAuth) { f.users["mallory"] = true }) // authorized, but no such account
	type outcome struct{ banner, err string }
	var got []outcome
	for _, user := range []string{"nosuchuser", "bob", "mallory", "-x", strings.Repeat("a", 40)} {
		_, banner, err := r.login(t, granted, user)
		if err == nil {
			t.Fatalf("%s logged in", user)
		}
		got = append(got, outcome{banner, err.Error()})
	}
	for i, o := range got {
		if o != got[0] {
			t.Errorf("user %d: %+v; want %+v", i, o, got[0])
		}
	}
	if got[0].banner != "lochness: permission denied\r\n" {
		t.Errorf("banner %q", got[0].banner)
	}
	r.log.wait(t, "ssh: deny", `user="bob"`, `reason="not authorized"`)
	r.log.wait(t, "ssh: deny", `user="nosuchuser"`, `reason="not authorized"`) // refused before any lookup
	r.log.wait(t, "ssh: deny", `user="mallory"`, "no user mallory")
	r.log.wait(t, "ssh: deny", `reason="invalid user name"`)
}

// An account that resolves differently after the core's decision (the
// core's root check saw another one) is refused.
func TestP8_AccountChangedDuringLogin(t *testing.T) {
	r := newRig(t, Limits{})
	r.users.change = func(n int, a Account) (Account, error) {
		if n%2 == 0 {
			a.UID = 0
		}
		return a, nil
	}
	if _, _, err := r.login(t, granted, "alice"); err == nil {
		t.Fatal("logged in")
	}
	r.log.wait(t, `reason="account changed during login"`)
	r.users.change = func(n int, a Account) (Account, error) {
		if n%2 == 0 {
			return Account{}, refused("gone")
		}
		return a, nil
	}
	if _, _, err := r.login(t, granted, "alice"); err == nil {
		t.Fatal("logged in")
	}
	// Revoked between the first decision and the second.
	r.users.change = func(n int, a Account) (Account, error) {
		r.auth.set(func(f *fakeAuth) { f.users["alice"] = false })
		return a, nil
	}
	if _, _, err := r.login(t, granted, "alice"); err == nil {
		t.Fatal("logged in")
	}
	if r.users.calls != 5 { // the last login looked up once, then was refused
		t.Errorf("lookups %d", r.users.calls)
	}
}

// DW-4.3: forwarding (local, remote, streamlocal), tun, agent, X11 and
// unknown channels and requests are refused and audited.
func TestP8_DW_4_3_RefusedRequestsAudited(t *testing.T) {
	r := newRig(t, Limits{})
	c := r.mustLogin(t, "alice")
	for _, ch := range []string{"direct-tcpip", "direct-streamlocal@openssh.com", "tun@openssh.com", "x11", "auth-agent@openssh.com", "made-up"} {
		_, _, err := c.OpenChannel(ch, nil)
		var oce *ssh.OpenChannelError
		if !errors.As(err, &oce) {
			t.Fatalf("%s opened: %v", ch, err)
		}
		want := ssh.Prohibited
		if ch == "made-up" {
			want = ssh.UnknownChannelType
		}
		if oce.Reason != want {
			t.Errorf("%s: %v", ch, oce.Reason)
		}
		r.log.wait(t, "ssh: refuse", `channel="`+ch+`"`)
	}
	for _, req := range []string{"tcpip-forward", "streamlocal-forward@openssh.com", "cancel-tcpip-forward", "made-up@global"} {
		if ok, _, err := c.SendRequest(req, true, nil); ok || err != nil {
			t.Fatalf("%s: %v %v", req, ok, err)
		}
		r.log.wait(t, "ssh: refuse", `request="`+req+`"`)
	}
	if ok, _, _ := c.SendRequest("keepalive@openssh.com", true, nil); ok {
		t.Fatal("keepalive accepted")
	}
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	for _, req := range []string{"x11-req", "auth-agent-req@openssh.com", "made-up@session"} {
		if ok, err := s.SendRequest(req, true, nil); ok || err != nil {
			t.Fatalf("%s: %v %v", req, ok, err)
		}
		r.log.wait(t, "ssh: refuse", "session=", `request="`+req+`"`)
	}
	for _, req := range []string{"signal", "break", "keepalive@openssh.com"} {
		if ok, _ := s.SendRequest(req, true, nil); ok {
			t.Fatalf("%s accepted", req)
		}
	}
	if r.log.has(`request="keepalive@openssh.com"`) || r.log.has(`request="signal"`) {
		t.Error("a quiet request was audited")
	}
	// The refusals reach the system log too.
	if !r.sys.has("ssh: refuse", `channel="direct-tcpip"`) {
		t.Errorf("system log: %q", r.sys.all())
	}
}

// DW-4.3: the session cap: at the cap a new session is refused, below
// it one opens again.
func TestP8_DW_4_3_SessionCap(t *testing.T) {
	r := newRig(t, Limits{Sessions: 2})
	c := r.mustLogin(t, "alice")
	var open []*ssh.Session
	for range 2 {
		s, err := c.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		open = append(open, s)
	}
	_, err := c.NewSession()
	var oce *ssh.OpenChannelError
	if !errors.As(err, &oce) || oce.Reason != ssh.ResourceShortage {
		t.Fatalf("third session: %v", err)
	}
	r.log.wait(t, "ssh: refuse", "channel=session", `reason="2 sessions open"`)
	open[0].Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		s, err := c.NewSession()
		if err == nil {
			s.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("below the cap: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A session channel is authorized again at open and at start: a user
// revoked after login is refused both.
func TestP8_ReauthorizedPerChannel(t *testing.T) {
	r := newRig(t, Limits{})
	c := r.mustLogin(t, "alice")
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	r.auth.set(func(f *fakeAuth) { f.users["alice"] = false })
	if err := s.Start("echo x"); err == nil {
		t.Fatal("exec started after revocation")
	}
	r.log.wait(t, "ssh: refuse", `exec command="echo x"`, `reason="not authorized"`)
	if _, err := c.NewSession(); err == nil {
		t.Fatal("session opened after revocation")
	}
	r.log.wait(t, "ssh: refuse", "channel=session", `reason="not authorized"`)
}

// sftp needs the decision's sftp (grant and allow_sftp) at both the open
// and the start; another subsystem is refused.
func TestP8_SFTPOnlyWhenAllowed(t *testing.T) {
	r := newRig(t, Limits{})
	c := r.mustLogin(t, "alice")
	s, _ := c.NewSession()
	if err := s.RequestSubsystem("sftp"); err == nil {
		t.Fatal("sftp started without the grant")
	}
	r.log.wait(t, "ssh: refuse", `reason="sftp not allowed"`)
	s, _ = c.NewSession()
	if err := s.RequestSubsystem("netconf"); err == nil {
		t.Fatal("netconf started")
	}
	r.log.wait(t, "ssh: refuse", `subsystem="netconf"`)

	r.auth.set(func(f *fakeAuth) { f.sftp = true })
	s, _ = c.NewSession()
	if err := s.RequestSubsystem("sftp"); err != nil {
		t.Fatal(err)
	}
	if got := r.run.last(); got == nil || r.run.specs[len(r.run.specs)-1].Kind != KindSFTP {
		t.Fatalf("specs %+v", r.run.specs)
	}
	// Recheck sees the session as sftp.
	var sawSFTP bool
	for _, a := range r.s.active() {
		sawSFTP = sawSFTP || a.SFTP
	}
	if !sawSFTP {
		t.Error("active sessions do not show sftp")
	}
	s.Close()
	// Allowed now, but not when the channel opened: refused.
	r.auth.set(func(f *fakeAuth) { f.sftp = false })
	s, _ = c.NewSession()
	r.auth.set(func(f *fakeAuth) { f.sftp = true })
	if err := s.RequestSubsystem("sftp"); err == nil {
		t.Fatal("sftp started on a channel opened without it")
	}
}

// A PTY shell: the checked TERM, the window size, the client's LANG and
// LC_* (others refused), window changes reaching the process, output
// echoed, exit status 0.
func TestP8_PTYShellEnvAndWindow(t *testing.T) {
	r := newRig(t, Limits{Env: 2})
	c := r.mustLogin(t, "alice")
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range [][2]string{{"LANG", "en_US.UTF-8"}, {"LD_PRELOAD", "/tmp/x.so"}, {"LC_ALL", "C"}, {"LC_CTYPE", "C"}} {
		err := s.Setenv(e[0], e[1])
		if want := e[0] == "LANG" || e[0] == "LC_ALL"; (err == nil) != want {
			t.Errorf("setenv %s: %v", e[0], err)
		}
	}
	r.log.wait(t, "ssh: refuse", `env="LD_PRELOAD"`)
	r.log.wait(t, "ssh: refuse", `env="LC_CTYPE"`) // over the cap of 2
	if err := s.RequestPty("xterm-256color", 40, 120, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	if err := s.RequestPty("xterm", 1, 1, nil); err == nil {
		t.Error("a second pty-req accepted")
	}
	in, _ := s.StdinPipe()
	var out bytes.Buffer
	s.Stdout = &out
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	if err := s.Shell(); err == nil {
		t.Error("a second shell started")
	}
	if ok, _ := s.SendRequest("exec", true, ssh.Marshal(struct{ C string }{"echo again"})); ok {
		t.Error("a second start accepted")
	}
	if err := s.Setenv("LANG", "C"); err == nil {
		t.Error("env accepted after the start")
	}
	if err := s.WindowChange(50, 132); err != nil {
		t.Fatal(err)
	}
	in.Write([]byte("typed\n"))
	in.Close()
	if err := s.Wait(); err != nil {
		t.Fatal(err)
	}
	if out.String() != "typed\n" {
		t.Errorf("output %q", out.String())
	}
	spec := r.run.specs[0]
	if spec.PTY == nil || *spec.PTY != (PTY{Term: "xterm-256color", Cols: 120, Rows: 40}) || spec.Kind != KindShell {
		t.Errorf("spec %+v %+v", spec, spec.PTY)
	}
	if !slices.Contains(spec.Env, "TERM=xterm-256color") || !slices.Contains(spec.Env, "LANG=en_US.UTF-8") || !slices.Contains(spec.Env, "LC_ALL=C") ||
		slices.ContainsFunc(spec.Env, func(e string) bool { return strings.HasPrefix(e, "LD_") || strings.HasPrefix(e, "LC_CTYPE") }) {
		t.Errorf("env %q", spec.Env)
	}
	p := r.run.last()
	p.mu.Lock()
	sizes := p.sizes
	p.mu.Unlock()
	if !slices.Equal(sizes, [][2]uint32{{132, 50}}) {
		t.Errorf("sizes %v", sizes)
	}
	r.log.wait(t, "ssh: start", "pty=true", "shell")
}

// Bad pty-req and window-change payloads are refused; an untrusted TERM
// becomes "dumb"; a window change without a process is refused.
func TestP8_PTYRequestChecks(t *testing.T) {
	r := newRig(t, Limits{})
	c := r.mustLogin(t, "alice")
	s, _ := c.NewSession()
	for _, p := range [][]byte{{1, 2}, ssh.Marshal(struct {
		Term                 string
		Cols, Rows, Wpx, Hpx uint32
		Modes                string
	}{"xterm", maxWindow + 1, 10, 0, 0, ""})} {
		if ok, _ := s.SendRequest("pty-req", true, p); ok {
			t.Error("bad pty-req accepted")
		}
	}
	for _, p := range [][]byte{{1}, ssh.Marshal(struct{ C, R, W, H uint32 }{maxWindow + 1, 1, 0, 0}), ssh.Marshal(struct{ C, R, W, H uint32 }{80, 24, 0, 0})} {
		if ok, _ := s.SendRequest("window-change", true, p); ok {
			t.Error("window-change accepted")
		}
	}
	for _, req := range []string{"env", "exec", "subsystem"} {
		if ok, _ := s.SendRequest(req, true, []byte{0xff}); ok {
			t.Errorf("malformed %s accepted", req)
		}
	}
	if err := s.RequestPty("xterm;rm -rf /", 24, 80, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Start("env"); err != nil {
		t.Fatal(err)
	}
	s.Wait()
	if !slices.Contains(r.run.specs[0].Env, "TERM=dumb") {
		t.Errorf("env %q", r.run.specs[0].Env)
	}
}

// A process killed by a signal reports exit-signal; stderr reaches the
// client's stderr.
func TestP8_ExitSignalAndStderr(t *testing.T) {
	r := newRig(t, Limits{})
	c := r.mustLogin(t, "alice")
	s, _ := c.NewSession()
	err := s.Run("signal TERM")
	var ee *ssh.ExitError
	if !errors.As(err, &ee) || ee.Signal() != "TERM" {
		t.Fatalf("%v", err)
	}
	r.log.wait(t, "ssh: end", "exit=signal TERM")
	s, _ = c.NewSession()
	var errb bytes.Buffer
	s.Stderr = &errb
	if err := s.Run("stderr oops"); err != nil || errb.String() != "oops\n" {
		t.Fatalf("%v %q", err, errb.String())
	}
}

// A runner failure refuses the start and audits it.
func TestP8_StartFailure(t *testing.T) {
	r := newRig(t, Limits{})
	r.run.fail = errors.New("no fork")
	c := r.mustLogin(t, "alice")
	s, _ := c.NewSession()
	if err := s.Start("echo x"); err == nil {
		t.Fatal("started")
	}
	r.log.wait(t, "ssh: refuse", `reason="start: no fork"`)
}

// DW-4.4 (unit): Recheck closes what the authorizer flags: a session
// (its process hung up, its channel closed without an exit status) or a
// whole connection; it is asked about connections and sessions alike.
func TestP8_DW_4_4_RecheckClosesFlagged(t *testing.T) {
	r := newRig(t, Limits{})
	c := r.mustLogin(t, "alice")
	s, _ := c.NewSession()
	if err := s.Start("block"); err != nil {
		t.Fatal(err)
	}
	active := r.s.active()
	if len(active) != 2 || active[0].User != "alice" || active[0].NodeKey != "nodekey:0123456789abcdef" || active[0].Src.String() != granted {
		t.Fatalf("active %+v", active)
	}
	var sid core.SessionID
	for _, a := range active {
		if a.ID != active[0].ID {
			sid = a.ID
		}
	}
	r.auth.set(func(f *fakeAuth) { f.revoked[sid] = true })
	r.s.Recheck()
	if err := s.Wait(); err == nil {
		t.Fatal("the session ended cleanly")
	}
	if !r.run.last().hungUp() {
		t.Error("process not hung up")
	}
	r.log.wait(t, "ssh: end", "exit=signal HUP", `reason="revoked"`)
	// The connection is still up; revoking the user closes it.
	s2, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	s2.Start("block")
	r.auth.set(func(f *fakeAuth) { f.gone["alice"] = true })
	r.s.Recheck()
	r.s.Recheck() // a second ask while one may run
	if err := c.Wait(); err == nil {
		t.Fatal("conn not closed")
	}
	r.log.wait(t, "ssh: logout", `reason="revoked"`)
	r.log.wait(t, "ssh: end", "session=", `reason="revoked"`)
	r.s.CloseSessions(nil) // nothing to close
}

// Stop closes the listener and every connection; Start opens Listen and
// a second Start does nothing; without Listen, Start fails.
func TestP8_StartStop(t *testing.T) {
	r := newRig(t, Limits{})
	ln2 := newPipeListener()
	r.s.d.Listen = func() (net.Listener, error) { return ln2, nil }
	if err := r.s.Start(); err != nil {
		t.Fatal(err)
	}
	if err := r.s.Start(); err != nil {
		t.Fatal(err)
	}
	c := r.mustLogin(t, "alice")
	r.s.Stop()
	if err := c.Wait(); err == nil {
		t.Fatal("conn not closed")
	}
	r.log.wait(t, "ssh: logout", `reason="stopped"`)
	select {
	case <-ln2.closed:
	default:
		t.Fatal("listener open")
	}
	r.s.d.Listen = func() (net.Listener, error) { return nil, errors.New("port taken") }
	if err := r.s.Start(); err == nil || !strings.Contains(err.Error(), "port taken") {
		t.Fatal(err)
	}
	r.s.d.Listen = nil
	if err := r.s.Start(); !errors.Is(err, ErrNoListener) {
		t.Fatal(err)
	}
}

// A listener failing other than by Close ends Serve with its error
// (Start's Serve logs it).
func TestP8_ServeError(t *testing.T) {
	r := newRig(t, Limits{})
	r.s.d.Listen = func() (net.Listener, error) { return failListener{}, nil }
	if err := r.s.Start(); err != nil {
		t.Fatal(err)
	}
	r.log.wait(t, "ssh: serving", "accept broke")
}

type failListener struct{ net.Listener }

func (failListener) Accept() (net.Conn, error) { return nil, errors.New("accept broke") }
func (failListener) Close() error              { return nil }
func (failListener) Addr() net.Addr            { return &net.TCPAddr{} }

// The accept rate per peer: a burst, then one per interval, at, below
// and above.
func TestP8_AcceptRate(t *testing.T) {
	r := newRig(t, Limits{AcceptBurst: 2, AcceptEvery: 10 * time.Second})
	try := func() bool {
		_, _, err := r.login(t, granted, "alice")
		return err == nil
	}
	if !try() || !try() {
		t.Fatal("the burst refused")
	}
	if try() {
		t.Fatal("over the burst accepted")
	}
	r.log.wait(t, "ssh: deny", `reason="accept rate"`)
	r.now.add(9 * time.Second)
	if try() {
		t.Fatal("before the interval accepted")
	}
	r.now.add(time.Second)
	if !try() {
		t.Fatal("after the interval refused")
	}
}

// The connection caps, per peer and per node.
func TestP8_ConnectionCaps(t *testing.T) {
	r := newRig(t, Limits{PeerConns: 2, Conns: 3})
	other := "100.64.0.3:1"
	r.auth.set(func(f *fakeAuth) {
		f.peers[netip.MustParseAddrPort(other).Addr()] = core.PeerInfo{ID: 8, NodeKey: "nodekey:aa"}
	})
	var cs []*ssh.Client
	for range 2 {
		cs = append(cs, r.mustLogin(t, "alice"))
	}
	if _, _, err := r.login(t, granted, "alice"); err == nil {
		t.Fatal("over the peer cap")
	}
	r.log.wait(t, `reason="2 connections open from the peer"`)
	if _, _, err := r.login(t, other, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.login(t, other, "alice"); err == nil {
		t.Fatal("over the node cap")
	}
	r.log.wait(t, `reason="3 connections open"`)
	cs[0].Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, _, err := r.login(t, granted, "alice"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("a freed slot not reused")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A client that never finishes the handshake is cut at the handshake
// limit; one that logs in and opens no session at the unused limit.
func TestP8_HandshakeAndUnusedTimeouts(t *testing.T) {
	r := newRig(t, Limits{Handshake: 50 * time.Millisecond, Unused: 50 * time.Millisecond})
	nc := r.ln.dial(t, granted)
	nc.SetDeadline(time.Now().Add(5 * time.Second))
	io.ReadAll(nc) // the server's version line, then the close
	r.log.wait(t, "ssh: deny", "handshake:")
	c := r.mustLogin(t, "alice")
	if err := c.Wait(); err == nil {
		t.Fatal("ended cleanly")
	}
	r.log.wait(t, "ssh: logout", `reason="unused"`)
}

// A connection whose remote is not TCP is refused.
func TestP8_NonTCPRefused(t *testing.T) {
	r := newRig(t, Limits{})
	client, server := net.Pipe()
	r.ln.conns <- server
	client.SetDeadline(time.Now().Add(5 * time.Second))
	if b, _ := io.ReadAll(client); len(b) != 0 {
		t.Fatalf("read %q", b)
	}
	r.log.wait(t, `reason="not a TCP peer"`)
}

// HostKeys is the key as "TYPE BASE64", which the wire accepts.
func TestP8_HostKeys(t *testing.T) {
	r := newRig(t, Limits{})
	ks := r.s.HostKeys()
	if len(ks) != 1 || !strings.HasPrefix(ks[0], "ssh-ed25519 ") || strings.ContainsAny(ks[0], "\r\n") || wire.CheckSSHHostKeys(ks) != nil {
		t.Fatalf("%q", ks)
	}
}

func TestP8_Helpers(t *testing.T) {
	if trunc("abcdef", 3) != "abc..." || trunc("ab", 3) != "ab" || shortKey("nodekey:01") != "[01]" {
		t.Error("trunc or shortKey")
	}
	if remote, ok := remote(addrConn{remote: &net.TCPAddr{IP: net.ParseIP("::ffff:100.64.0.2"), Port: 5}}); !ok || remote.String() != "100.64.0.2:5" {
		t.Errorf("%v %v", remote, ok)
	}
	if local(addrConn{local: &net.UnixAddr{}}).IsValid() {
		t.Error("local of a unix addr")
	}
	for k, want := range map[Kind]string{KindShell: "shell", KindExec: "exec", KindSFTP: "sftp", Kind(9): "Kind(9)"} {
		if k.String() != want {
			t.Errorf("%d: %s", k, k)
		}
	}
	if exitText(Exit{Code: 2}) != "2" || exitText(Exit{Signal: "KILL"}) != "signal KILL" {
		t.Error("exitText")
	}
	if l := (Limits{}).orDefaults(); l != DefaultLimits {
		t.Errorf("%+v", l)
	}
}

// Stop closes a connection still in its handshake (no login after Stop).
func TestP8_StopMidHandshake(t *testing.T) {
	r := newRig(t, Limits{})
	nc := r.ln.dial(t, granted)
	deadline := time.Now().Add(5 * time.Second)
	for {
		r.s.mu.Lock()
		n := len(r.s.conns)
		r.s.mu.Unlock()
		if n == 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	start := time.Now()
	r.s.Stop()
	nc.SetDeadline(time.Now().Add(5 * time.Second))
	io.ReadAll(nc)
	if time.Since(start) > 2*time.Second {
		t.Fatal("the handshake outlived Stop")
	}
	if len(r.s.active()) != 0 {
		t.Fatal("a conn in its handshake is active")
	}
	r.s.CloseSessions([]core.SessionID{0}) // an ID no conn has
}

// fakeNewChannel is a session channel open whose Accept fails or
// succeeds as told.
type fakeNewChannel struct {
	err    error
	closed bool
}

func (f *fakeNewChannel) Accept() (ssh.Channel, <-chan *ssh.Request, error) {
	if f.err != nil {
		return nil, nil, f.err
	}
	return &fakeChannel{nc: f}, make(chan *ssh.Request), nil
}
func (f *fakeNewChannel) Reject(ssh.RejectionReason, string) error { return nil }
func (f *fakeNewChannel) ChannelType() string                      { return "session" }
func (f *fakeNewChannel) ExtraData() []byte                        { return nil }

type fakeChannel struct {
	ssh.Channel
	nc *fakeNewChannel
}

func (f *fakeChannel) Close() error { f.nc.closed = true; return nil }

// A channel whose accept fails, or that opens while its conn closes, is
// dropped.
func TestP8_ChannelAcceptRaces(t *testing.T) {
	r := newRig(t, Limits{})
	c := &conn{s: r.s, src: netip.MustParseAddrPort(granted), user: "alice", peer: r.auth.peers[netip.MustParseAddrPort(granted).Addr()], sessions: map[*session]bool{}}
	c.channel(&fakeNewChannel{err: errors.New("conn gone")})
	c.ended = "stopped"
	nc := &fakeNewChannel{}
	c.channel(nc)
	if !nc.closed || len(c.sessions) != 0 {
		t.Fatal("a session opened on a closing conn")
	}
}

// New fills a nil clock and lookup bound.
func TestP8_NewDefaults(t *testing.T) {
	s := New(Deps{})
	if s.d.Now == nil || s.d.LookupTimeout != 5*time.Second || s.lim != DefaultLimits {
		t.Fatalf("%+v", s.d)
	}
}

// Review of phases 3-4: sftp revoked between the start's Authorize and
// the launch (a Recheck in that window) still ends the session: the
// pending sftp is visible to Recheck, which flags it, so sftp-server is
// never started (or is hung up at once).
func TestP8_SFTPRevokedDuringStart(t *testing.T) {
	r := newRig(t, Limits{})
	r.auth.set(func(f *fakeAuth) { f.sftp = true })
	c := r.mustLogin(t, "alice")
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	r.auth.set(func(f *fakeAuth) {
		f.afterAuth = func() {
			once.Do(func() {
				r.auth.set(func(f *fakeAuth) { f.sftp = false })
				r.s.CloseSessions(r.auth.Recheck(r.s.active())) // a Recheck, synchronously, in the window
			})
		}
	})
	err = s.RequestSubsystem("sftp")
	r.auth.set(func(f *fakeAuth) { f.afterAuth = nil })
	r.run.mu.Lock()
	started := len(r.run.procs)
	r.run.mu.Unlock()
	if err == nil && (started == 0 || !r.run.last().hungUp()) {
		t.Fatalf("sftp runs after its revocation (started %d)", started)
	}
	r.log.wait(t, "ssh: refuse", "sftp", `reason="session closed: revoked"`)
}

// Review of phases 3-4: an unused timer that fired while its connection
// was re-armed (a session opened and ended meanwhile) does not close it:
// only the armed timer decides, under the connection's lock.
func TestP8_StaleUnusedTimer(t *testing.T) {
	r := newRig(t, Limits{Unused: 20 * time.Millisecond})
	c := r.mustLogin(t, "alice")
	var cn *conn
	deadline := time.Now().Add(5 * time.Second)
	for cn == nil {
		r.s.mu.Lock()
		for k := range r.s.conns {
			k.mu.Lock()
			if k.sc != nil && k.idle != nil {
				cn = k
			}
			k.mu.Unlock()
		}
		r.s.mu.Unlock()
		if time.Now().After(deadline) {
			t.Fatal("no logged-in conn")
		}
	}
	cn.mu.Lock()
	time.Sleep(100 * time.Millisecond) // the armed timer fires and waits for the lock
	cn.idle.Stop()
	cn.idle = time.AfterFunc(time.Hour, func() {}) // re-armed meanwhile, as after a session's end
	cn.mu.Unlock()
	time.Sleep(100 * time.Millisecond)
	if _, err := c.NewSession(); err != nil {
		t.Fatalf("closed by a stale timer: %v", err)
	}
	if r.log.has("ssh: logout", `reason="unused"`) {
		t.Fatal("logged out as unused")
	}
}

// Review of phases 3-4: the connection caps and the accept rate count a
// peer, not an address: a peer's IPv6 address shares its IPv4 one's
// slots and tokens. A bucket that refilled is dropped.
func TestP8_CapsPerPeerID(t *testing.T) {
	r := newRig(t, Limits{PeerConns: 2, AcceptBurst: 3, AcceptEvery: 10 * time.Second})
	v6 := "[fd7a:115c:a1e0::2]:40000"
	r.auth.set(func(f *fakeAuth) {
		f.peers[netip.MustParseAddrPort(v6).Addr()] = f.peers[netip.MustParseAddrPort(granted).Addr()]
	})
	r.mustLogin(t, "alice")
	if _, _, err := r.login(t, v6, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.login(t, v6, "alice"); err == nil {
		t.Fatal("a third connection from the same peer by its other address")
	}
	r.log.wait(t, `reason="2 connections open from the peer"`)
	if _, _, err := r.login(t, granted, "alice"); err == nil { // the burst of 3 is spent too
		t.Fatal("over the peer's burst")
	}
	r.log.wait(t, `reason="accept rate"`)
	r.s.mu.Lock()
	n := len(r.s.buckets)
	r.s.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d buckets for one peer", n)
	}
	// Peer 8 connects once; after both buckets refilled, the next accept
	// drops the full ones.
	other := "100.64.0.3:1"
	r.auth.set(func(f *fakeAuth) {
		f.peers[netip.MustParseAddrPort(other).Addr()] = core.PeerInfo{ID: 8, NodeKey: "nodekey:aa"}
	})
	r.login(t, other, "alice")
	r.now.add(time.Minute)
	r.login(t, other, "alice")
	r.s.mu.Lock()
	_, kept7 := r.s.buckets[7]
	n = len(r.s.buckets)
	r.s.mu.Unlock()
	if kept7 || n != 1 {
		t.Fatalf("buckets after the refill: %d (peer 7's kept: %v)", n, kept7)
	}
}

// Review of phases 3-4: an accept failure (not the close) does not end
// Start's serving: it is logged once and serving resumes after a pause,
// so the port the core believes served is served again.
func TestP8_ServeRecoversFromAcceptFailure(t *testing.T) {
	r := newRig(t, Limits{})
	old := retryFirst
	retryFirst = time.Millisecond
	t.Cleanup(func() { retryFirst = old })
	ln2 := &flakyListener{pipeListener: newPipeListener(), fails: 3}
	r.s.d.Listen = func() (net.Listener, error) { return ln2, nil }
	if err := r.s.Start(); err != nil {
		t.Fatal(err)
	}
	r.log.wait(t, "ssh: serving", "accept broke", "(retrying)")
	nc := ln2.dial(t, granted)
	cfg := &ssh.ClientConfig{User: "alice", HostKeyCallback: ssh.FixedHostKey(r.hostPK), Timeout: 5 * time.Second}
	sc, _, _, err := ssh.NewClientConn(nc, "mesh:22", cfg)
	if err != nil {
		t.Fatalf("login after the accept failures: %v", err)
	}
	sc.Close()
	n := 0
	for _, l := range r.log.all() {
		if strings.Contains(l, "accept broke") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d log lines for one repeated failure", n)
	}
	r.s.Stop()
}

// flakyListener fails its first accepts, then serves as a pipeListener.
type flakyListener struct {
	*pipeListener
	mu    sync.Mutex
	fails int
}

func (l *flakyListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if l.fails > 0 {
		l.fails--
		l.mu.Unlock()
		return nil, errors.New("accept broke")
	}
	l.mu.Unlock()
	return l.pipeListener.Accept()
}

// Plan 8 row 26: while Start's listener keeps failing, ServeFailure
// reports its error (the core shows it in lochness status); once
// accepts work again it lapses within failCurrent of the last failure;
// Stop clears it, and so does a new Start.
func TestP8_ServeFailure(t *testing.T) {
	r := newRig(t, Limits{})
	oldFirst, oldMax := retryFirst, retryMax
	retryFirst, retryMax = time.Millisecond, 2*time.Millisecond
	t.Cleanup(func() { retryFirst, retryMax = oldFirst, oldMax })
	if got := r.s.ServeFailure(); got != "" {
		t.Fatalf("before Start: %q", got)
	}
	ln2 := &flakyListener{pipeListener: newPipeListener(), fails: 1 << 30}
	r.s.d.Listen = func() (net.Listener, error) { return ln2, nil }
	if err := r.s.Start(); err != nil {
		t.Fatal(err)
	}
	if got := r.s.ServeFailure(); got != "" && got != "accept broke" {
		t.Fatalf("just started: %q", got)
	}
	r.log.wait(t, "accept broke", "(retrying)")
	if got := r.s.ServeFailure(); got != "accept broke" {
		t.Fatalf("failing: %q", got)
	}
	// Recovered: no failure after this one's pause has passed.
	ln2.mu.Lock()
	ln2.fails = 0
	ln2.mu.Unlock()
	time.Sleep(50 * retryMax)
	if got := r.s.ServeFailure(); got != "accept broke" {
		t.Fatalf("recovered, the clock unmoved: %q", got)
	}
	r.now.add(failCurrent())
	if got := r.s.ServeFailure(); got != "accept broke" {
		t.Fatalf("recovered, at failCurrent: %q", got)
	}
	r.now.add(time.Nanosecond)
	if got := r.s.ServeFailure(); got != "" {
		t.Fatalf("recovered, past failCurrent: %q", got)
	}
	nc := ln2.dial(t, granted)
	cfg := &ssh.ClientConfig{User: "alice", HostKeyCallback: ssh.FixedHostKey(r.hostPK), Timeout: 5 * time.Second}
	sc, _, _, err := ssh.NewClientConn(nc, "mesh:22", cfg)
	if err != nil {
		t.Fatalf("login after recovery: %v", err)
	}
	sc.Close()

	// A failure as recent as can be, then Stop: nothing to report. (The
	// loop ends at the close without another pause: no retry setting is
	// read after the test restores them.)
	fresh := func(ln net.Listener) {
		r.s.mu.Lock()
		r.s.failLn, r.s.failErr, r.s.failAt = ln, "accept broke", r.now.Now()
		r.s.mu.Unlock()
	}
	fresh(ln2)
	r.s.Stop()
	if got := r.s.ServeFailure(); got != "" {
		t.Fatalf("stopped: %q", got)
	}
	// Started again: the old listener's failure is not the new one's.
	ln3 := newPipeListener()
	r.s.d.Listen = func() (net.Listener, error) { return ln3, nil }
	fresh(ln2)
	if err := r.s.Start(); err != nil {
		t.Fatal(err)
	}
	if got := r.s.ServeFailure(); got != "" {
		t.Fatalf("started again: %q", got)
	}
	sc, _, _, err = ssh.NewClientConn(ln3.dial(t, granted), "mesh:22", cfg) // the new loop runs (it read the retry settings)
	if err != nil {
		t.Fatalf("login after the restart: %v", err)
	}
	sc.Close()
	r.s.Stop()
}

// Final review E: a login whose decision names another peer than the
// one admitted at accept (the source address now another node's, or the
// node's key rotated, between accept and login) is refused like any
// other: same banner, audited.
func TestP8_LoginPeerChangedSinceAccept(t *testing.T) {
	r := newRig(t, Limits{})
	addr := netip.MustParseAddrPort(granted).Addr()
	for name, other := range map[string]core.PeerInfo{
		"another node": {ID: 9, Name: "laptop", NodeKey: "nodekey:fedcba9876543210"},
		"a new key":    {ID: 7, Name: "laptop", NodeKey: "nodekey:fedcba9876543210"},
		"another ID":   {ID: 9, Name: "laptop", NodeKey: "nodekey:0123456789abcdef"},
	} {
		was := r.auth.peers[addr]
		r.users.change = func(_ int, a Account) (Account, error) {
			r.auth.set(func(f *fakeAuth) { f.peers[addr] = other })
			return a, nil
		}
		_, banner, err := r.login(t, granted, "alice")
		if err == nil || banner != "lochness: permission denied\r\n" {
			t.Fatalf("%s: logged in (%v, %q)", name, err, banner)
		}
		r.log.wait(t, "ssh: deny", `reason="peer changed since the connection was accepted"`)
		r.users.change = nil
		r.auth.set(func(f *fakeAuth) { f.peers[addr] = was })
	}
	r.mustLogin(t, "alice")
}

// Final review C: a connection's slots are held until its sessions'
// processes were waited for, not only until the connection ends: a peer
// cannot churn connections whose sessions ignore the hangup (and live on
// for the grace period) past the connection caps.
func TestP8_SlotHeldUntilSessionsWaited(t *testing.T) {
	r := newRig(t, Limits{PeerConns: 1})
	r.run.release = make(chan struct{})
	c := r.mustLogin(t, "alice")
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Start("stubborn"); err != nil {
		t.Fatal(err)
	}
	r.log.wait(t, "ssh: start", "stubborn")
	c.Close()
	r.log.wait(t, "ssh: logout")
	if !r.run.last().hungUp() {
		t.Fatal("the session was not hung up")
	}
	if _, _, err := r.login(t, granted, "alice"); err == nil {
		t.Fatal("a new connection while the last one's process still runs")
	}
	r.log.wait(t, `reason="1 connections open from the peer"`)
	close(r.run.release)
	r.log.wait(t, "ssh: end", "signal KILL")
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, _, err := r.login(t, granted, "alice"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the slot was not freed once the process ended")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
