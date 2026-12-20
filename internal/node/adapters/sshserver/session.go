package sshserver

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/ssh"

	"github.com/ryanthedev/lochness/internal/node/core"
)

// Kind is what a session runs.
type Kind int

const (
	KindShell Kind = iota // the user's login shell
	KindExec              // the shell with -c and a command
	KindSFTP              // the system sftp-server
)

func (k Kind) String() string {
	switch k {
	case KindShell:
		return "shell"
	case KindExec:
		return "exec"
	case KindSFTP:
		return "sftp"
	}
	return fmt.Sprintf("Kind(%d)", int(k))
}

// PTY is a session's terminal: its checked TERM and size.
type PTY struct {
	Term       string
	Cols, Rows uint32
}

// Spec is a session to start: as whom, what, its whole environment and
// its terminal (nil: none).
type Spec struct {
	Account Account
	Kind    Kind
	Command string // KindExec's
	Env     []string
	PTY     *PTY
	Remote  netip.AddrPort
}

// Stdio is a session's channel: In is the client's input, Out and Err
// its output and error streams (with a PTY, Out takes both).
type Stdio struct {
	In       io.Reader
	Out, Err io.Writer
}

// Exit is how a session's process ended: its exit code, or the signal
// that killed it (a name without "SIG", Code then -1).
type Exit struct {
	Code   int
	Signal string
}

// Process is a started session.
type Process interface {
	// Resize sets the terminal's size (an error without one).
	Resize(cols, rows uint32) error
	// Wait waits for the process to end and its output to be written.
	Wait() Exit
	// Hangup ends the process's group: SIGHUP, then SIGKILL after a grace
	// period. After Wait it does nothing.
	Hangup()
}

// Runner starts sessions.
type Runner interface {
	Start(spec Spec, stdio Stdio) (Process, error)
}

// maxWindow bounds a terminal's columns and rows.
const maxWindow = 10000

// session is one session channel.
type session struct {
	c      *conn
	id     core.SessionID
	ch     ssh.Channel
	sftpOK bool // Authorize allowed sftp when the channel opened

	mu   sync.Mutex
	pty  *PTY
	env  []string // the client's accepted variables
	kind Kind
	proc Process
	// starting: a start is deciding (kind set), so a Recheck meanwhile
	// already sees what it will run (an sftp revoked in between ends it).
	starting bool
	started  bool
	exited   bool
	ended    string // the end reason, once ending

	in, out atomic.Int64
}

// isSFTP reports whether the session runs sftp, or is starting it.
func (ss *session) isSFTP() bool {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return (ss.started || ss.starting) && ss.kind == KindSFTP
}

// who is the session's audit identity.
func (ss *session) who() string { return fmt.Sprintf("%s session=%d", ss.c.who(), ss.id) }

// serve answers the session's requests until the channel closes, then
// ends the session (its process hung up).
func (ss *session) serve(reqs <-chan *ssh.Request) {
	for r := range reqs {
		ok, started := ss.request(r)
		if r.WantReply {
			r.Reply(ok, nil) // drop: a peer gone mid-reply closes the channel, which ends the loop
		}
		if started != nil { // only now: its exit must follow the reply
			ss.c.sessionsDone.Add(1) // while this session's goroutine is counted: before handle can be waiting at zero
			go func() {
				defer ss.c.sessionsDone.Done()
				ss.wait(started)
			}()
		}
	}
	ss.close("client closed")
}

// request handles one session request: ok is the reply, started the
// process it started (nil none).
func (ss *session) request(r *ssh.Request) (ok bool, started Process) {
	a := ss.c.s.audit
	switch r.Type {
	case "pty-req":
		var p struct {
			Term                 string
			Cols, Rows, Wpx, Hpx uint32
			Modes                string
		}
		if ssh.Unmarshal(r.Payload, &p) != nil || p.Cols > maxWindow || p.Rows > maxWindow {
			return false, nil
		}
		if !termOK(p.Term) {
			p.Term = "dumb"
		}
		ss.mu.Lock()
		defer ss.mu.Unlock()
		if ss.started || ss.pty != nil {
			return false, nil
		}
		ss.pty = &PTY{Term: p.Term, Cols: p.Cols, Rows: p.Rows}
		return true, nil
	case "env":
		var e struct{ Name, Value string }
		if ssh.Unmarshal(r.Payload, &e) != nil {
			return false, nil
		}
		ss.mu.Lock()
		ok = !ss.started && len(ss.env) < ss.c.s.lim.Env && clientEnvOK(e.Name, e.Value)
		if ok {
			ss.env = append(ss.env, e.Name+"="+e.Value)
		}
		ss.mu.Unlock()
		if !ok {
			a.refuse("refuse %s env=%q", ss.who(), trunc(e.Name, 64))
		}
		return ok, nil
	case "window-change":
		var w struct{ Cols, Rows, Wpx, Hpx uint32 }
		if ssh.Unmarshal(r.Payload, &w) != nil || w.Cols > maxWindow || w.Rows > maxWindow {
			return false, nil
		}
		ss.mu.Lock()
		p := ss.proc
		ss.mu.Unlock()
		return p != nil && p.Resize(w.Cols, w.Rows) == nil, nil
	case "shell":
		return ss.start(KindShell, "")
	case "exec":
		var e struct{ Command string }
		if ssh.Unmarshal(r.Payload, &e) != nil {
			return false, nil
		}
		return ss.start(KindExec, e.Command)
	case "subsystem":
		var s struct{ Name string }
		if ssh.Unmarshal(r.Payload, &s) != nil {
			return false, nil
		}
		if s.Name != "sftp" {
			a.refuse("refuse %s subsystem=%q", ss.who(), trunc(s.Name, 64))
			return false, nil
		}
		return ss.start(KindSFTP, "")
	case "signal", "break", "keepalive@openssh.com", "eow@openssh.com":
		return false, nil // not forwarded; nothing to audit
	}
	a.refuse("refuse %s request=%q", ss.who(), trunc(r.Type, 64))
	return false, nil
}

// start runs the session's process, when the login still holds (and,
// for sftp, still allows it): Authorize again, as at the channel open.
// The kind is marked before that decision, so a Recheck racing it sees
// the session as what it will run, and a close meanwhile (Recheck's
// included) stops the launch.
func (ss *session) start(kind Kind, command string) (bool, Process) {
	c, a := ss.c, ss.c.s.audit
	ss.mu.Lock()
	if ss.started || ss.starting || ss.ended != "" {
		ss.mu.Unlock()
		return false, nil
	}
	ss.starting, ss.kind = true, kind
	ss.mu.Unlock()
	dec := c.s.d.Auth.Authorize(c.src, c.user)
	what := kind.String()
	if kind == KindExec {
		what = fmt.Sprintf("exec command=%q", trunc(command, 256))
	}
	ss.mu.Lock()
	defer ss.mu.Unlock()
	ss.starting = false
	switch {
	case !dec.Allow || dec.Peer.NodeKey != c.peer.NodeKey:
		a.refuse("refuse %s %s reason=%q", ss.who(), what, "not authorized")
		return false, nil
	case kind == KindSFTP && !(dec.SFTP && ss.sftpOK):
		a.refuse("refuse %s %s reason=%q", ss.who(), what, "sftp not allowed")
		return false, nil
	case ss.ended != "":
		a.refuse("refuse %s %s reason=%q", ss.who(), what, "session closed: "+ss.ended)
		return false, nil
	}
	term := ""
	if ss.pty != nil {
		term = ss.pty.Term
	}
	spec := Spec{Account: c.acct, Kind: kind, Command: command, PTY: ss.pty, Remote: c.src,
		Env: sessionEnv(c.acct, runtime.GOOS, c.src, local(c.nc), term, ss.env)}
	out := counter{w: ss.ch, n: &ss.out}
	stdio := Stdio{In: counterReader{r: ss.ch, n: &ss.in}, Out: out, Err: counter{w: ss.ch.Stderr(), n: &ss.out}}
	proc, err := c.s.d.Runner.Start(spec, stdio)
	if err != nil {
		a.refuse("refuse %s %s reason=%q", ss.who(), what, "start: "+err.Error())
		return false, nil
	}
	ss.started, ss.kind, ss.proc = true, kind, proc
	a.log("start %s uid=%d pty=%v %s", ss.who(), c.acct.UID, ss.pty != nil, what)
	return true, proc
}

// wait waits for the process, reports its exit to the client (unless the
// session was closed under it) and audits the end.
func (ss *session) wait(proc Process) {
	exit := proc.Wait()
	ss.mu.Lock()
	ss.exited = true
	reason := ss.ended
	if reason == "" {
		ss.ended = "exit"
	}
	ss.mu.Unlock()
	if reason == "" {
		reason = "exit"
		if exit.Signal != "" {
			ss.ch.SendRequest("exit-signal", false, ssh.Marshal(struct { // drop: a client gone misses its exit; the end is audited below
				Signal     string
				CoreDumped bool
				Msg, Lang  string
			}{Signal: exit.Signal})) // drop: see above
		} else {
			ss.ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(exit.Code)})) // drop: as above
		}
	}
	ss.ch.Close() // drop: the channel may be closed already
	ss.c.s.audit.log("end %s exit=%s in=%d out=%d reason=%q", ss.who(), exitText(exit), ss.in.Load(), ss.out.Load(), reason)
}

// close ends the session with reason (the first wins): its process hung
// up, its channel closed.
func (ss *session) close(reason string) {
	ss.mu.Lock()
	if ss.ended == "" {
		ss.ended = reason
	}
	p := ss.proc
	exited := ss.exited
	ss.mu.Unlock()
	if p != nil && !exited {
		p.Hangup()
	}
	ss.ch.Close() // drop: the channel may be closed already
}

func exitText(e Exit) string {
	if e.Signal != "" {
		return "signal " + e.Signal
	}
	return fmt.Sprint(e.Code)
}

// local is c's local address and port (zero when not TCP).
func local(c net.Conn) netip.AddrPort {
	if a, ok := c.LocalAddr().(*net.TCPAddr); ok {
		ap := a.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return netip.AddrPort{}
}

// counter counts the bytes written through it.
type counter struct {
	w io.Writer
	n *atomic.Int64
}

func (c counter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n.Add(int64(n))
	return n, err
}

// counterReader counts the bytes read through it.
type counterReader struct {
	r io.Reader
	n *atomic.Int64
}

func (c counterReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}
