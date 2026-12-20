package sshserver

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
)

// sftpServers are where systems keep OpenSSH's sftp-server, by goos.
var sftpServers = map[string][]string{
	"darwin": {"/usr/libexec/sftp-server"},
	"linux":  {"/usr/lib/ssh/sftp-server", "/usr/lib/openssh/sftp-server", "/usr/libexec/openssh/sftp-server", "/usr/libexec/sftp-server"},
}

// Grace periods of a session's process.
const (
	hangupGrace = 5 * time.Second // SIGHUP to SIGKILL
	drainGrace  = 2 * time.Second // output still draining after the process ended (a background child holding it)
)

// HelperRunner is the real Runner: each session is the helper (Path with
// Args, lochnessd ssh-session-helper) in a new session (setsid), with an
// empty environment, its spec on descriptor 3, and either the client's
// streams through pipes or a PTY (owned by the user, group tty, mode
// 0620, its controlling terminal). Every pipe is the runner's own
// (os.Pipe), never exec.Cmd's copying goroutines, so Wait marks the
// process reaped as soon as it is (exec.Cmd.Wait would reap it and then
// wait for its copies, with Hangup still able to signal the freed pid).
type HelperRunner struct {
	Path string
	Args []string
	GOOS string

	ttyGID  int // the tty group (-1: leave the PTY's group)
	exists  func(string) bool
	openPTY func() (master, tty *os.File, err error)
	chown   func(name string, uid, gid int) error
	chmod   func(name string, mode os.FileMode) error
	pipe    func() (r, w *os.File, err error)
	kill    func(pid int, sig syscall.Signal) error
	grace   time.Duration
	drain   time.Duration
}

// NewHelperRunner is the runner re-executing the binary at path as its
// session helper on goos.
func NewHelperRunner(path, goos string) *HelperRunner {
	gid := -1
	if g, err := user.LookupGroup("tty"); err == nil {
		if n, err := strconv.Atoi(g.Gid); err == nil {
			gid = n
		}
	}
	return &HelperRunner{Path: path, Args: []string{HelperArg}, GOOS: goos, ttyGID: gid, openPTY: pty.Open, chown: os.Chown, chmod: os.Chmod, pipe: os.Pipe,
		kill: syscall.Kill, grace: hangupGrace, drain: drainGrace, exists: func(name string) bool {
			fi, err := os.Stat(name)
			return err == nil && fi.Mode().IsRegular()
		}}
}

// sftpServer is the first sftp-server found ("" none).
func (r *HelperRunner) sftpServer() string {
	for _, p := range sftpServers[r.GOOS] {
		if r.exists(p) {
			return p
		}
	}
	return ""
}

// Start implements Runner.
func (r *HelperRunner) Start(spec Spec, sio Stdio) (Process, error) {
	a := spec.Account
	hs := helperSpec{User: a.Name, UID: a.UID, GID: a.GID, Groups: a.Groups, Home: a.Home, Shell: a.Shell, Kind: spec.Kind,
		Command: spec.Command, Env: spec.Env, TTY: spec.PTY != nil, RemoteIP: spec.Remote.Addr().String()}
	if spec.Kind == KindSFTP {
		if hs.SFTPServer = r.sftpServer(); hs.SFTPServer == "" {
			return nil, errors.New("no sftp-server on this system")
		}
	}
	cmd := &exec.Cmd{Path: r.Path, Args: append([]string{r.Path}, r.Args...), Env: []string{}, SysProcAttr: &syscall.SysProcAttr{Setsid: true}}
	p := &process{cmd: cmd, kill: r.kill, grace: r.grace, drain: r.drain}
	var tty *os.File
	if spec.PTY != nil {
		master, t, err := r.openPTY()
		if err != nil {
			return nil, fmt.Errorf("opening a PTY: %w", err)
		}
		tty, p.master = t, master
		defer tty.Close() // drop: the child holds its own copy; the parent's is only closed
		if err := r.givePTY(master, tty, a.UID, spec.PTY); err != nil {
			master.Close() // drop: the setup's error is the one returned
			return nil, err
		}
		hs.Env = append(hs.Env, "SSH_TTY="+tty.Name())
		cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
		cmd.SysProcAttr.Setctty, cmd.SysProcAttr.Ctty = true, 0
	}
	var outW []*os.File // the output pipes' write ends, the child's
	if spec.PTY == nil {
		for _, what := range []string{"output", "error"} {
			pr, pw, err := r.pipe()
			if err != nil {
				closeAll(outW)
				p.closeOutput()
				return nil, fmt.Errorf("the session's %s pipe: %w", what, err)
			}
			p.outs, outW = append(p.outs, pr), append(outW, pw)
		}
		cmd.Stdout, cmd.Stderr = outW[0], outW[1]
	}
	data, _ := json.Marshal(hs) // drop: strings, numbers and a bool always encode
	specR, specW, err := r.pipe()
	if err != nil {
		closeAll(outW)
		p.closeOutput()
		return nil, fmt.Errorf("the session's spec pipe: %w", err)
	}
	cmd.ExtraFiles = []*os.File{specR}
	var stdin io.WriteCloser
	if spec.PTY == nil {
		stdin, _ = cmd.StdinPipe() // drop: it fails only once Stdin is set or the process started, neither yet
	}
	err = cmd.Start()
	specR.Close()  // drop: the child holds its own copy
	closeAll(outW) // the child holds its own copies: the copies end when it and its children are gone
	if err != nil {
		specW.Close() // drop: the start's error is the one returned
		p.closeOutput()
		return nil, fmt.Errorf("starting the session helper: %w", err)
	}
	_, werr := specW.Write(data)
	if cerr := specW.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		p.Hangup()
		p.Wait()
		return nil, fmt.Errorf("sending the session to the helper: %w", werr)
	}
	p.pump(sio, stdin)
	return p, nil
}

// givePTY makes tty the user's (group tty, mode 0620) and sizes it.
func (r *HelperRunner) givePTY(master, tty *os.File, uid uint32, p *PTY) error {
	if err := r.chown(tty.Name(), int(uid), r.ttyGID); err != nil {
		return fmt.Errorf("giving the PTY to uid %d: %w", uid, err)
	}
	if err := r.chmod(tty.Name(), 0o620); err != nil {
		return fmt.Errorf("the PTY's mode: %w", err)
	}
	if p.Cols == 0 || p.Rows == 0 {
		return nil
	}
	if err := pty.Setsize(master, &pty.Winsize{Cols: uint16(p.Cols), Rows: uint16(p.Rows)}); err != nil {
		return fmt.Errorf("the PTY's size: %w", err)
	}
	return nil
}

// process is a session helper's process.
type process struct {
	cmd     *exec.Cmd
	master  *os.File      // the PTY's master; nil without one
	outs    []*os.File    // without a PTY: the read ends of its output and error pipes
	outDone chan struct{} // closed when the output is copied; nil until pump starts the copies
	kill    func(pid int, sig syscall.Signal) error
	grace   time.Duration
	drain   time.Duration

	mu    sync.Mutex
	done  bool        // reaped: its pid (and process group ID) may be reused
	killT *time.Timer // Hangup's SIGKILL, stopped once done
}

// pump copies the client's input to the process and its output (the
// terminal's, or the output and error pipes') to the client.
func (p *process) pump(sio Stdio, stdin io.WriteCloser) {
	var copies sync.WaitGroup
	out := func(w io.Writer, r *os.File) {
		copies.Go(func() { io.Copy(w, r) }) // drop: ends at EOF once every holder of the write end is gone, with EIO once the terminal is (Linux), or when Wait closes r
	}
	if p.master == nil {
		go func() {
			io.Copy(stdin, sio.In) // drop: a process that stopped reading, or a client gone, ends the copy either way
			stdin.Close()          // drop: end of input for the process
		}()
		out(sio.Out, p.outs[0])
		out(sio.Err, p.outs[1])
	} else {
		go io.Copy(p.master, sio.In) // drop: ends when the client's input or the PTY ends
		out(sio.Out, p.master)
	}
	p.outDone = make(chan struct{})
	go func() {
		copies.Wait()
		close(p.outDone)
	}()
}

// closeOutput closes the parent's ends of the output: the PTY's master
// or the pipes' read ends.
func (p *process) closeOutput() {
	if p.master != nil {
		p.master.Close() // drop: teardown
	}
	closeAll(p.outs)
}

// closeAll closes fs (teardown: errors dropped).
func closeAll(fs []*os.File) {
	for _, f := range fs {
		f.Close() // drop: teardown
	}
}

// Resize implements Process.
func (p *process) Resize(cols, rows uint32) error {
	if p.master == nil {
		return errors.New("no terminal")
	}
	return pty.Setsize(p.master, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)})
}

// Wait implements Process. exec.Cmd.Wait returns as soon as it reaped
// the process (every stdio is an *os.File: no copies of its own to wait
// for), and the process is marked done at once, so no signal follows
// the reap; only then is its output drained.
func (p *process) Wait() Exit {
	p.cmd.Wait() // drop: the exit is read from ProcessState below
	p.mu.Lock()
	p.done = true
	if p.killT != nil {
		p.killT.Stop()
	}
	p.mu.Unlock()
	if p.outDone != nil { // the output copies began (pump): let them drain
		select {
		case <-p.outDone:
		case <-time.After(p.drain):
		}
	}
	p.closeOutput()
	ws, _ := p.cmd.ProcessState.Sys().(syscall.WaitStatus)
	if ws.Signaled() {
		return Exit{Code: -1, Signal: signalName(ws.Signal())}
	}
	return Exit{Code: ws.ExitStatus()}
}

// Hangup implements Process: SIGHUP to the process group, SIGKILL after
// the grace period (one timer, however often it is called), unless it
// was reaped (its pid is then free); Wait stops the timer.
func (p *process) Hangup() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.signalLocked(syscall.SIGHUP) && p.killT == nil {
		p.killT = time.AfterFunc(p.grace, func() { p.signal(syscall.SIGKILL) })
	}
}

// signal sends sig to the process's group unless it was reaped.
func (p *process) signal(sig syscall.Signal) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.signalLocked(sig)
}

// signalLocked is signal with p.mu held; it reports whether it sent sig.
func (p *process) signalLocked(sig syscall.Signal) bool {
	if p.done {
		return false
	}
	p.kill(-p.cmd.Process.Pid, sig) // drop: a group already gone has nothing left to end
	return true
}

// signalName is sig's SSH name (RFC 4254 6.10: without "SIG").
func signalName(sig syscall.Signal) string {
	switch sig {
	case syscall.SIGABRT:
		return "ABRT"
	case syscall.SIGALRM:
		return "ALRM"
	case syscall.SIGFPE:
		return "FPE"
	case syscall.SIGHUP:
		return "HUP"
	case syscall.SIGILL:
		return "ILL"
	case syscall.SIGINT:
		return "INT"
	case syscall.SIGKILL:
		return "KILL"
	case syscall.SIGPIPE:
		return "PIPE"
	case syscall.SIGQUIT:
		return "QUIT"
	case syscall.SIGSEGV:
		return "SEGV"
	case syscall.SIGTERM:
		return "TERM"
	case syscall.SIGUSR1:
		return "USR1"
	case syscall.SIGUSR2:
		return "USR2"
	}
	return "SIG" + strconv.Itoa(int(sig))
}
