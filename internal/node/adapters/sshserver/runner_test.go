package sshserver

import (
	"bytes"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// me is this test's own account, which the test helper drops to.
func me(t testing.TB) Account {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	return Account{Name: "tester", UID: uint32(uid), GID: uint32(gid), Groups: []uint32{uint32(gid)}, Home: t.TempDir(), Shell: "/bin/sh"}
}

// testRunner runs the test binary as its (non-root) session helper.
func testRunner(t testing.TB) *HelperRunner {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	r := NewHelperRunner(exe, "linux")
	r.Args = []string{testHelperArg}
	r.ttyGID = -1
	return r
}

// syncBuf is a buffer safe for the copy goroutines.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func execSpec(t testing.TB, cmd string) Spec {
	a := me(t)
	return Spec{Account: a, Kind: KindExec, Command: cmd, Env: []string{"HOME=" + a.Home, "PATH=/usr/bin:/bin", "MARK=1"},
		Remote: netip.MustParseAddrPort("100.64.0.2:1")}
}

// An exec without a terminal: stdin in, stdout and stderr apart, the
// exit code, the spec's environment only, the home directory, and no
// descriptor beyond stdio (the spec pipe included) in the session.
func TestP8_RunnerExec(t *testing.T) {
	r := testRunner(t)
	var out, errb syncBuf
	spec := execSpec(t, `cat; echo err >&2; pwd; env | sort; for fd in 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do [ -e /dev/fd/$fd ] && echo leaked $fd; done; exit 3`)
	p, err := r.Start(spec, Stdio{In: strings.NewReader("input\n"), Out: &out, Err: &errb})
	if err != nil {
		t.Fatal(err)
	}
	exit := p.Wait()
	if exit.Code != 3 || errb.String() != "err\n" {
		t.Fatalf("exit %+v, stderr %q", exit, errb.String())
	}
	got := strings.Split(strings.TrimSpace(out.String()), "\n")
	// input, the home, HOME MARK PATH PWD SHLVL _ (the shell's own), and
	// no descriptor beyond stdio.
	if got[0] != "input" || !strings.HasSuffix(got[1], strings.TrimPrefix(spec.Account.Home, "/private")) || !strings.Contains(out.String(), "MARK=1\n") ||
		strings.Contains(out.String(), "GOFLAGS") || strings.Contains(out.String(), "leaked") {
		t.Fatalf("output %q", got)
	}
	p.Hangup() // after Wait: nothing
}

// A shell on a terminal: SSH_TTY set, the session's controlling
// terminal, sized, resizable; the master end gets the output.
func TestP8_RunnerPTY(t *testing.T) {
	r := testRunner(t)
	in, inW := io.Pipe()
	var out syncBuf
	spec := execSpec(t, `echo tty=$SSH_TTY; stty size; sleep 0.3; stty size; exit 0`)
	spec.PTY = &PTY{Term: "xterm", Cols: 100, Rows: 30}
	p, err := r.Start(spec, Stdio{In: in, Out: &out})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if err := p.Resize(90, 20); err != nil {
		t.Fatal(err)
	}
	exit := p.Wait()
	inW.Close()
	if exit.Code != 0 || !strings.Contains(out.String(), "tty=/dev/") || !strings.Contains(out.String(), "30 100") || !strings.Contains(out.String(), "20 90") {
		t.Fatalf("exit %+v output %q", exit, out.String())
	}
	if err := (&process{}).Resize(1, 1); err == nil {
		t.Error("resize without a terminal")
	}
}

// Hangup ends the process group with SIGHUP, and SIGKILL after the grace
// period for a process that ignores it.
func TestP8_RunnerHangup(t *testing.T) {
	r := testRunner(t)
	r.grace = 100 * time.Millisecond
	for cmd, sig := range map[string]string{"sleep 30": "HUP", "trap '' HUP; sleep 30": "KILL"} {
		p, err := r.Start(execSpec(t, cmd), Stdio{In: strings.NewReader(""), Out: io.Discard, Err: io.Discard})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(200 * time.Millisecond) // the trap is set
		p.Hangup()
		if exit := p.Wait(); exit.Signal != sig {
			t.Errorf("%s: %+v", cmd, exit)
		}
	}
}

// sftp runs the system sftp-server found (here a stand-in), or refuses
// when there is none.
func TestP8_RunnerSFTP(t *testing.T) {
	r := testRunner(t)
	r.GOOS = "testos"
	spec := execSpec(t, "")
	spec.Kind = KindSFTP
	if _, err := r.Start(spec, Stdio{}); err == nil || !strings.Contains(err.Error(), "no sftp-server") {
		t.Fatal(err)
	}
	sftpServers["testos"] = []string{"/nonexistent", "/bin/cat"}
	t.Cleanup(func() { delete(sftpServers, "testos") })
	var out syncBuf
	p, err := r.Start(spec, Stdio{In: strings.NewReader("sftp bytes"), Out: &out, Err: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if exit := p.Wait(); exit.Code != 0 || out.String() != "sftp bytes" {
		t.Fatalf("%+v %q", exit, out.String())
	}
}

// Start's failures: the PTY cannot be opened, given or sized; the
// helper cannot start; the helper never reads its spec.
func TestP8_RunnerStartFailures(t *testing.T) {
	ptySpec := execSpec(t, "true")
	ptySpec.PTY = &PTY{Cols: 80, Rows: 24}
	cases := map[string]func(r *HelperRunner) Spec{
		"open": func(r *HelperRunner) Spec {
			r.openPTY = func() (*os.File, *os.File, error) { return nil, nil, errors.New("no ptys") }
			return ptySpec
		},
		"chown": func(r *HelperRunner) Spec {
			r.chown = func(string, int, int) error { return syscall.EPERM }
			return ptySpec
		},
		"chmod": func(r *HelperRunner) Spec {
			r.chmod = func(string, os.FileMode) error { return syscall.EPERM }
			return ptySpec
		},
		"size": func(r *HelperRunner) Spec {
			r.openPTY = func() (*os.File, *os.File, error) { return os.Pipe() }
			r.chown = func(string, int, int) error { return nil }
			r.chmod = func(string, os.FileMode) error { return nil }
			return ptySpec
		},
		"start": func(r *HelperRunner) Spec {
			r.Path = "/nonexistent"
			return execSpec(t, "true")
		},
		"start with pty": func(r *HelperRunner) Spec {
			r.Path = "/nonexistent"
			return ptySpec
		},
		"spec unread": func(r *HelperRunner) Spec {
			r.Path, r.Args = "/usr/bin/true", nil
			return execSpec(t, strings.Repeat("x", 1<<20))
		},
	}
	for name, setup := range cases {
		r := testRunner(t)
		spec := setup(r)
		if p, err := r.Start(spec, Stdio{In: strings.NewReader(""), Out: io.Discard, Err: io.Discard}); err == nil {
			p.Wait()
			t.Errorf("%s: started", name)
		}
	}
	// A spec that does not encode.
	r := testRunner(t)
	bad := execSpec(t, "true")
	bad.Command = string([]byte{0xff})
	bad.Env = []string{"X=" + string([]byte{0xff})}
	if p, err := r.Start(bad, Stdio{In: strings.NewReader(""), Out: io.Discard, Err: io.Discard}); err == nil {
		p.Wait() // json replaces invalid UTF-8: it encodes after all
	}
}

func TestP8_SignalNames(t *testing.T) {
	for sig, want := range map[syscall.Signal]string{syscall.SIGABRT: "ABRT", syscall.SIGALRM: "ALRM", syscall.SIGFPE: "FPE", syscall.SIGHUP: "HUP",
		syscall.SIGILL: "ILL", syscall.SIGINT: "INT", syscall.SIGKILL: "KILL", syscall.SIGPIPE: "PIPE", syscall.SIGQUIT: "QUIT",
		syscall.SIGSEGV: "SEGV", syscall.SIGTERM: "TERM", syscall.SIGUSR1: "USR1", syscall.SIGUSR2: "USR2", syscall.SIGWINCH: "SIG28"} {
		if got := signalName(sig); got != want {
			t.Errorf("%d: %s", sig, got)
		}
	}
	if NewHelperRunner("/x", "linux").exists("/nonexistent") {
		t.Error("exists")
	}
}

// A PTY without a size keeps the default; output still draining from a
// background child is cut after the drain period; a pipe failure fails
// the start.
func TestP8_RunnerPTYEdges(t *testing.T) {
	r := testRunner(t)
	r.drain = 50 * time.Millisecond
	spec := execSpec(t, "(sleep 2 &); echo started")
	spec.PTY = &PTY{Term: "xterm"}
	var out syncBuf
	p, err := r.Start(spec, Stdio{In: strings.NewReader(""), Out: &out})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if exit := p.Wait(); exit.Code != 0 || time.Since(start) > time.Second {
		t.Fatalf("%+v after %v", exit, time.Since(start))
	}
	r.pipe = func() (*os.File, *os.File, error) { return nil, nil, errors.New("no fds") }
	for _, pt := range []*PTY{nil, {Cols: 1, Rows: 1}} {
		s := execSpec(t, "true")
		s.PTY = pt
		if _, err := r.Start(s, Stdio{In: strings.NewReader(""), Out: io.Discard, Err: io.Discard}); err == nil || !strings.Contains(err.Error(), "no fds") {
			t.Fatal(err)
		}
	}
}

// Review of phases 3-4: a PTY session whose helper never reads its spec
// fails at once: Wait does not wait for output copying that never began
// (no drain stall).
func TestP8_RunnerPTYSpecUnreadNoStall(t *testing.T) {
	r := testRunner(t)
	r.Path, r.Args = "/usr/bin/true", nil
	r.drain = 5 * time.Second
	r.chown = func(string, int, int) error { return nil }
	spec := execSpec(t, strings.Repeat("x", 1<<20))
	spec.PTY = &PTY{Cols: 80, Rows: 24}
	start := time.Now()
	if p, err := r.Start(spec, Stdio{In: strings.NewReader(""), Out: io.Discard, Err: io.Discard}); err == nil {
		p.Wait()
		t.Fatal("started")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Start took %v (drained an output copy that never began)", d)
	}
}

// Review of phases 3-4: Hangup (what Recheck's close does) ends a real
// PTY session: a shell's command by SIGHUP, one ignoring SIGHUP by
// SIGKILL after the grace period, and a background job of the session
// with the foreground one.
func TestP8_RunnerPTYHangup(t *testing.T) {
	r := testRunner(t)
	r.grace = 200 * time.Millisecond
	for cmd, sig := range map[string]string{"sleep 30": "HUP", "trap '' HUP; sleep 30": "KILL", "sleep 30 & sleep 30; wait": "HUP"} {
		spec := execSpec(t, cmd)
		spec.PTY = &PTY{Term: "xterm", Cols: 80, Rows: 24}
		in, inW := io.Pipe()
		t.Cleanup(func() { inW.Close() })
		var out syncBuf
		p, err := r.Start(spec, Stdio{In: in, Out: &out})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(200 * time.Millisecond) // the trap is set
		start := time.Now()
		p.Hangup()
		exit := p.Wait()
		if exit.Signal != sig || time.Since(start) > 3*time.Second {
			t.Errorf("%s: %+v after %v", cmd, exit, time.Since(start))
		}
	}
}

// killLog records the signals a runner sends (and sends them).
type killLog struct {
	mu   sync.Mutex
	sigs []syscall.Signal
}

func (k *killLog) kill(pid int, sig syscall.Signal) error {
	k.mu.Lock()
	k.sigs = append(k.sigs, sig)
	k.mu.Unlock()
	return syscall.Kill(pid, sig)
}

func (k *killLog) sent() []syscall.Signal {
	k.mu.Lock()
	defer k.mu.Unlock()
	return slices.Clone(k.sigs)
}

// Final review D: once a session's process is reaped its pid (and
// process group ID) may be reused, so no signal is sent after that, even
// while Wait still drains output a background child holds open (without
// a terminal too); the output written before the end still arrives, and
// the SIGKILL timer of a Hangup sends nothing once the process ended.
func TestP8_RunnerNoSignalAfterReap(t *testing.T) {
	for _, withPTY := range []bool{false, true} {
		r := testRunner(t)
		k := &killLog{}
		r.kill, r.drain, r.grace = k.kill, 400*time.Millisecond, 100*time.Millisecond
		spec := execSpec(t, "echo before; sleep 2 & exit 0")
		if withPTY {
			spec.PTY = &PTY{Term: "xterm", Cols: 80, Rows: 24}
		}
		var out syncBuf
		p, err := r.Start(spec, Stdio{In: strings.NewReader(""), Out: &out, Err: io.Discard})
		if err != nil {
			t.Fatal(err)
		}
		pr := p.(*process)
		pid := pr.cmd.Process.Pid
		waited := make(chan Exit, 1)
		go func() { waited <- p.Wait() }()
		deadline := time.Now().Add(5 * time.Second)
		for syscall.Kill(pid, 0) != syscall.ESRCH { // reaped: the pid is free
			if time.Now().After(deadline) {
				t.Fatal("the shell was not reaped")
			}
			time.Sleep(5 * time.Millisecond)
		}
		// Wait marks the reap (done) right after Cmd.Wait returns, well
		// before the 400 ms drain the background child forces; the few
		// instructions between the kernel's reap and that mark are the
		// accepted gap (plan row 32), so the hangup comes after the mark.
		marked := time.Now().Add(200 * time.Millisecond)
		for {
			pr.mu.Lock()
			done := pr.done
			pr.mu.Unlock()
			if done {
				break
			}
			if time.Now().After(marked) {
				t.Fatalf("pty %v: the reap was not marked within 200 ms", withPTY)
			}
			time.Sleep(time.Millisecond)
		}
		p.Hangup()
		exit := <-waited
		time.Sleep(2 * r.grace) // a SIGKILL timer would have fired
		if s := k.sent(); len(s) != 0 {
			t.Fatalf("pty %v: signals %v sent after the reap", withPTY, s)
		}
		if exit.Code != 0 || !strings.Contains(out.String(), "before") {
			t.Fatalf("pty %v: %+v %q", withPTY, exit, out.String())
		}
	}
	// A Hangup's SIGKILL timer stops once the process ended on SIGHUP.
	r := testRunner(t)
	k := &killLog{}
	r.kill, r.grace = k.kill, 200*time.Millisecond
	p, err := r.Start(execSpec(t, "sleep 30"), Stdio{In: strings.NewReader(""), Out: io.Discard, Err: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	p.Hangup()
	p.Hangup() // one SIGKILL timer
	if exit := p.Wait(); exit.Signal != "HUP" {
		t.Fatalf("%+v", exit)
	}
	time.Sleep(2 * r.grace)
	if s := k.sent(); !slices.Equal(s, []syscall.Signal{syscall.SIGHUP, syscall.SIGHUP}) {
		t.Fatalf("signals %v", s)
	}
}

// Without a terminal a session takes three pipes (output, error, spec):
// each failing fails the start, naming it.
func TestP8_RunnerPipeFailures(t *testing.T) {
	for n, want := range []string{"output pipe", "error pipe", "spec pipe"} {
		r := testRunner(t)
		calls := 0
		r.pipe = func() (*os.File, *os.File, error) {
			if calls++; calls > n {
				return nil, nil, errors.New("no fds")
			}
			return os.Pipe()
		}
		if _, err := r.Start(execSpec(t, "true"), Stdio{In: strings.NewReader(""), Out: io.Discard, Err: io.Discard}); err == nil ||
			!strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "no fds") {
			t.Errorf("pipe %d: %v", n, err)
		}
	}
}
