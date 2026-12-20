package sshserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// fakeOS is a stateful helperOS: root until setuid, recording calls.
type fakeOS struct {
	goos           string
	euid           int
	uid, gid, egid int
	spec           string
	calls          []string
	fail           map[string]error // by call name
	setuid0Works   bool
	loginExists    bool
	lieAfterDrop   bool
	chdirFails     map[string]bool
	execErr        error
	execd          [][]string
	execEnv        [][]string
}

func (f *fakeOS) os() helperOS {
	return helperOS{goos: f.goos,
		geteuid: func() int { return f.euid },
		spec:    func() io.ReadCloser { return io.NopCloser(strings.NewReader(f.spec)) },
		closeOnExec: func() error {
			f.calls = append(f.calls, "cloexec")
			return f.fail["cloexec"]
		},
		setgroups: func(g []int) error {
			f.calls = append(f.calls, fmt.Sprint("setgroups", g))
			return f.fail["setgroups"]
		},
		setgid: func(g int) error {
			f.calls = append(f.calls, fmt.Sprint("setgid ", g))
			if err := f.fail["setgid"]; err != nil {
				return err
			}
			f.gid, f.egid = g, g
			return nil
		},
		setuid: func(u int) error {
			f.calls = append(f.calls, fmt.Sprint("setuid ", u))
			if err := f.fail["setuid"]; err != nil {
				return err
			}
			if u == 0 && f.euid != 0 && !f.setuid0Works {
				return syscall.EPERM
			}
			f.uid, f.euid = u, u
			if f.lieAfterDrop {
				f.euid = 0
			}
			return nil
		},
		getuid: func() int { return f.uid }, getgid: func() int { return f.gid }, getegid: func() int { return f.egid },
		chdir: func(d string) error {
			f.calls = append(f.calls, "chdir "+d)
			if f.chdirFails[d] {
				return fs.ErrNotExist
			}
			return nil
		},
		exec: func(file string, argv, env []string) error {
			f.calls = append(f.calls, "exec "+file)
			f.execd = append(f.execd, argv)
			f.execEnv = append(f.execEnv, env)
			return f.execErr
		},
		exists: func(name string) bool { return name == loginPath && f.loginExists },
	}
}

func specJSON(t testing.TB, s helperSpec) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var aliceSpec = helperSpec{User: "alice", UID: 1001, GID: 1001, Groups: []uint32{27, 1001, 100}, Home: "/home/alice", Shell: "/bin/bash",
	Kind: KindShell, Env: []string{"HOME=/home/alice", "TERM=xterm"}, TTY: true, RemoteIP: "100.64.0.2"}

// DW-4.2 (unit, Linux): the drop's order is setgroups (primary first,
// once), setgid, setuid; then the ids are checked and setuid(0) must
// fail; only then the home directory and the exec, with the spec's
// environment alone; the descriptors are marked close-on-exec first.
func TestP8_DW_4_2_HelperDropOrder(t *testing.T) {
	f := &fakeOS{goos: "linux", spec: specJSON(t, aliceSpec), execErr: errors.New("exec ok")}
	var stderr bytes.Buffer
	helper(f.os(), &stderr)
	want := []string{"cloexec", "setgroups[1001 27 100]", "setgid 1001", "setuid 1001", "setuid 0", "chdir /home/alice", "exec /bin/bash"}
	if !slices.Equal(f.calls, want) {
		t.Fatalf("calls %q", f.calls)
	}
	if !slices.Equal(f.execd[0], []string{"-bash"}) || !slices.Equal(f.execEnv[0], aliceSpec.Env) {
		t.Errorf("exec %q %q", f.execd, f.execEnv)
	}
}

// The helper's exits: 127 for a program not found, 126 for one that
// cannot run, 255 for every setup failure, each with its message.
func TestP8_HelperFailures(t *testing.T) {
	type tc struct {
		name string
		f    *fakeOS
		code int
		msg  string
	}
	base := func(mod func(*fakeOS)) *fakeOS {
		f := &fakeOS{goos: "linux", spec: specJSON(t, aliceSpec), execErr: syscall.EACCES, fail: map[string]error{}, chdirFails: map[string]bool{}}
		mod(f)
		return f
	}
	bad := func(mod func(*helperSpec)) func(*fakeOS) {
		return func(f *fakeOS) {
			s := aliceSpec
			mod(&s)
			f.spec = specJSON(t, s)
		}
	}
	for _, c := range []tc{
		{"not root", base(func(f *fakeOS) { f.euid = 1001 }), 255, "runs only as root"},
		{"bad json", base(func(f *fakeOS) { f.spec = "{" }), 255, "reading the session"},
		{"unknown field", base(func(f *fakeOS) { f.spec = `{"Evil":1}` }), 255, "unknown field"},
		{"bad user", base(bad(func(s *helperSpec) { s.User = "a b" })), 255, "invalid session: user"},
		{"no groups", base(bad(func(s *helperSpec) { s.Groups = nil })), 255, "no groups"},
		{"relative home", base(bad(func(s *helperSpec) { s.Home = "home" })), 255, "not absolute"},
		{"bad kind", base(bad(func(s *helperSpec) { s.Kind = 7 })), 255, "kind 7"},
		{"sftp without server", base(bad(func(s *helperSpec) { s.Kind = KindSFTP })), 255, "sftp-server"},
		{"bad env", base(bad(func(s *helperSpec) { s.Env = []string{"X"} })), 255, "without '='"},
		{"cloexec", base(func(f *fakeOS) { f.fail["cloexec"] = errors.New("no /dev/fd") }), 255, "no /dev/fd"},
		{"setgroups", base(func(f *fakeOS) { f.fail["setgroups"] = syscall.EPERM }), 255, "dropping privileges: setgroups"},
		{"setgid", base(func(f *fakeOS) { f.fail["setgid"] = syscall.EPERM }), 255, "setgid 1001"},
		{"setuid", base(func(f *fakeOS) { f.fail["setuid"] = syscall.EPERM }), 255, "setuid 1001"},
		{"ids wrong", base(func(f *fakeOS) { f.lieAfterDrop = true }), 255, "ids after the drop"},
		{"setuid 0 works", base(func(f *fakeOS) { f.setuid0Works = true; f.lieAfterDrop = false }), 255, "setuid(0) succeeded"},
		{"no home, no root", base(func(f *fakeOS) { f.chdirFails = map[string]bool{"/home/alice": true, "/": true} }), 255, "chdir /"},
		{"not found", base(func(f *fakeOS) { f.execErr = syscall.ENOENT }), 127, "/bin/bash: no such file"},
		{"cannot run", base(func(f *fakeOS) {}), 126, "/bin/bash: permission denied"},
	} {
		var stderr bytes.Buffer
		if code := helper(c.f.os(), &stderr); code != c.code || !strings.Contains(stderr.String(), c.msg) {
			t.Errorf("%s: %d %q", c.name, code, stderr.String())
		}
	}
}

// A missing home: the session starts in / with OpenSSH's message.
func TestP8_HelperMissingHome(t *testing.T) {
	f := &fakeOS{goos: "linux", spec: specJSON(t, aliceSpec), execErr: syscall.ENOENT, chdirFails: map[string]bool{"/home/alice": true}}
	var stderr bytes.Buffer
	helper(f.os(), &stderr)
	if !slices.Contains(f.calls, "chdir /") || !strings.Contains(stderr.String(), "Could not chdir to home directory /home/alice") {
		t.Fatalf("%q %q", f.calls, stderr.String())
	}
}

// A root session (allowed by the core) skips the setuid(0) check.
func TestP8_HelperRootSession(t *testing.T) {
	s := aliceSpec
	s.UID, s.GID, s.Groups = 0, 0, []uint32{0}
	f := &fakeOS{goos: "linux", spec: specJSON(t, s), execErr: syscall.ENOENT}
	helper(f.os(), io.Discard)
	if n := strings.Count(strings.Join(f.calls, "|"), "setuid 0"); n != 1 {
		t.Fatalf("%q", f.calls)
	}
}

// macOS: shell and exec go through login -f (environment kept, -q
// without a terminal); if login cannot run, the session starts after the
// drop, with at most 16 groups; sftp never goes through login.
func TestP8_HelperDarwin(t *testing.T) {
	exec := aliceSpec
	exec.Kind, exec.Command, exec.TTY = KindExec, "uptime", false
	for i := range 20 {
		exec.Groups = append(exec.Groups, uint32(2000+i))
	}
	f := &fakeOS{goos: "darwin", spec: specJSON(t, exec), loginExists: true, execErr: syscall.ENOENT}
	var stderr bytes.Buffer
	helper(f.os(), &stderr)
	wantLogin := []string{"login", "-f", "-p", "-q", "-h", "100.64.0.2", "alice", "/bin/bash", "-c", "uptime"}
	if len(f.execd) != 2 || !slices.Equal(f.execd[0], wantLogin) || !slices.Equal(f.execd[1], []string{"/bin/bash", "-c", "uptime"}) {
		t.Fatalf("execs %q", f.execd)
	}
	if f.calls[1] != "exec "+loginPath || !strings.Contains(stderr.String(), "login -f:") {
		t.Fatalf("%q %q", f.calls, stderr.String())
	}
	groups := f.calls[2]
	if n := len(strings.Fields(groups)); n != maxGroupsDarwin || !strings.HasPrefix(groups, "setgroups[1001 27") {
		t.Errorf("groups %q (%d)", groups, n)
	}
	if got := aliceSpec.loginArgs(); !slices.Equal(got, []string{"login", "-f", "-p", "-h", "100.64.0.2", "alice"}) {
		t.Errorf("shell login %q", got)
	}
	sftp := aliceSpec
	sftp.Kind, sftp.SFTPServer = KindSFTP, "/usr/libexec/sftp-server"
	f = &fakeOS{goos: "darwin", spec: specJSON(t, sftp), loginExists: true, execErr: syscall.ENOENT}
	helper(f.os(), io.Discard)
	if len(f.execd) != 1 || !slices.Equal(f.execd[0], []string{"/usr/libexec/sftp-server"}) {
		t.Fatalf("sftp execs %q", f.execd)
	}
}

// The real OS seams: Helper refuses a non-root caller; closeOnExecAll
// marks descriptors; realOS reads its spec from specFD.
func TestP8_HelperRealOS(t *testing.T) {
	if os.Geteuid() != 0 {
		var stderr bytes.Buffer
		if code := Helper(&stderr); code != 255 || !strings.Contains(stderr.String(), "only as root") {
			t.Fatalf("%d %q", code, stderr.String())
		}
	}
	if err := closeOnExecAll(); err != nil {
		t.Fatal(err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	fd, err := syscall.Dup(int(r.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	saved := specFD
	t.Cleanup(func() { specFD = saved })
	specFD = uintptr(fd)
	o := realOS()
	w.Write([]byte(specJSON(t, aliceSpec)))
	w.Close()
	s, err := readSpec(o.spec())
	if err != nil || s.User != "alice" {
		t.Fatal(s, err)
	}
	if !o.exists("/bin/sh") || o.exists("/nonexistent") {
		t.Error("exists")
	}
}

func TestP8_CloseOnExecNoFDDir(t *testing.T) {
	saved := fdDir
	t.Cleanup(func() { fdDir = saved })
	fdDir = "/nonexistent"
	if err := closeOnExecAll(); err == nil {
		t.Fatal("no error")
	}
}
