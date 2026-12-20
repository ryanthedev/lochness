// The session helper's privilege drop (setgroups with the primary group
// first and, on macOS, at most 16 groups; setgid; setuid; then checking
// the ids) and macOS's login -f arguments follow Tailscale's tailssh
// (ssh/tailssh/incubator.go doDropPrivileges, setGroups and loginArgs),
// re-written from reading:
//
// Copyright (c) 2020 Tailscale Inc & contributors.
// Use of this source code is governed by a BSD-3-Clause license that
// can be found in the NOTICE file at the root of this repository.

package sshserver

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// HelperArg is the first argument that makes lochnessd its session helper
// (Helper); cmd/lochnessd dispatches it before anything else.
const HelperArg = "ssh-session-helper"

// specFD is the inherited descriptor the helper reads its spec from
// (exec.Cmd.ExtraFiles[0]); a test points it at its own pipe.
var specFD uintptr = 3

// loginPath is macOS's login(1).
const loginPath = "/usr/bin/login"

// maxGroupsDarwin is how many groups macOS's setgroups takes.
const maxGroupsDarwin = 16

// helperSpec is what the parent tells the helper: the account, what to
// run and its whole environment.
type helperSpec struct {
	User       string
	UID, GID   uint32
	Groups     []uint32
	Home       string
	Shell      string
	Kind       Kind
	Command    string
	Env        []string
	TTY        bool
	RemoteIP   string
	SFTPServer string
}

// check refuses a spec the helper must not act on.
func (s helperSpec) check() error {
	switch {
	case wire.CheckSSHUser(s.User) != nil:
		return fmt.Errorf("user %q", s.User)
	case len(s.Groups) == 0:
		return errors.New("no groups")
	case !path.IsAbs(s.Home) || !path.IsAbs(s.Shell):
		return fmt.Errorf("home %q or shell %q is not absolute", s.Home, s.Shell)
	case s.Kind < KindShell || s.Kind > KindSFTP:
		return fmt.Errorf("kind %d", s.Kind)
	case s.Kind == KindSFTP && !path.IsAbs(s.SFTPServer):
		return fmt.Errorf("sftp-server %q is not absolute", s.SFTPServer)
	case slices.ContainsFunc(s.Env, func(e string) bool { return !strings.Contains(e, "=") }):
		return errors.New("an environment entry without '='")
	}
	return nil
}

// program is what the session execs once privileges are dropped: the
// login shell (argv[0] "-sh"), the shell with -c, or sftp-server.
func (s helperSpec) program() (file string, argv []string) {
	switch s.Kind {
	case KindExec:
		return s.Shell, []string{s.Shell, "-c", s.Command}
	case KindSFTP:
		return s.SFTPServer, []string{s.SFTPServer}
	}
	return s.Shell, []string{"-" + path.Base(s.Shell)}
}

// loginArgs are macOS login -f's arguments: preserve the environment, no
// banner without a terminal, the remote host, the user, and for exec the
// shell with -c.
func (s helperSpec) loginArgs() []string {
	args := []string{"login", "-f", "-p"}
	if !s.TTY {
		args = append(args, "-q")
	}
	args = append(args, "-h", s.RemoteIP, s.User)
	if s.Kind == KindExec {
		args = append(args, s.Shell, "-c", s.Command)
	}
	return args
}

// helperOS is the helper's OS calls; tests replace them.
type helperOS struct {
	goos                    string
	geteuid                 func() int
	spec                    func() io.ReadCloser
	closeOnExec             func() error
	setgroups               func([]int) error
	setgid, setuid          func(int) error
	getuid, getgid, getegid func() int
	chdir                   func(string) error
	exec                    func(file string, argv, env []string) error
	exists                  func(string) bool
}

// realOS is the helper's real OS.
func realOS() helperOS {
	return helperOS{goos: runtime.GOOS, geteuid: os.Geteuid, spec: func() io.ReadCloser { return os.NewFile(specFD, "session spec") },
		closeOnExec: closeOnExecAll, setgroups: syscall.Setgroups, setgid: syscall.Setgid, setuid: syscall.Setuid,
		getuid: os.Getuid, getgid: os.Getgid, getegid: os.Getegid, chdir: os.Chdir, exec: syscall.Exec,
		exists: func(name string) bool {
			_, err := os.Stat(name)
			return err == nil
		}}
}

// fdDir lists the process's open descriptors; a test breaks it.
var fdDir = "/dev/fd"

// closeOnExecAll marks every open descriptor above stderr close-on-exec,
// so nothing of lochnessd's (the TUN, sockets, the state directory, the
// log) reaches the session, whatever opened it without O_CLOEXEC.
func closeOnExecAll() error {
	ents, err := os.ReadDir(fdDir)
	if err != nil {
		return fmt.Errorf("listing the open descriptors: %w", err)
	}
	for _, e := range ents {
		if fd, err := strconv.Atoi(e.Name()); err == nil && fd > 2 {
			syscall.CloseOnExec(fd)
		}
	}
	return nil
}

// Helper is the session helper's whole run (lochnessd ssh-session-helper):
// it returns an exit code only when it cannot exec the session.
func Helper(stderr io.Writer) int { return helper(realOS(), stderr) }

// helper reads the spec, closes every other descriptor at exec, and
// execs the session: on macOS, shell and exec through login -f (which
// switches the user itself); otherwise, and if login cannot be run, after
// dropping privileges here, in the home directory (else /). Its errors go
// to the session's stderr; 255 is a setup failure, 127 a program not
// found, 126 one that could not be run.
func helper(o helperOS, stderr io.Writer) int {
	fail := func(code int, format string, args ...any) int {
		fmt.Fprintf(stderr, "lochness: "+format+"\r\n", args...) // drop: the session's stderr is gone; the exit code still says it
		return code
	}
	if o.geteuid() != 0 {
		return fail(255, "the session helper runs only as root, started by lochnessd")
	}
	s, err := readSpec(o.spec())
	if err != nil {
		return fail(255, "reading the session: %v", err)
	}
	if err := o.closeOnExec(); err != nil {
		return fail(255, "%v", err)
	}
	if o.goos == "darwin" && s.Kind != KindSFTP && o.exists(loginPath) {
		err := o.exec(loginPath, s.loginArgs(), s.Env)
		fmt.Fprintf(stderr, "lochness: login -f: %v; starting the session directly\r\n", err) // drop: as above
	}
	if err := drop(o, s); err != nil {
		return fail(255, "dropping privileges: %v", err)
	}
	if err := o.chdir(s.Home); err != nil {
		fmt.Fprintf(stderr, "Could not chdir to home directory %s: %v\r\n", s.Home, err) // drop: as above
		if err := o.chdir("/"); err != nil {
			return fail(255, "chdir /: %v", err)
		}
	}
	file, argv := s.program()
	err = o.exec(file, argv, s.Env)
	if errors.Is(err, fs.ErrNotExist) {
		return fail(127, "%s: %v", file, err)
	}
	return fail(126, "%s: %v", file, err)
}

// readSpec reads and checks the spec (at most 1 MiB), closing r.
func readSpec(r io.ReadCloser) (helperSpec, error) {
	defer r.Close() // drop: read only; the decode's error is the one that matters
	var s helperSpec
	dec := json.NewDecoder(io.LimitReader(r, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return helperSpec{}, err
	}
	if err := s.check(); err != nil {
		return helperSpec{}, fmt.Errorf("invalid session: %w", err)
	}
	return s, nil
}

// drop switches to the account for good: groups (primary first; at most
// 16 on macOS), gid, uid, in that order; then checks every id and, for a
// user other than root, that setuid(0) now fails.
func drop(o helperOS, s helperSpec) error {
	groups := []int{int(s.GID)}
	for _, g := range s.Groups {
		if !slices.Contains(groups, int(g)) {
			groups = append(groups, int(g))
		}
	}
	if o.goos == "darwin" && len(groups) > maxGroupsDarwin {
		groups = groups[:maxGroupsDarwin]
	}
	if err := o.setgroups(groups); err != nil {
		return fmt.Errorf("setgroups: %w", err)
	}
	if err := o.setgid(int(s.GID)); err != nil {
		return fmt.Errorf("setgid %d: %w", s.GID, err)
	}
	if err := o.setuid(int(s.UID)); err != nil {
		return fmt.Errorf("setuid %d: %w", s.UID, err)
	}
	uid, gid := int(s.UID), int(s.GID)
	if o.getuid() != uid || o.geteuid() != uid || o.getgid() != gid || o.getegid() != gid {
		return fmt.Errorf("ids after the drop: uid %d euid %d gid %d egid %d, want uid %d gid %d", o.getuid(), o.geteuid(), o.getgid(), o.getegid(), uid, gid)
	}
	if uid != 0 && o.setuid(0) == nil {
		return errors.New("setuid(0) succeeded after the drop")
	}
	return nil
}
