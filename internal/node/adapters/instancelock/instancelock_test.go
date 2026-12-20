package instancelock

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func swap[T any](t *testing.T, p *T, v T) {
	t.Helper()
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

func hostMsg(pid, path string) string {
	return fmt.Sprintf("another lochnessd (pid %s) is running on this host (lock %s); v1 runs one per host", pid, path)
}

func mustHost(t *testing.T, path string) *Lock {
	t.Helper()
	l, err := Host(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

// A second Host on a held path is refused with ErrHeld, naming the
// holder's pid (here this process: flock locks are per open file, so two
// opens in one process conflict) and the path; the refusal leaves the
// holder's pid in the file.
func TestHostRefusesASecondHolder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "host.lock")
	mustHost(t, path)
	_, err := Host(path)
	pid := strconv.Itoa(os.Getpid())
	if !errors.Is(err, ErrHeld) || err.Error() != hostMsg(pid, path) {
		t.Fatalf("second Host = %v, want %q", err, hostMsg(pid, path))
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != pid+"\n" {
		t.Fatalf("lock file = %q, %v; want the holder's pid", b, err)
	}
}

// Close releases the lock: the next Host takes it.
func TestCloseReleases(t *testing.T) {
	path := filepath.Join(t.TempDir(), "host.lock")
	l, err := Host(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	mustHost(t, path)
}

func TestStateDirRefusesASecondHolder(t *testing.T) {
	dir := t.TempDir()
	l, err := StateDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, err = StateDir(dir)
	path := filepath.Join(dir, StateName)
	want := fmt.Sprintf("another lochnessd (pid %d) is using the state directory %s (lock %s)", os.Getpid(), dir, path)
	if !errors.Is(err, ErrHeld) || err.Error() != want {
		t.Fatalf("second StateDir = %v, want %q", err, want)
	}
	// The host lock and the state lock are separate files.
	if _, err := Host(filepath.Join(dir, "host.lock")); err != nil {
		t.Fatalf("Host beside a held state lock: %v", err)
	}
}

// A lock held by someone who wrote no pid (or something other than a
// positive number) is still refused, with an unknown pid.
func TestUnknownPIDStillRefused(t *testing.T) {
	for name, content := range map[string]string{"empty": "", "garbage": "not a pid\n", "zero": "0\n", "negative": "-4\n"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "host.lock")
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			f, err := os.OpenFile(path, os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
				t.Fatal(err)
			}
			if _, err := Host(path); !errors.Is(err, ErrHeld) || err.Error() != hostMsg("unknown", path) {
				t.Fatalf("Host = %v, want %q", err, hostMsg("unknown", path))
			}
		})
	}
}

// A holder in another process is named by its pid; once it is killed
// (SIGKILL, no cleanup of its own) the kernel has dropped its lock and the
// next Host takes it.
func TestKilledHolderReleases(t *testing.T) {
	path := filepath.Join(t.TempDir(), "host.lock")
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperHold$")
	cmd.Env = append(os.Environ(), "INSTANCELOCK_HELPER="+path)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := cmd.StdinPipe() // the helper blocks reading it
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	killed := false
	t.Cleanup(func() {
		if !killed {
			cmd.Process.Kill()
			cmd.Wait()
		}
		stdin.Close()
	})
	if line, err := bufio.NewReader(out).ReadString('\n'); err != nil || line != "held\n" {
		t.Fatalf("helper said %q, %v", line, err)
	}
	pid := strconv.Itoa(cmd.Process.Pid)
	if _, err := Host(path); !errors.Is(err, ErrHeld) || err.Error() != hostMsg(pid, path) {
		t.Fatalf("Host while the helper holds it = %v, want %q", err, hostMsg(pid, path))
	}
	if err := cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	cmd.Wait() // drop: the helper dies of SIGKILL, an error by design
	killed = true
	mustHost(t, path)
}

// TestHelperHold is TestKilledHolderReleases's other process: it holds the
// lock, says so and waits on stdin until it is killed.
func TestHelperHold(t *testing.T) {
	path := os.Getenv("INSTANCELOCK_HELPER")
	if path == "" {
		t.Skip("the helper of TestKilledHolderReleases")
	}
	l, err := Host(path)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println("held")
	io.Copy(io.Discard, os.Stdin)
	runtime.KeepAlive(l) // the file's finalizer would release the flock
}

// A lock is never taken through a symlink.
func TestSymlinkRefused(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "host.lock")
	if err := os.Symlink(filepath.Join(dir, "target"), path); err != nil {
		t.Fatal(err)
	}
	if _, err := Host(path); err == nil || errors.Is(err, ErrHeld) || !strings.HasPrefix(err.Error(), "instancelock: ") {
		t.Fatalf("Host through a symlink = %v, want an open error", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "target")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the symlink's target was created: %v", err)
	}
}

func TestAcquireErrors(t *testing.T) {
	boom := errors.New("boom")
	t.Run("dir missing", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "missing", "host.lock")
		if _, err := Host(path); err == nil || errors.Is(err, ErrHeld) || !strings.HasPrefix(err.Error(), "instancelock: stat ") {
			t.Fatalf("Host = %v", err)
		}
	})
	t.Run("open", func(t *testing.T) {
		path := t.TempDir() // a directory: no O_RDWR open
		if _, err := Host(path); err == nil || errors.Is(err, ErrHeld) || !strings.Contains(err.Error(), "instancelock: open "+path) {
			t.Fatalf("Host = %v", err)
		}
	})
	t.Run("state dir", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "f")
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := StateDir(filepath.Join(file, "s")); err == nil || !strings.HasPrefix(err.Error(), "instancelock: mkdir ") {
			t.Fatalf("StateDir under a file = %v", err)
		}
	})
	t.Run("flock", func(t *testing.T) {
		swap(t, &flock, func(*os.File) error { return boom })
		path := filepath.Join(t.TempDir(), "host.lock")
		if _, err := Host(path); !errors.Is(err, boom) || errors.Is(err, ErrHeld) || err.Error() != "instancelock: locking "+path+": boom" {
			t.Fatalf("Host = %v", err)
		}
	})
	t.Run("pid", func(t *testing.T) {
		real := writePID
		swap(t, &writePID, func(*os.File, int) error { return boom })
		path := filepath.Join(t.TempDir(), "host.lock")
		if _, err := Host(path); !errors.Is(err, boom) || err.Error() != "instancelock: writing the pid into "+path+": boom" {
			t.Fatalf("Host = %v", err)
		}
		writePID = real
		mustHost(t, path) // the failed Host released its lock
	})
}

// writePID replaces what the file held (a longer old pid leaves no tail)
// and reports a file it cannot truncate.
func TestWritePID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "host.lock")
	if err := os.WriteFile(path, []byte("123456789\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := writePID(f, 42); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "42\n" {
		t.Fatalf("file = %q, want 42", b)
	}
	ro, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if err := writePID(ro, 7); err == nil {
		t.Fatal("writePID on a read-only file succeeded")
	}
}

// A missing state directory is made (0700) before its lock is taken.
func TestStateDirMakesTheDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new", "state")
	l, err := StateDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("state dir %v, %v; want 0700", fi, err)
	}
}

// Plan 3 row 198: a lock directory group or others may write without the
// sticky bit is refused before any file is made in it; with the sticky
// bit (as /tmp) it is accepted.
func TestLockDirChecked(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "host.lock")
	want := fmt.Sprintf("instancelock: lock directory %s has mode 0777, writable by group or others without the sticky bit", dir)
	if _, err := Host(path); err == nil || err.Error() != want {
		t.Fatalf("Host = %v, want %q", err, want)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lock file made in a refused dir: %v", err)
	}
	if err := os.Chmod(dir, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	mustHost(t, path)
}

// dirInfo is a directory's metadata with an owner, as statDir returns.
type dirInfo struct {
	fs.FileInfo
	mode fs.FileMode
	sys  any
}

func (d dirInfo) Mode() fs.FileMode { return d.mode }
func (d dirInfo) Sys() any          { return d.sys }

// macOS ships /var/run as root:daemon 0775 (no sticky bit), so a lock
// directory only a system group may write is accepted when root owns it;
// world-writable, another owner, another group or no owner to check is
// still refused.
func TestLockDirSystemGroup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "host.lock")
	real, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		mode fs.FileMode
		sys  any
		ok   bool
	}{
		{"macOS /var/run root:daemon 0775", fs.ModeDir | 0o775, &syscall.Stat_t{Uid: 0, Gid: 1}, true},
		{"root:wheel 0775", fs.ModeDir | 0o775, &syscall.Stat_t{Uid: 0, Gid: 0}, true},
		{"root:staff 0775", fs.ModeDir | 0o775, &syscall.Stat_t{Uid: 0, Gid: 20}, false},
		{"user:daemon 0775", fs.ModeDir | 0o775, &syscall.Stat_t{Uid: 501, Gid: 1}, false},
		{"root:daemon 0777", fs.ModeDir | 0o777, &syscall.Stat_t{Uid: 0, Gid: 1}, false},
		{"no owner", fs.ModeDir | 0o775, nil, false},
	} {
		swap(t, &groupDirOK, true)
		t.Run(c.name, func(t *testing.T) {
			swap(t, &statDir, func(string) (fs.FileInfo, error) { return dirInfo{real, c.mode, c.sys}, nil })
			l, err := Host(path)
			if c.ok {
				if err != nil {
					t.Fatalf("Host = %v, want accepted", err)
				}
				l.Close()
				return
			}
			want := fmt.Sprintf("instancelock: lock directory %s has mode %#o, writable by group or others without the sticky bit", dir, c.mode.Perm())
			if err == nil || err.Error() != want {
				t.Fatalf("Host = %v, want %q", err, want)
			}
		})
	}
}

// Off macOS (Linux's /run is root 0755) a root:daemon 0775 lock
// directory stays refused.
func TestLockDirSystemGroupOnlyMacOS(t *testing.T) {
	dir := t.TempDir()
	real, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	swap(t, &groupDirOK, false)
	swap(t, &statDir, func(string) (fs.FileInfo, error) {
		return dirInfo{real, fs.ModeDir | 0o775, &syscall.Stat_t{Uid: 0, Gid: 1}}, nil
	})
	if _, err := Host(filepath.Join(dir, "host.lock")); err == nil {
		t.Fatal("Host accepted a group-writable dir off macOS")
	}
}

// Plan 3 row 198: a lock file with a second name, writable by group or
// others, or owned by another uid is refused, and its content (perhaps
// another file's, through a hard link) is never truncated.
func TestLockFileChecked(t *testing.T) {
	t.Run("hard link", func(t *testing.T) {
		dir := t.TempDir()
		victim, path := filepath.Join(dir, "victim"), filepath.Join(dir, "host.lock")
		if err := os.WriteFile(victim, []byte("precious\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(victim, path); err != nil {
			t.Fatal(err)
		}
		want := "instancelock: lock " + path + " has 2 links, want 1 (a hard link to it exists): remove it"
		if _, err := Host(path); err == nil || err.Error() != want {
			t.Fatalf("Host = %v, want %q", err, want)
		}
		if b, _ := os.ReadFile(victim); string(b) != "precious\n" {
			t.Fatalf("the linked file became %q", b)
		}
	})
	t.Run("writable", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "host.lock")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o620); err != nil {
			t.Fatal(err)
		}
		want := "instancelock: lock " + path + " has mode 0620, writable by group or others: remove it"
		if _, err := Host(path); err == nil || err.Error() != want {
			t.Fatalf("Host = %v, want %q", err, want)
		}
	})
	t.Run("owner", func(t *testing.T) {
		swap(t, &euid, func() int { return 4242 })
		path := filepath.Join(t.TempDir(), "host.lock")
		want := fmt.Sprintf("instancelock: lock %s is owned by uid %d, not by this process's uid 4242: remove it", path, os.Geteuid())
		if _, err := Host(path); err == nil || err.Error() != want {
			t.Fatalf("Host = %v, want %q", err, want)
		}
	})
	t.Run("not regular", func(t *testing.T) {
		swap(t, &fstat, func(*os.File) (fs.FileInfo, error) { return fakeInfo{mode: fs.ModeNamedPipe | 0o600}, nil })
		path := filepath.Join(t.TempDir(), "host.lock")
		want := "instancelock: lock " + path + " is not a regular file (p---------)"
		if _, err := Host(path); err == nil || err.Error() != want {
			t.Fatalf("Host = %v, want %q", err, want)
		}
	})
	t.Run("no stat_t", func(t *testing.T) {
		swap(t, &fstat, func(*os.File) (fs.FileInfo, error) { return fakeInfo{mode: 0o600}, nil })
		path := filepath.Join(t.TempDir(), "host.lock")
		if _, err := Host(path); err == nil || err.Error() != "instancelock: lock "+path+": no owner or link count to check" {
			t.Fatalf("Host = %v", err)
		}
	})
	t.Run("fstat", func(t *testing.T) {
		swap(t, &fstat, func(*os.File) (fs.FileInfo, error) { return nil, errors.New("boom") })
		if _, err := Host(filepath.Join(t.TempDir(), "host.lock")); err == nil || err.Error() != "instancelock: boom" {
			t.Fatalf("Host = %v", err)
		}
	})
}

// fakeInfo is an fs.FileInfo with mode and no Stat_t.
type fakeInfo struct{ mode fs.FileMode }

func (f fakeInfo) Name() string       { return "host.lock" }
func (f fakeInfo) Size() int64        { return 0 }
func (f fakeInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeInfo) ModTime() time.Time { return time.Time{} }
func (f fakeInfo) IsDir() bool        { return false }
func (f fakeInfo) Sys() any           { return nil }
