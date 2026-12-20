package instancelock

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// DefaultHostPath is the host lock lochnessd takes by default (beside
// localapi.DefaultSocket; /var/run is /run on Linux).
const DefaultHostPath = "/var/run/lochnessd.lock"

// StateName is the lock file inside the state directory. (statestore's
// state.lock is another file: a second open of it in this process would
// be refused by this process's own lock.)
const StateName = "lochnessd.lock"

// ErrHeld matches (errors.Is) the error of a lock another process holds.
var ErrHeld = errors.New("instancelock: held by another process")

// The file system calls; tests replace them.
var (
	// No O_TRUNC: a refused daemon's open must not wipe the holder's pid.
	// O_NOFOLLOW: a lock is never taken (or created) through a symlink.
	openFile = func(path string) (*os.File, error) {
		return os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	}
	// fstat is the open lock file's metadata, and euid the uid that must
	// own it.
	fstat = func(f *os.File) (fs.FileInfo, error) { return f.Stat() }
	euid  = os.Geteuid
	// statDir is the lock directory's metadata.
	statDir = os.Stat
	// groupDirOK is whether a root-owned lock directory a system group
	// may write is accepted: only macOS ships /var/run that way (Linux's
	// /run is root 0755), so elsewhere it stays refused.
	groupDirOK = runtime.GOOS == "darwin"
	// flock takes the lock without waiting (as statestore's).
	flock    = func(f *os.File) error { return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) }
	writePID = func(f *os.File, pid int) error {
		if err := f.Truncate(0); err != nil {
			return err
		}
		_, err := f.WriteAt([]byte(strconv.Itoa(pid)+"\n"), 0)
		return err
	}
)

// Lock is a held lock. Keep it referenced until the process is done with
// what it guards: Close (or the file's finalizer) releases it. The file
// is never removed, so every daemon locks the same inode.
type Lock struct{ f *os.File }

// Close releases the lock.
func (l *Lock) Close() error { return l.f.Close() }

// Host takes the host-wide lock at path. Another lochnessd holding it is
// refused with ErrHeld, naming its pid and the path.
func Host(path string) (*Lock, error) {
	return acquire(path, func(holder string) string {
		return fmt.Sprintf("%s is running on this host (lock %s); v1 runs one per host", holder, path)
	})
}

// StateDir takes the lock of the state directory dir (dir/StateName),
// making dir (0700) when it does not exist. Another lochnessd holding it
// is refused with ErrHeld, naming its pid.
func StateDir(dir string) (*Lock, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("instancelock: %w", err)
	}
	path := filepath.Join(dir, StateName)
	return acquire(path, func(holder string) string {
		return fmt.Sprintf("%s is using the state directory %s (lock %s)", holder, dir, path)
	})
}

// heldError is a refusal: the message names the holder.
type heldError struct{ msg string }

func (e heldError) Error() string        { return e.msg }
func (e heldError) Is(target error) bool { return target == ErrHeld }

// acquire opens and locks path and writes this process's pid into it.
// A lock held elsewhere is a heldError with refused's text for the
// holder ("another lochnessd (pid N)", or "(pid unknown)" when the file
// holds no pid yet or cannot be read). Before it locks or writes, the
// directory and the file are checked (checkDir, checkFile), for any
// path: a lock file another user could unlink, swap or hard-link (to a
// root file that the pid write would truncate) is refused (plan 3 row
// 198).
func acquire(path string, refused func(holder string) string) (*Lock, error) {
	if err := checkDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	f, err := openFile(path)
	if err != nil {
		return nil, fmt.Errorf("instancelock: %w", err)
	}
	if err := checkFile(f, path); err != nil {
		f.Close() // drop: the check's error is the one returned; nothing was written
		return nil, err
	}
	if err := flock(f); err != nil {
		holder := "another lochnessd (pid " + readPID(f) + ")"
		f.Close() // drop: the flock error is the one returned; nothing was written
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, heldError{refused(holder)}
		}
		return nil, fmt.Errorf("instancelock: locking %s: %w", path, err)
	}
	if err := writePID(f, os.Getpid()); err != nil {
		f.Close() // drop: the write error is the one returned
		return nil, fmt.Errorf("instancelock: writing the pid into %s: %w", path, err)
	}
	return &Lock{f}, nil
}

// readPID is the pid in the lock file f, or "unknown".
func readPID(f *os.File) string {
	b := make([]byte, 32)
	n, _ := f.ReadAt(b, 0) // drop: a short or failed read is an unknown pid
	if pid, err := strconv.Atoi(strings.TrimSpace(string(b[:n]))); err == nil && pid > 0 {
		return strconv.Itoa(pid)
	}
	return "unknown"
}

// checkDir refuses a directory that group or others may write without
// the sticky bit: anyone could then replace the lock file under us. A
// directory only its group may write is accepted on macOS when root owns
// it and the group is a system one (systemGroup): macOS ships /var/run
// as root:daemon 0775, and only root controls who is in daemon.
func checkDir(dir string) error {
	fi, err := statDir(dir)
	if err != nil {
		return fmt.Errorf("instancelock: %w", err)
	}
	perm := fi.Mode().Perm()
	if perm&0o022 == 0 || fi.Mode()&fs.ModeSticky != 0 || perm&0o002 == 0 && rootSystemGroup(fi) {
		return nil
	}
	return fmt.Errorf("instancelock: lock directory %s has mode %#o, writable by group or others without the sticky bit", dir, perm)
}

// rootSystemGroup reports whether, on macOS (groupDirOK), root owns fi
// and its group is systemGroup.
func rootSystemGroup(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return groupDirOK && ok && st.Uid == 0 && systemGroup(uint32(st.Gid))
}

// systemGroup reports whether gid is wheel or root (0) or daemon (1),
// groups only root adds members to.
func systemGroup(gid uint32) bool { return gid <= 1 }

// checkFile refuses an open lock file that is not a regular file, has
// another name (a hard link: one could be unlinked so that two daemons
// lock different files, or it is someone else's file), is owned by
// another uid than ours, or is writable by group or others.
func checkFile(f *os.File, path string) error {
	fi, err := fstat(f)
	if err != nil {
		return fmt.Errorf("instancelock: %w", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !fi.Mode().IsRegular():
		return fmt.Errorf("instancelock: lock %s is not a regular file (%s)", path, fi.Mode().Type())
	case !ok:
		return fmt.Errorf("instancelock: lock %s: no owner or link count to check", path)
	case uint64(st.Nlink) != 1:
		return fmt.Errorf("instancelock: lock %s has %d links, want 1 (a hard link to it exists): remove it", path, st.Nlink)
	case int64(st.Uid) != int64(euid()):
		return fmt.Errorf("instancelock: lock %s is owned by uid %d, not by this process's uid %d: remove it", path, st.Uid, euid())
	case fi.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("instancelock: lock %s has mode %#o, writable by group or others: remove it", path, fi.Mode().Perm())
	}
	return nil
}
