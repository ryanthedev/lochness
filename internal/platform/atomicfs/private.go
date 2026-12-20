package atomicfs

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// The owner checks' calls; tests replace them.
var (
	geteuid = os.Geteuid
	uidOf   = func(fi fs.FileInfo) uint32 { return fi.Sys().(*syscall.Stat_t).Uid }
	readAll = io.ReadAll
)

// ReadPrivate reads dir/name, a file only root (or, for a process not
// running as root, that process's user) may have written: a daemon's
// secret or root-only settings. It reads through one descriptor, so
// nothing can be swapped between its checks and its read:
//   - the file is opened from the directory's descriptor without
//     following a link (a link is refused) or blocking on a FIFO;
//   - on that descriptor it must be a regular file with mode 0600 or
//     stricter (*ModeError), owned by root or, for a process not running
//     as root, by its own user;
//   - for a process running as root, the directory (its opened
//     descriptor: the directory itself may be a link) must be root's and
//     writable by root alone;
//   - it must hold at most max bytes.
//
// A missing file is fs.ErrNotExist whatever the directory (the caller may
// then create it, and should read it back through ReadPrivate).
func ReadPrivate(dir, name string, max int64) ([]byte, error) {
	path := filepath.Join(dir, name)
	dfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: dir, Err: err}
	}
	d := os.NewFile(uintptr(dfd), dir)
	defer d.Close() // drop: read only
	fd, err := unix.Openat(dfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ELOOP) {
		return nil, fmt.Errorf("%s is a symbolic link: refused", path)
	}
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close() // drop: read only
	if geteuid() == 0 {
		di, err := sys.fstat(d)
		if err != nil {
			return nil, err
		}
		if uid := uidOf(di); uid != 0 || di.Mode().Perm()&0o022 != 0 {
			return nil, fmt.Errorf("the state directory %s is owned by uid %d with mode %v: it must be root's and writable by root alone (sudo chown root %s; sudo chmod go-w %s)", dir, uid, di.Mode().Perm(), dir, dir)
		}
	}
	fi, err := sys.fstat(f)
	if err != nil {
		return nil, err
	}
	if err := checkMode(path, fi, 0o600); err != nil {
		return nil, err
	}
	if uid := uidOf(fi); !ownerOK(uid) {
		return nil, fmt.Errorf("%s is owned by uid %d, not root: refused (sudo chown root %s)", path, uid, path)
	}
	data, err := readAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s holds more than %d bytes: refused", path, max)
	}
	return data, nil
}

// ownerOK reports whether a file uid owns may hold private data: root's,
// or, for a process not running as root, its own.
func ownerOK(uid uint32) bool {
	euid := geteuid()
	return uid == 0 || euid != 0 && uid == uint32(euid)
}
