package atomicfs

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// osOps is every OS call atomicfs makes. Tests replace entries to fail at a
// chosen step; production code always uses sys.
type osOps struct {
	createTemp func(dir, pattern string) (*os.File, error)
	write      func(f *os.File, b []byte) (int, error)
	sync       func(f *os.File) error
	chmod      func(f *os.File, perm fs.FileMode) error
	close      func(f *os.File) error
	link       func(oldname, newname string) error
	rename     func(oldname, newname string) error
	remove     func(name string) error
	lstat      func(name string) (fs.FileInfo, error)
	openRead   func(name string) (*os.File, error)
	fstat      func(f *os.File) (fs.FileInfo, error)
	readAll    func(r io.Reader) ([]byte, error)
	readDir    func(name string) ([]fs.DirEntry, error)
	syncDir    func(dir string) error
}

var sys = osOps{
	createTemp: os.CreateTemp,
	write:      (*os.File).Write,
	sync:       (*os.File).Sync,
	chmod:      (*os.File).Chmod,
	close:      (*os.File).Close,
	link:       os.Link,
	rename:     os.Rename,
	remove:     os.Remove,
	lstat:      os.Lstat,
	openRead:   openNoFollow,
	fstat:      (*os.File).Stat,
	readAll:    io.ReadAll,
	readDir:    os.ReadDir,
	syncDir:    syncDir,
}

// Temp-name markers. CreateExclusive's temps are swept once a final file
// exists; Replace's temps are never swept, so the two cannot interfere.
const (
	newMarker = ".new-"
	tmpMarker = ".tmp-"
)

// ModeError reports an existing file that is not a regular file or whose
// permission bits are wider than requested.
type ModeError struct {
	Path string
	Mode fs.FileMode // the file's mode as found
	Want fs.FileMode // the permission bits the caller asked for
}

func (e *ModeError) Error() string {
	if !e.Mode.IsRegular() {
		return fmt.Sprintf("atomicfs: %s is not a regular file (mode %v); move it aside", e.Path, e.Mode)
	}
	return fmt.Sprintf("atomicfs: %s has mode %#o, more permissive than %#o; fix with: chmod %o %s",
		e.Path, e.Mode.Perm(), e.Want, e.Want, e.Path)
}

// Read returns the contents of the existing file at path, held to the same
// checks as CreateExclusive applies to an existing file (regular, not a
// symlink, permission bits within perm; otherwise a *ModeError). A missing
// file yields an error matching fs.ErrNotExist. Callers use it to skip
// building new contents (such as a fresh private key) when a file exists.
// Like CreateExclusive, a successful Read also removes stale
// CreateExclusive temps (".<name>.new-*") left next to path by a crash.
func Read(path string, perm fs.FileMode) ([]byte, error) { return readExisting(path, perm, -1) }

// ReadMax is Read of a file that may hold at most max bytes: it reads at
// most max+1 of them, and a file holding more is a *TooLargeError.
func ReadMax(path string, perm fs.FileMode, max int64) ([]byte, error) {
	return readExisting(path, perm, max)
}

// TooLargeError reports a file ReadMax refused for holding more than Max
// bytes.
type TooLargeError struct {
	Path string
	Max  int64
}

func (e *TooLargeError) Error() string {
	return fmt.Sprintf("atomicfs: %s holds more than %d bytes: refused", e.Path, e.Max)
}

// CreateExclusive creates path holding data with permission bits perm,
// unless a file already exists there. It returns the file's contents: data
// when this call created the file, or the existing (winning) contents when
// another creator got there first. The final file only ever appears fully
// written and synced.
//
// An existing file is accepted only if it is a regular file (not a symlink)
// whose permission bits are a subset of perm; otherwise the error is a
// *ModeError and the file is left alone. CreateExclusive never replaces an
// existing file.
func CreateExclusive(path string, data []byte, perm fs.FileMode) (winner []byte, err error) {
	if got, err := readExisting(path, perm, -1); !errors.Is(err, fs.ErrNotExist) {
		return got, err
	}
	dir := filepath.Dir(path)
	tmp, err := writeTemp(path, newMarker, data, perm)
	if err != nil {
		return nil, err
	}
	// The temp name is a second link to the same inode once Link succeeds,
	// so it is removed on every path. A sweeper may have removed it first.
	defer sys.remove(tmp) // drop: a temp left behind is never read, and sweepStale removes it later
	if linkErr := sys.link(tmp, path); linkErr != nil {
		// Lost the race (EEXIST), or a winner swept our temp (ENOENT): if a
		// final file exists now, it is the answer, subject to the same checks.
		got, err := readExisting(path, perm, -1)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("atomicfs: link %s: %w", path, linkErr)
		}
		return got, err
	}
	if err := sys.syncDir(dir); err != nil {
		return nil, fmt.Errorf("atomicfs: sync dir of %s: %w", path, err)
	}
	sweepStale(path)
	return data, nil
}

// Replace atomically replaces (or creates) path with data and permission
// bits perm: readers see either the old or the new contents, never a mix.
func Replace(path string, data []byte, perm fs.FileMode) error {
	tmp, err := writeTemp(path, tmpMarker, data, perm)
	if err != nil {
		return err
	}
	if err := sys.rename(tmp, path); err != nil {
		sys.remove(tmp) // drop: the rename error is the one returned; a temp left behind is never read, and sweepStale removes it later
		return fmt.Errorf("atomicfs: rename onto %s: %w", path, err)
	}
	if err := sys.syncDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("atomicfs: sync dir of %s: %w", path, err)
	}
	return nil
}

// readExisting returns path's contents after checking it is a regular file
// with permission bits within perm, reading at most max+1 bytes when max
// is not negative (more than max: a *TooLargeError). A missing file
// yields fs.ErrNotExist.
// The Lstat precheck refuses symlinks and FIFOs with the mode found; the
// file is then opened without following symlinks (or blocking on a FIFO)
// and the check is repeated on the open descriptor, so a file swapped in
// between the two is never read unchecked. On success it sweeps stale
// CreateExclusive temps, which is safe only because a final file exists:
// any creator still in flight will lose the link and read this file.
func readExisting(path string, perm fs.FileMode, max int64) ([]byte, error) {
	fi, err := sys.lstat(path)
	if err != nil {
		return nil, err
	}
	if err := checkMode(path, fi, perm); err != nil {
		return nil, err
	}
	f, err := sys.openRead(path)
	if err != nil {
		return nil, err // a swapped-in symlink fails here (ELOOP)
	}
	defer f.Close() // drop: opened read-only: a Close error cannot lose data
	if fi, err = sys.fstat(f); err != nil {
		return nil, err
	}
	if err := checkMode(path, fi, perm); err != nil {
		return nil, err
	}
	var r io.Reader = f
	if max >= 0 && max < math.MaxInt64 { // max+1 would overflow: no bound is needed there
		r = io.LimitReader(f, max+1)
	}
	data, err := sys.readAll(r)
	if err != nil {
		return nil, err
	}
	if max >= 0 && int64(len(data)) > max {
		return nil, &TooLargeError{Path: path, Max: max}
	}
	sweepStale(path)
	return data, nil
}

// checkMode refuses fi unless it is a regular file with permission bits
// within perm.
func checkMode(path string, fi fs.FileInfo, perm fs.FileMode) error {
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&^perm != 0 {
		return &ModeError{Path: path, Mode: fi.Mode(), Want: perm}
	}
	return nil
}

// openNoFollow opens name read-only, failing on a symlink instead of
// following it and never blocking on a FIFO. (O_NOFOLLOW and O_NONBLOCK
// exist on the v1 platforms, macOS and Linux.)
func openNoFollow(name string) (*os.File, error) {
	return os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

// writeTemp writes data to a new temp file next to path, syncs it and sets
// perm, and returns its name. On failure the temp file is removed.
func writeTemp(path, marker string, data []byte, perm fs.FileMode) (string, error) {
	f, err := sys.createTemp(filepath.Dir(path), "."+filepath.Base(path)+marker+"*")
	if err != nil {
		return "", fmt.Errorf("atomicfs: create temp for %s: %w", path, err)
	}
	name := f.Name()
	err = writeSyncChmod(f, data, perm)
	if cerr := sys.close(f); err == nil && cerr != nil {
		err = fmt.Errorf("close: %w", cerr)
	}
	if err != nil {
		sys.remove(name) // drop: the write error is the one returned; a temp left behind is never read, and sweepStale removes it later
		return "", fmt.Errorf("atomicfs: write temp for %s: %w", path, err)
	}
	return name, nil
}

func writeSyncChmod(f *os.File, data []byte, perm fs.FileMode) error {
	if _, err := sys.write(f, data); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	if err := sys.sync(f); err != nil {
		return fmt.Errorf("sync: %w", err)
	}
	if err := sys.chmod(f, perm); err != nil {
		return fmt.Errorf("chmod: %w", err)
	}
	return nil
}

// sweepStale removes temps a crashed CreateExclusive left behind for path.
// It is best effort: a temp it cannot list or remove does no harm (it is
// never read) and is retried on the next call, so errors are dropped.
func sweepStale(path string) {
	dir := filepath.Dir(path)
	entries, _ := sys.readDir(dir) // drop: best effort (see the doc comment): the next call retries
	prefix := "." + filepath.Base(path) + newMarker
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), prefix) {
			sys.remove(filepath.Join(dir, e.Name())) // drop: best effort (see the doc comment): the next call retries
		}
	}
}

// syncDir fsyncs a directory so a new or renamed entry survives a crash.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}
