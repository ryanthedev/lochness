package atomicfs

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// swapVar replaces *p with v for the test.
func swapVar[T any](t *testing.T, p *T, v T) {
	t.Helper()
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

func writePrivate(t *testing.T, dir, data string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "secret"), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A private file reads back; a missing one is fs.ErrNotExist (whatever
// the directory); one larger than max is refused, at max it reads.
func TestReadPrivate(t *testing.T) {
	dir := t.TempDir()
	if _, err := ReadPrivate(dir, "secret", 10); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
	writePrivate(t, dir, "0123456789")
	if b, err := ReadPrivate(dir, "secret", 10); err != nil || string(b) != "0123456789" {
		t.Fatalf("at max: %q %v", b, err)
	}
	if _, err := ReadPrivate(dir, "secret", 9); err == nil || !strings.Contains(err.Error(), "more than 9 bytes") {
		t.Fatalf("over max: %v", err)
	}
	if _, err := ReadPrivate(filepath.Join(t.TempDir(), "gone"), "secret", 10); err == nil || !strings.Contains(err.Error(), "gone") {
		t.Fatalf("missing dir: %v", err)
	}
}

// One descriptor: a symbolic link in place of the file is refused (even
// to a good private file), as is a FIFO (without blocking) and a file
// others may read; a directory that is a link is followed and its
// descriptor checked.
func TestReadPrivateLinksAndModes(t *testing.T) {
	dir := t.TempDir()
	good := t.TempDir()
	writePrivate(t, good, "x")
	if err := os.Symlink(filepath.Join(good, "secret"), filepath.Join(dir, "secret")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPrivate(dir, "secret", 10); err == nil || !strings.Contains(err.Error(), "is a symbolic link: refused") {
		t.Fatalf("symlink: %v", err)
	}
	fifoDir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(fifoDir, "secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	var me *ModeError
	if _, err := ReadPrivate(fifoDir, "secret", 10); !errors.As(err, &me) {
		t.Fatalf("fifo: %v", err)
	}
	link := filepath.Join(t.TempDir(), "dirlink")
	if err := os.Symlink(fifoDir, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPrivate(link, "secret", 10); !errors.As(err, &me) {
		t.Fatalf("linked dir: %v", err)
	}
	open := t.TempDir()
	writePrivate(t, open, "x")
	os.Chmod(filepath.Join(open, "secret"), 0o640)
	if _, err := ReadPrivate(open, "secret", 10); !errors.As(err, &me) {
		t.Fatalf("group-readable: %v", err)
	}
}

// The owner: root's always; another user's only for a process running
// as that user (not root).
func TestReadPrivateOwner(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0o700)
	writePrivate(t, dir, "x")
	for _, c := range []struct {
		owner uint32
		euid  int
		ok    bool
	}{{0, 0, true}, {501, 0, false}, {501, 501, true}, {502, 501, false}, {0, 501, true}} {
		swapVar(t, &uidOf, func(fi fs.FileInfo) uint32 {
			if fi.IsDir() {
				return 0 // root's directory: the file's owner decides
			}
			return c.owner
		})
		swapVar(t, &geteuid, func() int { return c.euid })
		_, err := ReadPrivate(dir, "secret", 10)
		if c.ok != (err == nil) || !c.ok && !strings.Contains(err.Error(), "not root: refused") {
			t.Errorf("owner %d, euid %d: %v", c.owner, c.euid, err)
		}
	}
}

// A root process refuses a directory root does not own or others may
// write, when the file exists; without the file the directory is not
// judged.
func TestReadPrivateRootDirectory(t *testing.T) {
	swapVar(t, &geteuid, func() int { return 0 })
	swapVar(t, &uidOf, func(fs.FileInfo) uint32 { return 0 })
	dir := t.TempDir()
	writePrivate(t, dir, "x")
	os.Chmod(dir, 0o700)
	if b, err := ReadPrivate(dir, "secret", 10); err != nil || string(b) != "x" {
		t.Fatalf("root's own dir: %q %v", b, err)
	}
	os.Chmod(dir, 0o770)
	if _, err := ReadPrivate(dir, "secret", 10); err == nil || !strings.Contains(err.Error(), "writable by root alone") {
		t.Fatalf("group-writable dir: %v", err)
	}
	plain := t.TempDir()
	os.Chmod(plain, 0o777)
	if _, err := ReadPrivate(plain, "secret", 10); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("no file in a world-writable dir: %v", err)
	}
	os.Chmod(dir, 0o700)
	swapVar(t, &uidOf, func(fi fs.FileInfo) uint32 {
		if fi.IsDir() {
			return 501
		}
		return 0
	})
	if _, err := ReadPrivate(dir, "secret", 10); err == nil || !strings.Contains(err.Error(), "owned by uid 501") {
		t.Fatalf("dir not root's: %v", err)
	}
}

// fstat (the directory's, then the file's) and read failures are errors.
func TestReadPrivateFaults(t *testing.T) {
	swapVar(t, &geteuid, func() int { return 0 })
	swapVar(t, &uidOf, func(fs.FileInfo) uint32 { return 0 })
	dir := t.TempDir()
	os.Chmod(dir, 0o700)
	writePrivate(t, dir, "x")
	boom := errors.New("boom")
	swapVar(t, &readAll, func(io.Reader) ([]byte, error) { return nil, boom })
	if _, err := ReadPrivate(dir, "secret", 10); !errors.Is(err, boom) {
		t.Fatalf("read: %v", err)
	}
	readAll = io.ReadAll
	for _, failAt := range []int{1, 2} {
		n := 0
		patch(t, func(o *osOps) {
			o.fstat = func(f *os.File) (fs.FileInfo, error) {
				if n++; n == failAt {
					return nil, boom
				}
				return f.Stat()
			}
		})
		if _, err := ReadPrivate(dir, "secret", 10); !errors.Is(err, boom) {
			t.Fatalf("fstat %d: %v", failAt, err)
		}
	}
}
