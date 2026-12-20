package atomicfs

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
)

var errInjected = errors.New("injected fault")

// patch swaps in modified ops for the duration of the test. Tests that use
// it must not run in parallel.
func patch(t *testing.T, mod func(o *osOps)) {
	t.Helper()
	saved := sys
	mod(&sys)
	t.Cleanup(func() { sys = saved })
}

func entries(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

func mode(t *testing.T, path string) fs.FileMode {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode()
}

func TestCreateExclusiveCreates(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "k")
	got, err := CreateExclusive(path, []byte("one"), 0o600)
	if err != nil || string(got) != "one" {
		t.Fatalf("CreateExclusive = %q, %v", got, err)
	}
	if m := mode(t, path); m != 0o600 {
		t.Fatalf("mode = %v, want 0600", m)
	}
	// The temp link is gone: the final file is the only entry and the only
	// name for the key bytes.
	if names := entries(t, dir); len(names) != 1 || names[0] != "k" {
		t.Fatalf("dir entries = %v, want [k]", names)
	}
}

func TestCreateExclusiveKeepsExisting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k")
	if _, err := CreateExclusive(path, []byte("first"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := CreateExclusive(path, []byte("second"), 0o600)
	if err != nil || string(got) != "first" {
		t.Fatalf("second CreateExclusive = %q, %v; want the first contents", got, err)
	}
}

func TestCreateExclusiveRelativePath(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if _, err := CreateExclusive("k", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if names := entries(t, dir); len(names) != 1 || names[0] != "k" {
		t.Fatalf("dir entries = %v, want [k]", names)
	}
}

func TestCreateExclusiveAcceptsStricterMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k")
	if err := os.WriteFile(path, []byte("ro"), 0o400); err != nil {
		t.Fatal(err)
	}
	got, err := CreateExclusive(path, []byte("new"), 0o600)
	if err != nil || string(got) != "ro" {
		t.Fatalf("CreateExclusive on 0400 file = %q, %v", got, err)
	}
}

func TestDW_1_5_CreateExclusiveRefusesPermissiveFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := CreateExclusive(path, []byte("new"), 0o600)
	var me *ModeError
	if !errors.As(err, &me) {
		t.Fatalf("err = %v, want *ModeError", err)
	}
	if !strings.Contains(err.Error(), "chmod 600 "+path) || !strings.Contains(err.Error(), "0644") {
		t.Fatalf("error does not name the fix: %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "old" || mode(t, path) != 0o644 {
		t.Fatal("refused file was modified")
	}
}

func TestCreateExclusiveRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("t"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "k")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	_, err := CreateExclusive(path, []byte("new"), 0o600)
	var me *ModeError
	if !errors.As(err, &me) || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("err = %v, want not-a-regular-file ModeError", err)
	}
}

// A creator that loses the link race returns the winner's bytes, and the
// winner is held to the same mode checks (a racing 0644 file is refused).
func TestCreateExclusiveLostRace(t *testing.T) {
	for _, tc := range []struct {
		name    string
		perm    fs.FileMode
		wantErr bool
	}{{"winner 0600", 0o600, false}, {"winner 0644", 0o644, true}} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "k")
			patch(t, func(o *osOps) {
				realLink := o.link
				o.link = func(oldname, newname string) error {
					if err := os.WriteFile(newname, []byte("winner"), tc.perm); err != nil {
						t.Fatal(err)
					}
					return realLink(oldname, newname) // EEXIST
				}
			})
			got, err := CreateExclusive(path, []byte("loser"), 0o600)
			if tc.wantErr {
				var me *ModeError
				if !errors.As(err, &me) {
					t.Fatalf("err = %v, want *ModeError", err)
				}
			} else if err != nil || string(got) != "winner" {
				t.Fatalf("CreateExclusive = %q, %v; want winner", got, err)
			}
			if names := entries(t, dir); len(names) != 1 {
				t.Fatalf("temp left behind: %v", names)
			}
		})
	}
}

// A winner may sweep a slower creator's temp before it links; the slower
// creator then gets ENOENT from link and must still return the winner.
func TestCreateExclusiveTempSweptByWinner(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "k")
	patch(t, func(o *osOps) {
		realLink := o.link
		o.link = func(oldname, newname string) error {
			if err := os.WriteFile(newname, []byte("winner"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(oldname); err != nil {
				t.Fatal(err)
			}
			return realLink(oldname, newname) // ENOENT
		}
	})
	got, err := CreateExclusive(path, []byte("loser"), 0o600)
	if err != nil || string(got) != "winner" {
		t.Fatalf("CreateExclusive = %q, %v; want winner", got, err)
	}
}

// failAt returns a patch that makes exactly one OS call fail.
func failAt(step string) func(o *osOps) {
	return func(o *osOps) {
		switch step {
		case "createTemp":
			o.createTemp = func(string, string) (*os.File, error) { return nil, errInjected }
		case "write":
			o.write = func(*os.File, []byte) (int, error) { return 0, errInjected }
		case "sync":
			o.sync = func(*os.File) error { return errInjected }
		case "chmod":
			o.chmod = func(*os.File, fs.FileMode) error { return errInjected }
		case "close":
			realClose := o.close
			o.close = func(f *os.File) error { realClose(f); return errInjected }
		case "link":
			o.link = func(string, string) error { return errInjected }
		case "rename":
			o.rename = func(string, string) error { return errInjected }
		case "syncDir":
			o.syncDir = func(string) error { return errInjected }
		case "lstat":
			o.lstat = func(string) (fs.FileInfo, error) { return nil, errInjected }
		case "openRead":
			o.openRead = func(string) (*os.File, error) { return nil, errInjected }
		case "fstat":
			o.fstat = func(*os.File) (fs.FileInfo, error) { return nil, errInjected }
		case "readAll":
			o.readAll = func(io.Reader) ([]byte, error) { return nil, errInjected }
		default:
			panic("unknown step " + step)
		}
	}
}

// DW-1.5: with a fault at each step, CreateExclusive fails, leaves no
// partial final file and no temp, and the next call succeeds.
func TestDW_1_5_CreateExclusiveFaultAtEachStep(t *testing.T) {
	for _, step := range []string{"lstat", "createTemp", "write", "sync", "chmod", "close", "link"} {
		t.Run(step, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "k")
			func() {
				saved := sys
				defer func() { sys = saved }()
				failAt(step)(&sys)
				if _, err := CreateExclusive(path, []byte("data"), 0o600); !errors.Is(err, errInjected) {
					t.Fatalf("err = %v, want injected fault", err)
				}
			}()
			if names := entries(t, dir); len(names) != 0 {
				t.Fatalf("after fault at %s dir holds %v, want nothing", step, names)
			}
			got, err := CreateExclusive(path, []byte("data"), 0o600)
			if err != nil || string(got) != "data" {
				t.Fatalf("next call = %q, %v", got, err)
			}
		})
	}
}

// A dir-sync failure happens after the link: the final file is complete,
// the error is reported, and the next call reads it.
func TestCreateExclusiveSyncDirFault(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "k")
	func() {
		saved := sys
		defer func() { sys = saved }()
		failAt("syncDir")(&sys)
		if _, err := CreateExclusive(path, []byte("data"), 0o600); !errors.Is(err, errInjected) {
			t.Fatalf("err = %v, want injected fault", err)
		}
	}()
	if names := entries(t, dir); len(names) != 1 || names[0] != "k" {
		t.Fatalf("dir = %v, want [k]", names)
	}
	if got, err := CreateExclusive(path, []byte("other"), 0o600); err != nil || string(got) != "data" {
		t.Fatalf("next call = %q, %v", got, err)
	}
}

func TestCreateExclusiveReadExistingFault(t *testing.T) {
	for _, step := range []string{"openRead", "fstat", "readAll"} {
		t.Run(step, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "k")
			if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			patch(t, failAt(step))
			if _, err := CreateExclusive(path, []byte("y"), 0o600); !errors.Is(err, errInjected) {
				t.Fatalf("err = %v, want injected fault", err)
			}
			if b, _ := os.ReadFile(path); string(b) != "x" {
				t.Fatalf("existing file changed to %q", b)
			}
		})
	}
}

// A file swapped in between the Lstat check and the open is checked again
// on the descriptor (a 0644 file) or not opened at all (a symlink), so its
// contents are never returned.
func TestReadExistingSwapAfterCheck(t *testing.T) {
	for _, tc := range []struct {
		name string
		swap func(t *testing.T, path, target string)
		mode bool // want a *ModeError
	}{
		{"permissive file", func(t *testing.T, path, _ string) {
			os.Remove(path)
			if err := os.WriteFile(path, []byte("planted"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"symlink", func(t *testing.T, path, target string) {
			os.Remove(path)
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path, target := filepath.Join(dir, "k"), filepath.Join(dir, "target")
			for p, data := range map[string]string{path: "checked", target: "planted"} {
				if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			patch(t, func(o *osOps) {
				realOpen := o.openRead
				o.openRead = func(name string) (*os.File, error) {
					tc.swap(t, name, target)
					return realOpen(name)
				}
			})
			got, err := Read(path, 0o600)
			var me *ModeError
			if err == nil || got != nil || errors.As(err, &me) != tc.mode {
				t.Fatalf("Read = %q, %v; want nil and an error (ModeError: %v)", got, err, tc.mode)
			}
		})
	}
}

// Read applies CreateExclusive's existing-file rules and never creates.
func TestRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "k")
	if _, err := Read(path, 0o600); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Read(missing) = %v, want ErrNotExist", err)
	}
	if names := entries(t, dir); len(names) != 0 {
		t.Fatalf("Read created %v", names)
	}
	if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	var me *ModeError
	if _, err := Read(path, 0o600); !errors.As(err, &me) {
		t.Fatalf("Read(0644) = %v, want *ModeError", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(path, 0o600); err != nil || string(got) != "x" {
		t.Fatalf("Read = %q, %v", got, err)
	}
}

// A FIFO is refused by the Lstat precheck, and openNoFollow itself never
// blocks on one (it would hang a plain open with no writer).
func TestFIFORefusedWithoutBlocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	var me *ModeError
	if _, err := Read(path, 0o600); !errors.As(err, &me) {
		t.Fatalf("Read(fifo) = %v, want *ModeError", err)
	}
	f, err := openNoFollow(path)
	if err != nil {
		t.Fatalf("openNoFollow(fifo) = %v", err)
	}
	f.Close()
}

// DW-1.5: a crash between temp write and link leaves only a temp; the next
// call creates the final file and removes the leftover.
func TestDW_1_5_StaleTempCleanedOnNextStart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "k")
	stale := filepath.Join(dir, ".k.new-123")
	if err := os.WriteFile(stale, []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, ".k.tmp-456") // a Replace temp: never swept
	if err := os.WriteFile(other, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := CreateExclusive(path, []byte("data"), 0o600); err != nil || string(got) != "data" {
		t.Fatalf("CreateExclusive = %q, %v", got, err)
	}
	if names := entries(t, dir); fmt.Sprint(names) != "[.k.tmp-456 k]" {
		t.Fatalf("dir = %v, want [.k.tmp-456 k]", names)
	}
	// A leftover found when the final file already exists is swept too.
	if err := os.WriteFile(stale, []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateExclusive(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(stale); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("stale temp still present: %v", err)
	}
}

func TestCreateExclusiveConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k")
	const n = 16
	results := make([][]byte, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			results[i], errs[i] = CreateExclusive(path, []byte(fmt.Sprint("writer-", i)), 0o600)
		})
	}
	wg.Wait()
	for i := range n {
		if errs[i] != nil {
			t.Fatalf("writer %d: %v", i, errs[i])
		}
		if !bytes.Equal(results[i], results[0]) {
			t.Fatalf("writer %d saw %q, writer 0 saw %q", i, results[i], results[0])
		}
	}
	if onDisk, _ := os.ReadFile(path); !bytes.Equal(onDisk, results[0]) {
		t.Fatalf("file holds %q, writers saw %q", onDisk, results[0])
	}
}

func TestReplace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "s")
	for _, content := range []string{"one", "two"} {
		if err := Replace(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(path); string(b) != content {
			t.Fatalf("file = %q, want %q", b, content)
		}
	}
	if m := mode(t, path); m != 0o600 {
		t.Fatalf("mode = %v", m)
	}
	if names := entries(t, dir); len(names) != 1 {
		t.Fatalf("dir = %v", names)
	}
}

// A failed Replace leaves the old contents intact and no temp behind.
func TestReplaceFaultAtEachStep(t *testing.T) {
	for _, step := range []string{"createTemp", "write", "sync", "chmod", "close", "rename", "syncDir"} {
		t.Run(step, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "s")
			if err := Replace(path, []byte("old"), 0o600); err != nil {
				t.Fatal(err)
			}
			func() {
				saved := sys
				defer func() { sys = saved }()
				failAt(step)(&sys)
				if err := Replace(path, []byte("new"), 0o600); !errors.Is(err, errInjected) {
					t.Fatalf("err = %v, want injected fault", err)
				}
			}()
			want := "old"
			if step == "syncDir" { // the rename already happened
				want = "new"
			}
			if b, _ := os.ReadFile(path); string(b) != want {
				t.Fatalf("file = %q, want %q", b, want)
			}
			if names := entries(t, dir); len(names) != 1 {
				t.Fatalf("temp left behind: %v", names)
			}
		})
	}
}

func TestSyncDirMissing(t *testing.T) {
	if err := syncDir(filepath.Join(t.TempDir(), "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("syncDir(missing) = %v", err)
	}
}

func TestModeErrorMessages(t *testing.T) {
	perm := (&ModeError{Path: "/p", Mode: 0o644, Want: 0o600}).Error()
	if perm != "atomicfs: /p has mode 0644, more permissive than 0600; fix with: chmod 600 /p" {
		t.Fatalf("perm message = %q", perm)
	}
	dir := (&ModeError{Path: "/p", Mode: fs.ModeDir | 0o700, Want: 0o600}).Error()
	if !strings.Contains(dir, "not a regular file") {
		t.Fatalf("dir message = %q", dir)
	}
}

// ReadMax reads a file of up to max bytes and refuses a larger one (a
// *TooLargeError) after reading at most max+1 bytes; the checks of Read
// still apply.
func TestReadMax(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k")
	if _, err := ReadMax(path, 0o600, 4); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
	if err := os.WriteFile(path, []byte("1234"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadMax(path, 0o600, 4); err != nil || string(got) != "1234" {
		t.Fatalf("at the bound: %q %v", got, err)
	}
	if got, err := ReadMax(path, 0o600, math.MaxInt64); err != nil || string(got) != "1234" {
		t.Fatalf("max MaxInt64: %q %v", got, err)
	}
	var read int
	patch(t, func(o *osOps) {
		o.readAll = func(r io.Reader) ([]byte, error) {
			b, err := io.ReadAll(r)
			read = len(b)
			return b, err
		}
	})
	var tl *TooLargeError
	if _, err := ReadMax(path, 0o600, 3); !errors.As(err, &tl) || tl.Max != 3 || read != 4 ||
		err.Error() != "atomicfs: "+path+" holds more than 3 bytes: refused" {
		t.Fatalf("over the bound: %v (read %d)", err, read)
	}
	os.Chmod(path, 0o644)
	var me *ModeError
	if _, err := ReadMax(path, 0o600, 4); !errors.As(err, &me) {
		t.Fatalf("0644: %v", err)
	}
}
