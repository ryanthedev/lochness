package statestore

import (
	"context"
	"errors"
	"github.com/ryanthedev/lochness/internal/platform/atomicfs"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"github.com/ryanthedev/lochness/internal/node/core"
)

// The SSH settings live in their own 0600 file, apart from state.json:
// none stored reads as SSH off; they round-trip; the state is untouched.
func TestP8_SSHRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	if got, err := s.LoadSSH(bg); err != nil || !reflect.DeepEqual(got, core.SSHSettings{}) {
		t.Fatalf("nothing stored: %+v, %v", got, err)
	}
	want := core.SSHSettings{Enabled: true, Users: []string{"alice", "bob"}, AllowRoot: true, AllowSFTP: true}
	if err := s.SaveSSH(bg, want); err != nil {
		t.Fatal(err)
	}
	if got, err := s.LoadSSH(bg); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip: %+v, %v", got, err)
	}
	fi, err := os.Stat(filepath.Join(dir, SSHName))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("ssh.json: %v, %v", fi, err)
	}
	if _, err := os.Stat(filepath.Join(dir, FileName)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("state.json written: %v", err)
	}
	if err := s.SaveSSH(bg, core.SSHSettings{}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, SSHName)); string(b) != "{\"v\":1}\n" {
		t.Fatalf("off: %q", b)
	}
}

// A bad ssh.json is an error, never SSH silently reset, and is left
// untouched: corrupt, of another version, holding an invalid user, or
// readable by others.
func TestP8_SSHBadFiles(t *testing.T) {
	for name, c := range map[string]struct {
		data string
		mode os.FileMode
		want string
	}{
		"corrupt":        {"{not json", 0o600, "corrupt"},
		"unknown field":  {`{"v":1,"evil":true}`, 0o600, "corrupt"},
		"version 2":      {`{"v":2,"enabled":true}`, 0o600, "version 2"},
		"invalid user":   {`{"v":1,"enabled":true,"users":["a b"]}`, 0o600, "corrupt: SSH user 0:"},
		"repeated user":  {`{"v":1,"users":["a","a"]}`, 0o600, "listed twice"},
		"world-readable": {`{"v":1}`, 0o644, "chmod 600"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, SSHName)
			if err := os.WriteFile(p, []byte(c.data), c.mode); err != nil {
				t.Fatal(err)
			}
			os.Chmod(p, c.mode)
			got, err := open(t, dir).LoadSSH(bg)
			if err == nil || !strings.Contains(err.Error(), c.want) || !reflect.DeepEqual(got, core.SSHSettings{}) {
				t.Fatalf("LoadSSH = %+v, %v; want an error with %q", got, err, c.want)
			}
			if b, _ := os.ReadFile(p); string(b) != c.data {
				t.Fatalf("file changed to %q", b)
			}
		})
	}
}

func TestP8_SSHFaults(t *testing.T) {
	boom := errors.New("boom")
	ctx, cancel := context.WithCancel(bg)
	cancel()
	s := open(t, t.TempDir())
	if _, err := s.LoadSSH(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("LoadSSH = %v", err)
	}
	if err := s.SaveSSH(ctx, core.SSHSettings{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("SaveSSH = %v", err)
	}
	swap(t, &readSSHFile, func(string, string) ([]byte, error) { return nil, boom })
	if _, err := s.LoadSSH(bg); !errors.Is(err, boom) {
		t.Fatalf("LoadSSH = %v", err)
	}
	swap(t, &replace, func(string, []byte, fs.FileMode) error { return boom })
	if err := s.SaveSSH(bg, core.SSHSettings{}); !errors.Is(err, boom) {
		t.Fatalf("SaveSSH = %v", err)
	}
}

// Open sweeps ssh.json's crashed-save temps too.
func TestP8_SweepsSSHTemps(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".ssh.json.tmp-9"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	open(t, dir)
	if _, err := os.Stat(filepath.Join(dir, ".ssh.json.tmp-9")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("temp left: %v", err)
	}
}

// ssh.json is read through atomicfs.ReadPrivate, on one descriptor: a
// symbolic link in place of ssh.json is refused (even to a good root
// file), as is a FIFO.
func TestP8_SSHFileRace(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(t.TempDir(), "elsewhere.json")
	if err := os.WriteFile(good, []byte(`{"v":1,"enabled":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(good, filepath.Join(dir, SSHName)); err != nil {
		t.Fatal(err)
	}
	if _, err := open(t, dir).LoadSSH(bg); err == nil || !strings.Contains(err.Error(), "is a symbolic link: refused") {
		t.Fatalf("symlink: %v", err)
	}
	fifoDir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(fifoDir, SSHName), 0o600); err != nil {
		t.Fatal(err)
	}
	var me *atomicfs.ModeError
	if _, err := open(t, fifoDir).LoadSSH(bg); !errors.As(err, &me) {
		t.Fatalf("fifo: %v", err)
	}
	// The owner, directory and size checks are atomicfs.ReadPrivate's
	// (its tests).
}
