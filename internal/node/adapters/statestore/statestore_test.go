package statestore

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/node/core"
)

var bg = context.Background()

func open(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func sample() core.State {
	return core.State{
		ServerURL: "http://server:8080", ServerKey: keys.MachinePublicFromRaw32([32]byte{1}), NodeID: 7,
		Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32"), netip.MustParsePrefix("fd00::1/128")},
		Hostname:  "box", WantRunning: true, TLSCA: []byte("-----BEGIN CERTIFICATE-----\n"),
		AdvertiseRoutes: []netip.Prefix{netip.MustParsePrefix("10.0.1.0/24")}, AcceptRoutes: true, NoSNAT: true,
		AdvertiseExitNode: true, ExitNode: "e", ExitNodeAllowLAN: true, ExitDNSAddr: netip.MustParseAddr("100.127.255.254"), ExitDNSSuffix: "lochness.internal",
	}
}

func TestRoundTripAndMode(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	st, err := s.Load(bg)
	if err != nil || !reflect.DeepEqual(st, core.State{}) {
		t.Fatalf("empty Load = %+v, %v", st, err)
	}
	if err := s.Save(bg, sample()); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s2 := open(t, dir) // the lock is free again after Close
	got, err := s2.Load(bg)
	if err != nil || !reflect.DeepEqual(got, sample()) {
		t.Fatalf("Load = %+v, %v", got, err)
	}
	fi, err := os.Stat(filepath.Join(dir, FileName))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode %v, %v", fi.Mode(), err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, FileName))
	if !strings.HasPrefix(string(data), `{"v":1,"server_url":"http://server:8080","server_key":"mkey:01`) {
		t.Fatalf("file %s", data)
	}
	if err := s2.Save(bg, core.State{}); err != nil {
		t.Fatal(err)
	}
	if got, err := s2.Load(bg); err != nil || !reflect.DeepEqual(got, core.State{}) {
		t.Fatalf("zero state round trip: %+v %v", got, err)
	}
}

// A second store on the same directory (a second daemon) is refused.
func TestExclusive(t *testing.T) {
	dir := t.TempDir()
	open(t, dir)
	if _, err := Open(dir); err == nil || !strings.Contains(err.Error(), "in use by another lochnessd") {
		t.Fatalf("second Open = %v", err)
	}
}

// Open removes temps of state.json left by a crashed Save, and nothing
// else.
func TestSweepsStaleTemps(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{".state.json.tmp-123", ".state.json.tmp-x", "machine.key", ".other.tmp-1"} {
		if err := os.WriteFile(filepath.Join(dir, n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	open(t, dir)
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if want := []string{".other.tmp-1", "machine.key", "state.lock"}; !reflect.DeepEqual(names, want) {
		t.Fatalf("dir holds %v, want %v", names, want)
	}
}

// A bad state file is an error, never a reset to the zero State (which
// would mean trust on first use again), and it is left untouched.
func TestBadFiles(t *testing.T) {
	cases := map[string]struct {
		data string
		mode os.FileMode
		want string
	}{
		"corrupt":        {"{not json", 0o600, "corrupt"},
		"unknown field":  {`{"v":1,"evil":true}`, 0o600, "corrupt"},
		"trailing data":  {`{"v":1} {}`, 0o600, "data after the state"},
		"version 2":      {`{"v":2}`, 0o600, "version 2"},
		"no version":     {`{}`, 0o600, "version 0"},
		"bad key":        {`{"v":1,"server_key":"nodekey:00"}`, 0o600, "corrupt"},
		"world-readable": {`{"v":1}`, 0o644, "chmod 600"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, FileName)
			if err := os.WriteFile(p, []byte(c.data), c.mode); err != nil {
				t.Fatal(err)
			}
			os.Chmod(p, c.mode)
			st, err := open(t, dir).Load(bg)
			if err == nil || !strings.Contains(err.Error(), c.want) || !reflect.DeepEqual(st, core.State{}) {
				t.Fatalf("Load = %+v, %v; want an error with %q", st, err, c.want)
			}
			if got, _ := os.ReadFile(p); string(got) != c.data {
				t.Fatalf("file changed to %q", got)
			}
		})
	}
}

func TestSymlinkRefused(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, []byte(`{"v":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, FileName)); err != nil {
		t.Fatal(err)
	}
	if _, err := open(t, dir).Load(bg); err == nil {
		t.Fatal("a symlinked state file was read")
	}
}

func TestCancelledContext(t *testing.T) {
	s := open(t, t.TempDir())
	ctx, cancel := context.WithCancel(bg)
	cancel()
	if _, err := s.Load(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Load = %v", err)
	}
	if err := s.Save(ctx, sample()); !errors.Is(err, context.Canceled) {
		t.Fatalf("Save = %v", err)
	}
}

// swap replaces a seam for one test.
func swap[T any](t *testing.T, p *T, v T) {
	t.Helper()
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

func TestFaults(t *testing.T) {
	boom := errors.New("boom")
	t.Run("open lock", func(t *testing.T) {
		if _, err := Open(filepath.Join(t.TempDir(), "missing")); err == nil || !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("Open of a missing dir = %v", err)
		}
	})
	t.Run("flock", func(t *testing.T) {
		swap(t, &flock, func(*os.File) error { return boom })
		if _, err := Open(t.TempDir()); err == nil || !strings.Contains(err.Error(), "locking") || !errors.Is(err, boom) {
			t.Fatalf("Open = %v", err)
		}
	})
	t.Run("sweep", func(t *testing.T) {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, ".state.json.tmp-1"), nil, 0o600)
		swap(t, &remove, func(string) error { return boom })
		swap(t, &readDir, os.ReadDir)
		open(t, dir) // a failed sweep does not fail Open
		swap(t, &readDir, func(string) ([]os.DirEntry, error) { return nil, boom })
		open(t, t.TempDir())
	})
	t.Run("read", func(t *testing.T) {
		swap(t, &readFile, func(string, fs.FileMode) ([]byte, error) { return nil, boom })
		if _, err := open(t, t.TempDir()).Load(bg); !errors.Is(err, boom) {
			t.Fatalf("Load = %v", err)
		}
	})
	t.Run("replace", func(t *testing.T) {
		swap(t, &replace, func(string, []byte, fs.FileMode) error { return boom })
		if err := open(t, t.TempDir()).Save(bg, sample()); !errors.Is(err, boom) {
			t.Fatalf("Save = %v", err)
		}
	})
}
