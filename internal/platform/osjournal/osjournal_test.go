package osjournal

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestSaveLoadRemove(t *testing.T) {
	dir := t.TempDir()
	j := Open(dir, "osrouter")
	if j.Path() != filepath.Join(dir, "os-state-osrouter.json") {
		t.Fatal(j.Path())
	}
	if es, err := j.Load(); es != nil || err != nil {
		t.Fatalf("missing file: %v %v", es, err)
	}
	want := []Entry{{Kind: "addr", Dev: "lochness0", Prefix: netip.MustParsePrefix("100.64.0.1/32")}, {Kind: "route", Dev: "lochness0", Prefix: netip.MustParsePrefix("100.64.0.2/32")}, {Kind: "resolver-file", Path: "/etc/resolver/lochness.internal"}}
	if err := j.Save(want); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(j.Path())
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", fi.Mode(), err)
	}
	if got, err := j.Load(); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("Load = %v %v", got, err)
	}
	if err := j.Save(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(j.Path()); !os.IsNotExist(err) {
		t.Fatalf("empty Save left the file: %v", err)
	}
	if err := j.Save(nil); err != nil {
		t.Fatalf("second empty Save: %v", err)
	}
}

func TestLoadErrors(t *testing.T) {
	for name, c := range map[string]struct {
		data string
		mode os.FileMode
		want string
	}{
		"corrupt":  {"{", 0o600, "is corrupt"},
		"unknown":  {`{"v":1,"entries":[],"x":1}`, 0o600, "is corrupt"},
		"version":  {`{"v":2,"entries":[]}`, 0o600, "version 2"},
		"too open": {`{"v":1,"entries":[]}`, 0o644, "more permissive"},
	} {
		dir := t.TempDir()
		j := Open(dir, "x")
		if err := os.WriteFile(j.Path(), []byte(c.data), c.mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(j.Path(), c.mode); err != nil {
			t.Fatal(err)
		}
		if _, err := j.Load(); err == nil || !strings.Contains(err.Error(), c.want) || !strings.HasPrefix(err.Error(), "osjournal: ") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSaveErrors(t *testing.T) {
	j := Open(filepath.Join(t.TempDir(), "missing"), "x")
	if err := j.Save([]Entry{{Kind: "route"}}); err == nil || !strings.HasPrefix(err.Error(), "osjournal: ") {
		t.Errorf("Save in a missing dir: %v", err)
	}
	dir := t.TempDir()
	j = Open(dir, "x")
	if err := os.Mkdir(j.Path(), 0o700); err != nil { // a directory where the file goes
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(j.Path(), "f"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := j.Save(nil); err == nil || !strings.HasPrefix(err.Error(), "osjournal: ") {
		t.Errorf("Save(nil) over a non-empty dir: %v", err)
	}
}
