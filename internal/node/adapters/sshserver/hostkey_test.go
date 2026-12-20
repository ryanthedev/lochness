package sshserver

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/platform/atomicfs"
)

// The host key is created once (ed25519, 0600, in the state dir) and the
// same key is loaded after; a key file readable by others, or one that
// does not parse, is refused and left alone.
func TestP8_HostKey(t *testing.T) {
	dir := t.TempDir()
	k1, err := LoadHostKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, HostKeyFile)
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 || k1.PublicKey().Type() != "ssh-ed25519" {
		t.Fatalf("%v %v %s", fi, err, k1.PublicKey().Type())
	}
	k2, err := LoadHostKey(dir)
	if err != nil || string(k2.PublicKey().Marshal()) != string(k1.PublicKey().Marshal()) {
		t.Fatalf("reloaded another key: %v", err)
	}
	os.Chmod(path, 0o644)
	var me *atomicfs.ModeError
	if _, err := LoadHostKey(dir); !errors.As(err, &me) {
		t.Fatalf("world-readable key: %v", err)
	}
	os.WriteFile(path, []byte("junk"), 0o600)
	os.Chmod(path, 0o600)
	if _, err := LoadHostKey(dir); err == nil || !strings.Contains(err.Error(), "host key") {
		t.Fatalf("junk key: %v", err)
	}
	if _, err := LoadHostKey(filepath.Join(dir, "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("no dir: %v", err)
	}
}

// Review of phases 3-4: the host key is read as ssh.json is
// (atomicfs.ReadPrivate: one descriptor, no link, 0600, root's, in a
// root-only state directory when root), and bounded: a key file over
// maxHostKeyFile is refused even when it starts with a valid key.
func TestP8_HostKeyReadPrivate(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadHostKey(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, HostKeyFile)
	data, _ := os.ReadFile(path)
	padded := append(data, make([]byte, maxHostKeyFile)...)
	if err := os.WriteFile(path, padded, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadHostKey(dir); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("oversized key file: %v", err)
	}
	os.Remove(path)
	elsewhere := filepath.Join(t.TempDir(), "key")
	os.WriteFile(elsewhere, data, 0o600)
	os.Symlink(elsewhere, path)
	if _, err := LoadHostKey(dir); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("linked key file: %v", err)
	}
}
