package keystore

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/ryanthedev/lochness/internal/platform/keyfile"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
)

func exists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Stat(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

// DW-1.8: a rotation stages node.next, keeps using the old key until the
// commit, then swaps both the file and the in-memory key.
func TestP3_DW_1_8_RotateCommit(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s := open(t, dir)
	before := s.NodePublic()
	if _, ok, err := s.Pending(ctx); ok || err != nil {
		t.Fatalf("Pending on a fresh store = %v, %v", ok, err)
	}
	old, next, err := s.RotateNodeKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if old != before || next == before {
		t.Fatalf("RotateNodeKey = %v, %v; current %v", old, next, before)
	}
	if s.NodePublic() != before {
		t.Fatal("staging changed the key in use")
	}
	if fi, err := os.Stat(filepath.Join(dir, NodeNextFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("node.next: %v, %v", fi, err)
	}
	if p, ok, err := s.Pending(ctx); !ok || err != nil || p != next {
		t.Fatalf("Pending = %v, %v, %v; want %v", p, ok, err, next)
	}
	if _, _, err := s.RotateNodeKey(ctx); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("second RotateNodeKey = %v, want fs.ErrExist", err)
	}
	if err := s.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if s.NodePublic() != next || tskey.FromNode(s.NodePrivate().Public()) != next {
		t.Fatal("Commit did not switch the key in use")
	}
	if exists(t, filepath.Join(dir, NodeNextFile)) {
		t.Fatal("node.next left after Commit")
	}
	if err := s.Commit(ctx); err != nil {
		t.Fatalf("repeated Commit = %v", err)
	}
	if got := open(t, dir).NodePublic(); got != next {
		t.Fatalf("reopened key %v, want the committed %v", got, next)
	}
}

// DW-1.8: a crash before the server answered leaves node.key untouched and
// node.next staged; Abort drops it (and is idempotent).
func TestP3_DW_1_8_CrashBeforeGrantRollsBack(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s := open(t, dir)
	before := s.NodePublic()
	_, next, err := s.RotateNodeKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r := open(t, dir) // the restart
	if r.NodePublic() != before {
		t.Fatal("restart picked up the staged key")
	}
	if p, ok, _ := r.Pending(ctx); !ok || p != next {
		t.Fatalf("restart Pending = %v, %v; want %v", p, ok, next)
	}
	for range 2 {
		if err := r.Abort(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok, _ := r.Pending(ctx); ok || r.NodePublic() != before {
		t.Fatal("Abort did not roll back")
	}
}

// DW-1.13: a crash inside Commit, after node.key was replaced but before
// node.next was removed, is finished by the next Open.
func TestP3_DW_1_13_CrashInsideCommit(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	k, err := keyfile.LoadNode(filepath.Join(dir, NodeKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := keyfile.ReplaceNode(filepath.Join(dir, NodeNextFile), k); err != nil {
		t.Fatal(err)
	}
	r := open(t, dir)
	if r.NodePublic() != s.NodePublic() || exists(t, filepath.Join(dir, NodeNextFile)) {
		t.Fatal("Open did not finish the interrupted commit")
	}
}

// A Commit whose removal failed is finished by the next Commit, which
// then only removes node.next.
func TestCommitRemoveFailsThenRetries(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s := open(t, dir)
	_, next, err := s.RotateNodeKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	removeFile = func(string) error { return boom }
	t.Cleanup(func() { removeFile = os.Remove })
	if err := s.Commit(ctx); !errors.Is(err, boom) {
		t.Fatalf("Commit = %v, want boom", err)
	}
	if s.NodePublic() != next {
		t.Fatal("the replaced key is not in use")
	}
	if err := s.Abort(ctx); !errors.Is(err, boom) {
		t.Fatalf("Abort = %v, want boom", err)
	}
	if _, err := Open(dir); !errors.Is(err, boom) {
		t.Fatalf("Open with a promoted node.next = %v, want boom", err)
	}
	removeFile = os.Remove
	if err := s.Commit(ctx); err != nil || exists(t, filepath.Join(dir, NodeNextFile)) {
		t.Fatalf("retried Commit = %v", err)
	}
}

func TestRotationFileFaults(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s := open(t, dir)
	next := filepath.Join(dir, NodeNextFile)
	if err := os.WriteFile(next, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Pending(ctx); err == nil {
		t.Fatal("Pending of a corrupt node.next succeeded")
	}
	if err := s.Commit(ctx); err == nil {
		t.Fatal("Commit of a corrupt node.next succeeded")
	}
	if err := os.Remove(next); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.RotateNodeKey(ctx); err != nil {
		t.Fatal(err)
	}
	// node.key replaced by a directory: the rename over it fails.
	cur := filepath.Join(dir, NodeKeyFile)
	if err := os.Remove(cur); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(cur), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cur, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	before := s.NodePublic()
	if err := s.Commit(ctx); err == nil {
		t.Fatal("Commit over a directory succeeded")
	}
	if s.NodePublic() != before {
		t.Fatal("a failed Commit switched the key in use")
	}
}
