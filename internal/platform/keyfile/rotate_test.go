package keyfile

import (
	"errors"
	"io/fs"
	"path/filepath"
	"testing"

	"tailscale.com/types/key"
)

// DW-1.8: the staging primitives a node key rotation is built on.
func TestP3_DW_1_8_StageAndReplaceNode(t *testing.T) {
	dir := t.TempDir()
	cur, next := filepath.Join(dir, "node.key"), filepath.Join(dir, "node.next")
	if _, err := LoadNode(next); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("LoadNode of a missing file = %v, want fs.ErrNotExist", err)
	}
	k, err := CreateNode(next)
	if err != nil {
		t.Fatal(err)
	}
	assertEnvelope(t, next, typeNode)
	if _, err := CreateNode(next); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("second CreateNode = %v, want fs.ErrExist", err)
	}
	if got, err := LoadNode(next); err != nil || !got.Equal(k) {
		t.Fatalf("LoadNode = %v, %v; want the created key", got, err)
	}
	old, err := LoadOrCreateNode(cur)
	if err != nil {
		t.Fatal(err)
	}
	if err := ReplaceNode(cur, k); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadNode(cur); err != nil || !got.Equal(k) || got.Equal(old) {
		t.Fatalf("after ReplaceNode LoadNode = %v, %v; want the new key", got, err)
	}
	assertEnvelope(t, cur, typeNode)
}

func TestStageNodeFailures(t *testing.T) {
	dir := t.TempDir()
	machine := filepath.Join(dir, "machine.key")
	if _, err := LoadOrCreateMachine(machine); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadNode(machine); err == nil {
		t.Fatal("LoadNode of a machine key file succeeded")
	}
	missing := filepath.Join(dir, "no", "node.next")
	if _, err := CreateNode(missing); err == nil {
		t.Fatal("CreateNode in a missing directory succeeded")
	}
	if err := ReplaceNode(missing, key.NewNode()); err == nil {
		t.Fatal("ReplaceNode in a missing directory succeeded")
	}
}
