package keychainid

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"testing"

	"github.com/ryanthedev/lochness/internal/platform/tskey"
)

func openOK(t *testing.T, s *store) *Store {
	t.Helper()
	st, err := Open(s)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// DW-1.9: the keystore rotation table over the Keychain: stage, commit
// (replace lochness.node, delete lochness.node.next), repeat, reopen.
func TestP3_DW_1_9_RotateCommit(t *testing.T) {
	ctx := context.Background()
	s := newStore()
	st := openOK(t, s)
	before := st.NodePublic()
	if _, ok, err := st.Pending(ctx); ok || err != nil {
		t.Fatalf("Pending on a fresh store = %v, %v", ok, err)
	}
	old, next, err := st.RotateNodeKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if old != before || next == before || st.NodePublic() != before {
		t.Fatalf("RotateNodeKey = %v, %v; current %v then %v", old, next, before, st.NodePublic())
	}
	if p, ok, err := st.Pending(ctx); !ok || err != nil || p != next {
		t.Fatalf("Pending = %v, %v, %v; want %v", p, ok, err, next)
	}
	if _, _, err := st.RotateNodeKey(ctx); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("second RotateNodeKey = %v, want fs.ErrExist", err)
	}
	if err := st.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if st.NodePublic() != next || tskey.FromNode(st.NodePrivate().Public()) != next {
		t.Fatal("Commit did not switch the key in use")
	}
	if _, ok := s.snapshot()[NodeNextItem]; ok {
		t.Fatal("lochness.node.next left after Commit")
	}
	if err := st.Commit(ctx); err != nil {
		t.Fatalf("repeated Commit = %v", err)
	}
	if got := openOK(t, s).NodePublic(); got != next {
		t.Fatalf("reopened key %v, want the committed %v", got, next)
	}
	s.zeroed(t, 1)
}

// DW-1.9: a crash before the grant keeps lochness.node; Abort deletes the
// staged item, and deleting it again (missing) succeeds.
func TestP3_DW_1_9_CrashBeforeGrantRollsBack(t *testing.T) {
	ctx := context.Background()
	s := newStore()
	st := openOK(t, s)
	before := st.NodePublic()
	_, next, err := st.RotateNodeKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r := openOK(t, s)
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
	if _, ok, _ := r.Pending(ctx); ok || r.NodePublic() != before || s.deletes[NodeNextItem] != 2 {
		t.Fatalf("Abort did not roll back (deletes %v)", s.deletes)
	}
}

// DW-1.13: a start after the replace of lochness.node and before the
// delete of the staged item deletes only lochness.node.next.
func TestP3_DW_1_13_StartAfterReplaceBeforeDelete(t *testing.T) {
	s := newStore()
	st := openOK(t, s)
	items := s.snapshot()
	s.items[NodeNextItem] = bytes.Clone(items[NodeKeyItem])
	r := openOK(t, s)
	after := s.snapshot()
	if r.NodePublic() != st.NodePublic() || len(s.deletes) != 1 || s.deletes[NodeNextItem] != 1 {
		t.Fatalf("deletes %v", s.deletes)
	}
	if _, ok := after[NodeNextItem]; ok || !bytes.Equal(after[NodeKeyItem], items[NodeKeyItem]) || !bytes.Equal(after[MachineKeyItem], items[MachineKeyItem]) {
		t.Fatal("start did more than delete the staged item")
	}
	s.deleteErr = errors.New("keychain locked")
	s.items[NodeNextItem] = bytes.Clone(items[NodeKeyItem])
	if _, err := Open(s); !errors.Is(err, s.deleteErr) {
		t.Fatalf("Open with a failing delete = %v", err)
	}
}

// DW-1.9: another writer staging first (Put reports exists) is refused
// and nothing is replaced.
func TestP3_DW_1_9_LostStageRace(t *testing.T) {
	ctx := context.Background()
	s := newStore()
	st := openOK(t, s)
	before := s.snapshot()
	s.lie = true
	if _, _, err := st.RotateNodeKey(ctx); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("RotateNodeKey after a lost race = %v, want fs.ErrExist", err)
	}
	if len(s.snapshot()) != len(before) {
		t.Fatal("a lost race wrote an item")
	}
}

// A Commit whose delete failed is finished by the next Commit, which then
// only deletes; Replace, Put, Get and corrupt staged items are errors
// that never switch the key in use.
func TestRotationKeychainFaults(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("boom")
	s := newStore()
	st := openOK(t, s)
	_, next, err := st.RotateNodeKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s.deleteErr = boom
	if err := st.Commit(ctx); !errors.Is(err, boom) || st.NodePublic() != next {
		t.Fatalf("Commit = %v", err)
	}
	if err := st.Abort(ctx); !errors.Is(err, boom) {
		t.Fatalf("Abort = %v", err)
	}
	s.deleteErr = nil
	if err := st.Commit(ctx); err != nil || s.deletes[NodeNextItem] != 3 {
		t.Fatalf("retried Commit = %v, deletes %v", err, s.deletes)
	}

	if _, _, err := st.RotateNodeKey(ctx); err != nil {
		t.Fatal(err)
	}
	s.replaceErr = boom
	if err := st.Commit(ctx); !errors.Is(err, boom) || st.NodePublic() != next {
		t.Fatalf("Commit with a failing Replace = %v", err)
	}
	s.replaceErr = nil

	s.items[NodeNextItem] = []byte(`{"v":1,"type":"machine","key":"x"}`)
	if _, _, err := st.Pending(ctx); err == nil {
		t.Fatal("Pending of a machine-typed staged item succeeded")
	}
	if err := st.Commit(ctx); err == nil || st.NodePublic() != next {
		t.Fatalf("Commit of a bad staged item = %v", err)
	}
	if _, err := Open(s); err != nil {
		t.Fatalf("Open with a bad staged item = %v (Pending reports it)", err)
	}

	s.putErr = boom
	if err := st.Abort(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.RotateNodeKey(ctx); !errors.Is(err, boom) {
		t.Fatalf("RotateNodeKey with a failing Put = %v", err)
	}
	s.putErr = nil
	s.getErr = boom
	if _, _, err := st.Pending(ctx); !errors.Is(err, boom) {
		t.Fatalf("Pending with a failing Get = %v", err)
	}
	if err := st.Commit(ctx); !errors.Is(err, boom) {
		t.Fatalf("Commit with a failing Get = %v", err)
	}
}
