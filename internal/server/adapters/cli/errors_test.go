package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
)

// recordFail keeps what is written to it, then fails the write.
type recordFail struct{ bytes.Buffer }

func (w *recordFail) Write(p []byte) (int, error) {
	w.Buffer.Write(p)
	return 0, errors.New("stdout closed")
}

// runTo runs args with stdout w and returns the exit code and stderr.
func (h *harness) runTo(w *recordFail, args ...string) (int, string) {
	var errOut bytes.Buffer
	code := Run(args, w, &errOut, h.deps)
	return code, errOut.String()
}

// registerNode registers node 1 on dir's store through the core.
func (h *harness) registerNode(t *testing.T, dir string) {
	t.Helper()
	text := strings.TrimSpace(h.mustRun(t, "preauthkey", "create", "--state", dir))
	st, _ := h.stores.open(filepath.Join(dir, DBFile))
	svc := core.New(core.Deps{Store: st, Clock: h.clock, Random: h.deps.Random})
	r, err := svc.Register(t.Context(), keys.MachinePublicFromRaw32([32]byte{1}),
		wire.RegisterRequest{DiscoKey: testDisco, NodeKey: keys.NodePublicFromRaw32([32]byte{1}), AuthKey: text, Hostname: "n1"})
	if err != nil || !r.Authorized {
		t.Fatalf("register: %+v, %v", r, err)
	}
}

// init, key and nodes delete exit 1 when stdout fails, saying what was
// done and could not be shown.
func TestP5_DW_10_1_StdoutFailures(t *testing.T) {
	h := newHarness()
	dir := filepath.Join(t.TempDir(), "state")
	code, errOut := h.runTo(&recordFail{}, "init", "--state", dir)
	if want := fmt.Sprintf("lochness-server: init: printing the result (%s is initialized): stdout closed\n", dir); code != 1 || errOut != want {
		t.Fatalf("init: exit %d, stderr %q; want 1, %q", code, errOut, want)
	}
	h.mustRun(t, "key", "--state", dir) // it was initialized

	code, errOut = h.runTo(&recordFail{}, "key", "--state", dir)
	if code != 1 || errOut != "lochness-server: key: printing the server key: stdout closed\n" {
		t.Fatalf("key: exit %d, stderr %q", code, errOut)
	}

	h.registerNode(t, dir)
	code, errOut = h.runTo(&recordFail{}, "nodes", "delete", "--state", dir, "1")
	if code != 1 || errOut != "lochness-server: nodes delete: printing the result (node 1 is deleted): stdout closed\n" {
		t.Fatalf("nodes delete: exit %d, stderr %q", code, errOut)
	}
	if out := h.mustRun(t, "nodes", "list", "--state", dir); strings.Contains(out, "n1") {
		t.Fatalf("node 1 was not deleted:\n%s", out)
	}
}

// preauthkey create exits 1 when stdout fails; its error names the key's
// ID and never its text, and the key exists.
func TestP5_DW_10_1_CreateKeyNamesIDOnly(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	w := &recordFail{}
	code, errOut := h.runTo(w, "preauthkey", "create", "--state", dir)
	text := strings.TrimSpace(w.String())
	if !strings.HasPrefix(text, "lnauth-") || len(text) < 25 {
		t.Fatalf("written %q", text)
	}
	id, secret := text[7:23], text[24:]
	want := "lochness-server: preauthkey create: printing the new pre-auth key " + id + " (it was created but not shown): stdout closed\n"
	if code != 1 || errOut != want || strings.Contains(errOut, secret) {
		t.Fatalf("exit %d, stderr %q; want 1, %q", code, errOut, want)
	}
	if list := h.mustRun(t, "preauthkey", "list", "--state", dir); !strings.Contains(list, id) {
		t.Fatalf("the key was not created:\n%s", list)
	}
}

// eacces fails every call with EACCES, as os.Stat does on a directory the
// caller cannot search.
func eacces(name string) (fs.FileInfo, error) {
	return nil, &fs.PathError{Op: "stat", Path: name, Err: syscall.EACCES}
}

const permHint = "(run as root or as the state directory's owner)"

// A permission failure to look at the state is reported as such, with
// the hint, not as "not initialized" or "already initialized".
func TestP5_DW_10_2_Permission(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	h.deps.Stat = eacces
	code, errOut := h.runTo(&recordFail{}, "nodes", "list", "--state", dir)
	kf := filepath.Join(dir, KeyFile)
	if want := fmt.Sprintf("lochness-server: nodes list: checking %s: stat %s: permission denied %s\n", kf, kf, permHint); code != 1 || errOut != want {
		t.Fatalf("nodes list: exit %d, stderr %q; want 1, %q", code, errOut, want)
	}

	// init: the state directory itself.
	fresh := filepath.Join(t.TempDir(), "fresh")
	code, errOut = h.runTo(&recordFail{}, "init", "--state", fresh)
	if code != 1 || !strings.Contains(errOut, "checking "+fresh+": stat "+fresh+": permission denied "+permHint) {
		t.Fatalf("init, Stat: exit %d, stderr %q", code, errOut)
	}

	// init: the already-initialized check, in an empty directory.
	h = newHarness()
	h.deps.Lstat = eacces
	empty := t.TempDir()
	os.Chmod(empty, 0o700)
	code, errOut = h.runTo(&recordFail{}, "init", "--state", empty)
	if code != 1 || !strings.Contains(errOut, "checking "+filepath.Join(empty, KeyFile)+": ") ||
		!strings.Contains(errOut, "permission denied "+permHint) || strings.Contains(errOut, "already initialized") {
		t.Fatalf("init, Lstat: exit %d, stderr %q", code, errOut)
	}
	if _, err := os.Stat(filepath.Join(empty, KeyFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("init went on after a failed check: %v", err)
	}
}

// Another failure to look is reported with its cause and no hint.
func TestP5_DW_10_2_OtherError(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	h.deps.Stat = func(name string) (fs.FileInfo, error) {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: syscall.EIO}
	}
	code, errOut := h.runTo(&recordFail{}, "key", "--state", dir)
	kf := filepath.Join(dir, KeyFile)
	if want := fmt.Sprintf("lochness-server: key: checking %s: stat %s: %v\n", kf, kf, syscall.EIO); code != 1 || errOut != want {
		t.Fatalf("exit %d, stderr %q; want 1, %q", code, errOut, want)
	}
}

// A missing state keeps its "not initialized" text, through the default
// (os.Stat) and an injected not-exist error alike.
func TestP5_DW_10_2_NotExistUnchanged(t *testing.T) {
	h := newHarness()
	dir := filepath.Join(t.TempDir(), "state")
	kf := filepath.Join(dir, KeyFile)
	want := fmt.Sprintf("lochness-server: nodes list: %s is not initialized (stat %s: no such file or directory): run lochness-server init --state %s\n", dir, kf, dir)
	if code, errOut := h.runTo(&recordFail{}, "nodes", "list", "--state", dir); code != 1 || errOut != want {
		t.Fatalf("os.Stat: exit %d, stderr %q; want %q", code, errOut, want)
	}
	h.deps.Stat = func(name string) (fs.FileInfo, error) {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: syscall.ENOENT}
	}
	if code, errOut := h.runTo(&recordFail{}, "nodes", "list", "--state", dir); code != 1 || errOut != want {
		t.Fatalf("injected: exit %d, stderr %q; want %q", code, errOut, want)
	}
}
