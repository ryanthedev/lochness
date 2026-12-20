package keyfile

import (
	"bytes"
	"encoding"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/platform/atomicfs"
)

func TestDW_1_5_MachineRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "machine.key")
	k1, err := LoadOrCreateMachine(path)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := LoadOrCreateMachine(path)
	if err != nil {
		t.Fatal(err)
	}
	if !k1.Equal(k2) || k1.IsZero() {
		t.Fatal("machine key did not round-trip")
	}
	assertEnvelope(t, path, "machine")
}

func TestDW_1_5_NodeRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.key")
	k1, err := LoadOrCreateNode(path)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := LoadOrCreateNode(path)
	if err != nil {
		t.Fatal(err)
	}
	if !k1.Equal(k2) || k1.IsZero() {
		t.Fatal("node key did not round-trip")
	}
	assertEnvelope(t, path, "node")
}

func assertEnvelope(t *testing.T, path, typ string) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", fi.Mode())
	}
	b, _ := os.ReadFile(path)
	var env map[string]any
	if err := json.Unmarshal(b, &env); err != nil {
		t.Fatal(err)
	}
	if env["v"] != 1.0 || env["type"] != typ || !strings.HasPrefix(env["key"].(string), "privkey:") {
		t.Fatalf("envelope = %v", env)
	}
}

func write(t *testing.T, path, content string, perm os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), perm); err != nil {
		t.Fatal(err)
	}
}

// DW-1.5: a node file loaded as machine (and the reverse) is an error and
// the file is untouched.
func TestDW_1_5_WrongTypeRefused(t *testing.T) {
	dir := t.TempDir()
	nodePath := filepath.Join(dir, "node.key")
	if _, err := LoadOrCreateNode(nodePath); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(nodePath)
	k, err := LoadOrCreateMachine(nodePath)
	if err == nil || !strings.Contains(err.Error(), `holds a node key, not a machine key`) {
		t.Fatalf("err = %v", err)
	}
	if !k.IsZero() {
		t.Fatal("non-zero key returned with an error")
	}
	if after, _ := os.ReadFile(nodePath); !bytes.Equal(before, after) {
		t.Fatal("refused file was modified")
	}

	machinePath := filepath.Join(dir, "machine.key")
	if _, err := LoadOrCreateMachine(machinePath); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateNode(machinePath); err == nil || !strings.Contains(err.Error(), "holds a machine key, not a node key") {
		t.Fatalf("err = %v", err)
	}
}

// DW-1.5: corrupt files are errors, never regenerated, never echoed.
func TestDW_1_5_CorruptRefused(t *testing.T) {
	secret := strings.Repeat("ab", 32)
	cases := map[string]struct{ content, want string }{
		"garbage":       {"not json " + secret, "not a lochness key envelope"},
		"empty":         {"", "not a lochness key envelope"},
		"unknown field": {`{"v":1,"type":"machine","key":"privkey:` + secret + `","x":1}`, "not a lochness key envelope"},
		"trailing data": {`{"v":1,"type":"machine","key":"privkey:` + secret + `"}{}`, "data after the envelope"},
		"version":       {`{"v":2,"type":"machine","key":"privkey:` + secret + `"}`, "unsupported key file version 2"},
		"unknown type":  {`{"v":1,"type":"` + secret + `","key":"privkey:` + secret + `"}`, "holds an unknown type of key"},
		"bad key":       {`{"v":1,"type":"machine","key":"privkey:zz` + secret[2:] + `"}`, "bad key encoding"},
		"zero key":      {`{"v":1,"type":"machine","key":"privkey:` + strings.Repeat("00", 32) + `"}`, "bad key encoding"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "machine.key")
			write(t, path, tc.content, 0o600)
			k, err := LoadOrCreateMachine(path)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "refusing to replace it") {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if !k.IsZero() {
				t.Fatal("non-zero key returned with an error")
			}
			if strings.Contains(err.Error(), secret[:16]) {
				t.Fatalf("error echoes file contents: %v", err)
			}
			if b, _ := os.ReadFile(path); string(b) != tc.content {
				t.Fatal("corrupt file was modified")
			}
		})
	}
}

// DW-16.1: whatever follows or breaks the envelope, the error is one of
// the fixed texts, so it never carries a byte of the file (a syntax error
// from encoding/json would quote one).
func TestP5_DW_16_1_NoFileBytes(t *testing.T) {
	secret := strings.Repeat("ab", 32)
	env := `{"v":1,"type":"machine","key":"privkey:` + secret + `"}`
	for _, tc := range []struct{ content, why string }{
		{env + "}" + secret, "data after the envelope"},
		{env + "]", "data after the envelope"},
		{env + " " + env, "data after the envelope"},
		{env + `"` + secret + `"`, "data after the envelope"},
		{secret + env, "not a lochness key envelope"},
		{`{"v":1,"type":"machine","key":"privkey:` + secret, "not a lochness key envelope"},
		{`{"v":1,"` + secret + `":1}`, "not a lochness key envelope"},
		{`{"v":"` + secret + `"}`, "not a lochness key envelope"},
	} {
		path := filepath.Join(t.TempDir(), "machine.key")
		write(t, path, tc.content, 0o600)
		_, err := LoadOrCreateMachine(path)
		want := "keyfile: " + path + ": corrupt key file (" + tc.why + "); refusing to replace it (move it aside to generate a new machine key)"
		if err == nil || err.Error() != want {
			t.Fatalf("%q: err %v, want %q", tc.content, err, want)
		}
	}
	// White space after the envelope is fine.
	path := filepath.Join(t.TempDir(), "machine.key")
	write(t, path, env+" \n\t", 0o600)
	if k, err := LoadOrCreateMachine(path); err != nil || k.IsZero() {
		t.Fatalf("trailing white space: %v", err)
	}
}

// DW-1.5: a key file readable by others is refused with the fix named.
func TestDW_1_5_PermissiveModeRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "machine.key")
	if _, err := LoadOrCreateMachine(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := LoadOrCreateMachine(path)
	var me *atomicfs.ModeError
	if !errors.As(err, &me) || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("err = %v, want a ModeError naming chmod 600", err)
	}
	if _, err := LoadOrCreateNode(path); !errors.As(err, &me) {
		t.Fatalf("node: err = %v, want a ModeError", err)
	}
}

// A crash before the link leaves a temp; the next start creates the key and
// removes the leftover.
func TestDW_1_5_CrashLeftoverRecovered(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, ".machine.key.new-42"), `{"v":1,"type":"mach`, 0o600)
	if _, err := LoadOrCreateMachine(filepath.Join(dir, "machine.key")); err != nil {
		t.Fatal(err)
	}
	es, _ := os.ReadDir(dir)
	if len(es) != 1 || es[0].Name() != "machine.key" {
		t.Fatalf("dir = %v", es)
	}
}

func TestConcurrentFirstLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.key")
	const n = 8
	got := make([]key.NodePrivate, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { got[i], errs[i] = LoadOrCreateNode(path) })
	}
	wg.Wait()
	for i := range n {
		if errs[i] != nil || !got[i].Equal(got[0]) {
			t.Fatalf("loader %d: %v (same key: %v)", i, errs[i], got[i].Equal(got[0]))
		}
	}
}

func TestMissingDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", "machine.key")
	if _, err := LoadOrCreateMachine(path); err == nil || !strings.HasPrefix(err.Error(), "keyfile: ") {
		t.Fatalf("machine: err = %v", err)
	}
	if _, err := LoadOrCreateNode(path); err == nil {
		t.Fatal("node: no error for a missing directory")
	}
}

// A fresh key is generated only when no key file exists: loading an
// existing file never builds (and leaves in memory) an unused private key.
func TestFreshKeyOnlyWhenMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "machine.key")
	calls := 0
	fresh := func() encoding.TextMarshaler { calls++; return key.NewMachine() }
	var first, second key.MachinePrivate
	if err := loadOrCreate(path, typeMachine, fresh, &first); err != nil || calls != 1 {
		t.Fatalf("first load: err %v, fresh called %d times, want 1", err, calls)
	}
	if err := loadOrCreate(path, typeMachine, fresh, &second); err != nil || calls != 1 {
		t.Fatalf("second load: err %v, fresh called %d times, want still 1", err, calls)
	}
	if !first.Equal(second) {
		t.Fatal("second load returned a different key")
	}
}
