package main

import (
	"bytes"
	"crypto/sha256"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runCapture(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

// DW-1.7: --help (and -h) prints usage on stdout and exits 0.
func TestDW_1_7_Help(t *testing.T) {
	for _, arg := range []string{"--help", "-h"} {
		code, out, errOut := runCapture(arg)
		if code != 0 || !strings.HasPrefix(out, "usage: lochness-server") || errOut != "" {
			t.Fatalf("run(%s) = %d, stdout %q, stderr %q", arg, code, out, errOut)
		}
	}
}

func TestUsageErrors(t *testing.T) {
	cases := map[string]struct {
		args []string
		want string
	}{
		"unknown flag":     {[]string{"--bogus"}, "flag provided but not defined: -bogus"},
		"unknown argument": {[]string{"extra"}, "unknown argument \"extra\""},
		"nothing to do":    {nil, "missing command"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			code, out, errOut := runCapture(tc.args...)
			if code != 2 || out != "" || !strings.Contains(errOut, tc.want) {
				t.Fatalf("run(%v) = %d, stdout %q, stderr %q", tc.args, code, out, errOut)
			}
		})
	}
}

func mustRun(t *testing.T, args ...string) string {
	t.Helper()
	code, out, errOut := runCapture(args...)
	if code != 0 {
		t.Fatalf("run(%v) = %d, stderr %q", args, code, errOut)
	}
	return out
}

// hashFile returns the SHA-256 of a file.
func hashFile(t *testing.T, path string) [32]byte {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	io.Copy(h, f)
	return [32]byte(h.Sum(nil))
}

// DW-4.4: init, preauthkey create --reusable, nodes list and key on the
// real SQLite store and key file.
func TestDW_4_4_AdminFlow(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	initOut := mustRun(t, "init", "--state", dir)
	key := strings.TrimSpace(mustRun(t, "key", "--state", dir))
	if !strings.HasPrefix(key, "mkey:") || len(key) != len("mkey:")+64 || !strings.Contains(initOut, key) {
		t.Fatalf("key %q, init printed %q", key, initOut)
	}
	for _, f := range []string{"lochness.db", "server.key"} {
		fi, err := os.Stat(filepath.Join(dir, f))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v, %v; want mode 0600", f, fi, err)
		}
	}
	authKey := strings.TrimSpace(mustRun(t, "preauthkey", "create", "--state", dir, "--reusable"))
	if !strings.HasPrefix(authKey, "lnauth-") {
		t.Fatalf("preauthkey create printed %q", authKey)
	}
	list := mustRun(t, "preauthkey", "list", "--state", dir)
	if !strings.Contains(list, authKey[len("lnauth-"):len("lnauth-")+16]) || !strings.Contains(list, "true") {
		t.Fatalf("preauthkey list:\n%s", list)
	}
	if nodes := mustRun(t, "nodes", "list", "--state", dir); !strings.HasPrefix(nodes, "ID") || strings.Count(nodes, "\n") != 1 {
		t.Fatalf("nodes list on a new server:\n%s", nodes)
	}
	code, _, errOut := runCapture("nodes", "delete", "7", "--state", dir)
	if code != 1 || !strings.Contains(errOut, "not found") {
		t.Fatalf("delete of a missing node: %d %q", code, errOut)
	}
}

// DW-4.4: init twice refuses; reopening the state leaves the database and
// server.key as they were, and key prints the same value.
func TestDW_4_4_InitTwiceAndReopen(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	mustRun(t, "init", "--state", dir)
	key := mustRun(t, "key", "--state", dir)
	db, sk := filepath.Join(dir, "lochness.db"), filepath.Join(dir, "server.key")
	keyHash := hashFile(t, sk)
	// Flush the WAL so the main file holds everything before hashing.
	mustRun(t, "nodes", "list", "--state", dir)
	dbHash := hashFile(t, db)

	code, out, errOut := runCapture("init", "--state", dir)
	if code != 1 || out != "" || !strings.Contains(errOut, "already initialized") {
		t.Fatalf("second init: %d %q %q", code, out, errOut)
	}
	for range 2 {
		if again := mustRun(t, "key", "--state", dir); again != key {
			t.Fatalf("key changed: %q -> %q", key, again)
		}
		mustRun(t, "nodes", "list", "--state", dir)
	}
	if hashFile(t, sk) != keyHash || hashFile(t, db) != dbHash {
		t.Fatal("reopening the state changed the database or server.key")
	}
}

func TestRelativeStateDir(t *testing.T) {
	t.Chdir(t.TempDir())
	mustRun(t, "init", "--state", "state")
	if out := mustRun(t, "preauthkey", "create", "--state", "state"); !strings.HasPrefix(out, "lnauth-") {
		t.Fatalf("preauthkey create printed %q", out)
	}
	if _, err := os.Stat(filepath.Join("state", "lochness.db")); err != nil {
		t.Fatal(err)
	}
}

func TestOpenStoreError(t *testing.T) {
	s, err := openStore(filepath.Join(t.TempDir(), "missing", "x.db"))
	if err == nil || s != nil {
		t.Fatalf("openStore in a missing dir = %v, %v; want a nil Store and an error", s, err)
	}
}

// Plan 7 final review nit: policy check --state opens the database
// without migrating it (sqlite.OpenCurrent): on a current state it
// checks; a missing database is a nil Store and an error.
func TestOpenStoreCurrent(t *testing.T) {
	s, err := openStoreCurrent(filepath.Join(t.TempDir(), "missing.db"))
	if err == nil || s != nil {
		t.Fatalf("openStoreCurrent of a missing database = %v, %v; want a nil Store and an error", s, err)
	}
	dir := filepath.Join(t.TempDir(), "state")
	mustRun(t, "init", "--state", dir)
	f := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(f, []byte(`{"rules": [{"src": ["*"], "dst": ["*"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := runCapture("policy", "check", "--state", dir, f); code != 0 || !strings.Contains(out, "is a valid policy") || errOut != "" {
		t.Fatalf("policy check --state: %d %q %q", code, out, errOut)
	}
}

// listenSTUN starts the real responder; a failure is a nil interface.
func TestListenSTUN(t *testing.T) {
	s, err := listenSTUN(netip.MustParseAddrPort("127.0.0.1:0"), t.Logf)
	if err != nil || s.LocalAddr().Port() == 0 {
		t.Fatalf("listenSTUN = %v, %v", s, err)
	}
	defer s.Close()
	if s2, err := listenSTUN(s.LocalAddr(), t.Logf); s2 != nil || err == nil {
		t.Fatalf("listenSTUN on a taken port = %v, %v; want a nil STUN and an error", s2, err)
	}
}
