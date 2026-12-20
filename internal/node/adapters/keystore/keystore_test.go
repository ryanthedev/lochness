package keystore

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/platform/tskey"
)

func open(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// DW-1.5: machine and node keys round-trip across two Opens, files are
// 0600, and the disco key differs per Open.
func TestDW_1_5_RoundTripAcrossOpens(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	a, b := open(t, dir), open(t, dir)
	if !a.MachinePrivate().Equal(b.MachinePrivate()) || a.MachinePublic() != b.MachinePublic() {
		t.Fatal("machine key changed between Opens")
	}
	if !a.NodePrivate().Equal(b.NodePrivate()) || a.NodePublic() != b.NodePublic() {
		t.Fatal("node key changed between Opens")
	}
	if a.DiscoPublic() == b.DiscoPublic() || a.DiscoPrivate().Equal(b.DiscoPrivate()) {
		t.Fatal("disco key is the same across Opens")
	}
	// Public keys are the publics of the private keys.
	if a.MachinePublic() != tskey.FromMachine(a.MachinePrivate().Public()) ||
		a.NodePublic() != tskey.FromNode(a.NodePrivate().Public()) ||
		a.DiscoPublic() != tskey.FromDisco(a.DiscoPrivate().Public()) {
		t.Fatal("public keys do not match private keys")
	}
	if a.MachinePublic().IsZero() || a.NodePublic().IsZero() || a.DiscoPublic().IsZero() {
		t.Fatal("zero key")
	}
	for _, name := range []string{MachineKeyFile, NodeKeyFile} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %v, want 0600", name, fi.Mode())
		}
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Fatalf("state dir mode = %v, want 0700", fi.Mode())
	}
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// DW-1.5: a corrupt file and a node file in the machine slot both fail
// Open and stay untouched; a 0644 key file is refused.
func TestDW_1_5_BadFilesRefused(t *testing.T) {
	good := t.TempDir()
	open(t, good)
	cases := []struct {
		name    string
		prepare func(dir string)
		file    string
		want    string
	}{
		{"corrupt machine", func(dir string) {
			os.WriteFile(filepath.Join(dir, MachineKeyFile), []byte("{corrupt"), 0o600)
		}, MachineKeyFile, "corrupt key file"},
		{"node file as machine", func(dir string) {
			copyFile(t, filepath.Join(good, NodeKeyFile), filepath.Join(dir, MachineKeyFile))
		}, MachineKeyFile, "holds a node key, not a machine key"},
		{"corrupt node", func(dir string) {
			copyFile(t, filepath.Join(good, MachineKeyFile), filepath.Join(dir, MachineKeyFile))
			os.WriteFile(filepath.Join(dir, NodeKeyFile), []byte("x"), 0o600)
		}, NodeKeyFile, "corrupt key file"},
		{"machine file 0644", func(dir string) {
			copyFile(t, filepath.Join(good, MachineKeyFile), filepath.Join(dir, MachineKeyFile))
			os.Chmod(filepath.Join(dir, MachineKeyFile), 0o644)
		}, MachineKeyFile, "chmod 600"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tc.prepare(dir)
			path := filepath.Join(dir, tc.file)
			before, _ := os.ReadFile(path)
			s, err := Open(dir)
			if err == nil || s != nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Open = %v, %v; want error containing %q", s, err, tc.want)
			}
			if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
				t.Fatal("refused file was modified")
			}
		})
	}
}

func TestOpenStateDirIsAFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil || !strings.HasPrefix(err.Error(), "keystore: ") {
		t.Fatalf("Open = %v", err)
	}
}

// DW-1.5: a start that crashed before linking leaves temps only; the next
// Open succeeds and removes them.
func TestDW_1_5_CrashLeftoversRecovered(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{".machine.key.new-1", ".node.key.new-2"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("partial"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	open(t, dir)
	es, _ := os.ReadDir(dir)
	var names []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	if fmt.Sprint(names) != "[machine.key node.key]" {
		t.Fatalf("dir = %v", names)
	}
}

const (
	helperEnv  = "LOCHNESS_KEYSTORE_HELPER_DIR"
	barrierEnv = "LOCHNESS_KEYSTORE_HELPER_BARRIER"
)

// TestHelperProcess is the child side of the two-process test: it waits for
// the barrier file, opens the store and prints its public keys.
func TestHelperProcess(t *testing.T) {
	dir := os.Getenv(helperEnv)
	if dir == "" {
		t.Skip("helper process only")
	}
	for {
		if _, err := os.Stat(os.Getenv(barrierEnv)); err == nil {
			break
		}
		time.Sleep(time.Millisecond)
	}
	s, err := Open(dir)
	if err != nil {
		fmt.Println("error:", err)
		os.Exit(1)
	}
	fmt.Println(s.MachinePublic(), s.NodePublic())
	os.Exit(0)
}

// DW-1.5: 8 goroutines and 2 processes doing a first Open at the same time
// all end with the same machine and node keys.
func TestDW_1_5_ConcurrentFirstOpen(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	barrier := filepath.Join(t.TempDir(), "go")

	var outs [2]bytes.Buffer
	var cmds [2]*exec.Cmd
	for i := range cmds {
		cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$")
		cmd.Env = append(os.Environ(), helperEnv+"="+dir, barrierEnv+"="+barrier)
		cmd.Stdout = &outs[i]
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		cmds[i] = cmd
	}

	const n = 8
	start := make(chan struct{})
	results := make([]string, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			<-start
			s, err := Open(dir)
			if err != nil {
				errs[i] = err
				return
			}
			results[i] = fmt.Sprint(s.MachinePublic(), " ", s.NodePublic())
		})
	}
	if err := os.WriteFile(barrier, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	close(start)
	wg.Wait()
	for i, cmd := range cmds {
		if err := cmd.Wait(); err != nil {
			t.Fatalf("helper %d: %v: %s", i, err, outs[i].String())
		}
	}

	for i := range n {
		if errs[i] != nil {
			t.Fatalf("goroutine %d: %v", i, errs[i])
		}
	}
	want := results[0]
	for i, got := range results {
		if got != want {
			t.Fatalf("goroutine %d got %q, goroutine 0 got %q", i, got, want)
		}
	}
	for i := range outs {
		// The child prints its keys on the first line; anything after (for
		// example a coverage warning) is ignored.
		got, _, _ := strings.Cut(outs[i].String(), "\n")
		if got != want {
			t.Fatalf("process %d got %q, goroutines got %q", i, got, want)
		}
	}
}

// An existing state dir that group or others can write is refused and left
// alone; a merely readable one is accepted. Stat follows a symlinked dir.
func TestOpenStateDirMode(t *testing.T) {
	for _, tc := range []struct {
		mode    os.FileMode
		wantErr bool
	}{{0o700, false}, {0o755, false}, {0o750, false}, {0o770, true}, {0o777, true}, {0o703, true}} {
		t.Run(fmt.Sprintf("%#o", tc.mode), func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, tc.mode); err != nil {
				t.Fatal(err)
			}
			_, err := Open(dir)
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("Open = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "chmod 700 "+dir) {
				t.Fatalf("Open = %v, want a refusal naming chmod 700", err)
			}
			if names, _ := os.ReadDir(dir); len(names) != 0 {
				t.Fatalf("refused dir gained %v", names)
			}
			if fi, _ := os.Stat(dir); fi.Mode().Perm() != tc.mode {
				t.Fatalf("refused dir mode changed to %v", fi.Mode())
			}
		})
	}
	t.Run("symlink to writable dir", func(t *testing.T) {
		base := t.TempDir()
		target := filepath.Join(base, "real")
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(target, 0o777); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(base, "state")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(link); err == nil {
			t.Fatal("Open through a symlink to a 0777 dir succeeded")
		}
	})
}

// A Stat failure other than not-exist (a path through a regular file) is
// reported, not papered over by MkdirAll.
func TestOpenStateDirStatError(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(file, "state")); err == nil || !strings.HasPrefix(err.Error(), "keystore: ") {
		t.Fatalf("Open = %v", err)
	}
}
