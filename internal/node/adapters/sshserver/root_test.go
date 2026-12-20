package sshserver

import (
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// DW-4.2 (root, Linux: the lab's cover run): the real helper, as root,
// drops to nobody (65534) with its groups, on a PTY owned by it (group
// tty, mode 0620) as its controlling terminal, with only stdio open (the
// shell's own descriptors, listed outside a command substitution, whose
// pipe the shell would hold) and only the spec's environment.
func TestP8_DW_4_2_HelperDropsRoot(t *testing.T) {
	if os.Geteuid() != 0 || runtime.GOOS != "linux" {
		t.Skip("needs root on Linux (lab/run.sh cover)")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	r := NewHelperRunner(exe, "linux")
	r.Args = []string{rootHelperArg}
	var out syncBuf
	spec := Spec{Account: Account{Name: "nobody", UID: 65534, GID: 65534, Groups: []uint32{65534, 5}, Home: "/nonexistent", Shell: "/bin/sh"},
		Kind: KindExec, PTY: &PTY{Term: "xterm", Cols: 80, Rows: 24}, Remote: netip.MustParseAddrPort("100.64.0.2:1"), Env: []string{"MARK=1"},
		Command: `echo "ids=$(id -u),$(id -g),$(id -G | tr ' ' ,)"; t=$(tty); echo "tty=$(stat -c '%u:%G %a' "$t")"; ` +
			`printf fds=; ls /proc/$$/fd | sort -n | tr '\n' ' '; echo; echo "pwd=$(pwd)"; env | sort | tr '\n' ' '; echo`}
	p, err := r.Start(spec, Stdio{In: strings.NewReader(""), Out: &out})
	if err != nil {
		t.Fatal(err)
	}
	if exit := p.Wait(); exit.Code != 0 {
		t.Fatalf("exit %+v: %q", exit, out.String())
	}
	got := strings.ReplaceAll(out.String(), "\r", "")
	for _, want := range []string{"ids=65534,65534,65534,5\n", "tty=65534:tty 620\n", "fds=0 1 2 \n", "pwd=/\n", "MARK=1", "SSH_TTY=/dev/pts/"} {
		if !strings.Contains(got, want) {
			t.Errorf("session output lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "GOCOVERDIR") || strings.Contains(got, "HOME=/root") {
		t.Errorf("the test's environment reached the session:\n%s", got)
	}
}

// Review of phases 3-4 (root, Linux: the lab's cover run): the host key
// is refused when another user owns it, and when its state directory is
// not root's or others may write it; it loads again once they are put
// right.
func TestP8_HostKeyRootOwnership(t *testing.T) {
	if os.Geteuid() != 0 || runtime.GOOS != "linux" {
		t.Skip("needs root on Linux (lab/run.sh cover)")
	}
	dir := t.TempDir()
	os.Chmod(dir, 0o700)
	if _, err := LoadHostKey(dir); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, HostKeyFile)
	for _, c := range []struct {
		name string
		bad  func() error
		good func() error
		want string
	}{
		{"key not root's", func() error { return os.Chown(key, 65534, 65534) }, func() error { return os.Chown(key, 0, 0) }, "not root: refused"},
		{"dir group-writable", func() error { return os.Chmod(dir, 0o770) }, func() error { return os.Chmod(dir, 0o700) }, "writable by root alone"},
		{"dir not root's", func() error { return os.Chown(dir, 65534, 65534) }, func() error { return os.Chown(dir, 0, 0) }, "owned by uid 65534"},
	} {
		if err := c.bad(); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadHostKey(dir); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
		if err := c.good(); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadHostKey(dir); err != nil {
			t.Errorf("%s, put right: %v", c.name, err)
		}
	}
}
