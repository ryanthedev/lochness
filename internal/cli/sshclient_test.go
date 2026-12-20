package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
)

// hostKey is a well-formed "ssh-ed25519 BASE64" key whose key bytes are
// all b.
func hostKey(b byte) string {
	blob := binary.BigEndian.AppendUint32(nil, uint32(len("ssh-ed25519")))
	blob = append(blob, "ssh-ed25519"...)
	blob = binary.BigEndian.AppendUint32(blob, 32)
	blob = append(blob, bytes.Repeat([]byte{b}, 32)...)
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob)
}

var (
	k1, k2, k3 = hostKey(1), hostKey(2), hostKey(3)
	pfx        = netip.MustParsePrefix
)

// sshPeer is a peer serving mesh SSH with keys.
func sshPeer(id uint64, name string, keys ...string) localapi.PeerStatus {
	return localapi.PeerStatus{ID: id, Name: name, Online: true, SSHHostKeys: keys,
		Addresses: []netip.Prefix{pfx("fd7a:115c:a1e0::" + string(rune('0'+id%10)) + "/128"), pfx("100.64.0." + string(rune('0'+id%10)) + "/32")}}
}

// bound is the binding lines sshPeer(id, name) gets on its first use:
// its name, then its addresses.
func bound(id uint64, name string) string {
	n := strconv.FormatUint(id, 10)
	d := string(rune('0' + id%10))
	return "# lochness-name \"" + name + "\" " + n + "\n# lochness-addr fd7a:115c:a1e0::" + d + " " + n + "\n# lochness-addr 100.64.0." + d + " " + n + "\n"
}

// sshRig runs lochness ssh and ssh-config against a fake daemon, a
// config directory of its own and a recorded exec.
type sshRig struct {
	t       *testing.T
	f       *fakeClient
	env     map[string]string
	execs   [][]string
	execErr error
	noSSH   bool
	onOut   func() // called on each write to stdout
	onExec  func() // called before the recorded exec
}

// writeHook calls fn before each write to w.
type writeHook struct {
	w  io.Writer
	fn func()
}

func (h writeHook) Write(p []byte) (int, error) {
	h.fn()
	return h.w.Write(p)
}

func newSSHRig(t *testing.T, peers ...localapi.PeerStatus) *sshRig {
	st := running
	st.Peers = peers
	return &sshRig{t: t, f: &fakeClient{status: st}, env: map[string]string{"XDG_CONFIG_HOME": t.TempDir(), "HOME": t.TempDir()}}
}

func (r *sshRig) run(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	var stdout io.Writer = &out
	if r.onOut != nil {
		stdout = writeHook{&out, r.onOut}
	}
	code := Run(args, stdout, &errOut, Deps{
		Connect: func(s string) Client { r.f.socket = s; return r.f },
		Exec: func(path string, argv, env []string) error {
			if path != "/usr/bin/ssh" || len(env) == 0 {
				r.t.Errorf("exec %s with %d variables", path, len(env))
			}
			if r.onExec != nil {
				r.onExec()
			}
			r.execs = append(r.execs, argv)
			return r.execErr
		},
		LookPath: func(name string) (string, error) {
			if r.noSSH {
				return "", exec.ErrNotFound
			}
			return "/usr/bin/" + name, nil
		},
		Getenv: func(k string) string { return r.env[k] },
	})
	return code, out.String(), errOut.String()
}

func (r *sshRig) path() string {
	return filepath.Join(r.env["XDG_CONFIG_HOME"], "lochness", "known_hosts")
}

func (r *sshRig) file() string {
	b, err := os.ReadFile(r.path())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		r.t.Fatal(err)
	}
	return string(b)
}

func (r *sshRig) write(s string) {
	os.MkdirAll(filepath.Dir(r.path()), 0o700)
	if err := os.WriteFile(r.path(), []byte(s), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// wantArgv is the argv lochness ssh gives ssh for node id at addr.
func (r *sshRig) wantArgv(id, addr string, rest ...string) []string {
	return append([]string{"ssh", "-o", "HostKeyAlias=lochness-node-" + id, "-o", "StrictHostKeyChecking=yes",
		"-o", `UserKnownHostsFile="` + r.path() + `"`, "-o", "GlobalKnownHostsFile=/dev/null", "-o", "UpdateHostKeys=no",
		"-o", "CheckHostIP=no", "-o", "PreferredAuthentications=none,publickey"}, append([]string{}, rest...)...)
}

// DW-5.1 (unit): the first login pins the key the peer publishes (a
// 0600 file in a 0700 directory, keyed by node ID) and execs ssh with
// strict checking against that file alone: lochness's options first,
// then the user, the peer's IPv4 overlay address, and the user's own
// arguments untouched (an argv: no shell). The next login finds the pin
// and writes nothing.
// A directory or single sign-on account's name is an email address: the
// user is split off at the last '@', as ssh does.
func TestP8_SSHUserWithAt(t *testing.T) {
	r := newSSHRig(t, sshPeer(5, "lan2", k1))
	if code, _, errOut := r.run("ssh", "Jo.Doe2@example.com@lan2"); code != 0 {
		t.Fatalf("%d %q", code, errOut)
	}
	want := r.wantArgv("5", "", "-l", "Jo.Doe2@example.com", "100.64.0.5")
	if len(r.execs) != 1 || !slices.Equal(r.execs[0], want) {
		t.Fatalf("argv\n%q\nwant\n%q", r.execs, want)
	}
	if code, _, errOut := r.run("ssh", "@@lan2"); code != 2 || !strings.Contains(errOut, "starts with") {
		t.Fatalf("@@lan2: %d %q", code, errOut)
	}
}

func TestP8_DW_5_1_PinOnFirstUse(t *testing.T) {
	r := newSSHRig(t, sshPeer(5, "lan2", k1))
	code, _, errOut := r.run("ssh", "alice@lan2", "-t", "echo $HOME; rm -rf /tmp/x")
	if code != 0 {
		t.Fatalf("%d %q", code, errOut)
	}
	want := r.wantArgv("5", "", "-l", "alice", "100.64.0.5", "-t", "echo $HOME; rm -rf /tmp/x")
	if len(r.execs) != 1 || !slices.Equal(r.execs[0], want) {
		t.Fatalf("argv\n%q\nwant\n%q", r.execs, want)
	}
	if got := r.file(); got != bound(5, "lan2")+"lochness-node-5 "+k1+"\n" {
		t.Fatalf("known_hosts %q", got)
	}
	for p, mode := range map[string]os.FileMode{r.path(): 0o600, filepath.Dir(r.path()): 0o700 | os.ModeDir} {
		if fi, err := os.Stat(p); err != nil || fi.Mode() != mode {
			t.Fatalf("%s: %v %v", p, fi.Mode(), err)
		}
	}
	if !strings.Contains(errOut, "pinned the SSH host key of lan2 (node 5): "+fingerprint(k1)) {
		t.Fatalf("stderr %q", errOut)
	}
	if out, err := exec.Command("ssh-keygen", "-lf", r.path()).Output(); err == nil && !strings.Contains(string(out), strings.TrimPrefix(fingerprint(k1), "ssh-ed25519 ")) {
		t.Fatalf("fingerprint %s, ssh-keygen says %s", fingerprint(k1), out)
	}
	fi, _ := os.Stat(r.path())
	code, _, errOut = r.run("ssh", "lan2")
	if code != 0 || errOut != "" || !slices.Equal(r.execs[1], r.wantArgv("5", "", "100.64.0.5")) {
		t.Fatalf("second login: %d %q %q", code, errOut, r.execs[1])
	}
	if fi2, _ := os.Stat(r.path()); !fi2.ModTime().Equal(fi.ModTime()) || r.file() != bound(5, "lan2")+"lochness-node-5 "+k1+"\n" {
		t.Fatal("the known_hosts file was rewritten")
	}
}

// DW-5.1 (unit): once the peer publishes another key the login fails,
// showing both fingerprints and the reset, with nothing written or run;
// --reset-host-key forgets the pin (alone, or before a login, which then
// pins the new key). Keys published besides a pinned one do not fail
// it and are not pinned (a pin is never rewritten).
func TestP8_DW_5_1_ChangedKeyFailsUntilReset(t *testing.T) {
	r := newSSHRig(t, sshPeer(5, "lan2", k2))
	r.write("# mine\nlochness-node-5 " + k1 + "\nother.host " + k3 + "\n")
	before := r.file()
	code, _, errOut := r.run("ssh", "alice@lan2")
	if code != 1 || len(r.execs) != 0 || r.file() != before {
		t.Fatalf("changed key: %d, execs %v, file %q", code, r.execs, r.file())
	}
	for _, want := range []string{"the SSH host key of lan2 (node 5) has changed: refused", "pinned:    " + fingerprint(k1),
		"published: " + fingerprint(k2), "lochness ssh --reset-host-key lan2", "do not connect"} {
		if !strings.Contains(errOut, want) {
			t.Fatalf("stderr lacks %q:\n%s", want, errOut)
		}
	}
	if code, _, errOut := r.run("ssh", "--reset-host-key", "lan2"); code != 0 || len(r.execs) != 0 || !strings.Contains(errOut, "forgot the SSH host key pinned for lan2 (node 5)") {
		t.Fatalf("reset: %d %q", code, errOut)
	}
	if got := r.file(); got != "# mine\nother.host "+k3+"\n" {
		t.Fatalf("after the reset %q", got)
	}
	r.write("lochness-node-5 " + k1 + "\n")
	if code, _, _ := r.run("ssh", "--reset-host-key", "lan2"); code != 0 || r.file() != "" {
		t.Fatalf("the last pin reset: %d %q", code, r.file())
	}
	if code, _, errOut := r.run("ssh", "--reset-host-key", "100.64.0.5"); code != 0 || !strings.Contains(errOut, "no SSH host key was pinned for lan2") {
		t.Fatalf("reset again: %d %q", code, errOut)
	}
	if code, _, _ := r.run("ssh", "alice@lan2"); code != 0 || len(r.execs) != 1 || !strings.HasSuffix(r.file(), "lochness-node-5 "+k2+"\n") {
		t.Fatalf("after the reset: %d %v %q", code, r.execs, r.file())
	}
	// Reset and log in at once.
	r.f.status.Peers = []localapi.PeerStatus{sshPeer(5, "lan2", k1)}
	if code, _, errOut := r.run("ssh", "--reset-host-key", "lan2", "lan2", "true"); code != 0 || len(r.execs) != 2 ||
		!strings.HasSuffix(r.file(), "lochness-node-5 "+k1+"\n") || !strings.Contains(errOut, "pinned") {
		t.Fatalf("reset and login: %d %q %q", code, errOut, r.file())
	}
	// A second key published beside the pinned one.
	r.f.status.Peers = []localapi.PeerStatus{sshPeer(5, "lan2", k3, k1)}
	before = r.file()
	if code, _, _ := r.run("ssh", "lan2"); code != 0 || r.file() != before {
		t.Fatalf("an added key: %d %q", code, r.file())
	}
	// An unreadable pinned key still shows, as unreadable.
	r.write("lochness-node-5 ssh-ed25519 !!!\n")
	if code, _, errOut := r.run("ssh", "lan2"); code != 1 || !strings.Contains(errOut, "pinned:    ssh-ed25519 (an unreadable key)") {
		t.Fatalf("unreadable pin: %d %q", code, errOut)
	}
}

// Pins match their alias as a whole field: node 1's are not node 12's;
// a reset of one keeps the other's and every foreign line.
func TestP8_PinAliasExact(t *testing.T) {
	r := newSSHRig(t, sshPeer(1, "one", k1), sshPeer(12, "twelve", k2))
	r.write("lochness-node-12 " + k2 + "\n@revoked lochness-node-1 " + k3 + "\n")
	if code, _, errOut := r.run("ssh", "one"); code != 0 || !strings.Contains(errOut, "pinned the SSH host key of one") {
		t.Fatalf("node 1 with node 12 pinned: %d %q", code, errOut)
	}
	if code, _, _ := r.run("ssh", "--reset-host-key", "one"); code != 0 {
		t.Fatal(code)
	}
	if got := r.file(); got != "lochness-node-12 "+k2+"\n@revoked lochness-node-1 "+k3+"\n" {
		t.Fatalf("after resetting node 1: %q", got)
	}
}

// What the daemon reports is checked before anything reaches the file:
// a key with a line break, an extra field or a bad type is refused and
// nothing is written or run; so is a peer publishing no key.
func TestP8_HostKeyInjectionRefused(t *testing.T) {
	for name, keys := range map[string][]string{
		"line break":  {k1 + "\nlochness-node-9 " + k2},
		"extra field": {k1 + " evil"},
		"bad type":    {"ssh-dss " + strings.TrimPrefix(k1, "ssh-ed25519 ")},
		"none":        nil,
	} {
		r := newSSHRig(t, sshPeer(5, "lan2", keys...))
		code, _, errOut := r.run("ssh", "lan2")
		if code != 1 || len(r.execs) != 0 || r.file() != "" {
			t.Fatalf("%s: %d %v %q", name, code, r.execs, r.file())
		}
		if name == "none" && !strings.Contains(errOut, "publishes no SSH host key: it serves no mesh SSH") {
			t.Fatalf("%s: %q", name, errOut)
		}
		if name != "none" && !strings.Contains(errOut, "publishes an invalid SSH host key") {
			t.Fatalf("%s: %q", name, errOut)
		}
	}
}

// Which peer: by name (a trailing dot allowed) or overlay address (IPv6
// too); an unknown name, an ambiguous one and a linked network's node are
// refused; an IPv6-only peer is reached on IPv6; an offline peer is
// tried with a warning.
func TestP8_SSHPeerResolution(t *testing.T) {
	dup := sshPeer(6, "lan2", k1)
	linked := sshPeer(1<<62+3, "far", k1)
	v6only := sshPeer(7, "six", k2)
	v6only.Addresses = v6only.Addresses[:1]
	off := sshPeer(8, "sleepy", k3)
	off.Online = false
	noAddr := sshPeer(9, "ghost", k3)
	noAddr.Addresses = nil
	r := newSSHRig(t, sshPeer(5, "lan2", k1), dup, linked, v6only, off, noAddr, sshPeer(4, "box", k2))
	for _, c := range []struct {
		target, addr, err string
	}{
		{"box.", "100.64.0.4", ""},
		{"100.64.0.4", "100.64.0.4", ""},
		{"fd7a:115c:a1e0::4", "100.64.0.4", ""},
		{"six", "fd7a:115c:a1e0::7", ""},
		{"sleepy", "100.64.0.8", ""},
		{"nobody", "", `no peer named "nobody"`},
		{"", "", `no peer named ""`},
		{"lan2", "", `"lan2" names 2 peers (node 5 at`},
		{"far", "", "far is a node of a linked network"},
		{"ghost", "", "ghost (node 9) has no overlay address"},
	} {
		n := len(r.execs)
		code, _, errOut := r.run("ssh", "u@"+c.target)
		switch {
		case c.err == "" && (code != 0 || len(r.execs) != n+1 || !slices.Contains(r.execs[n], c.addr)):
			t.Errorf("%s: %d %q %v", c.target, code, errOut, r.execs)
		case c.err != "" && (code != 1 || len(r.execs) != n || !strings.Contains(errOut, c.err)):
			t.Errorf("%s: %d %q, want %q", c.target, code, errOut, c.err)
		}
		if c.target == "sleepy" && !strings.Contains(errOut, "sleepy (node 8) is offline; trying anyway") {
			t.Errorf("offline: %q", errOut)
		}
	}
}

// Usage errors (exit 2, nothing asked of the daemon): no target, an
// invalid user, an empty one; other commands still refuse arguments.
func TestP8_SSHUsage(t *testing.T) {
	r := newSSHRig(t, sshPeer(5, "lan2", k1))
	for _, args := range [][]string{{"ssh"}, {"ssh", "-bad;user@lan2"}, {"ssh", "@lan2"}, {"ssh", "123@lan2"}} {
		r.f.reached = false
		if code, _, errOut := r.run(args...); code != 2 || len(r.execs) != 0 {
			t.Errorf("%q: %d %q", args, code, errOut)
		}
	}
	if code, out, _ := r.run("ssh", "--help"); code != 0 || !strings.Contains(out, "usage: lochness ssh [flags] [user@]NAME [ssh options and command...]") ||
		!strings.Contains(out, "--reset-host-key") {
		t.Errorf("help: %d %q", code, out)
	}
	if code, _, errOut := r.run("status", "extra"); code != 2 || !strings.Contains(errOut, `unknown argument "extra"`) {
		t.Errorf("status extra: %d %q", code, errOut)
	}
	if code, out, _ := r.run("--help"); code != 0 || !strings.Contains(out, "ssh-config") {
		t.Errorf("top help: %d %q", code, out)
	}
}

// Failures around the login: the daemon, the config path (an
// XDG_CONFIG_HOME that is not absolute falls back to HOME; neither is an
// error; a path ssh's configuration cannot carry), the known_hosts file
// (wider than 0600, too large), no ssh, and an exec that fails. A '%' in the path reaches ssh doubled.
func TestP8_SSHFailures(t *testing.T) {
	r := newSSHRig(t, sshPeer(5, "lan2", k1))
	r.f.err = errors.New("daemon gone")
	if code, _, errOut := r.run("ssh", "lan2"); code != 1 || !strings.Contains(errOut, "daemon gone") {
		t.Fatalf("status: %d %q", code, errOut)
	}
	r.f.err = nil

	home := r.env["HOME"]
	r.env["XDG_CONFIG_HOME"] = "relative"
	if code, _, _ := r.run("ssh", "lan2"); code != 0 {
		t.Fatal(code)
	}
	if _, err := os.Stat(filepath.Join(home, ".config", "lochness", "known_hosts")); err != nil {
		t.Fatalf("fallback to HOME: %v", err)
	}
	r.env["HOME"] = ""
	if code, _, errOut := r.run("ssh", "lan2"); code != 1 || !strings.Contains(errOut, "set HOME") {
		t.Fatalf("no HOME: %d %q", code, errOut)
	}
	if code, _, errOut := r.run("ssh-config"); code != 1 || !strings.Contains(errOut, "set HOME") {
		t.Fatalf("ssh-config, no HOME: %d %q", code, errOut)
	}

	r.env["XDG_CONFIG_HOME"] = filepath.Join(t.TempDir(), `a"b`)
	if code, _, errOut := r.run("ssh", "lan2"); code != 1 || !strings.Contains(errOut, "double quote") {
		t.Fatalf("quote: %d %q", code, errOut)
	}
	if code, _, errOut := r.run("ssh-config"); code != 1 || !strings.Contains(errOut, "double quote") {
		t.Fatalf("ssh-config, quote: %d %q", code, errOut)
	}
	r.env["XDG_CONFIG_HOME"] = filepath.Join(t.TempDir(), "100%d")
	n := len(r.execs)
	if code, _, _ := r.run("ssh", "lan2"); code != 0 || !slices.Contains(r.execs[n], `UserKnownHostsFile="`+strings.ReplaceAll(r.path(), "%", "%%")+`"`) {
		t.Fatalf("percent: %d %q", code, r.execs[n])
	}

	r.env["XDG_CONFIG_HOME"] = t.TempDir()
	r.write("")
	os.Chmod(r.path(), 0o644)
	if code, _, errOut := r.run("ssh", "lan2"); code != 1 || !strings.Contains(errOut, "known_hosts file") {
		t.Fatalf("0644: %d %q", code, errOut)
	}
	if code, _, errOut := r.run("ssh-config"); code != 1 || !strings.Contains(errOut, "known_hosts file") {
		t.Fatalf("ssh-config, 0644: %d %q", code, errOut)
	}
	os.Chmod(r.path(), 0o600)
	if code, _, _ := r.run("ssh", "lan2"); code != 0 { // an empty file is no pins
		t.Fatal(code)
	}
	if err := os.WriteFile(r.path(), make([]byte, maxKnownHosts+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := r.run("ssh", "lan2"); code != 1 || !strings.Contains(errOut, "more than") {
		t.Fatalf("too large: %d %q", code, errOut)
	}

	r.env["XDG_CONFIG_HOME"] = t.TempDir()

	if code, _, errOut := r.run("ssh", "--reset-host-key", "nobody"); code != 1 || !strings.Contains(errOut, "--reset-host-key: no peer named") {
		t.Fatalf("reset unknown: %d %q", code, errOut)
	}
	r.noSSH = true
	if code, _, errOut := r.run("ssh", "lan2"); code != 1 || !strings.Contains(errOut, "no ssh client") || r.file() != "" {
		t.Fatalf("no ssh: %d %q %q", code, errOut, r.file())
	}
	r.noSSH = false
	r.execErr = errors.New("exec format error")
	if code, _, errOut := r.run("ssh", "lan2"); code != 1 || !strings.Contains(errOut, "running /usr/bin/ssh: exec format error") {
		t.Fatalf("exec: %d %q", code, errOut)
	}
}

// DW-5.2 (unit): ssh-config prints a Host block per peer serving mesh
// SSH (the same options lochness ssh gives ssh), pins the keys not
// pinned yet (saved before the output), and skips, with a comment, what
// it cannot safely name: a name that is not one DNS label (a pattern or
// a dotted name would catch other hosts' traffic), a name two peers
// share, a linked network's node, a peer without address or key, an
// invalid key. A second run is the same, pinning nothing.
func TestP8_DW_5_2_SSHConfig(t *testing.T) {
	noAddr := sshPeer(9, "ghost", k3)
	noAddr.Addresses = nil
	r := newSSHRig(t, sshPeer(5, "lan2", k1), sshPeer(4, "box", k2), sshPeer(6, "github.com", k1), sshPeer(7, "*", k1),
		sshPeer(8, "dup", k1), sshPeer(3, "dup", k2), sshPeer(1<<62+1, "far", k1), noAddr, sshPeer(2, "quiet"), sshPeer(1, "bad", k1+" x"))
	code, out, errOut := r.run("ssh-config")
	if code != 0 {
		t.Fatalf("%d %q", code, errOut)
	}
	kh := `"` + r.path() + `"`
	block := func(name, addr, id string) string {
		return "\nHost " + name + "\n\tHostName " + addr + "\n\tHostKeyAlias lochness-node-" + id + "\n\tStrictHostKeyChecking yes\n\tUserKnownHostsFile " + kh +
			"\n\tGlobalKnownHostsFile /dev/null\n\tUpdateHostKeys no\n\tCheckHostIP no\n\tPreferredAuthentications none,publickey\n"
	}
	want := "# lochness ssh-config: the mesh SSH peers of \"http://s:8080\"; host keys pinned in " + r.path() + "\n" +
		"# Warning: ssh takes the first value it meets. A \"Host *\" (or Match) block earlier in your ssh config\n" +
		"# that sets StrictHostKeyChecking, UserKnownHostsFile, GlobalKnownHostsFile, KnownHostsCommand or\n" +
		"# VerifyHostKeyDNS overrides the pinning below for these hosts. Check with: ssh -G NAME\n" +
		"# skipped node 7 \"*\": its name is not one DNS label\n" +
		"# skipped node 1 \"bad\": an invalid SSH host key\n" +
		block("box", "100.64.0.4", "4") +
		"# skipped node 3 \"dup\": another peer has the same name\n" +
		"# skipped node 8 \"dup\": another peer has the same name\n" +
		"# skipped node 4611686018427387905 \"far\": a node of a linked network\n" +
		"# skipped node 9 \"ghost\": no overlay address\n" +
		"# skipped node 6 \"github.com\": its name is not one DNS label\n" +
		block("lan2", "100.64.0.5", "5") +
		"# skipped node 2 \"quiet\": serves no mesh SSH\n"
	if out != want {
		t.Fatalf("output\n%s\nwant\n%s", out, want)
	}
	if got := r.file(); got != bound(4, "box")+"lochness-node-4 "+k2+"\n"+bound(5, "lan2")+"lochness-node-5 "+k1+"\n" {
		t.Fatalf("pins %q", got)
	}
	if !strings.Contains(errOut, "pinned the SSH host key of box (node 4)") || !strings.Contains(errOut, "pinned the SSH host key of lan2 (node 5)") {
		t.Fatalf("stderr %q", errOut)
	}
	if code, out2, errOut := r.run("ssh-config"); code != 0 || out2 != out || errOut != "" {
		t.Fatalf("second run: %d %q", code, errOut)
	}
	r.f.err = errors.New("daemon gone")
	if code, _, _ := r.run("ssh-config"); code != 1 {
		t.Fatal(code)
	}
}

// DW-5.2 (unit): after a peer's key changes, ssh-config still prints its
// block (plain ssh then refuses it), reports both fingerprints on stderr,
// fails, and does not re-pin: running it again changes nothing.
func TestP8_DW_5_2_SSHConfigNeverRepins(t *testing.T) {
	r := newSSHRig(t, sshPeer(5, "lan2", k1), sshPeer(4, "box", k2))
	if code, _, _ := r.run("ssh-config"); code != 0 {
		t.Fatal(code)
	}
	r.f.status.Peers[0].SSHHostKeys = []string{k3}
	before := r.file()
	for range 2 {
		code, out, errOut := r.run("ssh-config")
		if code != 1 || !strings.Contains(out, "\nHost lan2\n") || r.file() != before {
			t.Fatalf("%d %q %q", code, out, r.file())
		}
		for _, w := range []string{"pinned:    " + fingerprint(k1), "published: " + fingerprint(k3), "--reset-host-key lan2", "changed (above)"} {
			if !strings.Contains(errOut, w) {
				t.Fatalf("stderr lacks %q: %s", w, errOut)
			}
		}
	}
}

// The config directory cannot be made, or the file cannot be written
// (read-only directories: not as root, which writes them anyway).
func TestP8_KnownHostsWriteFailures(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes a read-only directory")
	}
	r := newSSHRig(t, sshPeer(5, "lan2", k1))
	locked := t.TempDir()
	os.Chmod(locked, 0o500) // no lochness directory, and none can be made
	t.Cleanup(func() { os.Chmod(locked, 0o700) })
	r.env["XDG_CONFIG_HOME"] = locked
	if code, _, errOut := r.run("ssh", "lan2"); code != 1 || !strings.Contains(errOut, "the lochness config directory") {
		t.Fatalf("mkdir: %d %q", code, errOut)
	}
	if code, _, errOut := r.run("ssh-config"); code != 1 || !strings.Contains(errOut, "the lochness config directory") {
		t.Fatalf("ssh-config, mkdir: %d %q", code, errOut)
	}
	ro := t.TempDir()
	os.MkdirAll(filepath.Join(ro, "lochness"), 0o500)
	t.Cleanup(func() { os.Chmod(filepath.Join(ro, "lochness"), 0o700) })
	r.env["XDG_CONFIG_HOME"] = ro
	if code, _, errOut := r.run("ssh", "lan2"); code != 1 || !strings.Contains(errOut, "writing the lochness known_hosts file") {
		t.Fatalf("read-only dir: %d %q", code, errOut)
	}
	if code, _, errOut := r.run("ssh", "--reset-host-key", "lan2"); code != 0 || !strings.Contains(errOut, "no SSH host key was pinned") {
		t.Fatalf("reset, nothing to write: %d %q", code, errOut) // nothing changed: nothing written
	}
	r.env["XDG_CONFIG_HOME"] = t.TempDir()
	if code, _, _ := r.run("ssh", "lan2"); code != 0 {
		t.Fatal(code)
	}
	os.Chmod(filepath.Dir(r.path()), 0o500)
	t.Cleanup(func() { os.Chmod(filepath.Dir(r.path()), 0o700) })
	if code, _, errOut := r.run("ssh", "--reset-host-key", "lan2"); code != 1 || !strings.Contains(errOut, "writing the lochness known_hosts file") {
		t.Fatalf("reset, read-only dir: %d %q", code, errOut)
	}
}

// ssh-config fails when its output cannot be written.
func TestP8_SSHConfigWriteFails(t *testing.T) {
	r := newSSHRig(t, sshPeer(5, "lan2", k1))
	code := Run([]string{"ssh-config"}, failWriter{}, io.Discard, Deps{
		Connect: func(string) Client { return r.f },
		Getenv:  func(k string) string { return r.env[k] },
	})
	if code != 1 {
		t.Fatal(code)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestP8_HostLabel(t *testing.T) {
	for name, ok := range map[string]bool{"lan2": true, "a": true, strings.Repeat("a", 63): true, strings.Repeat("a", 64): false,
		"": false, "-a": false, "a-": false, "A": false, "a.b": false, "a*": false, "a b": false, "!a": false} {
		if hostLabel(name) != ok {
			t.Errorf("%q: %v", name, !ok)
		}
	}
}

// Final review K: ssh expands ${VAR} in a known_hosts path, so a path
// holding '$' is refused (ssh and ssh-config alike) before anything is
// written or run.
func TestP8_SSHPathDollarRefused(t *testing.T) {
	r := newSSHRig(t, sshPeer(5, "lan2", k1))
	r.env["XDG_CONFIG_HOME"] = filepath.Join(t.TempDir(), "a${HOME}b")
	for _, args := range [][]string{{"ssh", "lan2"}, {"ssh-config"}} {
		if code, out, errOut := r.run(args...); code != 1 || out != "" || !strings.Contains(errOut, "'$'") || len(r.execs) != 0 || r.file() != "" {
			t.Fatalf("%q: %d %q %q %q", args, code, out, errOut, r.file())
		}
	}
}

// Final review J: a known_hosts file larger than maxKnownHosts is
// refused without being read whole (a sparse 256 MiB file allocates a
// few times the bound at most, -race included; read whole, at least the
// file's size).
func TestP8_KnownHostsReadBounded(t *testing.T) {
	r := newSSHRig(t, sshPeer(5, "lan2", k1))
	r.write("")
	if err := os.Truncate(r.path(), 256<<20); err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := loadKnownHosts(r.path())
	runtime.ReadMemStats(&after)
	if err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatal(err)
	}
	if n := after.TotalAlloc - before.TotalAlloc; n > 8*maxKnownHosts {
		t.Fatalf("allocated %d bytes reading a file over the %d-byte bound", n, maxKnownHosts)
	}
}

// Final review I: lochness ssh and ssh-config hold an exclusive lock on
// the lochness config directory from reading the known_hosts file to
// writing it, so two runs never lose each other's pins: a run waits
// while another holds it.
func TestP8_KnownHostsLocked(t *testing.T) {
	for _, args := range [][]string{{"ssh", "lan2"}, {"ssh-config"}} {
		r := newSSHRig(t, sshPeer(5, "lan2", k1))
		dir := filepath.Dir(r.path())
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		held, err := os.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := syscall.Flock(int(held.Fd()), syscall.LOCK_EX); err != nil {
			t.Fatal(err)
		}
		done := make(chan int)
		go func() {
			code, _, _ := r.run(args...)
			done <- code
		}()
		select {
		case code := <-done:
			t.Fatalf("%q ran (%d) while the lock was held", args, code)
		case <-time.After(200 * time.Millisecond):
		}
		if r.file() != "" {
			t.Fatalf("%q wrote while the lock was held", args)
		}
		held.Close() // releases the lock
		if code := <-done; code != 0 || r.file() != bound(5, "lan2")+"lochness-node-5 "+k1+"\n" {
			t.Fatalf("%q after the release: %d %q", args, code, r.file())
		}
	}
}

// The lock is released before ssh-config prints (a stalled reader of its
// output must not hold every other lochness ssh) and before lochness ssh
// execs ssh.
func TestP8_KnownHostsUnlockedBeforeOutput(t *testing.T) {
	for _, args := range [][]string{{"ssh", "lan2"}, {"ssh-config"}} {
		r := newSSHRig(t, sshPeer(5, "lan2", k1))
		calls := 0
		free := func() {
			calls++
			d, err := os.Open(filepath.Dir(r.path()))
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
				t.Errorf("%q: the lock is still held: %v", args, err)
			}
		}
		r.onOut, r.onExec = free, free
		if code, _, errOut := r.run(args...); code != 0 || calls == 0 {
			t.Fatalf("%q: %d %q (%d checks)", args, code, errOut, calls)
		}
	}
}

// The config directory cannot be opened for its lock (no read
// permission; not as root), or the lock fails: refused, nothing run.
func TestP8_KnownHostsLockFailures(t *testing.T) {
	r := newSSHRig(t, sshPeer(5, "lan2", k1))
	if os.Geteuid() != 0 {
		dir := filepath.Dir(r.path())
		os.MkdirAll(dir, 0o300)
		os.Chmod(dir, 0o300)
		if code, _, errOut := r.run("ssh", "lan2"); code != 1 || len(r.execs) != 0 || !strings.Contains(errOut, "the lochness config directory") {
			t.Fatalf("unreadable directory: %d %q", code, errOut)
		}
		os.Chmod(dir, 0o700)
	}
	was := lockDir
	t.Cleanup(func() { lockDir = was })
	lockDir = func(*os.File) error { return syscall.ENOLCK }
	for _, args := range [][]string{{"ssh", "lan2"}, {"ssh-config"}} {
		if code, _, errOut := r.run(args...); code != 1 || len(r.execs) != 0 || !strings.Contains(errOut, "locking the lochness config directory") {
			t.Fatalf("%q: %d %q", args, code, errOut)
		}
	}
}

// ssh-config fails, printing nothing, when the pins cannot be written
// (a read-only config directory; not as root).
func TestP8_SSHConfigSaveFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes a read-only directory")
	}
	r := newSSHRig(t, sshPeer(5, "lan2", k1))
	dir := filepath.Dir(r.path())
	os.MkdirAll(dir, 0o500)
	os.Chmod(dir, 0o500)
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	if code, out, errOut := r.run("ssh-config"); code != 1 || out != "" || !strings.Contains(errOut, "writing the lochness known_hosts file") {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
}

// Final review A (threats.md T10): a name that now names another node
// fails like a changed key, showing the old node and its pin and the new
// node's key, by name and by the new node's address, with nothing
// written or run; ssh-config prints no block for it (a comment instead),
// reports it and fails. --reset-host-key forgets the name's binding,
// and the next login pins the new node.
func TestP8_NameReboundRefusedUntilReset(t *testing.T) {
	r := newSSHRig(t, sshPeer(5, "lan2", k1))
	if code, _, errOut := r.run("ssh", "lan2"); code != 0 {
		t.Fatalf("%d %q", code, errOut)
	}
	r.f.status.Peers = []localapi.PeerStatus{sshPeer(9, "lan2", k2)}
	before := r.file()
	for _, target := range []string{"alice@lan2", "100.64.0.9"} {
		code, _, errOut := r.run("ssh", target)
		if code != 1 || len(r.execs) != 1 || r.file() != before {
			t.Fatalf("%s: %d, %d execs, file %q", target, code, len(r.execs), r.file())
		}
		for _, want := range []string{"lan2 (node 9) is not the node its name or address named before: refused", "the name lan2 was node 5\n",
			"pinned:    node 5: " + fingerprint(k1), "published: " + fingerprint(k2), "lochness ssh --reset-host-key lan2", "do not connect"} {
			if !strings.Contains(errOut, want) {
				t.Fatalf("%s: stderr lacks %q:\n%s", target, want, errOut)
			}
		}
	}
	code, out, errOut := r.run("ssh-config")
	if code != 1 || strings.Contains(out, "Host lan2") || r.file() != before ||
		!strings.Contains(out, "# skipped node 9 \"lan2\": its name or an address was another node's (lochness ssh --reset-host-key lan2)\n") ||
		!strings.Contains(errOut, "the name lan2 was node 5") || !strings.Contains(errOut, "nodes changed (above)") {
		t.Fatalf("ssh-config: %d %q %q", code, out, errOut)
	}
	if code, _, errOut := r.run("ssh", "--reset-host-key", "lan2"); code != 0 || !strings.Contains(errOut, "forgot the nodes the name and addresses of lan2 (node 9) were bound to") {
		t.Fatalf("reset: %d %q", code, errOut)
	}
	if got, want := r.file(), strings.Replace(before, "# lochness-name \"lan2\" 5\n", "", 1); got != want {
		t.Fatalf("after the reset %q, want %q", got, want)
	}
	if code, _, errOut := r.run("ssh", "lan2"); code != 0 || len(r.execs) != 2 || !strings.Contains(errOut, "pinned the SSH host key of lan2 (node 9)") ||
		!strings.Contains(r.file(), "# lochness-name \"lan2\" 9\n") {
		t.Fatalf("after the reset: %d %q %q", code, errOut, r.file())
	}
}

// Final review A: an overlay address that now belongs to another node
// fails the same way, by the new node's name or the address; the old
// node renamed is still itself (its new name is bound too). The reset of
// the new node forgets its addresses' bindings to the old one.
func TestP8_AddressReboundRefused(t *testing.T) {
	r := newSSHRig(t, sshPeer(5, "box", k1))
	if code, _, _ := r.run("ssh", "box"); code != 0 {
		t.Fatal(code)
	}
	taker := sshPeer(9, "new", k2)
	taker.Addresses = sshPeer(5, "", k1).Addresses
	r.f.status.Peers = []localapi.PeerStatus{taker}
	for _, target := range []string{"new", "100.64.0.5", "fd7a:115c:a1e0::5"} {
		code, _, errOut := r.run("ssh", target)
		if code != 1 || len(r.execs) != 1 || !strings.Contains(errOut, "address 100.64.0.5 was node 5\n") ||
			!strings.Contains(errOut, "address fd7a:115c:a1e0::5 was node 5\n") || strings.Contains(errOut, "the name") {
			t.Fatalf("%s: %d %q", target, code, errOut)
		}
	}
	r.f.status.Peers = []localapi.PeerStatus{sshPeer(5, "box2", k1)}
	if code, _, errOut := r.run("ssh", "box2"); code != 0 || errOut != "" || !strings.HasSuffix(r.file(), "# lochness-name \"box2\" 5\n") {
		t.Fatalf("renamed: %d %q %q", code, errOut, r.file())
	}
	r.f.status.Peers = []localapi.PeerStatus{taker}
	if code, _, _ := r.run("ssh", "--reset-host-key", "new"); code != 0 || strings.Contains(r.file(), "# lochness-addr") ||
		!strings.Contains(r.file(), "# lochness-name \"box\" 5\n") {
		t.Fatalf("reset: %d %q", code, r.file())
	}
	if code, _, _ := r.run("ssh", "new"); code != 0 || len(r.execs) != 3 {
		t.Fatalf("after the reset: %d", code)
	}
}

// Final review A: pins made before bindings existed get their peer's
// bindings on the next use (written once); a name that is not one DNS
// label is never bound (its addresses are); binding lines are kept or
// read only when they parse exactly.
func TestP8_BindingsUpgradeAndParse(t *testing.T) {
	r := newSSHRig(t, sshPeer(5, "lan2", k1))
	r.write("lochness-node-5 " + k1 + "\n")
	if code, _, errOut := r.run("ssh", "lan2"); code != 0 || errOut != "" || r.file() != "lochness-node-5 "+k1+"\n"+bound(5, "lan2") {
		t.Fatalf("upgrade: %d %q %q", code, errOut, r.file())
	}
	r = newSSHRig(t, sshPeer(6, "a.b", k1))
	if code, _, _ := r.run("ssh", "a.b"); code != 0 || strings.Contains(r.file(), "lochness-name") || !strings.Contains(r.file(), "# lochness-addr 100.64.0.6 6\n") {
		t.Fatalf("dotted name: %d %q", code, r.file())
	}
	for l, want := range map[string]binding{
		`# lochness-name "lan2" 5`:            {kind: bindName, key: "lan2", id: 5},
		`# lochness-addr 100.64.0.5 5`:        {kind: bindAddr, key: "100.64.0.5", id: 5},
		`# lochness-addr fd7a:115c:a1e0::5 7`: {kind: bindAddr, key: "fd7a:115c:a1e0::5", id: 7},
		`# lochness-name lan2 5`:              {},
		`# lochness-name "a.b" 5`:             {},
		`# lochness-name "lan2" x`:            {},
		`# lochness-name "lan2"`:              {},
		`# lochness-name "lan2" -1`:           {},
		`# lochness-addr 100.064.0.5 5`:       {},
		`# lochness-addr fd7a:115C:a1e0::5 5`: {},
		`# lochness-addr 100.64.0.5 x`:        {},
		`lochness-node-5 ` + k1:               {},
		`# mine`:                              {},
	} {
		got, ok := parseBinding(l)
		if ok != (want != binding{}) || ok && got != want {
			t.Errorf("%q: %+v %v", l, got, ok)
		}
		if ok && got.line() != l {
			t.Errorf("%q: line %q", l, got.line())
		}
	}
	// Lines that do not parse are no bindings, and a reset keeps them.
	r = newSSHRig(t, sshPeer(5, "lan2", k2))
	r.write("# lochness-name lan2 9\n# lochness-addr 100.064.0.5 9\n")
	if code, _, _ := r.run("ssh", "--reset-host-key", "lan2", "lan2"); code != 0 || !strings.HasPrefix(r.file(), "# lochness-name lan2 9\n# lochness-addr 100.064.0.5 9\n") {
		t.Fatalf("foreign lines: %d %q", code, r.file())
	}
}

// Final review G: ssh-config's help gives the Include as the docs do: at
// the end of ~/.ssh/config, after a Match all line.
func TestP8_SSHConfigHelpInclude(t *testing.T) {
	r := newSSHRig(t)
	code, out, _ := r.run("ssh-config", "--help")
	if code != 0 || !strings.Contains(strings.Join(strings.Fields(out), " "), `at the end of ~/.ssh/config a "Match all" line and "Include lochness.conf" after it`) {
		t.Fatalf("%d %q", code, out)
	}
}

// Final review H: lochness ssh's help says which of the user's own
// ssh_config options still apply to the host key check.
func TestP8_SSHHelpKnownHostsCaveat(t *testing.T) {
	r := newSSHRig(t)
	code, out, _ := r.run("ssh", "--help")
	if flat := strings.Join(strings.Fields(out), " "); code != 0 || !strings.Contains(flat, "a KnownHostsCommand, or VerifyHostKeyDNS yes, in your ssh_config still applies") {
		t.Fatalf("%d %q", code, out)
	}
}
