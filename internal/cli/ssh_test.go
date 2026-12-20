package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// DW-3.2 (cli): lochness up sends the SSH settings only when given, so a
// plain up (what a socket group member runs) carries none; bad user
// names are a usage error before anything reaches the daemon; the
// daemon's refusal of a non-root caller fails the command with its
// message; a usage-kind refusal (SSH on a daemon that cannot serve it)
// exits 2.
func TestP8_DW_3_2_UpSSHFlags(t *testing.T) {
	f := &fakeClient{upResp: localapi.UpResponse{Status: running}}
	if code, _, errOut := run(f, "up"); code != 0 || f.req.ChangesSSH() {
		t.Fatalf("plain up: %d %q, request %+v", code, errOut, f.req)
	}
	if code, _, errOut := run(f, "up", "--ssh", "--ssh-users", "alice, bob", "--ssh-allow-root=false", "--ssh-allow-sftp"); code != 0 {
		t.Fatalf("%d %q", code, errOut)
	}
	if r := f.req; r.SSH == nil || !*r.SSH || !slices.Equal(r.SSHUsers, []string{"alice", "bob"}) || r.SSHAllowRoot == nil || *r.SSHAllowRoot ||
		r.SSHAllowSFTP == nil || !*r.SSHAllowSFTP {
		t.Fatalf("request %+v", r)
	}
	if run(f, "up", "--ssh=false"); f.req.SSH == nil || *f.req.SSH || f.req.SSHUsers != nil {
		t.Fatalf("--ssh=false: %+v", f.req)
	}
	if run(f, "up", "--ssh-users", ""); f.req.SSHUsers == nil || len(f.req.SSHUsers) != 0 {
		t.Fatalf(`--ssh-users "" sent %#v, want an empty list`, f.req.SSHUsers)
	}
	f.reached = false
	var many []string
	for i := range wire.MaxSSHUsers + 1 {
		many = append(many, "u"+string(rune('a'+i%26))+string(rune('a'+i/26)))
	}
	for arg, want := range map[string]string{
		"alice,-x":              "--ssh-users:",
		"alice,alice":           `--ssh-users: "alice" is listed twice`,
		"a b":                   "--ssh-users:",
		"alice,":                "--ssh-users:",
		strings.Join(many, ","): "--ssh-users: 33 users, at most 32 allowed",
	} {
		code, out, errOut := run(f, "up", "--ssh-users", arg)
		if code != 2 || out != "" || !strings.Contains(errOut, want) || !strings.Contains(errOut, "usage: lochness up") {
			t.Errorf("--ssh-users %.40s: %d %q %q", arg, code, out, errOut)
		}
	}
	// An earlier flag's error is kept when --ssh-users parses.
	if code, _, errOut := run(f, "up", "--advertise-routes", "0.0.0.0/0", "--ssh-users", "alice"); code != 2 || !strings.Contains(errOut, "--advertise-exit-node") {
		t.Errorf("advertise error then good users: %d %q", code, errOut)
	}
	if f.reached {
		t.Fatal("a refused flag reached the daemon")
	}
	f.err = errorString("lochnessd: 403 Forbidden: permission denied: only root may change SSH settings (uid 501; use sudo lochness up --ssh ...)")
	if code, _, errOut := run(f, "up", "--ssh"); code != 1 || !strings.Contains(errOut, "only root may change SSH settings") {
		t.Fatalf("non-root: %d %q", code, errOut)
	}
	f.err = nil
	f.upResp = localapi.UpResponse{Error: "backend: SSH: this node cannot serve SSH", ErrorKind: localapi.ErrorKindUsage, Status: running}
	if code, _, errOut := run(f, "up", "--ssh"); code != 2 || !strings.Contains(errOut, "cannot serve SSH") {
		t.Fatalf("usage kind: %d %q", code, errOut)
	}
}

type errorString string

func (e errorString) Error() string { return string(e) }

// lochness status shows mesh SSH when it is on (its users, or none) and
// its warnings.
func TestP8_StatusShowsSSH(t *testing.T) {
	st := running
	st.SSHEnabled, st.SSHUsers = true, []string{"alice", "bob"}
	st.SSHWarnings = []string{"a host sshd listens on port 22"}
	code, out, _ := run(&fakeClient{status: st}, "status")
	for _, w := range []string{"\nssh:      on, users alice,bob\n", "\nwarning:  a host sshd listens on port 22\n"} {
		if code != 0 || !strings.Contains(out, w) {
			t.Fatalf("%d: %q lacks %q", code, out, w)
		}
	}
	st.SSHUsers = nil
	if _, out, _ := run(&fakeClient{status: st}, "status"); !strings.Contains(out, "ssh:      on, users none\n") {
		t.Fatalf("no users: %q", out)
	}
	if _, out, _ := run(&fakeClient{status: running}, "status"); strings.Contains(out, "ssh:") {
		t.Fatalf("SSH off shows: %q", out)
	}
}
