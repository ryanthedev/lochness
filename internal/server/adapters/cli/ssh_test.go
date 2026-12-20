package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
)

// registerNodes registers machines 1..n (IDs 1..n) in the state at dir.
func (h *harness) registerNodes(t *testing.T, dir string, n byte) {
	t.Helper()
	text := strings.TrimSpace(h.mustRun(t, "preauthkey", "create", "--reusable", "--state", dir))
	st, _ := h.stores.open(filepath.Join(dir, DBFile)) // drop: the state was just initialized
	svc := core.New(core.Deps{Store: st, Clock: h.clock, Random: h.deps.Random})
	for i := byte(1); i <= n; i++ {
		r, err := svc.Register(t.Context(), keys.MachinePublicFromRaw32([32]byte{i}),
			wire.RegisterRequest{DiscoKey: testDisco, NodeKey: keys.NodePublicFromRaw32([32]byte{i}), AuthKey: text, Hostname: "n"})
		if err != nil || !r.Authorized {
			t.Fatalf("register %d: %+v, %v", i, r, err)
		}
	}
}

// DW-2.1 (cli): policy check accepts an ssh section, warning about a root
// user, and refuses "*", "internet", prefixes and link:NAME naming the
// field; policy set of ssh rules alone does not warn that the policy
// allows no traffic when it grants SSH.
func TestP8_DW_2_1_PolicyCheckSSH(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	good := writePolicy(t, `{"groups": {"group:admins": ["node:1"]}, "ssh": [{"src": ["group:admins"], "dst": ["node:2"], "users": ["alice", "root"], "sftp": true}]}`)
	code, out, errOut := h.run("policy", "check", good)
	if code != 0 || out != good+" is a valid policy\n" ||
		!strings.Contains(errOut, `warning: ssh[0].users: "root" gets a session only where the target node also allows root locally`) {
		t.Fatalf("check: %d %q %q", code, out, errOut)
	}
	for sel, want := range map[string]string{
		`"*"`:          `ssh[0].src[0]: "*": ssh rules name node:ID, tag:NAME and group:NAME only`,
		`"internet"`:   `ssh[0].src[0]: "internet": ssh rules name`,
		`"10.0.0.0/8"`: `ssh[0].src[0]: "10.0.0.0/8": ssh rules name`,
		`"100.64.0.1"`: `ssh[0].src[0]: "100.64.0.1": ssh rules name`,
		`"link:bob"`:   `ssh[0].src[0]: "link:bob": ssh rules name`,
	} {
		bad := writePolicy(t, `{"ssh": [{"src": [`+sel+`], "dst": ["node:2"], "users": ["alice"]}]}`)
		if code, _, errOut := h.run("policy", "check", bad); code != 1 || !strings.Contains(errOut, "invalid policy: "+want) {
			t.Errorf("check %s: %d %q, want %q", sel, code, errOut, want)
		}
	}
	h.registerNodes(t, dir, 2)
	only := writePolicy(t, `{"ssh": [{"src": ["node:1"], "dst": ["node:2"], "users": ["alice"]}]}`)
	if code, _, errOut := h.run("policy", "set", "--state", dir, only); code != 0 || strings.Contains(errOut, "allows no traffic") {
		t.Fatalf("set ssh-only: %d %q", code, errOut)
	}
	none := writePolicy(t, `{"ssh": [{"src": ["tag:nobody"], "dst": ["node:2"], "users": ["alice"]}]}`)
	if code, _, errOut := h.run("policy", "set", "--state", dir, none); code != 0 || !strings.Contains(errOut, "allows no traffic") {
		t.Fatalf("set ssh granting nothing: %d %q", code, errOut)
	}
}
