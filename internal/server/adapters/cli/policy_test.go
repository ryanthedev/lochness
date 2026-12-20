package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core/policy"
)

const commentedPolicy = "{\n  \"rules\": [{\"src\": [\"tag:a\"], \"dst\": [\"*\"], \"comment\": \"a may reach everyone\"}]\n}\n"

func writePolicy(t *testing.T, doc string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// DW-3.5 (cli, --state): policy check and set accept a commented policy,
// get prints it back as set; a non-string or over-long comment and an
// unknown field are refused naming the field, and the policy in force
// stays. check needs no state directory.
func TestP3_DW_3_5_PolicyCommands(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	if code, out, errOut := h.run("policy", "get", "--state", dir); code != 0 || out != "" || !strings.Contains(errOut, "no policy is set: every node may reach every other") {
		t.Fatalf("get with none: %d %q %q", code, out, errOut)
	}
	good := writePolicy(t, commentedPolicy)
	if out := h.mustRun(t, "policy", "check", good); out != good+" is a valid policy\n" {
		t.Fatalf("check printed %q", out)
	}
	if out := h.mustRun(t, "policy", "set", "--state", dir, good); out != "set the policy from "+good+"\n" {
		t.Fatalf("set printed %q", out)
	}
	if out := h.mustRun(t, "policy", "get", "--state", dir); out != commentedPolicy {
		t.Fatalf("get printed %q", out)
	}
	// Lead ruling on row 41: a policy that allows nothing is set, with a
	// warning on stderr saying how to allow all again (exit 0).
	h.registerNode(t, dir)
	for doc, warn := range map[string]bool{`{}`: true, `{"rules": [{"src": ["tag:nobody"], "dst": ["*"]}]}`: true, AllowAllPolicy: false, commentedPolicy: true} {
		f := writePolicy(t, doc)
		code, out, errOut := h.run("policy", "set", "--state", dir, f)
		if code != 0 || out != "set the policy from "+f+"\n" || strings.Contains(errOut, "allows no traffic") != warn ||
			warn && !strings.Contains(errOut, "To allow all traffic again, set this one-line policy:\n  "+AllowAllPolicy+"\n") {
			t.Errorf("set %s: %d %q %q", doc, code, out, errOut)
		}
	}
	h.mustRun(t, "policy", "set", "--state", dir, good)
	for _, c := range []struct{ doc, want string }{
		{`{"rules": [{"src": ["*"], "dst": ["*"], "comment": false}]}`, "comment of type string"},
		{`{"rules": [{"src": ["*"], "dst": ["*"], "comment": "` + strings.Repeat("x", policy.MaxComment+1) + `"}]}`, "rules[0].comment: 257 bytes"},
		{`{"rules": [{"src": ["*"], "dst": ["*"], "comments": "x"}]}`, `unknown field "comments"`},
		{`{"rules": [{"src": ["group:nope"], "dst": ["*"]}]}`, `rules[0].src[0]: "group:nope" is not defined`},
	} {
		bad := writePolicy(t, c.doc)
		for _, args := range [][]string{{"policy", "check", bad}, {"policy", "set", "--state", dir, bad}} {
			if code, _, errOut := h.run(args...); code != 1 || !strings.Contains(errOut, "invalid policy: ") || !strings.Contains(errOut, c.want) {
				t.Errorf("%v: %d %q, want %q", args[:2], code, errOut, c.want)
			}
		}
	}
	if out := h.mustRun(t, "policy", "get", "--state", dir); out != commentedPolicy {
		t.Fatalf("a refused policy replaced the old: %q", out)
	}
	// Files that cannot be used.
	huge := writePolicy(t, strings.Repeat(" ", policy.MaxSize+1))
	for _, c := range []struct{ file, want string }{
		{filepath.Join(t.TempDir(), "missing.json"), "no such file"},
		{huge, "is over 1048576 bytes"},
		{t.TempDir(), "reading "},
	} {
		for _, cmd := range []string{"check", "set"} {
			if code, _, errOut := h.run("policy", cmd, "--state", dir, c.file); code != 1 || !strings.Contains(errOut, c.want) {
				t.Errorf("policy %s %s: %d %q", cmd, c.file, code, errOut)
			}
		}
	}
	// Stdout failures say what was done.
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"policy", "get", "--state", dir}, "printing the policy: stdout closed"},
		{[]string{"policy", "set", "--state", dir, good}, "printing the result (the policy is set): stdout closed"},
		{[]string{"policy", "check", good}, "printing the result (the policy is valid): stdout closed"},
	} {
		if code, errOut := h.runTo(&recordFail{}, c.args...); code != 1 || !strings.Contains(errOut, c.want) {
			t.Errorf("%v: %d %q", c.args, code, errOut)
		}
	}
	// A state that is not initialized.
	if code, _, errOut := h.run("policy", "get", "--state", t.TempDir()); code != 1 || !strings.Contains(errOut, "is not initialized") {
		t.Fatalf("get on no state: %d %q", code, errOut)
	}
}

// Tags on the --state database: nodes set-tags, preauthkey create
// --tags, and both lists show them ("-" for none).
func TestP3_DW_3_1_TagCommands(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	h.registerNode(t, dir)
	if out := h.mustRun(t, "nodes", "list", "--state", dir); !strings.HasSuffix(strings.TrimSpace(out), "  -") {
		t.Fatalf("untagged node:\n%s", out)
	}
	if out := h.mustRun(t, "nodes", "set-tags", "--state", dir, "1", "tag:b,tag:a"); out != "set the tags of node 1\n" {
		t.Fatalf("set-tags printed %q", out)
	}
	if out := h.mustRun(t, "nodes", "list", "--state", dir); !strings.Contains(out, "tag:a,tag:b") {
		t.Fatalf("tagged node:\n%s", out)
	}
	if code, _, errOut := h.run("nodes", "set-tags", "--state", dir, "1", "web"); code != 1 || !strings.Contains(errOut, `tag "web" does not start with tag:`) {
		t.Fatalf("bad tag: %d %q", code, errOut)
	}
	h.mustRun(t, "nodes", "set-tags", "--state", dir, "1", "")
	if out := h.mustRun(t, "nodes", "list", "--state", dir); strings.Contains(out, "tag:") {
		t.Fatalf("cleared tags:\n%s", out)
	}
	h.mustRun(t, "preauthkey", "create", "--state", dir, "--tags", "tag:x")
	if out := h.mustRun(t, "preauthkey", "list", "--state", dir); !strings.Contains(out, "tag:x") || !strings.Contains(out, "  -\n") {
		t.Fatalf("keys:\n%s", out)
	}
	if code, _, errOut := h.run("preauthkey", "create", "--state", dir, "--tags", "tag:X"); code != 1 || !strings.Contains(errOut, "want a DNS label") {
		t.Fatalf("bad key tag: %d %q", code, errOut)
	}
}

// DW-3.5 (cli, --admin-url): the policy and tag commands through a
// running server's admin API: bodies sent as given, 204 for no policy,
// refusals shown with the server's text, bad answers reported.
func TestP3_DW_3_5_PolicyThroughAdminURL(t *testing.T) {
	h := newHarness()
	h.deps.ParseAdminAddr = fakeParse
	var put, checked, tags, keyReq string
	stored := ""
	f := &fakeAdmin{routes: map[string]func(http.ResponseWriter, []byte){
		"GET " + wire.AdminPathPolicy: func(w http.ResponseWriter, _ []byte) {
			if stored == "" {
				w.WriteHeader(204)
				return
			}
			io.WriteString(w, stored)
		},
		"PUT " + wire.AdminPathPolicy: func(w http.ResponseWriter, b []byte) {
			if strings.Contains(string(b), "comments") {
				http.Error(w, `invalid policy: json: unknown field "comments"`, 400)
				return
			}
			put, stored = string(b), string(b)
			switch {
			case strings.Contains(string(b), "nothing"):
				io.WriteString(w, `{"allows_nothing":true}`)
			case strings.Contains(string(b), "garbled"):
				io.WriteString(w, `{`)
			default:
				io.WriteString(w, `{}`)
			}
		},
		"POST " + wire.AdminPathPolicyCheck:       func(w http.ResponseWriter, b []byte) { checked = string(b); w.WriteHeader(204) },
		"POST " + wire.AdminPathNodes + "/3/tags": func(w http.ResponseWriter, b []byte) { tags = string(b); w.WriteHeader(204) },
		"POST " + wire.AdminPathPreAuthKeys: func(w http.ResponseWriter, b []byte) {
			keyReq = string(b)
			json.NewEncoder(w).Encode(wire.AdminCreatedPreAuthKey{Key: "lnauth-y", PreAuthKey: wire.AdminPreAuthKey{ID: "y"}})
		},
	}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	adm := []string{"--admin-url", srv.URL, "--api-key-file", writeKeyFile(t, "lnapi-secret", 0o600)}
	run := func(args ...string) string { return h.mustRun(t, append(args, adm...)...) }
	if code, out, errOut := h.run(append([]string{"policy", "get"}, adm...)...); code != 0 || out != "" || !strings.Contains(errOut, "no policy is set") {
		t.Fatalf("remote get with none: %d %q %q", code, out, errOut)
	}
	good := writePolicy(t, commentedPolicy)
	run("policy", "check", good)
	run("policy", "set", good)
	if checked != commentedPolicy || put != commentedPolicy {
		t.Fatalf("bodies: check %q set %q", checked, put)
	}
	if out := run("policy", "get"); out != commentedPolicy {
		t.Fatalf("remote get %q", out)
	}
	code, _, errOut := h.run(append([]string{"policy", "set", writePolicy(t, `{"rules": [], "comments": 1}`)}, adm...)...)
	if code != 1 || !strings.Contains(errOut, "400 Bad Request") || !strings.Contains(errOut, `unknown field \"comments\"`) || strings.Contains(errOut, "lnapi-secret") {
		t.Fatalf("remote refusal: %d %q", code, errOut)
	}
	// The server says the policy allows nothing: the CLI warns (exit 0).
	nothing := writePolicy(t, `{"rules": [{"src": ["tag:nothing"], "dst": ["*"]}]}`)
	if code, out, errOut := h.run(append([]string{"policy", "set", nothing}, adm...)...); code != 0 || out != "set the policy from "+nothing+"\n" ||
		!strings.Contains(errOut, "warning: the policy from "+nothing+" allows no traffic") || !strings.Contains(errOut, AllowAllPolicy) {
		t.Fatalf("remote allows-nothing: %d %q %q", code, out, errOut)
	}
	if code, _, errOut := h.run(append([]string{"policy", "set", writePolicy(t, `{"rules": [], "x": "garbled"}`)}, adm...)...); code != 1 || !strings.Contains(errOut, "decoding the answer") {
		t.Fatalf("garbled answer: %d %q", code, errOut)
	}
	run("nodes", "set-tags", "3", "tag:a,tag:b")
	run("preauthkey", "create", "--tags", "tag:k")
	if tags != `{"tags":["tag:a","tag:b"]}` || !strings.Contains(keyReq, `"tags":["tag:k"]`) {
		t.Fatalf("tag bodies %q %q", tags, keyReq)
	}
	// Answers that cannot be used.
	f.routes["GET "+wire.AdminPathPolicy] = func(w http.ResponseWriter, _ []byte) {
		w.Header().Set("Content-Length", "100")
		io.WriteString(w, "{")
	}
	if code, _, errOut := h.run(append([]string{"policy", "get"}, adm...)...); code != 1 || !strings.Contains(errOut, "reading the answer") {
		t.Fatalf("short answer: %d %q", code, errOut)
	}
	f.routes["GET "+wire.AdminPathPolicy] = func(w http.ResponseWriter, _ []byte) { io.WriteString(w, strings.Repeat(" ", policy.MaxSize+1)) }
	if code, _, errOut := h.run(append([]string{"policy", "get"}, adm...)...); code != 1 || !strings.Contains(errOut, "the answer is over 1048576 bytes") {
		t.Fatalf("huge answer: %d %q", code, errOut)
	}
	delete(f.routes, "POST "+wire.AdminPathPolicyCheck)
	if code, _, errOut := h.run(append([]string{"policy", "check", good}, adm...)...); code != 1 || !strings.Contains(errOut, "404 Not Found") {
		t.Fatalf("check refused: %d %q", code, errOut)
	}
	if code, _, errOut := h.run("policy", "check", good, "--admin-url", srv.URL); code != 2 || !strings.Contains(errOut, "needs --api-key-file") {
		t.Fatalf("check without a key file: %d %q", code, errOut)
	}
	if code, _, errOut := h.run("policy", "check", good, "--admin-url", "unix:"+filepath.Join(t.TempDir(), "none.sock"), "--api-key-file", adm[3]); code != 1 || !strings.Contains(errOut, "admin API POST") {
		t.Fatalf("check, nothing listening: %d %q", code, errOut)
	}
}

// DW-7.8 (cli): policy check and set accept a literal default route
// destination with a warning naming "internet".
func TestP3_DW_7_8_PolicyWarnsLiteralDefault(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	f := writePolicy(t, `{"rules": [{"src": ["*"], "dst": ["0.0.0.0/0"]}]}`)
	for _, args := range [][]string{{"policy", "check", f}, {"policy", "set", "--state", dir, f}} {
		if code, _, errOut := h.run(args...); code != 0 || !strings.Contains(errOut, `warning: rules[0].dst: 0.0.0.0/0 is every destination`) || !strings.Contains(errOut, `use "internet"`) {
			t.Errorf("%v: %d %q", args[:2], code, errOut)
		}
	}
	if code, _, errOut := h.run("policy", "check", writePolicy(t, `{"rules": [{"src": ["*"], "dst": ["internet"]}]}`)); code != 0 || errOut != "" {
		t.Errorf("internet: %d %q", code, errOut)
	}
}
