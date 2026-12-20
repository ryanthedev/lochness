package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
)

// fakeParse is adminapi.ParseAddr's rule, for the cli's tests.
func fakeParse(s string, withTLS bool) (string, string, error) {
	if p, ok := strings.CutPrefix(s, "unix:"); ok {
		return "unix", p, nil
	}
	host, port, err := net.SplitHostPort(s)
	if _, perr := strconv.ParseUint(port, 10, 16); perr != nil {
		err = perr
	}
	ip, perr := netip.ParseAddr(host)
	switch {
	case err != nil || perr != nil:
		return "", "", errors.New("not loopback")
	case !ip.IsLoopback() && withTLS:
		return "tls", s, nil
	case !ip.IsLoopback():
		return "", "", errors.New("not loopback")
	}
	return "tcp", s, nil
}

// DW-1.4 (cli): a non-loopback --admin-listen is a usage error before
// Serve (anything binding) runs; the default is the state directory's
// socket; off and a build without an admin API start none. --key-expiry
// and --ephemeral-grace reach the core.
func TestP3_DW_1_4_ServeAdminListen(t *testing.T) {
	h := newHarness()
	h.deps.ParseAdminAddr = fakeParse
	dir := h.initState(t)
	var got ServeConfig
	served := 0
	h.deps.Serve = func(ctx context.Context, cfg ServeConfig) error {
		got, served = cfg, served+1
		cfg.Ready("127.0.0.1:1")
		return nil
	}
	base := []string{"serve", "--state", dir, "--listen", "127.0.0.1:0"}
	if code, _, errOut := h.run(append(base, "--admin-listen", "0.0.0.0:9000")...); code != 2 || served != 0 || !strings.Contains(errOut, "--admin-listen: not loopback") {
		t.Fatalf("non-loopback admin: exit %d, served %d, %q", code, served, errOut)
	}
	h.mustRun(t, base...)
	if got.AdminNetwork != "unix" || got.AdminAddress != filepath.Join(dir, AdminSocket) {
		t.Fatalf("default admin address %q %q", got.AdminNetwork, got.AdminAddress)
	}
	h.mustRun(t, append(base, "--admin-listen", "127.0.0.1:7")...)
	if got.AdminNetwork != "tcp" || got.AdminAddress != "127.0.0.1:7" {
		t.Fatalf("loopback admin address %q %q", got.AdminNetwork, got.AdminAddress)
	}
	h.mustRun(t, append(base, "--admin-listen", "off")...)
	if got.AdminNetwork != "" {
		t.Fatalf("--admin-listen off: %q", got.AdminNetwork)
	}
	h.deps.ParseAdminAddr = nil
	h.mustRun(t, base...)
	if got.AdminNetwork != "" {
		t.Fatalf("no admin API in the build: %q", got.AdminNetwork)
	}
	for _, bad := range [][]string{{"--key-expiry", "-1s"}, {"--ephemeral-grace", "0s"}} {
		if code, _, errOut := h.run(append(base, bad...)...); code != 2 || !strings.Contains(errOut, bad[0]) {
			t.Errorf("%v: exit %d, %q", bad, code, errOut)
		}
	}
	// --key-expiry reaches the core: a node registered through it expires
	// that long later.
	h.deps.Serve = func(ctx context.Context, cfg ServeConfig) error {
		text, _, err := cfg.Core.CreatePreAuthKey(ctx, core.PreAuthKeyOptions{Expiry: time.Hour})
		if err == nil {
			_, err = cfg.Core.Register(ctx, keys.MachinePublicFromRaw32([32]byte{1}), wire.RegisterRequest{NodeKey: keys.NodePublicFromRaw32([32]byte{1}), DiscoKey: testDisco, AuthKey: text})
		}
		return err
	}
	h.mustRun(t, append(base, "--key-expiry", "3h")...)
	if out := h.mustRun(t, "nodes", "list", "--state", dir); !strings.Contains(out, stamp(h.clock.Now().Add(3*time.Hour))) {
		t.Fatalf("nodes list after --key-expiry 3h:\n%s", out)
	}
}

// nodes expire and set-expiry, on the --state database.
func TestP3_DW_1_7_NodesExpireCommands(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	h.registerNode(t, dir)
	if out := h.mustRun(t, "nodes", "set-expiry", "--state", dir, "1", "2h"); out != "set the key expiry of node 1\n" {
		t.Fatalf("set-expiry printed %q", out)
	}
	if out := h.mustRun(t, "nodes", "list", "--state", dir); !strings.Contains(out, stamp(h.clock.Now().Add(2*time.Hour))) {
		t.Fatalf("after set-expiry 2h:\n%s", out)
	}
	h.mustRun(t, "nodes", "set-expiry", "--state", dir, "1", "2030-01-02T03:04:05Z")
	if out := h.mustRun(t, "nodes", "list", "--state", dir); !strings.Contains(out, "2030-01-02T03:04:05Z") {
		t.Fatalf("after set-expiry RFC 3339:\n%s", out)
	}
	h.mustRun(t, "nodes", "set-expiry", "--state", dir, "1", "never")
	if out := h.mustRun(t, "nodes", "list", "--state", dir); !strings.Contains(out, "  never  ") {
		t.Fatalf("after set-expiry never:\n%s", out)
	}
	if out := h.mustRun(t, "nodes", "expire", "--state", dir, "1"); out != "expired the key of node 1\n" {
		t.Fatalf("expire printed %q", out)
	}
	if out := h.mustRun(t, "nodes", "list", "--state", dir); !strings.Contains(out, "(expired)") {
		t.Fatalf("after expire:\n%s", out)
	}
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"nodes", "set-expiry", "--state", dir, "1", "soon"}, 2, `WHEN "soon"`},
		{[]string{"nodes", "set-expiry", "--state", dir, "1", "0001-01-01T00:00:00Z"}, 2, `the zero time`}, // review m4: not "never"
		{[]string{"nodes", "expire", "--state", dir, "x"}, 2, "not a positive integer"},
		{[]string{"nodes", "expire", "--state", dir, "9"}, 1, "not found"},
	} {
		if code, _, errOut := h.run(c.args...); code != c.code || !strings.Contains(errOut, c.want) {
			t.Errorf("%v: exit %d, %q", c.args, code, errOut)
		}
	}
}

// apikey create, list and revoke; the secret is printed once and never
// listed.
func TestP3_DW_1_4_APIKeyCommands(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	text := strings.TrimSpace(h.mustRun(t, "apikey", "create", "--state", dir))
	if !strings.HasPrefix(text, "lnapi-") {
		t.Fatalf("apikey create printed %q", text)
	}
	id := text[6:22]
	list := h.mustRun(t, "apikey", "list", "--state", dir)
	if !strings.Contains(list, id) || strings.Contains(list, text[23:]) || !strings.Contains(list, "false") {
		t.Fatalf("apikey list:\n%s", list)
	}
	if out := h.mustRun(t, "apikey", "revoke", "--state", dir, id); out != "revoked API key "+id+"\n" {
		t.Fatalf("revoke printed %q", out)
	}
	if list := h.mustRun(t, "apikey", "list", "--state", dir); !strings.Contains(list, "true") {
		t.Fatalf("after revoke:\n%s", list)
	}
	if code, _, errOut := h.run("apikey", "revoke", "--state", dir, "ffffffffffffffff"); code != 1 || !strings.Contains(errOut, "not found") {
		t.Fatalf("revoke unknown: %d %q", code, errOut)
	}
	// Output and store failures.
	for _, args := range [][]string{{"apikey", "create"}, {"apikey", "revoke", id}, {"apikey", "list"}} {
		if code, errOut := h.runTo(&recordFail{}, append(args, "--state", dir)...); code != 1 || !strings.Contains(errOut, "stdout closed") {
			t.Errorf("%v with stdout failing: %d %q", args, code, errOut)
		}
	}
	h.stores.broken = "Update"
	if code, _, errOut := h.run("apikey", "create", "--state", dir); code != 1 || !strings.Contains(errOut, "broken") {
		t.Fatalf("create on a broken store: %d %q", code, errOut)
	}
	h.stores.broken = "View"
	if code, _, errOut := h.run("apikey", "list", "--state", dir); code != 1 || !strings.Contains(errOut, "broken") {
		t.Fatalf("list on a broken store: %d %q", code, errOut)
	}
}

// fakeAdmin is an admin API stand-in that records requests and answers
// from a table.
type fakeAdmin struct {
	auth   []string
	routes map[string]func(w http.ResponseWriter, body []byte)
}

func (f *fakeAdmin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	body, _ := io.ReadAll(r.Body)
	if h := f.routes[r.Method+" "+r.URL.Path]; h != nil {
		h(w, body)
		return
	}
	http.Error(w, "not found", http.StatusNotFound)
}

func writeKeyFile(t *testing.T, text string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "api.key")
	if err := os.WriteFile(p, []byte(text+"\n"), mode); err != nil {
		t.Fatal(err)
	}
	return p
}

// The node and pre-auth key commands run through --admin-url with the
// bearer key of --api-key-file, over loopback TCP or a unix socket.
func TestP3_DW_1_4_AdminURLClient(t *testing.T) {
	h := newHarness()
	h.deps.ParseAdminAddr = fakeParse
	var setBody string
	f := &fakeAdmin{routes: map[string]func(http.ResponseWriter, []byte){
		"GET " + wire.AdminPathNodes: func(w http.ResponseWriter, _ []byte) {
			json.NewEncoder(w).Encode([]wire.AdminNode{{ID: 4, Name: "n4", KeyExpiry: t0, Expired: true}})
		},
		"DELETE " + wire.AdminPathNodes + "/4":      func(w http.ResponseWriter, _ []byte) { w.WriteHeader(204) },
		"POST " + wire.AdminPathNodes + "/4/expire": func(w http.ResponseWriter, _ []byte) { w.WriteHeader(204) },
		"POST " + wire.AdminPathNodes + "/4/expiry": func(w http.ResponseWriter, b []byte) { setBody = string(b); w.WriteHeader(204) },
		"GET " + wire.AdminPathPreAuthKeys: func(w http.ResponseWriter, _ []byte) {
			json.NewEncoder(w).Encode([]wire.AdminPreAuthKey{{ID: "00000000000000aa", Created: t0, Expires: t0.Add(time.Hour)}})
		},
		"POST " + wire.AdminPathPreAuthKeys: func(w http.ResponseWriter, b []byte) {
			var req wire.AdminCreatePreAuthKey
			json.Unmarshal(b, &req)
			json.NewEncoder(w).Encode(wire.AdminCreatedPreAuthKey{Key: "lnauth-x-" + req.Expiry, PreAuthKey: wire.AdminPreAuthKey{ID: "x"}})
		},
	}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	keyFile := writeKeyFile(t, "lnapi-secret", 0o600)
	adm := []string{"--admin-url", srv.URL, "--api-key-file", keyFile}
	if out := h.mustRun(t, append([]string{"nodes", "list"}, adm...)...); !strings.Contains(out, "n4") || !strings.Contains(out, "(expired)") {
		t.Fatalf("remote nodes list:\n%s", out)
	}
	h.mustRun(t, append([]string{"nodes", "delete", "4"}, adm...)...)
	h.mustRun(t, append([]string{"nodes", "expire", "4"}, adm...)...)
	h.mustRun(t, append([]string{"nodes", "set-expiry", "4", "never"}, adm...)...)
	if setBody != `{"never":true}` {
		t.Fatalf("set-expiry body %q", setBody)
	}
	if out := h.mustRun(t, append([]string{"preauthkey", "create", "--expiry", "2h"}, adm...)...); out != "lnauth-x-2h0m0s\n" {
		t.Fatalf("remote preauthkey create printed %q", out)
	}
	if out := h.mustRun(t, append([]string{"preauthkey", "list"}, adm...)...); !strings.Contains(out, "00000000000000aa") {
		t.Fatalf("remote preauthkey list:\n%s", out)
	}
	for _, a := range f.auth {
		if a != "Bearer lnapi-secret" {
			t.Fatalf("Authorization %q", a)
		}
	}
	// A refusal is reported with its status and body, never the key.
	code, _, errOut := h.run(append([]string{"nodes", "expire", "5"}, adm...)...)
	if code != 1 || !strings.Contains(errOut, "404 Not Found") || strings.Contains(errOut, "lnapi-secret") {
		t.Fatalf("remote refusal: %d %q", code, errOut)
	}
	// A redirect is not followed (the key would go along).
	f.routes["POST "+wire.AdminPathNodes+"/6/expire"] = func(w http.ResponseWriter, _ []byte) {
		w.Header().Set("Location", "http://192.0.2.1/x")
		w.WriteHeader(http.StatusFound)
	}
	if code, _, errOut := h.run(append([]string{"nodes", "expire", "6"}, adm...)...); code != 1 || !strings.Contains(errOut, "302") {
		t.Fatalf("redirect: %d %q", code, errOut)
	}
	// An answer that is not JSON.
	f.routes["GET "+wire.AdminPathNodes] = func(w http.ResponseWriter, _ []byte) { io.WriteString(w, "<html>") }
	if code, _, errOut := h.run(append([]string{"nodes", "list"}, adm...)...); code != 1 || !strings.Contains(errOut, "decoding the answer") {
		t.Fatalf("bad answer: %d %q", code, errOut)
	}
	// Over a unix socket.
	dir, err := os.MkdirTemp("/tmp", "lncli")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ln, err := net.Listen("unix", filepath.Join(dir, "a.sock"))
	if err != nil {
		t.Fatal(err)
	}
	us := &httptest.Server{Listener: ln, Config: &http.Server{Handler: f}}
	us.Start()
	defer us.Close()
	if out := h.mustRun(t, "preauthkey", "list", "--admin-url", "unix:"+filepath.Join(dir, "a.sock"), "--api-key-file", keyFile); !strings.Contains(out, "00000000000000aa") {
		t.Fatalf("over the socket:\n%s", out)
	}
	// Nothing listening.
	if code, _, errOut := h.run("preauthkey", "list", "--admin-url", "unix:"+filepath.Join(dir, "none.sock"), "--api-key-file", keyFile); code != 1 || !strings.Contains(errOut, "admin API GET") {
		t.Fatalf("no server: %d %q", code, errOut)
	}
}

// --admin-url refusals: a missing or unsafe key file, a non-loopback or
// malformed URL, a build without an admin API.
func TestAdminURLRefusals(t *testing.T) {
	h := newHarness()
	h.deps.ParseAdminAddr = fakeParse
	good := writeKeyFile(t, "lnapi-k", 0o600)
	cases := []struct {
		args []string
		code int
		want string
	}{
		{[]string{"--admin-url", "http://127.0.0.1:1"}, 2, "needs --api-key-file"},
		{[]string{"--admin-url", "ftp://127.0.0.1:1", "--api-key-file", good}, 2, "want unix:PATH or http://HOST:PORT"},
		{[]string{"--admin-url", "https://127.0.0.1", "--api-key-file", good}, 2, "want https://HOST:PORT"},
		{[]string{"--admin-url", "https://127.0.0.1:@evil.example", "--api-key-file", good}, 2, "the port must be a number"},
		{[]string{"--admin-url", "https://a/b:1", "--api-key-file", good}, 2, "the host must be a name or an IP"},
		{[]string{"--admin-url", "https://h:0", "--api-key-file", good}, 2, "the port must be a number"},
		{[]string{"--admin-url", "https://h:1", "--api-key-file", good, "--tls-ca", "/nonexistent/ca"}, 1, "--tls-ca /nonexistent/ca"},
		{[]string{"--admin-url", "https://h:1", "--api-key-file", "/nonexistent/k"}, 1, "--api-key-file"},
		{[]string{"--admin-url", "http://127.0.0.1:1", "--api-key-file", good, "--tls-ca", "/x"}, 2, "--tls-ca goes with an https://"},
		{[]string{"--admin-url", "http://unix:/tmp/x", "--api-key-file", good}, 2, "want unix:PATH or http://HOST:PORT"}, // review m4
		{[]string{"--admin-url", "http://192.0.2.1:1", "--api-key-file", good}, 2, "--admin-url: not loopback"},
		{[]string{"--admin-url", "http://127.0.0.1:1", "--api-key-file", writeKeyFile(t, "k", 0o644)}, 1, "chmod 600"},
		{[]string{"--admin-url", "http://127.0.0.1:1", "--api-key-file", writeKeyFile(t, " ", 0o600)}, 1, "is empty"},
		{[]string{"--admin-url", "http://127.0.0.1:1", "--api-key-file", "/nonexistent/k"}, 1, "--api-key-file"},
	}
	for _, c := range cases {
		if code, _, errOut := h.run(append([]string{"nodes", "list"}, c.args...)...); code != c.code || !strings.Contains(errOut, c.want) {
			t.Errorf("%v: exit %d, %q", c.args, code, errOut)
		}
	}
	unreadable := writeKeyFile(t, "k", 0o600)
	os.Chmod(unreadable, 0o000)
	defer os.Chmod(unreadable, 0o600)
	if os.Geteuid() != 0 {
		if code, _, errOut := h.run("nodes", "list", "--admin-url", "http://127.0.0.1:1", "--api-key-file", unreadable); code != 1 || !strings.Contains(errOut, "--api-key-file") {
			t.Errorf("unreadable key file: %d %q", code, errOut)
		}
	}
	// Crafted URLs never send the key anywhere but the validated address:
	// a listener that records any request stands in for "another host".
	var hits []string
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits = append(hits, r.Header.Get("Authorization"))
	}))
	defer evil.Close()
	evilHost := strings.TrimPrefix(evil.URL, "http://")
	for _, crafted := range []string{"http://127.0.0.1:@" + evilHost, "http://127.0.0.1:1@" + evilHost, "http://127.0.0.1:1/@" + evilHost,
		"http://127.0.0.1:1?x=@" + evilHost, "http://127.0.0.1:1#@" + evilHost, "http://" + evilHost + "@127.0.0.1:1"} {
		code, _, _ := h.run("nodes", "list", "--admin-url", crafted, "--api-key-file", good)
		if code == 0 {
			t.Errorf("%q succeeded", crafted)
		}
	}
	if len(hits) != 0 {
		t.Fatalf("the admin key reached another host: %v", hits)
	}
	h.deps.ParseAdminAddr = nil
	if code, _, errOut := h.run("nodes", "list", "--admin-url", "http://127.0.0.1:1", "--api-key-file", good); code != 2 || !strings.Contains(errOut, "no admin API") {
		t.Fatalf("no admin API: %d %q", code, errOut)
	}
}
