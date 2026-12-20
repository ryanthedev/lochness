package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

type fakeClient struct {
	socket  string
	req     localapi.UpRequest
	upResp  localapi.UpResponse
	status  localapi.Status
	err     error
	downs   int
	reached bool
	// pings are Ping's answers in turn (the last one repeats); pinged the
	// requests it got.
	pings  []localapi.PingResult
	pinged []localapi.PingRequest
}

func (f *fakeClient) Ping(_ context.Context, req localapi.PingRequest) (localapi.PingResult, error) {
	f.reached, f.pinged = true, append(f.pinged, req)
	res := f.pings[min(len(f.pinged), len(f.pings))-1]
	return res, f.err
}

func (f *fakeClient) Up(_ context.Context, req localapi.UpRequest) (localapi.UpResponse, error) {
	f.reached, f.req = true, req
	return f.upResp, f.err
}

func (f *fakeClient) Down(context.Context) (localapi.Status, error) {
	f.reached = true
	f.downs++
	return localapi.Status{BackendState: localapi.StateStopped}, f.err
}

func (f *fakeClient) Status(context.Context) (localapi.Status, error) {
	f.reached = true
	return f.status, f.err
}

func run(f *fakeClient, args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := Run(args, &out, &errOut, Deps{
		Connect: func(s string) Client { f.socket = s; return f },
	})
	return code, out.String(), errOut.String()
}

var (
	serverKey = keys.MachinePublicFromRaw32([32]byte{0xaa})
	offered   = keys.MachinePublicFromRaw32([32]byte{0xbb})
	running   = localapi.Status{
		BackendState: localapi.StateRunning, ServerURL: "http://s:8080", ServerKey: serverKey,
		Self: wire.Node{Name: "lan1", NodeKey: keys.NodePublicFromRaw32([32]byte{1}),
			Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32"), netip.MustParsePrefix("fd00::1/128")}},
		Peers: []localapi.PeerStatus{
			{Name: "lan2", NodeKey: keys.NodePublicFromRaw32([32]byte{2}), Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")},
				Endpoints: []netip.AddrPort{netip.MustParseAddrPort("203.0.113.102:41641")},
				Path:      localapi.PeerPath{Kind: localapi.PathDERP, Region: 900, LatencyMS: 12.3}},
			{Name: "lan3", NodeKey: keys.NodePublicFromRaw32([32]byte{3})},
		},
	}
)

func TestHelpAndUsage(t *testing.T) {
	f := &fakeClient{}
	for _, args := range [][]string{{"--help"}, {"-h"}, {"up", "--help"}, {"status", "-h"}} {
		if code, out, errOut := run(f, args...); code != 0 || !strings.HasPrefix(out, "usage: lochness") || errOut != "" {
			t.Fatalf("%v: %d %q %q", args, code, out, errOut)
		}
	}
	for args, want := range map[string]string{
		"":                        "missing command",
		"bogus":                   `unknown command "bogus"`,
		"--bogus":                 "flag provided but not defined: -bogus",
		"up --bogus":              "flag provided but not defined: -bogus",
		"status extra":            `unknown argument "extra"`,
		"ip -4 -6":                "-4 and -6 exclude each other",
		"up --server-key nodekey": `--server-key "nodekey": want mkey:`,
	} {
		code, out, errOut := run(f, strings.Fields(args)...)
		if code != 2 || out != "" || !strings.Contains(errOut, want) || !strings.Contains(errOut, "usage: lochness") {
			t.Fatalf("%q: %d %q %q", args, code, out, errOut)
		}
	}
	if f.reached {
		t.Fatal("a usage error reached the daemon")
	}
}

func TestUp(t *testing.T) {
	f := &fakeClient{upResp: localapi.UpResponse{Status: running}}
	code, out, errOut := run(f, "--socket", "/tmp/x.sock", "up", "--server", "http://s:8080", "--authkey", secretKey, "--server-key", serverKey.String())
	// FU-1: a key on the command line still works, with a warning.
	if code != 0 || out != "lochness: up: Running as lan1 100.64.0.1/32,fd00::1/128 on http://s:8080\n" || errOut != authKeyWarning {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
	if want := (localapi.UpRequest{ServerURL: "http://s:8080", ServerKey: serverKey, AuthKey: secretKey}); !reflect.DeepEqual(f.req, want) || f.socket != "/tmp/x.sock" {
		t.Fatalf("request %+v to %s", f.req, f.socket)
	}
	if run(f, "up", "--hostname", "box"); f.req.Hostname != "box" || f.socket != localapi.DefaultSocket {
		t.Fatalf("request %+v to %s", f.req, f.socket)
	}
}

func TestUpFailures(t *testing.T) {
	cases := map[string]struct {
		resp localapi.UpResponse
		want []string
	}{
		"server changed": {localapi.UpResponse{Error: "registered with another server", ErrorKind: localapi.ErrorKindServerChanged},
			[]string{"registered with another server", "--server-key"}},
		"needs auth key": {localapi.UpResponse{Error: "refused", ErrorKind: localapi.ErrorKindNeedsAuthKey},
			[]string{"refused", "pass a pre-auth key (lochness-server preauthkey create): --authkey-file PATH or --authkey -"}},
		"key changed": {localapi.UpResponse{Error: "server key changed", ErrorKind: localapi.ErrorKindServerKeyChanged,
			Status: localapi.Status{BackendState: localapi.StateStarting, OfferedServerKey: offered}},
			[]string{"WARNING", "lochness up --server-key " + offered.String(), "keeps retrying"}},
		"unreachable": {localapi.UpResponse{Error: "connection refused", Status: localapi.Status{BackendState: localapi.StateStarting}},
			[]string{"connection refused", "keeps retrying"}},
	}
	for name, c := range cases {
		f := &fakeClient{upResp: c.resp}
		code, out, errOut := run(f, "up", "--server", "http://s")
		if code != 1 || out != "" || !strings.HasSuffix(errOut, "lochness up: not up\n") {
			t.Fatalf("%s: %d %q %q", name, code, out, errOut)
		}
		for _, w := range c.want {
			if !strings.Contains(errOut, w) {
				t.Fatalf("%s: %q lacks %q", name, errOut, w)
			}
		}
	}
	f := &fakeClient{err: errors.New("cannot reach lochnessd")}
	if code, _, errOut := run(f, "up"); code != 1 || errOut != "lochness up: cannot reach lochnessd\n" {
		t.Fatalf("%d %q", code, errOut)
	}
}

// Ruling on plan 3 row 101: what the daemon refuses as a usage error
// (--advertise-routes on a userspace TUN) exits 2 with the usage, like
// the flag checks.
func TestP3P6F_3_UpUsageErrorFromTheDaemon(t *testing.T) {
	msg := "backend: advertising routes [10.0.1.0/24]: this node cannot forward packets for the tailnet (subnet routes are Linux-only, on a real TUN)"
	f := &fakeClient{upResp: localapi.UpResponse{Error: msg, ErrorKind: localapi.ErrorKindUsage}}
	code, out, errOut := run(f, "up", "--advertise-routes", "10.0.1.0/24")
	if code != 2 || out != "" || !strings.Contains(errOut, "lochness: "+msg+"\n") || !strings.Contains(errOut, "usage: lochness up") || strings.Contains(errOut, "not up") {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
}

// Rulings on plan 3 rows 100 and 101: the status warnings are printed one
// per warning: line, after the one-off Warning.
func TestP3P6F_2_StatusPrintsWarnings(t *testing.T) {
	st := running
	st.Warning, st.Warnings = "the key changed", []string{"the subnet routes [10.0.1.0/24] are not served", "accepted subnet routes cover this host's LAN"}
	code, out, _ := run(&fakeClient{status: st}, "status")
	want := "warning:  the key changed\nwarning:  the subnet routes [10.0.1.0/24] are not served\nwarning:  accepted subnet routes cover this host's LAN\n"
	if code != 0 || !strings.Contains(out, want) {
		t.Fatalf("%d %q", code, out)
	}
}

func TestDown(t *testing.T) {
	f := &fakeClient{}
	if code, out, _ := run(f, "down"); code != 0 || out != "lochness: down: Stopped\n" || f.downs != 1 {
		t.Fatalf("%d %q", code, out)
	}
	f.err = errors.New("boom")
	if code, _, errOut := run(f, "down"); code != 1 || errOut != "lochness down: boom\n" {
		t.Fatalf("%d %q", code, errOut)
	}
}

func TestStatus(t *testing.T) {
	st := running
	st.Warning, st.LastError, st.OfferedServerKey = "the key changed", "timeout", offered
	f := &fakeClient{status: st}
	code, out, _ := run(f, "status")
	for _, w := range []string{"state:       Running", "server:      http://s:8080  " + serverKey.String(),
		"self:        lan1", "peer:        lan2", "100.64.0.2/32", "pong=-  rtt=12.3ms  derp(900)  203.0.113.102:41641\n", "peer:        lan3", "  pong=-  rtt=-       -          -\n",
		"warning:     the key changed", "last error:  timeout", "lochness up --server-key " + offered.String()} {
		if !strings.Contains(out, w) {
			t.Fatalf("status %q lacks %q", out, w)
		}
	}
	if code != 0 || strings.Count(out, "\npeer:") != 2 {
		t.Fatalf("%d %q", code, out)
	}
	f.status = localapi.Status{BackendState: localapi.StateNeedsAuthKey, ServerURL: "http://s"}
	if _, out, _ := run(f, "status"); !strings.Contains(out, "(no pinned key yet)") || !strings.Contains(out, "lochness up --authkey-file PATH (or --authkey - ") || strings.Contains(out, "self:") {
		t.Fatalf("%q", out)
	}
	f.status = running
	_, out, _ = run(f, "status", "--json")
	var got localapi.Status
	if err := json.Unmarshal([]byte(out), &got); err != nil || got.Self.Name != "lan1" || len(got.Peers) != 2 {
		t.Fatalf("json %q: %v", out, err)
	}
	f.err = errors.New("boom")
	if code, _, errOut := run(f, "status"); code != 1 || errOut != "lochness status: boom\n" {
		t.Fatalf("%d %q", code, errOut)
	}
}

// A peer's path is one word before its endpoint, which stays the last
// field (lab scripts read it).
func TestPathText(t *testing.T) {
	for want, p := range map[string]localapi.PeerPath{
		"-":                   {},
		"none":                {Kind: localapi.PathNone},
		"direct":              {Kind: localapi.PathDirect},
		"direct(192.0.2.1:7)": {Kind: localapi.PathDirect, Addr: netip.MustParseAddrPort("192.0.2.1:7")},
		"derp(901)":           {Kind: localapi.PathDERP, Region: 901},
	} {
		if got := pathText(p); got != want {
			t.Errorf("pathText(%+v) = %q, want %q", p, got, want)
		}
	}
}

// The pong column is the last pong's age; a pong stamped ahead of the
// CLI's clock reads 0s.
func TestPongText(t *testing.T) {
	at := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	for want, p := range map[string]localapi.PeerPath{
		"pong=-":    {Kind: localapi.PathDERP},
		"pong=2.4s": {Kind: localapi.PathDirect, LastPong: at.Add(-2440 * time.Millisecond)},
		"pong=1m5s": {Kind: localapi.PathDirect, LastPong: at.Add(-65 * time.Second)},
		"pong=0s":   {Kind: localapi.PathDirect, LastPong: at.Add(time.Second)},
	} {
		if got := pongText(p, at); got != want {
			t.Errorf("pongText(%+v) = %q, want %q", p, got, want)
		}
	}
}

func TestIP(t *testing.T) {
	f := &fakeClient{status: running}
	for args, want := range map[string]string{"ip": "100.64.0.1\nfd00::1\n", "ip -4": "100.64.0.1\n", "ip -6": "fd00::1\n"} {
		if code, out, _ := run(f, strings.Fields(args)...); code != 0 || out != want {
			t.Fatalf("%s: %d %q", args, code, out)
		}
	}
	f.status = localapi.Status{BackendState: localapi.StateStopped}
	if code, _, errOut := run(f, "ip"); code != 1 || !strings.Contains(errOut, "no such address (state Stopped)") {
		t.Fatalf("%d %q", code, errOut)
	}
	f.err = errors.New("boom")
	if code, _, _ := run(f, "ip"); code != 1 {
		t.Fatal(code)
	}
	// An address that cannot be printed fails the command.
	var errOut bytes.Buffer
	f = &fakeClient{status: running}
	if code := Run([]string{"ip"}, failingWriter{}, &errOut, Deps{Connect: func(string) Client { return f }}); code != 1 ||
		!strings.Contains(errOut.String(), "lochness ip: printing the address: stdout closed") {
		t.Fatalf("%d %q", code, errOut.String())
	}
}

// The HTTP client against a local API server on a real unix socket.
func TestHTTPClient(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "lncli") // short: sun_path is 104 bytes on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	var gotUp localapi.UpRequest
	mux.HandleFunc("POST /up", func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&gotUp)
		json.NewEncoder(w).Encode(localapi.UpResponse{Status: running})
	})
	mux.HandleFunc("POST /down", func(w http.ResponseWriter, r *http.Request) { http.Error(w, "boom", 500) })
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("{not json")) })
	var gotPing localapi.PingRequest
	mux.HandleFunc("POST /ping", func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&gotPing)
		json.NewEncoder(w).Encode(localapi.PingResult{PeerName: "lan2", Kind: localapi.PathDERP, Region: 900, LatencyMS: 4.5})
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	c := NewClient(sock)
	ctx := context.Background()
	resp, err := c.Up(ctx, localapi.UpRequest{ServerURL: "http://s", AuthKey: "K"})
	if err != nil || resp.Status.Self.Name != "lan1" || gotUp.AuthKey != "K" {
		t.Fatalf("Up = %+v, %v (server got %+v)", resp, err, gotUp)
	}
	if _, err := c.Down(ctx); err == nil || err.Error() != `lochnessd answered "500 Internal Server Error": "boom"` {
		t.Fatalf("Down = %v", err)
	}
	if _, err := c.Status(ctx); err == nil || !strings.Contains(err.Error(), "malformed answer") {
		t.Fatalf("Status = %v", err)
	}
	if res, err := c.Ping(ctx, localapi.PingRequest{Target: "lan2", TimeoutMS: 250}); err != nil || res.LatencyMS != 4.5 || res.Region != 900 ||
		gotPing != (localapi.PingRequest{Target: "lan2", TimeoutMS: 250}) {
		t.Fatalf("Ping = %+v, %v (server got %+v)", res, err, gotPing)
	}
	if _, err := NewClient(filepath.Join(dir, "missing")).Status(ctx); err == nil || !strings.Contains(err.Error(), "cannot reach lochnessd") {
		t.Fatalf("Status of a missing socket = %v", err)
	}
}

// An answer cut short is a read error.
func TestHTTPClientTruncatedAnswer(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "lncli")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		buf := make([]byte, 4096)
		c.Read(buf)
		c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{\"backend"))
		c.Close()
	}()
	if _, err := NewClient(sock).Status(context.Background()); err == nil || !strings.Contains(err.Error(), "reading the answer") {
		t.Fatalf("Status = %v", err)
	}
}

func TestDefaultDeps(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run([]string{"--socket", "/nonexistent/lochnessd.sock", "status"}, &out, &errOut, Deps{})
	if code != 1 || !strings.Contains(errOut.String(), "cannot reach lochnessd at /nonexistent/lochnessd.sock") {
		t.Fatalf("%d %q", code, errOut.String())
	}
}

const (
	secretKey      = "lnauth-0123456789abcdef-secret"
	authKeyWarning = "lochness: warning: a key passed as --authkey KEY is visible to other users in ps and stays in your shell history; use --authkey-file PATH or --authkey - instead\n"
)

// runStdin is run with stdin.
func runStdin(f *fakeClient, stdin io.Reader, args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := Run(args, &out, &errOut, Deps{
		Connect: func(s string) Client { f.socket = s; return f },
		Stdin:   stdin,
	})
	return code, out.String(), errOut.String()
}

// keyFile writes content to a fresh file with mode perm.
func keyFile(t *testing.T, content string, perm os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "authkey")
	if err := os.WriteFile(p, []byte(content), perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, perm); err != nil { // past the umask
		t.Fatal(err)
	}
	return p
}

// noLeak fails if the key shows in the output.
func noLeak(t *testing.T, outs ...string) {
	t.Helper()
	for _, o := range outs {
		if strings.Contains(o, "secret") {
			t.Fatalf("output %q shows the key", o)
		}
	}
}

// FU-1: --authkey-file reads the key from an owner-only file (0600 or
// 0400; a symlink is judged by its target), trimmed, with no warning.
func TestFU1_AuthKeyFile(t *testing.T) {
	for name, perm := range map[string]os.FileMode{"0600": 0o600, "0400": 0o400} {
		t.Run(name, func(t *testing.T) {
			f := &fakeClient{upResp: localapi.UpResponse{Status: running}}
			p := keyFile(t, secretKey+"\r\n", perm)
			code, out, errOut := run(f, "up", "--authkey-file", p)
			if code != 0 || errOut != "" || f.req.AuthKey != secretKey {
				t.Fatalf("%d %q %q, sent %q", code, out, errOut, f.req.AuthKey)
			}
			noLeak(t, out, errOut)
		})
	}
	f := &fakeClient{upResp: localapi.UpResponse{Status: running}}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(keyFile(t, secretKey, 0o600), link); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := run(f, "up", "--authkey-file", link); code != 0 || errOut != "" || f.req.AuthKey != secretKey {
		t.Fatalf("symlink: %d %q", code, errOut)
	}
}

// FU-1: a key file other users can read or change is refused before the
// daemon is reached, as are a missing, unreadable or empty file.
func TestFU1_AuthKeyFileRefused(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]struct {
		path string
		want string
	}{
		"group readable": {keyFile(t, secretKey, 0o640), "mode -rw-r----- lets other users read or change the key; run chmod 600 "},
		"world readable": {keyFile(t, secretKey, 0o604), "mode -rw----r-- lets other users read or change the key"},
		"group writable": {keyFile(t, secretKey, 0o620), "mode -rw--w---- lets other users"},
		"missing":        {filepath.Join(dir, "nope"), "--authkey-file: stat " + filepath.Join(dir, "nope") + ": no such file or directory"},
		"directory":      {dir, "--authkey-file: read " + dir + ": is a directory"},
		"empty":          {keyFile(t, " \n", 0o600), "holds no pre-auth key"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if name == "directory" {
				os.Chmod(dir, 0o700)
			}
			f := &fakeClient{}
			code, out, errOut := run(f, "up", "--authkey-file", c.path)
			if code != 1 || out != "" || !strings.HasPrefix(errOut, "lochness up: ") || !strings.Contains(errOut, c.want) || f.reached {
				t.Fatalf("%d %q %q (reached %v)", code, out, errOut, f.reached)
			}
			noLeak(t, out, errOut)
		})
	}
}

// FU-1: --authkey - reads exactly one line from stdin.
func TestFU1_AuthKeyStdin(t *testing.T) {
	for name, in := range map[string]string{
		"line":        secretKey + "\n",
		"crlf":        secretKey + "\r\n",
		"no newline":  secretKey,
		"two lines":   secretKey + "\nsomething else\n",
		"padded line": "  " + secretKey + "\t\n",
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeClient{upResp: localapi.UpResponse{Status: running}}
			code, out, errOut := runStdin(f, strings.NewReader(in), "up", "--authkey", "-")
			if code != 0 || errOut != "" || f.req.AuthKey != secretKey {
				t.Fatalf("%d %q %q, sent %q", code, out, errOut, f.req.AuthKey)
			}
			noLeak(t, out, errOut)
		})
	}
	for name, c := range map[string]struct {
		in   io.Reader
		want string
	}{
		"empty":      {strings.NewReader(""), "lochness up: --authkey -: stdin holds no pre-auth key\n"},
		"blank line": {strings.NewReader("\n" + secretKey + "\n"), "lochness up: --authkey -: stdin holds no pre-auth key\n"},
		"read error": {iotest.ErrReader(errors.New("boom")), "lochness up: --authkey -: reading stdin: boom\n"},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeClient{}
			if code, out, errOut := runStdin(f, c.in, "up", "--authkey", "-"); code != 1 || out != "" || errOut != c.want || f.reached {
				t.Fatalf("%d %q %q", code, out, errOut)
			}
		})
	}
}

// FU-1: one key source at a time; no key at all sends none (a registered
// node needs none) and warns about nothing.
func TestFU1_AuthKeySources(t *testing.T) {
	f := &fakeClient{}
	code, out, errOut := run(f, "up", "--authkey", "-", "--authkey-file", "/x")
	if code != 2 || out != "" || !strings.Contains(errOut, "--authkey and --authkey-file exclude each other") || f.reached {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
	f = &fakeClient{upResp: localapi.UpResponse{Status: running}}
	if code, _, errOut := run(f, "up"); code != 0 || errOut != "" || f.req.AuthKey != "" {
		t.Fatalf("%d %q %+v", code, errOut, f.req)
	}
}

// The real stdin is used when Deps.Stdin is nil.
func TestFU1_DefaultStdin(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	real := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = real; r.Close() })
	w.WriteString(secretKey + "\n")
	w.Close()
	f := &fakeClient{upResp: localapi.UpResponse{Status: running}}
	var out, errOut bytes.Buffer
	code := Run([]string{"up", "--authkey", "-"}, &out, &errOut, Deps{Connect: func(string) Client { return f }})
	if code != 0 || f.req.AuthKey != secretKey {
		t.Fatalf("%d %q", code, errOut.String())
	}
}

// DW-1.10: --force-reauth goes out in the up request together with the
// auth key, read as for a first up.
func TestP3_DW_1_10_UpForceReauth(t *testing.T) {
	f := &fakeClient{upResp: localapi.UpResponse{Status: running}}
	p := filepath.Join(t.TempDir(), "k")
	if err := os.WriteFile(p, []byte(secretKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := run(f, "up", "--force-reauth", "--authkey-file", p)
	if want := (localapi.UpRequest{AuthKey: secretKey, ForceReauth: true}); code != 0 || errOut != "" || !reflect.DeepEqual(f.req, want) {
		t.Fatalf("%d %q, request %+v", code, errOut, f.req)
	}
	if run(f, "up"); f.req.ForceReauth {
		t.Fatal("force_reauth sent without --force-reauth")
	}
}

// Re-auth keeps the node's name (plan 3 row 20 ruling): without
// --hostname the up request carries no name, so the daemon keeps the one
// the node is registered under instead of this host's name; an explicit
// --hostname still goes out.
func TestUpWithoutHostnameSendsNone(t *testing.T) {
	f := &fakeClient{upResp: localapi.UpResponse{Status: running}}
	p := filepath.Join(t.TempDir(), "k")
	if err := os.WriteFile(p, []byte(secretKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := run(f, "up", "--force-reauth", "--authkey-file", p); code != 0 || f.req.Hostname != "" {
		t.Fatalf("%d %q: up --force-reauth sent hostname %q, want none (the daemon keeps the stored one)", code, errOut, f.req.Hostname)
	}
	if run(f, "up"); f.req.Hostname != "" {
		t.Fatalf("up sent hostname %q, want none", f.req.Hostname)
	}
	if run(f, "up", "--force-reauth", "--authkey-file", p, "--hostname", "box"); f.req.Hostname != "box" {
		t.Fatalf("an explicit --hostname went out as %q", f.req.Hostname)
	}
}
