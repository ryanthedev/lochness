package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/httpx"
	"github.com/ryanthedev/lochness/internal/platform/noise"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
	"github.com/ryanthedev/lochness/internal/server/adapters/derprelay/derptest"
)

// testDisco is the disco key test requests carry: the server refuses a
// zero one.
var testDisco = keys.DiscoPublicFromRaw32([32]byte{0xd1})

// server is a running "serve".
type server struct {
	addr   string
	done   chan int
	stderr *bytes.Buffer
}

// startServe runs "serve" on a loopback port and waits for its
// "serving on" line.
func startServe(t *testing.T, dir string, extra ...string) *server {
	t.Helper()
	pr, pw := io.Pipe()
	s := &server{done: make(chan int, 1), stderr: &bytes.Buffer{}}
	go func() {
		code := run(append([]string{"serve", "--state", dir, "--listen", "127.0.0.1:0", "--stun-port", "0", "--admin-listen", "127.0.0.1:0"}, extra...), pw, s.stderr)
		pw.Close() // a serve that fails ends the wait for its first line
		s.done <- code
	}()
	line, err := bufio.NewReader(pr).ReadString('\n')
	if err != nil {
		t.Fatalf("%v; serve: %s", err, s.stderr)
	}
	go io.Copy(io.Discard, pr)
	rest, ok := strings.CutPrefix(line, "lochness-server: serving on ")
	if !ok {
		t.Fatalf("first line %q", line)
	}
	s.addr, _, _ = strings.Cut(rest, ",")
	return s
}

// stop sends SIGINT (caught by serve) and waits for exit 0.
func (s *server) stop(t *testing.T) {
	t.Helper()
	p, _ := os.FindProcess(os.Getpid())
	if err := p.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-s.done:
		if code != 0 {
			t.Fatalf("serve exited %d: %s", code, s.stderr)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop on SIGINT")
	}
}

func getKey(t *testing.T, addr string) string {
	t.Helper()
	resp, err := http.Get("http://" + addr + wire.KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var sk wire.ServerKey
	if err := json.NewDecoder(resp.Body).Decode(&sk); err != nil {
		t.Fatal(err)
	}
	return sk.MachineKey.String()
}

// register makes one register call over the Noise control channel, with
// platform/noise and kernel/wire as the client (a cmd test may not import
// the node's control adapter).
func register(t *testing.T, addr string, machine key.MachinePrivate, server key.MachinePublic, req wire.RegisterRequest) wire.RegisterResponse {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	msg1, finish, err := noise.Initiate(noise.ClientOptions{Machine: machine, Server: server, Prologue: []byte(wire.NoisePrologue)})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: %s\r\nUpgrade: %s\r\nConnection: Upgrade\r\n%s: %s\r\n\r\n",
		wire.ControlPath, addr, wire.UpgradeProtocol, wire.HandshakeHeader, base64.StdEncoding.EncodeToString(msg1))
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade: %v %v", resp, err)
	}
	nc, err := finish(context.Background(), httpx.BufferedConn{Conn: conn, R: br})
	if err != nil {
		t.Fatal(err)
	}
	if err := wire.WriteRequest(nc, wire.RouteRegister, req); err != nil {
		t.Fatal(err)
	}
	r, err := wire.ReadResponse(nc)
	if err != nil || r.Error != "" {
		t.Fatalf("register: %+v %v", r, err)
	}
	var rr wire.RegisterResponse
	if err := json.Unmarshal(r.Body, &rr); err != nil {
		t.Fatal(err)
	}
	return rr
}

// DW-6.3: serve's GET /key equals the key subcommand's output; after a
// stop and a start the key is the same and an existing client registers
// again without error (and without its single-use auth key).
func TestDW_6_3_ServeRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	mustRun(t, "init", "--state", dir)
	want := strings.TrimSpace(mustRun(t, "key", "--state", dir))
	authKey := strings.TrimSpace(mustRun(t, "preauthkey", "create", "--state", dir))

	s := startServe(t, dir)
	if got := getKey(t, s.addr); got != want {
		t.Fatalf("GET /key %s, key subcommand %s", got, want)
	}
	var serverKey keys.MachinePublic
	if err := serverKey.UnmarshalText([]byte(want)); err != nil {
		t.Fatal(err)
	}
	server := tskey.ToMachine(serverKey)
	machine := key.NewMachine()
	req := wire.RegisterRequest{DiscoKey: testDisco, NodeKey: keys.NodePublicFromRaw32([32]byte{2, 1}), AuthKey: authKey, Hostname: "a"}
	first := register(t, s.addr, machine, server, req)
	if !first.Authorized {
		t.Fatalf("first registration: %+v", first)
	}
	s.stop(t)

	s = startServe(t, dir)
	defer s.stop(t)
	if got := getKey(t, s.addr); got != want {
		t.Fatalf("after a restart GET /key %s, want %s", got, want)
	}
	again := register(t, s.addr, machine, server, req) // the used single-use key is not checked again
	if !again.Authorized || again.NodeID != first.NodeID || fmt.Sprint(again.Addresses) != fmt.Sprint(first.Addresses) {
		t.Fatalf("re-registration %+v, first %+v", again, first)
	}
}

func TestServeListenError(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	mustRun(t, "init", "--state", dir)
	// The admin API on TCP: the default socket under the long test
	// TempDir would be refused first (its bind directory's path is too long).
	code, out, errOut := runCapture("serve", "--state", dir, "--listen", "256.0.0.1:0", "--stun-port", "0", "--admin-listen", "127.0.0.1:0")
	if code != 1 || out != "" || !strings.Contains(errOut, "lochness-server: serve: listen tcp") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// DW-3.2 / DW-3.4: serve runs the DERP relay at /derp on the control
// listener, on the state's DERP key; it admits a registered node, and
// `nodes delete` from a separate run closes that node's relay connection
// (it has no control stream) within the poll interval + 1 s. A second
// serve of the same state in this process cannot open the relay on the
// same key.
func TestDW_3_2_ServeRelayEviction(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	mustRun(t, "init", "--state", dir)
	var serverKey keys.MachinePublic
	if err := serverKey.UnmarshalText([]byte(strings.TrimSpace(mustRun(t, "key", "--state", dir)))); err != nil {
		t.Fatal(err)
	}
	authKey := strings.TrimSpace(mustRun(t, "preauthkey", "create", "--state", dir))
	s := startServe(t, dir)
	defer s.stop(t)

	nk := key.NewNode()
	r := register(t, s.addr, key.NewMachine(), tskey.ToMachine(serverKey), wire.RegisterRequest{DiscoKey: testDisco, NodeKey: tskey.FromNode(nk.Public()), AuthKey: authKey})
	if !r.Authorized {
		t.Fatalf("register: %+v", r)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	dc, err := derptest.Dial(ctx, "http://"+s.addr+"/derp", nk)
	if err != nil {
		t.Fatal(err)
	}
	defer dc.Close()
	if err := dc.Admitted(); err != nil {
		t.Fatalf("registered node refused by the relay: %v", err)
	}
	if code, out, errOut := runCapture("serve", "--state", dir, "--listen", "127.0.0.1:0", "--stun-port", "0"); code != 1 || out != "" || !strings.Contains(errOut, "already open") {
		t.Fatalf("second serve: exit %d, %q, %q", code, out, errOut)
	}
	mustRun(t, "nodes", "delete", "--state", dir, fmt.Sprint(r.NodeID))
	took, err := dc.WaitClosed(2 * time.Second)
	if err != nil {
		t.Fatalf("relay connection open 2 s after nodes delete: %v", err)
	}
	t.Logf("closed after %v", took)
}

// DW-3.2 with the delete in a separate OS process (the admin's
// `lochness-server nodes delete`): only the store's generation reaches
// the running serve, whose poller evicts the node within 2 s of the
// command's exit.
func TestDW_3_2_ServeRelayEvictionByProcess(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	runProcess(t, "init", "--state", dir)
	var serverKey keys.MachinePublic
	if err := serverKey.UnmarshalText([]byte(strings.TrimSpace(mustRun(t, "key", "--state", dir)))); err != nil {
		t.Fatal(err)
	}
	authKey := strings.TrimSpace(mustRun(t, "preauthkey", "create", "--state", dir))
	s := startServe(t, dir)
	defer s.stop(t)
	nk := key.NewNode()
	r := register(t, s.addr, key.NewMachine(), tskey.ToMachine(serverKey), wire.RegisterRequest{DiscoKey: testDisco, NodeKey: tskey.FromNode(nk.Public()), AuthKey: authKey})
	if !r.Authorized {
		t.Fatalf("register: %+v", r)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	dc, err := derptest.Dial(ctx, "http://"+s.addr+"/derp", nk)
	if err != nil {
		t.Fatal(err)
	}
	defer dc.Close()
	if err := dc.Admitted(); err != nil {
		t.Fatalf("registered node refused by the relay: %v", err)
	}
	if out := runProcess(t, "nodes", "delete", "--state", dir, fmt.Sprint(r.NodeID)); !strings.Contains(out, fmt.Sprintf("deleted node %d\n", r.NodeID)) {
		t.Fatalf("nodes delete printed %q", out)
	}
	took, err := dc.WaitClosed(2 * time.Second) // timed from the child's exit
	if err != nil {
		t.Fatalf("relay connection open 2 s after a separate nodes delete process exited: %v", err)
	}
	t.Logf("closed %v after the delete process exited", took)
}

// DW-1.4 end to end: serve runs the admin API on the state directory's
// unix socket by default; the CLI reaches it with --admin-url and an API
// key from apikey create (401 without one); a non-loopback --admin-listen
// exits 2 before anything binds; an admin socket that cannot be bound
// stops serve with the error.
func TestP3_DW_1_4_ServeAdminAPI(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "lnsrv") // short: unix socket paths are limited
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	state := filepath.Join(dir, "s")
	if code, _, errOut := runCapture("init", "--state", state); code != 0 {
		t.Fatal(errOut)
	}
	code, key, errOut := runCapture("apikey", "create", "--state", state)
	if code != 0 {
		t.Fatal(errOut)
	}
	keyFile := filepath.Join(dir, "api.key")
	if err := os.WriteFile(keyFile, []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCapture("serve", "--state", state, "--listen", "127.0.0.1:0", "--admin-listen", "0.0.0.0:1"); code != 2 || !strings.Contains(errOut, "loopback") {
		t.Fatalf("non-loopback admin: exit %d, %q", code, errOut)
	}
	s := startServe(t, state, "--admin-listen", "")
	sock := "unix:" + filepath.Join(state, "admin.sock")
	code, out, errOut := runCapture("preauthkey", "create", "--admin-url", sock, "--api-key-file", keyFile)
	if code != 0 || !strings.HasPrefix(out, "lnauth-") {
		t.Fatalf("preauthkey create through the admin API: %d %q %q", code, out, errOut)
	}
	created := out[7:23]
	if code, out, errOut := runCapture("preauthkey", "list", "--admin-url", sock, "--api-key-file", keyFile); code != 0 || !strings.Contains(out, created) {
		t.Fatalf("preauthkey list: %d %q %q", code, out, errOut)
	}
	os.WriteFile(keyFile, []byte("lnapi-wrong"), 0o600)
	if code, _, errOut := runCapture("nodes", "list", "--admin-url", sock, "--api-key-file", keyFile); code != 1 || !strings.Contains(errOut, "401") {
		t.Fatalf("wrong key: %d %q", code, errOut)
	}
	s.stop(t)
	// A regular file where the socket goes: serve fails at the admin API.
	os.WriteFile(filepath.Join(state, "admin.sock"), nil, 0o600)
	if code, _, errOut := runCapture("serve", "--state", state, "--listen", "127.0.0.1:0", "--stun-port", "0"); code != 1 || !strings.Contains(errOut, "admin API") {
		t.Fatalf("unbindable admin socket: exit %d, %q", code, errOut)
	}
}
