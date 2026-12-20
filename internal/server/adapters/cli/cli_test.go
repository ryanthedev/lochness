package cli

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/types/key"

	kclock "github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/keyfile"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

// testDisco is the disco key test requests carry: the server refuses a
// zero one.
var testDisco = keys.DiscoPublicFromRaw32([32]byte{0xd1})

var t0 = time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)

// memStores is a fake OpenStore: one in-memory store per path, kept
// across opens (Close is a no-op), and a marker file at the path.
type memStores struct {
	mu     sync.Mutex
	stores map[string]core.Store
	fail   error  // OpenStore fails
	broken string // "Update" or "View" fails on opened stores
	// okViews: with broken "View", the first okViews Views still pass.
	okViews int
}

type keepOpen struct {
	core.Store
	broken string
	m      *memStores
}

func (k keepOpen) Close() error { return nil }

func (k keepOpen) Update(ctx context.Context, fn func(core.Tx) error) error {
	if k.broken == "Update" {
		return errors.New("store is broken")
	}
	return k.Store.Update(ctx, fn)
}

func (k keepOpen) View(ctx context.Context, fn func(core.Tx) error) error {
	if k.broken == "View" {
		k.m.mu.Lock()
		ok := k.m.okViews > 0
		k.m.okViews--
		k.m.mu.Unlock()
		if !ok {
			return errors.New("store is broken")
		}
	}
	return k.Store.View(ctx, fn)
}

func (m *memStores) open(path string) (core.Store, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return nil, m.fail
	}
	if m.stores == nil {
		m.stores = map[string]core.Store{}
	}
	if m.stores[path] == nil {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			return nil, err
		}
		m.stores[path] = storetest.NewMem()
	}
	return keepOpen{m.stores[path], m.broken, m}, nil
}

type harness struct {
	stores *memStores
	clock  *kclock.Fake
	deps   Deps
	relays []*fakeRelay // every relay NewRelay made
}

func newHarness() *harness {
	h := &harness{stores: &memStores{}, clock: kclock.NewFake(t0)}
	h.deps = Deps{OpenStore: h.stores.open, OpenStoreCurrent: h.stores.open, LoadKey: keyfile.LoadOrCreateMachine, LoadDERPKey: keyfile.LoadOrCreateNode,
		NewRelay: h.newRelay, Clock: h.clock}
	return h
}

// fakeRelay records what serve does with its relay.
type fakeRelay struct {
	mu       sync.Mutex
	key      key.NodePrivate
	admit    func(context.Context, keys.NodePublic) bool
	maxConns int
	evicted  []keys.NodePublic
	closes   int
	counters map[string]uint64
}

func (h *harness) newRelay(k key.NodePrivate, admit func(context.Context, keys.NodePublic) bool, maxConns int, _ func(string, ...any)) (Relay, error) {
	r := &fakeRelay{key: k, admit: admit, maxConns: maxConns}
	h.relays = append(h.relays, r)
	return r, nil
}

func (r *fakeRelay) Handler() http.Handler { return http.NotFoundHandler() }

func (r *fakeRelay) SetRelayView(*core.RelayView) {}
func (r *fakeRelay) AttachLinkOut(core.LinkID, func([]core.RelayFrame) error, func()) func() {
	return func() {}
}
func (r *fakeRelay) AttachLinkIn(core.LinkID, func()) (func(core.RelayFrame) error, func()) {
	return func(core.RelayFrame) error { return nil }, func() {}
}

func (r *fakeRelay) Evict(k keys.NodePublic) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.evicted = append(r.evicted, k)
}

func (r *fakeRelay) Counters() map[string]uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return maps.Clone(r.counters)
}

func (r *fakeRelay) setCounter(name string, v uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.counters == nil {
		r.counters = map[string]uint64{}
	}
	r.counters[name] = v
}

func (r *fakeRelay) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closes++
	return nil
}

func (h *harness) run(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = Run(args, &out, &errOut, h.deps)
	return code, out.String(), errOut.String()
}

func (h *harness) mustRun(t *testing.T, args ...string) string {
	t.Helper()
	code, out, errOut := h.run(args...)
	if code != 0 {
		t.Fatalf("%v: exit %d, stderr %q", args, code, errOut)
	}
	return out
}

func (h *harness) initState(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	h.mustRun(t, "init", "--state", dir)
	return dir
}

func TestInitKeyAndReinit(t *testing.T) {
	h := newHarness()
	dir := filepath.Join(t.TempDir(), "state")
	out := h.mustRun(t, "init", "--state", dir)
	key := strings.TrimSpace(h.mustRun(t, "key", "--state", dir))
	if !strings.HasPrefix(key, "mkey:") || out != "initialized "+dir+"\nserver key: "+key+"\nMagicDNS at 100.127.255.254 for lochness.internal\n" {
		t.Fatalf("init printed %q, key %q", out, key)
	}
	fi, err := os.Stat(dir)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("state dir mode %v, %v", fi.Mode(), err)
	}
	code, _, errOut := h.run("init", "--state", dir)
	if code != 1 || !strings.Contains(errOut, "already initialized") {
		t.Fatalf("second init: %d %q", code, errOut)
	}
	if again := strings.TrimSpace(h.mustRun(t, "key", "--state", dir)); again != key {
		t.Fatalf("key changed after a refused init: %s -> %s", key, again)
	}
	// The store got its pool at init.
	err = h.stores.stores[filepath.Join(dir, DBFile)].View(t.Context(), func(tx core.Tx) error {
		p, err := tx.Pool()
		if err == nil && !p.IPv6.IsValid() {
			err = errors.New("no pool after init")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestInitAcceptsEmptyExistingDir(t *testing.T) {
	h := newHarness()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	h.mustRun(t, "init", "--state", dir)
}

func TestInitRefusals(t *testing.T) {
	base := t.TempDir()
	loose := filepath.Join(base, "loose")
	os.Mkdir(loose, 0o700)
	os.Chmod(loose, 0o777)
	file := filepath.Join(base, "file")
	os.WriteFile(file, nil, 0o600)
	keyOnly := filepath.Join(base, "keyonly")
	os.Mkdir(keyOnly, 0o700)
	os.WriteFile(filepath.Join(keyOnly, KeyFile), nil, 0o600)
	dangling := filepath.Join(base, "dangling")
	os.Symlink(filepath.Join(base, "missing", "dir"), dangling)
	cases := map[string]struct{ dir, want string }{
		"group-writable dir": {loose, "chmod 700"},
		"not a directory":    {file, "is not a directory"},
		"under a file":       {filepath.Join(file, "sub"), "not a directory"},
		"half initialized":   {keyOnly, "already initialized (server.key exists)"},
		"dangling symlink":   {dangling, "file exists"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			code, _, errOut := newHarness().run("init", "--state", c.dir)
			if code != 1 || !strings.Contains(errOut, c.want) {
				t.Fatalf("exit %d, stderr %q; want 1 and %q", code, errOut, c.want)
			}
		})
	}
}

func TestInitFailures(t *testing.T) {
	h := newHarness()
	h.deps.LoadKey = func(string) (key.MachinePrivate, error) { return key.MachinePrivate{}, errors.New("no key for you") }
	if code, _, errOut := h.run("init", "--state", filepath.Join(t.TempDir(), "s")); code != 1 || !strings.Contains(errOut, "no key for you") {
		t.Fatalf("LoadKey failing: %d %q", code, errOut)
	}
	h = newHarness()
	h.stores.fail = errors.New("disk on fire")
	if code, _, errOut := h.run("init", "--state", filepath.Join(t.TempDir(), "s")); code != 1 || !strings.Contains(errOut, "disk on fire") {
		t.Fatalf("OpenStore failing: %d %q", code, errOut)
	}
	h = newHarness()
	h.stores.broken = "Update"
	if code, _, errOut := h.run("init", "--state", filepath.Join(t.TempDir(), "s")); code != 1 || !strings.Contains(errOut, "broken") {
		t.Fatalf("Init failing: %d %q", code, errOut)
	}
}

func TestUninitializedStateIsNeverCreated(t *testing.T) {
	for _, args := range [][]string{
		{"key"}, {"preauthkey", "create"}, {"preauthkey", "list"}, {"nodes", "list"}, {"nodes", "delete", "1"},
	} {
		h := newHarness()
		dir := filepath.Join(t.TempDir(), "state")
		code, _, errOut := h.run(append(args, "--state", dir)...)
		if code != 1 || !strings.Contains(errOut, "not initialized") || !strings.Contains(errOut, "init --state "+dir) {
			t.Errorf("%v: exit %d, stderr %q", args, code, errOut)
		}
		if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%v created %s", args, dir)
		}
	}
}

func TestPreAuthKeysAndNodes(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	reusable := strings.TrimSpace(h.mustRun(t, "preauthkey", "create", "--state", dir, "--reusable", "--expiry", "1h"))
	h.clock.Advance(time.Second) // list order is creation order
	single := strings.TrimSpace(h.mustRun(t, "preauthkey", "create", "--state", dir, "--ephemeral"))
	if !strings.HasPrefix(reusable, "lnauth-") || !strings.HasPrefix(single, "lnauth-") || reusable == single {
		t.Fatalf("keys %q %q", reusable, single)
	}
	h.clock.Advance(2 * time.Hour) // the reusable key (1h) expires; the default (24h) does not
	list := h.mustRun(t, "preauthkey", "list", "--state", dir)
	lines := strings.Split(strings.TrimSpace(list), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "ID") ||
		!strings.Contains(lines[1], reusable[7:23]) || !strings.Contains(lines[1], "(expired)") ||
		!strings.Contains(lines[2], single[7:23]) || strings.Contains(lines[2], "expired") {
		t.Fatalf("preauthkey list:\n%s", list)
	}
	if strings.Contains(list, reusable[24:]) || strings.Contains(list, single[24:]) {
		t.Fatal("list shows a secret")
	}

	if out := h.mustRun(t, "nodes", "list", "--state", dir); strings.TrimSpace(out) != "ID  NAME  ADDRESSES  NODE KEY  KEY EXPIRY  LAST SEEN  TAGS" {
		t.Fatalf("empty nodes list: %q", out)
	}
	// Register two nodes through the core, map one of them.
	regKey := strings.TrimSpace(h.mustRun(t, "preauthkey", "create", "--state", dir, "--reusable"))
	st, _ := h.stores.open(filepath.Join(dir, DBFile))
	svc := core.New(core.Deps{Store: st, Clock: h.clock, Random: h.deps.Random})
	for _, i := range []byte{1, 2} {
		r, err := svc.Register(t.Context(), keys.MachinePublicFromRaw32([32]byte{i}),
			wire.RegisterRequest{DiscoKey: testDisco, NodeKey: keys.NodePublicFromRaw32([32]byte{i}), AuthKey: regKey, Hostname: "n" + string('0'+i)})
		if err != nil || !r.Authorized {
			t.Fatalf("register %d: %+v, %v", i, r, err)
		}
	}
	if _, err := svc.Map(t.Context(), keys.MachinePublicFromRaw32([32]byte{1}), wire.MapRequest{DiscoKey: testDisco, NodeKey: keys.NodePublicFromRaw32([32]byte{1})}); err != nil {
		t.Fatal(err)
	}
	out := h.mustRun(t, "nodes", "list", "--state", dir)
	lines = strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 || !strings.Contains(lines[1], "n1") || !strings.Contains(lines[1], "100.64.0.1,fd") ||
		!strings.Contains(lines[1], h.clock.Now().Format(time.RFC3339)) ||
		!strings.Contains(lines[2], "n2") || !strings.HasSuffix(lines[2], "never                 -") ||
		!strings.Contains(lines[1], keys.NodePublicFromRaw32([32]byte{1}).String()) {
		t.Fatalf("nodes list:\n%s", out)
	}

	if out := h.mustRun(t, "nodes", "delete", "--state", dir, "1"); out != "deleted node 1\n" {
		t.Fatalf("delete printed %q", out)
	}
	if code, _, errOut := h.run("nodes", "delete", "--state", dir, "1"); code != 1 || !strings.Contains(errOut, "not found") {
		t.Fatalf("second delete: %d %q", code, errOut)
	}
	if out := h.mustRun(t, "nodes", "list", "--state", dir); strings.Contains(out, "n1") {
		t.Fatalf("deleted node listed:\n%s", out)
	}
}

func TestCommandFailures(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	st := []string{"--state", dir}
	cat := func(a ...[]string) []string { return slices.Concat(a...) }
	cases := map[string]struct {
		args   []string
		broken string
		code   int
		want   string
	}{
		"zero expiry":       {cat([]string{"preauthkey", "create", "--expiry", "0s"}, st), "", 1, "expiry must be positive"},
		"create, broken":    {cat([]string{"preauthkey", "create"}, st), "Update", 1, "broken"},
		"list keys, broken": {cat([]string{"preauthkey", "list"}, st), "View", 1, "broken"},
		"nodes, broken":     {cat([]string{"nodes", "list"}, st), "View", 1, "broken"},
		"bad node ID":       {cat([]string{"nodes", "delete"}, st, []string{"x"}), "", 2, `node ID "x" is not a positive integer`},
		"node ID 0":         {cat([]string{"nodes", "delete"}, st, []string{"0"}), "", 2, "not a positive integer"},
		"missing node ID":   {cat([]string{"nodes", "delete"}, st), "", 2, "takes 1 argument(s), got 0"},
		"extra argument":    {cat([]string{"nodes", "list"}, st, []string{"x"}), "", 2, "takes 0 argument(s), got 1"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h.stores.broken = c.broken
			defer func() { h.stores.broken = "" }()
			code, out, errOut := h.run(c.args...)
			if code != c.code || out != "" || !strings.Contains(errOut, c.want) {
				t.Fatalf("exit %d, stdout %q, stderr %q; want %d and %q", code, out, errOut, c.code, c.want)
			}
		})
	}
	// A corrupt server key file is reported, never replaced.
	os.WriteFile(filepath.Join(dir, KeyFile), []byte("junk"), 0o600)
	if code, _, errOut := h.run("key", "--state", dir); code != 1 || !strings.Contains(errOut, "corrupt") {
		t.Fatalf("corrupt key: %d %q", code, errOut)
	}
}

// failWriter fails every write, so cliflag.WriteTable reports an error.
type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("stdout closed") }

func TestOutputFailure(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	for _, args := range [][]string{{"nodes", "list"}, {"preauthkey", "list"}} {
		var errOut bytes.Buffer
		if code := Run(append(args, "--state", dir), failWriter{}, &errOut, h.deps); code != 1 || !strings.Contains(errOut.String(), "stdout closed") {
			t.Errorf("%v: exit %d, stderr %q", args, code, errOut.String())
		}
	}
}

func TestUsage(t *testing.T) {
	h := newHarness()
	cases := map[string]struct {
		args       []string
		code       int
		out, errIn string
	}{
		"help":             {[]string{"--help"}, 0, "usage: lochness-server <command>", ""},
		"-h":               {[]string{"-h"}, 0, "nodes delete ID", ""},
		"command help":     {[]string{"preauthkey", "create", "--help"}, 0, "-reusable", ""},
		"no command":       {nil, 2, "", "missing command"},
		"unknown":          {[]string{"extra"}, 2, "", `unknown argument "extra"`},
		"unknown sub":      {[]string{"nodes", "frob"}, 2, "", `unknown argument "nodes frob"`},
		"group only":       {[]string{"preauthkey"}, 2, "", `unknown argument "preauthkey"`},
		"bad flag":         {[]string{"--bogus"}, 2, "", "flag provided but not defined: -bogus"},
		"bad command flag": {[]string{"key", "--bogus"}, 2, "", "usage: lochness-server key"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			code, out, errOut := h.run(c.args...)
			if code != c.code || !strings.Contains(out, c.out) || !strings.Contains(errOut, c.errIn) ||
				c.out == "" && out != "" || c.errIn == "" && errOut != "" {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
			}
		})
	}
}

func TestDefaults(t *testing.T) {
	if DefaultStateDir("darwin") != "/Library/lochness-server" || DefaultStateDir("linux") != "/var/lib/lochness-server" {
		t.Fatal("default state dirs changed")
	}
	// Without Clock and Random, the wall clock and crypto/rand are used.
	h := newHarness()
	h.deps.Clock, h.deps.Random = nil, nil
	dir := h.initState(t)
	a := h.mustRun(t, "preauthkey", "create", "--state", dir)
	b := h.mustRun(t, "preauthkey", "create", "--state", dir)
	if a == b {
		t.Fatal("two keys from crypto/rand are equal")
	}
}

// serve hands Deps.Serve the initialized state's core and key and the
// flag values, prints the address Serve reports, and closes the store
// after Serve returns.
func TestServe(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	var got ServeConfig
	h.deps.Serve = func(ctx context.Context, cfg ServeConfig) error {
		got = cfg
		if ctx.Err() != nil {
			t.Error("ctx done before Serve")
		}
		// The core works on the state's store, and logs through Logf.
		if _, _, err := cfg.Core.CreatePreAuthKey(ctx, core.PreAuthKeyOptions{Expiry: time.Hour}); err != nil {
			t.Error(err)
		}
		cfg.Ready("127.0.0.1:1234")
		return nil
	}
	code, out, errOut := h.run("serve", "--state", dir, "--listen", "127.0.0.1:0", "--per-ip-rate", "2.5", "--max-conns", "7", "--max-streams", "6")
	key := strings.TrimSpace(h.mustRun(t, "key", "--state", dir))
	if code != 0 || out != "lochness-server: serving on 127.0.0.1:1234, server key "+key+"\n" || !strings.Contains(errOut, "created pre-auth key") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if got.Listen != "127.0.0.1:0" || got.PerIPRate != 2.5 || got.MaxConns != 7 || got.Key.Public().String() == "" {
		t.Fatalf("config %+v", got)
	}
	if r := h.relays[len(h.relays)-1]; r.maxConns != 7 {
		t.Fatalf("relay MaxConns %d, want --max-conns 7", r.maxConns)
	}

	// Defaults: the default --listen has no host, so --derp-host is given.
	h.mustRun(t, "serve", "--state", dir, "--derp-host", "relay.example")
	if got.Listen != DefaultListen || got.PerIPRate != DefaultPerIPRate || got.MaxConns != DefaultMaxConns {
		t.Fatalf("default config %+v", got)
	}
	if r := h.relays[len(h.relays)-1]; r.maxConns != DefaultMaxConns {
		t.Fatalf("default relay MaxConns %d", r.maxConns)
	}

	h.deps.Serve = func(context.Context, ServeConfig) error { return errors.New("address in use") }
	if code, _, errOut := h.run("serve", "--state", dir, "--listen", "127.0.0.1:0"); code != 1 || !strings.Contains(errOut, "lochness-server: serve: address in use") {
		t.Fatalf("Serve error: exit %d, %q", code, errOut)
	}
}

func TestServeRefusals(t *testing.T) {
	h := newHarness()
	h.deps.Serve = func(context.Context, ServeConfig) error { t.Error("Serve called"); return nil }
	dir := h.initState(t)
	cases := map[string]struct {
		args []string
		code int
		want string
	}{
		"uninitialized":  {[]string{"serve", "--state", filepath.Join(t.TempDir(), "none"), "--listen", "127.0.0.1:0"}, 1, "is not initialized"},
		"negative rate":  {[]string{"serve", "--state", dir, "--listen", "127.0.0.1:0", "--per-ip-rate", "-1"}, 2, "--per-ip-rate must be"},
		"NaN rate":       {[]string{"serve", "--state", dir, "--listen", "127.0.0.1:0", "--per-ip-rate", "NaN"}, 2, "--per-ip-rate must be"},
		"infinite rate":  {[]string{"serve", "--state", dir, "--listen", "127.0.0.1:0", "--per-ip-rate", "+Inf"}, 2, "--per-ip-rate must be"},
		"negative conns": {[]string{"serve", "--state", dir, "--listen", "127.0.0.1:0", "--max-conns", "-1"}, 2, "--max-conns must be"},
		// DW-1.5: with both caps set, serve refuses to start unless
		// --max-conns is above --max-streams.
		"negative streams":     {[]string{"serve", "--state", dir, "--listen", "127.0.0.1:0", "--max-streams", "-1"}, 2, "--max-streams must be"},
		"conns equal streams":  {[]string{"serve", "--state", dir, "--listen", "127.0.0.1:0", "--max-conns", "5", "--max-streams", "5"}, 2, "--max-conns (5) must be above --max-streams (5)"},
		"conns below streams":  {[]string{"serve", "--state", dir, "--listen", "127.0.0.1:0", "--max-conns", "5", "--max-streams", "6"}, 2, "must be above"},
		"default streams, few": {[]string{"serve", "--state", dir, "--listen", "127.0.0.1:0", "--max-conns", "900"}, 2, "must be above --max-streams (900)"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			code, _, errOut := h.run(c.args...)
			if code != c.code || !strings.Contains(errOut, c.want) {
				t.Fatalf("exit %d, stderr %q", code, errOut)
			}
		})
	}
	// A server key that cannot be loaded.
	os.WriteFile(filepath.Join(dir, KeyFile), []byte("junk"), 0o600)
	if code, _, errOut := h.run("serve", "--state", dir, "--listen", "127.0.0.1:0"); code != 1 || errOut == "" {
		t.Fatalf("bad key: exit %d, %q", code, errOut)
	}
}

// DW-1.5: a zero cap means no limit, so either flag may be 0 with any
// value of the other; serve passes --max-streams to the core's hub, which
// refuses a stream beyond it; and the core's background work runs while
// serving: a node deleted by another lochness-server process loses its
// stream at the next generation poll.
func TestDW_1_5_ServeStreamCap(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	h.deps.Serve = func(context.Context, ServeConfig) error { return nil }
	for _, args := range [][]string{{"--max-conns", "0", "--max-streams", "5000"}, {"--max-conns", "3", "--max-streams", "0"}, {"--max-conns", "0", "--max-streams", "0"}} {
		h.mustRun(t, append([]string{"serve", "--state", dir, "--listen", "127.0.0.1:0"}, args...)...)
	}
	h.deps.Serve = func(ctx context.Context, cfg ServeConfig) error {
		text, _, err := cfg.Core.CreatePreAuthKey(ctx, core.PreAuthKeyOptions{Reusable: true, Expiry: time.Hour})
		if err != nil {
			return err
		}
		sinks := []*closeSink{}
		for i := byte(1); i <= 2; i++ {
			m := keys.MachinePublicFromRaw32([32]byte{1, i})
			nk := keys.NodePublicFromRaw32([32]byte{2, i})
			r, err := cfg.Core.Register(ctx, m, wire.RegisterRequest{DiscoKey: testDisco, NodeKey: nk, AuthKey: text})
			if err != nil || !r.Authorized {
				return fmt.Errorf("register: %+v %v", r, err)
			}
			k := &closeSink{closed: make(chan struct{})}
			_, err = cfg.Core.OpenStream(ctx, m, wire.MapRequest{DiscoKey: testDisco, NodeKey: nk}, k)
			if i == 2 && !errors.Is(err, core.ErrStreamLimit) {
				return fmt.Errorf("second stream at --max-streams 1: %v", err)
			}
			sinks = append(sinks, k)
		}
		if code, _, errOut := h.run("nodes", "delete", "--state", dir, "1"); code != 0 {
			return fmt.Errorf("nodes delete: %s", errOut)
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			h.clock.Advance(time.Second) // Run's generation poll
			select {
			case <-sinks[0].closed:
				return nil
			case <-time.After(time.Millisecond):
			}
			if time.Now().After(deadline) {
				return errors.New("the deleted node's stream was not closed")
			}
		}
	}
	if code, _, errOut := h.run("serve", "--state", dir, "--listen", "127.0.0.1:0", "--max-conns", "2", "--max-streams", "1"); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}

// closeSink is a core.StreamSink that drops envelopes and records Close.
type closeSink struct {
	once   sync.Once
	closed chan struct{}
}

func (k *closeSink) Send(*wire.MapResponse) error { return nil }
func (k *closeSink) Close()                       { k.once.Do(func() { close(k.closed) }) }

// serveOnce runs serve with args; inside Serve it calls Ready(bound) and
// then check, and returns serve's stderr.
func (h *harness) serveOnce(t *testing.T, bound string, check func(cfg ServeConfig), args ...string) string {
	t.Helper()
	h.deps.Serve = func(ctx context.Context, cfg ServeConfig) error {
		cfg.Ready(bound)
		check(cfg)
		return nil
	}
	code, _, errOut := h.run(append([]string{"serve"}, args...)...)
	if code != 0 {
		t.Fatalf("serve %v: exit %d, %s", args, code, errOut)
	}
	return errOut
}

// netmapDERP is the DERP map a registered node's netmap carries.
func netmapDERP(t *testing.T, s *core.Service, i byte) wire.DERPMap {
	t.Helper()
	ctx := context.Background()
	text, _, err := s.CreatePreAuthKey(ctx, core.PreAuthKeyOptions{Expiry: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	m, nk := keys.MachinePublicFromRaw32([32]byte{1, i}), keys.NodePublicFromRaw32([32]byte{2, i})
	if r, err := s.Register(ctx, m, wire.RegisterRequest{DiscoKey: testDisco, NodeKey: nk, AuthKey: text}); err != nil || !r.Authorized {
		t.Fatalf("register: %+v %v", r, err)
	}
	resp, err := s.Map(ctx, m, wire.MapRequest{DiscoKey: testDisco, NodeKey: nk})
	if err != nil {
		t.Fatal(err)
	}
	return resp.DERPMap
}

// DW-3.4: serve starts the relay on the state's DERP key, hands its
// handler to Serve, admits through the core, evicts in-process deletes,
// advertises it in every netmap, and closes it after Serve returns.
func TestDW_3_4_ServeRelay(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	dk, err := keyfile.LoadOrCreateNode(filepath.Join(dir, DERPKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	pub := keys.NodePublicFromRaw32(dk.Public().Raw32())
	h.serveOnce(t, "192.0.2.7:8443", func(cfg ServeConfig) {
		r := h.relays[len(h.relays)-1]
		if cfg.DERP == nil || !r.key.Equal(dk) {
			t.Fatal("relay not on the state's DERP key or not handed to Serve")
		}
		m := netmapDERP(t, cfg.Core, 1)
		want := wire.DERPNode{Name: "900a", HostName: "192.0.2.7", IPv4: netip.MustParseAddr("192.0.2.7"), Scheme: "http", Port: 8443, PublicKey: pub}
		if len(m.Regions) != 1 || m.Regions[900].Code != "lochness" || m.Regions[900].Nodes[0] != want {
			t.Fatalf("DERP map %+v, want %+v", m, want)
		}
		nk := keys.NodePublicFromRaw32([32]byte{2, 1})
		if !r.admit(context.Background(), nk) || r.admit(context.Background(), keys.NodePublicFromRaw32([32]byte{2, 9})) {
			t.Fatal("admission does not follow the core")
		}
		ns, _ := cfg.Core.ListNodes(context.Background())
		if err := cfg.Core.DeleteNode(context.Background(), ns[0].ID); err != nil {
			t.Fatal(err)
		}
		if len(r.evicted) != 1 || r.evicted[0] != nk {
			t.Fatalf("evicted %v", r.evicted)
		}
		if r.closes != 0 {
			t.Fatal("relay closed while serving")
		}
	}, "--state", dir, "--listen", "192.0.2.7:0")
	if r := h.relays[0]; r.closes == 0 {
		t.Fatal("relay not closed after Serve returned")
	}
}

// The advertised DERP address: the flags win, else the bound address.
// A --listen host that is a name advertises the address it bound.
func TestServeDERPAddress(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	cases := []struct {
		listen, bound string
		args          []string
		want          wire.DERPNode
	}{
		{"[2001:db8::5]:80", "[2001:db8::5]:80", nil, wire.DERPNode{Name: "900a", HostName: "2001:db8::5", IPv6: netip.MustParseAddr("2001:db8::5"), Port: 80}},
		{"0.0.0.0:8080", "0.0.0.0:8080", []string{"--derp-host", "relay.example", "--derp-port", "443", "--derp-region-id", "7", "--derp-region-code", "home"},
			wire.DERPNode{Name: "7a", HostName: "relay.example", Port: 443}},
		{"[::]:8080", "[::]:8080", []string{"--derp-host", "192.0.2.9"}, wire.DERPNode{Name: "900a", HostName: "192.0.2.9", IPv4: netip.MustParseAddr("192.0.2.9"), Port: 8080}},
		{":8080", "[::]:8080", []string{"--derp-host", "relay.example"}, wire.DERPNode{Name: "900a", HostName: "relay.example", Port: 8080}},
		{"[::ffff:192.0.2.3]:9", "[::ffff:192.0.2.3]:9", nil, wire.DERPNode{Name: "900a", HostName: "::ffff:192.0.2.3", IPv4: netip.MustParseAddr("192.0.2.3"), Port: 9}},
		{"127.0.0.1:8080", "127.0.0.1:8080", nil, wire.DERPNode{Name: "900a", HostName: "127.0.0.1", IPv4: netip.MustParseAddr("127.0.0.1"), Port: 8080}},
		{"localhost:0", "127.0.0.1:41000", nil, wire.DERPNode{Name: "900a", HostName: "127.0.0.1", IPv4: netip.MustParseAddr("127.0.0.1"), Port: 41000}},
	}
	for i, c := range cases {
		var got wire.DERPMap
		h.serveOnce(t, c.bound, func(cfg ServeConfig) { got = netmapDERP(t, cfg.Core, byte(10+i)) }, append([]string{"--state", dir, "--listen", c.listen}, c.args...)...)
		var n wire.DERPNode
		for _, r := range got.Regions {
			n = r.Nodes[0]
		}
		n.PublicKey, n.Scheme = keys.NodePublic{}, ""
		if len(got.Regions) != 1 || n != c.want {
			t.Errorf("case %d (--listen %s): DERP map %+v, want node %+v", i, c.listen, got, c.want)
		}
	}
}

// T30: with no host nodes can dial for the relay (a --listen with no
// specific host and no --derp-host, or an unspecified --derp-host), serve
// is a usage error (exit 2) that names the flag and the value, before it
// opens the state or starts anything. serve never guesses a host.
func TestT30_ServeRefusesWildcardWithoutDERPHost(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	h.deps.Serve = func(context.Context, ServeConfig) error { t.Error("Serve called"); return nil }
	h.deps.ListenSTUN = func(netip.AddrPort, func(string, ...any)) (STUN, error) {
		t.Error("ListenSTUN called")
		return nil, errors.New("no")
	}
	wildcard := func(listen string) string {
		return "lochness-server: --listen " + listen + " has no specific host, so nodes cannot be told where the DERP relay is; pass --derp-host HOST\n"
	}
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"0.0.0.0":         {[]string{"--listen", "0.0.0.0:8080"}, wildcard("0.0.0.0:8080")},
		"::":              {[]string{"--listen", "[::]:8080"}, wildcard("[::]:8080")},
		"empty host":      {[]string{"--listen", ":9000"}, wildcard(":9000")},
		"default listen":  {nil, wildcard(DefaultListen)},
		"4in6 any":        {[]string{"--listen", "[::ffff:0.0.0.0]:80"}, wildcard("[::ffff:0.0.0.0]:80")},
		"empty derp-host": {[]string{"--listen", "0.0.0.0:80", "--derp-host", ""}, wildcard("0.0.0.0:80")},
		"any derp-host":   {[]string{"--listen", "127.0.0.1:80", "--derp-host", "0.0.0.0"}, "lochness-server: --derp-host 0.0.0.0 is not an address nodes can dial; pass a specific host name or IP\n"},
		"any6 derp-host":  {[]string{"--listen", "0.0.0.0:80", "--derp-host", "::"}, "--derp-host :: is not an address nodes can dial"},
		"zoned ::":        {[]string{"--listen", "[::%lo0]:80"}, wildcard("[::%lo0]:80")},
		"zoned derp-host": {[]string{"--listen", "127.0.0.1:80", "--derp-host", "::%lo0"}, "--derp-host ::%lo0 is not an address nodes can dial"},
	} {
		n := len(h.relays)
		// The state named does not exist (exit 1 if looked at): the
		// refusal comes before the state is opened.
		code, out, errOut := h.run(append([]string{"serve", "--state", filepath.Join(t.TempDir(), "none")}, c.args...)...)
		if code != 2 || out != "" || !strings.Contains(errOut, c.want) || len(h.relays) != n {
			t.Errorf("%s: exit %d, stdout %q, stderr %q, relays started %d", name, code, out, errOut, len(h.relays)-n)
		}
	}
	// A --listen name that binds a wildcard ("0:8080" resolves to 0.0.0.0)
	// passes the flag check; the bound address gives no relay, with a
	// warning naming --derp-host.
	h.deps.ListenSTUN = nil
	var got wire.DERPMap
	errOut := h.serveOnce(t, "0.0.0.0:8080", func(cfg ServeConfig) { got = netmapDERP(t, cfg.Core, 40) }, "--state", dir, "--listen", "zero.example:8080")
	if !got.IsZero() || !strings.Contains(errOut, "warning: no DERP relay is advertised: --listen zero.example:8080 bound 0.0.0.0:8080, which nodes cannot dial; pass --derp-host") {
		t.Errorf("wildcard bound by name: DERP map %+v, stderr %q", got, errOut)
	}
	// A --listen that does not split is left to the listener, as before.
	h.deps.Serve = func(context.Context, ServeConfig) error { return errors.New("missing port in address") }
	if code, _, errOut := h.run("serve", "--state", dir, "--listen", "nonsense"); code != 1 || !strings.Contains(errOut, "missing port") {
		t.Errorf("unsplittable --listen: exit %d, %q", code, errOut)
	}
}

func TestServeDERPRefusals(t *testing.T) {
	h := newHarness()
	h.deps.Serve = func(context.Context, ServeConfig) error { t.Error("Serve called"); return nil }
	dir := h.initState(t)
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"port too big":    {[]string{"--derp-port", "65536"}, "--derp-port must be at most 65535"},
		"region 0":        {[]string{"--derp-region-id", "0"}, "DERP flags"},
		"region negative": {[]string{"--derp-region-id", "-3"}, "DERP flags"},
		"bad code":        {[]string{"--derp-region-code", "a\nb"}, "DERP flags"},
		"long host":       {[]string{"--derp-host", strings.Repeat("h", 300)}, "DERP flags"},
	} {
		code, _, errOut := h.run(append([]string{"serve", "--state", dir, "--listen", "127.0.0.1:0"}, c.args...)...)
		if code != 2 || !strings.Contains(errOut, c.want) {
			t.Errorf("%s: exit %d, %q", name, code, errOut)
		}
	}
	// A relay that cannot start, and a DERP key that cannot be loaded.
	h.deps.NewRelay = func(key.NodePrivate, func(context.Context, keys.NodePublic) bool, int, func(string, ...any)) (Relay, error) {
		return nil, errors.New("key in use")
	}
	if code, _, errOut := h.run("serve", "--state", dir, "--listen", "127.0.0.1:0"); code != 1 || !strings.Contains(errOut, "key in use") {
		t.Errorf("NewRelay failure: exit %d, %q", code, errOut)
	}
	h.deps.NewRelay = h.newRelay
	os.WriteFile(filepath.Join(dir, DERPKeyFile), []byte("junk"), 0o600)
	if code, _, errOut := h.run("serve", "--state", dir, "--listen", "127.0.0.1:0"); code != 1 || errOut == "" {
		t.Errorf("bad DERP key: exit %d, %q", code, errOut)
	}
	// The store cannot be opened: the relay is still closed.
	os.Remove(filepath.Join(dir, DERPKeyFile))
	h.stores.fail = errors.New("disk gone")
	n := len(h.relays)
	if code, _, _ := h.run("serve", "--state", dir, "--listen", "127.0.0.1:0"); code != 1 || len(h.relays) != n+1 || h.relays[n].closes == 0 {
		t.Errorf("store failure: exit %d, relay closed %v", code, len(h.relays) > n && h.relays[n].closes > 0)
	}
}

// init creates the DERP key; serve creates it for a state directory made
// before the relay existed; init refuses a directory that has one.
func TestDERPKeyFile(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	path := filepath.Join(dir, DERPKeyFile)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("init made no DERP key: %v", err)
	}
	os.Remove(path)
	h.serveOnce(t, "127.0.0.1:1", func(ServeConfig) {}, "--state", dir, "--listen", "127.0.0.1:0")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("serve made no DERP key: %v", err)
	}
	dir2 := filepath.Join(t.TempDir(), "s")
	os.MkdirAll(dir2, 0o700)
	os.WriteFile(filepath.Join(dir2, DERPKeyFile), nil, 0o600)
	if code, _, errOut := h.run("init", "--state", dir2); code != 1 || !strings.Contains(errOut, "derp.key exists") {
		t.Fatalf("init over a DERP key: exit %d, %q", code, errOut)
	}
	// A DERP key that cannot be created fails init.
	h.deps.LoadDERPKey = func(string) (key.NodePrivate, error) { return key.NodePrivate{}, errors.New("read-only") }
	if code, _, errOut := h.run("init", "--state", filepath.Join(t.TempDir(), "s3")); code != 1 || !strings.Contains(errOut, "read-only") {
		t.Fatalf("init with a failing DERP key: exit %d, %q", code, errOut)
	}
}

// fakeSTUN is a STUN responder bound to a fixed address.
type fakeSTUN struct {
	addr     netip.AddrPort
	closes   int
	counters map[string]uint64 // set and read on the test's goroutine
}

func (f *fakeSTUN) LocalAddr() netip.AddrPort   { return f.addr }
func (f *fakeSTUN) Counters() map[string]uint64 { return maps.Clone(f.counters) }
func (f *fakeSTUN) Close() error                { f.closes++; return nil }

// serve starts the STUN responder on the --listen host (every address
// when that is not an IP) and --stun-port, advertises its bound port with
// the relay, and closes it after Serve returns; a responder that cannot
// start fails serve; a port above 65535 is a usage error.
func TestServeSTUN(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	var asked []netip.AddrPort
	var started []*fakeSTUN
	h.deps.ListenSTUN = func(addr netip.AddrPort, _ func(string, ...any)) (STUN, error) {
		asked = append(asked, addr)
		f := &fakeSTUN{addr: netip.AddrPortFrom(netip.MustParseAddr("192.0.2.7"), cmp.Or(addr.Port(), 40000))}
		started = append(started, f)
		return f, nil
	}
	var got wire.DERPMap
	h.serveOnce(t, "192.0.2.7:8443", func(cfg ServeConfig) { got = netmapDERP(t, cfg.Core, 1) }, "--state", dir, "--listen", "192.0.2.7:0")
	if asked[0] != netip.MustParseAddrPort("192.0.2.7:3478") || got.Regions[900].Nodes[0].STUNPort != DefaultSTUNPort || started[0].closes != 1 {
		t.Fatalf("asked %v, DERP map %+v, closes %d", asked, got, started[0].closes)
	}
	h.serveOnce(t, "192.0.2.7:8443", func(cfg ServeConfig) { got = netmapDERP(t, cfg.Core, 2) }, "--state", dir, "--listen", "localhost:0", "--derp-host", "192.0.2.7", "--stun-port", "0")
	if asked[1] != netip.AddrPortFrom(netip.Addr{}, 0) || got.Regions[900].Nodes[0].STUNPort != 40000 {
		t.Fatalf("asked %v, DERP map %+v", asked, got)
	}
	h.deps.ListenSTUN = func(netip.AddrPort, func(string, ...any)) (STUN, error) { return nil, errors.New("port taken") }
	h.deps.Serve = func(context.Context, ServeConfig) error { t.Error("Serve called"); return nil }
	if code, _, errOut := h.run("serve", "--state", dir, "--listen", "127.0.0.1:0"); code != 1 || !strings.Contains(errOut, "port taken") {
		t.Fatalf("ListenSTUN failure: exit %d, %q", code, errOut)
	}
	if code, _, errOut := h.run("serve", "--state", dir, "--listen", "127.0.0.1:0", "--stun-port", "65536"); code != 2 || !strings.Contains(errOut, "--stun-port must be at most 65535") {
		t.Fatalf("big port: exit %d, %q", code, errOut)
	}
}

// storedPool reads the IPv4 pool of the state's store.
func (h *harness) storedPool(t *testing.T, dir string) netip.Prefix {
	t.Helper()
	var p core.Pool
	err := h.stores.stores[filepath.Join(dir, DBFile)].View(t.Context(), func(tx core.Tx) (err error) {
		p, err = tx.Pool()
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return p.IPv4
}

// T24: init stores --ipv4-pool (default 100.64.0.0/10); serve, which is
// given no pool, allocates from the stored one; init on existing state is
// refused and leaves the pool alone.
func TestT24_InitIPv4Pool(t *testing.T) {
	h := newHarness()
	if dir := h.initState(t); h.storedPool(t, dir) != core.DefaultIPv4Pool {
		t.Fatalf("default init stored %v", h.storedPool(t, dir))
	}
	dir := filepath.Join(t.TempDir(), "state")
	h.mustRun(t, "init", "--state", dir, "--ipv4-pool", "10.77.0.0/24")
	pool := netip.MustParsePrefix("10.77.0.0/24")
	if got := h.storedPool(t, dir); got != pool {
		t.Fatalf("stored pool %v, want %v", got, pool)
	}
	if code, _, errOut := h.run("init", "--state", dir, "--ipv4-pool", "10.88.0.0/16"); code != 1 || !strings.Contains(errOut, "already initialized") {
		t.Fatalf("re-init: exit %d, %q", code, errOut)
	}
	if got := h.storedPool(t, dir); got != pool {
		t.Fatalf("re-init changed the pool to %v", got)
	}
	var addrs []netip.Prefix
	h.deps.Serve = func(ctx context.Context, cfg ServeConfig) error {
		k, _, err := cfg.Core.CreatePreAuthKey(ctx, core.PreAuthKeyOptions{Reusable: true, Expiry: time.Hour})
		for i := 1; i <= 2 && err == nil; i++ {
			var r wire.RegisterResponse
			r, err = cfg.Core.Register(ctx, storetest.MachineKey(i), wire.RegisterRequest{DiscoKey: testDisco, NodeKey: storetest.NodeKey(i), AuthKey: k})
			addrs = append(addrs, r.Addresses...)
		}
		return err
	}
	h.mustRun(t, "serve", "--state", dir, "--listen", "127.0.0.1:0")
	if len(addrs) != 4 || addrs[0] != netip.MustParsePrefix("10.77.0.1/32") || addrs[2] != netip.MustParsePrefix("10.77.0.2/32") {
		t.Fatalf("serve allocated %v, want 10.77.0.1 and 10.77.0.2", addrs)
	}
}

// T24: a pool init refuses is a usage error (exit 2) that names the
// problem and creates nothing, so a corrected init then succeeds.
func TestT24_InitRefusesBadPool(t *testing.T) {
	for name, c := range map[string]struct{ pool, want string }{
		"empty":      {"", "--ipv4-pool: IPv4 pool is empty"},
		"unparsable": {"junk", `invalid value "junk" for flag -ipv4-pool`},
		"no length":  {"10.0.0.0", `invalid value "10.0.0.0" for flag -ipv4-pool`},
		"IPv6":       {"fd00::/64", "--ipv4-pool: IPv4 pool fd00::/64 is not an IPv4 prefix"},
		"4in6":       {"::ffff:10.0.0.0/104", "is not an IPv4 prefix"},
		"not masked": {"100.64.1.0/10", "--ipv4-pool: IPv4 pool 100.64.1.0/10 is not a network address (did you mean 100.64.0.0/10?)"},
		"too large":  {"10.0.0.0/7", "--ipv4-pool: IPv4 pool 10.0.0.0/7 is too large: the widest allowed is /8"},
		"too small":  {"10.0.0.0/31", "--ipv4-pool: IPv4 pool 10.0.0.0/31 is too small: the narrowest allowed is /30"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness()
			dir := filepath.Join(t.TempDir(), "state")
			code, out, errOut := h.run("init", "--state", dir, "--ipv4-pool="+c.pool)
			if code != 2 || out != "" || !strings.HasPrefix(errOut, "lochness-server: ") || !strings.Contains(errOut, c.want) {
				t.Fatalf("exit %d, stdout %q, stderr %q; want %q", code, out, errOut, c.want)
			}
			if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a refused init left %s behind (%v)", dir, err)
			}
			h.mustRun(t, "init", "--state", dir, "--ipv4-pool", "10.0.0.0/8")
		})
	}
}

// T24: init --help documents the pool's bounds and default.
func TestT24_InitHelpShowsPoolBounds(t *testing.T) {
	code, out, errOut := newHarness().run("init", "--help")
	if code != 0 || errOut != "" || !strings.Contains(out, "-ipv4-pool CIDR") || !strings.Contains(out, "/8 to /30") ||
		!strings.Contains(out, "(default 100.64.0.0/10)") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}
