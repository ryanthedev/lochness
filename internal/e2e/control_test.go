package e2e

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/adapters/control"
	nodecore "github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/clock"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
	"github.com/ryanthedev/lochness/internal/server/adapters/httpapi"
	"github.com/ryanthedev/lochness/internal/server/adapters/sqlite"
	"github.com/ryanthedev/lochness/internal/server/core"
)

// testDisco is the disco key test requests carry: the server refuses a
// zero one.
var testDisco = keys.DiscoPublicFromRaw32([32]byte{0xd1})

// controlServer is httpapi with the Phase 4 core on a temp SQLite file,
// behind an httptest.Server whose handler can be swapped ("restart").
type controlServer struct {
	t       *testing.T
	url     string
	key     key.MachinePrivate
	core    *core.Service
	authKey string
	handler atomic.Pointer[http.Handler]
}

func startServer(t *testing.T, o httpapi.Options) *controlServer {
	t.Helper()
	cs := &controlServer{t: t}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { (*cs.handler.Load()).ServeHTTP(w, r) }))
	t.Cleanup(ts.Close)
	cs.url = ts.URL
	cs.start(o)
	return cs
}

// start (re)creates the store, server key, core and httpapi.
func (cs *controlServer) start(o httpapi.Options) {
	t := cs.t
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "lochness.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	cs.core = core.New(core.Deps{Store: st, Clock: clock.Real{}, Random: rand.Reader})
	if cs.authKey, _, err = cs.core.CreatePreAuthKey(context.Background(), core.PreAuthKeyOptions{Reusable: true, Expiry: time.Hour}); err != nil {
		t.Fatal(err)
	}
	cs.key = key.NewMachine()
	o.Core, o.Key, o.Logf = cs.core, cs.key, t.Logf
	h := httpapi.New(o).Handler()
	cs.handler.Store(&h)
}

// snapshot renders every node and pre-auth key.
func (cs *controlServer) snapshot() string {
	ns, err := cs.core.ListNodes(context.Background())
	if err != nil {
		cs.t.Fatal(err)
	}
	ks, err := cs.core.ListPreAuthKeys(context.Background())
	if err != nil {
		cs.t.Fatal(err)
	}
	return fmt.Sprintf("%+v\n%+v", ns, ks)
}

var nodeKey = keys.NodePublicFromRaw32([32]byte{2, 1})

// DW-6.1: the control adapter fetches the key, registers with a pre-auth
// key and gets a one-shot netmap from httpapi over the Noise channel; the
// core saw the client's machine key from the handshake.
func TestDW_6_1_RegisterAndMap(t *testing.T) {
	cs := startServer(t, httpapi.Options{})
	machine := key.NewMachine()
	conn := control.New(control.Options{Machine: machine, Logf: t.Logf})
	url, err := conn.CanonicalURL(cs.url + "/")
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := conn.FetchServerKey(context.Background(), url)
	if err != nil || serverKey != tskey.FromMachine(cs.key.Public()) {
		t.Fatalf("FetchServerKey: %v %v", serverKey, err)
	}
	cl := conn.Client(url, serverKey)
	reg, err := cl.Register(context.Background(), wire.RegisterRequest{DiscoKey: testDisco, NodeKey: nodeKey, AuthKey: cs.authKey, Hostname: "Node-A"})
	if err != nil || !reg.Authorized || reg.NodeID == 0 || len(reg.Addresses) != 2 {
		t.Fatalf("Register: %+v %v", reg, err)
	}
	var nm *wire.MapResponse
	err = cl.Map(context.Background(), wire.MapRequest{DiscoKey: testDisco, NodeKey: nodeKey}, func(m *wire.MapResponse) error { nm = m; return nil })
	if err != nil || nm.Self.ID != reg.NodeID || nm.Self.Name != "node-a" || len(nm.Peers) != 0 || len(nm.OverlayPrefixes) != 2 {
		t.Fatalf("Map: %+v %v", nm, err)
	}
	ns, err := cs.core.ListNodes(context.Background())
	if err != nil || len(ns) != 1 || ns[0].Machine != tskey.FromMachine(machine.Public()) {
		t.Fatalf("the core's node %+v (%v), want machine %s", ns, err, tskey.FromMachine(machine.Public()))
	}
}

// DW-6.2: a fresh machine key that never registered gets
// core.ErrNotAuthorized on route "map" over the real channel, and the
// server store is unchanged.
func TestDW_6_2_UnregisteredMap(t *testing.T) {
	cs := startServer(t, httpapi.Options{})
	a := control.New(control.Options{Machine: key.NewMachine()})
	pin := tskey.FromMachine(cs.key.Public())
	if _, err := a.Client(cs.url, pin).Register(context.Background(), wire.RegisterRequest{DiscoKey: testDisco, NodeKey: nodeKey, AuthKey: cs.authKey}); err != nil {
		t.Fatal(err)
	}
	before := cs.snapshot()
	fresh := control.New(control.Options{Machine: key.NewMachine()})
	called := false
	err := fresh.Client(cs.url, pin).Map(context.Background(), wire.MapRequest{DiscoKey: testDisco, NodeKey: nodeKey}, func(*wire.MapResponse) error { called = true; return nil })
	if !errors.Is(err, nodecore.ErrNotAuthorized) || called {
		t.Fatalf("got %v (onNetmap called: %v)", err, called)
	}
	if after := cs.snapshot(); after != before {
		t.Fatalf("store changed:\n%s\n%s", before, after)
	}
}

// DW-6.4: with PerIPRate set, the control adapter's second request gets
// 429 + Retry-After and succeeds once it has waited.
func TestDW_6_4_RateLimitedClientRetries(t *testing.T) {
	cs := startServer(t, httpapi.Options{PerIPRate: 1}) // burst 1
	conn := control.New(control.Options{Machine: key.NewMachine(), Logf: t.Logf})
	pin, err := conn.FetchServerKey(context.Background(), cs.url) // takes the token
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := conn.Client(cs.url, pin).Register(context.Background(), wire.RegisterRequest{DiscoKey: testDisco, NodeKey: nodeKey, AuthKey: cs.authKey}); err != nil {
		t.Fatal(err)
	}
	if waited := time.Since(start); waited < 500*time.Millisecond {
		t.Fatalf("registered after %v: no 429 wait", waited)
	}
}

// A server restarted with a new key between /key and /control: the
// handshake against the fetched key fails and /key now offers the new
// key, so the adapter reports a key change. A restart that keeps its key
// is invisible to the client.
func TestServerRestartBetweenKeyAndControl(t *testing.T) {
	cs := startServer(t, httpapi.Options{})
	conn := control.New(control.Options{Machine: key.NewMachine()})
	pin, err := conn.FetchServerKey(context.Background(), cs.url)
	if err != nil {
		t.Fatal(err)
	}
	cs.start(httpapi.Options{}) // new state, new key
	_, err = conn.Client(cs.url, pin).Register(context.Background(), wire.RegisterRequest{DiscoKey: testDisco, NodeKey: nodeKey, AuthKey: cs.authKey})
	var e nodecore.ServerKeyChangedError
	if !errors.As(err, &e) || e.Pinned != pin || e.Offered != tskey.FromMachine(cs.key.Public()) {
		t.Fatalf("got %v", err)
	}
}
