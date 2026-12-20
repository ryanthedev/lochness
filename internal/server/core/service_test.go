package core_test

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

var t0 = time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)

type failRand struct{}

func (failRand) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

// faultStore wraps a Store and fails the named operations ("Update",
// "View", or a Tx method name) with errFault.
type faultStore struct {
	core.Store
	mu   sync.Mutex
	fail map[string]bool
	hold func() // run once at the next Update's start (holdNext)
	// after fails from its (afterN+1)th call on (failAfter); calls
	// counts them.
	after         string
	afterN, calls int
	viewHook      func() // run at every View's start
	failErr       error  // what a failing operation returns (nil = errFault)
}

// holdNext runs f at the start of the next Update (a test blocks there).
func (f *faultStore) holdNext(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hold = fn
}

var errFault = errors.New("injected fault")

func (f *faultStore) failing(op string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail[op] {
		return cmp.Or(f.failErr, errFault)
	}
	if op == f.after {
		if f.calls++; f.calls > f.afterN {
			return errFault
		}
	}
	return nil
}

func (f *faultStore) set(ops ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail = map[string]bool{}
	for _, op := range ops {
		f.fail[op] = true
	}
}

func (f *faultStore) Update(ctx context.Context, fn func(core.Tx) error) error {
	f.mu.Lock()
	hold := f.hold
	f.hold = nil
	f.mu.Unlock()
	if hold != nil {
		hold()
	}
	if err := f.failing("Update"); err != nil {
		return err
	}
	return f.Store.Update(ctx, func(tx core.Tx) error { return fn(faultTx{tx, f}) })
}

func (f *faultStore) View(ctx context.Context, fn func(core.Tx) error) error {
	f.mu.Lock()
	hook := f.viewHook
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	if err := f.failing("View"); err != nil {
		return err
	}
	return f.Store.View(ctx, func(tx core.Tx) error { return fn(faultTx{tx, f}) })
}

func (f *faultStore) Generation(ctx context.Context) (uint64, error) {
	if err := f.failing("Generation"); err != nil {
		return 0, err
	}
	return f.Store.Generation(ctx)
}

type faultTx struct {
	core.Tx
	f *faultStore
}

func (t faultTx) BumpGeneration() error {
	if err := t.f.failing("BumpGeneration"); err != nil {
		return err
	}
	return t.Tx.BumpGeneration()
}

func (t faultTx) Pool() (core.Pool, error) {
	if err := t.f.failing("Pool"); err != nil {
		return core.Pool{}, err
	}
	return t.Tx.Pool()
}

func (t faultTx) Policy() ([]byte, error) {
	if err := t.f.failing("Policy"); err != nil {
		return nil, err
	}
	return t.Tx.Policy()
}

func (t faultTx) SetPolicy(doc []byte) error {
	if err := t.f.failing("SetPolicy"); err != nil {
		return err
	}
	return t.Tx.SetPolicy(doc)
}

func (t faultTx) InsertTelemetry(nodeID uint64, events []core.TelemetryEvent, maxPerNode int) error {
	if err := t.f.failing("InsertTelemetry"); err != nil {
		return err
	}
	return t.Tx.InsertTelemetry(nodeID, events, maxPerNode)
}

func (t faultTx) ListTelemetry(filter core.TelemetryFilter) ([]core.TelemetryEvent, error) {
	if err := t.f.failing("ListTelemetry"); err != nil {
		return nil, err
	}
	return t.Tx.ListTelemetry(filter)
}

func (t faultTx) SetPool(p core.Pool) error {
	if err := t.f.failing("SetPool"); err != nil {
		return err
	}
	return t.Tx.SetPool(p)
}

func (t faultTx) NodeByID(id uint64) (core.Node, error) {
	if err := t.f.failing("NodeByID"); err != nil {
		return core.Node{}, err
	}
	return t.Tx.NodeByID(id)
}

func (t faultTx) NodeByMachine(m keys.MachinePublic) (core.Node, error) {
	if err := t.f.failing("NodeByMachine"); err != nil {
		return core.Node{}, err
	}
	return t.Tx.NodeByMachine(m)
}

func (t faultTx) NodeByNodeKey(k keys.NodePublic) (core.Node, error) {
	if err := t.f.failing("NodeByNodeKey"); err != nil {
		return core.Node{}, err
	}
	return t.Tx.NodeByNodeKey(k)
}

func (t faultTx) Nodes() ([]core.Node, error) {
	if err := t.f.failing("Nodes"); err != nil {
		return nil, err
	}
	return t.Tx.Nodes()
}

func (t faultTx) InsertNode(n core.Node) (uint64, error) {
	if err := t.f.failing("InsertNode"); err != nil {
		return 0, err
	}
	return t.Tx.InsertNode(n)
}

func (t faultTx) UpdateNode(n core.Node) error {
	if err := t.f.failing("UpdateNode"); err != nil {
		return err
	}
	return t.Tx.UpdateNode(n)
}

func (t faultTx) PreAuthKey(id string) (core.PreAuthKey, error) {
	if err := t.f.failing("PreAuthKey"); err != nil {
		return core.PreAuthKey{}, err
	}
	return t.Tx.PreAuthKey(id)
}

func (t faultTx) InsertPreAuthKey(k core.PreAuthKey) error {
	if err := t.f.failing("InsertPreAuthKey"); err != nil {
		return err
	}
	return t.Tx.InsertPreAuthKey(k)
}

func (t faultTx) MarkPreAuthKeyUsed(id string) error {
	if err := t.f.failing("MarkPreAuthKeyUsed"); err != nil {
		return err
	}
	return t.Tx.MarkPreAuthKeyUsed(id)
}

type env struct {
	svc   *core.Service
	store *faultStore
	clock *clock.Fake
	logs  logtest.Recorder
}

func newEnv(t *testing.T, pool string) *env {
	t.Helper()
	return newEnvDeps(t, func(d *core.Deps) {
		if pool != "" {
			d.IPv4Pool = netip.MustParsePrefix(pool)
		}
	})
}

// newEnvDeps is newEnv with the Deps adjusted by mod (hub config,
// notifier, a wrapped store).
func newEnvDeps(t *testing.T, mod func(*core.Deps)) *env {
	t.Helper()
	e := &env{store: &faultStore{Store: storetest.NewMem()}, clock: clock.NewFake(t0)}
	d := core.Deps{Store: e.store, Clock: e.clock, Random: storetest.NewSeqRand(0), Logf: e.logs.Logf}
	mod(&d)
	e.svc = core.New(d)
	return e
}

func (e *env) authKey(t *testing.T, o core.PreAuthKeyOptions) string {
	t.Helper()
	if o.Expiry == 0 {
		o.Expiry = time.Hour
	}
	text, _, err := e.svc.CreatePreAuthKey(t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	return text
}

func (e *env) register(t *testing.T, m, n byte, authKey string) wire.RegisterResponse {
	t.Helper()
	resp, err := e.svc.Register(t.Context(), storetest.MachineKey(int(m)), wire.RegisterRequest{
		NodeKey: storetest.NodeKey(int(n)), DiscoKey: storetest.DiscoKey(int(n)), AuthKey: authKey, Hostname: fmt.Sprintf("Host-%d.local", m)})
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func mustAuthorized(t *testing.T, r wire.RegisterResponse) {
	t.Helper()
	if !r.Authorized || r.Error != "" || r.NodeID == 0 || len(r.Addresses) != 2 {
		t.Fatalf("registration refused or incomplete: %+v", r)
	}
}

func mustRefused(t *testing.T, r wire.RegisterResponse, why string) {
	t.Helper()
	if r.Authorized || r.Error != why || r.NodeID != 0 || r.Addresses != nil {
		t.Fatalf("got %+v, want a refusal %q", r, why)
	}
}

// snapshot renders the whole store, for before/after comparisons.
func (e *env) snapshot(t *testing.T) string {
	t.Helper()
	var s string
	err := e.store.Store.View(t.Context(), func(tx core.Tx) error {
		p, err1 := tx.Pool()
		ns, err2 := tx.Nodes()
		ks, err3 := tx.PreAuthKeys()
		s = fmt.Sprintf("%+v\n%+v\n%+v", p, ns, ks)
		return errors.Join(err1, err2, err3)
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (e *env) nodes(t *testing.T) []core.Node {
	t.Helper()
	ns, err := e.svc.ListNodes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return ns
}

func TestDW_4_1_RegisterSuccess(t *testing.T) {
	e := newEnv(t, "")
	r := e.register(t, 1, 1, e.authKey(t, core.PreAuthKeyOptions{}))
	mustAuthorized(t, r)
	if r.Addresses[0] != netip.MustParsePrefix("100.64.0.1/32") {
		t.Fatalf("first IPv4 = %v, want 100.64.0.1/32", r.Addresses[0])
	}
	v6 := r.Addresses[1]
	if v6.Bits() != 128 || v6.Addr().As16()[0] != 0xfd || !strings.HasSuffix(v6.Addr().String(), ":6440:1") {
		t.Fatalf("IPv6 = %v, want fdxx:...:6440:1/128 (ULA + IPv4)", v6)
	}
	ns := e.nodes(t)
	if len(ns) != 1 {
		t.Fatalf("nodes = %+v", ns)
	}
	n := ns[0]
	if n.ID != r.NodeID || n.Machine != storetest.MachineKey(1) || n.NodeKey != storetest.NodeKey(1) || n.DiscoKey != storetest.DiscoKey(1) ||
		n.Name != "host-1" || !n.Created.Equal(t0) || n.Ephemeral || n.AuthKeyID == "" || !n.KeyExpiry.IsZero() {
		t.Fatalf("stored node %+v", n)
	}
	// Second machine gets the next address, same ULA.
	r2 := e.register(t, 2, 2, e.authKey(t, core.PreAuthKeyOptions{Ephemeral: true}))
	mustAuthorized(t, r2)
	if r2.Addresses[0] != netip.MustParsePrefix("100.64.0.2/32") || !netip.PrefixFrom(v6.Addr(), 48).Masked().Contains(r2.Addresses[1].Addr()) {
		t.Fatalf("second node addresses %v", r2.Addresses)
	}
	if !e.nodes(t)[1].Ephemeral {
		t.Fatal("node registered with an ephemeral key is not ephemeral")
	}
}

func TestDW_4_1_BadAuthKeys(t *testing.T) {
	e := newEnv(t, "")
	single := e.authKey(t, core.PreAuthKeyOptions{})
	mustAuthorized(t, e.register(t, 1, 1, single))
	expiring := e.authKey(t, core.PreAuthKeyOptions{Expiry: time.Minute})
	reusableExpiring := e.authKey(t, core.PreAuthKeyOptions{Reusable: true, Expiry: time.Minute})
	e.clock.Advance(time.Minute) // expiry is exclusive: at Expires the key is expired
	valid := e.authKey(t, core.PreAuthKeyOptions{})
	id, secret, _ := strings.Cut(strings.TrimPrefix(valid, "lnauth-"), "-")

	cases := map[string]struct{ key, why string }{
		"missing":                {"", "an auth key is required"},
		"used single-use":        {single, "auth key has already been used"},
		"expired":                {expiring, "auth key has expired"},
		"expired reusable":       {reusableExpiring, "auth key has expired"},
		"garbage":                {"not-a-key", "invalid auth key"},
		"wrong prefix":           {"tskey-" + id + "-" + secret, "invalid auth key"},
		"short id":               {"lnauth-" + id[1:] + "-" + secret, "invalid auth key"},
		"short secret":           {"lnauth-" + id + "-" + secret[2:], "invalid auth key"},
		"non-hex secret":         {"lnauth-" + id + "-" + strings.Repeat("zz", 32), "invalid auth key"},
		"unknown id":             {"lnauth-ffffffffffffffff-" + secret, "invalid auth key"},
		"other key's secret":     {"lnauth-" + id + "-" + strings.Repeat("00", 32), "invalid auth key"},
		"uppercased secret char": {"lnauth-" + id + "-" + upperFirstLetter(t, secret), "invalid auth key"},
	}
	m := byte(10)
	for name, c := range cases {
		m++ // a machine of its own, so no case sees another's outcome
		t.Run(name, func(t *testing.T) {
			before := e.snapshot(t)
			mustRefused(t, e.register(t, m, m, c.key), c.why)
			if e.snapshot(t) != before {
				t.Fatal("refused registration changed the store")
			}
		})
	}
	// The valid key still works after all that.
	mustAuthorized(t, e.register(t, 9, 9, valid))
	if !e.logs.Has("refused") {
		t.Fatalf("refusals not logged: %q", e.logs.Lines())
	}
}

// upperFirstLetter uppercases the first hex letter of s.
func upperFirstLetter(t *testing.T, s string) string {
	t.Helper()
	i := strings.IndexAny(s, "abcdef")
	if i < 0 {
		t.Fatalf("secret %q has no hex letter", s)
	}
	return s[:i] + strings.ToUpper(s[i:i+1]) + s[i+1:]
}

func TestDW_4_2_OneCharDifferentKeyRejected(t *testing.T) {
	e := newEnv(t, "")
	key := e.authKey(t, core.PreAuthKeyOptions{Reusable: true})
	for i := len("lnauth-"); i < len(key); i++ {
		if key[i] == '-' {
			continue
		}
		b := []byte(key)
		b[i] = map[bool]byte{true: 'a', false: 'b'}[b[i] != 'a']
		if r := e.register(t, 1, 1, string(b)); r.Authorized {
			t.Fatalf("key differing at byte %d accepted", i)
		}
	}
	mustAuthorized(t, e.register(t, 1, 1, key))
}

func TestDW_4_1_IdempotentReregister(t *testing.T) {
	e := newEnv(t, "")
	key := e.authKey(t, core.PreAuthKeyOptions{}) // single-use
	first := e.register(t, 1, 1, key)
	mustAuthorized(t, first)
	// Same machine and node key again, still carrying the used key, a
	// wrong key, or none: same ID and addresses, no second node.
	for _, k := range []string{key, "", "garbage"} {
		again := e.register(t, 1, 1, k)
		if !again.Authorized || again.NodeID != first.NodeID || !slices.Equal(again.Addresses, first.Addresses) {
			t.Fatalf("re-register with %q = %+v, want %+v", k, again, first)
		}
	}
	// Hostname and disco key are refreshed.
	r, err := e.svc.Register(t.Context(), storetest.MachineKey(1), wire.RegisterRequest{NodeKey: storetest.NodeKey(1), DiscoKey: storetest.DiscoKey(7), Hostname: "renamed"})
	if err != nil || !r.Authorized {
		t.Fatal(r, err)
	}
	ns := e.nodes(t)
	if len(ns) != 1 || ns[0].DiscoKey != storetest.DiscoKey(7) || ns[0].Name != "renamed" {
		t.Fatalf("nodes after re-register: %+v", ns)
	}
}

func TestReregisterWithNewNodeKey(t *testing.T) {
	e := newEnv(t, "")
	first := e.register(t, 1, 1, e.authKey(t, core.PreAuthKeyOptions{}))
	before := e.snapshot(t)
	mustRefused(t, e.register(t, 1, 2, ""), "an auth key is required")
	if e.snapshot(t) != before {
		t.Fatal("refused key change changed the store")
	}
	r := e.register(t, 1, 2, e.authKey(t, core.PreAuthKeyOptions{Ephemeral: true}))
	if !r.Authorized || r.NodeID != first.NodeID || !slices.Equal(r.Addresses, first.Addresses) {
		t.Fatalf("new node key: %+v, want ID and addresses of %+v", r, first)
	}
	ns := e.nodes(t)
	if len(ns) != 1 || ns[0].NodeKey != storetest.NodeKey(2) || !ns[0].Ephemeral {
		t.Fatalf("nodes: %+v", ns)
	}
	// The old node key is free now.
	mustAuthorized(t, e.register(t, 2, 1, e.authKey(t, core.PreAuthKeyOptions{})))
}

func TestDW_4_1_NodeKeyOwnedByOtherMachine(t *testing.T) {
	e := newEnv(t, "")
	mustAuthorized(t, e.register(t, 1, 1, e.authKey(t, core.PreAuthKeyOptions{})))
	mustAuthorized(t, e.register(t, 2, 2, e.authKey(t, core.PreAuthKeyOptions{})))
	key := e.authKey(t, core.PreAuthKeyOptions{}) // single-use: must not be consumed
	before := e.snapshot(t)
	mustRefused(t, e.register(t, 3, 1, key), "node key is registered to another machine") // new machine
	mustRefused(t, e.register(t, 2, 1, key), "node key is registered to another machine") // known machine
	if e.snapshot(t) != before {
		t.Fatal("rejected registration changed the store")
	}
	mustAuthorized(t, e.register(t, 3, 3, key))
}

func TestDW_4_1_DeletedNodeNeedsAuthKey(t *testing.T) {
	e := newEnv(t, "")
	key := e.authKey(t, core.PreAuthKeyOptions{Reusable: true})
	r := e.register(t, 1, 1, key)
	if err := e.svc.DeleteNode(t.Context(), r.NodeID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteNode(t.Context(), r.NodeID); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("second delete = %v, want ErrNotFound", err)
	}
	if len(e.nodes(t)) != 0 {
		t.Fatal("deleted node still listed")
	}
	mustRefused(t, e.register(t, 1, 1, ""), "an auth key is required")
	again := e.register(t, 1, 1, key)
	mustAuthorized(t, again)
	if again.NodeID == r.NodeID {
		t.Fatal("re-registered machine reused the deleted node's ID")
	}
}

func TestDW_4_1_PoolExhaustion(t *testing.T) {
	e := newEnv(t, "100.64.0.0/30")               // two host addresses: .1 and .2
	key := e.authKey(t, core.PreAuthKeyOptions{}) // single-use: not consumed by the failure
	mustAuthorized(t, e.register(t, 1, 1, e.authKey(t, core.PreAuthKeyOptions{})))
	mustAuthorized(t, e.register(t, 2, 2, e.authKey(t, core.PreAuthKeyOptions{})))
	before := e.snapshot(t)
	_, err := e.svc.Register(t.Context(), storetest.MachineKey(3), wire.RegisterRequest{DiscoKey: storetest.DiscoKey(0), NodeKey: storetest.NodeKey(3), AuthKey: key})
	if !errors.Is(err, core.ErrPoolExhausted) || !strings.Contains(err.Error(), "(IPv4 pool 100.64.0.0/30)") {
		t.Fatalf("third registration = %v, want ErrPoolExhausted naming the pool", err)
	}
	if e.snapshot(t) != before {
		t.Fatal("failed registration changed the store")
	}
	// Deleting a node frees its address.
	if err := e.svc.DeleteNode(t.Context(), e.nodes(t)[0].ID); err != nil {
		t.Fatal(err)
	}
	r := e.register(t, 3, 3, key)
	mustAuthorized(t, r)
	if r.Addresses[0] != netip.MustParsePrefix("100.64.0.1/32") {
		t.Fatalf("freed address not reused: %v", r.Addresses)
	}
}

func TestPoolIsPersistedOnce(t *testing.T) {
	e := newEnv(t, "")
	if _, err := e.svc.Init(t.Context()); err != nil {
		t.Fatal(err)
	}
	first := e.snapshot(t)
	if _, err := e.svc.Init(t.Context()); err != nil {
		t.Fatal(err)
	}
	if e.snapshot(t) != first {
		t.Fatal("second Init changed the pool")
	}
	// A service configured with another pool keeps the stored one.
	other := core.New(core.Deps{Store: e.store, Clock: e.clock, Random: storetest.NewSeqRand(100),
		IPv4Pool: netip.MustParsePrefix("10.0.0.0/8")})
	key, _, err := other.CreatePreAuthKey(t.Context(), core.PreAuthKeyOptions{Expiry: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	r, err := other.Register(t.Context(), storetest.MachineKey(1), wire.RegisterRequest{DiscoKey: storetest.DiscoKey(0), NodeKey: storetest.NodeKey(1), AuthKey: key})
	if err != nil || r.Addresses[0] != netip.MustParsePrefix("100.64.0.1/32") {
		t.Fatalf("register on a store with a pool: %+v, %v", r, err)
	}
}

// T24: ValidateIPv4Pool accepts masked IPv4 prefixes from /8 to /30 and
// says why it refuses anything else.
func TestT24_ValidateIPv4Pool(t *testing.T) {
	for _, p := range []string{"10.0.0.0/8", "100.64.0.0/10", "10.77.0.0/24", "192.168.1.0/30", "100.100.100.100/30"} {
		if err := core.ValidateIPv4Pool(netip.MustParsePrefix(p)); err != nil {
			t.Errorf("%s refused: %v", p, err)
		}
	}
	cases := map[string]struct {
		pool netip.Prefix
		want string
	}{
		"zero":       {netip.Prefix{}, "IPv4 pool is empty"},
		"IPv6":       {netip.MustParsePrefix("fd00::/64"), "IPv4 pool fd00::/64 is not an IPv4 prefix"},
		"4in6":       {netip.MustParsePrefix("::ffff:10.0.0.0/104"), "IPv4 pool ::ffff:10.0.0.0/104 is not an IPv4 prefix"},
		"not masked": {netip.MustParsePrefix("100.64.1.0/10"), "IPv4 pool 100.64.1.0/10 is not a network address (did you mean 100.64.0.0/10?)"},
		"host bits":  {netip.MustParsePrefix("10.77.0.1/24"), "is not a network address (did you mean 10.77.0.0/24?)"},
		"/7":         {netip.MustParsePrefix("10.0.0.0/7"), "IPv4 pool 10.0.0.0/7 is too large: the widest allowed is /8"},
		"/0":         {netip.MustParsePrefix("0.0.0.0/0"), "is too large"},
		"/31":        {netip.MustParsePrefix("100.64.0.0/31"), "IPv4 pool 100.64.0.0/31 is too small: the narrowest allowed is /30 (two node addresses)"},
		"/32":        {netip.MustParsePrefix("100.64.0.1/32"), "is too small"},
		// Size is checked first: no hint names a refused pool.
		"/7 unmasked":  {netip.MustParsePrefix("10.0.0.1/7"), "IPv4 pool 10.0.0.1/7 is too large: the widest allowed is /8"},
		"/31 unmasked": {netip.MustParsePrefix("100.64.0.1/31"), "IPv4 pool 100.64.0.1/31 is too small: the narrowest allowed is /30"},
	}
	for name, c := range cases {
		if err := core.ValidateIPv4Pool(c.pool); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// A Service configured with an invalid pool cannot give a new store one:
// Init fails with the validator's reason and stores nothing.
func TestInvalidPool(t *testing.T) {
	for _, p := range []string{"fd00::/64", "100.64.0.0/31", "100.64.0.1/24", "10.0.0.0/7"} {
		e := newEnv(t, p)
		before := e.snapshot(t)
		if _, err := e.svc.Init(t.Context()); err == nil || !strings.Contains(err.Error(), "core: init: IPv4 pool "+p) {
			t.Errorf("pool %s: Init = %v", p, err)
		}
		if e.snapshot(t) != before {
			t.Errorf("pool %s: a refused Init changed the store", p)
		}
	}
}

// T24: a non-default pool is the only source of addresses: 10.77.0.0/24
// hands out 10.77.0.1, .2, ... and is what Init stored and the netmap
// advertises; its exhaustion error names it.
func TestT24_NonDefaultPoolAllocation(t *testing.T) {
	pool := netip.MustParsePrefix("10.77.0.0/24")
	e := newEnv(t, pool.String())
	if _, err := e.svc.Init(t.Context()); err != nil {
		t.Fatal(err)
	}
	for i := byte(1); i <= 5; i++ {
		r := e.register(t, i, i, e.authKey(t, core.PreAuthKeyOptions{}))
		mustAuthorized(t, r)
		if want := netip.AddrFrom4([4]byte{10, 77, 0, i}); r.Addresses[0] != netip.PrefixFrom(want, 32) {
			t.Fatalf("node %d got %v, want %v", i, r.Addresses, want)
		}
	}
	err := e.store.Store.View(t.Context(), func(tx core.Tx) error {
		p, err := tx.Pool()
		if err == nil && p.IPv4 != pool {
			err = fmt.Errorf("stored pool %v, want %v", p, pool)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := e.svc.Map(t.Context(), storetest.MachineKey(1), wire.MapRequest{NodeKey: storetest.NodeKey(1), DiscoKey: storetest.DiscoKey(1)})
	if err != nil || len(resp.OverlayPrefixes) != 2 || resp.OverlayPrefixes[0] != pool {
		t.Fatalf("map overlay prefixes %v (%v), want %v first", resp.OverlayPrefixes, err, pool)
	}

	small := newEnv(t, "10.77.0.0/30")
	mustAuthorized(t, small.register(t, 1, 1, small.authKey(t, core.PreAuthKeyOptions{})))
	mustAuthorized(t, small.register(t, 2, 2, small.authKey(t, core.PreAuthKeyOptions{})))
	_, err = small.svc.Register(t.Context(), storetest.MachineKey(3), wire.RegisterRequest{DiscoKey: storetest.DiscoKey(3), NodeKey: storetest.NodeKey(3), AuthKey: small.authKey(t, core.PreAuthKeyOptions{})})
	if want := "core: register: address pool exhausted (IPv4 pool 10.77.0.0/30)"; !errors.Is(err, core.ErrPoolExhausted) || err.Error() != want {
		t.Fatalf("exhausted: %v, want %s", err, want)
	}
	if !small.logs.Has("address pool 10.77.0.0/30 is exhausted") {
		t.Fatalf("lines %q do not name the pool", small.logs.Lines())
	}
}

// T24, changed by plan 3 phase 5: a /30 with no DNS address reserves
// nothing and keeps two node addresses.
func TestT24_SlashThirtyHasTwoNodeAddresses(t *testing.T) {
	e := newEnv(t, "100.100.100.100/30")
	var got []string
	for i := byte(1); i <= 2; i++ {
		r := e.register(t, i, i, e.authKey(t, core.PreAuthKeyOptions{}))
		mustAuthorized(t, r)
		got = append(got, r.Addresses[0].Addr().String())
	}
	if want := []string{"100.100.100.101", "100.100.100.102"}; !slices.Equal(got, want) {
		t.Fatalf("allocated %v, want %v", got, want)
	}
}

// T24 migration: a store with no pool (state from before the pool was
// stored at init) and a Service with no configured pool (serve) get
// 100.64.0.0/10, which is then stored.
func TestT24_StoreWithoutPoolGetsDefault(t *testing.T) {
	e := newEnv(t, "")
	r := e.register(t, 1, 1, e.authKey(t, core.PreAuthKeyOptions{}))
	mustAuthorized(t, r)
	if r.Addresses[0] != netip.MustParsePrefix("100.64.0.1/32") {
		t.Fatalf("got %v", r.Addresses)
	}
	err := e.store.Store.View(t.Context(), func(tx core.Tx) error {
		p, err := tx.Pool()
		if err == nil && p.IPv4 != core.DefaultIPv4Pool {
			err = fmt.Errorf("stored pool %v", p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestNodeNames(t *testing.T) {
	cases := map[string]string{
		"Ryans-MacBook-Pro.local":      "ryans-macbook-pro",
		"web_01":                       "web-01",
		"":                             "node",
		"---":                          "node",
		".hidden":                      "node",
		"héllo":                        "h--llo",
		strings.Repeat("a", 70):        strings.Repeat("a", 63),
		strings.Repeat("a", 62) + "-b": strings.Repeat("a", 62),
	}
	i := byte(0)
	for host, want := range cases {
		i++
		e := newEnv(t, "")
		_, err := e.svc.Register(t.Context(), storetest.MachineKey(int(i)), wire.RegisterRequest{DiscoKey: storetest.DiscoKey(0), NodeKey: storetest.NodeKey(int(i)), Hostname: host,
			AuthKey: e.authKey(t, core.PreAuthKeyOptions{})})
		if err != nil {
			t.Fatal(err)
		}
		if got := e.nodes(t)[0].Name; got != want {
			t.Errorf("hostname %q: name %q, want %q", host, got, want)
		}
	}
}

func TestRegisterInvalidRequests(t *testing.T) {
	e := newEnv(t, "")
	before := e.snapshot(t)
	for name, c := range map[string]struct {
		m   keys.MachinePublic
		req wire.RegisterRequest
	}{
		"zero machine key": {keys.MachinePublic{}, wire.RegisterRequest{DiscoKey: storetest.DiscoKey(0), NodeKey: storetest.NodeKey(1)}},
		"zero node key":    {storetest.MachineKey(1), wire.RegisterRequest{}},
		"long hostname":    {storetest.MachineKey(1), wire.RegisterRequest{DiscoKey: storetest.DiscoKey(0), NodeKey: storetest.NodeKey(1), Hostname: strings.Repeat("h", 300)}},
	} {
		if _, err := e.svc.Register(t.Context(), c.m, c.req); !errors.Is(err, core.ErrInvalidRequest) {
			t.Errorf("%s: err = %v, want ErrInvalidRequest", name, err)
		}
	}
	if e.snapshot(t) != before {
		t.Fatal("invalid requests changed the store")
	}
}

// Add-on (a), phase 6: register, map and a map stream without a disco key
// are refused with ErrNoDiscoKey (an ErrInvalidRequest) before anything
// is written, also for a node already registered.
func TestZeroDiscoKeyRefused(t *testing.T) {
	e := newEnv(t, "")
	threeNodes(t, e)
	key := e.authKey(t, core.PreAuthKeyOptions{Reusable: true})
	before := e.snapshot(t)
	_, err := e.svc.Register(t.Context(), storetest.MachineKey(9), wire.RegisterRequest{NodeKey: storetest.NodeKey(9), AuthKey: key})
	check := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, core.ErrNoDiscoKey) || !errors.Is(err, core.ErrInvalidRequest) || !strings.Contains(err.Error(), "zero disco key") {
			t.Errorf("%s: err = %v, want ErrNoDiscoKey", what, err)
		}
	}
	check("register", err)
	_, err = e.svc.Register(t.Context(), storetest.MachineKey(1), wire.RegisterRequest{NodeKey: storetest.NodeKey(1)})
	check("re-register", err)
	_, err = e.svc.Map(t.Context(), storetest.MachineKey(1), wire.MapRequest{NodeKey: storetest.NodeKey(1)})
	check("map", err)
	_, err = e.svc.OpenStream(t.Context(), storetest.MachineKey(1), wire.MapRequest{NodeKey: storetest.NodeKey(1), Stream: true}, newSink())
	check("stream", err)
	if e.snapshot(t) != before {
		t.Fatal("refused requests changed the store")
	}
}

// 50 concurrent registrations, half sharing one single-use key: every
// address is unique and the single-use key registers exactly one node.
func TestConcurrentRegistrations(t *testing.T) {
	e := newEnv(t, "")
	single := e.authKey(t, core.PreAuthKeyOptions{})
	reusable := e.authKey(t, core.PreAuthKeyOptions{Reusable: true})
	type result struct {
		r      wire.RegisterResponse
		err    error
		single bool
	}
	results := make(chan result, 50)
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			key := map[bool]string{true: single, false: reusable}[i%2 == 0]
			r, err := e.svc.Register(context.Background(), storetest.MachineKey(i+1), wire.RegisterRequest{DiscoKey: storetest.DiscoKey(0), NodeKey: storetest.NodeKey(i + 1), AuthKey: key})
			results <- result{r, err, i%2 == 0}
		}()
	}
	wg.Wait()
	close(results)
	singleWins, addrs := 0, map[netip.Prefix]bool{}
	for res := range results {
		if res.err != nil {
			t.Fatal(res.err)
		}
		if res.r.Authorized && res.single {
			singleWins++
		}
		for _, a := range res.r.Addresses {
			addrs[a] = true
		}
	}
	if singleWins != 1 || len(e.nodes(t)) != 26 || len(addrs) != 52 {
		t.Fatalf("single-use wins %d, nodes %d, distinct addresses %d; want 1, 26, 52", singleWins, len(e.nodes(t)), len(addrs))
	}
}

func TestCreateAndListPreAuthKeys(t *testing.T) {
	e := newEnv(t, "")
	text, k, err := e.svc.CreatePreAuthKey(t.Context(), core.PreAuthKeyOptions{Reusable: true, Ephemeral: true, Expiry: 2 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(text, "lnauth-"+k.ID+"-") || len(text) != len("lnauth-")+16+1+64 {
		t.Fatalf("key text %q for ID %s", text, k.ID)
	}
	if !k.Reusable || !k.Ephemeral || k.Used || !k.Created.Equal(t0) || !k.Expires.Equal(t0.Add(2*time.Hour)) {
		t.Fatalf("stored key %+v", k)
	}
	if strings.Contains(fmt.Sprintf("%x", k.Hash), text[len(text)-64:]) {
		t.Fatal("hash equals the secret")
	}
	e.clock.Advance(time.Second)
	_, k2, _ := e.svc.CreatePreAuthKey(t.Context(), core.PreAuthKeyOptions{Expiry: time.Hour})
	ks, err := e.svc.ListPreAuthKeys(t.Context())
	if err != nil || len(ks) != 2 || ks[0].ID != k.ID || ks[1].ID != k2.ID || k.ID == k2.ID {
		t.Fatalf("ListPreAuthKeys = %+v, %v", ks, err)
	}
	for _, d := range []time.Duration{0, -time.Second} {
		if _, _, err := e.svc.CreatePreAuthKey(t.Context(), core.PreAuthKeyOptions{Expiry: d}); !errors.Is(err, core.ErrInvalidRequest) {
			t.Errorf("expiry %v: err = %v", d, err)
		}
	}
}

func TestRandomFailures(t *testing.T) {
	s := storetest.NewMem()
	svc := core.New(core.Deps{Store: s, Clock: clock.NewFake(t0), Random: failRand{}})
	if _, _, err := svc.CreatePreAuthKey(t.Context(), core.PreAuthKeyOptions{Expiry: time.Hour}); err == nil {
		t.Fatal("CreatePreAuthKey with failing Random succeeded")
	}
	if _, err := svc.Init(t.Context()); err == nil || !strings.Contains(err.Error(), "ULA") {
		t.Fatalf("Init with failing Random = %v", err)
	}
}

// Every store failure surfaces as an error and leaves the store as it was.
func TestStoreFaults(t *testing.T) {
	type op struct {
		name string
		run  func(e *env, t *testing.T, key string) error
	}
	register := func(m, n byte) func(e *env, t *testing.T, key string) error {
		return func(e *env, t *testing.T, key string) error {
			_, err := e.svc.Register(t.Context(), storetest.MachineKey(int(m)), wire.RegisterRequest{DiscoKey: storetest.DiscoKey(0), NodeKey: storetest.NodeKey(int(n)), AuthKey: key})
			return err
		}
	}
	mapCall := func(e *env, t *testing.T, _ string) error {
		_, err := e.svc.Map(t.Context(), storetest.MachineKey(1), wire.MapRequest{DiscoKey: storetest.DiscoKey(0), NodeKey: storetest.NodeKey(1)})
		return err
	}
	ops := []op{
		{"register new", register(5, 5)},
		{"register same key", register(1, 1)},
		{"register new key", register(1, 6)},
		{"map", mapCall},
		{"init", func(e *env, t *testing.T, _ string) error { _, err := e.svc.Init(t.Context()); return err }},
		{"list nodes", func(e *env, t *testing.T, _ string) error { _, err := e.svc.ListNodes(t.Context()); return err }},
		{"delete node", func(e *env, t *testing.T, _ string) error { return e.svc.DeleteNode(t.Context(), 1) }},
		{"create key", func(e *env, t *testing.T, _ string) error {
			_, _, err := e.svc.CreatePreAuthKey(t.Context(), core.PreAuthKeyOptions{Expiry: time.Hour})
			return err
		}},
		{"list keys", func(e *env, t *testing.T, _ string) error { _, err := e.svc.ListPreAuthKeys(t.Context()); return err }},
	}
	faults := []string{"Update", "View", "Pool", "SetPool", "NodeByMachine", "NodeByNodeKey", "Nodes",
		"InsertNode", "UpdateNode", "PreAuthKey", "InsertPreAuthKey", "MarkPreAuthKeyUsed", "BumpGeneration"}
	hit := map[string]bool{}
	for _, o := range ops {
		for _, f := range faults {
			for _, fresh := range []bool{false, true} { // fresh: the store has no pool yet
				e := newEnv(t, "")
				key := e.authKey(t, core.PreAuthKeyOptions{})
				if !fresh {
					e.register(t, 1, 1, e.authKey(t, core.PreAuthKeyOptions{}))
				}
				before := e.snapshot(t)
				e.store.set(f)
				err := o.run(e, t, key)
				e.store.set()
				switch {
				case errors.Is(err, errFault):
					hit[f] = true
					if e.snapshot(t) != before {
						t.Errorf("%s with %s failing changed the store", o.name, f)
					}
				case err != nil && !errors.Is(err, core.ErrNotAuthorized) && !errors.Is(err, core.ErrNotFound):
					t.Errorf("%s with %s failing: %v does not wrap the fault", o.name, f, err)
				}
			}
		}
	}
	for _, f := range faults {
		if !hit[f] {
			t.Errorf("no operation failed when %s failed", f)
		}
	}
}
