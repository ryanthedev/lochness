package storetest

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
)

// Run is the core.Store contract suite. newStore returns an empty store
// and arranges its Close (t.Cleanup).
func Run(t *testing.T, newStore func(t *testing.T) core.Store) {
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { c.run(t, newStore(t)) })
	}
}

var cases = []struct {
	name string
	run  func(t *testing.T, s core.Store)
}{
	{"Empty", testEmpty},
	{"Pool", testPool},
	{"NodeRoundTrip", testNodeRoundTrip},
	{"NodeIDs", testNodeIDs},
	{"NodeUniqueness", testNodeUniqueness},
	{"UpdateNode", testUpdateNode},
	{"DeleteNode", testDeleteNode},
	{"PreAuthKeys", testPreAuthKeys},
	{"APIKeys", testAPIKeys},
	{"Rollback", testRollback},
	{"CanceledContext", testCanceledContext},
	{"ConcurrentUpdates", testConcurrentUpdates},
	{"Generation", testGeneration},
	{"Policy", testPolicy},
	{"Telemetry", testTelemetry},
	{"Links", testLinks},
	{"LinkImports", testLinkImports},
	{"LinkInvites", testLinkInvites},
	{"LinkTombstones", testLinkTombstones},
}

// tb is the part of testing.TB the helpers use; a fake in this package's
// tests exercises their failure branches.
type tb interface {
	Helper()
	Fatalf(format string, args ...any)
}

func must(t tb, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func check(t tb, ok bool, format string, args ...any) {
	t.Helper()
	if !ok {
		t.Fatalf(format, args...)
	}
}

func notFound(t tb, err error, what string) {
	t.Helper()
	check(t, errors.Is(err, core.ErrNotFound), "%s: got %v, want core.ErrNotFound", what, err)
}

func update(t tb, s core.Store, fn func(core.Tx) error) {
	t.Helper()
	must(t, s.Update(context.Background(), fn))
}

// read runs fn in a View and returns its result.
func read[T any](t tb, s core.Store, fn func(core.Tx) (T, error)) (v T) {
	t.Helper()
	must(t, s.View(context.Background(), func(tx core.Tx) (err error) {
		v, err = fn(tx)
		return err
	}))
	return v
}

func nodes(t tb, s core.Store) []core.Node {
	t.Helper()
	return read(t, s, core.Tx.Nodes)
}

func insert(t tb, s core.Store, n core.Node) (id uint64) {
	t.Helper()
	update(t, s, func(tx core.Tx) (err error) {
		id, err = tx.InsertNode(n)
		return err
	})
	return id
}

// fails runs fn in an Update and requires it to fail.
func fails(t tb, s core.Store, what string, fn func(core.Tx) error) {
	t.Helper()
	check(t, s.Update(context.Background(), fn) != nil, "%s: Update succeeded, want an error", what)
}

var t0 = time.Date(2026, 11, 22, 10, 0, 0, 123456789, time.UTC)

// node returns a node with every field set, distinct per i.
func node(i byte) core.Node {
	return core.Node{
		Machine: MachineKey(int(i)), NodeKey: NodeKey(int(i)), DiscoKey: DiscoKey(int(i)), Name: fmt.Sprintf("node-%d", i),
		Addresses: []netip.Prefix{
			netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, 0, i}), 32),
			netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfd, 1, 15: i}), 128),
		},
		Endpoints: []netip.AddrPort{
			netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, i}), 41641),
			netip.MustParseAddrPort("[2001:db8::9]:7"),
			netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, i}), 1),
		},
		HomeDERP:  900 + int(i),
		Ephemeral: i%2 == 1, AuthKeyID: fmt.Sprintf("%016x", i),
		Created: t0, LastSeen: t0.Add(time.Duration(i) * time.Nanosecond), KeyExpiry: t0.Add(time.Hour),
		NoExpiry: i%2 == 0, Tags: []string{fmt.Sprintf("tag:a%d", i), "tag:b"},
		AdvertisedRoutes: []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{10, i, 0, 0}), 16), netip.MustParsePrefix("fd12::/64")},
		ApprovedRoutes:   []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{10, i, 0, 0}), 16)},
		SSHHostKeys:      []string{SSHHostKey(int(i)), SSHHostKey(int(i) + 256)},
	}
}

// sameNode compares every field; slices compare by content (nil equals
// empty) and times by instant.
func sameNode(a, b core.Node) bool {
	return a.ID == b.ID && a.Machine == b.Machine && a.NodeKey == b.NodeKey && a.DiscoKey == b.DiscoKey &&
		a.Name == b.Name && slices.Equal(a.Addresses, b.Addresses) && slices.Equal(a.Endpoints, b.Endpoints) &&
		a.HomeDERP == b.HomeDERP && a.Ephemeral == b.Ephemeral && a.AuthKeyID == b.AuthKeyID && a.Created.Equal(b.Created) &&
		a.LastSeen.Equal(b.LastSeen) && a.KeyExpiry.Equal(b.KeyExpiry) && a.NoExpiry == b.NoExpiry && slices.Equal(a.Tags, b.Tags) &&
		slices.Equal(a.AdvertisedRoutes, b.AdvertisedRoutes) && slices.Equal(a.ApprovedRoutes, b.ApprovedRoutes) &&
		slices.Equal(a.SSHHostKeys, b.SSHHostKeys)
}

func sameAPIKey(a, b core.APIKey) bool {
	return a.ID == b.ID && a.Hash == b.Hash && a.Created.Equal(b.Created) && a.Revoked == b.Revoked
}

func sameKey(a, b core.PreAuthKey) bool {
	return a.ID == b.ID && a.Hash == b.Hash && a.Reusable == b.Reusable && a.Ephemeral == b.Ephemeral &&
		a.Used == b.Used && a.Created.Equal(b.Created) && a.Expires.Equal(b.Expires) && slices.Equal(a.Tags, b.Tags)
}

func ids(ns []core.Node) []uint64 {
	out := make([]uint64, len(ns))
	for i, n := range ns {
		out[i] = n.ID
	}
	return out
}

func testEmpty(t *testing.T, s core.Store) {
	check(t, read(t, s, core.Tx.Pool) == core.Pool{}, "new store has a pool")
	check(t, len(nodes(t, s)) == 0, "new store has nodes")
	check(t, len(read(t, s, core.Tx.PreAuthKeys)) == 0, "new store has pre-auth keys")
	update(t, s, func(tx core.Tx) error {
		_, err := tx.NodeByID(1)
		notFound(t, err, "NodeByID")
		_, err = tx.NodeByMachine(MachineKey(1))
		notFound(t, err, "NodeByMachine")
		_, err = tx.NodeByNodeKey(NodeKey(1))
		notFound(t, err, "NodeByNodeKey")
		_, err = tx.PreAuthKey("0000000000000001")
		notFound(t, err, "PreAuthKey")
		n := node(1)
		n.ID = 7
		notFound(t, tx.UpdateNode(n), "UpdateNode")
		notFound(t, tx.DeleteNode(7), "DeleteNode")
		notFound(t, tx.MarkPreAuthKeyUsed("0000000000000001"), "MarkPreAuthKeyUsed")
		return nil
	})
}

var testPoolValue = core.Pool{IPv4: netip.MustParsePrefix("100.64.0.0/10"), IPv6: netip.MustParsePrefix("fd12:3456:789a::/48")}

func setTestPool(tx core.Tx) error { return tx.SetPool(testPoolValue) }

func testPool(t *testing.T, s core.Store) {
	update(t, s, setTestPool)
	check(t, read(t, s, core.Tx.Pool) == testPoolValue, "pool did not round-trip")
	p2 := core.Pool{IPv4: netip.MustParsePrefix("100.64.0.0/30"), IPv6: netip.MustParsePrefix("fd00:1::/48")}
	update(t, s, func(tx core.Tx) error { return tx.SetPool(p2) })
	check(t, read(t, s, core.Tx.Pool) == p2, "second SetPool did not replace the pool")
	// The MagicDNS settings (plan 3 phase 5) round-trip, and setting them
	// back to "none" leaves none.
	for _, p := range []core.Pool{
		{IPv4: p2.IPv4, IPv6: p2.IPv6, DNSAddr: netip.MustParseAddr("100.127.255.254"), DNSSuffix: "lochness.internal"},
		{IPv4: p2.IPv4, IPv6: p2.IPv6, DNSOff: true, DNSSuffix: "a.example"},
		{IPv4: p2.IPv4, IPv6: p2.IPv6, DNSAddr: netip.MustParseAddr("192.0.2.53")},
		p2,
	} {
		update(t, s, func(tx core.Tx) error { return tx.SetPool(p) })
		check(t, read(t, s, core.Tx.Pool) == p, "pool %+v did not round-trip: %+v", p, read(t, s, core.Tx.Pool))
	}
}

func testNodeRoundTrip(t *testing.T, s core.Store) {
	in := node(1)
	in.ID = 999 // ignored
	id := insert(t, s, in)
	check(t, id != 0 && id != 999, "InsertNode returned ID %d", id)
	in.ID = id
	byMachine := read(t, s, func(tx core.Tx) (core.Node, error) { return tx.NodeByMachine(in.Machine) })
	check(t, sameNode(byMachine, in), "NodeByMachine:\n got %+v\nwant %+v", byMachine, in)
	byKey := read(t, s, func(tx core.Tx) (core.Node, error) { return tx.NodeByNodeKey(in.NodeKey) })
	check(t, sameNode(byKey, in), "NodeByNodeKey:\n got %+v\nwant %+v", byKey, in)
	byID := read(t, s, func(tx core.Tx) (core.Node, error) { return tx.NodeByID(in.ID) })
	check(t, sameNode(byID, in), "NodeByID:\n got %+v\nwant %+v", byID, in)
	all := nodes(t, s)
	check(t, len(all) == 1 && sameNode(all[0], in), "Nodes = %+v", all)

	// Zero and empty values round-trip too.
	bare := core.Node{Machine: MachineKey(2), NodeKey: NodeKey(2), Created: t0}
	bare.ID = insert(t, s, bare)
	got := read(t, s, func(tx core.Tx) (core.Node, error) { return tx.NodeByMachine(bare.Machine) })
	check(t, sameNode(got, bare) && got.LastSeen.IsZero() && got.KeyExpiry.IsZero() && got.DiscoKey.IsZero(),
		"bare node:\n got %+v\nwant %+v", got, bare)
	// NodeByID picks the node with that ID among several.
	for _, want := range []core.Node{in, bare} {
		got := read(t, s, func(tx core.Tx) (core.Node, error) { return tx.NodeByID(want.ID) })
		check(t, sameNode(got, want), "NodeByID(%d) among two:\n got %+v\nwant %+v", want.ID, got, want)
	}

	// Reads are copies.
	got.Endpoints = append(got.Endpoints, netip.MustParseAddrPort("192.0.2.1:1"))
	byMachine.Endpoints[0] = netip.MustParseAddrPort("192.0.2.2:2")
	byMachine.Tags[0] = "tag:changed"
	byMachine.AdvertisedRoutes[0] = netip.MustParsePrefix("10.200.0.0/16")
	byMachine.ApprovedRoutes[0] = netip.MustParsePrefix("10.200.0.0/16")
	byMachine.SSHHostKeys[0] = SSHHostKey(999)
	again := read(t, s, func(tx core.Tx) (core.Node, error) { return tx.NodeByMachine(in.Machine) })
	check(t, sameNode(again, in), "changing a returned node changed the store")
}

func testNodeIDs(t *testing.T, s core.Store) {
	a, b, c := insert(t, s, node(1)), insert(t, s, node(2)), insert(t, s, node(3))
	check(t, a < b && b < c, "IDs %d, %d, %d do not increase", a, b, c)
	check(t, slices.Equal(ids(nodes(t, s)), []uint64{a, b, c}), "Nodes not in ID order: %v", ids(nodes(t, s)))
	update(t, s, func(tx core.Tx) error { return tx.DeleteNode(c) })
	d := insert(t, s, node(4))
	check(t, d > c, "ID %d reused after deleting %d", d, c)
}

func testNodeUniqueness(t *testing.T, s core.Store) {
	insert(t, s, node(1))
	dupMachine, dupKey, dupAddr := node(2), node(3), node(4)
	dupMachine.Machine = MachineKey(1)
	dupKey.NodeKey = NodeKey(1)
	dupAddr.Addresses = []netip.Prefix{node(1).Addresses[1]}
	for what, n := range map[string]core.Node{"machine key": dupMachine, "node key": dupKey, "address": dupAddr} {
		fails(t, s, "duplicate "+what, func(tx core.Tx) error {
			_, err := tx.InsertNode(node(5)) // succeeds, then rolled back
			must(t, err)
			_, err = tx.InsertNode(n)
			return err
		})
	}
	all := nodes(t, s)
	check(t, len(all) == 1 && all[0].Machine == MachineKey(1), "failed Updates left nodes behind: %+v", all)
}

func testUpdateNode(t *testing.T, s core.Store) {
	n := node(1)
	n.ID = insert(t, s, n)
	other := node(2)
	other.ID = insert(t, s, other)

	n.NodeKey, n.DiscoKey, n.Name = NodeKey(9), DiscoKey(9), "renamed"
	n.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.9:9")}
	n.LastSeen, n.Ephemeral, n.AuthKeyID = t0.Add(time.Minute), false, "00000000000000ff"
	update(t, s, func(tx core.Tx) error { return tx.UpdateNode(n) })
	got := read(t, s, func(tx core.Tx) (core.Node, error) { return tx.NodeByNodeKey(NodeKey(9)) })
	check(t, sameNode(got, n), "after UpdateNode:\n got %+v\nwant %+v", got, n)
	update(t, s, func(tx core.Tx) error {
		_, err := tx.NodeByNodeKey(NodeKey(1))
		notFound(t, err, "old node key after UpdateNode")
		return nil
	})

	n.Endpoints, n.SSHHostKeys = nil, nil
	update(t, s, func(tx core.Tx) error { return tx.UpdateNode(n) })
	got = read(t, s, func(tx core.Tx) (core.Node, error) { return tx.NodeByMachine(n.Machine) })
	check(t, len(got.Endpoints) == 0, "endpoints not cleared: %v", got.Endpoints)
	check(t, got.SSHHostKeys == nil, "SSH host keys not cleared: %v", got.SSHHostKeys)

	for what, mutate := range map[string]func(*core.Node){
		"node key": func(c *core.Node) { c.NodeKey = other.NodeKey },
		"address":  func(c *core.Node) { c.Addresses = other.Addresses },
		"machine":  func(c *core.Node) { c.Machine = other.Machine },
	} {
		c := cloneNode(n)
		mutate(&c)
		fails(t, s, "UpdateNode to another node's "+what, func(tx core.Tx) error { return tx.UpdateNode(c) })
	}
	got = read(t, s, func(tx core.Tx) (core.Node, error) { return tx.NodeByMachine(n.Machine) })
	check(t, sameNode(got, n), "failed UpdateNode changed the node: %+v", got)
}

func testDeleteNode(t *testing.T, s core.Store) {
	n := node(1)
	n.ID = insert(t, s, n)
	keep := insert(t, s, node(2))
	update(t, s, func(tx core.Tx) error { return tx.DeleteNode(n.ID) })
	update(t, s, func(tx core.Tx) error {
		_, err := tx.NodeByMachine(n.Machine)
		notFound(t, err, "NodeByMachine after delete")
		_, err = tx.NodeByNodeKey(n.NodeKey)
		notFound(t, err, "NodeByNodeKey after delete")
		_, err = tx.NodeByID(n.ID)
		notFound(t, err, "NodeByID after delete")
		notFound(t, tx.DeleteNode(n.ID), "second DeleteNode")
		return nil
	})
	check(t, slices.Equal(ids(nodes(t, s)), []uint64{keep}), "Nodes after delete: %v", ids(nodes(t, s)))
	// The machine key, node key and addresses are free again.
	again := insert(t, s, node(1))
	check(t, again > keep, "re-inserted node got ID %d", again)
}

func testPreAuthKeys(t *testing.T, s core.Store) {
	k1 := core.PreAuthKey{ID: "00000000000000b2", Hash: [32]byte{1, 2, 3}, Reusable: true, Ephemeral: true,
		Created: t0, Expires: t0.Add(time.Hour), Tags: []string{"tag:x", "tag:y"}}
	k2 := core.PreAuthKey{ID: "00000000000000a1", Hash: [32]byte{4}, Created: t0.Add(time.Second), Expires: t0.Add(2 * time.Hour)}
	k3 := core.PreAuthKey{ID: "00000000000000a0", Hash: [32]byte{5}, Created: t0, Expires: t0.Add(time.Hour)}
	for _, k := range []core.PreAuthKey{k2, k1, k3} {
		update(t, s, func(tx core.Tx) error { return tx.InsertPreAuthKey(k) })
	}
	got := read(t, s, func(tx core.Tx) (core.PreAuthKey, error) { return tx.PreAuthKey(k1.ID) })
	check(t, sameKey(got, k1), "PreAuthKey:\n got %+v\nwant %+v", got, k1)
	list := read(t, s, core.Tx.PreAuthKeys)
	check(t, len(list) == 3 && sameKey(list[0], k3) && sameKey(list[1], k1) && sameKey(list[2], k2),
		"PreAuthKeys not in creation order (ties by ID): %+v", list)

	fails(t, s, "duplicate pre-auth key ID", func(tx core.Tx) error { return tx.InsertPreAuthKey(k1) })
	update(t, s, func(tx core.Tx) error { return tx.MarkPreAuthKeyUsed(k2.ID) })
	got = read(t, s, func(tx core.Tx) (core.PreAuthKey, error) { return tx.PreAuthKey(k2.ID) })
	k2.Used = true
	check(t, sameKey(got, k2), "after MarkPreAuthKeyUsed: %+v", got)
	// Reads are copies.
	got = read(t, s, func(tx core.Tx) (core.PreAuthKey, error) { return tx.PreAuthKey(k1.ID) })
	got.Tags[0] = "tag:changed"
	list[1].Tags[0] = "tag:changed"
	got = read(t, s, func(tx core.Tx) (core.PreAuthKey, error) { return tx.PreAuthKey(k1.ID) })
	check(t, sameKey(got, k1), "changing a returned key changed the store: %+v", got)
}

// testPolicy: none before the first SetPolicy (ErrNotFound); the document
// round-trips byte for byte (comments and layout kept), a second
// SetPolicy replaces it, and a rolled-back one leaves it.
func testPolicy(t *testing.T, s core.Store) {
	update(t, s, func(tx core.Tx) error {
		_, err := tx.Policy()
		notFound(t, err, "Policy")
		return nil
	})
	doc := []byte("{\n  \"rules\": [{\"src\": [\"*\"], \"dst\": [\"*\"], \"comment\": \"caf\u00e9 \\u00e9\"}]\n}\n")
	update(t, s, func(tx core.Tx) error { return tx.SetPolicy(doc) })
	got := read(t, s, core.Tx.Policy)
	check(t, string(got) == string(doc), "Policy = %q, want %q", got, doc)
	got[0] = 'x'
	check(t, string(read(t, s, core.Tx.Policy)) == string(doc), "changing a returned policy changed the store")
	update(t, s, func(tx core.Tx) error { return tx.SetPolicy([]byte(`{}`)) })
	check(t, string(read(t, s, core.Tx.Policy)) == `{}`, "second SetPolicy did not replace the policy")
	sentinel := errors.New("abort")
	err := s.Update(context.Background(), func(tx core.Tx) error {
		must(t, tx.SetPolicy([]byte(`{"rules": []}`)))
		return sentinel
	})
	check(t, errors.Is(err, sentinel), "Update returned %v", err)
	check(t, string(read(t, s, core.Tx.Policy)) == `{}`, "rolled-back SetPolicy persisted")
}

func testAPIKeys(t *testing.T, s core.Store) {
	k1 := core.APIKey{ID: "00000000000000b2", Hash: [32]byte{1, 2, 3}, Created: t0}
	k2 := core.APIKey{ID: "00000000000000a1", Hash: [32]byte{4}, Created: t0.Add(time.Second)}
	k3 := core.APIKey{ID: "00000000000000a0", Hash: [32]byte{5}, Created: t0, Revoked: true}
	for _, k := range []core.APIKey{k2, k1, k3} {
		update(t, s, func(tx core.Tx) error { return tx.InsertAPIKey(k) })
	}
	got := read(t, s, func(tx core.Tx) (core.APIKey, error) { return tx.APIKey(k1.ID) })
	check(t, sameAPIKey(got, k1), "APIKey:\n got %+v\nwant %+v", got, k1)
	list := read(t, s, core.Tx.APIKeys)
	check(t, len(list) == 3 && sameAPIKey(list[0], k3) && sameAPIKey(list[1], k1) && sameAPIKey(list[2], k2),
		"APIKeys not in creation order (ties by ID): %+v", list)
	notFound(t, s.View(context.Background(), func(tx core.Tx) error {
		_, err := tx.APIKey("ffffffffffffffff")
		return err
	}), "APIKey of an unknown ID")

	fails(t, s, "duplicate API key ID", func(tx core.Tx) error { return tx.InsertAPIKey(k1) })
	fails(t, s, "revoking an unknown API key", func(tx core.Tx) error { return tx.RevokeAPIKey("ffffffffffffffff") })
	update(t, s, func(tx core.Tx) error { return tx.RevokeAPIKey(k2.ID) })
	update(t, s, func(tx core.Tx) error { return tx.RevokeAPIKey(k2.ID) }) // again: still succeeds
	got = read(t, s, func(tx core.Tx) (core.APIKey, error) { return tx.APIKey(k2.ID) })
	k2.Revoked = true
	check(t, sameAPIKey(got, k2), "after RevokeAPIKey: %+v", got)
}

func testRollback(t *testing.T, s core.Store) {
	insert(t, s, node(1))
	update(t, s, func(tx core.Tx) error {
		return tx.InsertPreAuthKey(core.PreAuthKey{ID: "0000000000000001", Created: t0, Expires: t0})
	})
	before := nodes(t, s)
	sentinel := errors.New("abort")
	err := s.Update(context.Background(), func(tx core.Tx) error {
		must(t, tx.SetPool(core.Pool{IPv4: netip.MustParsePrefix("100.64.0.0/10")}))
		_, err := tx.InsertNode(node(2))
		must(t, err)
		n := before[0]
		n.Name = "changed"
		must(t, tx.UpdateNode(n))
		must(t, tx.MarkPreAuthKeyUsed("0000000000000001"))
		must(t, tx.InsertPreAuthKey(core.PreAuthKey{ID: "0000000000000002", Created: t0, Expires: t0}))
		return sentinel
	})
	check(t, errors.Is(err, sentinel), "Update returned %v, want fn's error", err)
	check(t, read(t, s, core.Tx.Pool) == core.Pool{}, "rolled-back SetPool persisted")
	after := nodes(t, s)
	check(t, len(after) == 1 && sameNode(after[0], before[0]), "rolled-back node writes persisted: %+v", after)
	ks := read(t, s, core.Tx.PreAuthKeys)
	check(t, len(ks) == 1 && !ks[0].Used, "rolled-back key writes persisted: %+v", ks)
}

func testCanceledContext(t *testing.T, s core.Store) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := s.Update(ctx, setTestPool)
	check(t, errors.Is(err, context.Canceled), "Update with a canceled context: %v, want context.Canceled", err)
	err = s.View(ctx, setTestPool)
	check(t, errors.Is(err, context.Canceled), "View with a canceled context: %v, want context.Canceled", err)
	check(t, read(t, s, core.Tx.Pool) == core.Pool{}, "Update under a canceled context wrote")
}

// testConcurrentUpdates checks that Updates are serialisable: each one
// picks the next free address from what it reads, as the core's allocator
// does, and none may collide.
func testConcurrentUpdates(t *testing.T, s core.Store) {
	const n = 20
	errs := make(chan error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- s.Update(context.Background(), func(tx core.Tx) error {
				all, readErr := tx.Nodes()
				nd := node(byte(i + 1))
				nd.Addresses = []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, 1, byte(len(all) + 1)}), 32)}
				_, err := tx.InsertNode(nd)
				return errors.Join(readErr, err)
			})
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		must(t, err)
	}
	seen := map[netip.Prefix]bool{}
	for _, nd := range nodes(t, s) {
		seen[nd.Addresses[0]] = true
	}
	check(t, len(seen) == n, "%d distinct addresses after %d concurrent inserts", len(seen), n)
}

// testGeneration: the counter starts at 0, counts committed bumps (two in
// one transaction count twice), ignores rolled-back ones, and fails under
// a canceled context.
func testGeneration(t *testing.T, s core.Store) {
	gen := func() uint64 {
		t.Helper()
		g, err := s.Generation(context.Background())
		must(t, err)
		return g
	}
	check(t, gen() == 0, "new store: generation %d, want 0", gen())
	update(t, s, core.Tx.BumpGeneration)
	update(t, s, func(tx core.Tx) error { return errors.Join(tx.BumpGeneration(), tx.BumpGeneration()) })
	check(t, gen() == 3, "after three bumps: generation %d", gen())
	err := s.Update(context.Background(), func(tx core.Tx) error {
		must(t, tx.BumpGeneration())
		return errors.New("abort")
	})
	check(t, err != nil && gen() == 3, "rolled-back bump: err %v, generation %d", err, gen())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = s.Generation(ctx)
	check(t, errors.Is(err, context.Canceled), "Generation with a canceled context: %v", err)
}

func testTelemetry(t *testing.T, s core.Store) {
	list := func(f core.TelemetryFilter) []core.TelemetryEvent {
		t.Helper()
		return read(t, s, func(tx core.Tx) ([]core.TelemetryEvent, error) { return tx.ListTelemetry(f) })
	}
	check(t, len(list(core.TelemetryFilter{})) == 0, "new store has telemetry")

	n1 := insert(t, s, node(1))
	n2 := insert(t, s, node(2))

	// Empty insert is a no-op.
	update(t, s, func(tx core.Tx) error { return tx.InsertTelemetry(n1, nil, 5) })
	check(t, len(list(core.TelemetryFilter{})) == 0, "empty insert added rows")

	// Unknown node fails (FK constraint).
	fails(t, s, "insert telemetry for unknown node", func(tx core.Tx) error {
		return tx.InsertTelemetry(999999, []core.TelemetryEvent{{At: t0, ReceivedAt: t0, Kind: "wake"}}, 5)
	})

	// Round-trip, ordering (At DESC, ID DESC), metrics isolation, and filtering.
	t1 := t0.Add(time.Minute)
	t2 := t0.Add(2 * time.Minute)
	t3 := t0.Add(3 * time.Minute)
	update(t, s, func(tx core.Tx) error {
		return tx.InsertTelemetry(n1, []core.TelemetryEvent{
			{At: t1, ReceivedAt: t1.Add(time.Second), Kind: "tunnel_start", Interface: "en0", Detail: "up", Metrics: map[string]int64{"heap_bytes": 100}},
			{At: t2, ReceivedAt: t2.Add(time.Second), Kind: "health", Interface: "en0", Detail: "snap1", Metrics: map[string]int64{}},
			{At: t2, ReceivedAt: t2.Add(2 * time.Second), Kind: "health", Interface: "pdp_ip0", Detail: "snap2"},
		}, 10)
	})
	update(t, s, func(tx core.Tx) error {
		return tx.InsertTelemetry(n2, []core.TelemetryEvent{
			{At: t3, ReceivedAt: t3.Add(time.Second), Kind: "wake", Detail: "n2-wake", Metrics: map[string]int64{"wake_gap_ms": 5000}},
		}, 10)
	})

	all := list(core.TelemetryFilter{})
	check(t, len(all) == 4, "got %d events, want 4", len(all))
	check(t, all[0].NodeID == n2 && all[0].Kind == "wake" && maps.Equal(all[0].Metrics, map[string]int64{"wake_gap_ms": 5000}), "first event %+v", all[0])
	check(t, all[1].NodeID == n1 && all[1].Detail == "snap2" && all[1].Metrics == nil, "second event %+v", all[1])
	check(t, all[2].NodeID == n1 && all[2].Detail == "snap1" && all[2].Metrics == nil, "third event %+v", all[2])
	check(t, all[3].NodeID == n1 && all[3].Kind == "tunnel_start" && all[3].Interface == "en0" && all[3].Metrics["heap_bytes"] == 100, "fourth event %+v", all[3])
	check(t, all[1].ID > all[2].ID, "same-timestamp tie-break should be ID DESC: %d vs %d", all[1].ID, all[2].ID)

	// Mutating returned metrics must not mutate store state.
	all[0].Metrics["wake_gap_ms"] = -1
	check(t, list(core.TelemetryFilter{NodeID: n2})[0].Metrics["wake_gap_ms"] == 5000, "mutated returned metrics affected store")

	// Filter by NodeID, Kind, Since (inclusive), and Limit.
	byNode := list(core.TelemetryFilter{NodeID: n1})
	check(t, len(byNode) == 3, "byNode got %d, want 3", len(byNode))
	byKind := list(core.TelemetryFilter{Kind: "health"})
	check(t, len(byKind) == 2, "byKind got %d, want 2", len(byKind))
	bySince := list(core.TelemetryFilter{Since: t2})
	check(t, len(bySince) == 3, "bySince got %d, want 3", len(bySince))
	byLimit := list(core.TelemetryFilter{Limit: 2})
	check(t, len(byLimit) == 2 && byLimit[0].NodeID == n2 && byLimit[1].Detail == "snap2", "byLimit got %+v", byLimit)

	// Per-node ring-buffer pruning: keep newest 3 for n1, n2 untouched.
	update(t, s, func(tx core.Tx) error {
		return tx.InsertTelemetry(n1, []core.TelemetryEvent{
			{At: t3.Add(time.Minute), ReceivedAt: t3.Add(time.Minute), Kind: "link_change", Detail: "d4"},
			{At: t3.Add(2 * time.Minute), ReceivedAt: t3.Add(2 * time.Minute), Kind: "link_change", Detail: "d5"},
		}, 3)
	})
	n1Rows := list(core.TelemetryFilter{NodeID: n1})
	check(t, len(n1Rows) == 3, "pruned n1 rows = %d, want 3", len(n1Rows))
	check(t, n1Rows[0].Detail == "d5" && n1Rows[1].Detail == "d4" && n1Rows[2].Detail == "snap2", "pruned n1 kept %+v", n1Rows)
	n2Rows := list(core.TelemetryFilter{NodeID: n2})
	check(t, len(n2Rows) == 1 && n2Rows[0].Detail == "n2-wake", "pruning n1 affected n2: %+v", n2Rows)

	// DeleteNode cascades to telemetry_events.
	update(t, s, func(tx core.Tx) error { return tx.DeleteNode(n1) })
	check(t, len(list(core.TelemetryFilter{NodeID: n1})) == 0, "DeleteNode did not cascade telemetry")
	check(t, len(list(core.TelemetryFilter{NodeID: n2})) == 1, "DeleteNode n1 affected n2 telemetry")
}

func link(name string, i int) core.Link {
	return core.Link{Name: name, PeerKey: MachineKey(100 + i), URL: "https://" + name + ".example:8080",
		Prefix: netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfd, byte(i), 2, 3}), 48), Created: t0.Add(time.Duration(i) * time.Second)}
}

// sameLink compares every field (times by instant: the location is not
// kept).
func sameLink(a, b core.Link) bool {
	same := a.Created.Equal(b.Created)
	a.Created, b.Created = time.Time{}, time.Time{}
	return same && fmt.Sprintf("%#v", a) == fmt.Sprintf("%#v", b)
}

func testLinks(t *testing.T, s core.Store) {
	check(t, len(read(t, s, core.Tx.Links)) == 0, "a new store has links")
	bob := link("bob", 1)
	bob.Exports = []string{"tag:a", "tag:b"}
	bob.Rules = []core.LinkRule{
		{Src: []string{"link:bob"}, Dst: []string{"tag:web", "node:3"}, Ports: []string{"443", "8000-8099"}, Proto: []string{"tcp"}},
		{Src: []string{"*"}, Dst: []string{"link:bob"}},
	}
	alice := link("alice", 2)
	// An invite's link: pending, with an incarnation using all 64 bits.
	alice.Pending, alice.Incarnation = true, 1<<64-1
	alice.LANEndpoints = true // and not relay-only: each switch on its own
	update(t, s, func(tx core.Tx) error { return errors.Join(tx.InsertLink(bob), tx.InsertLink(alice)) })
	got := read(t, s, core.Tx.Links)
	check(t, len(got) == 2 && sameLink(got[0], alice) && sameLink(got[1], bob), "Links = %+v, want alice then bob", got)
	got[1].Exports[0], got[1].Rules[0].Src[0] = "x", "x"
	check(t, sameLink(read(t, s, core.Tx.Links)[1], bob), "changing a returned link changed the store")

	for what, l := range map[string]core.Link{
		"name":     link("bob", 3),
		"peer key": func() core.Link { l := link("carol", 3); l.PeerKey = bob.PeerKey; return l }(),
		"prefix":   func() core.Link { l := link("carol", 3); l.Prefix = bob.Prefix; return l }(),
	} {
		fails(t, s, "InsertLink with a duplicate "+what, func(tx core.Tx) error { return tx.InsertLink(l) })
	}
	fails(t, s, "InsertLink with a repeated export tag", func(tx core.Tx) error {
		l := link("carol", 3)
		l.Exports = []string{"tag:a", "tag:a"}
		return tx.InsertLink(l)
	})
	fails(t, s, "UpdateLink with a repeated export tag", func(tx core.Tx) error {
		l := bob
		l.Exports = []string{"tag:a", "tag:a"}
		return tx.UpdateLink(l)
	})
	fails(t, s, "UpdateLink to alice's peer key", func(tx core.Tx) error {
		l := bob
		l.PeerKey = alice.PeerKey
		return tx.UpdateLink(l)
	})

	// Update replaces exports and rules; empty lists read back as none.
	bob2 := bob
	bob2.URL, bob2.Exports, bob2.Pending, bob2.Incarnation = "http://192.0.2.9:1", []string{}, true, 1<<63
	bob2.RelayOnly, bob2.LANEndpoints = true, true
	bob2.Rules = []core.LinkRule{{Src: []string{"tag:x"}, Dst: []string{"link:bob"}, Ports: []string{}, Proto: nil}}
	update(t, s, func(tx core.Tx) error { return tx.UpdateLink(bob2) })
	got = read(t, s, core.Tx.Links)
	want := bob2
	want.Exports, want.Rules = nil, []core.LinkRule{{Src: []string{"tag:x"}, Dst: []string{"link:bob"}}}
	check(t, sameLink(got[1], want), "after UpdateLink: %+v, want %+v", got[1], want)
	want.Rules = nil
	update(t, s, func(tx core.Tx) error { l := want; l.Rules = []core.LinkRule{}; return tx.UpdateLink(l) })
	check(t, sameLink(read(t, s, core.Tx.Links)[1], want), "rules not cleared")

	update(t, s, func(tx core.Tx) error {
		notFound(t, tx.UpdateLink(link("carol", 3)), "UpdateLink of a missing link")
		notFound(t, tx.DeleteLink("carol"), "DeleteLink of a missing link")
		return tx.DeleteLink("bob")
	})
	got = read(t, s, core.Tx.Links)
	check(t, len(got) == 1 && got[0].Name == "alice", "after DeleteLink: %+v", got)
	// The deleted link's name, key and prefix are free again.
	update(t, s, func(tx core.Tx) error { return tx.InsertLink(bob) })
	check(t, len(read(t, s, core.Tx.Links)) == 2, "re-inserting a deleted link failed")
}

func linkNode(i int, eps ...netip.AddrPort) wire.LinkNode {
	return wire.LinkNode{Name: fmt.Sprintf("n%d", i), NodeKey: NodeKey(200 + i), DiscoKey: DiscoKey(200 + i),
		Addr: netip.AddrFrom16([16]byte{0xfd, 1, 2, 3, 15: byte(i)}), Endpoints: eps, Online: i%2 == 0}
}

// testLinkImports: a new link has none; SetLinkImports replaces the nodes
// (in order) and the contact, SetLinkContact the contact alone; the
// imports go with their link; a missing link is ErrNotFound.
func testLinkImports(t *testing.T, s core.Store) {
	bob, alice := link("bob", 1), link("alice", 2)
	update(t, s, func(tx core.Tx) error { return errors.Join(tx.InsertLink(bob), tx.InsertLink(alice)) })
	imports := func(name string) core.LinkImports {
		return read(t, s, func(tx core.Tx) (core.LinkImports, error) { return tx.LinkImports(name) })
	}
	same := func(a, b core.LinkImports) bool {
		return a.Contact.Equal(b.Contact) && fmt.Sprintf("%#v", a.Nodes) == fmt.Sprintf("%#v", b.Nodes)
	}
	check(t, same(imports("bob"), core.LinkImports{}), "a new link imports %+v", imports("bob"))
	im := core.LinkImports{Contact: t0.Add(time.Minute), Nodes: []wire.LinkNode{
		linkNode(2, netip.MustParseAddrPort("192.0.2.1:41641"), netip.MustParseAddrPort("[2001:db8::1]:1")), linkNode(1)}}
	update(t, s, func(tx core.Tx) error { return tx.SetLinkImports("bob", im) })
	got := imports("bob")
	check(t, same(got, im), "LinkImports:\n got %#v\nwant %#v", got, im)
	check(t, same(imports("alice"), core.LinkImports{}), "bob's imports went to alice")
	got.Nodes[0].Endpoints[0] = netip.AddrPort{}
	check(t, same(imports("bob"), im), "changing returned imports changed the store")

	at := t0.Add(time.Hour)
	update(t, s, func(tx core.Tx) error { return tx.SetLinkContact("bob", at) })
	im.Contact = at
	check(t, same(imports("bob"), im), "after SetLinkContact: %#v", imports("bob"))
	update(t, s, func(tx core.Tx) error {
		return tx.SetLinkImports("bob", core.LinkImports{Contact: at, Nodes: []wire.LinkNode{}})
	})
	check(t, same(imports("bob"), core.LinkImports{Contact: at}), "emptied imports read back as %#v", imports("bob"))

	update(t, s, func(tx core.Tx) error { return tx.SetLinkImports("bob", im) })
	update(t, s, func(tx core.Tx) error {
		_, err := tx.LinkImports("carol")
		notFound(t, err, "LinkImports of a missing link")
		notFound(t, tx.SetLinkImports("carol", im), "SetLinkImports of a missing link")
		notFound(t, tx.SetLinkContact("carol", at), "SetLinkContact of a missing link")
		return tx.DeleteLink("bob")
	})
	update(t, s, func(tx core.Tx) error { return tx.InsertLink(bob) })
	check(t, same(imports("bob"), core.LinkImports{}), "a re-inserted link kept the old one's imports: %#v", imports("bob"))
}

func sameInvite(a, b core.LinkInvite) bool {
	return a.Created.Equal(b.Created) && a.Expires.Equal(b.Expires) && a.ID == b.ID && a.Hash == b.Hash && a.Name == b.Name &&
		a.PeerKey == b.PeerKey && a.Used == b.Used
}

// testLinkInvites: invites round-trip, list in creation order (ties by
// ID), are marked used and deleted; IDs are unique.
func testLinkInvites(t *testing.T, s core.Store) {
	i1 := core.LinkInvite{ID: "ffffffffffffffff", Hash: [32]byte{1}, Name: "bob", PeerKey: MachineKey(7), Created: t0, Expires: t0.Add(time.Hour)}
	i2 := core.LinkInvite{ID: "00000000000000a1", Hash: [32]byte{2}, Name: "carol", Created: t0.Add(time.Second), Expires: t0.Add(24 * time.Hour)}
	i3 := core.LinkInvite{ID: "00000000000000a0", Hash: [32]byte{3}, Name: "dave", Created: t0, Expires: t0.Add(time.Minute)}
	check(t, len(read(t, s, core.Tx.LinkInvites)) == 0, "a new store has invites")
	for _, i := range []core.LinkInvite{i2, i1, i3} {
		update(t, s, func(tx core.Tx) error { return tx.InsertLinkInvite(i) })
	}
	got := read(t, s, func(tx core.Tx) (core.LinkInvite, error) { return tx.LinkInvite(i1.ID) })
	check(t, sameInvite(got, i1), "LinkInvite:\n got %+v\nwant %+v", got, i1)
	list := read(t, s, core.Tx.LinkInvites)
	check(t, len(list) == 3 && sameInvite(list[0], i3) && sameInvite(list[1], i1) && sameInvite(list[2], i2),
		"LinkInvites not in creation order (ties by ID): %+v", list)
	fails(t, s, "duplicate invite ID", func(tx core.Tx) error { return tx.InsertLinkInvite(i1) })

	update(t, s, func(tx core.Tx) error { return tx.MarkLinkInviteUsed(i2.ID) })
	i2.Used = true
	got = read(t, s, func(tx core.Tx) (core.LinkInvite, error) { return tx.LinkInvite(i2.ID) })
	check(t, sameInvite(got, i2), "after MarkLinkInviteUsed: %+v", got)
	update(t, s, func(tx core.Tx) error {
		_, err := tx.LinkInvite("0000000000000000")
		notFound(t, err, "LinkInvite of a missing invite")
		notFound(t, tx.MarkLinkInviteUsed("0000000000000000"), "MarkLinkInviteUsed of a missing invite")
		notFound(t, tx.DeleteLinkInvite("0000000000000000"), "DeleteLinkInvite of a missing invite")
		return tx.DeleteLinkInvite(i1.ID)
	})
	list = read(t, s, core.Tx.LinkInvites)
	check(t, len(list) == 2 && list[0].ID == i3.ID && list[1].ID == i2.ID, "after DeleteLinkInvite: %+v", list)
}

// testLinkTombstones: tombstones list in removal order (ties by
// incarnation, then peer key), use all 64 bits, outlive their link, are
// keyed by peer key and incarnation (0, a static link's, included), and
// an insert of a stored one replaces it rather than failing; the ones
// removed before a time can be deleted.
func testLinkTombstones(t *testing.T, s core.Store) {
	t1 := core.LinkTombstone{Incarnation: 1<<64 - 1, PeerKey: MachineKey(1), Name: "bob", Removed: t0.Add(time.Second)}
	t2 := core.LinkTombstone{Incarnation: 7, PeerKey: MachineKey(2), Name: "carol", Removed: t0}
	t3 := core.LinkTombstone{Incarnation: 5, PeerKey: MachineKey(1), Name: "bob", Removed: t0}
	t4 := core.LinkTombstone{Incarnation: 7, PeerKey: MachineKey(1), Name: "mallory", Removed: t0} // t2's incarnation, another peer
	t5 := core.LinkTombstone{PeerKey: MachineKey(3), Name: "static", Removed: t0.Add(2 * time.Second)}
	check(t, len(read(t, s, core.Tx.LinkTombstones)) == 0, "a new store has tombstones")
	bob := link("bob", 1)
	update(t, s, func(tx core.Tx) error {
		return errors.Join(tx.InsertLink(bob), tx.InsertLinkTombstone(t1), tx.InsertLinkTombstone(t2), tx.InsertLinkTombstone(t3),
			tx.InsertLinkTombstone(t4), tx.InsertLinkTombstone(t5), tx.DeleteLink("bob"))
	})
	list := read(t, s, core.Tx.LinkTombstones)
	same := func(a, b core.LinkTombstone) bool {
		return a.Removed.Equal(b.Removed) && a.Incarnation == b.Incarnation && a.PeerKey == b.PeerKey && a.Name == b.Name
	}
	// MachineKey(1) sorts before MachineKey(2) as text.
	check(t, len(list) == 5 && same(list[0], t3) && same(list[1], t4) && same(list[2], t2) && same(list[3], t1) && same(list[4], t5), "LinkTombstones: %+v", list)
	// A repeat replaces the name and the removal time.
	t2b := t2
	t2b.Name, t2b.Removed = "carol2", t0.Add(3*time.Second)
	update(t, s, func(tx core.Tx) error { return tx.InsertLinkTombstone(t2b) })
	list = read(t, s, core.Tx.LinkTombstones)
	check(t, len(list) == 5 && same(list[4], t2b), "after a repeated insert: %+v", list)
	update(t, s, func(tx core.Tx) error { return tx.DeleteLinkTombstones(t0.Add(2 * time.Second)) })
	list = read(t, s, core.Tx.LinkTombstones)
	check(t, len(list) == 2 && same(list[0], t5) && same(list[1], t2b), "after DeleteLinkTombstones: %+v", list)
}
