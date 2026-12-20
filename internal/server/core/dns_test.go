package core_test

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

func (e *env) pool(t *testing.T) core.Pool {
	t.Helper()
	var p core.Pool
	if err := e.store.Store.View(t.Context(), func(tx core.Tx) (err error) { p, err = tx.Pool(); return err }); err != nil {
		t.Fatal(err)
	}
	return p
}

// registerAs registers machine m (node key m) under hostname.
func (e *env) registerAs(t *testing.T, m int, hostname, key string) wire.RegisterResponse {
	t.Helper()
	r, err := e.svc.Register(t.Context(), storetest.MachineKey(m), wire.RegisterRequest{NodeKey: storetest.NodeKey(m),
		DiscoKey: storetest.DiscoKey(m), AuthKey: key, Hostname: hostname})
	if err != nil {
		t.Fatal(err)
	}
	mustAuthorized(t, r)
	return r
}

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

// DW-5.6: Init's DNS address is the pool's highest host address (none for
// a /30, which keeps its two node addresses), or the one given; the suffix
// defaults to lochness.internal.
func TestP3_DW_5_6_InitDNSAddress(t *testing.T) {
	for _, c := range []struct {
		pool, dns, suffix string
		want              core.Pool // IPv6 not compared
	}{
		{"", "", "", core.Pool{IPv4: core.DefaultIPv4Pool, DNSAddr: addr("100.127.255.254"), DNSSuffix: "lochness.internal"}},
		{"10.213.0.0/16", "", "", core.Pool{IPv4: netip.MustParsePrefix("10.213.0.0/16"), DNSAddr: addr("10.213.255.254"), DNSSuffix: "lochness.internal"}},
		{"10.0.0.0/29", "", "", core.Pool{IPv4: netip.MustParsePrefix("10.0.0.0/29"), DNSAddr: addr("10.0.0.6"), DNSSuffix: "lochness.internal"}},
		{"10.0.0.0/30", "", "", core.Pool{IPv4: netip.MustParsePrefix("10.0.0.0/30"), DNSOff: true, DNSSuffix: "lochness.internal"}},
		{"10.0.0.0/30", "10.0.0.2", "", core.Pool{IPv4: netip.MustParsePrefix("10.0.0.0/30"), DNSAddr: addr("10.0.0.2"), DNSSuffix: "lochness.internal"}},
		{"", "100.100.100.100", "corp.example", core.Pool{IPv4: core.DefaultIPv4Pool, DNSAddr: addr("100.100.100.100"), DNSSuffix: "corp.example"}},
		{"", "100.64.0.53", "", core.Pool{IPv4: core.DefaultIPv4Pool, DNSAddr: addr("100.64.0.53"), DNSSuffix: "lochness.internal"}},
	} {
		e := newEnvDeps(t, func(d *core.Deps) {
			if c.pool != "" {
				d.IPv4Pool = netip.MustParsePrefix(c.pool)
			}
			if c.dns != "" {
				d.DNSAddr = addr(c.dns)
			}
			d.DNSSuffix = c.suffix
		})
		got, err := e.svc.Init(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		got.IPv6 = netip.Prefix{}
		if got != c.want {
			t.Errorf("pool %q dns %q: Init = %+v, want %+v", c.pool, c.dns, got, c.want)
		}
		stored := e.pool(t)
		if stored.IPv6 = (netip.Prefix{}); stored != c.want {
			t.Errorf("pool %q dns %q: stored %+v", c.pool, c.dns, stored)
		}
		if want := core.DNSSummary(c.want); !e.logs.Has(want) {
			t.Errorf("pool %q: no %q line in %q", c.pool, want, e.logs.Lines())
		}
	}
}

// DW-5.6: a /30 with --dns-addr inside it reserves that host, so one node
// fits; one without keeps both hosts and serves netmaps without DNS.
func TestP3_DW_5_6_SlashThirty(t *testing.T) {
	e := newEnvDeps(t, func(d *core.Deps) { d.IPv4Pool, d.DNSAddr = netip.MustParsePrefix("10.0.0.0/30"), addr("10.0.0.1") })
	key := e.authKey(t, core.PreAuthKeyOptions{Reusable: true})
	if r := e.register(t, 1, 1, key); r.Addresses[0].Addr() != addr("10.0.0.2") {
		t.Fatalf("first node %v, want 10.0.0.2 (10.0.0.1 is the DNS address)", r.Addresses)
	}
	if _, err := e.svc.Register(t.Context(), storetest.MachineKey(2), wire.RegisterRequest{NodeKey: storetest.NodeKey(2),
		DiscoKey: storetest.DiscoKey(2), AuthKey: key}); !errors.Is(err, core.ErrPoolExhausted) {
		t.Fatalf("second node: %v, want ErrPoolExhausted", err)
	}
	if nm := e.mapOf(t, 1); nm.DNS == nil || nm.DNS.ServiceAddr != addr("10.0.0.1") {
		t.Fatalf("netmap DNS %+v", nm.DNS)
	}

	off := newEnv(t, "10.0.0.0/30")
	off.joinAll(t, 2)
	if nm := off.mapOf(t, 1); nm.DNS != nil {
		t.Fatalf("a /30 without a DNS address serves DNS %+v", nm.DNS)
	}
	if !off.logs.Has("MagicDNS off") {
		t.Fatalf("no MagicDNS-off line: %q", off.logs.Lines())
	}
	// EnsureDNS leaves a pool made off on purpose off.
	if p, err := off.svc.EnsureDNS(t.Context()); err != nil || p.DNSAddr.IsValid() || !p.DNSOff {
		t.Fatalf("EnsureDNS on a DNSOff pool: %+v, %v", p, err)
	}
}

// DW-5.6: allocate never hands out the DNS address: a /29 (DNS at .6)
// fills with .1 to .5 and is then exhausted.
func TestP3_DW_5_6_AllocateSkipsDNSAddr(t *testing.T) {
	e := newEnv(t, "100.100.100.96/29")
	key := e.authKey(t, core.PreAuthKeyOptions{Reusable: true})
	var got []string
	for i := byte(1); i <= 5; i++ {
		got = append(got, e.register(t, i, i, key).Addresses[0].Addr().String())
	}
	if want := []string{"100.100.100.97", "100.100.100.98", "100.100.100.99", "100.100.100.100", "100.100.100.101"}; !slices.Equal(got, want) {
		t.Fatalf("allocated %v, want %v", got, want)
	}
	if _, err := e.svc.Register(t.Context(), storetest.MachineKey(6), wire.RegisterRequest{NodeKey: storetest.NodeKey(6),
		DiscoKey: storetest.DiscoKey(6), AuthKey: key}); !errors.Is(err, core.ErrPoolExhausted) {
		t.Fatalf("sixth node: %v, want ErrPoolExhausted", err)
	}
	if p := e.pool(t); p.DNSAddr != addr("100.100.100.102") {
		t.Fatalf("DNS address %v", p.DNSAddr)
	}
}

// DW-5.6: refused DNS addresses and suffixes.
func TestP3_DW_5_6_ValidateDNSAddr(t *testing.T) {
	pool := netip.MustParsePrefix("10.0.0.0/24")
	for _, ok := range []string{"10.0.0.1", "10.0.0.254", "100.100.100.100", "192.0.2.53"} {
		if err := core.ValidateDNSAddr(addr(ok), pool); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for a, want := range map[string]string{
		"":                "DNS address is empty",
		"fd00::53":        "is not an IPv4 address",
		"::ffff:10.0.0.9": "is not an IPv4 address",
		"0.0.0.0":         "is unspecified",
		"10.0.0.0":        "is the network address of pool 10.0.0.0/24",
		"10.0.0.255":      "is the broadcast address of pool 10.0.0.0/24",
		"127.0.0.53":      "is in 127.0.0.0/8 (loopback)",
		"169.254.1.1":     "link-local",
		"224.0.0.251":     "multicast",
		"255.255.255.255": "reserved",
		"0.1.2.3":         "this network",
	} {
		var a4 netip.Addr
		if a != "" {
			a4 = addr(a)
		}
		if err := core.ValidateDNSAddr(a4, pool); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", a, err, want)
		}
	}
	// Review minor 8: an invalid or IPv6 pool is an error, not a panic.
	for _, p := range []netip.Prefix{{}, netip.MustParsePrefix("fd00::/64")} {
		if err := core.ValidateDNSAddr(addr("10.0.0.1"), p); err == nil || !strings.Contains(err.Error(), "is not an IPv4 prefix") {
			t.Errorf("pool %v: %v", p, err)
		}
	}
	if err := core.ValidateDNSSuffix("a.example"); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"", "Upper.example", "a/b", strings.Repeat("a.", 95) + "a"} {
		if err := core.ValidateDNSSuffix(bad); err == nil {
			t.Errorf("suffix %q accepted", bad)
		}
	}
	// A Service given a bad DNS address or suffix creates no pool.
	for _, mod := range []func(*core.Deps){
		func(d *core.Deps) { d.DNSAddr = addr("127.0.0.1") },
		func(d *core.Deps) { d.DNSSuffix = "Bad" },
	} {
		e := newEnvDeps(t, mod)
		before := e.snapshot(t)
		if _, err := e.svc.Init(t.Context()); err == nil {
			t.Fatal("Init with a bad DNS setting succeeded")
		}
		if e.snapshot(t) != before {
			t.Fatal("a refused Init changed the store")
		}
	}
}

// oldStore makes a store as a server from before MagicDNS left it: a pool
// with no DNS settings and nodes holding addrs.
func oldStore(t *testing.T, pool string, suffix string, held ...string) *env {
	t.Helper()
	e := newEnv(t, "")
	p := core.Pool{IPv4: netip.MustParsePrefix(pool), IPv6: netip.MustParsePrefix("fd00:1::/48"), DNSSuffix: suffix}
	err := e.store.Store.Update(t.Context(), func(tx core.Tx) error {
		if err := tx.SetPool(p); err != nil {
			return err
		}
		for i, a := range held {
			n := core.Node{Machine: storetest.MachineKey(i + 1), NodeKey: storetest.NodeKey(i + 1), DiscoKey: storetest.DiscoKey(i + 1),
				Name: "old", Addresses: []netip.Prefix{netip.PrefixFrom(addr(a), 32), netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfd, 0, 0, 1, 15: byte(i + 1)}), 128)}, Created: t0}
			if _, err := tx.InsertNode(n); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// DW-5.6: EnsureDNS (serve's migration) gives an old store the top free
// host address and the default suffix, once; a full pool leaves MagicDNS
// off with one warning; an empty store is left alone.
func TestP3_DW_5_6_EnsureDNSMigration(t *testing.T) {
	e := oldStore(t, "10.0.0.0/24", "", "10.0.0.254", "10.0.0.253", "10.0.0.1")
	p, err := e.svc.EnsureDNS(t.Context())
	if err != nil || p.DNSAddr != addr("10.0.0.252") || p.DNSSuffix != core.DefaultDNSSuffix || e.pool(t) != p {
		t.Fatalf("EnsureDNS = %+v, %v; stored %+v", p, err, e.pool(t))
	}
	if !e.logs.Has("MagicDNS: stored suffix lochness.internal and service address 10.0.0.252 for pool 10.0.0.0/24") {
		t.Fatalf("logs %q", e.logs.Lines())
	}
	n := len(e.logs.Lines())
	if p2, err := e.svc.EnsureDNS(t.Context()); err != nil || p2 != p || len(e.logs.Lines()) != n {
		t.Fatalf("second EnsureDNS: %+v, %v, logs %q", p2, err, e.logs.Lines())
	}
	if nm := e.mapOf(t, 1); nm.DNS == nil || nm.DNS.ServiceAddr != addr("10.0.0.252") {
		t.Fatalf("netmap DNS %+v", nm.DNS)
	}

	// Only the suffix is missing.
	s := newEnvDeps(t, func(*core.Deps) {})
	if err := s.store.Store.Update(t.Context(), func(tx core.Tx) error {
		return tx.SetPool(core.Pool{IPv4: netip.MustParsePrefix("10.0.0.0/24"), DNSAddr: addr("10.0.0.7")})
	}); err != nil {
		t.Fatal(err)
	}
	if p, err := s.svc.EnsureDNS(t.Context()); err != nil || p.DNSAddr != addr("10.0.0.7") || p.DNSSuffix != core.DefaultDNSSuffix {
		t.Fatalf("suffix-only migration: %+v, %v", p, err)
	}

	// An old /30 with both hosts held: MagicDNS off, warned, tried again.
	full := oldStore(t, "10.0.0.0/30", "", "10.0.0.1", "10.0.0.2")
	p, err = full.svc.EnsureDNS(t.Context())
	if err != nil || p.DNSAddr.IsValid() || p.DNSOff || p.DNSSuffix != core.DefaultDNSSuffix {
		t.Fatalf("full pool: %+v, %v", p, err)
	}
	if !full.logs.Has("warning: MagicDNS is off: every host address of pool 10.0.0.0/30 is held") {
		t.Fatalf("logs %q", full.logs.Lines())
	}
	if nm := full.mapOf(t, 1); nm.DNS != nil {
		t.Fatalf("full pool serves DNS %+v", nm.DNS)
	}
	// An old /30 with one host free gets it.
	if p, err := oldStore(t, "10.0.0.0/30", "x.example", "10.0.0.2").svc.EnsureDNS(t.Context()); err != nil ||
		p.DNSAddr != addr("10.0.0.1") || p.DNSSuffix != "x.example" {
		t.Fatalf("old /30: %+v, %v", p, err)
	}

	// An empty store stays empty, and its first registration gets both.
	empty := newEnv(t, "")
	before := empty.snapshot(t)
	if p, err := empty.svc.EnsureDNS(t.Context()); err != nil || p != (core.Pool{}) || empty.snapshot(t) != before {
		t.Fatalf("empty store: %+v, %v", p, err)
	}
	empty.joinAll(t, 1)
	if p := empty.pool(t); p.DNSAddr != addr("100.127.255.254") || p.DNSSuffix != core.DefaultDNSSuffix {
		t.Fatalf("first registration's pool %+v", p)
	}
}

func TestEnsureDNSStoreFailures(t *testing.T) {
	for _, op := range []string{"Pool", "Nodes", "SetPool"} {
		e := oldStore(t, "10.0.0.0/24", "")
		e.store.set(op)
		if _, err := e.svc.EnsureDNS(t.Context()); !errors.Is(err, errFault) || !strings.Contains(err.Error(), "core: MagicDNS settings") {
			t.Errorf("%s failing: %v", op, err)
		}
	}
}

// DW-5.6: the netmap's DNSConfig carries the stored address and suffix,
// records for the node and the peers it sees (a hidden peer has none),
// and search domains of the suffix.
func TestP3_DW_5_6_NetmapDNSConfig(t *testing.T) {
	e := newEnv(t, "")
	key := e.authKey(t, core.PreAuthKeyOptions{Reusable: true})
	a := e.registerAs(t, 1, "alpha", key)
	b := e.registerAs(t, 2, "beta.lan", key)
	e.registerAs(t, 3, "gamma", key)
	nm := e.mapOf(t, 1)
	want := &wire.DNSConfig{Suffix: "lochness.internal", ServiceAddr: addr("100.127.255.254"), SearchDomains: []string{"lochness.internal"},
		Records: map[string][]netip.Addr{
			"alpha.lochness.internal": {a.Addresses[0].Addr(), a.Addresses[1].Addr()},
			"beta.lochness.internal":  {b.Addresses[0].Addr(), b.Addresses[1].Addr()},
			"gamma.lochness.internal": nm.DNS.Records["gamma.lochness.internal"],
		}}
	if len(nm.DNS.Records) != 3 || !slices.Equal(nm.DNS.Records["alpha.lochness.internal"], want.Records["alpha.lochness.internal"]) ||
		!slices.Equal(nm.DNS.Records["beta.lochness.internal"], want.Records["beta.lochness.internal"]) ||
		nm.DNS.Suffix != want.Suffix || nm.DNS.ServiceAddr != want.ServiceAddr || !slices.Equal(nm.DNS.SearchDomains, want.SearchDomains) {
		t.Fatalf("DNS %+v\nwant %+v", nm.DNS, want)
	}
	// A policy that lets 1 see only 2: gamma's record is gone too.
	e.setPolicy(t, `{"rules":[{"src":["node:1"],"dst":["node:2"]}]}`)
	nm = e.mapOf(t, 1)
	if _, ok := nm.DNS.Records["gamma.lochness.internal"]; ok || len(nm.DNS.Records) != 2 {
		t.Fatalf("hidden peer in the records: %+v", nm.DNS.Records)
	}
	// An expired peer leaves the records.
	if err := e.svc.ExpireNode(t.Context(), b.NodeID); err != nil {
		t.Fatal(err)
	}
	if nm := e.mapOf(t, 1); len(nm.DNS.Records) != 1 {
		t.Fatalf("records with an expired peer: %+v", nm.DNS.Records)
	}
}

// Names a store from before unique names may repeat, or that are not
// valid labels, never break the netmap: the lowest ID keeps a repeated
// name and an invalid one has no record.
func TestDNSRecordsFromOldNames(t *testing.T) {
	e := newEnv(t, "")
	e.joinAll(t, 3)
	err := e.store.Store.Update(t.Context(), func(tx core.Tx) error {
		ns, err := tx.Nodes()
		if err != nil {
			return err
		}
		ns[0].Name, ns[1].Name, ns[2].Name = "dup", "dup", "bad_name"
		return errors.Join(tx.UpdateNode(ns[0]), tx.UpdateNode(ns[1]), tx.UpdateNode(ns[2]))
	})
	if err != nil {
		t.Fatal(err)
	}
	nm := e.mapOf(t, 2) // self is node 2, so its own "dup" wins over node 1
	if len(nm.DNS.Records) != 1 || !slices.Equal(nm.DNS.Records["dup.lochness.internal"], []netip.Addr{nm.Self.Addresses[0].Addr(), nm.Self.Addresses[1].Addr()}) {
		t.Fatalf("records %+v", nm.DNS.Records)
	}
}

// DW-5.2 (server half): names are unique: a collision gets -2, -3, ...;
// a re-registration keeps the node's name; a rename takes a free one; a
// long name is cut to fit its number in 63 bytes.
func TestP3_DW_5_2_CollisionNaming(t *testing.T) {
	e := newEnv(t, "")
	key := e.authKey(t, core.PreAuthKeyOptions{Reusable: true})
	name := func(m int) string {
		for _, n := range e.nodes(t) {
			if n.Machine == storetest.MachineKey(m) {
				return n.Name
			}
		}
		t.Fatalf("no machine %d", m)
		return ""
	}
	e.registerAs(t, 1, "web", key)
	e.registerAs(t, 2, "WEB.local", key)
	e.registerAs(t, 3, "web", key)
	e.registerAs(t, 4, "web-2", key) // its own base is taken by machine 2
	got := []string{name(1), name(2), name(3), name(4)}
	if want := []string{"web", "web-2", "web-3", "web-2-2"}; !slices.Equal(got, want) {
		t.Fatalf("names %v, want %v", got, want)
	}
	// Same key again (a restart): names kept, even though "web" ... is
	// still taken; the node table is not read for an unchanged base.
	e.store.set("Nodes")
	e.registerAs(t, 3, "web", key)
	e.store.set()
	if name(3) != "web-3" {
		t.Fatalf("re-registration renamed machine 3 to %s", name(3))
	}
	// Rename: machine 1 becomes "db"; "web" is then free for nobody until
	// someone asks for it again.
	e.registerAs(t, 1, "db", key)
	e.registerAs(t, 5, "web", key)
	if name(1) != "db" || name(5) != "web" {
		t.Fatalf("after rename: %s, %s", name(1), name(5))
	}
	// A read failure while a name has to be chosen fails the registration.
	e.store.set("Nodes")
	if _, err := e.svc.Register(t.Context(), storetest.MachineKey(1), wire.RegisterRequest{NodeKey: storetest.NodeKey(1),
		DiscoKey: storetest.DiscoKey(1), Hostname: "other"}); !errors.Is(err, errFault) {
		t.Fatalf("rename with Nodes failing: %v", err)
	}
	if _, err := e.svc.Register(t.Context(), storetest.MachineKey(9), wire.RegisterRequest{NodeKey: storetest.NodeKey(9),
		DiscoKey: storetest.DiscoKey(9), Hostname: "x", AuthKey: key}); !errors.Is(err, errFault) {
		t.Fatalf("new node with Nodes failing: %v", err)
	}
	e.store.set()

	long := strings.Repeat("a", 61) + "-b" // 63 bytes
	e.registerAs(t, 6, long, key)
	e.registerAs(t, 7, long, key)
	e.registerAs(t, 8, strings.Repeat("a", 62)+"x", key)
	if n6, n7 := name(6), name(7); n6 != long || n7 != strings.Repeat("a", 61)+"-2" {
		t.Fatalf("long names %q, %q", n6, n7)
	}
	// Re-registering 7 under the long name keeps its cut, numbered name.
	e.registerAs(t, 7, long, key)
	if n7 := name(7); n7 != strings.Repeat("a", 61)+"-2" || len(n7) > wire.MaxDNSLabelLen {
		t.Fatalf("machine 7 renamed to %q", n7)
	}
}

// numbered: only base-N with N >= 2 written plainly keeps a name.
func TestCollisionNameForms(t *testing.T) {
	e := newEnv(t, "")
	key := e.authKey(t, core.PreAuthKeyOptions{Reusable: true})
	for i, h := range []string{"web", "web", "web-02", "web-1", "web+2", "webx"} {
		e.registerAs(t, i+1, h, key)
	}
	var got []string
	for _, n := range e.nodes(t) {
		got = append(got, n.Name)
	}
	if want := []string{"web", "web-2", "web-02", "web-1", "web-2-2", "webx"}; !slices.Equal(got, want) {
		t.Fatalf("names %v, want %v", got, want)
	}
}

// DW-5.7: ValidateIPv4Pool refuses pools overlapping a special-purpose
// range; PoolWarning flags public unicast pools only.
func TestP3_DW_5_7_SpecialPools(t *testing.T) {
	for p, want := range map[string]string{
		"0.0.0.0/8":          "overlaps 0.0.0.0/8 (this network)",
		"127.0.0.0/16":       "overlaps 127.0.0.0/8 (loopback)",
		"169.254.0.0/16":     "overlaps 169.254.0.0/16 (link-local)",
		"224.0.0.0/8":        "overlaps 224.0.0.0/4 (multicast)",
		"240.0.0.0/8":        "overlaps 240.0.0.0/4 (reserved)",
		"255.255.255.252/30": "reserved",
	} {
		if err := core.ValidateIPv4Pool(netip.MustParsePrefix(p)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", p, err, want)
		}
	}
	for _, p := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "10.213.0.0/16", "198.18.0.0/15", "192.0.2.0/24"} {
		pp := netip.MustParsePrefix(p)
		if err := core.ValidateIPv4Pool(pp); err != nil || core.PoolWarning(pp) != "" {
			t.Errorf("%s: %v, warning %q", p, err, core.PoolWarning(pp))
		}
	}
	if w := core.PoolWarning(netip.MustParsePrefix("8.8.0.0/16")); !strings.Contains(w, "8.8.0.0/16 is public internet address space") {
		t.Errorf("public pool warning %q", w)
	}
}
