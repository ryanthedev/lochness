package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/clock"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

// testDisco is the disco key test requests carry: the server refuses a
// zero one.
var testDisco = keys.DiscoPublicFromRaw32([32]byte{0xd1})

func openTemp(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "lochness.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// raw returns the store's *sql.DB for direct inspection.
func raw(s *Store) *sql.DB { return s.db.(sqlDB).db }

func TestDW_4_1_StoreContract(t *testing.T) {
	storetest.Run(t, func(t *testing.T) core.Store { return openTemp(t) })
}

func newService(s core.Store) *core.Service {
	return core.New(core.Deps{Store: s, Clock: clock.Real{}, Random: storetest.NewSeqRand(0)})
}

func authKey(t *testing.T, svc *core.Service, reusable bool) string {
	t.Helper()
	k, _, err := svc.CreatePreAuthKey(t.Context(), core.PreAuthKeyOptions{Reusable: reusable, Expiry: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// 50 concurrent registrations on one SQLite file, through two Store
// handles (as the CLI and the server would have): every node gets its own
// addresses; a single-use key shared by half of them registers exactly
// one.
func TestDW_4_1_ConcurrentRegistrations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lochness.db")
	var stores []*Store
	for range 2 {
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		stores = append(stores, s)
	}
	svcs := []*core.Service{newService(stores[0]),
		core.New(core.Deps{Store: stores[1], Clock: clock.Real{}, Random: storetest.NewSeqRand(128)})}
	reusable := authKey(t, svcs[0], true)
	single := authKey(t, svcs[1], false)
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
			useSingle := i%2 == 0
			key := reusable
			if useSingle {
				key = single
			}
			r, err := svcs[i%2].Register(context.Background(), storetest.MachineKey(i+1), wire.RegisterRequest{DiscoKey: testDisco, NodeKey: storetest.NodeKey(i + 1), AuthKey: key})
			results <- result{r, err, useSingle}
		}()
	}
	wg.Wait()
	close(results)
	singleWins := 0
	seen := map[string]bool{}
	for res := range results {
		if res.err != nil {
			t.Fatal(res.err)
		}
		if res.r.Authorized && res.single {
			singleWins++
		}
		for _, a := range res.r.Addresses {
			if seen[a.String()] {
				t.Fatalf("address %s handed out twice", a)
			}
			seen[a.String()] = true
		}
	}
	nodes, err := svcs[0].ListNodes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if singleWins != 1 || len(nodes) != 26 || len(seen) != 52 {
		t.Fatalf("single-use wins %d, nodes %d, addresses %d; want 1, 26, 52", singleWins, len(nodes), len(seen))
	}
}

func TestDW_4_2_NoPlaintextSecret(t *testing.T) {
	s := openTemp(t)
	svc := newService(s)
	text, k, err := svc.CreatePreAuthKey(t.Context(), core.PreAuthKeyOptions{Expiry: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	secretHex := text[strings.LastIndex(text, "-")+1:]
	secret, _ := hex.DecodeString(secretHex)
	r, err := raw(s).Query(`SELECT * FROM preauth_keys`)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	cols, _ := r.Columns()
	n := 0
	for r.Next() {
		n++
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := r.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		for i, v := range vals {
			var b []byte
			switch v := v.(type) {
			case string:
				b = []byte(v)
			case []byte:
				b = v
			}
			if strings.Contains(strings.ToLower(string(b)), secretHex) || len(b) > 0 && strings.Contains(string(b), string(secret)) {
				t.Fatalf("column %s holds the secret", cols[i])
			}
			if cols[i] == "id" && v != k.ID {
				t.Fatalf("id column = %v, want %s", v, k.ID)
			}
		}
	}
	if n != 1 {
		t.Fatalf("%d rows in preauth_keys, want 1", n)
	}
	// The stored hash still checks the real key.
	r2, err := svc.Register(t.Context(), storetest.MachineKey(1), wire.RegisterRequest{DiscoKey: testDisco, NodeKey: storetest.NodeKey(1), AuthKey: text})
	if err != nil || !r2.Authorized {
		t.Fatalf("register with the key: %+v, %v", r2, err)
	}
}

// dump renders every table of the database, row by row.
func dump(t *testing.T, s *Store) string {
	t.Helper()
	db := raw(s)
	tables, err := db.Query(`SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for tables.Next() {
		var n string
		tables.Scan(&n)
		names = append(names, n)
	}
	tables.Close()
	var b strings.Builder
	for _, name := range names {
		r, err := db.Query(`SELECT * FROM "` + name + `" ORDER BY rowid`)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := r.Columns()
		fmt.Fprintf(&b, "%s %v\n", name, cols)
		for r.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			r.Scan(ptrs...)
			fmt.Fprintf(&b, "  %q\n", fmt.Sprint(vals...))
		}
		r.Close()
	}
	return b.String()
}

// DW-4.3 on real SQLite: refused Map calls leave every table unchanged,
// down to last_seen and sqlite_sequence.
func TestDW_4_3_MapRefusalsLeaveDBUnchanged(t *testing.T) {
	s := openTemp(t)
	svc := newService(s)
	for i := 1; i <= 3; i++ {
		r, err := svc.Register(t.Context(), storetest.MachineKey(i), wire.RegisterRequest{DiscoKey: testDisco, NodeKey: storetest.NodeKey(i), AuthKey: authKey(t, svc, false)})
		if err != nil || !r.Authorized {
			t.Fatal(r, err)
		}
	}
	if r, err := svc.Register(t.Context(), storetest.MachineKey(4), wire.RegisterRequest{DiscoKey: testDisco, NodeKey: storetest.NodeKey(4), AuthKey: "lnauth-nope"}); err != nil || r.Authorized {
		t.Fatalf("bad key: %+v, %v", r, err)
	}
	r5, _ := svc.Register(t.Context(), storetest.MachineKey(5), wire.RegisterRequest{DiscoKey: testDisco, NodeKey: storetest.NodeKey(5), AuthKey: authKey(t, svc, false)})
	if err := svc.DeleteNode(t.Context(), r5.NodeID); err != nil {
		t.Fatal(err)
	}
	ok, err := svc.Map(t.Context(), storetest.MachineKey(1), wire.MapRequest{DiscoKey: testDisco, NodeKey: storetest.NodeKey(1)})
	if err != nil || len(ok.Peers) != 2 {
		t.Fatalf("authorized Map: %+v, %v", ok, err)
	}
	before := dump(t, s)
	for name, c := range map[string]struct {
		m keys.MachinePublic
		k keys.NodePublic
	}{
		"unknown":      {storetest.MachineKey(9), storetest.NodeKey(9)},
		"unauthorized": {storetest.MachineKey(4), storetest.NodeKey(4)},
		"deleted":      {storetest.MachineKey(5), storetest.NodeKey(5)},
		"B's node key": {storetest.MachineKey(1), storetest.NodeKey(2)},
		"nobody's key": {storetest.MachineKey(1), storetest.NodeKey(42)},
	} {
		_, err := svc.Map(t.Context(), c.m, wire.MapRequest{DiscoKey: testDisco, NodeKey: c.k, Endpoints: nil})
		if !errors.Is(err, core.ErrNotAuthorized) {
			t.Errorf("%s: %v, want ErrNotAuthorized", name, err)
		}
		_, err = svc.Map(t.Context(), c.m, wire.MapRequest{DiscoKey: testDisco, NodeKey: c.k,
			Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:1")}})
		if !errors.Is(err, core.ErrNotAuthorized) {
			t.Errorf("%s with endpoints: %v, want ErrNotAuthorized", name, err)
		}
		if after := dump(t, s); after != before {
			t.Fatalf("%s: database changed:\nbefore:\n%s\nafter:\n%s", name, before, after)
		}
	}
}

func TestFileMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("database mode %v, %v; want 0600", fi.Mode(), err)
	}
}

func TestOpenErrors(t *testing.T) {
	if _, err := Open(filepath.Join(t.TempDir(), "missing", "x.db")); err == nil {
		t.Fatal("Open in a missing directory succeeded")
	}
	// A file that is not a database.
	path := filepath.Join(t.TempDir(), "junk.db")
	if err := os.WriteFile(path, []byte(strings.Repeat("not a database ", 100)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "sqlite: migrate") {
		t.Fatalf("Open of a junk file = %v", err)
	}
}

func TestPathWithSpecialCharacters(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a dir?#%")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "lochness.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("database not at %s: %v", path, err)
	}
	if entries, _ := os.ReadDir(filepath.Dir(dir)); len(entries) != 1 {
		t.Fatalf("Open created files outside %s: %v", dir, entries)
	}
}

func TestRelativePath(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.Mkdir("state", 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := Open(filepath.Join("state", "lochness.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(t.Context(), setPool); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if fi, err := os.Stat(filepath.Join(dir, "state", "lochness.db")); err != nil || fi.Size() == 0 {
		t.Fatalf("database not at state/lochness.db: %v, %v", fi, err)
	}
}

func setPool(tx core.Tx) error {
	return tx.SetPool(core.Pool{IPv4: core.DefaultIPv4Pool, IPv6: netip.MustParsePrefix("fd00:1::/48")})
}

func TestMigrations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var v int
	raw(s).QueryRow(`PRAGMA user_version`).Scan(&v)
	if v != len(migrations) {
		t.Fatalf("user_version %d, want %d", v, len(migrations))
	}
	s.Close()

	// Reopening applies nothing again (the CREATE TABLEs would fail).
	s, err = Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	s.Close()

	// A new migration is applied once, on top of the existing schema.
	db, _ := sql.Open("sqlite", path)
	extra := append(append([]string(nil), migrations...), `CREATE TABLE extra (x INTEGER) STRICT`)
	s, err = open(t.Context(), sqlDB{db}, extra)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()

	// A database newer than the binary is refused.
	db, _ = sql.Open("sqlite", path)
	if _, err := open(t.Context(), sqlDB{db}, migrations); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("older binary on a newer schema: %v", err)
	}

	// A failing migration leaves the version where it was.
	path2 := filepath.Join(t.TempDir(), "m2.db")
	db, _ = sql.Open("sqlite", path2)
	if _, err := open(t.Context(), sqlDB{db}, []string{schemaV1, `NOT SQL`}); err == nil || !strings.Contains(err.Error(), "to version 2") {
		t.Fatalf("bad migration: %v", err)
	}
	db, _ = sql.Open("sqlite", path2)
	defer db.Close()
	var tables int
	db.QueryRow(`PRAGMA user_version`).Scan(&v)
	db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type = 'table'`).Scan(&tables)
	if v != 0 || tables != 0 {
		t.Fatalf("after a failed migration: version %d, %d tables; want 0, 0", v, tables)
	}
}

// Rows that do not decode surface as errors, never as zero values.
func TestCorruptRows(t *testing.T) {
	cases := map[string]struct {
		sql  string
		read func(core.Tx) error
	}{
		"node key": {`UPDATE nodes SET node_key = 'nodekey:zz'`, func(tx core.Tx) error { _, err := tx.Nodes(); return err }},
		"endpoints": {`UPDATE nodes SET endpoints = '["nope"]'`, func(tx core.Tx) error {
			_, err := tx.NodeByMachine(storetest.MachineKey(1))
			return err
		}},
		"last seen": {`UPDATE nodes SET last_seen = 'yesterday'`, func(tx core.Tx) error { _, err := tx.Nodes(); return err }},
		"address": {`UPDATE addresses SET addr = '100.64.0.300/32' WHERE pos = 0`, func(tx core.Tx) error {
			_, err := tx.Nodes()
			return err
		}},
		"address type": {`UPDATE addresses SET node_id = 'x'`, nil}, // STRICT refuses the write itself
		"pool": {`UPDATE settings SET value = 'not a prefix' WHERE name = 'ipv6_pool'`, func(tx core.Tx) error {
			_, err := tx.Pool()
			return err
		}},
		"hash": {`UPDATE preauth_keys SET hash = X'00'`, func(tx core.Tx) error { _, err := tx.PreAuthKeys(); return err }},
		"key time": {`UPDATE preauth_keys SET expires_at = 'soon'`, func(tx core.Tx) error {
			_, err := tx.PreAuthKey(firstKeyID)
			return err
		}},
		"key flag":     {`UPDATE preauth_keys SET used = 7`, func(tx core.Tx) error { _, err := tx.PreAuthKeys(); return err }},
		"API key hash": {`UPDATE api_keys SET hash = X'00'`, func(tx core.Tx) error { _, err := tx.APIKeys(); return err }},
		"API key time": {`UPDATE api_keys SET created_at = 'now'`, func(tx core.Tx) error { _, err := tx.APIKey(firstAPIKeyID); return err }},
		"API key flag": {`UPDATE api_keys SET revoked = 7`, func(tx core.Tx) error { _, err := tx.APIKeys(); return err }},
		"node tags":    {`UPDATE nodes SET tags = '{'`, func(tx core.Tx) error { _, err := tx.Nodes(); return err }},
		"key tags":     {`UPDATE preauth_keys SET tags = '7'`, func(tx core.Tx) error { _, err := tx.PreAuthKeys(); return err }},
		"policy type":  {`INSERT INTO policy (id, doc) VALUES (2, X'00')`, nil}, // the CHECK refuses a second row
		"link key":     {`UPDATE links SET peer_key = 'mkey:zz'`, linksRead},
		"link prefix":  {`UPDATE links SET prefix = 'fd44::/129'`, linksRead},
		"link time":    {`UPDATE links SET created_at = 'then'`, linksRead},
		"link export":  {`INSERT INTO link_exports (link, tag) VALUES ('nobody', 'tag:x')`, nil}, // the foreign key refuses it
		"rule list":    {`UPDATE link_rules SET ports = '{'`, linksRead},
		"rule link":    {`UPDATE link_rules SET pos = 'x'`, nil}, // STRICT refuses it
		"rule scan":    {`UPDATE link_rules SET src = 7`, linksRead},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			s := openTemp(t)
			svc := newService(s)
			firstKeyID = seed(t, svc)
			seedLink(t, svc)
			_, err := raw(s).Exec(c.sql)
			if c.read == nil {
				if err == nil {
					t.Fatal("STRICT table accepted a wrongly typed value")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := s.View(t.Context(), c.read); err == nil {
				t.Fatal("corrupt row read without error")
			}
		})
	}
}

var firstKeyID, firstAPIKeyID string

func linksRead(tx core.Tx) error { _, err := tx.Links(); return err }

// seed registers one node with a reusable key, maps it once (endpoints)
// and returns the key's ID.
func seed(t *testing.T, svc *core.Service) string {
	t.Helper()
	id := seedNoMap(t, svc)
	if _, err := svc.Map(t.Context(), storetest.MachineKey(1), wire.MapRequest{DiscoKey: testDisco, NodeKey: storetest.NodeKey(1), Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:41641")}}); err != nil {
		t.Fatal(err)
	}
	return id
}

// seedNoMap is seed without the map call, which reads every table (an
// older schema has not all of them).
func seedNoMap(t *testing.T, svc *core.Service) string {
	t.Helper()
	text, k, err := svc.CreatePreAuthKey(t.Context(), core.PreAuthKeyOptions{Reusable: true, Expiry: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	r, err := svc.Register(t.Context(), storetest.MachineKey(1), wire.RegisterRequest{DiscoKey: testDisco, NodeKey: storetest.NodeKey(1), AuthKey: text, Hostname: "seed"})
	if err != nil || !r.Authorized {
		t.Fatal(r, err)
	}
	_, ak, err := svc.CreateAPIKey(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	firstAPIKeyID = ak.ID
	return k.ID
}

// A plan 1 (schema v1) database with a node migrates to v2: the node keeps
// every field and gets HomeDERP 0, which can then be written.
func TestDW_3_4_MigrateV1WithRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v1.db")
	db, _ := sql.Open("sqlite", path)
	s, err := open(t.Context(), sqlDB{db}, migrations[:1])
	if err != nil {
		t.Fatal(err)
	}
	nk := keys.NodePublicFromRaw32([32]byte{2, 1})
	_, err = raw(s).Exec(`INSERT INTO nodes (machine_key, node_key, disco_key, name, endpoints, ephemeral, auth_key_id, created_at)
		VALUES (?, ?, ?, 'old', '["192.0.2.1:41641"]', 0, 'k', '2026-11-22T10:00:00.000000000Z')`,
		keys.MachinePublicFromRaw32([32]byte{1, 1}).String(), nk.String(), keys.DiscoPublic{}.String())
	if err != nil {
		t.Fatal(err)
	}
	s.Close()

	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var n core.Node
	err = s.Update(t.Context(), func(tx core.Tx) (err error) {
		if n, err = tx.NodeByNodeKey(nk); err != nil {
			return err
		}
		if n.HomeDERP != 0 || n.Name != "old" || len(n.Endpoints) != 1 {
			return fmt.Errorf("migrated node %+v", n)
		}
		n.HomeDERP = 900
		return tx.UpdateNode(n)
	})
	if err != nil {
		t.Fatal(err)
	}
	s.View(t.Context(), func(tx core.Tx) (err error) { n, err = tx.NodeByNodeKey(nk); return err })
	if n.HomeDERP != 900 {
		t.Fatalf("home DERP after update: %d", n.HomeDERP)
	}
}

// A plan 2 (schema v2) database migrates to v3: a node with no key
// expiry keeps none (it never expires) and gets NoExpiry false; API keys
// can be stored.
func TestP3_DW_1_11_MigrateV2KeepsNoExpiry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v2.db")
	db, _ := sql.Open("sqlite", path)
	s, err := open(t.Context(), sqlDB{db}, migrations[:2])
	if err != nil {
		t.Fatal(err)
	}
	nk := keys.NodePublicFromRaw32([32]byte{2, 1})
	_, err = raw(s).Exec(`INSERT INTO nodes (machine_key, node_key, disco_key, name, endpoints, ephemeral, auth_key_id, created_at)
		VALUES (?, ?, ?, 'old', '[]', 0, 'k', '2026-11-22T10:00:00.000000000Z')`,
		keys.MachinePublicFromRaw32([32]byte{1, 1}).String(), nk.String(), keys.DiscoPublic{}.String())
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var n core.Node
	err = s.Update(t.Context(), func(tx core.Tx) (err error) {
		if n, err = tx.NodeByNodeKey(nk); err != nil {
			return err
		}
		return tx.InsertAPIKey(core.APIKey{ID: "0000000000000001", Created: time.Unix(1e9, 0)})
	})
	if err != nil || !n.KeyExpiry.IsZero() || n.NoExpiry {
		t.Fatalf("migrated node %+v, %v", n, err)
	}
}

// A plan 3 phase 1 (schema v3) database migrates to v4: nodes and
// pre-auth keys have no tags, there is no policy (allow-all), and both
// can then be written.
func TestP3_DW_3_1_MigrateV3NoPolicyNoTags(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v3.db")
	db, _ := sql.Open("sqlite", path)
	s, err := open(t.Context(), sqlDB{db}, migrations[:3])
	if err != nil {
		t.Fatal(err)
	}
	_, err = raw(s).Exec(`INSERT INTO nodes (machine_key, node_key, disco_key, name, endpoints, ephemeral, auth_key_id, created_at)
		VALUES (?, ?, ?, 'old', '[]', 0, 'k', '2026-11-22T10:00:00.000000000Z')`,
		keys.MachinePublicFromRaw32([32]byte{3, 1}).String(), keys.NodePublicFromRaw32([32]byte{3, 2}).String(), keys.DiscoPublic{}.String())
	if err == nil {
		_, err = raw(s).Exec(`INSERT INTO preauth_keys (id, hash, reusable, ephemeral, used, created_at, expires_at)
			VALUES ('0000000000000003', X'` + strings.Repeat("00", 32) + `', 0, 0, 0, '2026-11-22T10:00:00.000000000Z', '2026-11-23T10:00:00.000000000Z')`)
	}
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	svc := newService(s)
	ns, err := svc.ListNodes(t.Context())
	if err != nil || len(ns) != 1 || ns[0].Tags != nil {
		t.Fatalf("migrated nodes %+v, %v", ns, err)
	}
	ks, err := svc.ListPreAuthKeys(t.Context())
	if err != nil || len(ks) != 1 || ks[0].Tags != nil {
		t.Fatalf("migrated keys %+v, %v", ks, err)
	}
	if _, err := svc.Policy(t.Context()); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("migrated policy: %v", err)
	}
	if err := svc.SetNodeTags(t.Context(), ns[0].ID, []string{"tag:a"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SetPolicy(t.Context(), []byte(`{"rules": [{"src": ["tag:a"], "dst": ["*"]}]}`)); err != nil {
		t.Fatal(err)
	}
	// An empty tag array written by hand reads as none.
	if _, err := raw(s).Exec(`UPDATE nodes SET tags = '[]'`); err != nil {
		t.Fatal(err)
	}
	if ns, err := svc.ListNodes(t.Context()); err != nil || ns[0].Tags != nil {
		t.Fatalf("'[]' tags: %+v %v", ns, err)
	}
}

// registerOne registers machine i on svc and returns its IPv4 address.
func registerOne(t *testing.T, svc *core.Service, i int) netip.Prefix {
	t.Helper()
	r, err := svc.Register(t.Context(), storetest.MachineKey(i), wire.RegisterRequest{DiscoKey: testDisco, NodeKey: storetest.NodeKey(i), AuthKey: authKey(t, svc, false)})
	if err != nil || !r.Authorized {
		t.Fatalf("register %d: %+v, %v", i, r, err)
	}
	return r.Addresses[0]
}

// T24: a pool given at Init survives closing and reopening the database,
// and a Service with no pool configured (serve) allocates from it.
func TestT24_PoolPersistsAcrossReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lochness.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	pool := netip.MustParsePrefix("10.77.0.0/24")
	if _, err := core.New(core.Deps{Store: s, Clock: clock.Real{}, Random: storetest.NewSeqRand(0), IPv4Pool: pool}).Init(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	svc := newService(s)
	for i := 1; i <= 3; i++ {
		if got, want := registerOne(t, svc, i), netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 77, 0, byte(i)}), 32); got != want {
			t.Fatalf("node %d got %v, want %v", i, got, want)
		}
	}
}

// T24 migration: a database with no pool rows (state from before the pool
// was stored) keeps working: serve's Service allocates from 100.64.0.0/10
// and stores it.
func TestT24_DatabaseWithoutPoolGetsDefault(t *testing.T) {
	s := openTemp(t)
	var n int
	if err := raw(s).QueryRow(`SELECT count(*) FROM settings WHERE name IN (?, ?)`, settingIPv4Pool, settingIPv6Pool).Scan(&n); err != nil || n != 0 {
		t.Fatalf("new database has %d pool rows (%v)", n, err)
	}
	if got := registerOne(t, newService(s), 1); got != netip.MustParsePrefix("100.64.0.1/32") {
		t.Fatalf("got %v", got)
	}
	err := s.View(t.Context(), func(tx core.Tx) error {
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

func TestDW_1_2_MigrateV5ToV6(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v5.db")
	db, _ := sql.Open("sqlite", path)
	s, err := open(t.Context(), sqlDB{db}, migrations[:5])
	if err != nil {
		t.Fatal(err)
	}
	seedOldSchema(t, s)
	s.Close()

	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	svc := newService(s)
	ts := time.Date(2026, 11, 27, 14, 0, 0, 0, time.UTC)
	if _, err := svc.RecordTelemetry(t.Context(), storetest.MachineKey(1), wire.TelemetryRequest{
		NodeKey: storetest.NodeKey(1),
		Events:  []wire.TelemetryEvent{{At: ts, Kind: "tunnel_start", Interface: "en0", Detail: "migrated", Metrics: map[string]int64{"heap_bytes": 42}}},
	}); err != nil {
		t.Fatal(err)
	}
	got, err := svc.ListTelemetry(t.Context(), core.TelemetryQuery{Node: "seed"})
	if err != nil || len(got) != 1 || got[0].Detail != "migrated" || got[0].Metrics["heap_bytes"] != 42 {
		t.Fatalf("migrated telemetry = %+v, %v", got, err)
	}
	// Verify telemetry_by_node_id index exists.
	var idxName string
	if err := raw(s).QueryRow(`SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'telemetry_by_node_id'`).Scan(&idxName); err != nil {
		t.Fatalf("telemetry_by_node_id index missing: %v", err)
	}
}

func TestDW_1_2_TelemetryCorruptRows(t *testing.T) {
	for name, q := range map[string]string{
		"bad at":          `UPDATE telemetry_events SET at = 'not-a-time'`,
		"bad received_at": `UPDATE telemetry_events SET received_at = 'not-a-time'`,
		"bad metrics":     `UPDATE telemetry_events SET metrics = '{'`,
	} {
		t.Run(name, func(t *testing.T) {
			s := openTemp(t)
			svc := newService(s)
			seed(t, svc)
			if _, err := svc.RecordTelemetry(t.Context(), storetest.MachineKey(1), wire.TelemetryRequest{
				NodeKey: storetest.NodeKey(1),
				Events:  []wire.TelemetryEvent{{At: time.Date(2026, 11, 27, 14, 0, 0, 0, time.UTC), Kind: "wake"}},
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := raw(s).Exec(q); err != nil {
				t.Fatal(err)
			}
			if _, err := svc.ListTelemetry(t.Context(), core.TelemetryQuery{}); err == nil {
				t.Fatalf("corrupt row (%s) decoded without error", name)
			}
		})
	}
}

// A plan 6 (schema v6) database migrates to v7: its nodes stay, and links
// can then be stored and listed.
func TestP7_1_MigrateV6ToV7(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v6.db")
	db, _ := sql.Open("sqlite", path)
	s, err := open(t.Context(), sqlDB{db}, migrations[:6])
	if err != nil {
		t.Fatal(err)
	}
	seedOldSchema(t, s)
	s.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	svc := newService(s)
	seedLink(t, svc)
	links, err := svc.Links(t.Context())
	if err != nil || len(links) != 1 || len(links[0].Rules) != 2 || len(links[0].Exports) != 1 {
		t.Fatalf("links after migration: %+v, %v", links, err)
	}
	if ns, err := svc.ListNodes(t.Context()); err != nil || len(ns) != 1 {
		t.Fatalf("nodes after migration: %+v, %v", ns, err)
	}
}

// A plan 7 Phase 1 (schema v7) database migrates to v8: its static link
// reads back active with incarnation 0 and no imports, and the new tables
// work.
func TestP7_2_MigrateV7ToV8(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v7.db")
	db, _ := sql.Open("sqlite", path)
	s, err := open(t.Context(), sqlDB{db}, migrations[:7])
	if err != nil {
		t.Fatal(err)
	}
	seedOldSchema(t, s)
	// As Phase 1's add-static, export and allow wrote it.
	if _, err := raw(s).Exec(`INSERT INTO links VALUES ('bob', 'mkey:` + strings.Repeat("ab", 32) + `', 'http://b', 'fd44::/48', '2026-12-01T00:00:00.000000000Z');
		INSERT INTO link_rules VALUES ('bob', 0, '["link:bob"]', '["*"]', 'null', 'null'), ('bob', 1, '["*"]', '["link:bob"]', 'null', 'null')`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	err = s.Update(t.Context(), func(tx core.Tx) error {
		links, err := tx.Links()
		if err != nil || len(links) != 1 || links[0].Pending || links[0].Incarnation != 0 || len(links[0].Rules) != 2 {
			t.Fatalf("links after migration: %+v, %v", links, err)
		}
		if im, err := tx.LinkImports("bob"); err != nil || !im.Contact.IsZero() || im.Nodes != nil {
			t.Fatalf("imports after migration: %+v, %v", im, err)
		}
		return errors.Join(tx.InsertLinkInvite(core.LinkInvite{ID: "0011223344556677", Name: "carol", Created: time.Now(), Expires: time.Now()}),
			tx.InsertLinkTombstone(core.LinkTombstone{Incarnation: 9, Name: "dave", Removed: time.Now()}))
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A plan 7 Phase 2 (schema v8) database migrates to v9: its tombstones
// are kept, keyed by peer key and incarnation, so another peer's
// tombstone of the same incarnation and a static link's (incarnation 0)
// can be stored, and a repeat replaces rather than fails.
func TestP7_2_MigrateV8ToV9(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v8.db")
	db, _ := sql.Open("sqlite", path)
	s, err := open(t.Context(), sqlDB{db}, migrations[:8])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw(s).Exec(`INSERT INTO link_tombstones VALUES ('000000000000002a', 'mkey:` + strings.Repeat("ab", 32) + `', 'm1', '2026-12-01T00:00:00.000000000Z')`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	k1 := storetest.MachineKey(1)
	if err := k1.UnmarshalText([]byte("mkey:" + strings.Repeat("ab", 32))); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	err = s.Update(t.Context(), func(tx core.Tx) error {
		return errors.Join(tx.InsertLinkTombstone(core.LinkTombstone{Incarnation: 42, PeerKey: storetest.MachineKey(2), Name: "m2", Removed: now}),
			tx.InsertLinkTombstone(core.LinkTombstone{Incarnation: 42, PeerKey: k1, Name: "m1", Removed: now}),
			tx.InsertLinkTombstone(core.LinkTombstone{PeerKey: storetest.MachineKey(3), Name: "static", Removed: now}))
	})
	if err != nil {
		t.Fatal(err)
	}
	var ts []core.LinkTombstone
	if err := s.View(t.Context(), func(tx core.Tx) (err error) { ts, err = tx.LinkTombstones(); return err }); err != nil || len(ts) != 3 {
		t.Fatalf("tombstones %+v %v", ts, err)
	}
}

// Two links holding one incarnation are both removable on the SQLite
// store (the review's case: the second removal failed on the tombstone's
// UNIQUE constraint and rolled back), and an accept of a held
// incarnation is refused.
func TestP7_2_DuplicateIncarnationRemovable(t *testing.T) {
	s := openTemp(t)
	svc := newService(s)
	if _, err := svc.Init(t.Context()); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	err := s.Update(t.Context(), func(tx core.Tx) error {
		return errors.Join(
			tx.InsertLink(core.Link{Name: "m1", PeerKey: storetest.MachineKey(1), URL: "http://m", Prefix: netip.MustParsePrefix("fd71::/48"), Created: now, Incarnation: 42}),
			tx.InsertLink(core.Link{Name: "m2", PeerKey: storetest.MachineKey(2), URL: "http://m", Prefix: netip.MustParsePrefix("fd72::/48"), Created: now, Incarnation: 42}))
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"m1", "m2"} {
		if err := svc.RemoveLink(t.Context(), name); err != nil {
			t.Fatalf("remove %s: %v", name, err)
		}
	}
	if _, err := svc.AddAcceptedLink(t.Context(), core.LinkOptions{Name: "m3", PeerKey: storetest.MachineKey(3), URL: "http://m", Prefix: netip.MustParsePrefix("fd73::/48")}, 7, true); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.AddAcceptedLink(t.Context(), core.LinkOptions{Name: "m4", PeerKey: storetest.MachineKey(4), URL: "http://m", Prefix: netip.MustParsePrefix("fd74::/48")}, 7, true); !errors.Is(err, core.ErrInvalidLink) {
		t.Fatalf("a held incarnation: %v", err)
	}
}

// seedLinkRows stores an invite, a tombstone and an import of link bob.
func seedLinkRows(t *testing.T, s *Store) {
	t.Helper()
	now := time.Now()
	err := s.Update(t.Context(), func(tx core.Tx) error {
		return errors.Join(
			tx.InsertLinkInvite(core.LinkInvite{ID: "0011223344556677", Hash: [32]byte{1}, Name: "carol", PeerKey: storetest.MachineKey(9), Created: now, Expires: now}),
			tx.InsertLinkTombstone(core.LinkTombstone{Incarnation: 9, PeerKey: storetest.MachineKey(9), Name: "dave", Removed: now}),
			tx.SetLinkImports("bob", core.LinkImports{Contact: now, Nodes: []wire.LinkNode{{Name: "n", NodeKey: storetest.NodeKey(9), DiscoKey: storetest.DiscoKey(9),
				Addr: netip.MustParseAddr("fd44:5555:6666::1"), Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:1")}}}}))
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestP7_2_LinkCorruptRows(t *testing.T) {
	invites := func(tx core.Tx) error { _, err := tx.LinkInvites(); return err }
	invite := func(tx core.Tx) error { _, err := tx.LinkInvite("0011223344556677"); return err }
	imports := func(tx core.Tx) error { _, err := tx.LinkImports("bob"); return err }
	tombs := func(tx core.Tx) error { _, err := tx.LinkTombstones(); return err }
	cases := map[string]struct {
		sql  string
		read func(core.Tx) error
	}{
		"incarnation":      {`UPDATE links SET incarnation = 'xyz'`, linksRead},
		"contact":          {`UPDATE links SET last_contact = 'later'`, imports},
		"import key":       {`UPDATE link_imported SET node_key = 'nodekey:zz'`, imports},
		"import disco":     {`UPDATE link_imported SET disco_key = 'x'`, imports},
		"import addr":      {`UPDATE link_imported SET addr = 'fd::zz'`, imports},
		"import endpoints": {`UPDATE link_imported SET endpoints = '{'`, imports},
		"import scan":      {`UPDATE link_imported SET online = 'x'`, nil}, // STRICT refuses it
		"import link":      {`INSERT INTO link_imported VALUES ('nobody', 0, 'n', 'k', 'd', 'a', 'null', 0)`, nil},
		"invite hash":      {`UPDATE link_invites SET hash = X'00'`, invites},
		"invite key":       {`UPDATE link_invites SET peer_key = 'mkey:zz'`, invite},
		"invite time":      {`UPDATE link_invites SET expires_at = 'soon'`, invites},
		"invite scan":      {`UPDATE link_invites SET used = 'x'`, nil}, // STRICT refuses it
		"tomb incarnation": {`UPDATE link_tombstones SET incarnation = 'zz'`, tombs},
		"tomb key":         {`UPDATE link_tombstones SET peer_key = 'x'`, tombs},
		"tomb time":        {`UPDATE link_tombstones SET removed_at = 'then'`, tombs},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			s := openTemp(t)
			seedLink(t, newService(s))
			seedLinkRows(t, s)
			_, err := raw(s).Exec(c.sql)
			if c.read == nil {
				if err == nil {
					t.Fatal("the schema accepted a bad value")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := s.View(t.Context(), c.read); err == nil {
				t.Fatal("corrupt row read without error")
			}
		})
	}
}

// Single use across processes: servers sharing the database file (as
// serve and the CLI do) accept one code at once; exactly one wins and
// the rest are told it is used.
func TestP7_2_ConcurrentAccepts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lochness.db")
	var svcs []*core.Service
	for i := range 4 {
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		svcs = append(svcs, core.New(core.Deps{Store: s, Clock: clock.Real{}, Random: storetest.NewSeqRand(byte(60 * i))}))
	}
	if _, err := svcs[0].Init(t.Context()); err != nil {
		t.Fatal(err)
	}
	code, _, err := svcs[0].CreateLinkInvite(t.Context(), core.LinkInviteOptions{Name: "bob", URL: "http://a", ServerKey: storetest.MachineKey(250)})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	whys := make([]string, 8)
	for i := range whys {
		wg.Go(func() {
			var err error
			_, whys[i], err = svcs[i%len(svcs)].AcceptLinkInvite(context.Background(), storetest.MachineKey(400+i), wire.LinkAcceptRequest{
				InviteID: code.IDText(), Secret: code.Secret[:], URL: "https://b.example", Prefix: netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfd, 0x10, byte(i)}), 48)})
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	won := 0
	for _, why := range whys {
		if why == "" {
			won++
		} else if !strings.Contains(why, "already used") {
			t.Errorf("refusal %q", why)
		}
	}
	links, err := svcs[1].Links(t.Context())
	if won != 1 || err != nil || len(links) != 1 {
		t.Fatalf("%d won; links %+v %v", won, links, err)
	}
}

// Only the hash of an invite's secret is stored: no column of
// link_invites holds the secret, raw or hex, and the stored hash still
// checks it.
func TestP7_2_NoPlaintextInviteSecret(t *testing.T) {
	s := openTemp(t)
	svc := newService(s)
	code, inv, err := svc.CreateLinkInvite(t.Context(), core.LinkInviteOptions{Name: "bob", URL: "http://a", ServerKey: storetest.MachineKey(250)})
	if err != nil {
		t.Fatal(err)
	}
	secretHex := hex.EncodeToString(code.Secret[:])
	r, err := raw(s).Query(`SELECT * FROM link_invites`)
	if err != nil {
		t.Fatal(err)
	}
	cols, _ := r.Columns()
	n := 0
	for r.Next() {
		n++
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := r.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		for i, v := range vals {
			var b []byte
			switch v := v.(type) {
			case string:
				b = []byte(v)
			case []byte:
				b = v
			}
			if strings.Contains(strings.ToLower(string(b)), secretHex) || bytes.Contains(b, code.Secret[:]) {
				t.Fatalf("column %s holds the secret", cols[i])
			}
		}
	}
	r.Close()
	if n != 1 {
		t.Fatalf("%d rows in link_invites, want 1", n)
	}
	_, why, err := svc.AcceptLinkInvite(t.Context(), storetest.MachineKey(5), wire.LinkAcceptRequest{InviteID: inv.ID, Secret: code.Secret[:], URL: "https://b.example",
		Prefix: netip.MustParsePrefix("fd99::/48")})
	if err != nil || why != "" {
		t.Fatalf("accept with the secret: %q %v", why, err)
	}
}

// A plan 7 Phase 4 (schema v9) database migrates to v10: its link reads
// back with neither privacy switch on, and both can be set.
func TestP7_5_MigrateV9ToV10(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v9.db")
	db, _ := sql.Open("sqlite", path)
	s, err := open(t.Context(), sqlDB{db}, migrations[:9])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw(s).Exec(`INSERT INTO links (name, peer_key, url, prefix, created_at) VALUES ('bob', 'mkey:` + strings.Repeat("ab", 32) + `', 'http://b', 'fd44::/48', '2026-12-01T00:00:00.000000000Z')`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	err = s.Update(t.Context(), func(tx core.Tx) error {
		links, err := tx.Links()
		if err != nil || len(links) != 1 || links[0].RelayOnly || links[0].LANEndpoints {
			t.Fatalf("links after migration: %+v, %v", links, err)
		}
		l := links[0]
		l.RelayOnly, l.LANEndpoints = true, true
		return tx.UpdateLink(l)
	})
	if err != nil {
		t.Fatal(err)
	}
	var links []core.Link
	if err := s.View(t.Context(), func(tx core.Tx) (err error) { links, err = tx.Links(); return err }); err != nil || !links[0].RelayOnly || !links[0].LANEndpoints {
		t.Fatalf("links %+v %v", links, err)
	}
}

// Plan 7 final review nit: OpenCurrent (policy check --state) leaves a
// database as it is. A missing file is not created; a database of an
// older schema is refused, not migrated (an older server binary could
// otherwise no longer open it), as is a newer one; the current one
// opens and reads. A failing version read is returned.
func TestP7_5_OpenCurrent(t *testing.T) {
	dir := t.TempDir()
	if _, err := OpenCurrent(filepath.Join(dir, "missing.db")); err == nil {
		t.Fatal("opened a missing database")
	}
	if _, err := os.Stat(filepath.Join(dir, "missing.db")); err == nil {
		t.Fatal("created the database")
	}
	path := filepath.Join(dir, "v9.db")
	db, _ := sql.Open("sqlite", path)
	s, err := open(t.Context(), sqlDB{db}, migrations[:9])
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := OpenCurrent(path); err == nil || !strings.Contains(err.Error(), "schema version 9, this lochness-server's is 11") {
		t.Fatalf("an older schema: %v", err)
	}
	db, _ = sql.Open("sqlite", path)
	var v int
	db.QueryRow(`PRAGMA user_version`).Scan(&v)
	db.Close()
	if v != 9 {
		t.Fatalf("OpenCurrent migrated the database to %d", v)
	}
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if s, err = OpenCurrent(path); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Generation(t.Context()); err != nil {
		t.Fatal(err)
	}
	s.Close()
	for failAt := 1; failAt <= 3; failAt++ {
		db, _ := sql.Open("sqlite", path)
		c := faultConn{sqlDB{db}, &faults{failAt: failAt}}
		if err := checkCurrent(t.Context(), c, len(migrations)); !errors.Is(err, errFault) {
			t.Errorf("fault at %d: %v", failAt, err)
		}
		db.Close()
	}
}
