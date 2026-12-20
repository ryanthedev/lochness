package sqlite

import (
	"database/sql"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

// seedOldNode stores node "seed" (machine and node key 1) with SQL that
// names only schema v1's node columns, as a binary of any schema before
// v11 could write it (the current node SQL needs v11's ssh_host_keys).
func seedOldNode(t *testing.T, s *Store) {
	t.Helper()
	if _, err := raw(s).Exec(v10InsertNode, storetest.MachineKey(1).String(), storetest.NodeKey(1).String(), testDisco.String()); err != nil {
		t.Fatal(err)
	}
}

// seedOldSchema is seedNoMap for a database of a schema before v11: the
// pre-auth key and API key through the service, as before, and node
// "seed" through seedOldNode, since Register's node SQL needs v11.
func seedOldSchema(t *testing.T, s *Store) {
	t.Helper()
	svc := newService(s)
	if _, _, err := svc.CreatePreAuthKey(t.Context(), core.PreAuthKeyOptions{Reusable: true, Expiry: time.Hour}); err != nil {
		t.Fatal(err)
	}
	_, ak, err := svc.CreateAPIKey(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	firstAPIKeyID = ak.ID
	seedOldNode(t, s)
}

// The node SQL of schema v10, which never names ssh_host_keys.
const (
	v10InsertNode = `INSERT INTO nodes (machine_key, node_key, disco_key, name, endpoints, ephemeral, auth_key_id, created_at)
		VALUES (?, ?, ?, 'seed', '[]', 0, 'k', '2026-12-03T10:00:00.000000000Z')`
	v10SelectNodes = `SELECT id, machine_key, node_key, disco_key, name, endpoints, home_derp, ephemeral, auth_key_id,
		created_at, last_seen, key_expiry, key_expiry_disabled, tags, advertised_routes, approved_routes FROM nodes ORDER BY id`
	v10UpdateName = `UPDATE nodes SET name = ? WHERE node_key = ?`
)

// DW-2.4: a schema v10 database migrates to v11: its node reads back
// without SSH host keys, and keys can then be stored and read.
func TestP8_DW_2_4_MigrateV10ToV11(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v10.db")
	db, _ := sql.Open("sqlite", path)
	s, err := open(t.Context(), sqlDB{db}, migrations[:10])
	if err != nil {
		t.Fatal(err)
	}
	seedOldNode(t, s)
	s.Close()
	if s, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	want := []string{storetest.SSHHostKey(1), storetest.SSHHostKey(2)}
	err = s.Update(t.Context(), func(tx core.Tx) error {
		n, err := tx.NodeByNodeKey(storetest.NodeKey(1))
		if err != nil || n.SSHHostKeys != nil || n.Name != "seed" {
			t.Fatalf("node after migration: %+v, %v", n, err)
		}
		n.SSHHostKeys = want
		return tx.UpdateNode(n)
	})
	if err != nil {
		t.Fatal(err)
	}
	var n core.Node
	if err := s.View(t.Context(), func(tx core.Tx) (err error) { n, err = tx.NodeByNodeKey(storetest.NodeKey(1)); return err }); err != nil || !slices.Equal(n.SSHHostKeys, want) {
		t.Fatalf("host keys %v, %v; want %v", n.SSHHostKeys, err, want)
	}
	var stored sql.NullString
	if err := raw(s).QueryRow(`SELECT ssh_host_keys FROM nodes`).Scan(&stored); err != nil || !stored.Valid {
		t.Fatalf("stored column %v, %v", stored, err)
	}
	// None is stored as NULL, as v10 SQL leaves it.
	err = s.Update(t.Context(), func(tx core.Tx) error { n.SSHHostKeys = nil; return tx.UpdateNode(n) })
	if err != nil {
		t.Fatal(err)
	}
	if err := raw(s).QueryRow(`SELECT ssh_host_keys FROM nodes`).Scan(&stored); err != nil || stored.Valid {
		t.Fatalf("no keys stored as %v, %v; want NULL", stored, err)
	}
}

// DW-2.4 (rollback): the column only adds to the node rows, so the node
// SQL of a v10 binary still works on a v11 database: it inserts (the
// column is left NULL, which the current code reads as no keys),
// selects (the column ignored) and updates (keys kept). A v10 binary
// itself refuses a database whose user_version is newer (migrateTx), so
// a rollback drops the column and resets user_version to 10; resetting
// the version alone breaks the next upgrade (schemaV11 is not
// idempotent).
func TestP8_DW_2_4_DowngradeIgnoresHostKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v11.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	keyed := core.Node{Machine: storetest.MachineKey(2), NodeKey: storetest.NodeKey(2), DiscoKey: testDisco, Name: "keyed", Created: time.Now(),
		SSHHostKeys: []string{storetest.SSHHostKey(2)}}
	if err := s.Update(t.Context(), func(tx core.Tx) error { _, err := tx.InsertNode(keyed); return err }); err != nil {
		t.Fatal(err)
	}

	// The v10 binary's node SQL, run on the v11 schema.
	seedOldNode(t, s)
	if _, err := raw(s).Exec(v10UpdateName, "renamed", storetest.NodeKey(2).String()); err != nil {
		t.Fatalf("v10 update: %v", err)
	}
	rows, err := raw(s).Query(v10SelectNodes)
	if err != nil {
		t.Fatalf("v10 select: %v", err)
	}
	cols, _ := rows.Columns() // drop: checked by the length below
	count := 0
	for rows.Next() {
		count++
	}
	rows.Close()
	if len(cols) != 16 || count != 2 || rows.Err() != nil {
		t.Fatalf("v10 select: %d columns, %d rows, %v", len(cols), count, rows.Err())
	}

	// The current code reads both rows: the v10 one without keys, the
	// other with its keys through the v10 update.
	var ns []core.Node
	if err := s.View(t.Context(), func(tx core.Tx) (err error) { ns, err = tx.Nodes(); return err }); err != nil || len(ns) != 2 {
		t.Fatalf("nodes %+v, %v", ns, err)
	}
	if ns[0].Name != "renamed" || !slices.Equal(ns[0].SSHHostKeys, keyed.SSHHostKeys) || ns[1].Name != "seed" || ns[1].SSHHostKeys != nil {
		t.Fatalf("nodes after v10 SQL: %+v", ns)
	}

	// Resetting only user_version lets a v10 binary open the database,
	// but the column stays, so a later upgrade's schemaV11 fails on it
	// (and the version stays 10).
	s.Close()
	path2 := filepath.Join(t.TempDir(), "copy.db")
	copyDB(t, path, path2)
	execRaw(t, path2, `PRAGMA user_version = 10`)
	openAt(t, path2, migrations[:10])
	if s2, err := Open(path2); err == nil || !strings.Contains(err.Error(), "duplicate column name: ssh_host_keys") {
		if s2 != nil {
			s2.Close()
		}
		t.Fatalf("upgrade after a version-only reset: %v", err)
	}
	// The full rollback drops the column as well: a v10 binary opens the
	// database, and a later upgrade migrates it again.
	execRaw(t, path, `ALTER TABLE nodes DROP COLUMN ssh_host_keys; PRAGMA user_version = 10`)
	openAt(t, path, migrations[:10])
	s, err = Open(path)
	if err != nil {
		t.Fatalf("upgrade after the rollback: %v", err)
	}
	defer s.Close()
	if err := s.View(t.Context(), func(tx core.Tx) (err error) { ns, err = tx.Nodes(); return err }); err != nil || len(ns) != 2 || ns[0].SSHHostKeys != nil {
		t.Fatalf("nodes after rollback and upgrade %+v, %v", ns, err)
	}
}

// execRaw runs q on the database at path.
func execRaw(t *testing.T, path, q string) {
	t.Helper()
	db, _ := sql.Open("sqlite", path) // drop: sql.Open only fails on an unknown driver
	defer db.Close()
	if _, err := db.Exec(q); err != nil {
		t.Fatal(err)
	}
}

// openAt opens (and closes) the database at path with migs, as a binary
// of that schema would.
func openAt(t *testing.T, path string, migs []string) {
	t.Helper()
	db, _ := sql.Open("sqlite", path) // drop: sql.Open only fails on an unknown driver
	s, err := open(t.Context(), sqlDB{db}, migs)
	if err != nil {
		t.Fatalf("open with %d migrations: %v", len(migs), err)
	}
	s.Close()
}

// copyDB copies the database file at from to to (VACUUM INTO).
func copyDB(t *testing.T, from, to string) {
	t.Helper()
	execRaw(t, from, `VACUUM INTO '`+to+`'`)
}

// A corrupt ssh_host_keys column fails the read, naming the node.
func TestP8_HostKeysCorruptColumn(t *testing.T) {
	s := openTemp(t)
	seedOldNode(t, s)
	if _, err := raw(s).Exec(`UPDATE nodes SET ssh_host_keys = '['`); err != nil {
		t.Fatal(err)
	}
	if err := s.View(t.Context(), func(tx core.Tx) error { _, err := tx.Nodes(); return err }); err == nil {
		t.Fatal("a corrupt ssh_host_keys column read without error")
	}
}
