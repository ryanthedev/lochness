package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

// errNoRowsFault wraps sql.ErrNoRows, to show errors.Is still reaches a
// database/sql sentinel through the labels.
var errNoRowsFault = fmt.Errorf("injected: %w", sql.ErrNoRows)

// labelConn fails one kind of call, picked by a substring of its SQL
// rather than by call count: a query ("query"), a row Scan ("scan"), the
// rows' Err ("rows"), a statement ("exec"), or its Result's
// RowsAffected or LastInsertId ("result"). failRollback fails every
// rollback after doing the real one, so no transaction is left open.
type labelConn struct {
	conn
	kind, sql    string
	err          error
	failRollback bool
}

func (c *labelConn) begin(ctx context.Context, readOnly bool) (txn, error) {
	t, err := c.conn.begin(ctx, readOnly)
	return labelTxn{t, c}, err
}

type labelTxn struct {
	txn
	c *labelConn
}

func (t labelTxn) hit(kind, q string) bool { return t.c.kind == kind && strings.Contains(q, t.c.sql) }

func (t labelTxn) query(ctx context.Context, q string, args ...any) (rows, error) {
	if t.hit("query", q) {
		return nil, t.c.err
	}
	r, err := t.txn.query(ctx, q, args...)
	if t.hit("scan", q) || t.hit("rows", q) {
		return labelRows{r, t.c}, err
	}
	return r, err
}

func (t labelTxn) exec(ctx context.Context, q string, args ...any) (sql.Result, error) {
	if t.hit("exec", q) {
		return nil, t.c.err
	}
	res, err := t.txn.exec(ctx, q, args...)
	if t.hit("result", q) {
		return labelResult{res, t.c.err}, err
	}
	return res, err
}

func (t labelTxn) rollback() error {
	err := t.txn.rollback()
	if t.c.failRollback {
		return t.c.err
	}
	return err
}

type labelRows struct {
	rows
	c *labelConn
}

func (r labelRows) Scan(dest ...any) error {
	if r.c.kind == "scan" {
		return r.c.err
	}
	return r.rows.Scan(dest...)
}

func (r labelRows) Err() error { return r.c.err } // only wrapped for "scan" and "rows"; a scan failure returns first

type labelResult struct {
	sql.Result
	err error
}

func (r labelResult) LastInsertId() (int64, error) { return 0, r.err }
func (r labelResult) RowsAffected() (int64, error) { return 0, r.err }

// seeded opens a store with one registered node (two addresses, an
// endpoint) and a bumped generation, and returns it with its service and
// a fresh reusable key.
func seeded(t *testing.T) (*Store, *core.Service, string) {
	t.Helper()
	s := openTemp(t)
	svc := newService(s)
	seed(t, svc)
	return s, svc, authKey(t, svc, true) // creating a key bumps the generation
}

// inject makes s fail as c says until the test ends.
func inject(t *testing.T, s *Store, c *labelConn) {
	c.conn = s.db
	s.db = c
	t.Cleanup(func() { s.db = c.conn })
}

func wantErr(t *testing.T, err error, want string, is ...error) {
	t.Helper()
	if err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %q", err, want)
	}
	for _, target := range is {
		if !errors.Is(err, target) {
			t.Fatalf("errors.Is(%v, %v) = false", err, target)
		}
	}
}

// A scan failure in Pool, the addresses query and Generation names the
// read, and errors.Is still reaches the cause and sql.ErrNoRows.
func TestP5_DW_7_4_ScanLabels(t *testing.T) {
	for _, tc := range []struct {
		name, sql, want string
		read            func(*Store) error
	}{
		{"pool", "WHERE name IN", "sqlite: pool: scan: injected: sql: no rows in result set", func(s *Store) error {
			return s.View(context.Background(), func(tx core.Tx) error { _, err := tx.Pool(); return err })
		}},
		{"addresses", "FROM addresses", "sqlite: node addresses: scan: injected: sql: no rows in result set", func(s *Store) error {
			return s.View(context.Background(), func(tx core.Tx) error { _, err := tx.Nodes(); return err })
		}},
		{"generation", "CAST(value AS INTEGER)", "sqlite: generation: scan: injected: sql: no rows in result set", func(s *Store) error {
			_, err := s.Generation(context.Background())
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, _ := seeded(t)
			inject(t, s, &labelConn{kind: "scan", sql: tc.sql, err: errNoRowsFault})
			wantErr(t, tc.read(s), tc.want, errNoRowsFault, sql.ErrNoRows)
		})
	}
}

// The query and rows steps are named too.
func TestP5_DW_7_4_QueryAndRowsLabels(t *testing.T) {
	nodes := func(s *Store) error {
		return s.View(context.Background(), func(tx core.Tx) error { _, err := tx.Nodes(); return err })
	}
	for _, tc := range []struct{ kind, sql, want string }{
		{"query", "FROM nodes WHERE", "sqlite: nodes: query: injected fault"},
		{"query", "FROM addresses", "sqlite: node addresses: query: injected fault"},
		{"rows", "FROM nodes WHERE", "sqlite: nodes: rows: injected fault"},
	} {
		t.Run(tc.kind+" "+tc.sql, func(t *testing.T) {
			s, _, _ := seeded(t)
			inject(t, s, &labelConn{kind: tc.kind, sql: tc.sql, err: errFault})
			wantErr(t, nodes(s), tc.want, errFault)
		})
	}
}

// Statements, RowsAffected and LastInsertId are named, under the core's
// own label.
func TestP5_DW_7_4_ExecLabels(t *testing.T) {
	for _, tc := range []struct {
		name, kind, sql, want string
		run                   func(t *testing.T, svc *core.Service, key string) error
	}{
		{"insert key", "exec", "INSERT INTO preauth_keys", "core: create pre-auth key: sqlite: insert pre-auth key: injected fault",
			func(t *testing.T, svc *core.Service, _ string) error {
				_, _, err := svc.CreatePreAuthKey(t.Context(), core.PreAuthKeyOptions{Expiry: time.Hour})
				return err
			}},
		{"last insert id", "result", "INSERT INTO nodes", "core: register: sqlite: insert node: last insert id: injected fault",
			func(t *testing.T, svc *core.Service, key string) error {
				_, err := svc.Register(t.Context(), storetest.MachineKey(2), wire.RegisterRequest{DiscoKey: testDisco, NodeKey: storetest.NodeKey(2), AuthKey: key})
				return err
			}},
		{"rows affected", "result", "UPDATE nodes SET", "core: map: sqlite: update node: rows affected: injected fault",
			func(t *testing.T, svc *core.Service, _ string) error {
				_, err := svc.Map(t.Context(), storetest.MachineKey(1), wire.MapRequest{DiscoKey: testDisco, NodeKey: storetest.NodeKey(1)})
				return err
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, svc, key := seeded(t)
			before := dump(t, s)
			inject(t, s, &labelConn{kind: tc.kind, sql: tc.sql, err: errFault})
			wantErr(t, tc.run(t, svc, key), tc.want, errFault)
			s.db = s.db.(*labelConn).conn
			if dump(t, s) != before {
				t.Fatal("the failed write changed the database")
			}
		})
	}
}

// A read-only transaction whose rollback fails reports it, labelled; a
// failed fn's error is joined with its rollback's.
func TestP5_DW_7_4_RollbackLabel(t *testing.T) {
	s, _, _ := seeded(t)
	inject(t, s, &labelConn{err: errNoRowsFault, failRollback: true})
	err := s.View(t.Context(), func(core.Tx) error { return nil })
	wantErr(t, err, "sqlite: rollback: injected: sql: no rows in result set", errNoRowsFault, sql.ErrNoRows)
	_, err = s.Generation(t.Context())
	wantErr(t, err, "sqlite: rollback: injected: sql: no rows in result set", sql.ErrNoRows)
	fnErr := errors.New("fn failed")
	err = s.Update(t.Context(), func(core.Tx) error { return fnErr })
	wantErr(t, err, "fn failed\nsqlite: rollback: injected: sql: no rows in result set", fnErr, sql.ErrNoRows)
	// The real rollbacks ran: a write still gets the lock at once.
	s.db = s.db.(*labelConn).conn
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := s.Update(ctx, func(tx core.Tx) error { return tx.BumpGeneration() }); err != nil {
		t.Fatalf("write after failed rollbacks: %v", err)
	}
}

// Rows that do not decode name the setting or the node's address.
func TestP5_DW_7_4_DecodeLabels(t *testing.T) {
	for _, tc := range []struct{ name, sql, want string }{
		{"pool", `UPDATE settings SET value = 'not a prefix' WHERE name = 'ipv6_pool'`,
			`sqlite: pool: scan: setting ipv6_pool: netip.ParsePrefix("not a prefix"): no '/'`},
		{"address", `UPDATE addresses SET addr = '100.64.0.300/32' WHERE pos = 0`,
			`sqlite: node addresses: scan: node 1: address "100.64.0.300/32": netip.ParsePrefix("100.64.0.300/32"): ParseAddr("100.64.0.300"): IPv4 field has value >255`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, _ := seeded(t)
			if _, err := raw(s).Exec(tc.sql); err != nil {
				t.Fatal(err)
			}
			err := s.View(t.Context(), func(tx core.Tx) error {
				if tc.name == "pool" {
					_, err := tx.Pool()
					return err
				}
				_, err := tx.Nodes()
				return err
			})
			wantErr(t, err, tc.want)
		})
	}
}
