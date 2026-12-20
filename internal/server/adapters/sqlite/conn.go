package sqlite

import (
	"context"
	"database/sql"
)

// conn, txn and rows are the seams between the store and database/sql, so
// tests can make any call fail.
type conn interface {
	begin(ctx context.Context, readOnly bool) (txn, error)
	close() error
}

type txn interface {
	exec(ctx context.Context, query string, args ...any) (sql.Result, error)
	query(ctx context.Context, query string, args ...any) (rows, error)
	commit() error
	rollback() error
}

type rows interface {
	Next() bool
	Scan(dest ...any) error
	Err() error
	Close() error
}

type sqlDB struct{ db *sql.DB }

// begin starts a transaction: BEGIN IMMEDIATE for writes (the DSN's
// _txlock), a deferred BEGIN for reads.
func (d sqlDB) begin(ctx context.Context, readOnly bool) (txn, error) {
	t, err := d.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: readOnly})
	return sqlTx{t}, err
}

func (d sqlDB) close() error { return d.db.Close() }

type sqlTx struct{ t *sql.Tx }

func (t sqlTx) exec(ctx context.Context, q string, args ...any) (sql.Result, error) {
	return t.t.ExecContext(ctx, q, args...)
}

func (t sqlTx) query(ctx context.Context, q string, args ...any) (rows, error) {
	return t.t.QueryContext(ctx, q, args...)
}

func (t sqlTx) commit() error   { return t.t.Commit() }
func (t sqlTx) rollback() error { return t.t.Rollback() }
