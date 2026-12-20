// Package sqlite is the driven adapter implementing the server core Store
// port on SQLite (modernc.org/sqlite): schema migrations by PRAGMA
// user_version, one SQL transaction per core transaction.
//
// Layer: server adapter. Imports: server/core/**, kernel/**, platform/**,
// stdlib, modernc.org/sqlite. Never another server adapter.
package sqlite
