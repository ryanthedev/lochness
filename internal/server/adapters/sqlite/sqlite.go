package sqlite

import (
	"context"
	"database/sql"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" driver

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
)

// Store is a core.Store on one SQLite file. Several processes may open the
// same file (the admin CLI next to a running server): write transactions
// take the write lock up front (BEGIN IMMEDIATE) and wait up to
// busyTimeout for it.
type Store struct{ db conn }

var _ core.Store = (*Store)(nil)

const busyTimeout = 5 * time.Second

// Open opens (creating if needed, mode 0600) the database at path and
// brings its schema up to date.
func Open(path string) (*Store, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("sqlite: %w", err)
	}
	f.Close() // drop: the file was only created, nothing written; sql.Open reopens it
	return open(context.Background(), sqlDB{dsnDB(path)}, migrations)
}

// dsnDB is the database at path, as every Store opens it.
func dsnDB(path string) *sql.DB {
	q := fmt.Sprintf("_pragma=busy_timeout(%d)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_txlock=immediate",
		busyTimeout.Milliseconds())
	// OmitHost keeps a relative path relative ("file:state/x.db"), where
	// "file://state/x.db" would name a URI authority.
	dsn := (&url.URL{Scheme: "file", Path: path, OmitHost: true, RawQuery: q}).String()
	db, _ := sql.Open("sqlite", dsn) // drop: fails only for an unregistered driver
	return db
}

// OpenCurrent opens the existing database at path without changing its
// schema: nothing is created, and a database of another schema version
// than this binary's is refused (an older one is migrated by a command
// that writes, such as serve; a newer one belongs to a newer binary).
// For a check that must leave a live server's database as it is.
func OpenCurrent(path string) (*Store, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("sqlite: %w", err)
	}
	c := sqlDB{dsnDB(path)}
	if err := checkCurrent(context.Background(), c, len(migrations)); err != nil {
		c.close() // drop: the version error is the one returned
		return nil, fmt.Errorf("sqlite: %w", err)
	}
	return &Store{db: c}, nil
}

// checkCurrent reads c's schema version in a read transaction: an error
// unless it is want.
func checkCurrent(ctx context.Context, c conn, want int) error {
	t, err := c.begin(ctx, true)
	if err != nil {
		return fmt.Errorf("schema version: %w", err)
	}
	var version int
	err = (&tx{ctx: ctx, t: t}).each("schema version", func(r rows) error { return r.Scan(&version) }, `PRAGMA user_version`)
	if err = errors.Join(err, rollback(t)); err != nil {
		return err
	}
	if version != want {
		return fmt.Errorf("database schema version %d, this lochness-server's is %d: left as it is (a command that writes, such as serve, migrates an older one)", version, want)
	}
	return nil
}

// open migrates c to the latest schema and returns a Store on it.
func open(ctx context.Context, c conn, migs []string) (*Store, error) {
	if err := migrate(ctx, c, migs); err != nil {
		c.close() // drop: the migration error is the one returned
		return nil, fmt.Errorf("sqlite: %w", err)
	}
	return &Store{db: c}, nil
}

// Update runs fn in a write transaction and commits it if fn succeeds.
func (s *Store) Update(ctx context.Context, fn func(core.Tx) error) error {
	return s.run(ctx, false, fn)
}

// View runs fn in a read transaction, which is rolled back afterwards.
func (s *Store) View(ctx context.Context, fn func(core.Tx) error) error {
	return s.run(ctx, true, fn)
}

func (s *Store) run(ctx context.Context, readOnly bool, fn func(core.Tx) error) error {
	t, err := s.db.begin(ctx, readOnly)
	if err != nil {
		return fmt.Errorf("sqlite: begin: %w", err)
	}
	if err := fn(&tx{ctx: ctx, t: t}); err != nil {
		return errors.Join(err, rollback(t))
	}
	if readOnly {
		return rollback(t)
	}
	if err := t.commit(); err != nil {
		return fmt.Errorf("sqlite: commit: %w", err)
	}
	return nil
}

// rollback rolls t back; a failure is labelled, and none stays nil.
func rollback(t txn) error {
	if err := t.rollback(); err != nil {
		return fmt.Errorf("sqlite: rollback: %w", err)
	}
	return nil
}

// Generation reads the admin-write counter (a settings row, so no schema
// change): 0 until the first BumpGeneration commits.
func (s *Store) Generation(ctx context.Context) (gen uint64, err error) {
	err = s.View(ctx, func(t core.Tx) error {
		return t.(*tx).each("generation", func(r rows) error { return r.Scan(&gen) },
			`SELECT CAST(value AS INTEGER) FROM settings WHERE name = ?`, settingGeneration)
	})
	return gen, err
}

// Close closes the database.
func (s *Store) Close() error { return s.db.close() }

// tx implements core.Tx on one SQL transaction.
type tx struct {
	ctx context.Context
	t   txn
}

// each runs a query and calls scan for every row. op names the read in
// its errors: "sqlite: <op>: query|scan|rows: <cause>".
func (t *tx) each(op string, scan func(rows) error, query string, args ...any) error {
	r, err := t.t.query(t.ctx, query, args...)
	if err != nil {
		return fmt.Errorf("sqlite: %s: query: %w", op, err)
	}
	defer r.Close() // drop: r.Err below reports a failed iteration; closing read rows loses nothing
	for r.Next() {
		if err := scan(r); err != nil {
			return fmt.Errorf("sqlite: %s: scan: %w", op, err)
		}
	}
	if err := r.Err(); err != nil {
		return fmt.Errorf("sqlite: %s: rows: %w", op, err)
	}
	return nil
}

// exec runs a statement. op names it in its errors: "sqlite: <op>: <cause>".
func (t *tx) exec(op, query string, args ...any) (sql.Result, error) {
	res, err := t.t.exec(t.ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("sqlite: %s: %w", op, err)
	}
	return res, nil
}

// execOne runs a statement that must change exactly one row; none is
// core.ErrNotFound.
func (t *tx) execOne(op, query string, args ...any) error {
	res, err := t.exec(op, query, args...)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("sqlite: %s: rows affected: %w", op, err)
	}
	if n == 0 {
		return core.ErrNotFound
	}
	return nil
}

// Settings names of the pool.
const (
	settingIPv4Pool   = "ipv4_pool"
	settingIPv6Pool   = "ipv6_pool"
	settingDNSAddr    = "dns_addr"   // an address, or dnsOff
	settingDNSSuffix  = "dns_suffix" // a DNS name
	dnsOff            = "off"
	settingGeneration = "generation" // decimal text
)

func (t *tx) Pool() (p core.Pool, err error) {
	err = t.each("pool", func(r rows) error {
		var name, value string
		if err := r.Scan(&name, &value); err != nil {
			return err
		}
		var d decoder
		switch name {
		case settingIPv4Pool:
			decode(&d, &p.IPv4, value)
		case settingIPv6Pool:
			decode(&d, &p.IPv6, value)
		case settingDNSAddr:
			if p.DNSOff = value == dnsOff; !p.DNSOff {
				decode(&d, &p.DNSAddr, value)
			}
		case settingDNSSuffix:
			p.DNSSuffix = value
		}
		if d.err != nil {
			return fmt.Errorf("setting %s: %w", name, d.err)
		}
		return nil
	}, `SELECT name, value FROM settings WHERE name IN (?, ?, ?, ?)`, settingIPv4Pool, settingIPv6Pool, settingDNSAddr, settingDNSSuffix)
	if err != nil {
		return core.Pool{}, err
	}
	return p, nil
}

// SetPool stores p's four settings; a zero DNSAddr (without DNSOff) and
// an empty DNSSuffix are stored as no row.
func (t *tx) SetPool(p core.Pool) error {
	if _, err := t.exec("set pool", `INSERT OR REPLACE INTO settings (name, value) VALUES (?, ?), (?, ?)`,
		settingIPv4Pool, p.IPv4.String(), settingIPv6Pool, p.IPv6.String()); err != nil {
		return err
	}
	dnsAddr := ""
	switch {
	case p.DNSOff:
		dnsAddr = dnsOff
	case p.DNSAddr.IsValid():
		dnsAddr = p.DNSAddr.String()
	}
	for _, kv := range []struct{ name, value string }{{settingDNSAddr, dnsAddr}, {settingDNSSuffix, p.DNSSuffix}} {
		q, args := `DELETE FROM settings WHERE name = ?`, []any{kv.name}
		if kv.value != "" {
			q, args = `INSERT OR REPLACE INTO settings (name, value) VALUES (?, ?)`, []any{kv.name, kv.value}
		}
		if _, err := t.exec("set pool", q, args...); err != nil {
			return err
		}
	}
	return nil
}

func (t *tx) Policy() (doc []byte, err error) {
	found := false
	err = t.each("policy", func(r rows) error {
		found = true
		return r.Scan(&doc)
	}, `SELECT doc FROM policy WHERE id = 1`)
	switch {
	case err != nil:
		return nil, err
	case !found:
		return nil, core.ErrNotFound
	}
	return doc, nil
}

func (t *tx) SetPolicy(doc []byte) error {
	_, err := t.exec("set policy", `INSERT OR REPLACE INTO policy (id, doc) VALUES (1, ?)`, append([]byte{}, doc...))
	return err
}

func (t *tx) BumpGeneration() error {
	_, err := t.exec("bump generation", `INSERT INTO settings (name, value) VALUES (?, '1')
		ON CONFLICT (name) DO UPDATE SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT)`, settingGeneration)
	return err
}

const nodeColumns = `id, machine_key, node_key, disco_key, name, endpoints, home_derp, ephemeral, auth_key_id,
	created_at, last_seen, key_expiry, key_expiry_disabled, tags, advertised_routes, approved_routes, ssh_host_keys`

// nodes returns the nodes matching the SQL condition cond, in ID order,
// with their addresses.
func (t *tx) nodes(cond string, args ...any) ([]core.Node, error) {
	var ns []core.Node
	byID := map[uint64]int{}
	err := t.each("nodes", func(r rows) error {
		var n core.Node
		var mk, nk, dk, eps, created, tags, adv, appr string
		var seen, expiry, hostKeys sql.NullString
		if err := r.Scan(&n.ID, &mk, &nk, &dk, &n.Name, &eps, &n.HomeDERP, &n.Ephemeral, &n.AuthKeyID, &created, &seen, &expiry, &n.NoExpiry, &tags,
			&adv, &appr, &hostKeys); err != nil {
			return err
		}
		var d decoder
		decode(&d, &n.Machine, mk)
		decode(&d, &n.NodeKey, nk)
		decode(&d, &n.DiscoKey, dk)
		d.json(&n.Endpoints, eps)
		d.time(&n.Created, sql.NullString{String: created, Valid: true})
		d.time(&n.LastSeen, seen)
		d.time(&n.KeyExpiry, expiry)
		d.tags(&n.Tags, tags)
		d.prefixes(&n.AdvertisedRoutes, adv)
		d.prefixes(&n.ApprovedRoutes, appr)
		d.hostKeys(&n.SSHHostKeys, hostKeys)
		if d.err != nil {
			return fmt.Errorf("node %d: %w", n.ID, d.err)
		}
		byID[n.ID] = len(ns)
		ns = append(ns, n)
		return nil
	}, `SELECT `+nodeColumns+` FROM nodes WHERE `+cond+` ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	err = t.each("node addresses", func(r rows) error {
		var id uint64
		var addr string
		if err := r.Scan(&id, &addr); err != nil {
			return err
		}
		var p netip.Prefix
		var d decoder
		if decode(&d, &p, addr); d.err != nil {
			return fmt.Errorf("node %d: address %q: %w", id, addr, d.err)
		}
		ns[byID[id]].Addresses = append(ns[byID[id]].Addresses, p)
		return nil
	}, `SELECT node_id, addr FROM addresses WHERE node_id IN (SELECT id FROM nodes WHERE `+cond+`)
		ORDER BY node_id, pos`, args...)
	if err != nil {
		return nil, err
	}
	return ns, nil
}

// node returns the one node matching cond, or core.ErrNotFound.
func (t *tx) node(cond string, args ...any) (core.Node, error) {
	ns, err := t.nodes(cond, args...)
	if err != nil {
		return core.Node{}, err
	}
	if len(ns) == 0 {
		return core.Node{}, core.ErrNotFound
	}
	return ns[0], nil
}

func (t *tx) NodeByID(id uint64) (core.Node, error) { return t.node(`id = ?`, id) }
func (t *tx) NodeByMachine(m keys.MachinePublic) (core.Node, error) {
	return t.node(`machine_key = ?`, m.String())
}
func (t *tx) NodeByNodeKey(k keys.NodePublic) (core.Node, error) {
	return t.node(`node_key = ?`, k.String())
}
func (t *tx) Nodes() ([]core.Node, error) { return t.nodes(`1`) }

// nodeArgs are n's column values after id, in nodeColumns order.
func nodeArgs(n core.Node) []any {
	eps, _ := json.Marshal(n.Endpoints) // drop: netip.AddrPort marshals as text; cannot fail
	return []any{n.Machine.String(), n.NodeKey.String(), n.DiscoKey.String(), n.Name, string(eps), n.HomeDERP,
		n.Ephemeral, n.AuthKeyID, timeArg(n.Created), timeArg(n.LastSeen), timeArg(n.KeyExpiry), n.NoExpiry, tagsArg(n.Tags),
		listArg(n.AdvertisedRoutes), listArg(n.ApprovedRoutes), hostKeysArg(n.SSHHostKeys)}
}

func (t *tx) InsertNode(n core.Node) (uint64, error) {
	res, err := t.exec("insert node", `INSERT INTO nodes (machine_key, node_key, disco_key, name, endpoints, home_derp, ephemeral,
		auth_key_id, created_at, last_seen, key_expiry, key_expiry_disabled, tags, advertised_routes, approved_routes, ssh_host_keys)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, nodeArgs(n)...)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("sqlite: insert node: last insert id: %w", err)
	}
	return uint64(id), t.insertAddresses(uint64(id), n.Addresses)
}

func (t *tx) insertAddresses(id uint64, addrs []netip.Prefix) error {
	for i, a := range addrs {
		if _, err := t.exec("insert address", `INSERT INTO addresses (addr, node_id, pos) VALUES (?, ?, ?)`, a.String(), id, i); err != nil {
			return err
		}
	}
	return nil
}

func (t *tx) UpdateNode(n core.Node) error {
	err := t.execOne("update node", `UPDATE nodes SET machine_key = ?, node_key = ?, disco_key = ?, name = ?, endpoints = ?,
		home_derp = ?, ephemeral = ?, auth_key_id = ?, created_at = ?, last_seen = ?, key_expiry = ?, key_expiry_disabled = ?, tags = ?,
		advertised_routes = ?, approved_routes = ?, ssh_host_keys = ? WHERE id = ?`,
		append(nodeArgs(n), n.ID)...)
	if err != nil {
		return err
	}
	if _, err := t.exec("delete addresses", `DELETE FROM addresses WHERE node_id = ?`, n.ID); err != nil {
		return err
	}
	return t.insertAddresses(n.ID, n.Addresses)
}

// DeleteNode deletes the node; its addresses go with it (ON DELETE
// CASCADE).
func (t *tx) DeleteNode(id uint64) error {
	return t.execOne("delete node", `DELETE FROM nodes WHERE id = ?`, id)
}

const keyColumns = `id, hash, reusable, ephemeral, used, created_at, expires_at, tags`

func (t *tx) preAuthKeys(cond string, args ...any) ([]core.PreAuthKey, error) {
	var ks []core.PreAuthKey
	err := t.each("pre-auth keys", func(r rows) error {
		var k core.PreAuthKey
		var hash []byte
		var created, expires, tags string
		if err := r.Scan(&k.ID, &hash, &k.Reusable, &k.Ephemeral, &k.Used, &created, &expires, &tags); err != nil {
			return err
		}
		var d decoder
		if len(hash) != len(k.Hash) {
			d.err = fmt.Errorf("hash is %d bytes, want %d", len(hash), len(k.Hash))
		}
		copy(k.Hash[:], hash)
		d.time(&k.Created, sql.NullString{String: created, Valid: true})
		d.time(&k.Expires, sql.NullString{String: expires, Valid: true})
		d.tags(&k.Tags, tags)
		if d.err != nil {
			return fmt.Errorf("pre-auth key %s: %w", k.ID, d.err)
		}
		ks = append(ks, k)
		return nil
	}, `SELECT `+keyColumns+` FROM preauth_keys WHERE `+cond+` ORDER BY created_at, id`, args...)
	return ks, err
}

func (t *tx) PreAuthKey(id string) (core.PreAuthKey, error) {
	ks, err := t.preAuthKeys(`id = ?`, id)
	if err != nil {
		return core.PreAuthKey{}, err
	}
	if len(ks) == 0 {
		return core.PreAuthKey{}, core.ErrNotFound
	}
	return ks[0], nil
}

func (t *tx) PreAuthKeys() ([]core.PreAuthKey, error) { return t.preAuthKeys(`1`) }

// InsertPreAuthKey stores the key's ID and SHA-256 hash; the secret is
// never passed to the store.
func (t *tx) InsertPreAuthKey(k core.PreAuthKey) error {
	_, err := t.exec("insert pre-auth key", `INSERT INTO preauth_keys (`+keyColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		k.ID, k.Hash[:], k.Reusable, k.Ephemeral, k.Used, timeArg(k.Created), timeArg(k.Expires), tagsArg(k.Tags))
	return err
}

func (t *tx) MarkPreAuthKeyUsed(id string) error {
	return t.execOne("mark pre-auth key used", `UPDATE preauth_keys SET used = 1 WHERE id = ?`, id)
}

const apiKeyColumns = `id, hash, created_at, revoked`

func (t *tx) apiKeys(cond string, args ...any) ([]core.APIKey, error) {
	var ks []core.APIKey
	err := t.each("API keys", func(r rows) error {
		var k core.APIKey
		var hash []byte
		var created string
		if err := r.Scan(&k.ID, &hash, &created, &k.Revoked); err != nil {
			return err
		}
		var d decoder
		if len(hash) != len(k.Hash) {
			d.err = fmt.Errorf("hash is %d bytes, want %d", len(hash), len(k.Hash))
		}
		copy(k.Hash[:], hash)
		d.time(&k.Created, sql.NullString{String: created, Valid: true})
		if d.err != nil {
			return fmt.Errorf("API key %s: %w", k.ID, d.err)
		}
		ks = append(ks, k)
		return nil
	}, `SELECT `+apiKeyColumns+` FROM api_keys WHERE `+cond+` ORDER BY created_at, id`, args...)
	return ks, err
}

func (t *tx) APIKey(id string) (core.APIKey, error) {
	ks, err := t.apiKeys(`id = ?`, id)
	if err != nil {
		return core.APIKey{}, err
	}
	if len(ks) == 0 {
		return core.APIKey{}, core.ErrNotFound
	}
	return ks[0], nil
}

func (t *tx) APIKeys() ([]core.APIKey, error) { return t.apiKeys(`1`) }

// InsertAPIKey stores the key's ID and SHA-256 hash; the secret is never
// passed to the store.
func (t *tx) InsertAPIKey(k core.APIKey) error {
	_, err := t.exec("insert API key", `INSERT INTO api_keys (`+apiKeyColumns+`) VALUES (?, ?, ?, ?)`,
		k.ID, k.Hash[:], timeArg(k.Created), k.Revoked)
	return err
}

func (t *tx) RevokeAPIKey(id string) error {
	return t.execOne("revoke API key", `UPDATE api_keys SET revoked = 1 WHERE id = ?`, id)
}

func (t *tx) InsertTelemetry(nodeID uint64, events []core.TelemetryEvent, maxPerNode int) error {
	if len(events) == 0 {
		return nil
	}
	for _, e := range events {
		if _, err := t.exec("insert telemetry",
			`INSERT INTO telemetry_events (node_id, at, received_at, kind, iface, detail, metrics) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			nodeID, timeArg(e.At), timeArg(e.ReceivedAt), e.Kind, e.Interface, e.Detail, metricsArg(e.Metrics)); err != nil {
			return err
		}
	}
	if maxPerNode > 0 {
		if _, err := t.exec("prune telemetry",
			`DELETE FROM telemetry_events WHERE node_id = ? AND id NOT IN (SELECT id FROM telemetry_events WHERE node_id = ? ORDER BY id DESC LIMIT ?)`,
			nodeID, nodeID, maxPerNode); err != nil {
			return err
		}
	}
	return nil
}

func (t *tx) ListTelemetry(filter core.TelemetryFilter) ([]core.TelemetryEvent, error) {
	q := `SELECT id, node_id, at, received_at, kind, iface, detail, metrics FROM telemetry_events WHERE 1`
	var args []any
	if filter.NodeID != 0 {
		q += ` AND node_id = ?`
		args = append(args, filter.NodeID)
	}
	if filter.Kind != "" {
		q += ` AND kind = ?`
		args = append(args, filter.Kind)
	}
	if !filter.Since.IsZero() {
		q += ` AND at >= ?`
		args = append(args, timeArg(filter.Since))
	}
	q += ` ORDER BY at DESC, id DESC`
	if filter.Limit > 0 {
		q += ` LIMIT ?`
		args = append(args, filter.Limit)
	}
	var out []core.TelemetryEvent
	err := t.each("telemetry", func(r rows) error {
		var e core.TelemetryEvent
		var atS, rxS, metricsS string
		if err := r.Scan(&e.ID, &e.NodeID, &atS, &rxS, &e.Kind, &e.Interface, &e.Detail, &metricsS); err != nil {
			return err
		}
		var d decoder
		d.time(&e.At, sql.NullString{String: atS, Valid: true})
		d.time(&e.ReceivedAt, sql.NullString{String: rxS, Valid: true})
		d.metrics(&e.Metrics, metricsS)
		if d.err != nil {
			return d.err
		}
		out = append(out, e)
		return nil
	}, q, args...)
	return out, err
}

func (t *tx) Links() ([]core.Link, error) {
	var ls []core.Link
	byName := map[string]int{}
	err := t.each("links", func(r rows) error {
		var l core.Link
		var pk, prefix, created, inc string
		if err := r.Scan(&l.Name, &pk, &l.URL, &prefix, &created, &l.Pending, &inc, &l.RelayOnly, &l.LANEndpoints); err != nil {
			return err
		}
		var d decoder
		decode(&d, &l.PeerKey, pk)
		decode(&d, &l.Prefix, prefix)
		d.time(&l.Created, sql.NullString{String: created, Valid: true})
		d.incarnation(&l.Incarnation, inc)
		if d.err != nil {
			return fmt.Errorf("link %q: %w", l.Name, d.err)
		}
		byName[l.Name] = len(ls)
		ls = append(ls, l)
		return nil
	}, `SELECT name, peer_key, url, prefix, created_at, pending, incarnation, relay_only, lan_endpoints FROM links ORDER BY name`)
	if err != nil {
		return nil, err
	}
	err = t.each("link exports", func(r rows) error {
		var name, tag string
		if err := r.Scan(&name, &tag); err != nil {
			return err
		}
		ls[byName[name]].Exports = append(ls[byName[name]].Exports, tag)
		return nil
	}, `SELECT link, tag FROM link_exports ORDER BY link, tag`)
	if err != nil {
		return nil, err
	}
	err = t.each("link rules", func(r rows) error {
		var name, src, dst, ports, proto string
		if err := r.Scan(&name, &src, &dst, &ports, &proto); err != nil {
			return err
		}
		var lr core.LinkRule
		var d decoder
		d.tags(&lr.Src, src)
		d.tags(&lr.Dst, dst)
		d.tags(&lr.Ports, ports)
		d.tags(&lr.Proto, proto)
		if d.err != nil {
			return fmt.Errorf("link %q: rule: %w", name, d.err)
		}
		ls[byName[name]].Rules = append(ls[byName[name]].Rules, lr)
		return nil
	}, `SELECT link, src, dst, ports, proto FROM link_rules ORDER BY link, pos`)
	if err != nil {
		return nil, err
	}
	return ls, nil
}

func (t *tx) InsertLink(l core.Link) error {
	if _, err := t.exec("insert link", `INSERT INTO links (name, peer_key, url, prefix, created_at, pending, incarnation, relay_only, lan_endpoints) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		l.Name, l.PeerKey.String(), l.URL, l.Prefix.String(), timeArg(l.Created), l.Pending, incArg(l.Incarnation), l.RelayOnly, l.LANEndpoints); err != nil {
		return err
	}
	return t.insertLinkLists(l)
}

// insertLinkLists stores l's exports and rules.
func (t *tx) insertLinkLists(l core.Link) error {
	for _, tag := range l.Exports {
		if _, err := t.exec("insert link export", `INSERT INTO link_exports (link, tag) VALUES (?, ?)`, l.Name, tag); err != nil {
			return err
		}
	}
	for i, r := range l.Rules {
		if _, err := t.exec("insert link rule", `INSERT INTO link_rules (link, pos, src, dst, ports, proto) VALUES (?, ?, ?, ?, ?, ?)`,
			l.Name, i, listArg(r.Src), listArg(r.Dst), listArg(r.Ports), listArg(r.Proto)); err != nil {
			return err
		}
	}
	return nil
}

func (t *tx) UpdateLink(l core.Link) error {
	err := t.execOne("update link", `UPDATE links SET peer_key = ?, url = ?, prefix = ?, created_at = ?, pending = ?, incarnation = ?, relay_only = ?, lan_endpoints = ? WHERE name = ?`,
		l.PeerKey.String(), l.URL, l.Prefix.String(), timeArg(l.Created), l.Pending, incArg(l.Incarnation), l.RelayOnly, l.LANEndpoints, l.Name)
	if err != nil {
		return err
	}
	for _, q := range []string{`DELETE FROM link_exports WHERE link = ?`, `DELETE FROM link_rules WHERE link = ?`} {
		if _, err := t.exec("update link", q, l.Name); err != nil {
			return err
		}
	}
	return t.insertLinkLists(l)
}

// DeleteLink deletes the link; its exports, rules and imports go with it
// (ON DELETE CASCADE).
func (t *tx) DeleteLink(name string) error {
	return t.execOne("delete link", `DELETE FROM links WHERE name = ?`, name)
}

func (t *tx) LinkImports(name string) (core.LinkImports, error) {
	var im core.LinkImports
	found := false
	err := t.each("link contact", func(r rows) error {
		var at sql.NullString
		if err := r.Scan(&at); err != nil {
			return err
		}
		found = true
		var d decoder
		d.time(&im.Contact, at)
		return d.err
	}, `SELECT last_contact FROM links WHERE name = ?`, name)
	switch {
	case err != nil:
		return core.LinkImports{}, err
	case !found:
		return core.LinkImports{}, core.ErrNotFound
	}
	err = t.each("link imports", func(r rows) error {
		var n wire.LinkNode
		var nk, dk, addr, eps string
		if err := r.Scan(&n.Name, &nk, &dk, &addr, &eps, &n.Online); err != nil {
			return err
		}
		var d decoder
		decode(&d, &n.NodeKey, nk)
		decode(&d, &n.DiscoKey, dk)
		decode(&d, &n.Addr, addr)
		d.endpoints(&n.Endpoints, eps)
		if d.err != nil {
			return fmt.Errorf("link %q: import %q: %w", name, n.Name, d.err)
		}
		im.Nodes = append(im.Nodes, n)
		return nil
	}, `SELECT name, node_key, disco_key, addr, endpoints, online FROM link_imported WHERE link = ? ORDER BY pos`, name)
	if err != nil {
		return core.LinkImports{}, err
	}
	return im, nil
}

func (t *tx) SetLinkImports(name string, im core.LinkImports) error {
	if err := t.SetLinkContact(name, im.Contact); err != nil {
		return err
	}
	if _, err := t.exec("set link imports", `DELETE FROM link_imported WHERE link = ?`, name); err != nil {
		return err
	}
	for i, n := range im.Nodes {
		if _, err := t.exec("set link imports", `INSERT INTO link_imported (link, pos, name, node_key, disco_key, addr, endpoints, online) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			name, i, n.Name, n.NodeKey.String(), n.DiscoKey.String(), n.Addr.String(), listArg(n.Endpoints), n.Online); err != nil {
			return err
		}
	}
	return nil
}

func (t *tx) SetLinkContact(name string, at time.Time) error {
	return t.execOne("set link contact", `UPDATE links SET last_contact = ? WHERE name = ?`, timeArg(at), name)
}

const inviteColumns = `id, hash, name, peer_key, created_at, expires_at, used`

func (t *tx) linkInvites(cond string, args ...any) ([]core.LinkInvite, error) {
	var is []core.LinkInvite
	err := t.each("link invites", func(r rows) error {
		var i core.LinkInvite
		var hash []byte
		var pk, created, expires string
		if err := r.Scan(&i.ID, &hash, &i.Name, &pk, &created, &expires, &i.Used); err != nil {
			return err
		}
		var d decoder
		if len(hash) != len(i.Hash) {
			d.err = fmt.Errorf("hash is %d bytes, want %d", len(hash), len(i.Hash))
		}
		copy(i.Hash[:], hash)
		if pk != "" {
			decode(&d, &i.PeerKey, pk)
		}
		d.time(&i.Created, sql.NullString{String: created, Valid: true})
		d.time(&i.Expires, sql.NullString{String: expires, Valid: true})
		if d.err != nil {
			return fmt.Errorf("link invite %s: %w", i.ID, d.err)
		}
		is = append(is, i)
		return nil
	}, `SELECT `+inviteColumns+` FROM link_invites WHERE `+cond+` ORDER BY created_at, id`, args...)
	return is, err
}

func (t *tx) LinkInvite(id string) (core.LinkInvite, error) {
	is, err := t.linkInvites(`id = ?`, id)
	if err != nil {
		return core.LinkInvite{}, err
	}
	if len(is) == 0 {
		return core.LinkInvite{}, core.ErrNotFound
	}
	return is[0], nil
}

func (t *tx) LinkInvites() ([]core.LinkInvite, error) { return t.linkInvites(`1`) }

// InsertLinkInvite stores the invite's ID and SHA-256 hash; the secret is
// never passed to the store.
func (t *tx) InsertLinkInvite(i core.LinkInvite) error {
	pk := ""
	if !i.PeerKey.IsZero() {
		pk = i.PeerKey.String()
	}
	_, err := t.exec("insert link invite", `INSERT INTO link_invites (`+inviteColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		i.ID, i.Hash[:], i.Name, pk, timeArg(i.Created), timeArg(i.Expires), i.Used)
	return err
}

func (t *tx) MarkLinkInviteUsed(id string) error {
	return t.execOne("mark link invite used", `UPDATE link_invites SET used = 1 WHERE id = ?`, id)
}

func (t *tx) DeleteLinkInvite(id string) error {
	return t.execOne("delete link invite", `DELETE FROM link_invites WHERE id = ?`, id)
}

func (t *tx) LinkTombstones() ([]core.LinkTombstone, error) {
	var ts []core.LinkTombstone
	err := t.each("link tombstones", func(r rows) error {
		var lt core.LinkTombstone
		var inc, pk, removed string
		if err := r.Scan(&inc, &pk, &lt.Name, &removed); err != nil {
			return err
		}
		var d decoder
		d.incarnation(&lt.Incarnation, inc)
		decode(&d, &lt.PeerKey, pk)
		d.time(&lt.Removed, sql.NullString{String: removed, Valid: true})
		if d.err != nil {
			return fmt.Errorf("link tombstone %s: %w", inc, d.err)
		}
		ts = append(ts, lt)
		return nil
	}, `SELECT incarnation, peer_key, name, removed_at FROM link_tombstones ORDER BY removed_at, incarnation, peer_key`)
	return ts, err
}

// InsertLinkTombstone stores a removed link's peer key and incarnation
// (0, a static link's, as ""), replacing the name and removal time of
// one already stored for them.
func (t *tx) InsertLinkTombstone(lt core.LinkTombstone) error {
	_, err := t.exec("insert link tombstone", `INSERT INTO link_tombstones (peer_key, incarnation, name, removed_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (peer_key, incarnation) DO UPDATE SET name = excluded.name, removed_at = excluded.removed_at`,
		lt.PeerKey.String(), incArg(lt.Incarnation), lt.Name, timeArg(lt.Removed))
	return err
}

// DeleteLinkTombstones removes the tombstones removed before t (the
// times are fixed-width text, so they compare as times).
func (t *tx) DeleteLinkTombstones(before time.Time) error {
	_, err := t.exec("delete link tombstones", `DELETE FROM link_tombstones WHERE removed_at < ?`, timeArg(before))
	return err
}

// incArg is a link incarnation column value: 16 hex digits (so all 64
// bits fit and the text sorts as the number), "" for 0 (a static link).
func incArg(inc uint64) string {
	if inc == 0 {
		return ""
	}
	return fmt.Sprintf("%016x", inc)
}

// incarnation decodes an incarnation column ("" = 0).
func (d *decoder) incarnation(p *uint64, s string) {
	if d.err == nil && s != "" {
		*p, d.err = strconv.ParseUint(s, 16, 64)
	}
}

// endpoints decodes an endpoint list column like tags: null or [] = none.
func (d *decoder) endpoints(p *[]netip.AddrPort, s string) {
	if d.json(p, s); len(*p) == 0 {
		*p = nil
	}
}

// Times are stored as fixed-width RFC 3339 text in UTC with nanoseconds,
// so they sort as text and read well in the sqlite3 shell; the zero time
// is NULL. Created and expiry columns are NOT NULL, and the core always
// sets them.
const timeLayout = "2006-01-02T15:04:05.000000000Z"

func timeArg(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UTC().Format(timeLayout)
}

// decoder keeps the first error of a row's column decodes.
type decoder struct{ err error }

func decode[P encoding.TextUnmarshaler](d *decoder, p P, s string) {
	if d.err == nil {
		d.err = p.UnmarshalText([]byte(s))
	}
}

func (d *decoder) json(v any, s string) {
	if d.err == nil {
		d.err = json.Unmarshal([]byte(s), v)
	}
}

// tags decodes a tags column: a JSON array, or null for none (an empty
// array reads as none too).
func (d *decoder) tags(p *[]string, s string) {
	if d.json(p, s); len(*p) == 0 {
		*p = nil
	}
}

// prefixes decodes a prefix list column like tags: null or [] = none.
func (d *decoder) prefixes(p *[]netip.Prefix, s string) {
	if d.json(p, s); len(*p) == 0 {
		*p = nil
	}
}

// metrics decodes a telemetry metrics column: a JSON object, or null for
// none (an empty object reads as none too).
func (d *decoder) metrics(p *map[string]int64, s string) {
	if d.json(p, s); len(*p) == 0 {
		*p = nil
	}
}

// metricsArg is the metrics column value: a JSON object, null for none.
func metricsArg(m map[string]int64) string {
	if len(m) == 0 {
		return "null"
	}
	b, _ := json.Marshal(m) // drop: map[string]int64 always marshals
	return string(b)
}

// tagsArg is the tags column value: a JSON array, null for none.
func tagsArg(tags []string) string { return listArg(tags) }

// hostKeysArg is the ssh_host_keys column value: a JSON array, SQL NULL
// for none (what a row written by v10 SQL holds).
func hostKeysArg(ks []string) any {
	if len(ks) == 0 {
		return nil
	}
	return listArg(ks)
}

// hostKeys decodes the ssh_host_keys column: NULL, null or [] = none.
func (d *decoder) hostKeys(p *[]string, s sql.NullString) {
	if s.Valid {
		d.tags(p, s.String)
	}
}

// listArg is a JSON list column value (tags, routes): null for none.
func listArg[T any](vs []T) string {
	if len(vs) == 0 {
		return "null"
	}
	b, _ := json.Marshal(vs) // drop: strings and netip.Prefix always marshal
	return string(b)
}

func (d *decoder) time(p *time.Time, s sql.NullString) {
	if d.err == nil && s.Valid {
		*p, d.err = time.Parse(timeLayout, s.String)
	}
}

// migrations[i] takes the schema from version i to i+1 (PRAGMA
// user_version). Append only; never edit a released entry.
var migrations = []string{schemaV1, schemaV2, schemaV3, schemaV4, schemaV5, schemaV6, schemaV7, schemaV8, schemaV9, schemaV10, schemaV11}

const schemaV1 = `
CREATE TABLE settings (
	name  TEXT PRIMARY KEY,
	value TEXT NOT NULL
) STRICT;
CREATE TABLE preauth_keys (
	id         TEXT PRIMARY KEY,
	hash       BLOB NOT NULL,            -- SHA-256 of the secret; the secret is never stored
	reusable   INTEGER NOT NULL,
	ephemeral  INTEGER NOT NULL,
	used       INTEGER NOT NULL,
	created_at TEXT NOT NULL,
	expires_at TEXT NOT NULL
) STRICT;
CREATE TABLE nodes (
	id          INTEGER PRIMARY KEY AUTOINCREMENT, -- never reused
	machine_key TEXT NOT NULL UNIQUE,
	node_key    TEXT NOT NULL UNIQUE,
	disco_key   TEXT NOT NULL,
	name        TEXT NOT NULL,
	endpoints   TEXT NOT NULL,                     -- JSON array, in the order the node sent
	ephemeral   INTEGER NOT NULL,
	auth_key_id TEXT NOT NULL,
	created_at  TEXT NOT NULL,
	last_seen   TEXT,
	key_expiry  TEXT                               -- not enforced until plan 3
) STRICT;
CREATE TABLE addresses (
	addr    TEXT PRIMARY KEY,
	node_id INTEGER NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
	pos     INTEGER NOT NULL
) STRICT;
CREATE INDEX addresses_by_node ON addresses (node_id, pos);
`

// schemaV2 (plan 2 phase 3) stores the DERP home region each node reports.
const schemaV2 = `
ALTER TABLE nodes ADD COLUMN home_derp INTEGER NOT NULL DEFAULT 0; -- DERP region ID; 0 = none
`

// schemaV3 (plan 3 phase 1) adds the per-node expiry switch and the admin
// API keys. key_expiry (v1) is enforced from v3 on; a NULL still means
// never, so rows from before do not expire on upgrade.
const schemaV3 = `
ALTER TABLE nodes ADD COLUMN key_expiry_disabled INTEGER NOT NULL DEFAULT 0;
CREATE TABLE api_keys (
	id         TEXT PRIMARY KEY,
	hash       BLOB NOT NULL,            -- SHA-256 of the secret; the secret is never stored
	created_at TEXT NOT NULL,
	revoked    INTEGER NOT NULL
) STRICT;
`

// schemaV4 (plan 3 phase 3) adds ACL tags to nodes and pre-auth keys
// (JSON arrays; 'null' = none, so older rows have none) and the policy
// document (one row; no row = no policy).
const schemaV4 = `
ALTER TABLE nodes ADD COLUMN tags TEXT NOT NULL DEFAULT 'null';
ALTER TABLE preauth_keys ADD COLUMN tags TEXT NOT NULL DEFAULT 'null';
CREATE TABLE policy (
	id  INTEGER PRIMARY KEY CHECK (id = 1),
	doc BLOB NOT NULL -- the document as the admin set it
) STRICT;
`

// schemaV5 (plan 3 phase 6) stores each node's advertised and approved
// subnet routes (JSON arrays of prefixes; 'null' = none).
const schemaV5 = `
ALTER TABLE nodes ADD COLUMN advertised_routes TEXT NOT NULL DEFAULT 'null';
ALTER TABLE nodes ADD COLUMN approved_routes TEXT NOT NULL DEFAULT 'null';
`

// schemaV6 (plan 6 phase 1) stores bounded per-node telemetry events,
// cascaded on node deletion and indexed by (node_id, id) for ring-buffer
// pruning.
const schemaV6 = `
CREATE TABLE telemetry_events (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	node_id     INTEGER NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
	at          TEXT NOT NULL,
	received_at TEXT NOT NULL,
	kind        TEXT NOT NULL,
	iface       TEXT NOT NULL,
	detail      TEXT NOT NULL,
	metrics     TEXT NOT NULL
) STRICT;
CREATE INDEX telemetry_by_node_id ON telemetry_events (node_id, id);
`

// schemaV7 (plan 7 phase 1) stores links to other servers: the link, the
// tags it exports (link_exports) and its rules in order (link_rules;
// selector, port and protocol lists as JSON arrays, 'null' = none), both
// deleted with the link.
const schemaV7 = `
CREATE TABLE links (
	name       TEXT PRIMARY KEY,
	peer_key   TEXT NOT NULL UNIQUE, -- the peer server's machine key
	url        TEXT NOT NULL,
	prefix     TEXT NOT NULL UNIQUE, -- the peer's overlay IPv6 /48
	created_at TEXT NOT NULL
) STRICT;
CREATE TABLE link_exports (
	link TEXT NOT NULL REFERENCES links (name) ON DELETE CASCADE,
	tag  TEXT NOT NULL,
	PRIMARY KEY (link, tag)
) STRICT;
CREATE TABLE link_rules (
	link  TEXT NOT NULL REFERENCES links (name) ON DELETE CASCADE,
	pos   INTEGER NOT NULL,
	src   TEXT NOT NULL,
	dst   TEXT NOT NULL,
	ports TEXT NOT NULL,
	proto TEXT NOT NULL,
	PRIMARY KEY (link, pos)
) STRICT;
`

// schemaV8 (plan 7 phase 2) adds invites and confirmation, persisted
// imports and revocation: a link's state (pending until its peer's key is
// confirmed; links from v7 are static, hence active), incarnation (16 hex
// digits; empty = 0, a static link's) and last contact; the invites (the
// secret's SHA-256 only; an empty peer_key = not bound); the nodes each link
// imported, in order, deleted with the link; and the removed links'
// incarnations, which outlive their links.
const schemaV8 = `
ALTER TABLE links ADD COLUMN pending INTEGER NOT NULL DEFAULT 0;
ALTER TABLE links ADD COLUMN incarnation TEXT NOT NULL DEFAULT '';
ALTER TABLE links ADD COLUMN last_contact TEXT;
CREATE TABLE link_invites (
	id         TEXT PRIMARY KEY,
	hash       BLOB NOT NULL,            -- SHA-256 of the secret; the secret is never stored
	name       TEXT NOT NULL,            -- the link an accept creates
	peer_key   TEXT NOT NULL,            -- the key the invite is bound to; '' = any
	created_at TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	used       INTEGER NOT NULL
) STRICT;
CREATE TABLE link_imported (
	link      TEXT NOT NULL REFERENCES links (name) ON DELETE CASCADE,
	pos       INTEGER NOT NULL,
	name      TEXT NOT NULL,
	node_key  TEXT NOT NULL,
	disco_key TEXT NOT NULL,
	addr      TEXT NOT NULL,
	endpoints TEXT NOT NULL, -- JSON array; 'null' = none
	online    INTEGER NOT NULL,
	PRIMARY KEY (link, pos)
) STRICT;
CREATE TABLE link_tombstones (
	incarnation TEXT PRIMARY KEY CHECK (incarnation <> ''),
	peer_key    TEXT NOT NULL,
	name        TEXT NOT NULL,
	removed_at  TEXT NOT NULL
) STRICT;
`

// schemaV9 (plan 7 Phase 2 review) keys tombstones by peer key and
// incarnation: two links of different peers may have held one
// incarnation (the accepter's comes from the inviter), and a static
// link (an empty incarnation) gets one too, so its peer is answered Unlink.
// SQLite cannot change a primary key in place: the table is rebuilt.
const schemaV9 = `
CREATE TABLE link_tombstones_v9 (
	peer_key    TEXT NOT NULL,
	incarnation TEXT NOT NULL, -- 16 hex digits; '' = 0, a static link's
	name        TEXT NOT NULL,
	removed_at  TEXT NOT NULL,
	PRIMARY KEY (peer_key, incarnation)
) STRICT;
INSERT INTO link_tombstones_v9 (peer_key, incarnation, name, removed_at) SELECT peer_key, incarnation, name, removed_at FROM link_tombstones;
DROP TABLE link_tombstones;
ALTER TABLE link_tombstones_v9 RENAME TO link_tombstones;
`

// schemaV10 (plan 7 Phase 5) adds a link's privacy switches: relay-only
// (no endpoints either way) and LAN endpoints (kept either way).
const schemaV10 = `
ALTER TABLE links ADD COLUMN relay_only INTEGER NOT NULL DEFAULT 0;
ALTER TABLE links ADD COLUMN lan_endpoints INTEGER NOT NULL DEFAULT 0;
`

// schemaV11 (plan 8 Phase 2) stores the SSH host keys each node
// publishes. The column is nullable (NULL = none), so v10 SQL that never
// names it still inserts and reads nodes. Rolling a server back to a
// release before plan 8: first remove the policy's "ssh" section
// (policy set without it), because the older server parses the stored
// policy strictly, refuses the unknown key and then denies all traffic;
// then, with the server stopped, ALTER TABLE nodes DROP COLUMN
// ssh_host_keys; PRAGMA user_version=10 (a version-only reset would make
// the next upgrade's ADD COLUMN fail).
const schemaV11 = `
ALTER TABLE nodes ADD COLUMN ssh_host_keys TEXT; -- JSON array of "TYPE BASE64" keys; NULL = none
`

// migrate applies the pending migrations and records the new version, all
// in one write transaction, so concurrent openers apply each step once.
func migrate(ctx context.Context, c conn, migs []string) error {
	t, err := c.begin(ctx, false)
	if err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	if err := migrateTx(&tx{ctx: ctx, t: t}, migs); err != nil {
		return errors.Join(fmt.Errorf("migrate: %w", err), rollback(t))
	}
	if err := t.commit(); err != nil {
		return fmt.Errorf("migrate: commit: %w", err)
	}
	return nil
}

func migrateTx(t *tx, migs []string) error {
	var version int
	err := t.each("schema version", func(r rows) error { return r.Scan(&version) }, `PRAGMA user_version`)
	if err != nil {
		return err
	}
	if version > len(migs) {
		return fmt.Errorf("database schema version %d is newer than this lochness-server supports (%d)", version, len(migs))
	}
	if version == len(migs) {
		return nil // up to date: write nothing, so opening leaves the file as it was
	}
	for i := version; i < len(migs); i++ {
		if _, err := t.exec("schema change", migs[i]); err != nil {
			return fmt.Errorf("to version %d: %w", i+1, err)
		}
	}
	_, err = t.exec("set schema version", fmt.Sprintf(`PRAGMA user_version = %d`, len(migs)))
	return err
}
