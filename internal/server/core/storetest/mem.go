package storetest

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/server/core"
)

// NewMem returns an in-memory core.Store for tests. Transactions run one
// at a time on a copy of the data, which replaces the data only when an
// Update's fn succeeds.
func NewMem() core.Store { return &memStore{} }

type memStore struct {
	mu     sync.Mutex
	data   memData
	closed bool
}

type memData struct {
	pool      core.Pool
	nodes     []core.Node // ascending ID
	keys      []core.PreAuthKey
	api       []core.APIKey
	telemetry []core.TelemetryEvent // ascending ID
	nextID    uint64
	nextTelID int64
	gen       uint64
	policy    []byte      // nil = none
	links     []core.Link // ascending name
	imports   map[string]core.LinkImports
	invites   []core.LinkInvite
	tombs     []core.LinkTombstone
}

func (d memData) clone() memData {
	d.nodes = slices.Clone(d.nodes)
	for i := range d.nodes {
		d.nodes[i] = cloneNode(d.nodes[i])
	}
	d.keys = slices.Clone(d.keys)
	d.links = slices.Clone(d.links)
	for i := range d.links {
		d.links[i] = cloneLink(d.links[i])
	}
	imports := make(map[string]core.LinkImports, len(d.imports))
	for name, im := range d.imports {
		imports[name] = cloneImports(im)
	}
	d.imports = imports
	d.invites, d.tombs = slices.Clone(d.invites), slices.Clone(d.tombs)
	d.api = slices.Clone(d.api)
	d.telemetry = slices.Clone(d.telemetry)
	for i := range d.telemetry {
		d.telemetry[i] = cloneTelemetry(d.telemetry[i])
	}
	return d
}

func cloneTelemetry(e core.TelemetryEvent) core.TelemetryEvent {
	e.Metrics = maps.Clone(e.Metrics)
	return e
}

func cloneLink(l core.Link) core.Link {
	l.Exports = slices.Clone(l.Exports)
	l.Rules = slices.Clone(l.Rules)
	for i, r := range l.Rules {
		l.Rules[i] = core.LinkRule{Src: slices.Clone(r.Src), Dst: slices.Clone(r.Dst), Ports: slices.Clone(r.Ports), Proto: slices.Clone(r.Proto)}
	}
	return l
}

// cloneImports copies im, reading an empty node list back as nil (as the
// SQLite store does).
func cloneImports(im core.LinkImports) core.LinkImports {
	nodes := im.Nodes
	im.Nodes = nil
	for _, n := range nodes {
		n.Endpoints = slices.Clone(n.Endpoints)
		if len(n.Endpoints) == 0 {
			n.Endpoints = nil
		}
		im.Nodes = append(im.Nodes, n)
	}
	return im
}

func cloneNode(n core.Node) core.Node {
	n.Addresses, n.Endpoints, n.Tags = slices.Clone(n.Addresses), slices.Clone(n.Endpoints), slices.Clone(n.Tags)
	n.AdvertisedRoutes, n.ApprovedRoutes = slices.Clone(n.AdvertisedRoutes), slices.Clone(n.ApprovedRoutes)
	n.SSHHostKeys = slices.Clone(n.SSHHostKeys)
	return n
}

var errClosed = errors.New("storetest: store is closed")

func (s *memStore) Update(ctx context.Context, fn func(core.Tx) error) error {
	return s.run(ctx, true, fn)
}

func (s *memStore) View(ctx context.Context, fn func(core.Tx) error) error {
	return s.run(ctx, false, fn)
}

func (s *memStore) run(ctx context.Context, commit bool, fn func(core.Tx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	tx := &memTx{d: s.data.clone()}
	if err := fn(tx); err != nil {
		return err
	}
	if commit {
		s.data = tx.d
	}
	return nil
}

func (s *memStore) Generation(ctx context.Context) (gen uint64, err error) {
	err = s.run(ctx, false, func(core.Tx) error {
		gen = s.data.gen
		return nil
	})
	return gen, err
}

func (s *memStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

type memTx struct{ d memData }

func (t *memTx) Pool() (core.Pool, error) { return t.d.pool, nil }

func (t *memTx) BumpGeneration() error {
	t.d.gen++
	return nil
}

func (t *memTx) Policy() ([]byte, error) {
	if t.d.policy == nil {
		return nil, core.ErrNotFound
	}
	return slices.Clone(t.d.policy), nil
}

func (t *memTx) SetPolicy(doc []byte) error {
	t.d.policy = append([]byte{}, doc...)
	return nil
}

func (t *memTx) SetPool(p core.Pool) error {
	t.d.pool = p
	return nil
}

func (t *memTx) find(match func(core.Node) bool) (core.Node, error) {
	if i := slices.IndexFunc(t.d.nodes, match); i >= 0 {
		return cloneNode(t.d.nodes[i]), nil
	}
	return core.Node{}, core.ErrNotFound
}

func (t *memTx) NodeByID(id uint64) (core.Node, error) {
	return t.find(func(n core.Node) bool { return n.ID == id })
}

func (t *memTx) NodeByMachine(m keys.MachinePublic) (core.Node, error) {
	return t.find(func(n core.Node) bool { return n.Machine == m })
}

func (t *memTx) NodeByNodeKey(k keys.NodePublic) (core.Node, error) {
	return t.find(func(n core.Node) bool { return n.NodeKey == k })
}

func (t *memTx) Nodes() ([]core.Node, error) { return t.d.clone().nodes, nil }

// conflict reports whether n shares a unique field with a stored node
// other than n.ID.
func (t *memTx) conflict(n core.Node) error {
	for _, o := range t.d.nodes {
		if o.ID == n.ID {
			continue
		}
		if o.Machine == n.Machine || o.NodeKey == n.NodeKey ||
			slices.ContainsFunc(n.Addresses, func(a netip.Prefix) bool { return slices.Contains(o.Addresses, a) }) {
			return fmt.Errorf("storetest: node %d conflicts with node %d", n.ID, o.ID)
		}
	}
	return nil
}

func (t *memTx) InsertNode(n core.Node) (uint64, error) {
	n.ID = 0
	if err := t.conflict(n); err != nil {
		return 0, err
	}
	t.d.nextID++
	n.ID = t.d.nextID
	t.d.nodes = append(t.d.nodes, cloneNode(n))
	return n.ID, nil
}

func (t *memTx) index(id uint64) (int, error) {
	if i := slices.IndexFunc(t.d.nodes, func(n core.Node) bool { return n.ID == id }); i >= 0 {
		return i, nil
	}
	return 0, core.ErrNotFound
}

func (t *memTx) UpdateNode(n core.Node) error {
	i, err := t.index(n.ID)
	if err != nil {
		return err
	}
	if err := t.conflict(n); err != nil {
		return err
	}
	t.d.nodes[i] = cloneNode(n)
	return nil
}

func (t *memTx) DeleteNode(id uint64) error {
	i, err := t.index(id)
	if err != nil {
		return err
	}
	t.d.nodes = slices.Delete(t.d.nodes, i, i+1)
	t.d.telemetry = slices.DeleteFunc(t.d.telemetry, func(e core.TelemetryEvent) bool {
		return e.NodeID == id
	})
	return nil
}

func (t *memTx) keyIndex(id string) int {
	return slices.IndexFunc(t.d.keys, func(k core.PreAuthKey) bool { return k.ID == id })
}

func (t *memTx) PreAuthKey(id string) (core.PreAuthKey, error) {
	if i := t.keyIndex(id); i >= 0 {
		k := t.d.keys[i]
		k.Tags = slices.Clone(k.Tags)
		return k, nil
	}
	return core.PreAuthKey{}, core.ErrNotFound
}

func (t *memTx) PreAuthKeys() ([]core.PreAuthKey, error) {
	ks := slices.Clone(t.d.keys)
	for i := range ks {
		ks[i].Tags = slices.Clone(ks[i].Tags)
	}
	slices.SortStableFunc(ks, func(a, b core.PreAuthKey) int {
		return cmp.Or(a.Created.Compare(b.Created), cmp.Compare(a.ID, b.ID))
	})
	return ks, nil
}

func (t *memTx) InsertPreAuthKey(k core.PreAuthKey) error {
	if t.keyIndex(k.ID) >= 0 {
		return fmt.Errorf("storetest: pre-auth key %s exists", k.ID)
	}
	k.Tags = slices.Clone(k.Tags)
	t.d.keys = append(t.d.keys, k)
	return nil
}

func (t *memTx) MarkPreAuthKeyUsed(id string) error {
	i := t.keyIndex(id)
	if i < 0 {
		return core.ErrNotFound
	}
	t.d.keys[i].Used = true
	return nil
}

func (t *memTx) apiIndex(id string) int {
	return slices.IndexFunc(t.d.api, func(k core.APIKey) bool { return k.ID == id })
}

func (t *memTx) APIKey(id string) (core.APIKey, error) {
	if i := t.apiIndex(id); i >= 0 {
		return t.d.api[i], nil
	}
	return core.APIKey{}, core.ErrNotFound
}

func (t *memTx) APIKeys() ([]core.APIKey, error) {
	ks := slices.Clone(t.d.api)
	slices.SortStableFunc(ks, func(a, b core.APIKey) int {
		return cmp.Or(a.Created.Compare(b.Created), cmp.Compare(a.ID, b.ID))
	})
	return ks, nil
}

func (t *memTx) InsertAPIKey(k core.APIKey) error {
	if t.apiIndex(k.ID) >= 0 {
		return fmt.Errorf("storetest: API key %s exists", k.ID)
	}
	t.d.api = append(t.d.api, k)
	return nil
}

func (t *memTx) RevokeAPIKey(id string) error {
	i := t.apiIndex(id)
	if i < 0 {
		return core.ErrNotFound
	}
	t.d.api[i].Revoked = true
	return nil
}

func (t *memTx) InsertTelemetry(nodeID uint64, events []core.TelemetryEvent, maxPerNode int) error {
	if len(events) == 0 {
		return nil
	}
	if _, err := t.index(nodeID); err != nil {
		return fmt.Errorf("storetest: telemetry: node %d: %w", nodeID, err)
	}
	for _, e := range events {
		t.d.nextTelID++
		ev := cloneTelemetry(e)
		ev.ID = t.d.nextTelID
		ev.NodeID = nodeID
		if len(ev.Metrics) == 0 {
			ev.Metrics = nil
		}
		t.d.telemetry = append(t.d.telemetry, ev)
	}
	if maxPerNode > 0 {
		var count int
		for _, e := range t.d.telemetry {
			if e.NodeID == nodeID {
				count++
			}
		}
		if excess := count - maxPerNode; excess > 0 {
			t.d.telemetry = slices.DeleteFunc(t.d.telemetry, func(e core.TelemetryEvent) bool {
				if e.NodeID == nodeID && excess > 0 {
					excess--
					return true
				}
				return false
			})
		}
	}
	return nil
}

func (t *memTx) ListTelemetry(filter core.TelemetryFilter) ([]core.TelemetryEvent, error) {
	var out []core.TelemetryEvent
	for _, e := range t.d.telemetry {
		if filter.NodeID != 0 && e.NodeID != filter.NodeID {
			continue
		}
		if filter.Kind != "" && e.Kind != filter.Kind {
			continue
		}
		if !filter.Since.IsZero() && e.At.Before(filter.Since) {
			continue
		}
		out = append(out, cloneTelemetry(e))
	}
	slices.SortStableFunc(out, func(a, b core.TelemetryEvent) int {
		return cmp.Or(b.At.Compare(a.At), cmp.Compare(b.ID, a.ID))
	})
	if filter.Limit > 0 && len(out) > filter.Limit {
		out = out[:filter.Limit]
	}
	return out, nil
}

func (t *memTx) Links() ([]core.Link, error) { return t.d.clone().links, nil }

// linkConflict reports whether l shares its name (unless self), peer key
// or prefix with a stored link, or repeats an export tag.
func (t *memTx) linkConflict(l core.Link, self bool) error {
	for _, o := range t.d.links {
		if o.Name == l.Name && self {
			continue
		}
		if o.Name == l.Name || o.PeerKey == l.PeerKey || o.Prefix == l.Prefix {
			return fmt.Errorf("storetest: link %q conflicts with link %q", l.Name, o.Name)
		}
	}
	if len(slices.Compact(slices.Sorted(slices.Values(l.Exports)))) != len(l.Exports) {
		return fmt.Errorf("storetest: link %q exports a tag twice", l.Name) // as SQLite's primary key
	}
	return nil
}

func (t *memTx) InsertLink(l core.Link) error {
	if err := t.linkConflict(l, false); err != nil {
		return err
	}
	t.d.links = append(t.d.links, normLink(cloneLink(l)))
	slices.SortFunc(t.d.links, func(a, b core.Link) int { return cmp.Compare(a.Name, b.Name) })
	return nil
}

func (t *memTx) linkIndex(name string) (int, error) {
	if i := slices.IndexFunc(t.d.links, func(l core.Link) bool { return l.Name == name }); i >= 0 {
		return i, nil
	}
	return 0, core.ErrNotFound
}

func (t *memTx) UpdateLink(l core.Link) error {
	i, err := t.linkIndex(l.Name)
	if err != nil {
		return err
	}
	if err := t.linkConflict(l, true); err != nil {
		return err
	}
	t.d.links[i] = normLink(cloneLink(l))
	return nil
}

func (t *memTx) DeleteLink(name string) error {
	i, err := t.linkIndex(name)
	if err != nil {
		return err
	}
	t.d.links = slices.Delete(t.d.links, i, i+1)
	delete(t.d.imports, name)
	return nil
}

func (t *memTx) LinkImports(name string) (core.LinkImports, error) {
	if _, err := t.linkIndex(name); err != nil {
		return core.LinkImports{}, err
	}
	return cloneImports(t.d.imports[name]), nil
}

func (t *memTx) SetLinkImports(name string, im core.LinkImports) error {
	if _, err := t.linkIndex(name); err != nil {
		return err
	}
	t.d.imports[name] = cloneImports(im)
	return nil
}

func (t *memTx) SetLinkContact(name string, at time.Time) error {
	if _, err := t.linkIndex(name); err != nil {
		return err
	}
	im := t.d.imports[name]
	im.Contact = at
	t.d.imports[name] = im
	return nil
}

func (t *memTx) inviteIndex(id string) int {
	return slices.IndexFunc(t.d.invites, func(i core.LinkInvite) bool { return i.ID == id })
}

func (t *memTx) LinkInvite(id string) (core.LinkInvite, error) {
	if i := t.inviteIndex(id); i >= 0 {
		return t.d.invites[i], nil
	}
	return core.LinkInvite{}, core.ErrNotFound
}

func (t *memTx) LinkInvites() ([]core.LinkInvite, error) {
	is := slices.Clone(t.d.invites)
	slices.SortStableFunc(is, func(a, b core.LinkInvite) int { return cmp.Or(a.Created.Compare(b.Created), cmp.Compare(a.ID, b.ID)) })
	return is, nil
}

func (t *memTx) InsertLinkInvite(i core.LinkInvite) error {
	if t.inviteIndex(i.ID) >= 0 {
		return fmt.Errorf("storetest: link invite %s exists", i.ID)
	}
	t.d.invites = append(t.d.invites, i)
	return nil
}

func (t *memTx) MarkLinkInviteUsed(id string) error {
	i := t.inviteIndex(id)
	if i < 0 {
		return core.ErrNotFound
	}
	t.d.invites[i].Used = true
	return nil
}

func (t *memTx) DeleteLinkInvite(id string) error {
	i := t.inviteIndex(id)
	if i < 0 {
		return core.ErrNotFound
	}
	t.d.invites = slices.Delete(t.d.invites, i, i+1)
	return nil
}

func (t *memTx) LinkTombstones() ([]core.LinkTombstone, error) {
	ts := slices.Clone(t.d.tombs)
	slices.SortStableFunc(ts, func(a, b core.LinkTombstone) int {
		return cmp.Or(a.Removed.Compare(b.Removed), cmp.Compare(a.Incarnation, b.Incarnation), cmp.Compare(a.PeerKey.String(), b.PeerKey.String()))
	})
	return ts, nil
}

func (t *memTx) InsertLinkTombstone(ts core.LinkTombstone) error {
	if i := slices.IndexFunc(t.d.tombs, func(o core.LinkTombstone) bool { return o.PeerKey == ts.PeerKey && o.Incarnation == ts.Incarnation }); i >= 0 {
		t.d.tombs[i] = ts
		return nil
	}
	t.d.tombs = append(t.d.tombs, ts)
	return nil
}

func (t *memTx) DeleteLinkTombstones(before time.Time) error {
	t.d.tombs = slices.DeleteFunc(t.d.tombs, func(o core.LinkTombstone) bool { return o.Removed.Before(before) })
	return nil
}

// normLink reads back empty lists as nil, as the SQLite store does.
func normLink(l core.Link) core.Link {
	if len(l.Exports) == 0 {
		l.Exports = nil
	}
	if len(l.Rules) == 0 {
		l.Rules = nil
	}
	for i, r := range l.Rules {
		for _, p := range []*[]string{&r.Src, &r.Dst, &r.Ports, &r.Proto} {
			if len(*p) == 0 {
				*p = nil
			}
		}
		l.Rules[i] = r
	}
	return l
}
