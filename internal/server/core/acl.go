package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/netaddr"
	"github.com/ryanthedev/lochness/internal/server/core/policy"
)

// ErrInvalidPolicy: a policy document (or node tags) the policy rules
// refuse; the error text names the field.
var ErrInvalidPolicy = errors.New("invalid policy")

// denyAll is what a stored policy that no longer parses compiles to: a
// policy without rules, so nothing is allowed (never fail open).
var denyAll = &policy.Policy{}

// parsedPolicy is the last stored document parsed, so netmap builds parse
// a policy only when it changed.
type parsedPolicy struct {
	doc []byte
	p   *policy.Policy // denyAll when doc did not parse
}

// CheckPolicy reports whether doc is a valid policy document
// (ErrInvalidPolicy, naming the field, if not). It stores nothing.
func CheckPolicy(doc []byte) error {
	_, err := parsePolicy(doc)
	return err
}

// PolicyWarnings are what a valid policy doc may not mean (a literal
// default route destination: policy.Policy.Warnings), for policy check
// and set to print; none for an invalid doc.
func PolicyWarnings(doc []byte) []string {
	p, err := policy.Parse(doc)
	if err != nil {
		return nil
	}
	return p.Warnings()
}

// PolicyLinkWarnings are what a valid policy doc may not mean next to
// the stored links (a literal prefix overlapping a linked /48:
// policy.Policy.LinkWarnings), for policy check and set to print; none
// for an invalid doc or without links.
func (s *Service) PolicyLinkWarnings(ctx context.Context, doc []byte) ([]string, error) {
	p, err := policy.Parse(doc)
	if err != nil {
		return nil, nil
	}
	var t policy.Tailnet
	err = s.store.View(ctx, func(tx Tx) error {
		links, err := tx.Links()
		if err != nil {
			return err
		}
		pool, err := tx.Pool()
		t = s.tailnet(pool, links)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("core: policy link warnings: %w", err)
	}
	return p.LinkWarnings(t.Links), nil
}

func parsePolicy(doc []byte) (*policy.Policy, error) {
	p, err := policy.Parse(doc)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPolicy, err)
	}
	return p, nil
}

// PolicySet is what SetPolicy reports besides success.
type PolicySet struct {
	// AllowsNothing: the policy now in force accepts no packet at any of
	// the registered nodes (policy.Resolved.AllowsNothing): every node is
	// cut off from every other until an allowing policy is set.
	AllowsNothing bool
}

// SetPolicy replaces the ACL policy with doc, kept as given (comments and
// layout included), and bumps the store generation, so a server in
// another process picks it up; every stream here gets a fresh netmap. An
// invalid doc is refused (ErrInvalidPolicy) and the policy in force stays.
func (s *Service) SetPolicy(ctx context.Context, doc []byte) (PolicySet, error) {
	p, err := parsePolicy(doc)
	if err != nil {
		return PolicySet{}, err
	}
	var out PolicySet
	err = s.store.Update(ctx, func(tx Tx) error {
		nodes, err := tx.Nodes()
		if err != nil {
			return err
		}
		pool, err := tx.Pool()
		if err != nil {
			return err
		}
		links, err := tx.Links()
		if err != nil {
			return err
		}
		now := s.clock.Now()
		r, err := policy.Resolve(p, policyNodes(nodes, now, primaryRoutes(nodes, pool, now)), s.tailnet(pool, links)) // p was parsed: no error
		if err == nil {
			if id, c, over := r.Overflow(); over {
				return fmt.Errorf("%w: at node %d it would have %s; use fewer port entries, narrower destinations or fewer rules from large source groups",
					ErrInvalidPolicy, id, c.DroppedText())
			}
		}
		out.AllowsNothing = err == nil && r.AllowsNothing()
		return errors.Join(err, tx.SetPolicy(doc), tx.BumpGeneration())
	})
	switch {
	case errors.Is(err, ErrInvalidPolicy): // over the filter budget: named as the parse errors are
		return PolicySet{}, err
	case err != nil:
		return PolicySet{}, fmt.Errorf("core: set policy: %w", err)
	}
	s.logf("policy set: %d groups, %d rules (%d bytes)", len(p.Groups), len(p.Rules), len(doc))
	if out.AllowsNothing {
		s.logf("policy set: it allows no traffic between the registered nodes")
	}
	s.notify.NotifyAll()
	return out, nil
}

// Policy returns the policy document as it was set, or ErrNotFound when
// none is (every node may then reach every other).
func (s *Service) Policy(ctx context.Context) (doc []byte, err error) {
	err = s.store.View(ctx, func(tx Tx) error {
		doc, err = tx.Policy()
		return err
	})
	switch {
	case errors.Is(err, ErrNotFound):
		return nil, ErrNotFound
	case err != nil:
		return nil, fmt.Errorf("core: policy: %w", err)
	}
	return doc, nil
}

// SetNodeTags replaces node id's ACL tags (ErrNotFound if there is no such
// node; ErrInvalidPolicy for a bad tag) and bumps the store generation.
// Every stream gets a fresh netmap, since tags decide who sees whom.
func (s *Service) SetNodeTags(ctx context.Context, id uint64, tags []string) error {
	tags, err := policy.CheckTags(tags)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidPolicy, err)
	}
	err = s.store.Update(ctx, func(tx Tx) error {
		n, err := tx.NodeByID(id)
		if err != nil {
			return err
		}
		n.Tags = tags
		return errors.Join(tx.UpdateNode(n), tx.BumpGeneration())
	})
	if err != nil {
		return fmt.Errorf("core: set tags of node %d: %w", id, err)
	}
	s.logf("node %d: tags %v", id, tags)
	s.notify.NotifyAll()
	return nil
}

// loadPolicy returns the policy in force in tx: nil for none, denyAll
// when the stored document does not parse (logged through a throttle
// until one does again). A store failure is returned, so the caller fails
// rather than serve a netmap without its policy.
func (s *Service) loadPolicy(tx Tx) (*policy.Policy, error) {
	doc, err := tx.Policy()
	switch {
	case errors.Is(err, ErrNotFound):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("reading the policy: %w", err)
	}
	if c := s.policy.Load(); c != nil && bytes.Equal(c.doc, doc) {
		return c.p, nil
	}
	p, perr := policy.Parse(doc)
	if perr != nil {
		if n, log := s.policyFails.Fail(); log {
			s.logf("core: the stored policy (%d bytes) does not parse, so every node is denied everything until a valid one is set: %v (failure %d)", len(doc), perr, n)
		}
		p = denyAll
	} else if n := s.policyFails.Recover(); n > 0 {
		s.logf("core: the stored policy parses again after %d failures", n)
	}
	s.policy.Store(&parsedPolicy{doc: doc, p: p})
	return p, nil
}

// resolveTx resolves the policy in force in tx against the nodes not
// expired at now, with their primary routes prim, in the tailnet of
// pool with tx's links (returned too): the one path every netmap build
// takes.
func (s *Service) resolveTx(tx Tx, nodes []Node, pool Pool, now time.Time, prim map[uint64][]netip.Prefix) (*policy.Resolved, []Link, error) {
	p, err := s.loadPolicy(tx)
	if err != nil {
		return nil, nil, err
	}
	links, err := tx.Links()
	if err != nil {
		return nil, nil, fmt.Errorf("reading the links: %w", err)
	}
	pn := policyNodes(nodes, now, prim)
	// p was parsed (or is denyAll), so Resolve has nothing to refuse; an
	// error would fail the build, never serve a netmap without its policy.
	r, err := policy.Resolve(p, pn, s.tailnet(pool, links))
	return r, links, err
}

// aclFor is node id's part of acl. Rules it drops for the netmap's
// filter budget (policy.Compiled.Dropped: denied, never allowed) are
// logged through a throttle: SetPolicy refuses such a policy, but a
// later route approval or address change can still push a node over.
func (s *Service) aclFor(acl *policy.Resolved, id uint64) policy.Compiled {
	c := acl.For(id)
	if c.Dropped > 0 {
		if n, log := s.filterBudget.Fail(); log {
			s.logf("core: node %d: %s, so what they allow is denied (failure %d)", id, c.DroppedText(), n)
		}
	}
	return c
}

// policyNodes is the nodes not expired at now, as the policy sees them:
// with their primary routes (prim), which filter destinations include;
// the default routes among them are the node's exit offer (Exit), never
// a route a literal prefix compiles to.
func policyNodes(nodes []Node, now time.Time, prim map[uint64][]netip.Prefix) []policy.Node {
	pn := make([]policy.Node, 0, len(nodes))
	for _, n := range nodes {
		if !n.Expired(now) {
			routes := slices.DeleteFunc(slices.Clone(prim[n.ID]), netaddr.IsDefaultRoute)
			pn = append(pn, policy.Node{ID: n.ID, Tags: n.Tags, Addresses: n.Addresses, Routes: routes, Exit: netaddr.HasExitOffer(prim[n.ID])})
		}
	}
	return pn
}

// aclFingerprint sums what decides the compiled policy and the routes
// besides the node set: the document (or its absence), every node's tags
// and its advertised and approved routes, and every link (peer key,
// prefix, incarnation, state, exports and rules). Run's reload pushes fresh netmaps when it
// changes (a policy, tags, a route approval or a link set by another
// process).
func aclFingerprint(doc []byte, hasDoc bool, nodes []Node, links []Link) [sha256.Size]byte {
	h := sha256.New()
	var b [8]byte
	put := func(v uint64) {
		binary.BigEndian.PutUint64(b[:], v)
		h.Write(b[:]) // drop: a hash.Hash never fails to write
	}
	if hasDoc {
		put(uint64(len(doc)) + 1)
		h.Write(doc) // drop: a hash.Hash never fails to write
	} else {
		put(0)
	}
	for _, n := range nodes {
		put(n.ID)
		put(uint64(len(n.Tags)))
		for _, t := range n.Tags {
			put(uint64(len(t)))
			h.Write([]byte(t)) // drop: a hash.Hash never fails to write
		}
		for _, rs := range [][]netip.Prefix{n.AdvertisedRoutes, n.ApprovedRoutes} {
			put(uint64(len(rs)))
			for _, p := range rs {
				b, _ := p.MarshalBinary() // drop: a prefix always marshals
				put(uint64(len(b)))
				h.Write(b) // drop: a hash.Hash never fails to write
			}
		}
	}
	str := func(v string) {
		put(uint64(len(v)))
		h.Write([]byte(v)) // drop: a hash.Hash never fails to write
	}
	strs := func(vs []string) {
		put(uint64(len(vs)))
		for _, v := range vs {
			str(v)
		}
	}
	put(uint64(len(links)))
	for _, l := range links {
		str(l.Name)
		str(l.PeerKey.String())
		str(l.Prefix.String())
		put(l.Incarnation)
		put(map[bool]uint64{true: 1}[l.Pending])
		put(map[bool]uint64{true: 1}[l.RelayOnly])
		put(map[bool]uint64{true: 1}[l.LANEndpoints])
		strs(l.Exports)
		put(uint64(len(l.Rules)))
		for _, r := range l.Rules {
			strs(r.Src)
			strs(r.Dst)
			strs(r.Ports)
			strs(r.Proto)
		}
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return sum
}
