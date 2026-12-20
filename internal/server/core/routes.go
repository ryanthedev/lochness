package core

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/netaddr"
)

// ErrInvalidRoute: a route an admin may not approve (refused by
// netaddr.ValidateAdvertisedRoute, or not advertised by the node), or
// revoke (not approved); the error text says why.
var ErrInvalidRoute = errors.New("invalid route")

// RouteState is one route of a node as routes list shows it.
type RouteState struct {
	Prefix     netip.Prefix
	Advertised bool   // the node offers it now
	Approved   bool   // an admin approved it
	Primary    bool   // served: approved, advertised, allowed, and this node is its primary
	Refused    string // why the server refuses it ("" = it does not)
}

// NodeRoutes is one node's routes, by prefix.
type NodeRoutes struct {
	ID      uint64
	Name    string
	Expired bool // the node key expired, so none of its routes is primary
	Routes  []RouteState
}

// routeRefusal is why the server refuses p, one of the routes a node
// advertises (adv, its whole advertisement), for any node of pool: the
// netaddr rule against the overlay prefixes and the DNS address, which
// takes 0.0.0.0/0 and ::/0 only together, as the node's exit offer
// (plan 3 phase 7).
func routeRefusal(p netip.Prefix, adv []netip.Prefix, pool Pool) error {
	return netaddr.ValidateOfferedRoute(p, adv, []netip.Prefix{pool.IPv4, pool.IPv6}, pool.DNSAddr)
}

// primaryRoutes is the one place routes are served from: for each node
// of the snapshot, the routes it forwards for the tailnet at now. A route
// is served while it is approved and advertised, passes routeRefusal now
// (a DNS address picked after the approval refuses it then) and its node
// has not expired; when several nodes serve the same prefix, the lowest
// ID is its primary (overlapping but different prefixes all stay, and
// the longest match wins at the peers). Computed once per snapshot.
//
// The default routes are the exit offer: served only as a pair (both
// approved and both advertised), and by every node that offers them,
// since each exit node is a separate choice at its clients.
func primaryRoutes(nodes []Node, pool Pool, now time.Time) map[uint64][]netip.Prefix {
	owner := map[netip.Prefix]uint64{}
	for _, n := range nodes { // ascending ID: the first owner stays
		if n.Expired(now) {
			continue
		}
		for _, p := range n.ApprovedRoutes {
			if _, taken := owner[p]; !taken && !netaddr.IsDefaultRoute(p) && slices.Contains(n.AdvertisedRoutes, p) && routeRefusal(p, n.AdvertisedRoutes, pool) == nil {
				owner[p] = n.ID
			}
		}
	}
	out := make(map[uint64][]netip.Prefix)
	for _, n := range nodes {
		exit := !n.Expired(now) && netaddr.HasExitOffer(n.ApprovedRoutes) && netaddr.HasExitOffer(n.AdvertisedRoutes)
		for _, p := range n.ApprovedRoutes {
			if id, ok := owner[p]; ok && id == n.ID || exit && netaddr.IsDefaultRoute(p) {
				out[n.ID] = append(out[n.ID], p)
			}
		}
	}
	return out
}

// normRoutes is ps sorted and without duplicates (nil for none), as the
// store keeps route lists.
func normRoutes(ps []netip.Prefix) []netip.Prefix {
	if len(ps) == 0 {
		return nil
	}
	out := slices.Clone(ps)
	slices.SortFunc(out, comparePrefix)
	return slices.Compact(out)
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

// ListRoutes returns every node that advertises or has approved routes,
// in ID order, each route with its state.
func (s *Service) ListRoutes(ctx context.Context) (out []NodeRoutes, err error) {
	err = s.store.View(ctx, func(tx Tx) error {
		nodes, err := tx.Nodes()
		if err != nil {
			return err
		}
		pool, err := tx.Pool()
		if err != nil {
			return err
		}
		now := s.clock.Now()
		prim := primaryRoutes(nodes, pool, now)
		for _, n := range nodes {
			all := normRoutes(slices.Concat(n.AdvertisedRoutes, n.ApprovedRoutes))
			if len(all) == 0 {
				continue
			}
			nr := NodeRoutes{ID: n.ID, Name: n.Name, Expired: n.Expired(now)}
			for _, p := range all {
				st := RouteState{Prefix: p, Advertised: slices.Contains(n.AdvertisedRoutes, p), Approved: slices.Contains(n.ApprovedRoutes, p),
					Primary: slices.Contains(prim[n.ID], p)}
				if err := routeRefusal(p, n.AdvertisedRoutes, pool); err != nil {
					st.Refused = err.Error()
				}
				nr.Routes = append(nr.Routes, st)
			}
			out = append(out, nr)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("core: list routes: %w", err)
	}
	return out, nil
}

// ApproveRoutes approves routes for node id: each must be one the node
// advertises now and the server does not refuse (ErrInvalidRoute names
// the first that is not; nothing is stored then). Approving an approved
// route is a no-op. The store generation is bumped and every stream gets
// a fresh netmap. Either default route approves the node's exit offer:
// both of them, which it must advertise together.
func (s *Service) ApproveRoutes(ctx context.Context, id uint64, routes []netip.Prefix) error {
	return s.changeRoutes(ctx, id, "approve", routes, func(n *Node, pool Pool, p netip.Prefix) error {
		if err := routeRefusal(p, n.AdvertisedRoutes, pool); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidRoute, err)
		}
		if !slices.Contains(n.AdvertisedRoutes, p) {
			return fmt.Errorf("%w: node %d does not advertise %s", ErrInvalidRoute, n.ID, p)
		}
		n.ApprovedRoutes = append(n.ApprovedRoutes, exitPair(p)...)
		return nil
	})
}

// exitPair is p, or both default routes for either one (the exit offer
// is approved and revoked as one).
func exitPair(p netip.Prefix) []netip.Prefix {
	if netaddr.IsDefaultRoute(p) {
		return []netip.Prefix{netaddr.DefaultRouteV4, netaddr.DefaultRouteV6}
	}
	return []netip.Prefix{p}
}

// RevokeRoutes withdraws the approval of routes for node id; each must be
// approved (ErrInvalidRoute otherwise, nothing stored). Peers stop
// routing them with the next netmap. Either default route revokes the
// exit offer whole.
func (s *Service) RevokeRoutes(ctx context.Context, id uint64, routes []netip.Prefix) error {
	return s.changeRoutes(ctx, id, "revoke", routes, func(n *Node, _ Pool, p netip.Prefix) error {
		if !slices.Contains(n.ApprovedRoutes, p) {
			return fmt.Errorf("%w: %s is not approved for node %d", ErrInvalidRoute, p, n.ID)
		}
		n.ApprovedRoutes = slices.DeleteFunc(n.ApprovedRoutes, func(a netip.Prefix) bool { return slices.Contains(exitPair(p), a) })
		return nil
	})
}

// changeRoutes applies change to node id for each route in one
// transaction with a generation bump, then pushes every netmap.
func (s *Service) changeRoutes(ctx context.Context, id uint64, what string, routes []netip.Prefix, change func(*Node, Pool, netip.Prefix) error) error {
	if len(routes) == 0 {
		return fmt.Errorf("core: %s routes of node %d: %w: no routes given", what, id, ErrInvalidRoute)
	}
	var after []netip.Prefix
	err := s.store.Update(ctx, func(tx Tx) error {
		n, err := tx.NodeByID(id)
		if err != nil {
			return err
		}
		pool, err := tx.Pool()
		if err != nil {
			return err
		}
		// Both default routes given are one exit offer: changed once (a
		// revoke of the second would find it gone with the first).
		asked := normRoutes(routes)
		if slices.Contains(asked, netaddr.DefaultRouteV4) {
			asked = slices.DeleteFunc(asked, func(p netip.Prefix) bool { return p == netaddr.DefaultRouteV6 })
		}
		if what == "approve" {
			if err := refuseLinked(tx, asked); err != nil {
				return err
			}
		}
		for _, p := range asked {
			if err := change(&n, pool, p); err != nil {
				return err
			}
		}
		n.ApprovedRoutes = normRoutes(n.ApprovedRoutes)
		after = n.ApprovedRoutes
		if what == "approve" {
			if err := s.checkFilterBudget(tx, n, pool); err != nil {
				return err
			}
		}
		return errors.Join(tx.UpdateNode(n), tx.BumpGeneration())
	})
	if err != nil {
		return fmt.Errorf("core: %s routes of node %d: %w", what, id, err)
	}
	s.logf("node %d: %s %v; approved now %v", id, what, normRoutes(routes), after)
	s.notify.NotifyAll()
	return nil
}

// refuseLinked refuses (ErrInvalidRoute) approving a route that overlaps
// a linked network's /48 (protocol-threats §2.7): a local router would
// otherwise claim the other network's addresses. The default routes (an
// exit node) are no clash, since the imports' /128s are more specific.
func refuseLinked(tx Tx, routes []netip.Prefix) error {
	links, err := tx.Links()
	if err != nil {
		return err
	}
	for _, p := range routes {
		for _, l := range links {
			if p.Overlaps(l.Prefix) && !netaddr.IsDefaultRoute(p) {
				return fmt.Errorf("%w: %s overlaps link %s's prefix %s", ErrInvalidRoute, p, l.Name, l.Prefix)
			}
		}
	}
	return nil
}

// checkFilterBudget refuses (ErrInvalidRoute) an approval that would push
// some node's packet filter, under the policy in force, past either of
// the netmap's filter budgets, destinations or source prefixes
// (policy.Compiled.Dropped): the routes become filter destinations at
// their router, and a rule to a prefix inside them then compiles there
// with its sources. A revocation is never
// refused (it may make an overlapping router primary instead; the
// netmap build then drops what does not fit, denied, and logs it).
func (s *Service) checkFilterBudget(tx Tx, changed Node, pool Pool) error {
	nodes, err := tx.Nodes()
	if err != nil {
		return err
	}
	for i := range nodes {
		if nodes[i].ID == changed.ID {
			nodes[i] = changed
		}
	}
	now := s.clock.Now()
	r, _, err := s.resolveTx(tx, nodes, pool, now, primaryRoutes(nodes, pool, now))
	if err != nil {
		return err
	}
	if id, c, over := r.Overflow(); over {
		return fmt.Errorf("%w: under the policy in force node %d would have %s; narrow the policy's destinations, ports or source groups first",
			ErrInvalidRoute, id, c.DroppedText())
	}
	return nil
}

// noteRefusedRoutes logs, through a throttle (a node chooses what it
// advertises), the routes of n's new advertisement the server ignores.
// The node's Map still succeeds: refusing it would take the node off the
// tailnet.
func (s *Service) noteRefusedRoutes(n Node, pool Pool) {
	var why []string
	for _, p := range n.AdvertisedRoutes {
		if err := routeRefusal(p, n.AdvertisedRoutes, pool); err != nil {
			why = append(why, err.Error())
		}
	}
	if len(why) == 0 {
		return
	}
	if c, log := s.routeRefusals.Fail(); log {
		s.logf("node %d advertises routes the server ignores: %s (refusal %d)", n.ID, strings.Join(why, "; "), c)
	}
}
