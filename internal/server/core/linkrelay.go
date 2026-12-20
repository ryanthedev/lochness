package core

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
)

// Link relay forwarding (plan 7 Phase 4). A device holds one relay
// connection, to its own server's relay, and sends there to every peer,
// imported ones included. So each server's relay forwards what its
// clients send to an imported node over the link channel, and the peer's
// relay admits each frame it receives (its source imported from that
// link, its destination a local node exported to the link and paired
// with the link by a link rule, nothing a transit) and hands it to the
// local client. The core decides who is who (RelayView); the relay
// (LinkRelay) holds the forwarders, queues, budgets and counters, and
// the link channel carries the frames.

// LinkRelay is the DERP relay's side of link relay forwarding. The core
// hands it a fresh RelayView every LinkPollInterval and at once when
// what a link imports changes (SetRelayView; it must not block for long
// nor call back into the Service). The link channel attaches each relay
// connection under the link identity it was authorized for (LinkID: the
// name, peer key and incarnation; RelayGate on the responder's side),
// with gone, which closes the connection: the relay calls it (once, not
// from inside an attach) as soon as a view holds the link's name under
// another identity, or no longer holds a link it held for the
// connection, so a connection never outlives the link it was opened for
// (a link removed and added again under its name is another link). A
// sending connection attaches a writer (AttachLinkOut: the relay
// forwards to a link's imports only while one is attached, writes what
// its clients send them through write in batches, never blocking a
// client, and stops once detach returns); a receiving one gets deliver
// (AttachLinkIn), which admits each packet frame the peer sends or
// counts its drop, and returns ErrRelayNoLink once the link is gone
// (the connection should close).
type LinkRelay interface {
	SetRelayView(v *RelayView)
	AttachLinkOut(id LinkID, write func([]RelayFrame) error, gone func()) (detach func())
	AttachLinkIn(id LinkID, gone func()) (deliver func(RelayFrame) error, detach func())
}

// LinkID names one link for good: its name, peer key and incarnation (a
// link removed and added again under its name with another key or
// incarnation is another link).
type LinkID struct {
	Name        string
	PeerKey     keys.MachinePublic
	Incarnation uint64
}

// ID is l's identity.
func (l Link) ID() LinkID {
	return LinkID{Name: l.Name, PeerKey: l.PeerKey, Incarnation: l.Incarnation}
}

// ErrRelayNoLink: the relay view holds no such link (it was removed, or
// is pending).
var ErrRelayNoLink = errors.New("no such link")

// RelayFrame is one relayed DERP packet: Payload from node key Src to
// node key Dst.
type RelayFrame struct {
	Src, Dst keys.NodePublic
	Payload  []byte
}

// RelayVerdict is RelayView.Check's answer for one frame.
type RelayVerdict int

const (
	RelayOK RelayVerdict = iota
	// RelayNoLink: the view holds no such link.
	RelayNoLink
	// RelayTransit: the source is a local node, or the destination a node
	// of any link: the frame would cross this server between two other
	// parties (A to A, or A to C), never allowed.
	RelayTransit
	// RelaySrcNotImported: the source is no node the link imports.
	RelaySrcNotImported
	// RelayDstNotExported: the destination is no local node exported to
	// the link.
	RelayDstNotExported
	// RelayPairDenied: the destination is exported, but no link rule
	// pairs it with the link (it does not see the link's nodes).
	RelayPairDenied
	// The outbound verdicts (CheckOut): the sender is no local node
	// exported to the link (RelayOutSrcNotExported), or no link rule pairs
	// it with the link (RelayOutPairDenied), or the destination is no node
	// the link imports (RelayOutDstNotImported).
	RelayOutSrcNotExported
	RelayOutPairDenied
	RelayOutDstNotImported
)

// RelayView is who may relay to whom over each active link, at one look:
// never modified once made, so the relay reads it without a lock.
type RelayView struct {
	links   map[string]*relayLink
	local   map[keys.NodePublic]bool // every local node key
	foreign map[keys.NodePublic]bool // every node key any link imports
}

type relayLink struct {
	id        LinkID
	relayOnly bool
	imports   map[keys.NodePublic]bool // the link's imports: online (true) or not (false)
	exported  map[keys.NodePublic]bool // local nodes exported to the link
	members   map[keys.NodePublic]bool // exported nodes a link rule pairs with the link
}

// RelayLinkView is one link's part of a RelayView (NewRelayView).
type RelayLinkView struct {
	ID LinkID
	// Imports are the link's imported node keys, each with whether it is
	// online.
	Imports map[keys.NodePublic]bool
	// Exported are the local nodes exported to the link; Members those of
	// them a link rule pairs with it (members not exported are ignored).
	Exported, Members []keys.NodePublic
	// RelayOnly: the link is relay-only (Link.RelayOnly), so the relay
	// carries no disco over it, either way (RelayView.RelayOnly).
	RelayOnly bool
}

// NewRelayView makes a view of links over the local node keys local.
func NewRelayView(local []keys.NodePublic, links []RelayLinkView) *RelayView {
	v := &RelayView{links: map[string]*relayLink{}, local: map[keys.NodePublic]bool{}, foreign: map[keys.NodePublic]bool{}}
	for _, k := range local {
		v.local[k] = true
	}
	for _, l := range links {
		rl := &relayLink{id: l.ID, relayOnly: l.RelayOnly, imports: map[keys.NodePublic]bool{}, exported: map[keys.NodePublic]bool{}, members: map[keys.NodePublic]bool{}}
		for k, online := range l.Imports {
			rl.imports[k] = online
			v.foreign[k] = true
		}
		for _, k := range l.Exported {
			rl.exported[k] = true
		}
		for _, k := range l.Members {
			if rl.exported[k] {
				rl.members[k] = true
			}
		}
		v.links[l.ID.Name] = rl
	}
	return v
}

// Check decides one frame from link's peer, from src to dst, in this
// order: the link (its name held under this identity), transit (src
// local, or dst any link's import), src imported over link, dst exported
// to it, the pair allowed. A nil view holds no link.
func (v *RelayView) Check(link LinkID, src, dst keys.NodePublic) RelayVerdict {
	var l *relayLink
	if v != nil {
		l = v.links[link.Name]
	}
	switch {
	case l == nil || l.id != link:
		return RelayNoLink
	case v.local[src] || v.foreign[dst]:
		return RelayTransit
	case !hasKey(l.imports, src):
		return RelaySrcNotImported
	case !l.exported[dst]:
		return RelayDstNotExported
	case !l.members[dst]:
		return RelayPairDenied
	}
	return RelayOK
}

func hasKey(m map[keys.NodePublic]bool, k keys.NodePublic) bool {
	_, ok := m[k]
	return ok
}

// CheckOut decides one frame a local client sends over link, from src
// to dst, as the peer's Check would (so nothing it drops spends the
// link's budget there, and no node the link may not see is disclosed
// to the peer): the link (its name held under this identity), dst one
// of its imports, src a local node exported to it and paired with it by
// a link rule.
func (v *RelayView) CheckOut(link LinkID, src, dst keys.NodePublic) RelayVerdict {
	var l *relayLink
	if v != nil {
		l = v.links[link.Name]
	}
	switch {
	case l == nil || l.id != link:
		return RelayNoLink
	case !hasKey(l.imports, dst):
		return RelayOutDstNotImported
	case !l.exported[src]:
		return RelayOutSrcNotExported
	case !l.members[src]:
		return RelayOutPairDenied
	}
	return RelayOK
}

// Link returns the identity of the link the view holds under name.
func (v *RelayView) Link(name string) (LinkID, bool) {
	if v == nil || v.links[name] == nil {
		return LinkID{}, false
	}
	return v.links[name].id, true
}

// RelayOnly reports whether the view holds link under this identity as
// relay-only: the relay then drops every disco frame over it, in both
// directions. A relayed CallMeMaybe makes a node ping the addresses it
// names and answer with its own endpoints, so on a relay-only link a
// peer's (modified) node could otherwise learn this side's addresses
// whatever the netmaps carry; WireGuard over the relays needs no disco.
func (v *RelayView) RelayOnly(link LinkID) bool {
	if v == nil || v.links[link.Name] == nil {
		return false
	}
	l := v.links[link.Name]
	return l.id == link && l.relayOnly
}

// Forwards are the imported node keys the relay forwards to, each with
// its link: the online imports of every link a local node sees (one of
// its members), never a local node's key (a local client wins anyway).
func (v *RelayView) Forwards() map[keys.NodePublic]LinkID {
	out := map[keys.NodePublic]LinkID{}
	if v == nil {
		return out
	}
	for _, l := range v.links {
		if len(l.members) == 0 {
			continue
		}
		for k, online := range l.imports {
			if online && !v.local[k] {
				out[k] = l.id
			}
		}
	}
	return out
}

// relayView reads a fresh RelayView: every active link with what it
// imports as netmaps carry it now (linkPeers: validated, never a local
// node's key), the local nodes exported to it as its feed exports them
// (exportNodes), and those of them its link rules pair with it
// (policy.Resolved.LinkMembers). A pending link is left out.
func (s *Service) relayView(ctx context.Context) (*RelayView, error) {
	var v *RelayView
	err := s.store.View(ctx, func(tx Tx) error {
		nodes, err := tx.Nodes()
		if err != nil {
			return err
		}
		pool, err := tx.Pool()
		if err != nil {
			return err
		}
		now := s.clock.Now()
		acl, links, err := s.resolveTx(tx, nodes, pool, now, primaryRoutes(nodes, pool, now))
		if err != nil {
			return err
		}
		peers := s.linkPeers(links, nodes)
		keyOf := make(map[uint64]keys.NodePublic, len(nodes))
		local := make([]keys.NodePublic, 0, len(nodes))
		for _, n := range nodes {
			keyOf[n.ID] = n.NodeKey
			local = append(local, n.NodeKey)
		}
		var views []RelayLinkView
		for _, l := range links {
			if l.Pending {
				continue
			}
			lv := RelayLinkView{ID: l.ID(), Imports: map[keys.NodePublic]bool{}, RelayOnly: l.RelayOnly}
			for _, n := range peers[l.Name] {
				lv.Imports[n.NodeKey] = n.Online
			}
			for _, e := range s.exportNodes(l, links, pool, nodes, nil) {
				lv.Exported = append(lv.Exported, e.node.NodeKey)
			}
			for _, id := range acl.LinkMembers(l.Name) {
				lv.Members = append(lv.Members, keyOf[id])
			}
			views = append(views, lv)
		}
		v = NewRelayView(local, views)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("core: the link relay view: %w", err)
	}
	return v, nil
}

// kickRelay asks the relay loop for a fresh view now (it never blocks).
func (s *Service) kickRelay() {
	select {
	case s.relayKick <- struct{}{}:
	default: // one is pending already
	}
}

// relayLoop hands the relay a fresh view every LinkPollInterval, and as
// soon as kickRelay asks, until ctx is done. A failed read keeps the
// last view (logged through a throttle, recovered at the next good one).
func (s *Service) relayLoop(ctx context.Context) {
	var fails lf.Failures
	t := s.clock.NewTimer(0)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C():
		case <-s.relayKick:
		}
		v, err := s.relayView(ctx)
		switch {
		case err == nil:
			s.linkRelay.SetRelayView(v)
			if n := fails.Recover(); n > 0 {
				s.logf("core: the link relay view: recovered after %d failures", n)
			}
		case ctx.Err() == nil:
			if n, log := fails.Fail(); log {
				s.logf("%v (failure %d)", err, n)
			}
		}
		t.Reset(LinkPollInterval)
	}
}

// relayNotifier is the Service's Notifier when a relay forwards over
// links: a change pushed to every netmap (a policy, a link, its rules or
// exports, tags) also asks for a fresh relay view, so a frame the change
// refuses is refused as soon as the netmaps show it.
type relayNotifier struct {
	Notifier
	s *Service
}

func (n relayNotifier) NotifyAll() {
	n.s.kickRelay()
	n.Notifier.NotifyAll()
}

// RelayGate returns the link peer holds, if peer may open a relay
// connection for incarnation inc: ErrNotAuthorized when no link has the
// key or the link is pending, ErrUnlinked when the link has another
// incarnation (as a feed's).
func (s *Service) RelayGate(ctx context.Context, peer keys.MachinePublic, inc uint64) (Link, error) {
	var link Link
	err := s.store.View(ctx, func(tx Tx) error {
		links, err := tx.Links()
		if err != nil {
			return err
		}
		i := slices.IndexFunc(links, func(l Link) bool { return l.PeerKey == peer })
		if i < 0 {
			return ErrNotAuthorized
		}
		link = links[i]
		return feedGate(link, inc)
	})
	switch {
	case errors.Is(err, ErrNotAuthorized) || errors.Is(err, ErrUnlinked):
		return Link{}, err
	case err != nil:
		return Link{}, fmt.Errorf("core: relay of %s: %w", peer, err)
	}
	return link, nil
}
