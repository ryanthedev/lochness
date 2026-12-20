package core

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/netaddr"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core/policy"
)

// Network links (plan 7). One admin invites the other server
// (CreateLinkInvite); the other's admin accepts the code, which makes the
// link on both servers (AcceptLinkInvite on the inviter, AddAcceptedLink
// on the accepter; linkinvite.go). A link made that way stays pending on
// each side until that side's admin confirms the peer's key
// (ConfirmLink), unless the invite was bound to it or the accept named
// it; a pending link carries nothing. AddStaticLink is the admin and
// test path: an active link from the peer's key, URL and overlay /48
// alone. Each admin chooses the tags it exports (SetLinkExports) and the
// traffic it lets cross (AddLinkRule). Each server dials its peer and
// pulls what the peer exports (a feed session, linkfeed.go: a snapshot
// imported whole by ImportLink, then deltas published by a commit tick;
// persisted with the last contact); it serves its own exports to the
// peer (ServeLinkFeed).
// Imported nodes appear, IPv6 only, in the netmaps of the exported local
// nodes a link rule pairs them with, and each server compiles the filters
// of its own nodes, so both ends enforce. A link whose feed is down keeps
// its imports for the stale TTL (Deps.LinkStaleTTL) counted from the last
// contact; an unlink, from either side, drops them at once.

// Link limits.
const (
	MaxLinks     = 32
	MaxLinkRules = 256 // rules per link
	// DefaultLinkMaxImports is how many nodes one link may import
	// (Deps.LinkMaxImports); a larger snapshot is refused whole.
	DefaultLinkMaxImports = 256
	// DefaultLinkMaxPeers is how many imported peers, over all links, one
	// netmap carries at most (Deps.LinkMaxPeers): an iPhone keeps under
	// about 448 peers (nebridge/tune_ios.go), so this leaves room for 192
	// local ones.
	DefaultLinkMaxPeers = 256
	// ImportedIDBase is the first ID of the reserved range imported nodes
	// get (never a stored node's ID, never sent by the peer).
	ImportedIDBase = policy.ImportedIDBase
	// LinkKeepAlive is how often ServeLinkFeed sends a keepalive when
	// nothing changed; LinkPollInterval how often it looks for changes
	// (so a node's change goes out at most once per interval).
	LinkKeepAlive    = 25 * time.Second
	LinkPollInterval = time.Second
	// DefaultLinkStaleTTL is how long a link whose feed is down keeps its
	// imports, counted from the last contact (Deps.LinkStaleTTL); at most
	// MaxLinkStaleTTL.
	DefaultLinkStaleTTL = time.Hour
	MaxLinkStaleTTL     = 72 * time.Hour
)

var (
	// ErrInvalidLink: a link, export list or link rule the server refuses;
	// the error text says why.
	ErrInvalidLink = errors.New("invalid link")
	// ErrImportRefused: a whole snapshot is refused (over the link's
	// import cap, or the link's prefix overlaps another network); what
	// the link imported is dropped.
	ErrImportRefused = errors.New("import refused")
	// ErrUnlinked: the dialer holds a link this server removed (no link
	// has its key any more but a tombstone does, or the link with its key
	// has another incarnation); the feed answers with Unlink.
	ErrUnlinked = errors.New("unlinked")
)

// linkPrefixSpace holds every lochness /48 (RFC 4193 ULA, fd00::/8).
var linkPrefixSpace = netip.MustParsePrefix("fd00::/8")

// LinkOptions are the fields of a new static link.
type LinkOptions struct {
	Name    string
	PeerKey keys.MachinePublic
	URL     string
	Prefix  netip.Prefix
}

// AddStaticLink stores an active link to another server, with
// incarnation 0, and bumps the store generation, so a running server
// dials it: the admin and test path, with no invite and no confirmation
// (the admin typed the peer's key). The name must be a DNS label not in
// use, the peer key non-zero and not another link's, the URL an http or
// https URL with a host and nothing but an optional "/" path, and the
// prefix a /48 inside fd00::/8 that overlaps neither the local overlay
// /48, another link's prefix, nor an approved local route. With the link
// in place every node's filter must still fit its budgets (a "*" source
// costs more once a link exists). The link exports nothing and has no
// rules yet. Refusals match ErrInvalidLink.
func (s *Service) AddStaticLink(ctx context.Context, o LinkOptions) (Link, error) {
	l := Link{Name: o.Name, PeerKey: o.PeerKey, URL: o.URL, Prefix: o.Prefix, Created: s.clock.Now()}
	if err := s.addLink(ctx, l, nil); err != nil {
		return Link{}, err
	}
	s.logf("link %s: added (peer %s at %s, prefix %s)", l.Name, l.PeerKey, l.URL, l.Prefix)
	return l, nil
}

// addLink stores l after checkLinkFields and checkNewLink, bumping the
// store generation; before, in the same transaction, it runs pre (nil =
// nothing), which may refuse.
func (s *Service) addLink(ctx context.Context, l Link, pre func(Tx) error) error {
	if err := checkLinkFields(l); err != nil {
		return fmt.Errorf("core: add link: %w", err)
	}
	err := s.store.Update(ctx, func(tx Tx) error {
		if pre != nil {
			if err := pre(tx); err != nil {
				return err
			}
		}
		links, err := s.checkNewLink(tx, l)
		if err != nil {
			return err
		}
		return errors.Join(tx.InsertLink(l), s.checkLinkBudget(tx, append(links, l)), tx.BumpGeneration())
	})
	if err != nil {
		return fmt.Errorf("core: add link %q: %w", l.Name, err)
	}
	s.notify.NotifyAll()
	return nil
}

// checkNewLink refuses (ErrInvalidLink) l next to the stored links
// (checkLinkSlot) and the local pool and routes (linkPrefixClash), and
// returns the stored links.
func (s *Service) checkNewLink(tx Tx, l Link) ([]Link, error) {
	links, err := tx.Links()
	if err != nil {
		return nil, err
	}
	if err := s.checkLinkSlot(links, l.Name, l.PeerKey); err != nil {
		return nil, err
	}
	pool, err := s.ensurePool(tx)
	if err != nil {
		return nil, err
	}
	nodes, err := tx.Nodes()
	if err != nil {
		return nil, err
	}
	return links, linkPrefixClash(l, pool, links, nodes)
}

// checkLinkSlot refuses (ErrInvalidLink) a new link name to peer when
// MaxLinks are stored, the name or the key is taken, or the key is this
// server's own.
func (s *Service) checkLinkSlot(links []Link, name string, peer keys.MachinePublic) error {
	if slices.Contains(s.reservedKeys, peer.Raw32()) {
		return fmt.Errorf("%w: peer key %s is this server's own key", ErrInvalidLink, peer)
	}
	if len(links) >= MaxLinks {
		return fmt.Errorf("%w: %d links, at most %d allowed", ErrInvalidLink, len(links), MaxLinks)
	}
	for _, o := range links {
		switch {
		case o.Name == name:
			return fmt.Errorf("%w: a link named %q exists", ErrInvalidLink, name)
		case o.PeerKey == peer:
			return fmt.Errorf("%w: link %q has peer key %s", ErrInvalidLink, o.Name, peer)
		}
	}
	return nil
}

// checkLinkFields checks what a link is on its own (AddStaticLink).
func checkLinkFields(l Link) error {
	if err := policy.CheckNewLinkName(l.Name); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidLink, err)
	}
	if l.PeerKey.IsZero() {
		return fmt.Errorf("%w: zero peer key", ErrInvalidLink)
	}
	if err := checkLinkURL(l.URL); err != nil {
		return fmt.Errorf("%w: URL: %v", ErrInvalidLink, err)
	}
	p := l.Prefix
	switch {
	case !p.IsValid() || !p.Addr().Is6() || p.Addr().Is4In6() || p.Bits() != 48:
		return fmt.Errorf("%w: prefix %s is not an IPv6 /48", ErrInvalidLink, p)
	case p.Masked() != p:
		return fmt.Errorf("%w: prefix %s is not a network address (did you mean %s?)", ErrInvalidLink, p, p.Masked())
	case !linkPrefixSpace.Contains(p.Addr()):
		return fmt.Errorf("%w: prefix %s is not inside %s, where every lochness overlay /48 is", ErrInvalidLink, p, linkPrefixSpace)
	}
	return nil
}

// MaxLinkURLLen bounds a link's URL (protocol-threats T18: an invite
// code carries it with a one-byte length).
const MaxLinkURLLen = wire.MaxLinkURLLen

// checkLinkURL requires "http://" or "https://", then a host (and
// optional port) of printable ASCII without '/', '?', '#', '@' or a
// space, then nothing or "/". The dialer parses it fully.
func checkLinkURL(s string) error {
	rest, ok := strings.CutPrefix(s, "https://")
	if !ok {
		if rest, ok = strings.CutPrefix(s, "http://"); !ok {
			return errors.New("want http://HOST[:PORT] or https://HOST[:PORT]")
		}
	}
	rest = strings.TrimSuffix(rest, "/")
	switch {
	case len(s) > MaxLinkURLLen:
		return fmt.Errorf("%d bytes, at most %d allowed", len(s), MaxLinkURLLen)
	case rest == "" || strings.HasPrefix(rest, ":"):
		return errors.New("no host")
	case strings.ContainsFunc(rest, func(r rune) bool { return r <= ' ' || r >= 0x7f || strings.ContainsRune("/?#@\\", r) }):
		return errors.New("want only scheme://HOST[:PORT]")
	}
	return nil
}

// linkPrefixClash reports why l's prefix may not be used next to the
// local pool, the other links and the nodes' approved routes.
func linkPrefixClash(l Link, pool Pool, links []Link, nodes []Node) error {
	if pool.IPv6.Overlaps(l.Prefix) {
		return fmt.Errorf("%w: prefix %s overlaps this server's overlay %s", ErrInvalidLink, l.Prefix, pool.IPv6)
	}
	for _, o := range links {
		if o.Name != l.Name && o.Prefix.Overlaps(l.Prefix) {
			return fmt.Errorf("%w: prefix %s overlaps link %q's %s", ErrInvalidLink, l.Prefix, o.Name, o.Prefix)
		}
	}
	for _, n := range nodes {
		for _, rt := range n.ApprovedRoutes {
			// An exit node's ::/0 is no clash: the imports' /128s are
			// more specific.
			if rt.Overlaps(l.Prefix) && !netaddr.IsDefaultRoute(rt) {
				return fmt.Errorf("%w: prefix %s overlaps route %s approved for node %d", ErrInvalidLink, l.Prefix, rt, n.ID)
			}
		}
	}
	return nil
}

// checkLinkBudget refuses (ErrInvalidLink) links under which some node's
// filter would no longer fit its budgets.
func (s *Service) checkLinkBudget(tx Tx, links []Link) error {
	nodes, err := tx.Nodes()
	if err != nil {
		return err
	}
	pool, err := tx.Pool()
	if err != nil {
		return err
	}
	p, err := s.loadPolicy(tx)
	if err != nil {
		return err
	}
	now := s.clock.Now()
	r, _ := policy.Resolve(p, policyNodes(nodes, now, primaryRoutes(nodes, pool, now)), s.tailnet(pool, links)) // drop: p was parsed (or is denyAll), so Resolve has nothing to refuse
	if id, c, over := r.Overflow(); over {
		return fmt.Errorf("%w: node %d would have %s; narrow the policy or the link rules first", ErrInvalidLink, id, c.DroppedText())
	}
	return nil
}

// updateLink runs fn on the stored link name and stores the result,
// checking the filter budgets, and bumps the store generation.
func (s *Service) updateLink(ctx context.Context, name string, fn func(*Link) error) error {
	if err := s.storeLink(ctx, name, fn); err != nil {
		return err
	}
	s.notify.NotifyAll()
	return nil
}

// storeLink is updateLink without the push.
func (s *Service) storeLink(ctx context.Context, name string, fn func(*Link) error) error {
	return s.store.Update(ctx, func(tx Tx) error {
		links, err := tx.Links()
		if err != nil {
			return err
		}
		i := slices.IndexFunc(links, func(l Link) bool { return l.Name == name })
		if i < 0 {
			return ErrNotFound
		}
		if err := fn(&links[i]); err != nil {
			return err
		}
		return errors.Join(tx.UpdateLink(links[i]), s.checkLinkBudget(tx, links), tx.BumpGeneration())
	})
}

// SetLinkExports replaces the tags whose nodes link name exports
// (policy.CheckTags; none = export nothing). ErrNotFound if there is no
// such link; ErrInvalidLink for a bad tag.
func (s *Service) SetLinkExports(ctx context.Context, name string, tags []string) error {
	tags, err := policy.CheckTags(tags)
	if err != nil {
		return fmt.Errorf("core: link %q: exports: %w: %v", name, ErrInvalidLink, err)
	}
	if err := s.updateLink(ctx, name, func(l *Link) error { l.Exports = tags; return nil }); err != nil {
		return fmt.Errorf("core: link %q: exports: %w", name, err)
	}
	s.logf("link %s: exports %v", name, tags)
	return nil
}

// SetLinkRelayOnly turns link name's relay-only mode on or off: on, the
// nodes exported to it carry no endpoints, the nodes it imports reach
// local netmaps without theirs, and the relay carries no disco over the
// link either way (RelayView.RelayOnly), so no node is asked, through
// the relay, to ping an address or told the other side's: honest nodes
// with no candidates never try a direct path, and a peer's modified node
// cannot make one ping it. The pair meets only through the two relays.
// It hides this side's endpoints from the peer's server only when this
// side turns it on (the peer's switch strips what the peer exports);
// either side's switch keeps the pair on the relays. The netmaps, the
// export and the relay change within about a second (also when another
// process sets it: Run's reload), but what was sent before cannot be
// recalled (the peer's server stored it, and a pair already on a direct
// path keeps it while in use: the nodes keep the addresses they learned
// from each other's packets): it is meant to be on before anything is
// exported. ErrNotFound if there is no such link.
func (s *Service) SetLinkRelayOnly(ctx context.Context, name string, on bool) error {
	if err := s.updateLink(ctx, name, func(l *Link) error { l.RelayOnly = on; return nil }); err != nil {
		return fmt.Errorf("core: link %q: relay-only: %w", name, err)
	}
	s.logf("link %s: relay-only %v", name, on)
	return nil
}

// SetLinkLANEndpoints turns link name's LAN endpoints on or off: on,
// loopback, link-local, private and shared endpoints are exported to it
// and kept in what it imports (for two networks on one LAN; off by
// default, as they disclose a LAN's layout and point the other side's
// nodes at local addresses). The link's imports are validated again
// under the new setting at once (revalidateImports; a serving Service
// does so at its reload when another process sets it), so the order in
// which the two admins turn it on does not matter. Netmaps are pushed
// once. ErrNotFound if there is no such link.
func (s *Service) SetLinkLANEndpoints(ctx context.Context, name string, on bool) error {
	if err := s.storeLink(ctx, name, func(l *Link) error { l.LANEndpoints = on; return nil }); err != nil {
		return fmt.Errorf("core: link %q: LAN endpoints: %w", name, err)
	}
	s.logf("link %s: LAN endpoints %v", name, on)
	_, err := s.revalidateImports(ctx, name)
	s.notify.NotifyAll()
	if err != nil {
		return fmt.Errorf("core: link %q: LAN endpoints set; its imports keep the old setting until the peer's next snapshot: %w", name, err)
	}
	return nil
}

// revalidateSwitched validates again what each link imported under
// another LANEndpoints than it has now (set by another process: Run's
// reload, which pushes when changed reports a difference). A failure is
// returned: the reload fails, so Run's next poll tries again (the
// imports keep the old setting meanwhile).
func (s *Service) revalidateSwitched(ctx context.Context, links []Link) (changed bool, err error) {
	cur := *s.imports.Load()
	var errs []error
	for _, l := range links {
		if im := cur[l.Name]; im != nil && im.matches(l) && im.lan != l.LANEndpoints {
			c, err := s.revalidateImports(ctx, l.Name)
			if err != nil {
				errs = append(errs, fmt.Errorf("core: link %s: validating its imports for LAN endpoints %v: %w", l.Name, l.LANEndpoints, err))
			}
			changed = changed || c
		}
	}
	return changed, errors.Join(errs...)
}

// revalidateImports validates what link name imported again, from the
// nodes as its peer sent them, against the link as stored now (a switch
// changed what validation keeps), and makes the result what it imports,
// each node as online as it was (the feed's liveness is kept); changed
// reports whether a netmap would show the difference (the caller
// pushes). Nothing to do when the link imports nothing, or no longer is
// the link it imported over.
func (s *Service) revalidateImports(ctx context.Context, name string) (changed bool, err error) {
	s.importMu.Lock()
	defer s.importMu.Unlock()
	im := (*s.imports.Load())[name]
	if im == nil {
		return false, nil
	}
	var link Link
	var others []Link
	var pool Pool
	var local []Node
	err = s.store.View(ctx, func(tx Tx) (err error) {
		link, others, pool, local, err = s.importView(tx, Link{Name: name, PeerKey: im.peer, Incarnation: im.inc})
		return err
	})
	switch {
	case errors.Is(err, ErrNotAuthorized):
		return false, nil
	case err != nil:
		return false, err
	}
	_, _, next := s.validateImports(link, others, pool, local, im.raw)
	next.contact, next.live = im.contact, im.live
	// raw holds only nodes im accepted, so each is in im.nodes: offline
	// there (the feed is down) stays offline.
	online := make(map[keys.NodePublic]bool, len(im.nodes))
	for _, n := range im.nodes {
		online[n.NodeKey] = n.Online
	}
	for i := range next.nodes {
		next.nodes[i].Online = online[next.nodes[i].NodeKey]
	}
	if changed = s.setImportsLocked(name, next); changed {
		s.kickRelay()
	}
	return changed, nil
}

// AddLinkRule appends r to link name's rules (policy.ParseLinkRule: one
// side "link:NAME", the other local nodes), at most MaxLinkRules, as
// long as every node's filter still fits its budgets. ErrNotFound if
// there is no such link; ErrInvalidLink for a refused rule.
func (s *Service) AddLinkRule(ctx context.Context, name string, r LinkRule) error {
	if _, err := policy.ParseLinkRule(name, policyRule(r)); err != nil {
		return fmt.Errorf("core: link %q: rule: %w: %v", name, ErrInvalidLink, err)
	}
	err := s.updateLink(ctx, name, func(l *Link) error {
		if len(l.Rules) >= MaxLinkRules {
			return fmt.Errorf("%w: %d rules, at most %d allowed", ErrInvalidLink, len(l.Rules), MaxLinkRules)
		}
		l.Rules = append(l.Rules, r)
		return nil
	})
	if err != nil {
		return fmt.Errorf("core: link %q: rule: %w", name, err)
	}
	s.logf("link %s: rule %s added", name, LinkRuleText(r))
	return nil
}

// LinkWarnings are what link name (every link: "") may not mean next to
// the local nodes (policy.Link.Warnings: exports without rules, rules
// without exports, a rule naming nodes not exported), for link export,
// link allow and link list to print; a pending link has none (it carries
// nothing until confirmed).
func (s *Service) LinkWarnings(ctx context.Context, name string) ([]string, error) {
	var out []string
	err := s.store.View(ctx, func(tx Tx) error {
		links, err := tx.Links()
		if err != nil {
			return err
		}
		nodes, err := tx.Nodes()
		if err != nil {
			return err
		}
		pool, err := tx.Pool()
		if err != nil {
			return err
		}
		now := s.clock.Now()
		pn := policyNodes(nodes, now, primaryRoutes(nodes, pool, now))
		for _, l := range s.tailnet(pool, links).Links {
			if name == "" || l.Name == name {
				out = append(out, l.Warnings(pn)...)
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("core: link warnings: %w", err)
	}
	return out, nil
}

// LinkRuleText is r as link list prints it.
func LinkRuleText(r LinkRule) string {
	s := strings.Join(r.Src, ",") + " -> " + strings.Join(r.Dst, ",")
	if len(r.Ports) > 0 {
		s += " ports " + strings.Join(r.Ports, ",")
	}
	if len(r.Proto) > 0 {
		s += " proto " + strings.Join(r.Proto, ",")
	}
	return s
}

func policyRule(r LinkRule) policy.Rule {
	return policy.Rule{Src: r.Src, Dst: r.Dst, Ports: r.Ports, Proto: r.Proto}
}

// RemoveLink deletes link name (ErrNotFound if there is none), keeps its
// peer key and incarnation (0 for a static link) as a tombstone, so the
// incarnation is never accepted again and the peer's next feed request is
// answered Unlink (also when the link was removed while its feed was
// down), and bumps the store generation: the running server drops its
// imports, tells the peer (unlink) and stops dialing it.
func (s *Service) RemoveLink(ctx context.Context, name string) error {
	err := s.store.Update(ctx, func(tx Tx) error {
		links, err := tx.Links()
		if err != nil {
			return err
		}
		i := slices.IndexFunc(links, func(l Link) bool { return l.Name == name })
		if i < 0 {
			return ErrNotFound
		}
		l := links[i]
		return errors.Join(tx.InsertLinkTombstone(LinkTombstone{Incarnation: l.Incarnation, PeerKey: l.PeerKey, Name: l.Name, Removed: s.clock.Now()}),
			tx.DeleteLink(name), tx.BumpGeneration())
	})
	if err != nil {
		return fmt.Errorf("core: remove link %q: %w", name, err)
	}
	s.logf("link %s: removed", name)
	s.DropImports(name)
	s.notify.NotifyAll()
	return nil
}

// Links returns every link in name order.
func (s *Service) Links(ctx context.Context) (links []Link, err error) {
	err = s.store.View(ctx, func(tx Tx) error {
		links, err = tx.Links()
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("core: list links: %w", err)
	}
	return links, nil
}

// tailnet is what the policy compiler needs of the tailnet besides its
// nodes: the overlay prefixes and DNS address of pool (what "internet"
// leaves out) and the links with their parsed rules (a pending link's
// rules and exports are left out: it carries nothing). A stored rule that
// no longer parses is left out, so it allows nothing (logged through a
// throttle).
func (s *Service) tailnet(pool Pool, links []Link) policy.Tailnet {
	t := policy.Tailnet{Overlay: []netip.Prefix{pool.IPv4, pool.IPv6}, DNSAddr: pool.DNSAddr}
	for _, l := range links {
		if l.Pending { // its /48 is clipped from "*", and nothing more
			t.Links = append(t.Links, policy.Link{Name: l.Name, Prefix: l.Prefix})
			continue
		}
		pl := policy.Link{Name: l.Name, Prefix: l.Prefix, Export: l.Exports}
		for i, r := range l.Rules {
			lr, err := policy.ParseLinkRule(l.Name, policyRule(r))
			if err != nil {
				if n, log := s.linkRuleFails.Fail(); log {
					s.logf("core: link %s: stored rule %d does not parse, so it allows nothing: %v (failure %d)", l.Name, i, err, n)
				}
				continue
			}
			pl.Rules = append(pl.Rules, lr)
		}
		t.Links = append(t.Links, pl)
	}
	return t
}

// imported is what one link imported: the peer, incarnation and prefix
// it was validated against, the nodes as netmaps carry them, the nodes
// as the peer sent them (raw, what is persisted), the last contact, and
// whether a feed is up (live; the stale TTL runs only while it is not).
type imported struct {
	peer    keys.MachinePublic
	inc     uint64
	prefix  netip.Prefix
	lan     bool // validated under LANEndpoints on
	nodes   []wire.Node
	raw     []wire.LinkNode
	contact time.Time
	live    bool
}

// matches reports whether im was imported over l as it is stored now.
func (im *imported) matches(l Link) bool {
	return !l.Pending && im.peer == l.PeerKey && im.inc == l.Incarnation && im.prefix == l.Prefix
}

// importKey identifies an imported node for its ID.
type importKey struct {
	link string
	key  keys.NodePublic
}

// ImportReport is what ImportLink made of a snapshot.
type ImportReport struct {
	Accepted int
	// Dropped counts the nodes left out, by reason.
	Dropped map[string]int
	// Endpoints counts the endpoints left out of accepted nodes.
	Endpoints int
	// NoDNSName counts accepted nodes whose full name (LABEL.LINK.<the
	// MagicDNS suffix>) is over wire.MaxDNSNameLen bytes: they get no
	// DNS record.
	NoDNSName int
}

// String summarizes r for a log line.
func (r ImportReport) String() string {
	s := fmt.Sprintf("%d imported", r.Accepted)
	for _, why := range slices.Sorted(maps.Keys(r.Dropped)) {
		s += fmt.Sprintf(", %d dropped (%s)", r.Dropped[why], why)
	}
	if r.Endpoints > 0 {
		s += fmt.Sprintf(", %d endpoints left out", r.Endpoints)
	}
	if r.NoDNSName > 0 {
		s += fmt.Sprintf(", %d without a DNS name (over %d bytes with the suffix)", r.NoDNSName, wire.MaxDNSNameLen)
	}
	return s
}

// Reasons a node of a snapshot is dropped (ImportReport.Dropped).
const (
	DropOutside  = "address outside the link's prefix"
	DropAddress  = "repeated address"
	DropNodeKey  = "node key held by a local node or another import"
	DropDiscoKey = "disco key held by a local node or another import"
	DropName     = "name held by a local node"
	// DropInvalid: a node the wire refuses (wire.LinkNode.Validate); only
	// a stored import can hold one, as the feed decoder refuses it.
	DropInvalid = "invalid node"
)

// ImportLink replaces what link lk imported with the nodes of a snapshot
// its peer (authenticated as lk.PeerKey) sent, and stores them with the
// last contact (now). The link must still be stored, active, with that
// peer key and incarnation (ErrNotAuthorized otherwise, and nothing is
// imported). The link's prefix must be an IPv6 /48 overlapping neither
// the local /48 nor another link's, and the snapshot at most the import
// cap: otherwise the whole snapshot is refused (ErrImportRefused) and
// the link's imports are dropped. Each node is then checked on its own
// and dropped (counted in the report, never an error) when its address
// is not inside the prefix (or is the prefix's own, subnet-router
// address) or repeats, its node or disco key is held by a local node,
// another link's import (what it imports now) or an earlier node of the
// snapshot, or is one of
// Deps.ReservedKeys (the server's and its relay's keys), or its name
// as published (label.link) is a local node's. What is kept is built
// here, never copied from the peer: one /128 as its address and
// AllowedIPs, no routes, endpoints filtered (filterEndpoints), the local
// relay region as its home, an ID from the reserved range (stable for
// the node key while it stays imported), and the label sanitized and
// made unique within the link. Every netmap is rebuilt when the result
// differs from what was imported. A store failure imports nothing (the
// last import stays).
func (s *Service) ImportLink(ctx context.Context, lk Link, nodes []wire.LinkNode) (ImportReport, error) {
	return s.importLink(ctx, lk, len(nodes), nodes, s.clock.Now(), nil)
}

// importLink is ImportLink of a snapshot of n nodes (nodes, unless it is
// refused for its size first) with the last contact given; f (nil =
// none) is the feed whose snapshot this is: once imported, the snapshot
// is its set, published and stored; once refused, its set is dropped.
func (s *Service) importLink(ctx context.Context, lk Link, n int, nodes []wire.LinkNode, contact time.Time, f *LinkImporter) (ImportReport, error) {
	// The store is read and written under importMu, so a link removed
	// meanwhile either is not found here or has its imports dropped after
	// these are stored (RemoveLink's DropImports waits for importMu).
	s.importMu.Lock()
	defer s.importMu.Unlock()
	var rep ImportReport
	var im *imported
	var refused string
	err := s.store.Update(ctx, func(tx Tx) error {
		link, others, pool, local, err := s.importView(tx, lk)
		if err != nil {
			return err
		}
		if refused = s.refuseSnapshot(link, others, pool, n); refused != "" {
			return tx.SetLinkImports(link.Name, LinkImports{Contact: contact})
		}
		var raw []wire.LinkNode
		rep, raw, im = s.validateImports(link, others, pool, local, nodes)
		im.contact, im.live = contact, true
		return persistImports(tx, link.Name, raw, contact)
	})
	switch {
	case errors.Is(err, ErrNotAuthorized):
		return ImportReport{}, fmt.Errorf("core: import over link %q: %w", lk.Name, ErrNotAuthorized)
	case err != nil:
		return ImportReport{}, fmt.Errorf("core: import over link %q: %w", lk.Name, err)
	case refused != "":
		s.dropImportsLocked(lk.Name)
		err := fmt.Errorf("core: import over link %q: %w: %s", lk.Name, ErrImportRefused, refused)
		if f != nil {
			f.refuse(err)
		}
		return ImportReport{}, err
	}
	if f != nil {
		f.published(s.clock.Now(), nodes)
	}
	s.storeImportsLocked(lk.Name, im)
	return rep, nil
}

// persistImports stores raw as what link name imported, last heard from
// at contact; when the store holds the same nodes already, only the
// contact is written.
func persistImports(tx Tx, name string, raw []wire.LinkNode, contact time.Time) error {
	stored, err := tx.LinkImports(name)
	if err != nil {
		return err
	}
	if sameNodes(stored.Nodes, raw) {
		return tx.SetLinkContact(name, contact) // no rewrite of the same nodes
	}
	return tx.SetLinkImports(name, LinkImports{Contact: contact, Nodes: raw})
}

// importView reads what importing over lk checks against: the link as
// stored (ErrNotAuthorized unless it is lk's name, peer key and
// incarnation, and active), the other links, the pool and the local
// nodes.
func (s *Service) importView(tx Tx, lk Link) (link Link, others []Link, pool Pool, local []Node, err error) {
	v, err := readLinkView(tx)
	if err != nil {
		return
	}
	link, others, ok := v.find(lk)
	if !ok {
		err = ErrNotAuthorized
	}
	return link, others, v.pool, v.local, err
}

// linkView is what importing checks against, read in one transaction.
type linkView struct {
	links []Link
	pool  Pool
	local []Node
}

func readLinkView(tx Tx) (v linkView, err error) {
	if v.links, err = tx.Links(); err != nil {
		return
	}
	if v.pool, err = tx.Pool(); err != nil {
		return
	}
	v.local, err = tx.Nodes()
	return
}

// find returns the link stored as lk (its name, peer key and
// incarnation, and active) and the other links; false when there is
// none.
func (v linkView) find(lk Link) (link Link, others []Link, ok bool) {
	i := slices.IndexFunc(v.links, func(l Link) bool {
		return l.Name == lk.Name && l.PeerKey == lk.PeerKey && l.Incarnation == lk.Incarnation && !l.Pending
	})
	if i < 0 {
		return Link{}, nil, false
	}
	return v.links[i], slices.Delete(slices.Clone(v.links), i, i+1), true
}

// refuseSnapshot is why a snapshot of n nodes over link is refused whole
// ("" = it is not).
func (s *Service) refuseSnapshot(link Link, others []Link, pool Pool, n int) string {
	p := link.Prefix
	switch {
	case !p.Addr().Is6() || p.Bits() != 48:
		return fmt.Sprintf("prefix %s is not an IPv6 /48", p)
	case !linkPrefixSpace.Contains(p.Addr()): // "*" clipping cuts fc00::/7 only (policy.anySrc)
		return fmt.Sprintf("prefix %s is not inside %s", p, linkPrefixSpace)
	case pool.IPv6.Overlaps(p):
		return fmt.Sprintf("prefix %s overlaps this server's overlay %s", p, pool.IPv6)
	case n > s.linkMaxImports:
		return fmt.Sprintf("%d nodes, over the link's cap of %d", n, s.linkMaxImports)
	}
	for _, o := range others {
		if o.Prefix.Overlaps(p) {
			return fmt.Sprintf("prefix %s overlaps link %q's %s", p, o.Name, o.Prefix)
		}
	}
	return ""
}

// validateImports checks the nodes of a snapshot over link (ImportLink,
// and loadImports for stored ones) and returns the nodes kept as the
// peer sent them (raw) and what link imports with them (its contact and
// live left for the caller). importMu.
func (s *Service) validateImports(link Link, others []Link, pool Pool, local []Node, nodes []wire.LinkNode) (ImportReport, []wire.LinkNode, *imported) {
	rep := ImportReport{Dropped: map[string]int{}}
	nodeKeys, discoKeys, names := map[keys.NodePublic]bool{}, map[keys.DiscoPublic]bool{}, map[string]bool{}
	for _, n := range local {
		nodeKeys[n.NodeKey], discoKeys[n.DiscoKey], names[n.Name] = true, true, true
	}
	// Every other link's live imports, stored or not (one the store no
	// longer lists keeps its imports until pruned).
	for name, im := range *s.imports.Load() {
		if name != link.Name {
			for _, n := range im.nodes {
				nodeKeys[n.NodeKey], discoKeys[n.DiscoKey] = true, true
			}
		}
	}
	linked := linkedPrefixes(pool, append(others, link))
	own := s.ownAddrs()
	addrs, labels := map[netip.Addr]bool{}, map[string]bool{}
	home := s.homeRegion()
	var kept []wire.Node
	var raw []wire.LinkNode
	for _, n := range nodes {
		var why string
		switch {
		case n.Validate() != nil:
			why = DropInvalid
		case !link.Prefix.Contains(n.Addr) || n.Addr == link.Prefix.Addr():
			why = DropOutside
		case addrs[n.Addr]:
			why = DropAddress
		case nodeKeys[n.NodeKey] || slices.Contains(s.reservedKeys, n.NodeKey.Raw32()):
			why = DropNodeKey
		case discoKeys[n.DiscoKey] || slices.Contains(s.reservedKeys, n.DiscoKey.Raw32()):
			why = DropDiscoKey
		}
		label := uniqueLabel(nodeName(n.Name), labels)
		full := label + "." + link.Name
		if why == "" && names[full] {
			why = DropName
		}
		if why != "" {
			rep.Dropped[why]++
			continue
		}
		addrs[n.Addr], nodeKeys[n.NodeKey], discoKeys[n.DiscoKey], labels[label] = true, true, true, true
		if pool.DNSAddr.IsValid() && wire.CheckDNSName(full+"."+pool.DNSSuffix) != nil {
			rep.NoDNSName++ // dnsConfig leaves it out
		}
		eps, left := s.filterEndpoints(n.Endpoints, linked, own, link.LANEndpoints)
		rep.Endpoints += left
		a := []netip.Prefix{netip.PrefixFrom(n.Addr, 128)}
		kept = append(kept, wire.Node{ID: s.importID(link.Name, n.NodeKey), Name: full, NodeKey: n.NodeKey, DiscoKey: n.DiscoKey,
			Addresses: a, AllowedIPs: slices.Clone(a), Endpoints: eps, Online: n.Online, HomeDERP: home})
		raw = append(raw, n)
	}
	rep.Accepted = len(kept)
	if len(rep.Dropped) == 0 {
		rep.Dropped = nil
	}
	return rep, raw, &imported{peer: link.PeerKey, inc: link.Incarnation, prefix: link.Prefix, lan: link.LANEndpoints, nodes: kept, raw: raw}
}

// uniqueLabel is label, or label-2, label-3, ... when taken holds it
// (cut so it stays a DNS label).
func uniqueLabel(label string, taken map[string]bool) string {
	name := label
	for i := 2; taken[name]; i++ {
		suf := "-" + strconv.Itoa(i)
		name = strings.TrimRight(label[:min(len(label), wire.MaxDNSLabelLen-len(suf))], "-") + suf
	}
	return name
}

// linkedPrefixes is the local overlay (pool) and every link's /48: no
// endpoint lies inside one.
func linkedPrefixes(pool Pool, links []Link) []netip.Prefix {
	out := []netip.Prefix{pool.IPv4, pool.IPv6}
	for _, l := range links {
		out = append(out, l.Prefix)
	}
	return out
}

// ownAddrs are the server's and its relay's own addresses, as the DERP
// map gives them (a node's IPv4 and IPv6, and its host name when it is an
// address): no imported node is dialed there (a peer must not point the
// local nodes at their own server). Exports keep them. A relay known
// by name only adds nothing (nothing is resolved here).
func (s *Service) ownAddrs() []netip.Addr {
	var out []netip.Addr
	for _, r := range s.derp.Load().Regions {
		for _, n := range r.Nodes {
			if a, err := netip.ParseAddr(n.HostName); err == nil {
				out = append(out, a.Unmap())
			}
			out = append(out, n.IPv4, n.IPv6)
		}
	}
	return out
}

// filterEndpoints keeps the endpoints a linked node may be dialed at,
// on import and on export alike: none that is zoned, unspecified,
// multicast, "this network" (0.0.0.0/8), reserved (240.0.0.0/4, with
// the limited broadcast address), one of own (ownAddrs) or inside the
// local overlay or a linked prefix (linked), and, unless lan (the link's
// LANEndpoints) or Deps.LinkLocalEndpoints, none that is a LAN endpoint
// (lanEndpoint). left is how many it left out.
func (s *Service) filterEndpoints(eps []netip.AddrPort, linked []netip.Prefix, own []netip.Addr, lan bool) (kept []netip.AddrPort, left int) {
	for _, e := range eps {
		a := e.Addr().Unmap()
		if e.Addr().Zone() != "" || s.badEndpoint(a, linked, own, lan) {
			left++
			continue
		}
		kept = append(kept, netip.AddrPortFrom(a, e.Port()))
	}
	return kept, left
}

// badEndpoint reports whether filterEndpoints leaves a out.
func (s *Service) badEndpoint(a netip.Addr, linked []netip.Prefix, own []netip.Addr, lan bool) bool {
	switch {
	case a.IsUnspecified() || a.IsMulticast() || slices.Contains(own, a) || slices.ContainsFunc(linked, func(p netip.Prefix) bool { return p.Contains(a) }):
		return true
	case lanEndpoint(a):
		return !s.linkLocalEPs && !lan
	}
	// What is left of netaddr.SpecialIPv4: 0.0.0.0/8 and 240.0.0.0/4.
	return a.Is4() && netaddr.Within(netaddr.SpecialIPv4, netip.PrefixFrom(a, 32))
}

// lanEndpoint reports whether a is a LAN endpoint: loopback, link-local,
// private (RFC 1918, ULA) or shared (RFC 6598).
func lanEndpoint(a netip.Addr) bool {
	return a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsPrivate() || sharedSpace.Contains(a)
}

func lanAddrPort(e netip.AddrPort) bool { return lanEndpoint(e.Addr()) }

var sharedSpace = netip.MustParsePrefix("100.64.0.0/10")

// homeRegion is the relay region imported nodes are shown on: the lowest
// region ID of the DERP map (the one the local nodes home on), 0 = none.
func (s *Service) homeRegion() int {
	home := 0
	for id := range s.derp.Load().Regions {
		if home == 0 || id < home {
			home = id
		}
	}
	return home
}

// importID is the ID of the node imported over link with key k: the one
// it had while imported, else the next of the reserved range. importMu.
func (s *Service) importID(link string, k keys.NodePublic) uint64 {
	ik := importKey{link, k}
	if id, ok := s.importIDs[ik]; ok {
		return id
	}
	s.nextImportID++
	s.importIDs[ik] = ImportedIDBase + s.nextImportID
	return s.importIDs[ik]
}

// storeImportsLocked makes im (nil = none) what link imported
// (setImportsLocked) and pushes fresh netmaps when that changed anything.
// importMu.
func (s *Service) storeImportsLocked(link string, im *imported) {
	if s.setImportsLocked(link, im) {
		s.kickRelay()
		s.notify.NotifyAll()
	}
}

// setImportsLocked makes im (nil = none) what link imported and forgets
// the IDs of the nodes it no longer imports; changed reports whether a
// netmap would show the difference. importMu.
func (s *Service) setImportsLocked(link string, im *imported) (changed bool) {
	cur := *s.imports.Load()
	old := cur[link]
	next := make(map[string]*imported, len(cur)+1)
	for k, v := range cur {
		next[k] = v
	}
	if im == nil || len(im.nodes) == 0 && old == nil {
		delete(next, link)
	} else {
		next[link] = im
	}
	s.imports.Store(&next)
	keep := map[keys.NodePublic]bool{}
	if im != nil {
		for _, n := range im.nodes {
			keep[n.NodeKey] = true
		}
	}
	for ik := range s.importIDs {
		if ik.link == link && !keep[ik.key] {
			delete(s.importIDs, ik)
		}
	}
	return !sameImports(old, im)
}

// sameImports reports whether a and b (nil = none) import the same.
func sameImports(a, b *imported) bool {
	if a == nil || b == nil {
		return (a == nil || len(a.nodes) == 0) && (b == nil || len(b.nodes) == 0)
	}
	return a.peer == b.peer && a.inc == b.inc && a.prefix == b.prefix && slices.EqualFunc(a.nodes, b.nodes, sameWireNode)
}

func sameWireNode(a, b wire.Node) bool {
	return a.ID == b.ID && a.Name == b.Name && a.NodeKey == b.NodeKey && a.DiscoKey == b.DiscoKey && slices.Equal(a.Addresses, b.Addresses) &&
		slices.Equal(a.Endpoints, b.Endpoints) && a.Online == b.Online && a.HomeDERP == b.HomeDERP
}

// DropImports forgets what link name imported (the link was removed, or
// changed under a running feed) and pushes fresh netmaps if it imported
// anything. The store keeps what it holds (Unlinked clears it).
func (s *Service) DropImports(name string) {
	s.importMu.Lock()
	defer s.importMu.Unlock()
	s.dropImportsLocked(name)
}

func (s *Service) dropImportsLocked(name string) { s.storeImportsLocked(name, nil) }

// Imported returns the nodes link name imports now, as netmaps carry
// them (nil = none).
func (s *Service) Imported(name string) []wire.Node {
	if im := (*s.imports.Load())[name]; im != nil {
		return slices.Clone(im.nodes)
	}
	return nil
}

// pruneImports drops what links no longer stored (or stored with another
// peer key, incarnation or prefix, or pending) imported (Run's reload).
func (s *Service) pruneImports(links []Link) {
	s.importMu.Lock()
	defer s.importMu.Unlock()
	for name, im := range *s.imports.Load() {
		if !slices.ContainsFunc(links, func(l Link) bool { return l.Name == name && im.matches(l) }) {
			s.dropImportsLocked(name)
		}
	}
}

// linkPeers is, for one snapshot, every link's imports as netmaps may
// carry them: only for a link still stored, active, with the peer key,
// incarnation and prefix they were validated against, and never a node whose node or disco key
// a local node holds now (a local node registered after the import
// wins: a repeated key would void the whole netmap at the node). A
// relay-only link's nodes carry no endpoints, and a link's LAN endpoints
// go once its LANEndpoints is off (they were kept when it was on).
func (s *Service) linkPeers(links []Link, nodes []Node) map[string][]wire.Node {
	cur := *s.imports.Load()
	if len(cur) == 0 {
		return nil
	}
	nodeKeys, discoKeys := map[keys.NodePublic]bool{}, map[keys.DiscoPublic]bool{}
	for _, n := range nodes {
		nodeKeys[n.NodeKey], discoKeys[n.DiscoKey] = true, true
	}
	out := map[string][]wire.Node{}
	for _, l := range links {
		im := cur[l.Name]
		if im == nil || !im.matches(l) {
			continue
		}
		for _, n := range im.nodes {
			if !nodeKeys[n.NodeKey] && !discoKeys[n.DiscoKey] {
				switch {
				case l.RelayOnly:
					n.Endpoints = nil
				case !l.LANEndpoints && !s.linkLocalEPs && slices.ContainsFunc(n.Endpoints, lanAddrPort):
					n.Endpoints = slices.DeleteFunc(slices.Clone(n.Endpoints), lanAddrPort)
				}
				out[l.Name] = append(out[l.Name], n)
				// An earlier link's node wins over a later one's (defense
				// in depth: ImportLink already refuses the repeat).
				nodeKeys[n.NodeKey], discoKeys[n.DiscoKey] = true, true
			}
		}
	}
	return out
}

// importedFor is the imported peers node id's netmap carries: those of
// the links acl lets it see, in link name order (links is sorted), at
// most Deps.LinkMaxPeers (the rest left out, logged through a throttle).
func (s *Service) importedFor(id uint64, acl policy.Compiled, links []Link, peers map[string][]wire.Node) []wire.Node {
	var out []wire.Node
	left := 0
	for _, l := range links {
		if len(peers[l.Name]) == 0 || !acl.SeesLink(l.Name) {
			continue
		}
		for _, n := range peers[l.Name] {
			if len(out) == s.linkMaxPeers {
				left++
				continue
			}
			n.Addresses, n.AllowedIPs, n.Endpoints = slices.Clone(n.Addresses), slices.Clone(n.AllowedIPs), slices.Clone(n.Endpoints)
			out = append(out, n)
		}
	}
	if left > 0 {
		if c, log := s.peerCap.Fail(); log {
			s.logf("core: node %d: %d imported peers left out, over the cap of %d per netmap (failure %d)", id, left, s.linkMaxPeers, c)
		}
	}
	return out
}

// ExportTo returns the link authenticated as peer, holding incarnation
// inc, and what this server exports to it (exportFor). ErrNotAuthorized
// when no link has that peer key (and no tombstone does) or the link is
// pending; ErrUnlinked when the link has another incarnation, or only a
// tombstone has the key: the peer holds a link this server removed.
func (s *Service) ExportTo(ctx context.Context, peer keys.MachinePublic, inc uint64) (Link, []wire.LinkNode, error) {
	link, look, err := s.exportFor(ctx, peer)
	if err == nil {
		err = feedGate(link, inc)
	}
	if err != nil {
		return Link{}, nil, err
	}
	nodes := make([]wire.LinkNode, len(look))
	for i, e := range look {
		nodes[i] = e.node
	}
	return link, nodes, nil
}

// feedGate is why a feed of link, asked for with incarnation inc, is
// refused (nil = it is not).
func feedGate(link Link, inc uint64) error {
	switch {
	case link.Incarnation != inc:
		return ErrUnlinked
	case link.Pending:
		return ErrNotAuthorized
	}
	return nil
}

// exported is one node this server exports over a link, with its local
// ID (which never crosses the link).
type exported struct {
	id   uint64
	node wire.LinkNode
}

// exportFor returns the link with peer key peer, pending or not, and
// what it exports: its unexpired nodes carrying one of the link's export
// tags (exportNodes). ErrNotAuthorized when no link has that key,
// ErrUnlinked when only a tombstone has it.
func (s *Service) exportFor(ctx context.Context, peer keys.MachinePublic) (Link, []exported, error) {
	var link Link
	var look []exported
	online := s.hub.online()
	err := s.store.View(ctx, func(tx Tx) error {
		links, err := tx.Links()
		if err != nil {
			return err
		}
		i := slices.IndexFunc(links, func(l Link) bool { return l.PeerKey == peer })
		if i < 0 {
			tombs, err := tx.LinkTombstones()
			if err != nil {
				return err
			}
			if slices.ContainsFunc(tombs, func(t LinkTombstone) bool { return t.PeerKey == peer }) {
				return ErrUnlinked
			}
			return ErrNotAuthorized
		}
		link = links[i]
		nodes, err := tx.Nodes()
		if err != nil {
			return err
		}
		pool, err := tx.Pool()
		if err != nil {
			return err
		}
		look = s.exportNodes(link, links, pool, nodes, online)
		return nil
	})
	switch {
	case errors.Is(err, ErrNotAuthorized) || errors.Is(err, ErrUnlinked):
		return Link{}, nil, err
	case err != nil:
		return Link{}, nil, fmt.Errorf("core: export to %s: %w", peer, err)
	}
	return link, look, nil
}

// exportNodes is what this server exports over link: its unexpired nodes
// carrying one of the link's export tags, in ID order, each with its
// name, keys, IPv6 overlay address, endpoints (filterEndpoints, then at
// most wire.MaxLinkEndpoints) and online state (online: an open stream,
// or one that ended less than the hub's OfflineGrace ago, so a node
// flapping briefly changes nothing); nodes without an IPv6 address or
// disco key are left out, and at most wire.MaxLinkNodes are sent.
func (s *Service) exportNodes(link Link, links []Link, pool Pool, nodes []Node, online map[uint64]bool) []exported {
	out := []exported{}
	// No own addresses here: a node on the server's host (or behind its
	// NAT) is dialed at that address, and leaving it out would leave it no
	// endpoint.
	linked := linkedPrefixes(pool, links)
	now := s.clock.Now()
	for _, n := range nodes {
		if n.Expired(now) || n.DiscoKey.IsZero() || !slices.ContainsFunc(n.Tags, func(t string) bool { return slices.Contains(link.Exports, t) }) {
			continue
		}
		i := slices.IndexFunc(n.Addresses, func(p netip.Prefix) bool { return p.Addr().Is6() })
		if i < 0 {
			continue
		}
		if len(out) == wire.MaxLinkNodes {
			if c, log := s.exportCap.Fail(); log {
				s.logf("core: link %s: more than %d nodes exported; the rest are left out (failure %d)", link.Name, wire.MaxLinkNodes, c)
			}
			break
		}
		var eps []netip.AddrPort
		if !link.RelayOnly {
			eps, _ = s.filterEndpoints(n.Endpoints, linked, nil, link.LANEndpoints)
		}
		out = append(out, exported{id: n.ID, node: wire.LinkNode{Name: n.Name, NodeKey: n.NodeKey, DiscoKey: n.DiscoKey, Addr: n.Addresses[i].Addr(),
			Endpoints: eps[:min(len(eps), wire.MaxLinkEndpoints)], Online: online[n.ID]}})
	}
	return out
}

// exportLook is a feed's look at what it exports (ServeLinkFeed): a read
// at most half a LinkPollInterval old is shared by every feed the peer
// holds open (looks of one tick share it; a feed's own next tick never
// does), so store reads do not scale with connections.
func (s *Service) exportLook(ctx context.Context, peer keys.MachinePublic, inc uint64) ([]exported, error) {
	s.lookMu.Lock()
	defer s.lookMu.Unlock()
	now := s.clock.Now()
	if l, ok := s.looks[peer]; ok && now.Sub(l.at) < LinkPollInterval/2 {
		return l.look, feedGate(l.link, inc)
	}
	link, look, err := s.exportFor(ctx, peer)
	if err != nil {
		delete(s.looks, peer)
		return nil, err
	}
	s.looks[peer] = exportLook{at: now, link: link, look: look}
	return look, feedGate(link, inc)
}

// exportLook is one shared look (Service.looks); look is never modified.
type exportLook struct {
	at   time.Time
	link Link
	look []exported
}

// sameNodes reports whether a and b hold the same nodes in the same order
// (RIDs aside: they name a node within one feed session only).
func sameNodes(a, b []wire.LinkNode) bool { return slices.EqualFunc(a, b, sameLinkNode) }

func sameLinkNode(x, y wire.LinkNode) bool {
	return x.Name == y.Name && x.NodeKey == y.NodeKey && x.DiscoKey == y.DiscoKey && x.Addr == y.Addr && x.Online == y.Online &&
		slices.Equal(x.Endpoints, y.Endpoints)
}

// LinkContact records that link lk's peer was heard from now, its feed
// up (a keepalive; ImportLink records it for a snapshot): in memory, and
// in the store. A link no longer stored as lk records nothing
// (ErrNotAuthorized).
func (s *Service) LinkContact(ctx context.Context, lk Link) error {

	s.importMu.Lock()
	defer s.importMu.Unlock()
	now := s.clock.Now()
	err := s.store.Update(ctx, func(tx Tx) error {
		if _, _, _, _, err := s.importView(tx, lk); err != nil {
			return err
		}
		return tx.SetLinkContact(lk.Name, now)
	})
	if err != nil {
		return fmt.Errorf("core: link %q: contact: %w", lk.Name, err)
	}
	if im := (*s.imports.Load())[lk.Name]; im != nil && im.matches(lk) {
		c := *im
		c.contact, c.live = now, true
		s.storeImportsLocked(lk.Name, &c)
	}
	return nil
}

// LinkFeedEnded records that link lk's feed ended, but not by an unlink:
// what it imported is kept for the stale TTL, counted from the last
// contact (the last frame; in the store since then), its nodes shown
// offline LinkOfflineGrace after that contact (at once when it is that
// old already: a peer gone silent is ended only by the idle timeout)
// unless a new feed's snapshot (or delta) replaced them first, so a feed
// that resyncs or redials within that grace changes no netmap. (A quiet
// link's last keepalive may be up to LinkKeepAlive old: its redial shows
// the nodes offline until the next snapshot.)
func (s *Service) LinkFeedEnded(lk Link) {
	s.importMu.Lock()
	defer s.importMu.Unlock()
	if im := (*s.imports.Load())[lk.Name]; im != nil && im.matches(lk) && im.live {
		c := *im
		c.live = false
		if left := LinkOfflineGrace - s.clock.Now().Sub(im.contact); left > 0 {
			s.storeImportsLocked(lk.Name, &c)
			s.clock.AfterFunc(left, func() { s.feedDown(lk, c.contact) })
		} else {
			c.nodes = offline(c.nodes)
			s.storeImportsLocked(lk.Name, &c)
		}
	}
}

// feedDown shows what link lk imported offline, if its feed is still
// down since the contact it ended after (its feed ended LinkOfflineGrace
// ago and nothing came since). What it imports may have been validated
// again meanwhile (revalidateImports), which keeps the contact and
// liveness.
func (s *Service) feedDown(lk Link, contact time.Time) {
	s.importMu.Lock()
	defer s.importMu.Unlock()
	if im := (*s.imports.Load())[lk.Name]; im != nil && im.matches(lk) && !im.live && im.contact.Equal(contact) {
		c := *im
		c.nodes = offline(im.nodes)
		s.storeImportsLocked(lk.Name, &c)
	}
}

// offline is a copy of nodes, each offline (their feed is down: nothing
// tells whether they are up).
func offline(nodes []wire.Node) []wire.Node {
	out := slices.Clone(nodes)
	for i := range out {
		out[i].Online = false
	}
	return out
}

// Unlinked drops what link lk imported, in memory and in the store, at
// once: its peer said unlink (an authenticated decision, so no stale
// TTL). Only what lk's own incarnation imported is dropped; a link no
// longer stored as lk keeps its stored imports.
func (s *Service) Unlinked(ctx context.Context, lk Link) error {
	s.importMu.Lock()
	defer s.importMu.Unlock()
	// Only lk's own imports: the dialer of an old incarnation must not
	// drop what the current one imported under the same name.
	im := (*s.imports.Load())[lk.Name]
	had := im != nil && im.matches(lk)
	if had {
		s.dropImportsLocked(lk.Name)
	}
	err := s.store.Update(ctx, func(tx Tx) error {
		if _, _, _, _, err := s.importView(tx, lk); err != nil {
			return err
		}
		return tx.SetLinkImports(lk.Name, LinkImports{Contact: s.clock.Now()})
	})
	if err != nil && !errors.Is(err, ErrNotAuthorized) {
		return fmt.Errorf("core: link %q: unlinked: %w", lk.Name, err)
	}
	if had { // logged once, not at every redial the peer answers the same
		s.logf("link %s: the peer removed the link; its nodes are dropped", lk.Name)
	}
	return nil
}

// expireImports drops what links whose feed is down imported once the
// stale TTL has passed since their last contact (Run, every poll). The
// store's copy is cleared too (best effort: a failure is logged through
// a throttle, and loadImports skips stale imports anyway).
func (s *Service) expireImports(ctx context.Context) {
	s.importMu.Lock()
	defer s.importMu.Unlock()
	now := s.clock.Now()
	for name, im := range *s.imports.Load() {
		if im.live || now.Sub(im.contact) < s.linkTTL {
			continue
		}
		s.logf("link %s: no contact for %v (the stale TTL); its %d nodes are dropped", name, now.Sub(im.contact).Round(time.Second), len(im.nodes))
		s.dropImportsLocked(name)
		err := s.store.Update(ctx, func(tx Tx) error {
			stored, err := tx.LinkImports(name)
			if err != nil {
				return err
			}
			return tx.SetLinkImports(name, LinkImports{Contact: stored.Contact})
		})
		if err != nil && !errors.Is(err, ErrNotFound) {
			if c, log := s.staleFails.Fail(); log {
				s.logf("core: link %s: clearing the stale imports: %v (failure %d)", name, err, c)
			}
		}
	}
}

// startImports runs loadImports for Run's first reload; a failure is
// logged (the links' feeds import again when they connect).
func (s *Service) startImports(ctx context.Context) {
	if err := s.loadImports(ctx); err != nil && ctx.Err() == nil {
		if c, log := s.importLoads.Fail(); log {
			s.logf("core: loading the links' stored imports: %v; they come back when the feeds connect (failure %d)", err, c)
		}
	}
}

// loadImports brings back what every active link imported, as stored,
// when its last contact is within the stale TTL: the nodes are validated
// again, each as the wire would (stored rows are untrusted too) and
// against the local nodes and the other links (they may have changed),
// and kept with their feed down, so the TTL keeps counting from the
// stored contact. A link that imported already (its feed connected
// before this ran) keeps what it has. Imports stale already are cleared
// from the store (best effort, as expireImports). Run calls it once, at
// its first reload.
func (s *Service) loadImports(ctx context.Context) error {
	s.importMu.Lock()
	defer s.importMu.Unlock()
	now := s.clock.Now()
	var links []Link
	var pool Pool
	var local []Node
	stored := map[string]LinkImports{}
	err := s.store.View(ctx, func(tx Tx) (err error) {
		if links, err = tx.Links(); err != nil {
			return err
		}
		if pool, err = tx.Pool(); err != nil {
			return err
		}
		if local, err = tx.Nodes(); err != nil {
			return err
		}
		for _, l := range links {
			if stored[l.Name], err = tx.LinkImports(l.Name); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	// Validated and installed after the read, so netmaps are pushed with
	// no transaction open.
	var stale []string
	for i, l := range links {
		st := stored[l.Name]
		switch {
		case len(st.Nodes) == 0:
			continue
		case now.Sub(st.Contact) >= s.linkTTL:
			stale = append(stale, l.Name)
			continue
		case l.Pending || (*s.imports.Load())[l.Name] != nil:
			continue
		}
		others := slices.Delete(slices.Clone(links), i, i+1)
		if why := s.refuseSnapshot(l, others, pool, len(st.Nodes)); why != "" {
			s.logf("link %s: the stored imports are refused: %s", l.Name, why)
			continue
		}
		rep, _, im := s.validateImports(l, others, pool, local, st.Nodes)
		im.contact, im.nodes = st.Contact, offline(im.nodes) // the feed is down
		s.storeImportsLocked(l.Name, im)
		s.logf("link %s: %s from the store (last contact %v ago)", l.Name, rep, now.Sub(st.Contact).Round(time.Second))
	}
	if len(stale) == 0 {
		return nil
	}
	// importMu is held: no feed imported over these meanwhile.
	return s.store.Update(ctx, func(tx Tx) error {
		var errs []error
		for _, name := range stale {
			errs = append(errs, tx.SetLinkImports(name, LinkImports{Contact: stored[name].Contact}))
		}
		return errors.Join(errs...)
	})
}
