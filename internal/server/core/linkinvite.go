package core

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/netaddr"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core/policy"
)

// Link invites, accept and confirmation (plan 7 Phase 2,
// protocol-threats §2.2, §2.3 and §2.9). The inviter stores only the
// secret's hash, checks expiry on its own clock, and consumes the invite
// in the transaction that makes the link, so of concurrent accepts one
// wins. Each side's link starts pending unless that side named the peer's
// key beforehand (the invite's bound key, the accept's confirm key);
// ConfirmLink takes the full key only, never a short code derived from
// the handshake (a responder that picks its ephemeral after seeing msg1
// could grind one).

// Invite limits.
const (
	DefaultLinkInviteExpiry = time.Hour
	MaxLinkInviteExpiry     = 24 * time.Hour
	// MaxLinkInvites bounds the open (unused, unexpired) invites.
	MaxLinkInvites = MaxLinks
	// LinkInviteKeep is how long an expired invite stays listed (and
	// answered "expired") before Run prunes it; LinkTombstoneTTL how long
	// a removed link's tombstone is kept (its peer, told Unlink at every
	// redial meanwhile, has long dropped its imports); LinkPruneInterval
	// how often Run prunes them.
	LinkInviteKeep    = 24 * time.Hour
	LinkTombstoneTTL  = 30 * 24 * time.Hour
	LinkPruneInterval = time.Hour
)

// InviteRefused is the one text an accept with an unknown invite ID or a
// wrong secret gets; other reasons are given only to a dialer that knows
// the secret.
const InviteRefused = "invalid invite"

// LinkInviteOptions are the fields of a new invite.
type LinkInviteOptions struct {
	Name string // the link an accept creates
	// URL is where this server is dialed (put in the code).
	URL    string
	Expiry time.Duration // 0 = DefaultLinkInviteExpiry
	// PeerKey binds the invite: only that server may accept it, and the
	// link is then active at once (zero = any; the link starts pending).
	PeerKey keys.MachinePublic
	// ServerKey is this server's key (put in the code).
	ServerKey keys.MachinePublic
}

// CreateLinkInvite stores a single-use invite for link o.Name and returns
// its code (shown once: only the secret's hash is stored) and the invite.
// The name must be a link name no link and no open invite has, the URL
// pass the link URL checks, the expiry be at most MaxLinkInviteExpiry,
// and a bound key be neither this server's nor a link's; at most
// MaxLinkInvites may be open. Refusals match ErrInvalidLink.
func (s *Service) CreateLinkInvite(ctx context.Context, o LinkInviteOptions) (wire.LinkInvite, LinkInvite, error) {
	if o.Expiry == 0 {
		o.Expiry = DefaultLinkInviteExpiry
	}
	if err := checkInviteFields(o); err != nil {
		return wire.LinkInvite{}, LinkInvite{}, fmt.Errorf("core: create link invite: %w", err)
	}
	var raw [wire.LinkInviteIDLen + wire.LinkInviteKeyLen]byte
	if _, err := io.ReadFull(s.random, raw[:]); err != nil {
		return wire.LinkInvite{}, LinkInvite{}, fmt.Errorf("core: create link invite: %w", err)
	}
	code := wire.LinkInvite{Confirm: o.PeerKey.IsZero(), ServerKey: o.ServerKey, ID: [wire.LinkInviteIDLen]byte(raw[:wire.LinkInviteIDLen]),
		Secret: [wire.LinkInviteKeyLen]byte(raw[wire.LinkInviteIDLen:]), URL: o.URL}
	now := s.clock.Now()
	inv := LinkInvite{ID: code.IDText(), Hash: sha256.Sum256(code.Secret[:]), Name: o.Name, PeerKey: o.PeerKey, Created: now, Expires: now.Add(o.Expiry)}
	err := s.store.Update(ctx, func(tx Tx) error {
		links, err := tx.Links()
		if err != nil {
			return err
		}
		invites, err := tx.LinkInvites()
		if err != nil {
			return err
		}
		if err := s.checkInviteSlot(links, invites, o, now); err != nil {
			return err
		}
		return errors.Join(tx.InsertLinkInvite(inv), tx.BumpGeneration())
	})
	if err != nil {
		return wire.LinkInvite{}, LinkInvite{}, fmt.Errorf("core: create link invite for %q: %w", o.Name, err)
	}
	s.logf("link %s: invite %s created (expires %s)", o.Name, inv.ID, inv.Expires.Format(time.RFC3339))
	return code, inv, nil
}

// checkInviteFields checks a new invite's fields on their own.
func checkInviteFields(o LinkInviteOptions) error {
	if err := policy.CheckNewLinkName(o.Name); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidLink, err)
	}
	if err := checkLinkURL(o.URL); err != nil {
		return fmt.Errorf("%w: URL: %v", ErrInvalidLink, err)
	}
	switch {
	case o.Expiry < 0 || o.Expiry > MaxLinkInviteExpiry:
		return fmt.Errorf("%w: expiry %v, want up to %v", ErrInvalidLink, o.Expiry, MaxLinkInviteExpiry)
	case o.ServerKey.IsZero():
		return fmt.Errorf("%w: zero server key", ErrInvalidLink)
	}
	return nil
}

// checkInviteSlot refuses (ErrInvalidLink) a new invite next to the
// stored links and invites.
func (s *Service) checkInviteSlot(links []Link, invites []LinkInvite, o LinkInviteOptions, now time.Time) error {
	if slices.ContainsFunc(links, func(l Link) bool { return l.Name == o.Name }) {
		return fmt.Errorf("%w: a link named %q exists", ErrInvalidLink, o.Name)
	}
	if !o.PeerKey.IsZero() {
		if err := s.checkLinkSlot(links, "", o.PeerKey); err != nil {
			return err
		}
	}
	open := 0
	for _, i := range invites {
		if i.Used || !now.Before(i.Expires) {
			continue
		}
		if open++; i.Name == o.Name {
			return fmt.Errorf("%w: invite %s for %q is open (revoke it first)", ErrInvalidLink, i.ID, o.Name)
		}
	}
	if open >= MaxLinkInvites {
		return fmt.Errorf("%w: %d open invites, at most %d allowed", ErrInvalidLink, open, MaxLinkInvites)
	}
	return nil
}

// ListLinkInvites returns every invite (hashes only) in creation order.
func (s *Service) ListLinkInvites(ctx context.Context) (is []LinkInvite, err error) {
	err = s.store.View(ctx, func(tx Tx) error {
		is, err = tx.LinkInvites()
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("core: list link invites: %w", err)
	}
	return is, nil
}

// RevokeLinkInvite deletes invite id (ErrNotFound if there is none), so
// it can no longer be accepted, and bumps the store generation.
func (s *Service) RevokeLinkInvite(ctx context.Context, id string) error {
	err := s.store.Update(ctx, func(tx Tx) error { return errors.Join(tx.DeleteLinkInvite(id), tx.BumpGeneration()) })
	if err != nil {
		return fmt.Errorf("core: revoke link invite %s: %w", id, err)
	}
	s.logf("link invite %s revoked", id)
	return nil
}

// errRefusal ends an accept's transaction with nothing written; why holds
// the reason.
var errRefusal = errors.New("refused")

// AcceptLinkInvite is the inviter's side of an accept from the server
// authenticated as peer (the link channel's handshake). A read first
// refuses an unknown invite or a wrong secret; then, in one write
// transaction, it checks again the invite (a hash match in constant time, then
// unused, unexpired on this server's clock, and bound to peer if bound),
// the accepter's URL (link URL checks, and a host that is a non-public
// address is refused unless Deps.LinkAllowPrivate) and prefix (as
// AddStaticLink), marks the invite used, stores the link (named by the
// invite; a new random incarnation never used before; pending unless the
// invite was bound) and bumps the store generation. why is the refusal
// text for the peer ("" = accepted): InviteRefused for an unknown invite
// or a wrong secret, a specific reason once the secret is proven; a
// refusal writes nothing. err is a store or randomness failure.
func (s *Service) AcceptLinkInvite(ctx context.Context, peer keys.MachinePublic, req wire.LinkAcceptRequest) (resp wire.LinkAcceptResponse, why string, err error) {
	now := s.clock.Now()
	// A read first: a dialer without the secret never gets the write lock.
	err = s.store.View(ctx, func(tx Tx) error {
		_, w, err := checkInvite(tx, req, peer, now)
		why = w
		return err
	})
	switch {
	case err != nil:
		return wire.LinkAcceptResponse{}, "", fmt.Errorf("core: accept link invite %s: %w", req.InviteID, err)
	case why != "": // unknown, wrong secret, used, expired, revoked or bound to another key
		s.acceptRefused(peer, why)
		return wire.LinkAcceptResponse{}, why, nil
	}
	var l Link
	err = s.store.Update(ctx, func(tx Tx) error {
		inv, w, err := checkInvite(tx, req, peer, now)
		if why = w; err != nil || why != "" {
			return cmpErr(err, errRefusal)
		}
		inc, err := s.newIncarnation(tx)
		if err != nil {
			return err
		}
		l = Link{Name: inv.Name, PeerKey: peer, URL: req.URL, Prefix: req.Prefix, Created: now, Pending: inv.PeerKey.IsZero(), Incarnation: inc}
		if why, err = s.refuseLink(tx, l); err != nil || why != "" {
			return cmpErr(err, errRefusal)
		}
		pool, err := tx.Pool()
		if err != nil {
			return err
		}
		resp = wire.LinkAcceptResponse{Incarnation: inc, Prefix: pool.IPv6, Pending: l.Pending}
		return errors.Join(tx.MarkLinkInviteUsed(inv.ID), tx.InsertLink(l), tx.BumpGeneration())
	})
	switch {
	case why != "":
		s.acceptRefused(peer, why)
		return wire.LinkAcceptResponse{}, why, nil
	case err != nil:
		return wire.LinkAcceptResponse{}, "", fmt.Errorf("core: accept link invite %s: %w", req.InviteID, err)
	}
	state := "active (the invite was bound to its key)"
	if l.Pending {
		state = "pending until its key is confirmed (lochness-server link confirm " + l.Name + " KEY)"
	}
	s.logf("link %s: invite %s accepted by %s at %s (prefix %s); %s", l.Name, req.InviteID, peer, l.URL, l.Prefix, state)
	s.notify.NotifyAll()
	return resp, "", nil
}

// acceptRefused logs a refused accept from peer through a throttle: any
// dialer can cause one while an invite is open.
func (s *Service) acceptRefused(peer keys.MachinePublic, why string) {
	if c, log := s.acceptRefusals.Fail(); log {
		s.logf("link: accept from %s refused: %s (failure %d)", peer, why, c)
	}
}

// cmpErr is err, or alt when err is nil.
func cmpErr(err, alt error) error {
	if err != nil {
		return err
	}
	return alt
}

// checkInvite looks up and checks the invite req names for peer at now
// (AcceptLinkInvite): why is the refusal text ("" = it may be used).
func checkInvite(tx Tx, req wire.LinkAcceptRequest, peer keys.MachinePublic, now time.Time) (inv LinkInvite, why string, err error) {
	inv, err = tx.LinkInvite(req.InviteID)
	switch {
	case errors.Is(err, ErrNotFound):
		return inv, InviteRefused, nil
	case err != nil:
		return inv, "", err
	}
	sum := sha256.Sum256(req.Secret)
	switch {
	case subtle.ConstantTimeCompare(sum[:], inv.Hash[:]) != 1:
		return inv, InviteRefused, nil
	case inv.Used:
		return inv, "invite already used (if you did not use it, tell the inviter: someone else did)", nil
	case !now.Before(inv.Expires):
		return inv, "invite has expired; ask for a new one", nil
	case !inv.PeerKey.IsZero() && inv.PeerKey != peer:
		return inv, fmt.Sprintf("invite is for server key %s, not this server's %s", inv.PeerKey, peer), nil
	}
	return inv, "", nil
}

// refuseLink is why the accepter's link l may not be stored here ("" =
// it may): its fields, a non-public URL host (unless allowPrivate), the
// links, the pool and routes, and the filter budgets. err is a store
// failure.
func (s *Service) refuseLink(tx Tx, l Link) (why string, err error) {
	err = checkLinkFields(l)
	if err == nil {
		err = s.checkPeerURL(l.URL)
	}
	var links []Link
	if err == nil {
		links, err = s.checkNewLink(tx, l)
	}
	if err == nil {
		err = s.checkLinkBudget(tx, append(links, l))
	}
	if errors.Is(err, ErrInvalidLink) {
		return strings.TrimPrefix(err.Error(), ErrInvalidLink.Error()+": "), nil
	}
	return "", err
}

// newIncarnation draws a random non-zero incarnation no tombstone and no
// stored link holds.
func (s *Service) newIncarnation(tx Tx) (uint64, error) {
	tombs, err := tx.LinkTombstones()
	if err != nil {
		return 0, err
	}
	links, err := tx.Links()
	if err != nil {
		return 0, err
	}
	for {
		var b [8]byte
		if _, err := io.ReadFull(s.random, b[:]); err != nil {
			return 0, err
		}
		inc := binary.BigEndian.Uint64(b[:])
		if inc != 0 && !slices.ContainsFunc(tombs, func(t LinkTombstone) bool { return t.Incarnation == inc }) &&
			!slices.ContainsFunc(links, func(l Link) bool { return l.Incarnation == inc }) {
			return inc, nil
		}
	}
}

// CheckLinkAccept refuses (ErrInvalidLink), before an accept dials the
// inviter, a link name to peer at url (the code's) that could not be
// stored: a bad name or URL, the name or key taken, this server's own
// key, or MaxLinks reached. It returns this server's overlay /48, which
// the accept sends.
func (s *Service) CheckLinkAccept(ctx context.Context, name string, peer keys.MachinePublic, url string) (netip.Prefix, error) {
	if err := policy.CheckNewLinkName(name); err != nil {
		return netip.Prefix{}, fmt.Errorf("core: accept link: %w: %v", ErrInvalidLink, err)
	}
	if err := checkLinkURL(url); err != nil {
		return netip.Prefix{}, fmt.Errorf("core: accept link %q: %w: the code's URL %q: %v", name, ErrInvalidLink, url, err)
	}
	var pool Pool
	err := s.store.Update(ctx, func(tx Tx) error {
		links, err := tx.Links()
		if err != nil {
			return err
		}
		if err := s.checkLinkSlot(links, name, peer); err != nil {
			return err
		}
		pool, err = s.ensurePool(tx)
		return err
	})
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("core: accept link %q: %w", name, err)
	}
	return pool.IPv6, nil
}

// AddAcceptedLink stores the accepter's side of an accepted invite: the
// link to the inviter (o: the code's key and URL, the answer's prefix)
// with the incarnation the inviter chose, pending unless active, checked
// as AddStaticLink checks, and refused (ErrInvalidLink) when a tombstone
// holds the incarnation (a removed link is never brought back) or a
// stored link does (the inviter chose it: one operator's two servers must
// not tie two links together).
func (s *Service) AddAcceptedLink(ctx context.Context, o LinkOptions, inc uint64, active bool) (Link, error) {
	l := Link{Name: o.Name, PeerKey: o.PeerKey, URL: o.URL, Prefix: o.Prefix, Created: s.clock.Now(), Pending: !active, Incarnation: inc}
	err := s.addLink(ctx, l, func(tx Tx) error {
		links, err := tx.Links()
		if err != nil {
			return err
		}
		tombs, err := tx.LinkTombstones()
		if err != nil {
			return err
		}
		if i := slices.IndexFunc(links, func(l Link) bool { return l.Incarnation == inc }); inc != 0 && i >= 0 {
			return fmt.Errorf("%w: incarnation %016x is held by link %q", ErrInvalidLink, inc, links[i].Name)
		}
		if inc == 0 || slices.ContainsFunc(tombs, func(t LinkTombstone) bool { return t.Incarnation == inc }) {
			return fmt.Errorf("%w: incarnation %016x is zero or a removed link's", ErrInvalidLink, inc)
		}
		return nil
	})
	if err != nil {
		return Link{}, err
	}
	s.logf("link %s: accepted (peer %s at %s, prefix %s, pending %t)", l.Name, l.PeerKey, l.URL, l.Prefix, l.Pending)
	return l, nil
}

// ConfirmLink makes pending link name active once its admin has compared
// key, the peer's full server key as the peer's admin sent it out of
// band, with the key the link holds, and bumps the store generation.
// ErrNotFound if there is no such link; ErrInvalidLink when key is not
// the link's (the link stays pending: whoever accepted is not who was
// meant to). Confirming an active link with its key changes nothing.
func (s *Service) ConfirmLink(ctx context.Context, name string, key keys.MachinePublic) error {
	err := s.updateLink(ctx, name, func(l *Link) error {
		if l.PeerKey != key {
			return fmt.Errorf("%w: the link's peer key is %s, not %s: do not confirm it; remove it (link remove %s) and invite again", ErrInvalidLink, l.PeerKey, key, name)
		}
		l.Pending = false
		return nil
	})
	if err != nil {
		return fmt.Errorf("core: confirm link %q: %w", name, err)
	}
	s.logf("link %s: peer key %s confirmed; the link is active", name, key)
	return nil
}

// pruneLinkState deletes the invites expired LinkInviteKeep ago and the
// tombstones older than LinkTombstoneTTL (Run, every
// LinkPruneInterval): Caller reads them all at every link handshake. It
// reads first and writes only when something is due; the generation is
// not bumped (nothing a netmap shows changes). A failure is logged
// through a throttle.
func (s *Service) pruneLinkState(ctx context.Context) {
	now := s.clock.Now()
	cutoff := now.Add(-LinkTombstoneTTL)
	var ids []string
	tombs := 0
	err := s.store.View(ctx, func(tx Tx) error {
		is, err := tx.LinkInvites()
		if err != nil {
			return err
		}
		for _, i := range is {
			if now.Sub(i.Expires) >= LinkInviteKeep {
				ids = append(ids, i.ID)
			}
		}
		ts, err := tx.LinkTombstones()
		for _, t := range ts {
			if t.Removed.Before(cutoff) {
				tombs++
			}
		}
		return err
	})
	if err == nil && (len(ids) > 0 || tombs > 0) {
		err = s.store.Update(ctx, func(tx Tx) error {
			errs := []error{tx.DeleteLinkTombstones(cutoff)}
			for _, id := range ids {
				// One revoked since the read is gone already.
				if err := tx.DeleteLinkInvite(id); !errors.Is(err, ErrNotFound) {
					errs = append(errs, err)
				}
			}
			return errors.Join(errs...)
		})
		if err == nil {
			s.logf("link: pruned %d invites and %d tombstones (expired over %v, removed over %v ago)", len(ids), tombs, LinkInviteKeep, LinkTombstoneTTL)
		}
	}
	switch {
	case err == nil:
		if n := s.pruneFails.Recover(); n > 0 {
			s.logf("core: pruning the links' invites and tombstones: recovered after %d failures", n)
		}
	case ctx.Err() == nil:
		if n, log := s.pruneFails.Fail(); log {
			s.logf("core: pruning the links' invites and tombstones: %v (failure %d)", err, n)
		}
	}
}

// LinkCaller is what this server knows of a server that completed the
// link channel's handshake with key Peer: whether a link or a removed
// link's tombstone pins the key (it may ask for a feed), and whether an
// unexpired invite exists, used or not (it may try to accept one: an
// accept of a used invite is answered "already used", T7's alarm).
type LinkCaller struct {
	Known, Invites bool
}

// Caller returns what this server knows of the link dialer peer.
func (s *Service) Caller(ctx context.Context, peer keys.MachinePublic) (c LinkCaller, err error) {
	now := s.clock.Now()
	err = s.store.View(ctx, func(tx Tx) error {
		links, err := tx.Links()
		if err != nil {
			return err
		}
		tombs, err := tx.LinkTombstones()
		if err != nil {
			return err
		}
		invites, err := tx.LinkInvites()
		if err != nil {
			return err
		}
		c.Known = slices.ContainsFunc(links, func(l Link) bool { return l.PeerKey == peer }) ||
			slices.ContainsFunc(tombs, func(t LinkTombstone) bool { return t.PeerKey == peer })
		c.Invites = slices.ContainsFunc(invites, func(i LinkInvite) bool { return now.Before(i.Expires) })
		return nil
	})
	if err != nil {
		return LinkCaller{}, fmt.Errorf("core: link caller %s: %w", peer, err)
	}
	return c, nil
}

// LinkStatus is a link as link list shows it: the link, its peer's last
// contact (zero = never), how many nodes it imported (as stored) and how
// many it exports now.
type LinkStatus struct {
	Link
	Contact            time.Time
	Imported, Exported int
}

// LinkStatuses returns every link's status in name order.
func (s *Service) LinkStatuses(ctx context.Context) (out []LinkStatus, err error) {
	err = s.store.View(ctx, func(tx Tx) error {
		links, err := tx.Links()
		if err != nil {
			return err
		}
		pool, err := tx.Pool()
		if err != nil {
			return err
		}
		nodes, err := tx.Nodes()
		if err != nil {
			return err
		}
		for _, l := range links {
			im, err := tx.LinkImports(l.Name)
			if err != nil {
				return err
			}
			out = append(out, LinkStatus{Link: l, Contact: im.Contact, Imported: len(im.Nodes), Exported: len(s.exportNodes(l, links, pool, nodes, nil))})
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("core: link statuses: %w", err)
	}
	return out, nil
}

// LinkAddrRefused reports whether a peer server's URL may not lead to a:
// an unspecified, loopback, multicast, link-local, private (RFC 1918,
// ULA), site-local (fec0::/10), shared (RFC 6598), "this network"
// (0.0.0.0/8), protocol assignment (192.0.0.0/24), benchmarking
// (198.18.0.0/15) or reserved (240.0.0.0/4) address, or an IPv6 address
// that carries such an IPv4 address (NAT64, 6to4, IPv4-compatible:
// netaddr.EmbeddedIPv4) (protocol-threats T18: a peer must not make this
// server dial its own host or LAN). Documentation ranges stay allowed
// (the lab's LAN is 203.0.113.0/24). The link dialer checks every
// address it connects to; AcceptLinkInvite checks a URL host that is an
// address.
func LinkAddrRefused(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsInterfaceLocalMulticast() || a.IsPrivate() {
		return true
	}
	p := netip.PrefixFrom(a, a.BitLen())
	return netaddr.Within(netaddr.SpecialIPv4, p) || netaddr.Within(linkRefused, p) || slices.ContainsFunc(netaddr.EmbeddedIPv4(a), LinkAddrRefused)
}

// linkRefused are the ranges LinkAddrRefused refuses beyond netip's
// predicates and netaddr.SpecialIPv4.
var linkRefused = []netaddr.Range{
	{Prefix: sharedSpace, Name: "shared address space"},
	{Prefix: netip.MustParsePrefix("192.0.0.0/24"), Name: "protocol assignments"},
	{Prefix: netip.MustParsePrefix("198.18.0.0/15"), Name: "benchmarking"},
	{Prefix: netip.MustParsePrefix("fec0::/10"), Name: "site-local"},
}

// checkPeerURL refuses (ErrInvalidLink) a peer-supplied URL whose host is
// an address LinkAddrRefused refuses, unless Deps.LinkAllowPrivate. A
// host name is checked by the dialer once resolved, at every dial.
func (s *Service) checkPeerURL(u string) error {
	if s.allowPrivate {
		return nil
	}
	host := urlHost(u)
	if a, err := netip.ParseAddr(host); err == nil && LinkAddrRefused(a) {
		return fmt.Errorf("%w: URL host %s is not a public address", ErrInvalidLink, host)
	}
	return nil
}

// urlHost is the host of a URL checkLinkURL accepts, without brackets or
// port.
func urlHost(u string) string {
	_, rest, _ := strings.Cut(u, "://")
	rest = strings.TrimSuffix(rest, "/")
	if h, ok := strings.CutPrefix(rest, "["); ok {
		h, _, _ = strings.Cut(h, "]")
		return h
	}
	h, _, _ := strings.Cut(rest, ":")
	return h
}
