package core

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// Desired is the node's whole desired network state, as the static peer
// file or (later) the netmap describes it.
type Desired struct {
	// NodeKey is the node key the data plane must hold (zero = keep its
	// key); the Backend sets it from its Identity on every apply.
	NodeKey         keys.NodePublic
	Addresses       []netip.Prefix // own overlay addresses; none = no tunnel yet
	OverlayPrefixes []netip.Prefix // the tailnet's prefixes (netmap); for Paths
	ListenPort      uint16         // 0 = any free port
	Peers           []PeerConfig
	// Filter is the inbound packet filter (the netmap's PacketFilter);
	// the zero value passes all, as static peers and a node before its
	// first netmap do.
	Filter FilterSpec
	// DNS is the MagicDNS configuration (the netmap's; nil = off). While
	// it is set the Reconciler routes DNS.ServiceAddr/32 into the tunnel
	// (deriveRouter; it is never in ExtraRoutes or a peer's AllowedIPs).
	// It is not modified once handed to Apply.
	DNS *wire.DNSConfig
	// ExtraRoutes are prefixes routed into the tunnel whether or not a
	// peer's AllowedIPs holds them: 0.0.0.0/0 and ::/0 while an exit node
	// is chosen (plan 3 phase 7), so with the exit peer missing that
	// traffic goes into the tunnel and is dropped there (fail closed).
	ExtraRoutes []netip.Prefix
	// ExitDNS is the exit node's part of DNS, handed to the DNS port with
	// DNS.
	ExitDNS ExitDNS
	// ExitLAN are the host's LAN prefixes while an exit node is chosen:
	// the router keeps them local with ExitDNS.AllowLAN, else sends them
	// through the exit node too (RouterConfig.LAN).
	ExitLAN []netip.Prefix
	// Forward is the forwarding the node does for the tailnet (its served
	// subnet routes); it reaches the Router with the tunnel's addresses.
	Forward Forwarding
}

// Validate reports the first problem that would make d unusable: an
// invalid address, overlay prefix or allowed IP, a zero or repeated peer
// key, or an endpoint that is invalid or has port 0.
func (d Desired) Validate() error {
	for _, p := range d.Addresses {
		if !p.IsValid() {
			return fmt.Errorf("invalid address %q", p)
		}
	}
	for _, p := range d.OverlayPrefixes {
		if !p.IsValid() {
			return fmt.Errorf("invalid overlay prefix %q", p)
		}
	}
	seen := make(map[keys.NodePublic]bool, len(d.Peers))
	for i, p := range d.Peers {
		switch {
		case p.NodeKey.IsZero():
			return fmt.Errorf("peer %d: zero node key", i)
		case seen[p.NodeKey]:
			return fmt.Errorf("peer %d: node key %s listed twice", i, p.NodeKey)
		}
		seen[p.NodeKey] = true
		for _, a := range p.AllowedIPs {
			if !a.IsValid() {
				return fmt.Errorf("peer %s: invalid allowed IP %q", p.NodeKey, a)
			}
		}
		for _, e := range p.Endpoints {
			if !e.IsValid() || e.Port() == 0 {
				return fmt.Errorf("peer %s: invalid endpoint %q", p.NodeKey, e)
			}
		}
	}
	for i, f := range d.Filter.Rules {
		if err := f.Validate(); err != nil {
			return fmt.Errorf("filter rule %d: %w", i, err)
		}
	}
	for _, p := range d.ExtraRoutes {
		if !p.IsValid() {
			return fmt.Errorf("invalid extra route %q", p)
		}
	}
	for _, p := range slices.Concat(d.Forward.Sources, d.Forward.Routes) {
		if !p.IsValid() {
			return fmt.Errorf("invalid forwarding source or route %q", p)
		}
	}
	if d.DNS != nil {
		if err := d.DNS.Validate(); err != nil {
			return fmt.Errorf("DNS: %w", err)
		}
	}
	if v := d.ExitDNS.Via; v.IsValid() && (!v.Is4() || !d.ExitDNS.Active) {
		return fmt.Errorf("exit DNS: %s is no IPv4 exit node address in use", v)
	}
	return nil
}

// DNS is the MagicDNS port: the resolver answering at cfg.ServiceAddr and
// the OS resolver configuration pointing at it. SetDNS(nil, nil, zero)
// turns both off (the OS configuration as it was before). self are the
// node's own addresses, the only sources the resolver answers. exit is
// the exit node's part (ExitDNS): while exit.Active the OS sends every
// name to the resolver (global capture) and names outside the tailnet go
// to exit.Via, never to the host's resolvers; a nil cfg then keeps the
// capture in place (no restore) and answers SERVFAIL, until exit.Active
// ends.
type DNS interface {
	SetDNS(ctx context.Context, cfg *wire.DNSConfig, self []netip.Prefix, exit ExitDNS) error
}

// ExitDNS is DNS's exit-node state (plan 3 phase 7).
type ExitDNS struct {
	// Active: an exit node is chosen, present or not: every name goes to
	// the resolver, and names outside the tailnet only through Via.
	Active bool
	// Via is the exit peer's IPv4 overlay address while that peer is in
	// the netmap with an approved exit offer (and the server runs
	// MagicDNS); zero otherwise, when such names get SERVFAIL.
	Via netip.Addr
	// AllowLAN: host resolvers in a LAN range are asked directly (through
	// the bypass hook); Via only when the host has none there.
	AllowLAN bool
	// Serve: this node is an approved exit node (and the server runs
	// MagicDNS): it answers UDP 53 at its own IPv4 overlay address for the
	// sources its packet filter allows, from its host's resolvers.
	Serve bool
}

// IsZero reports whether e asks nothing of DNS.
func (e ExitDNS) IsZero() bool { return e == ExitDNS{} }

// FilterSpec is the inbound packet filter the node enforces. Enforce
// false passes every packet (Rules are ignored); Enforce true accepts an
// inbound packet only when one of Rules allows it (or it answers a flow
// the node started), so no rules means deny all inbound.
type FilterSpec struct {
	Enforce bool
	Rules   []wire.FilterRule
	// SSH: the node serves SSH (plan 8). While enforcing, a TCP SYN to one
	// of the node's own addresses on SSHPort passes only from an address
	// in SSHFrom (sorted; the peers SSH lets in), whatever Rules say, and
	// a fragmented one never. False (SSHFrom nil): Rules decide that port
	// like any other.
	SSH     bool
	SSHFrom []netip.Addr
}

// equal reports whether a and b are the same spec, rule by rule.
func (a FilterSpec) equal(b FilterSpec) bool {
	if !a.Enforce && !b.Enforce {
		return true // both pass all; rules are ignored
	}
	return a.Enforce == b.Enforce && a.sshEqual(b) && slices.EqualFunc(a.Rules, b.Rules, func(x, y wire.FilterRule) bool {
		return slices.Equal(x.SrcPrefixes, y.SrcPrefixes) && slices.Equal(x.Dsts, y.Dsts) && slices.Equal(x.Proto, y.Proto)
	})
}

// sshEqual reports whether a and b admit the same SYNs to SSHPort by
// their SSH fields.
func (a FilterSpec) sshEqual(b FilterSpec) bool {
	return a.SSH == b.SSH && slices.Equal(a.SSHFrom, b.SSHFrom)
}

// PacketFilter is the inbound packet filter port. A new filter passes
// all until its first SetRules. SetRules replaces the
// rules at once (packets in flight see the old or the new set, never a
// mix); self are the node's own addresses, the destinations of local
// delivery. It cannot fail: the rules are valid (Desired.Validate).
type PacketFilter interface {
	SetRules(spec FilterSpec, self []netip.Prefix)
}

// ReconcilerDeps are the ports a Reconciler drives. DataPlane and Router
// are required; Paths is nil when the data plane keeps wireguard-go's
// stock bind, Filter nil when the node runs no packet filter, Logf nil
// to discard.
type ReconcilerDeps struct {
	DataPlane DataPlane
	Router    Router
	Paths     Paths
	Filter    PacketFilter
	DNS       DNS // nil: no MagicDNS resolver
	Logf      func(format string, args ...any)
}

// Reconciler turns a Desired state into PacketFilter, Paths, DataPlane
// and Router calls. It remembers what each port last accepted and calls a
// port only when its part of the state changed (or its last call failed).
// Safe for concurrent use; calls are serialised.
type Reconciler struct {
	dp     DataPlane
	router Router
	paths  Paths        // nil: the stock bind, no Paths calls
	filter PacketFilter // nil: no filter
	dns    DNS          // nil: no resolver
	logf   func(format string, args ...any)

	mu       sync.Mutex
	lastFlt  FilterSpec     // what filter holds (a new filter passes all)
	lastSelf []netip.Prefix // the own addresses filter holds
	pathsOK  bool           // lastOverlay and lastPeers are what paths holds
	lastOvl  []netip.Prefix
	lastPeer []PeerConfig
	dpOK     bool // lastDP is what the data plane holds
	lastDP   DataPlaneConfig
	routerOK bool // lastRouter is what the router holds
	lastRtr  RouterConfig
	dnsOK    bool // lastDNS and lastDNSSelf are what dns holds (a new one is off)
	lastDNS  *wire.DNSConfig
	lastDNSS []netip.Prefix
	lastExit ExitDNS
	// loggedExit is the exit DNS state last logged.
	loggedExit ExitDNS
	// fwdFail is, per family, why the router holds lastRtr without that
	// family's forwarding (an ErrForwarding failure; Forwarding.without),
	// zero when it holds all of lastRtr. Written under mu and fwdMu, read
	// under either: a status read never waits for an Apply in progress.
	// fwdStale: retryForwarding asked for a new try that has not set the
	// router yet, so fwdFail is not this Up's result (forwardFailure).
	fwdMu    sync.Mutex
	fwdFail  fwdFailure
	fwdStale bool
	// fwdRetry: the next setRouter tries the failed forwarding again even
	// if it is unchanged (retryForwarding).
	fwdRetry bool
}

// NewReconciler returns a Reconciler driving the ports in d.
func NewReconciler(d ReconcilerDeps) *Reconciler {
	return &Reconciler{dp: d.DataPlane, router: d.Router, paths: d.Paths, filter: d.Filter, dns: d.DNS, logf: lf.Or(d.Logf), dnsOK: true}
}

// Apply validates d, then sets the packet filter first, so no peer is
// ever reachable under rules older than its netmap; then tells Paths the
// overlay (overlay prefixes plus own addresses) and the peers, so the
// connection manager knows every peer before WireGuard sends to it; then
// applies the data plane config (it creates the tunnel interface) and the
// derived router config, and last the DNS port, so the OS is pointed at
// the service address only once the route to it is in. Turning DNS off
// goes first instead, before the route leaves. A port whose config is
// unchanged since its last successful call is not called.
func (r *Reconciler) Apply(ctx context.Context, d Desired) error {
	if err := d.Validate(); err != nil {
		return fmt.Errorf("reconciler: %w", err)
	}
	dpc := DataPlaneConfig{
		NodeKey:    d.NodeKey,
		Addresses:  slices.Clone(d.Addresses),
		ListenPort: d.ListenPort,
		Peers:      clonePeers(d.Peers),
	}
	extra := slices.Clone(d.ExtraRoutes)
	if d.DNS != nil {
		extra = append(extra, netip.PrefixFrom(d.DNS.ServiceAddr, 32))
	}
	rc := deriveRouter(dpc, extra)
	if len(rc.Addresses) > 0 && !d.Forward.IsZero() {
		rc.Forward = Forwarding{IPv4: d.Forward.IPv4, IPv6: d.Forward.IPv6, SNAT: d.Forward.SNAT, Sources: slices.Clone(d.Forward.Sources),
			Routes: slices.Clone(d.Forward.Routes)}
	}
	if len(rc.Addresses) > 0 && d.ExitDNS.Active {
		rc.LAN, rc.AllowLAN = slices.Clone(d.ExitLAN), d.ExitDNS.AllowLAN
	}

	// Paths treats every peer route like the overlay: a candidate inside
	// one would be routed into the tunnel it is meant to carry.
	overlay := slices.Concat(d.OverlayPrefixes, d.Addresses, peerRoutes(d.Peers, d.OverlayPrefixes))

	r.mu.Lock()
	defer r.mu.Unlock()
	// The filter is set tighten-first, loosen-last: rules no looser than
	// the ones in force go in before the peers change (no peer of this
	// netmap is reachable under older, looser rules), looser ones only
	// after every other port succeeded (a peer the data plane still holds
	// never sees rules looser than its netmap's), and a change that is
	// both goes in as what old and new both allow first (filterOrder).
	dnsOn := d.DNS != nil || !d.ExitDNS.IsZero()
	dnsChange := r.dns != nil && (!r.dnsOK || !equalDNS(d.DNS, r.lastDNS) || d.ExitDNS != r.lastExit || dnsOn && !slices.Equal(d.Addresses, r.lastDNSS))
	// Turning DNS off never holds up the other ports (a Down must still
	// remove the peers); its failure is reported after them and retried.
	var dnsOff error
	if dnsChange && !dnsOn {
		dnsOff, dnsChange = r.setDNS(ctx, nil, nil, ExitDNS{}), false
	}
	var loosen func()
	if r.filter != nil && (!d.Filter.equal(r.lastFlt) || !slices.Equal(d.Addresses, r.lastSelf)) {
		spec, self := d.Filter, slices.Clone(d.Addresses)
		switch order, interim := filterOrder(r.lastFlt, r.lastSelf, spec, self); order {
		case filterTighten:
			r.setFilter(spec, self)
		case filterMixed:
			// The interim spec takes only the own addresses both sides
			// hold: the data plane may not hold a new one yet (local
			// delivery passes stateless TCP), and a failed port leaves the
			// interim in force.
			r.setFilter(interim, commonPrefixes(r.lastSelf, self))
			loosen = func() { r.setFilter(spec, self) }
		default:
			loosen = func() { r.setFilter(spec, self) }
		}
	}
	if r.paths != nil && (!r.pathsOK || !slices.Equal(overlay, r.lastOvl) || !slices.EqualFunc(dpc.Peers, r.lastPeer, EqualPeer)) {
		r.paths.SetOverlay(slices.Clone(overlay))
		r.paths.SetPeers(clonePeers(dpc.Peers))
		r.pathsOK, r.lastOvl, r.lastPeer = true, overlay, clonePeers(dpc.Peers)
	}
	if !r.dpOK || !equalDataPlane(dpc, r.lastDP) {
		r.dpOK = false
		if err := r.dp.Apply(ctx, dpc); err != nil {
			return fmt.Errorf("reconciler: data plane: %w", err)
		}
		r.dpOK, r.lastDP = true, dpc
		r.logf("data plane: %d address(es), %d peer(s)", len(dpc.Addresses), len(dpc.Peers))
	}
	if !r.routerOK || !equalRouter(rc, r.lastRtr) {
		r.routerOK = false
		if err := r.setRouter(ctx, rc); err != nil {
			return fmt.Errorf("reconciler: router: %w", err)
		}
		r.routerOK, r.lastRtr = true, rc
		switch held := rc.Forward.without(r.fwdFail); {
		case r.fwdFail.any():
			unserved := slices.DeleteFunc(slices.Clone(rc.Forward.Routes), func(p netip.Prefix) bool { return slices.Contains(held.Routes, p) })
			r.logf("router: %d address(es), %d route(s), forwarding not set up (routes %v not served)", len(rc.Addresses), len(rc.Routes), unserved)
		case rc.Forward.IsZero():
			r.logf("router: %d address(es), %d route(s)", len(rc.Addresses), len(rc.Routes))
		default:
			r.logf("router: %d address(es), %d route(s), forwarding (IPv4 %t, IPv6 %t, SNAT %t)", len(rc.Addresses), len(rc.Routes),
				rc.Forward.IPv4, rc.Forward.IPv6, rc.Forward.SNAT)
		}
	}
	if loosen != nil {
		loosen()
	}
	if dnsChange {
		return r.setDNS(ctx, d.DNS, slices.Clone(d.Addresses), d.ExitDNS)
	}
	return dnsOff
}

// release sets the router to nothing and turns DNS off, whatever the
// last Apply held: what a crashed run left for this one (the router's
// kept exit table, a DNS capture half made by a failed Apply) goes too
// (fix round 2 F3). Both are tried; their errors are joined.
func (r *Reconciler) release(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	var errs []error
	r.routerOK = false
	if err := r.router.Set(ctx, RouterConfig{}); err != nil {
		errs = append(errs, fmt.Errorf("reconciler: router: %w", err))
	} else {
		r.routerOK, r.lastRtr = true, RouterConfig{}
		r.setFwdFail(fwdFailure{})
	}
	if r.dns != nil {
		errs = append(errs, r.setDNS(ctx, nil, nil, ExitDNS{}))
	}
	return errors.Join(errs...)
}

// forget makes the next Apply set the router and DNS whatever it
// last set (rework, invariant 2): a release must not trust what an
// earlier, maybe failed, Apply left recorded.
func (r *Reconciler) forget() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.routerOK, r.dnsOK = false, false
}

// setRouter hands rc to the router. When only its forwarding fails
// (ErrForwarding), the routes of the failed family are not served
// rather than the netmap failed (plan 3 row 101, per family since task
// 88): rc with Forward cut to the families that work (Forwarding.without;
// a *ForwardingError names the family, any other ErrForwarding fails all
// asked) is set instead, down to rc without Forward, which takes out
// what forwarding the failed call left, so none of it stays half in
// place, and the failures are kept in fwdFail. As the router then counts
// as holding rc, an equal rc is not set again; a change elsewhere in rc
// (a peer's routes) sets it without the failed forwarding, so the failing
// commands are not rerun: only a change of the forwarding itself, or
// retryForwarding, tries it again.
func (r *Reconciler) setRouter(ctx context.Context, rc RouterConfig) error {
	retry := r.fwdRetry
	r.fwdRetry = false
	if r.fwdFail.any() && !retry && rc.Forward.equal(r.lastRtr.Forward) {
		kept := rc
		kept.Forward = rc.Forward.without(r.fwdFail)
		return r.router.Set(ctx, kept) // fwdFail stays: that forwarding is still not set up
	}
	var fail fwdFailure
	var errs []error
	for {
		c := rc
		c.Forward = rc.Forward.without(fail)
		err := r.router.Set(ctx, c)
		if err != nil && ctx.Err() != nil {
			// Cut short (Down, a stream reopen): never a forwarding failure,
			// whatever the router said, so the netmap fails, routerOK stays
			// false and the next Apply sets rc again.
			r.fwdRetry = retry
			return errors.Join(append(errs, err)...)
		}
		if err == nil {
			r.setFwdFail(fail)
			return nil
		}
		if c.Forward.IsZero() || !errors.Is(err, ErrForwarding) {
			r.setFwdFail(fwdFailure{})
			switch {
			case len(errs) == 0:
			case c.Forward.IsZero():
				err = fmt.Errorf("without forwarding: %w", err)
			default: // one family left (a failed family is never asked again)
				err = fmt.Errorf("with %s forwarding only: %w", family(c.Forward.IPv6), err)
			}
			return errors.Join(append(errs, err)...)
		}
		errs = append(errs, err)
		fail = fail.add(c.Forward, err)
	}
}

func (r *Reconciler) setFwdFail(f fwdFailure) {
	r.fwdMu.Lock()
	r.fwdFail, r.fwdStale = f, false
	r.fwdMu.Unlock()
}

// forwardFailure is, per family, why the router holds the last config
// without that family's forwarding (zero: it holds all of it), as the
// last Set since retryForwarding found it: zero while a retry has not
// set the router yet, so a new Up never takes the old failure for its
// own.
func (r *Reconciler) forwardFailure() fwdFailure {
	r.fwdMu.Lock()
	defer r.fwdMu.Unlock()
	if r.fwdStale {
		return fwdFailure{}
	}
	return r.fwdFail
}

// forwardingError is the router's forwarding failures joined (nil:
// none), stale or not.
func (r *Reconciler) forwardingError() error {
	r.fwdMu.Lock()
	defer r.fwdMu.Unlock()
	return errors.Join(r.fwdFail.v4, r.fwdFail.v6)
}

// retryForwarding makes the next Apply set the router again when its
// forwarding failed (a new Up: the user may have fixed the cause).
func (r *Reconciler) retryForwarding() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fwdFail.any() {
		r.routerOK, r.fwdRetry = false, true
		r.fwdMu.Lock()
		r.fwdStale = true
		r.fwdMu.Unlock()
	}
}

// setDNS hands cfg, self and exit to the DNS port and records them as
// what it holds once it succeeded.
func (r *Reconciler) setDNS(ctx context.Context, cfg *wire.DNSConfig, self []netip.Prefix, exit ExitDNS) error {
	r.dnsOK = false
	if err := r.dns.SetDNS(ctx, cfg, self, exit); err != nil {
		return fmt.Errorf("reconciler: DNS: %w", err)
	}
	r.dnsOK, r.lastDNS, r.lastDNSS, r.lastExit = true, cfg, self, exit
	switch {
	case cfg == nil && exit.Active:
		r.logf("MagicDNS: off on the server; names outside the tailnet get SERVFAIL while the exit node is chosen")
	case cfg == nil:
		r.logf("MagicDNS: off")
	default:
		r.logf("MagicDNS: %s at %s, %d record(s)", cfg.Suffix, cfg.ServiceAddr, len(cfg.Records))
	}
	if exit != r.loggedExit {
		r.loggedExit = exit
		r.logf("exit DNS: every name to the resolver %t, through %v, LAN resolvers %t, answering as an exit node %t", exit.Active, exit.Via, exit.AllowLAN, exit.Serve)
	}
	return nil
}

// equalDNS reports whether a and b are the same configuration (both nil
// included).
func equalDNS(a, b *wire.DNSConfig) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Suffix == b.Suffix && a.ServiceAddr == b.ServiceAddr && slices.Equal(a.SearchDomains, b.SearchDomains) &&
		slices.Equal(a.Upstreams, b.Upstreams) && maps.EqualFunc(a.Records, b.Records, slices.Equal[[]netip.Addr])
}

// setFilter hands the filter spec and self and records them as what it
// holds.
func (r *Reconciler) setFilter(spec FilterSpec, self []netip.Prefix) {
	r.filter.SetRules(spec, self)
	r.lastFlt, r.lastSelf = spec, self
	if spec.Enforce {
		r.logf("packet filter: %d rule(s)", len(spec.Rules))
	} else {
		r.logf("packet filter: off (passing all)")
	}
}

// sshPortOpen reports whether the filter in force may let a SYN to port
// 22 through: it admits SSH from some peer, or passes all (also before
// its first rules), or there is no filter.
func (r *Reconciler) sshPortOpen() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.filter == nil || !r.lastFlt.Enforce || r.lastFlt.SSH && len(r.lastFlt.SSHFrom) > 0
}

// How a filter change is ordered against the peers.
const (
	filterTighten = iota // allows no more than before: set before the peers change
	filterLoosen         // allows no less than before: set after every port
	filterMixed          // both: an interim spec allowing only what both allow before, the new spec after
)

// filterOrder classifies the change from (old, oldSelf) to (next,
// nextSelf) and, for a mixed change, returns the interim spec to set
// before the peers. Pass-all is the loosest spec; enforcing after
// pass-all tightens. Rules are compared per destination entry (one
// prefix and port range) and protocol list: what a spec allows at an
// entry is the union of the sources of its rules holding that entry,
// compared as sets of prefixes (exactly: a prefix covering another
// counts as different). So a subnet route approved or revoked at a
// router, which adds or removes entries in rules that keep the rest,
// loosens or tightens; it is never mixed. The interim spec allows, at
// each entry both hold, the sources both allow, so it allows a packet
// only when old and next both do. A change of own addresses under
// enforcement is mixed with a deny-all interim. The SSH admission
// (FilterSpec.SSH) is one more entry: a change of it tightens when both
// admit and next admits a subset, loosens when a superset, and is mixed
// otherwise (SSH turning on or off: its sources replace the rules' at
// that port), with an interim admitting only the sources both admit
// (none when either side does not admit by SSH).
func filterOrder(old FilterSpec, oldSelf []netip.Prefix, next FilterSpec, nextSelf []netip.Prefix) (int, FilterSpec) {
	switch {
	case !next.Enforce:
		return filterLoosen, FilterSpec{}
	case !old.Enforce:
		return filterTighten, FilterSpec{}
	case !slices.Equal(oldSelf, nextSelf):
		return filterMixed, FilterSpec{Enforce: true}
	}
	o, n := indexRules(old.Rules), indexRules(next.Rules)
	tight, loose := covers(o, n), covers(n, o) // both: the same rules
	sshSame, both := old.sshEqual(next), old.SSH && next.SSH
	switch {
	case tight && (sshSame || both && subset(next.SSHFrom, old.SSHFrom)):
		return filterTighten, FilterSpec{}
	case loose && (sshSame || both && subset(old.SSHFrom, next.SSHFrom)):
		return filterLoosen, FilterSpec{}
	}
	var interim FilterSpec
	switch {
	case tight:
		interim = FilterSpec{Enforce: true, Rules: next.Rules}
	case loose:
		interim = FilterSpec{Enforce: true, Rules: old.Rules}
	default:
		interim = interimSpec(o, n)
	}
	switch {
	case sshSame:
		interim.SSH, interim.SSHFrom = next.SSH, next.SSHFrom
	case both:
		interim.SSH, interim.SSHFrom = true, slices.DeleteFunc(slices.Clone(next.SSHFrom), func(a netip.Addr) bool { return !slices.Contains(old.SSHFrom, a) })
	default:
		interim.SSH = true // turning on or off: nobody to port 22 meanwhile
	}
	return filterMixed, interim
}

// subset reports whether every address of a is in b.
func subset(a, b []netip.Addr) bool {
	return !slices.ContainsFunc(a, func(x netip.Addr) bool { return !slices.Contains(b, x) })
}

// interimSpec allows, at every entry o and n both hold, the sources both
// allow there: one rule per common source set and protocol list, with
// the entries in n's order.
func interimSpec(o, n *ruleIndex) FilterSpec {
	common := map[[2]int][]netip.Prefix{} // (o's rule list, n's rule list) -> sources both allow
	type group struct {
		lists [2]int
		proto string
	}
	at := map[group]int{} // -> index in spec.Rules
	spec := FilterSpec{Enforce: true}
	for _, k := range n.order {
		ol, ok := o.keys[k]
		if !ok {
			continue
		}
		pair := [2]int{ol, n.keys[k]}
		src, seen := common[pair]
		if !seen {
			src = n.commonSources(pair[1], o, ol)
			common[pair] = src
		}
		if len(src) == 0 {
			continue
		}
		g := group{pair, k.proto}
		i, ok := at[g]
		if !ok {
			i = len(spec.Rules)
			at[g] = i
			spec.Rules = append(spec.Rules, wire.FilterRule{SrcPrefixes: src, Proto: n.protos[k.proto]})
		}
		spec.Rules[i].Dsts = append(spec.Rules[i].Dsts, k.d)
	}
	return spec
}

// commonPrefixes is the prefixes of b also in a, in b's order.
func commonPrefixes(a, b []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range b {
		if slices.Contains(a, p) {
			out = append(out, p)
		}
	}
	return out
}

// dstKey is one destination entry under one protocol list (as
// fmt.Sprint prints it).
type dstKey struct {
	d     wire.NetPortRange
	proto string
}

// ruleIndex indexes a spec's rules by destination entry. The rules
// holding one entry form a rule list; equal lists are interned, so
// entries that share their rules (every entry of a compiled rule, as a
// rule's sources are shared by its destinations) are compared once, not
// once per entry. Every list is a window of one array holding each
// (entry, rule) pair once, so the index is linear in the spec's
// destinations however many rules share an entry.
type ruleIndex struct {
	rules []wire.FilterRule
	// src is every (source prefix, rule) pair, sorted by prefix, then
	// rule: with a list's rules as a bit set (bits, made on first use),
	// "does list l allow p" is a binary search plus the rules allowing
	// p, not a walk of the rules in l, and the index is a flat array.
	src    []srcRule
	bits   [][]uint64
	keys   map[dstKey]int // -> rule list
	lists  [][]int        // rule lists: rule indexes, in order
	order  []dstKey       // first-seen
	protos map[string][]int
}

func indexRules(rs []wire.FilterRule) *ruleIndex {
	nsrc := 0
	for _, r := range rs {
		nsrc += len(r.SrcPrefixes)
	}
	x := &ruleIndex{rules: rs, src: make([]srcRule, 0, nsrc), keys: map[dstKey]int{}, protos: map[string][]int{}}
	type slot struct{ n, last, off int }
	slots := map[dstKey]slot{}
	protos := make([]string, len(rs))
	// Pass 1: each entry's rule count (a repeat within a rule counts once).
	for i, r := range rs {
		for _, p := range r.SrcPrefixes {
			x.src = append(x.src, srcRule{p, i})
		}
		protos[i] = fmt.Sprint(r.Proto)
		x.protos[protos[i]] = r.Proto
		for _, d := range r.Dsts {
			k := dstKey{d, protos[i]}
			sl, ok := slots[k]
			switch {
			case !ok:
				x.order = append(x.order, k)
			case sl.last == i:
				continue
			}
			slots[k] = slot{n: sl.n + 1, last: i}
		}
	}
	// Pass 2: the rule indexes into one array, each entry's in a window.
	total := 0
	for _, k := range x.order {
		sl := slots[k]
		slots[k], total = slot{off: total, last: -1}, total+sl.n
	}
	all := make([]int, total)
	for i, r := range rs {
		for _, d := range r.Dsts {
			k := dstKey{d, protos[i]}
			if sl := slots[k]; sl.last != i {
				all[sl.off+sl.n] = i
				slots[k] = slot{n: sl.n + 1, last: i, off: sl.off}
			}
		}
	}
	slices.SortFunc(x.src, func(a, b srcRule) int { return cmp.Or(comparePrefix(a.p, b.p), cmp.Compare(a.rule, b.rule)) })
	// Equal windows share one list id.
	intern := map[string]int{}
	var sig []byte
	for _, k := range x.order {
		sl := slots[k]
		l := all[sl.off : sl.off+sl.n : sl.off+sl.n]
		sig = sig[:0]
		for _, i := range l {
			sig = binary.LittleEndian.AppendUint32(sig, uint32(i))
		}
		id, ok := intern[string(sig)]
		if !ok {
			id = len(x.lists)
			intern[string(sig)], x.lists = id, append(x.lists, l)
		}
		x.keys[k] = id
	}
	return x
}

// listHas reports whether a rule of list l allows source p.
func (x *ruleIndex) listHas(l int, p netip.Prefix) bool {
	return x.firstIn(l, p) >= 0
}

// commonSources is the sources list l of x allows that list ol of o
// allows too, in x's first-seen order, each once: a source counts at the
// first rule of l allowing it (x's source index), so no set is built.
func (x *ruleIndex) commonSources(l int, o *ruleIndex, ol int) []netip.Prefix {
	rs := x.lists[l]
	keep := func(j int, p netip.Prefix) bool { return (len(rs) == 1 || x.firstIn(l, p) == j) && o.listHas(ol, p) }
	n := 0 // counted first, so the list is allocated once at its size
	for _, j := range rs {
		for _, p := range x.rules[j].SrcPrefixes {
			if keep(j, p) {
				n++
			}
		}
	}
	if n == 0 {
		return nil
	}
	out := make([]netip.Prefix, 0, n)
	for _, j := range rs {
		for _, p := range x.rules[j].SrcPrefixes {
			if keep(j, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

// srcRule is one source prefix of one rule.
type srcRule struct {
	p    netip.Prefix
	rule int
}

// firstIn is the first rule of list l allowing p (-1: none).
func (x *ruleIndex) firstIn(l int, p netip.Prefix) int {
	k, _ := slices.BinarySearchFunc(x.src, p, func(e srcRule, p netip.Prefix) int { return comparePrefix(e.p, p) })
	if k == len(x.src) || x.src[k].p != p {
		return -1
	}
	b := x.listBits(l)
	for ; k < len(x.src) && x.src[k].p == p; k++ {
		if i := x.src[k].rule; b[i/64]&(1<<(i%64)) != 0 {
			return i
		}
	}
	return -1
}

// listBits is list l's rules as a bit set, made on first use.
func (x *ruleIndex) listBits(l int) []uint64 {
	if x.bits == nil {
		x.bits = make([][]uint64, len(x.lists))
	}
	if x.bits[l] == nil {
		b := make([]uint64, (len(x.rules)+63)/64)
		for _, i := range x.lists[l] {
			b[i/64] |= 1 << (i % 64)
		}
		x.bits[l] = b
	}
	return x.bits[l]
}

// covers reports whether a allows everything b allows, entry by entry.
func covers(a, b *ruleIndex) bool {
	memo := map[[2]int]bool{} // (a's list, b's list) -> covers
	for k, bl := range b.keys {
		al, ok := a.keys[k]
		if !ok {
			return false
		}
		pair := [2]int{al, bl}
		v, seen := memo[pair]
		if !seen {
			v = !slices.ContainsFunc(b.lists[bl], func(j int) bool {
				return slices.ContainsFunc(b.rules[j].SrcPrefixes, func(p netip.Prefix) bool { return !a.listHas(al, p) })
			})
			memo[pair] = v
		}
		if !v {
			return false
		}
	}
	return true
}

// deriveRouter routes every peer's allowed IPs and extra through the
// tunnel. Without addresses there is no tunnel interface, so nothing is
// routed.
func deriveRouter(c DataPlaneConfig, extra []netip.Prefix) RouterConfig {
	if len(c.Addresses) == 0 {
		return RouterConfig{}
	}
	var routes []netip.Prefix
	for _, a := range extra {
		routes = append(routes, a.Masked())
	}
	for _, p := range c.Peers {
		for _, a := range p.AllowedIPs {
			routes = append(routes, a.Masked())
		}
	}
	slices.SortFunc(routes, comparePrefix)
	return RouterConfig{Addresses: slices.Clone(c.Addresses), Routes: slices.Compact(routes)}
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return cmp.Compare(a.Bits(), b.Bits())
}

func clonePeers(ps []PeerConfig) []PeerConfig {
	out := slices.Clone(ps)
	for i := range out {
		out[i].AllowedIPs = slices.Clone(out[i].AllowedIPs)
		out[i].Endpoints = slices.Clone(out[i].Endpoints)
	}
	return out
}

func equalDataPlane(a, b DataPlaneConfig) bool {
	return a.NodeKey == b.NodeKey && a.ListenPort == b.ListenPort && slices.Equal(a.Addresses, b.Addresses) &&
		slices.EqualFunc(a.Peers, b.Peers, EqualPeer)
}

// EqualPeer reports whether a and b are the same peer config, including
// the order of allowed IPs and endpoints.
func EqualPeer(a, b PeerConfig) bool {
	return a.NodeKey == b.NodeKey && a.DiscoKey == b.DiscoKey && a.HomeDERP == b.HomeDERP &&
		slices.Equal(a.AllowedIPs, b.AllowedIPs) && slices.Equal(a.Endpoints, b.Endpoints)
}

func equalRouter(a, b RouterConfig) bool {
	return slices.Equal(a.Addresses, b.Addresses) && slices.Equal(a.Routes, b.Routes) && a.Forward.equal(b.Forward) &&
		slices.Equal(a.LAN, b.LAN) && a.AllowLAN == b.AllowLAN
}

// peerRoutes is the peers' allowed IPs outside the overlay prefixes (the
// subnet routes they serve), in peer order. An exit peer's default
// routes are not among them: as overlay to Paths they would rule out
// every endpoint, and they cover every LAN.
func peerRoutes(peers []PeerConfig, overlay []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range peers {
		for _, a := range p.AllowedIPs {
			if a.Bits() > 0 && !slices.ContainsFunc(overlay, func(o netip.Prefix) bool { return o.Contains(a.Addr()) && o.Bits() <= a.Bits() }) {
				out = append(out, a)
			}
		}
	}
	return out
}
