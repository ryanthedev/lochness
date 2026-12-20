package nesettings

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/backoff"
	"github.com/ryanthedev/lochness/internal/kernel/clock"
	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/kernel/netaddr"
	"github.com/ryanthedev/lochness/internal/node/core"
	pclock "github.com/ryanthedev/lochness/internal/platform/clock"
)

// Defaults for the zero Options fields, and the retry schedule.
const (
	DefaultMTU          = 1280
	DefaultApplyTimeout = 10 * time.Second
	RetryBase           = time.Second
	RetryMax            = 30 * time.Second
	// MaxUnconfirmedRetries is how often an apply that came back
	// unconfirmed (with a utun attached) is retried before the router
	// waits for a changed config.
	MaxUnconfirmedRetries = 5
)

// ErrUnconfirmed is what an Applier wraps when the system did not confirm
// the settings in time but the utun fd was found: the fd is used and the
// settings are retried.
var ErrUnconfirmed = errors.New("nesettings: settings not confirmed")

// ErrClosed is returned by Set after Close.
var ErrClosed = errors.New("nesettings: router closed")

// errNoFD is an apply that succeeded without a utun fd.
var errNoFD = errors.New("nesettings: utun fd not found")

// Applier applies one settings JSON and returns the utun fd (-1 when not
// found). It blocks until the settings are applied, fail, or ctx ends,
// and must return once ctx is done.
type Applier interface {
	Apply(ctx context.Context, settingsJSON []byte) (fd int, err error)
}

// Options configure New.
type Options struct {
	Applier      Applier
	MTU          int           // 0 = DefaultMTU
	ApplyTimeout time.Duration // 0 = DefaultApplyTimeout
	Clock        clock.Clock   // nil = the real clock
	OnTUN        func(fd int)  // the first fd an apply returns, and every later different one; nil = ignored
	Logf         lf.Func       // nil = discard
	// StartDNS is all-names DNS to render before the first SetDNS, and
	// only while the routes hold both default routes: a restart with an
	// exit node in use (the stored MagicDNS address) then applies its
	// routes and DNS together, never routes alone first. nil = none.
	StartDNS *DNS
}

// State is what Router.State reports.
type State struct {
	Applied     bool // the latest config is applied and confirmed
	Unconfirmed bool // the last apply came back unconfirmed (utun attached, settings not confirmed)
}

// Router implements core.Router over an Applier. It is safe for
// concurrent use.
type Router struct {
	o           Options
	closeCtx    context.Context
	cancelClose context.CancelFunc
	applyMu     chan struct{}  // one apply at a time: holding it is a value in its one slot
	applies     sync.WaitGroup // applies in flight; Add only under mu while !closed
	retries     sync.WaitGroup // armed or running retry callbacks

	mu          sync.Mutex
	cfg         core.RouterConfig // the latest Set's config
	dns         *DNS              // the latest SetDNS's settings; nil none
	startDNS    *DNS              // Options.StartDNS until the first SetDNS
	want        []byte            // the latest settings JSON (cfg and dns rendered)
	applied     []byte            // the settings the system holds: none at first
	ok          bool              // an apply has succeeded
	fd          int               // the fd last passed to OnTUN; -1 none
	unconfirmed bool
	unconfTries int   // unconfirmed applies of want
	exhausted   bool  // want stays unconfirmed until it changes
	lastErr     error // the last failure of want
	bo          backoff.Backoff
	timer       clock.Timer
	pending     *int // the armed or running retry's token; nil none
	closed      bool
}

// Invariant: pending != nil or exhausted only while want's last apply
// failed, so lastErr != nil then. A Set of want is refused meanwhile:
// the retry, which keeps its token until its apply ends, owns want.

var _ core.Router = (*Router)(nil)

// New returns a Router; nothing is applied until Set.
func New(o Options) *Router {
	o.MTU = cmp.Or(o.MTU, DefaultMTU)
	o.ApplyTimeout = cmp.Or(o.ApplyTimeout, DefaultApplyTimeout)
	if o.Clock == nil {
		o.Clock = pclock.Real{}
	}
	if o.OnTUN == nil {
		o.OnTUN = func(int) {}
	}
	o.Logf = lf.Or(o.Logf)
	r := &Router{o: o, applyMu: make(chan struct{}, 1), fd: -1, bo: backoff.Backoff{Base: RetryBase, Max: RetryMax}}
	r.closeCtx, r.cancelClose = context.WithCancel(context.Background())
	r.applied = r.render(core.RouterConfig{}, nil) // before startDNS: with no routes it renders nothing anyway
	if o.StartDNS != nil {
		sd := *o.StartDNS
		sd.Global = true
		r.startDNS = &sd
	} // no settings yet: an empty config needs no apply
	return r
}

// DNS is the resolver settings Swift applies as NEDNSSettings (dns in
// the settings JSON): queries for MatchDomains go to Servers, short names
// get SearchDomains. Global (an exit node is chosen) sends every name to
// Servers: rendered as match_domains [""] with "global": true, and only
// while the routes hold both default routes (see render).
type DNS struct {
	Servers       []netip.Addr
	MatchDomains  []string
	SearchDomains []string
	Global        bool
}

// settings is the JSON the Swift provider applies.
type settings struct {
	V              int            `json:"v"`
	Addresses      []netip.Prefix `json:"addresses"`
	IncludedRoutes []netip.Prefix `json:"included_routes"`
	ExcludedRoutes []netip.Prefix `json:"excluded_routes"`
	MTU            int            `json:"mtu"`
	DNS            *dnsSettings   `json:"dns"` // null: no DNS settings
}

type dnsSettings struct {
	Servers       []netip.Addr `json:"servers"`
	MatchDomains  []string     `json:"match_domains"`
	SearchDomains []string     `json:"search_domains"`
	Global        bool         `json:"global"`
}

// allDNS is match_domains of global DNS: the empty domain matches every
// name (NEDNSSettings.matchDomains [""]). Only the global render has it:
// "" in a DNS's MatchDomains is dropped otherwise (Swift refuses [""]
// without "global": true).
var allDNS = []string{""}

// blockedDNS is the DNS rendered while the routes hold both default
// routes and no DNS is set, nor StartDNS: an exit node chosen while the
// server never gave a MagicDNS address (refused for MagicDNS off, plan 4
// row 89). Every name goes to a TEST-NET-1 address (RFC 5737) inside the
// tunnel that no peer holds, so queries are dropped there (counted as
// no_peer_dropped) instead of reaching the LAN's resolver: no DNS leaks
// while internet traffic is blocked.
var blockedDNS = DNS{Servers: []netip.Addr{netip.MustParseAddr("192.0.2.53")}, Global: true}

// render is the settings JSON of cfg and d. Global DNS is rendered only
// while cfg routes both default routes into the tunnel; otherwise d's
// own match domains with "global": false. The core sets the router
// before DNS and stops at a failed router Set, so a global render
// without the default routes (an exit node being cleared: routes first)
// would be refused by Swift's guard and never fixed by the DNS change
// queued behind it; this way every render is one Swift applies. Swift
// refuses [""] without "global": true and both default routes too, and a
// dns object with no servers: a DNS without servers renders as none.
func (r *Router) render(cfg core.RouterConfig, d *DNS) []byte {
	s := settings{
		V:              1,
		Addresses:      append([]netip.Prefix{}, cfg.Addresses...),
		IncludedRoutes: append([]netip.Prefix{}, cfg.Routes...),
		ExcludedRoutes: []netip.Prefix{},
		MTU:            r.o.MTU,
	}
	if d != nil && len(d.Servers) == 0 {
		d = nil // a dns object needs servers (Swift's guard refuses one without): none is no DNS
	}
	if d == nil && defaultRouted(cfg) {
		d = &blockedDNS
	}
	if d != nil {
		ds := &dnsSettings{Servers: append([]netip.Addr{}, d.Servers...), MatchDomains: slices.DeleteFunc(slices.Clone(d.MatchDomains), func(m string) bool { return m == "" }),
			SearchDomains: append([]string{}, d.SearchDomains...)}
		if ds.MatchDomains == nil {
			ds.MatchDomains = []string{}
		}
		if d.Global && defaultRouted(cfg) {
			ds.MatchDomains, ds.Global = allDNS, true
		}
		s.DNS = ds
	}
	b, _ := json.Marshal(s) // drop: prefixes, addresses, strings and ints always marshal
	return b
}

// Set implements core.Router: it applies cfg unless the system already
// holds it, and returns the apply's error. After a failure the router
// retries cfg on its own timer; a Set of the same cfg meanwhile (or once
// an unconfirmed cfg has used up its retries) does not start another
// apply and returns the last error. A changed cfg is applied at once and
// replaces the retried one. While another apply runs (a retry waiting
// on the system, say), Set waits for it until ctx ends, so a caller
// shutting down is never held up by an apply that only Close ends; the
// changed cfg then stays the latest without a retry, for the next Set.
func (r *Router) Set(ctx context.Context, cfg core.RouterConfig) error {
	return r.set(ctx, func() { r.cfg = cfg })
}

// SetDNS sets the DNS settings (nil = none) and applies them with the
// latest Set's config, as Set does (same retry and errors). It is how the
// MagicDNS resolver's OS configuration reaches the provider (nebridge
// wires it as the resolver's dns.OSConfigurator).
func (r *Router) SetDNS(ctx context.Context, d *DNS) error {
	return r.set(ctx, func() { r.dns, r.startDNS = d, nil })
}

// set applies change to the latest settings under r.mu and then applies
// them (Set's contract).
func (r *Router) set(ctx context.Context, change func()) error {
	r.mu.Lock()
	if !r.closed {
		change()
	}
	d := r.dns
	if d == nil && r.startDNS != nil && defaultRouted(r.cfg) {
		d = r.startDNS
	}
	js := r.render(r.cfg, d)
	switch {
	case r.closed:
		r.mu.Unlock()
		return ErrClosed
	case !bytes.Equal(js, r.want):
		r.want = js
		r.stopRetryLocked()
		r.bo.Reset()
		r.unconfTries, r.exhausted, r.lastErr = 0, false, nil
	case r.pending != nil || r.exhausted:
		err := r.notAppliedLocked()
		r.mu.Unlock()
		return err
	}
	r.mu.Unlock()
	select {
	case r.applyMu <- struct{}{}:
	case <-ctx.Done():
		return fmt.Errorf("nesettings: waiting for the apply in flight: %w", context.Cause(ctx))
	}
	defer func() { <-r.applyMu }()
	return r.applyLatest(ctx, nil)
}

// notAppliedLocked is Set's error while a retry owns want or want has
// used up its unconfirmed retries. r.mu must be held.
func (r *Router) notAppliedLocked() error {
	return fmt.Errorf("nesettings: settings not applied yet: %w", r.lastErr)
}

// applyLatest applies the latest config unless the system holds it. tok
// is the calling retry's token, nil for Set. A Set that queued for
// applyMu while another Set's apply of the same config failed (and armed
// a retry, or exhausted it) is refused here, so only the retry timer
// re-applies a failed config; a retry whose token was disarmed meanwhile
// does nothing. r.applyMu must be held.
func (r *Router) applyLatest(ctx context.Context, tok *int) error {
	r.mu.Lock()
	want := r.want
	switch {
	case r.closed:
		r.mu.Unlock()
		return ErrClosed
	case r.pending != tok || (tok == nil && r.exhausted):
		err := r.notAppliedLocked()
		r.mu.Unlock()
		return err
	case bytes.Equal(want, r.applied):
		r.mu.Unlock()
		return nil
	}
	r.applies.Add(1) // under mu while !closed: never races Close's Wait
	defer r.applies.Done()
	r.mu.Unlock()
	fd, err := r.apply(ctx, want)
	if err == nil && fd < 0 {
		err = errNoFD
	}
	r.mu.Lock()
	if r.pending == tok {
		r.pending = nil // the retry's apply ended (a no-op for Set: pending is nil)
	}
	newFD := fd >= 0 && (err == nil || errors.Is(err, ErrUnconfirmed)) && fd != r.fd
	if newFD {
		r.fd = fd
	}
	err = r.outcomeLocked(want, fd, err)
	r.mu.Unlock()
	if newFD {
		r.o.OnTUN(fd)
	}
	return err
}

// outcomeLocked records how applying want ended. Only an outcome for
// the latest config touches its retry state (backoff, unconfirmed count,
// last error, retry timer): a superseded one belongs to no one. A
// success disarms any retry, a failure arms one unless the unconfirmed
// retries are used up. r.mu must be held.
func (r *Router) outcomeLocked(want []byte, fd int, err error) error {
	latest := bytes.Equal(want, r.want)
	if err == nil {
		r.applied, r.ok, r.unconfirmed = want, true, false
		if latest {
			if n := r.bo.Attempts(); n > 0 {
				r.o.Logf("nesettings: settings applied after %d retries", n)
			}
			r.stopRetryLocked()
			r.lastErr, r.unconfTries = nil, 0
			r.bo.Reset()
		}
		return nil
	}
	r.applied = nil // unknown: a failed apply may have half-applied
	unconf := errors.Is(err, ErrUnconfirmed) && fd >= 0
	if unconf {
		r.unconfirmed = true
	}
	if !latest {
		return err
	}
	r.lastErr = err
	if unconf {
		if r.unconfTries++; r.unconfTries > MaxUnconfirmedRetries {
			r.exhausted = true
			r.stopRetryLocked()
			r.o.Logf("nesettings: settings still unconfirmed after %d retries (utun fd %d attached); waiting for a changed config", MaxUnconfirmedRetries, fd)
			return err
		}
	}
	r.armRetryLocked()
	return err
}

// apply runs the Applier with the apply timeout and Close as deadlines.
func (r *Router) apply(ctx context.Context, js []byte) (int, error) {
	actx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stop := context.AfterFunc(r.closeCtx, func() { cancel(ErrClosed) })
	defer stop()
	timeout := fmt.Errorf("timed out after %v: %w", r.o.ApplyTimeout, context.DeadlineExceeded)
	t := r.o.Clock.AfterFunc(r.o.ApplyTimeout, func() { cancel(timeout) })
	defer t.Stop()
	fd, err := r.o.Applier.Apply(actx, js)
	if err != nil {
		if actx.Err() != nil {
			err = context.Cause(actx) // why it was given up on, not how the Applier said so
		}
		return fd, fmt.Errorf("nesettings: applying settings: %w", err)
	}
	return fd, nil
}

// armRetryLocked arms the retry timer unless one is armed or r is closed.
// r.mu must be held.
func (r *Router) armRetryLocked() {
	if r.closed || r.pending != nil {
		return
	}
	d := r.bo.Next()
	tok := new(int)
	r.pending = tok
	r.retries.Add(1)
	r.o.Logf("nesettings: %v; retry %d in %v", r.lastErr, r.bo.Attempts(), d)
	r.timer = r.o.Clock.AfterFunc(d, func() { r.retry(tok) })
}

// stopRetryLocked disarms the retry timer. r.mu must be held.
func (r *Router) stopRetryLocked() {
	if r.pending == nil {
		return
	}
	r.pending = nil
	if r.timer.Stop() {
		r.retries.Done() // the callback will not run
	}
}

// retry is the timer's callback: it applies the latest config again
// unless the timer was disarmed meanwhile (applyLatest checks tok). Its
// token stays armed until the apply ends, so a Set of the same config
// meanwhile is refused rather than applying behind it.
func (r *Router) retry(tok *int) {
	defer r.retries.Done()
	r.applyMu <- struct{}{}
	defer func() { <-r.applyMu }()
	_ = r.applyLatest(r.closeCtx, tok) // drop: a failure is logged where outcomeLocked re-arms or gives up; one superseded by a newer Set is that Set's
}

// State reports whether the latest config is applied.
func (r *Router) State() State {
	r.mu.Lock()
	defer r.mu.Unlock()
	return State{Applied: r.ok && bytes.Equal(r.want, r.applied), Unconfirmed: r.unconfirmed}
}

// Close stops the retry timer, ends an apply in flight and waits for it;
// nothing is applied afterwards. Closing twice does nothing.
func (r *Router) Close() {
	r.mu.Lock()
	r.closed = true
	r.stopRetryLocked()
	r.mu.Unlock()
	r.cancelClose()
	r.applies.Wait()
	r.retries.Wait()
}

// defaultRouted reports whether cfg routes both default routes into the
// tunnel (an exit node is chosen) with an address of each family, as
// Swift's guard needs for global DNS (without one, a family's default
// route is left out and that family would bypass the tunnel).
func defaultRouted(cfg core.RouterConfig) bool {
	return slices.Contains(cfg.Routes, netaddr.DefaultRouteV4) && slices.Contains(cfg.Routes, netaddr.DefaultRouteV6) &&
		slices.ContainsFunc(cfg.Addresses, func(p netip.Prefix) bool { return p.Addr().Is4() }) &&
		slices.ContainsFunc(cfg.Addresses, func(p netip.Prefix) bool { return p.Addr().Is6() })
}
