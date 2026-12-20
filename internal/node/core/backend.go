package core

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/backoff"
	"github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/kernel/netaddr"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// Timing of the Backend's control loop. Every wait gets up to a quarter
// of itself added as jitter, read from Random.
const (
	// A retryable failure (connecting, or a map stream that ended) is
	// retried after 1 s, then twice as long each time, at most 1 min,
	// until a stream delivers a netmap again.
	retryBase, retryMax = time.Second, time.Minute
	// A server key change is retried against the pinned key only, after
	// 1 min, then twice as long each time, at most 5 min.
	keyRetryBase, keyRetryMax = time.Minute, 5 * time.Minute
	// attemptTimeout bounds connecting and opening a stream, up to its
	// first netmap.
	attemptTimeout = 2 * time.Minute
	// endpointDebounce: after an EndpointSource change signal, further
	// signals within this window are absorbed into one report.
	endpointDebounce = 250 * time.Millisecond
	// StreamTimeout: a map stream that delivers no envelope for this long
	// is taken as dead and reopened. The server sends a keepalive every
	// 50 s plus up to 9 s of jitter, so this is twice the longest gap.
	StreamTimeout = 2 * (50 + 9) * time.Second
)

// Causes of an attempt's end that its error alone does not tell.
var (
	errAttemptTimeout = errors.New("attempt timed out")
	errStreamDead     = errors.New("no envelope from the server")
	// errLinkChanged: the map stream's connection was bound to a local
	// address that a link change took away; it is reopened at once.
	errLinkChanged = errors.New("the stream's local address is gone after a link change")
	// SetListenPort's report gave up: it ran for StreamTimeout, or its
	// control loop stopped (Down, Close, the next Up).
	errReportTimeout = fmt.Errorf("gave up after %v: %w", StreamTimeout, context.DeadlineExceeded)
	errLoopStopped   = fmt.Errorf("the control loop stopped: %w", context.Canceled)
)

var (
	// ErrNeedAuthKey is matched by the error of an Up whose registration
	// the server refused, and of one the server no longer serves (a node
	// deleted on the server). The node then stops trying until the next
	// Up, which needs a valid auth key.
	ErrNeedAuthKey = errors.New("a valid auth key is required to register")
	// ErrServerChanged is matched by the error of an Up naming another
	// server than the one the node is registered with, without the new
	// server's key. Nothing is changed.
	ErrServerChanged = errors.New("the node is registered with another server")
)

// needAuthError says why the server wants an auth key. cause, when set,
// is the error that said so (a call refused as ErrNotAuthorized); it is
// part of the text, on one line, and errors.Is/As reach it.
type needAuthError struct {
	why   string
	cause error
}

func (e needAuthError) Error() string {
	if e.cause == nil {
		return e.why + "; " + ErrNeedAuthKey.Error()
	}
	cause := strings.ReplaceAll(e.cause.Error(), "\n", " ") // Status.Warning is one line
	return e.why + ": " + cause + "; " + ErrNeedAuthKey.Error()
}

func (e needAuthError) Is(target error) bool { return target == ErrNeedAuthKey }
func (e needAuthError) Unwrap() error        { return e.cause }

// Prefs are what the user asks of Up.
type Prefs struct {
	ServerURL string             // "" = the stored server
	ServerKey keys.MachinePublic // zero = use the pin, or trust on first use
	AuthKey   string             // needed for a new registration, and with ForceReauth
	// Hostname is the node's name on the server: "" = the stored one
	// (so a re-auth or a later Up never renames the node; a move to
	// another server drops it with the rest of the state), else
	// BackendDeps.Hostname.
	Hostname string
	// ForceReauth registers again under a new node key with AuthKey (a
	// rotation: the node keeps its ID and addresses), e.g. after its key
	// expired. It needs BackendDeps.Rotator. It does not by itself allow a
	// changed ServerURL: that still needs ServerKey.
	ForceReauth bool
	// TLSCA is the CA certificates (PEM) an https server and its DERP
	// relays must chain to: nil = the stored one (State.TLSCA; none
	// stored, or a move to another server, = the system roots). It is
	// handed to ControlConnector.SetTLSRoots and Paths.SetTLSRoots on
	// every Up, before any call to the server; a PEM with no certificate
	// fails Up.
	TLSCA []byte
	// SystemRoots drops a stored CA: this Up, and later ones without a
	// TLSCA, trust the system roots again (lochness up --tls-ca system).
	// It may not come with a TLSCA.
	SystemRoots bool
	// AdvertiseRoutes are the subnet routes the node offers to forward
	// (lochness up --advertise-routes): nil = the stored ones, empty =
	// none. Each must pass netaddr.ValidateAdvertisedRoute (the overlay
	// and DNS address are checked once a netmap names them, and a route
	// they refuse is not sent), at most wire.MaxAdvertiseRoutes, and the
	// node must be able to forward (BackendDeps.SubnetRouter) for Up to
	// accept routes given here (ErrNoSubnetRouter); stored ones on a node
	// that cannot forward are kept but neither advertised nor served,
	// with a status warning. The node forwards a route once the server
	// serves it (an admin approved it); when setting up a family's
	// forwarding fails (ErrForwarding), the node stays up and withdraws
	// that family's routes, and the exit offer, until the next Up: they
	// are neither advertised nor served, with a status warning naming the
	// cause (task 88).
	AdvertiseRoutes []netip.Prefix
	// AcceptRoutes: route the subnet routes peers serve into the tunnel
	// (lochness up --accept-routes); nil = the stored choice (none stored:
	// off). Off, a peer's routes are in neither its AllowedIPs nor the OS
	// routes, so nothing is sent to them.
	AcceptRoutes *bool
	// SNATSubnetRoutes: masquerade traffic forwarded to the advertised
	// routes as this node's LAN address (lochness up --snat-subnet-routes);
	// nil = the stored choice (none stored: on).
	SNATSubnetRoutes *bool
	// AdvertiseExitNode offers this node as an exit node (lochness up
	// --advertise-exit-node): 0.0.0.0/0 and ::/0 join the advertised
	// routes; nil = the stored choice (none stored: off). Like routes it
	// needs a node that can forward (BackendDeps.SubnetRouter), and it may
	// not come with an exit node of its own (ErrExitNodeConflict).
	AdvertiseExitNode *bool
	// ExitNode is the peer (its name, name.suffix, or an overlay address)
	// all internet traffic goes through (lochness up --exit-node): nil =
	// the stored choice, "" = none. A new choice is checked against the
	// latest netmap (the first one when none is held): the server must run
	// MagicDNS (ErrExitNodeNoMagicDNS) and the peer must offer an approved
	// exit node (ErrExitNodeUnknown). Once chosen it fails closed: the
	// default routes go into the tunnel whether or not the peer is there,
	// so with it missing internet traffic is dropped, never sent around
	// it, and names outside the tailnet get SERVFAIL.
	ExitNode *string
	// ExitNodeAllowLAN lets the resolver use the host's own resolvers in a
	// LAN range directly while an exit node is chosen (lochness up
	// --exit-node-allow-lan); nil = the stored choice (none stored: off).
	ExitNodeAllowLAN *bool
	// The node's SSH settings (lochness up --ssh, --ssh-users,
	// --ssh-allow-root, --ssh-allow-sftp; plan 8), which only root may
	// change (the local API checks the caller): nil = the stored choice
	// (none stored: off, no users); SSHUsers empty = none. A node without
	// an SSH store refuses any of them, and one that cannot serve SSH
	// refuses SSH true (ErrNoSSH). A move to another server, or another
	// server key, turns SSH off unless SSH is given.
	SSH          *bool
	SSHUsers     []string
	SSHAllowRoot *bool
	SSHAllowSFTP *bool
}

// Exit node refusals of Up. ErrExitNodeConflict is a usage error at
// lochness up (exit 2: the flags contradict each other); the other two
// depend on the server's netmap and are ordinary failures (exit 1).
var (
	ErrExitNodeConflict   = errors.New("--advertise-exit-node and --exit-node together: an exit node uses no exit node itself")
	ErrExitNodeNoMagicDNS = errors.New("MagicDNS is off on the server; an exit node needs it to carry DNS")
	ErrExitNodeUnknown    = errors.New("no peer of that name or address offers an exit node")
)

// ExitBlockedError is Up's error when RefusedExitFailsClosed kept a
// refused new exit node in use: internet traffic is blocked (no stored
// exit node that this netmap still allows was there to fall back on). It
// unwraps to the refusal (ErrExitNodeNoMagicDNS or ErrExitNodeUnknown).
type ExitBlockedError struct{ Err error }

func (e ExitBlockedError) Error() string { return e.Err.Error() }
func (e ExitBlockedError) Unwrap() error { return e.Err }

// State is what the node keeps across restarts. The auth key is never
// part of it.
type State struct {
	ServerURL   string             // canonical
	ServerKey   keys.MachinePublic // the pin
	NodeID      uint64
	Addresses   []netip.Prefix
	Hostname    string
	WantRunning bool   // up at the last Up or restart, until Down
	TLSCA       []byte // the CA (PEM) of the last registration's Up; nil = system roots
	// The subnet route choices of the last registration's Up (Prefs), so a
	// restart keeps them; a move to another server keeps them too.
	AdvertiseRoutes []netip.Prefix
	AcceptRoutes    bool
	NoSNAT          bool
	// The exit node choices of the last registration's Up (Prefs); an
	// ExitNode is stored only once a netmap allowed it.
	AdvertiseExitNode bool
	ExitNode          string
	ExitNodeAllowLAN  bool
	// ExitDNSAddr and ExitDNSSuffix are the MagicDNS address and suffix of
	// the last netmap while an exit node is in use (zero: none): a restart
	// points every name at it, to be answered SERVFAIL, before control is
	// reached (failClosedAtStart).
	ExitDNSAddr   netip.Addr
	ExitDNSSuffix string
}

// StateStore keeps State. Load of a store that holds nothing yet returns
// the zero State.
type StateStore interface {
	Load(ctx context.Context) (State, error)
	Save(ctx context.Context, s State) error
}

// EndpointSource lists the UDP addresses peers can reach this node at,
// best first. It fails while the data plane is not bound to a port.
// Changes receives (coalesced, never blocking the sender) when the list
// or the home DERP region may have changed, e.g. after a STUN answer; a
// nil channel means the source never signals.
type EndpointSource interface {
	LocalEndpoints(ctx context.Context) ([]netip.AddrPort, error)
	Changes() <-chan struct{}
}

// Random is the node core's randomness port (retry and poll jitter).
type Random interface {
	Read(p []byte) (int, error)
}

// BackendDeps are the ports and settings of a Backend.
type BackendDeps struct {
	Identity   Identity
	Control    ControlConnector
	State      StateStore
	Endpoints  EndpointSource
	Reconciler *Reconciler
	// Paths is the connection manager (nil = none: no DERP map is handed
	// on and no home region reported, every map call says 0).
	Paths Paths
	// Links reports local network changes (nil = no link events: the
	// DERP read deadline and the stream's keepalive rule are then the
	// only way a dead connection is noticed).
	Links  LinkMonitor
	Clock  clock.Clock
	Random Random
	Logf   func(format string, args ...any)
	// Rotator rotates the node key (Prefs.ForceReauth) and holds a key
	// staged by an unfinished rotation, which every connect resolves
	// first. nil = no rotation: Up with ForceReauth fails.
	Rotator KeyRotator
	// Hostname names a node that is given no name and has none stored
	// (e.g. os.Hostname); it is called only then. nil = no default: such
	// a node registers with no name (the server calls it "node").
	Hostname func() (string, error)
	// SubnetRouter: this node can forward for the tailnet (a Linux daemon
	// on a real TUN), so Up accepts Prefs.AdvertiseRoutes.
	SubnetRouter bool
	// RefusedExitFailsClosed: a new exit node the first netmap refuses,
	// with no exit node stored before it that the netmap still allows, is
	// used anyway (Up fails with ExitBlockedError), so it fails
	// closed like a lost one (its default routes blackholed, names
	// outside the tailnet SERVFAIL), and is saved, so a restart fails
	// closed before control too; Up still reports the refusal. Off (the
	// daemon: lochness up shows the refusal and saves nothing), the node
	// runs on without it. The iOS bridge sets it: the app has saved the
	// choice (plan 4 row 89, lead ruling).
	RefusedExitFailsClosed bool
	// BringUpStoredAtStart: when the node already has stored addresses on
	// the same server with the same pinned key (and is not rotating its
	// node key or using an exit node, which failClosedAtStart handles),
	// bring the TUN and stored addresses up before control is reached.
	// The iOS bridge sets it true so Connect on Demand does not loop on a
	// 30 s start timeout while the control server is unreachable.
	BringUpStoredAtStart bool
	// SSH are the mesh SSH ports (plan 8); the zero value: no SSH.
	SSH SSHDeps
}

// ErrNoSubnetRouter is matched by the error of an Up given routes to
// advertise (Prefs.AdvertiseRoutes) on a node that cannot forward.
var ErrNoSubnetRouter = errors.New("this node cannot forward packets for the tailnet (subnet routes are Linux-only, on a real TUN)")

// ErrNoRotator is matched by the error of an Up with ForceReauth on a
// Backend without a KeyRotator.
var ErrNoRotator = errors.New("this node cannot rotate its node key (no key rotator)")

// Warning texts of the terminal need-auth state.
const (
	whyKeyExpired = "node key expired; run lochness up --force-reauth"
	whyDeleted    = "the server no longer serves this node (was it deleted on the server?)"
	whyRefused    = "the server no longer serves this node"
)

// Backend is the node's control use case: it pins the server key,
// registers, and applies the netmaps the server streams. Safe for
// concurrent use; Up and Down are serialised.
type Backend struct {
	d BackendDeps

	upMu    sync.Mutex // serialises Up and Down
	applyMu sync.Mutex // serialises changes of desired and their Apply

	mu      sync.Mutex
	cur     *run // the current control loop, nil when none
	status  localapi.Status
	desired Desired       // as last applied to the data plane
	client  ControlClient // the current loop's, once registered

	// The last link state (LinkMonitor), read and written only by the
	// running loop's watchLinks (one at a time: a loop waits for its own).
	link struct {
		seen  bool
		iface string
		addrs []netip.Prefix // hostAddrs
	}
	linkProcessed atomic.Uint64
	hostLAN       []netip.Prefix // link.addrs, for the warnings (under mu)
	unserved      string         // the session's stored-routes warning (under mu)
	exitNote      string         // the exit node warning of the last netmap (under mu)
	moveNote      string         // the exit node a server move dropped, until a new choice or Down (under mu)
	// nm is the latest netmap applied, what a new exit node choice is
	// checked against (under mu); nil before the first and after a move.
	nm *wire.MapResponse

	// warnMu serialises noteWarnings, so the last call works from the
	// latest state; warnings (under mu) is what Status shows.
	warnMu     sync.Mutex
	warnings   []string
	notServing []netip.Prefix // the routes of a failed forwarding (under mu)

	ssh sshState // (under mu)
}

// run is one control loop, started by Up.
type run struct {
	ctx    context.Context // the loop's; done once the loop is stopped
	cancel context.CancelFunc
	done   chan struct{}
	s      *session // the loop's; others touch only its report fields (report, held, hold)
}

// session is a control loop's own state.
type session struct {
	url      string
	pin      keys.MachinePublic
	authKey  string
	hostname string
	tlsCA    []byte // the roots handed to the ports (Prefs.TLSCA or the stored)
	// forceReauth: rotate the node key at the next connect (Prefs);
	// cleared once a rotation is granted.
	forceReauth bool
	// probed: an expiry probe after ErrNotAuthorized was granted and no
	// netmap was served since, so the next ErrNotAuthorized is terminal
	// without another probe.
	probed bool
	// The subnet route choices (Prefs resolved against the State).
	// routes are kept (saved) either way; serve false (stored routes on a
	// node that cannot forward) advertises and serves none of them.
	routes []netip.Prefix
	serve  bool
	accept bool
	snat   bool
	// The exit node choices (Prefs resolved against the State): offer
	// one (advertiseExit, only where it can be served), use one (exit,
	// with allowLAN). exitCheck: exit is a new choice no netmap has
	// checked yet, so the first one checks it, and until then exitStored
	// (the choice before this Up) is used and saved; exitRefused is that
	// check's refusal, which the first attempt reports.
	advertiseExit bool
	exit          string
	allowLAN      bool
	exitCheck     bool
	exitStored    string
	exitRefused   error
	// moved: Up moved the node to another server, so the netmap state
	// the backend holds (overlay, DNS, forwarding) is the old server's;
	// the first registration clears it.
	moved bool
	// withdrawn is, per family, why this session's forwarding failed
	// (task 88): that family's routes, and the exit offer with either,
	// are neither advertised nor served for the rest of the session, so
	// peers do not route into a black hole here. Only a new Up (a new
	// session), Down or a restart tries them again: the withdrawal makes
	// the server stop asking this node to forward them, and that must not
	// read as forwarding that works again (row 112's churn). Guarded by
	// fwdMu, a leaf lock.
	// carried is the session before's withdrawal, shown in the status
	// (not acted on: this session advertises its routes again) until its
	// first netmap is applied, which retried them; so a lochness up that
	// still fails never logs the warning cleared and then again.
	fwdMu     sync.Mutex
	withdrawn fwdFailure
	carried   fwdFailure
	// routeMu guards refusedNote, the routes last logged as refused by
	// the netmap's overlay or DNS address (mapRequest runs on several
	// goroutines).
	routeMu     sync.Mutex
	refusedNote string
	st          State         // as last saved
	client      ControlClient // set once registered
	derpMap     wire.DERPMap  // the last DERP map given to Paths
	derpSet     bool          // derpMap was given (an empty one counts)

	// turn serialises report's map calls: a report holds it by the one
	// slot (a channel, not a mutex, so a report waiting its turn is
	// durably blocked in a synctest bubble).
	turn       chan struct{}
	heldMu     sync.Mutex       // guards the seven below, never held across a call
	home       int              // the home region the server last accepted from us
	eps        []netip.AddrPort // the endpoints the server last accepted from us
	held       []netip.Prefix   // the advertised routes the server last accepted from us
	sending    bool             // the turn's holder may send sendHome and sendRoutes
	sendHome   int              // the home region it read
	sendRoutes []netip.Prefix   // the advertised routes it read

	attemptMu  sync.Mutex
	endAttempt context.CancelCauseFunc // ends the attempt in progress (nil: none)
	linkWake   chan struct{}           // wakes loop out of retry backoff on a link change
}

// NewBackend returns a stopped Backend.
func NewBackend(d BackendDeps) *Backend {
	d.Logf = lf.Or(d.Logf)
	return &Backend{d: d, status: localapi.Status{BackendState: localapi.StateStopped}}
}

// Up brings the node up on the server p names (or the stored one) and
// returns the outcome of the first attempt. The pin policy: p.ServerKey
// pins explicitly and replaces a stored pin; otherwise the stored pin is
// used; with neither, the key the server advertises is trusted on first
// use. A server other than the stored one is refused (ErrServerChanged)
// unless p.ServerKey is given; then the old node ID and addresses are
// dropped and the node registers again. Pin, node ID and addresses are
// saved only once a registration succeeds.
//
// Up stops a running control loop and starts a new one, which keeps going
// after Up returns: after a retryable failure it retries with jittered
// backoff; after a server key change (ErrServerKeyChanged) it keeps
// refusing the new key and retries the pinned one, at most every 5 min;
// a refused registration or a node the server no longer serves
// (ErrNeedAuthKey) stops it. Once registered it holds a map stream and
// applies every netmap pushed on it; a stream that ends, or that shows no
// sign of life for StreamTimeout, is reopened with jittered backoff, each
// time in plan 1's Up order (own addresses applied with the peers last
// applied, local endpoints, then the map). Status shows how it goes.
func (b *Backend) Up(ctx context.Context, p Prefs) error {
	first, err := b.start(ctx, p)
	if err != nil {
		return err
	}
	// Waited for without holding upMu, so Down or another Up can stop
	// this loop meanwhile.
	select {
	case err := <-first:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// start applies the URL and pin policy and starts a new control loop in
// place of the current one. Its channel receives the first attempt's
// outcome.
func (b *Backend) start(ctx context.Context, p Prefs) (<-chan error, error) {
	b.upMu.Lock()
	defer b.upMu.Unlock()
	st, err := b.d.State.Load(ctx)
	if err != nil {
		return nil, fmt.Errorf("backend: loading the state: %w", err)
	}
	if p.ForceReauth && b.d.Rotator == nil {
		return nil, fmt.Errorf("backend: --force-reauth: %w", ErrNoRotator)
	}
	if p.ForceReauth && p.AuthKey == "" {
		return nil, needAuthError{why: "re-authentication registers a new node key, which needs an auth key"}
	}
	raw := cmp.Or(p.ServerURL, st.ServerURL)
	if raw == "" {
		return nil, errors.New("backend: no server URL given and none stored")
	}
	url, err := b.d.Control.CanonicalURL(raw)
	if err != nil {
		return nil, err
	}
	moved, moveNote := false, ""
	if st.ServerURL != "" && !SameServer(st.ServerURL, url) {
		if p.ServerKey.IsZero() {
			return nil, fmt.Errorf("%w: it is registered with %s; to move it to %s, supply the new server's key explicitly (the node then registers again and needs an auth key)",
				ErrServerChanged, st.ServerURL, url)
		}
		b.d.Logf("moving from %s to %s with an explicit server key: dropping node ID %d and addresses %v", st.ServerURL, url, st.NodeID, st.Addresses)
		moved = true
		if st.ExitNode != "" && p.ExitNode == nil {
			// Accepted (lead 2026-11-24), but the user must notice.
			moveNote = fmt.Sprintf("the exit node %s was a peer of %s and is no longer used after the move: internet traffic now leaves this host directly (lochness up --exit-node NAME chooses one on %s)", st.ExitNode, st.ServerURL, url)
		}
		// The local choices; the exit node is a peer of the old server.
		st = State{AdvertiseRoutes: st.AdvertiseRoutes, AcceptRoutes: st.AcceptRoutes, NoSNAT: st.NoSNAT,
			AdvertiseExitNode: st.AdvertiseExitNode, ExitNodeAllowLAN: st.ExitNodeAllowLAN}
	}
	routes, accept, snat, err := b.routePrefs(p, st)
	if err != nil {
		return nil, err
	}
	ex, err := b.exitPrefs(p, st, moved)
	if err != nil {
		return nil, err
	}
	if ex.advertise && len(routes)+2 > wire.MaxAdvertiseRoutes { // the offer adds both default routes
		return nil, fmt.Errorf("backend: %d advertised routes and the exit node offer's 2, at most %d allowed", len(routes), wire.MaxAdvertiseRoutes)
	}
	serve, unserved := b.d.SubnetRouter || len(routes) == 0 && !ex.advertise, ""
	switch {
	case serve:
	case len(routes) > 0:
		unserved = fmt.Sprintf("the stored subnet routes %v are neither advertised nor served: %v; lochness up --advertise-routes \"\" drops them", routes, ErrNoSubnetRouter)
	default:
		unserved = fmt.Sprintf("the stored exit node offer is neither advertised nor served: %v; lochness up --advertise-exit-node=false drops it", ErrNoSubnetRouter)
	}
	pin := st.ServerKey
	if !p.ServerKey.IsZero() {
		if !pin.IsZero() && pin != p.ServerKey {
			b.d.Logf("replacing the pinned server key %s with %s", pin, p.ServerKey)
		}
		pin = p.ServerKey
	}
	hostname := cmp.Or(p.Hostname, st.Hostname)
	if hostname == "" && b.d.Hostname != nil {
		if hostname, err = b.d.Hostname(); err != nil {
			return nil, fmt.Errorf("backend: this host's name: %w (pass --hostname)", err)
		}
	}
	tlsCA := st.TLSCA
	switch {
	case p.SystemRoots && p.TLSCA != nil:
		return nil, errors.New("backend: a TLS CA and the system roots both asked for; pass one")
	case p.SystemRoots:
		if tlsCA != nil {
			b.d.Logf("trusting the system roots, not the stored TLS CA (%s), which is dropped once the server accepts the registration", pemSize(tlsCA))
		}
		tlsCA = nil
	case p.TLSCA != nil:
		tlsCA = p.TLSCA
	}
	if err := b.setTLSRoots(tlsCA); err != nil {
		return nil, err
	}
	serverChanged := moved || !p.ServerKey.IsZero() && !st.ServerKey.IsZero() && p.ServerKey != st.ServerKey
	sshSet, sshOff, sshChanged, err := b.sshPrefs(ctx, p, serverChanged)
	if err != nil {
		return nil, err
	}
	s := &session{url: url, pin: pin, authKey: p.AuthKey, hostname: hostname, tlsCA: tlsCA, st: st, turn: make(chan struct{}, 1),
		linkWake:    make(chan struct{}, 1),
		forceReauth: p.ForceReauth, routes: routes, serve: serve, accept: accept, snat: snat, moved: moved,
		advertiseExit: ex.advertise, exit: ex.exit, allowLAN: ex.allowLAN, exitCheck: ex.check, exitStored: st.ExitNode}
	b.mu.Lock()
	if b.cur != nil && !moved {
		s.carried = b.cur.s.shown() // still shown while this Up retries them
	}
	b.mu.Unlock()

	b.stop()
	loopCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	r := &run{ctx: loopCtx, cancel: cancel, done: make(chan struct{}), s: s}
	first := make(chan error, 1)
	b.mu.Lock()
	b.cur = r
	b.status = localapi.Status{BackendState: localapi.StateStarting, ServerURL: url, ServerKey: pin}
	b.unserved = unserved
	if moved {
		b.nm = nil
		b.moveNote = moveNote
	} else if p.ExitNode != nil {
		b.moveNote = "" // a new choice: the user has seen it
	}
	b.ssh.set = sshSet
	if serverChanged {
		b.ssh.nm = nil // the old server's grants and peers
	}
	switch {
	case sshOff:
		b.ssh.note = "SSH was turned off: this node moved to another server or server key; sudo lochness up --ssh turns it on again"
	case p.SSH != nil:
		b.ssh.note = ""
	}
	b.mu.Unlock()
	if sshChanged || serverChanged {
		b.sshReapply(ctx)
	}
	b.d.Reconciler.retryForwarding() // the user may have fixed what failed
	b.noteWarnings()
	if err := b.failClosedAtStart(ctx, s, st); err != nil {
		b.d.Logf("closing the exit node's routes and DNS before connecting: %v", err) // the first registration retries the same
	}
	relErr := b.releaseExit(ctx, s)
	if relErr == nil {
		if err := b.bringUpStoredAtStart(ctx, s, st); err != nil {
			b.d.Logf("bringing up the stored addresses before connecting: %v", err) // the first registration retries the same
		}
	}
	go b.loop(loopCtx, r, s, first)
	if relErr != nil {
		// The node runs on and its first registration's apply sets the
		// router and DNS again (forgotten), but Up fails: the host may
		// still be held by the exit node's routes or DNS (row 157).
		b.d.Logf("releasing the exit node's routes and DNS: %v", relErr)
		failed := make(chan error, 1)
		failed <- fmt.Errorf("backend: releasing the exit node's routes and DNS (retried at the first registration): %w", relErr)
		return failed, nil
	}
	return first, nil
}

// routePrefs resolves the subnet route choices of p against the stored
// st and checks the routes: each by the fixed lists of
// netaddr.ValidateAdvertisedRoute (no netmap yet), at most
// wire.MaxAdvertiseRoutes, and, given in p, only on a node that can
// forward (stored ones are kept there: start does not serve them).
func (b *Backend) routePrefs(p Prefs, st State) (routes []netip.Prefix, accept, snat bool, err error) {
	routes, accept, snat = st.AdvertiseRoutes, st.AcceptRoutes, !st.NoSNAT
	if p.AdvertiseRoutes != nil {
		routes = normPrefixes(p.AdvertiseRoutes)
	}
	if p.AcceptRoutes != nil {
		accept = *p.AcceptRoutes
	}
	if p.SNATSubnetRoutes != nil {
		snat = *p.SNATSubnetRoutes
	}
	if len(routes) > wire.MaxAdvertiseRoutes {
		return nil, false, false, fmt.Errorf("backend: %d advertised routes, at most %d allowed", len(routes), wire.MaxAdvertiseRoutes)
	}
	for _, r := range routes {
		if err := netaddr.ValidateAdvertisedRoute(r, nil, netip.Addr{}); err != nil {
			return nil, false, false, fmt.Errorf("backend: advertised %w", err)
		}
	}
	if len(p.AdvertiseRoutes) > 0 && !b.d.SubnetRouter {
		return nil, false, false, fmt.Errorf("backend: advertising routes %v: %w", routes, ErrNoSubnetRouter)
	}
	return routes, accept, snat, nil
}

// exitChoice is a session's exit node choices (Prefs resolved against
// the State).
type exitChoice struct {
	advertise bool   // offer this node as an exit node
	exit      string // the exit node used ("" = none)
	allowLAN  bool
	check     bool // exit is new and no netmap was held to check it: the first one does
}

// exitPrefs resolves the exit node choices of p against the stored st:
// an offer needs a node that can forward (given in p) and may not come
// with an exit node; a new exit node is checked against the latest
// netmap (exitPeer), or by the first one when none is held (moved: the
// held one is the old server's).
func (b *Backend) exitPrefs(p Prefs, st State, moved bool) (exitChoice, error) {
	c := exitChoice{advertise: st.AdvertiseExitNode, exit: st.ExitNode, allowLAN: st.ExitNodeAllowLAN}
	if p.AdvertiseExitNode != nil {
		c.advertise = *p.AdvertiseExitNode
	}
	if p.ExitNode != nil {
		c.exit = strings.TrimSpace(*p.ExitNode)
	}
	if p.ExitNodeAllowLAN != nil {
		c.allowLAN = *p.ExitNodeAllowLAN
	}
	switch {
	case c.advertise && c.exit != "":
		return c, fmt.Errorf("backend: %w", ErrExitNodeConflict)
	case p.AdvertiseExitNode != nil && *p.AdvertiseExitNode && !b.d.SubnetRouter:
		return c, fmt.Errorf("backend: offering an exit node: %w", ErrNoSubnetRouter)
	case c.exit == "" || c.exit == st.ExitNode:
		return c, nil
	}
	b.mu.Lock()
	nm := b.nm
	b.mu.Unlock()
	if nm == nil || moved {
		c.check = true
		return c, nil
	}
	if _, err := exitPeer(nm, c.exit, b.d.Identity.NodePublic()); err != nil {
		return c, fmt.Errorf("backend: %w", err)
	}
	return c, nil
}

// exitPeer is the peer of nm that exit names (its name, name.suffix or
// one of its overlay addresses), if it offers an approved exit node and
// the server runs MagicDNS (an exit node carries DNS too, so without it
// names would leak to the host's resolvers): ErrExitNodeNoMagicDNS or
// ErrExitNodeUnknown otherwise.
func exitPeer(nm *wire.MapResponse, exit string, self keys.NodePublic) (wire.Node, error) {
	if nm.DNS == nil {
		return wire.Node{}, fmt.Errorf("--exit-node %s: %w", exit, ErrExitNodeNoMagicDNS)
	}
	ip, ipErr := netip.ParseAddr(exit)
	name := strings.TrimSuffix(strings.TrimSuffix(exit, "."), "."+nm.DNS.Suffix)
	for _, p := range nm.Peers {
		match := ipErr == nil && slices.ContainsFunc(p.Addresses, func(a netip.Prefix) bool { return a.Addr() == ip.Unmap() }) ||
			ipErr != nil && p.Name != "" && p.Name == name
		switch {
		case !match || p.NodeKey == self:
		case netaddr.HasExitOffer(p.PrimaryRoutes):
			return p, nil
		default:
			return wire.Node{}, fmt.Errorf("--exit-node %s: peer %s (node %d) does not offer an approved exit node: %w", exit, p.Name, p.ID, ErrExitNodeUnknown)
		}
	}
	return wire.Node{}, fmt.Errorf("--exit-node %s: %w", exit, ErrExitNodeUnknown)
}

// normPrefixes is ps sorted and without repeats, never nil (an empty
// list is a choice: no routes).
func normPrefixes(ps []netip.Prefix) []netip.Prefix {
	out := slices.Clone(ps)
	slices.SortFunc(out, comparePrefix)
	return append([]netip.Prefix{}, slices.Compact(out)...)
}

// setTLSRoots hands pem (nil = the system roots) to the control
// connector and to Paths. They parse it alike, so a PEM one refuses the
// other refuses too; the connector is asked first.
func (b *Backend) setTLSRoots(pem []byte) error {
	if err := b.d.Control.SetTLSRoots(pem); err != nil {
		return fmt.Errorf("backend: the TLS CA: %w", err)
	}
	if b.d.Paths != nil {
		if err := b.d.Paths.SetTLSRoots(pem); err != nil {
			return fmt.Errorf("backend: the TLS CA for DERP: %w", err)
		}
	}
	return nil
}

// Down stops the control loop, removes every peer from the data plane
// (keeping the node's own addresses, so the tunnel is not re-created),
// drops the last netmap's packet filter (the zero FilterSpec: with no
// peers nothing arrives), stops SSH (its sessions closed first) and
// records that the node should stay down across restarts.
func (b *Backend) Down(ctx context.Context) error {
	b.upMu.Lock()
	defer b.upMu.Unlock()
	b.stop()
	b.mu.Lock()
	b.status = localapi.Status{BackendState: localapi.StateStopped, ServerURL: b.status.ServerURL, ServerKey: b.status.ServerKey}
	b.unserved, b.exitNote, b.moveNote = "", "", ""
	b.nm = nil // the next up's exit node is checked by a fresh netmap, not this session's last
	// SSH allows nobody from here on.
	b.ssh.nm, b.ssh.stream = nil, nil
	up := len(b.desired.Addresses) > 0
	b.mu.Unlock()
	b.sshRecheck() // its sessions end now, even if the apply below fails
	// Never trusting what was applied before (rework, invariant 2): the
	// router and DNS are set again whatever they last held, and before the
	// tunnel is up they are released whatever the state says, so what a
	// crashed run or a failed failClosedAtStart left goes (fix round 2 F3,
	// row 157 superseded by row 167). A failure fails the Down.
	if up {
		b.d.Reconciler.forget()
		if err := b.apply(ctx, func(d *Desired) {
			d.Peers, d.Filter, d.DNS, d.ExtraRoutes, d.Forward, d.ExitDNS = nil, FilterSpec{}, nil, nil, Forwarding{}, ExitDNS{}
		}); err != nil {
			return fmt.Errorf("backend: down: %w", err)
		}
	} else if err := b.d.Reconciler.release(ctx); err != nil {
		return fmt.Errorf("backend: down: releasing the exit node's routes and DNS: %w", err)
	} else {
		b.noteWarnings()
	}
	// The state is read only now (review round 3, minor 3): a damaged
	// state file must not keep the exit node's routes in place.
	st, err := b.d.State.Load(ctx)
	if err != nil {
		return fmt.Errorf("backend: down: loading the state: %w", err)
	}
	if st.WantRunning {
		st.WantRunning = false
		if err := b.d.State.Save(ctx, st); err != nil {
			return fmt.Errorf("backend: down: saving the state: %w", err)
		}
	}
	return nil
}

// Close stops the control loop without touching the data plane or the
// stored state, as a daemon shutdown does: the node comes up again on the
// next start if it was up. SSH stops too: its sessions end and it allows
// nobody until the next netmap. Up may be called again later.
func (b *Backend) Close() {
	b.upMu.Lock()
	defer b.upMu.Unlock()
	b.stop()
	b.mu.Lock()
	b.status.BackendState = localapi.StateStopped
	b.ssh.nm, b.ssh.stream = nil, nil // SSH allows nobody from here on
	b.mu.Unlock()
	b.sshStop()
}

// Status returns a copy of the node's status, with each peer's current
// path from Paths.
func (b *Backend) Status() localapi.Status {
	b.mu.Lock()
	s := b.status
	s.Peers = slices.Clone(s.Peers)
	s.Warnings, s.NotServing = slices.Clone(b.warnings), slices.Clone(b.notServing)
	b.mu.Unlock()
	s.SSHEnabled, s.SSHUsers, s.SSHWarnings = b.sshStatus()
	if b.d.Paths == nil || len(s.Peers) == 0 {
		return s
	}
	paths := map[keys.NodePublic]PeerPath{}
	for _, p := range b.d.Paths.Status() {
		paths[p.NodeKey] = p
	}
	for i := range s.Peers {
		if p, ok := paths[s.Peers[i].NodeKey]; ok {
			s.Peers[i].Path = localapi.PeerPath{Kind: p.Kind, Addr: p.Addr, Region: p.Region, LastPong: p.LastPong,
				LatencyMS: localapi.Millis(p.Latency)}
		}
	}
	return s
}

// stop ends the current control loop, if any, and waits for it. Its
// status updates are dropped from here on.
func (b *Backend) stop() {
	b.mu.Lock()
	r := b.cur
	b.cur, b.client = nil, nil
	b.mu.Unlock()
	if r != nil {
		r.cancel()
		<-r.done
	}
}

// update changes the status, unless r is no longer the current loop.
func (b *Backend) update(r *run, f func(*localapi.Status)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cur == r {
		f(&b.status)
	}
}

// loop connects, then holds a map stream, until ctx ends or the server
// wants an auth key. It sends the first attempt's outcome on first: nil
// once a netmap is applied, else the error.
func (b *Backend) loop(ctx context.Context, r *run, s *session, first chan<- error) {
	defer close(r.done)
	if b.d.Links != nil {
		if ch := b.d.Links.Changes(); ch != nil {
			lctx, stop := context.WithCancel(ctx)
			watched := make(chan struct{})
			go func() {
				defer close(watched)
				b.watchLinks(lctx, s, ch)
			}()
			defer func() { stop(); <-watched }()
		}
	}
	retry := backoff.Backoff{Base: retryBase, Max: retryMax}
	keyRetry := backoff.Backoff{Base: keyRetryBase, Max: keyRetryMax}
	reported := false
	report := func(err error) {
		if !reported {
			reported = true
			first <- err // after the status update, so Up's caller sees it
		}
	}
	running := func() {
		s.probed = false
		retry.Reset()
		keyRetry.Reset()
		b.update(r, func(st *localapi.Status) {
			st.BackendState, st.Warning, st.LastError, st.OfferedServerKey = localapi.StateRunning, "", "", keys.MachinePublic{}
		})
		report(s.exitRefused) // a new exit node the first netmap refused: Up fails, the node runs on without it
	}
	for {
		err := b.attempt(ctx, r, s, running)
		var kc ServerKeyChangedError
		var wait time.Duration
		switch {
		case ctx.Err() != nil:
			report(err)
			return
		case errors.Is(err, ErrNeedAuthKey):
			// Before errLinkChanged: a not-authorized answer that raced a
			// link change carries that cause too (needAuthError unwraps),
			// and it still stops the loop.
			b.d.Logf("stopped: %v", err)
			b.update(r, func(st *localapi.Status) {
				st.BackendState, st.Warning, st.LastError = localapi.StateNeedsAuthKey, err.Error(), ""
				st.OfferedServerKey = keys.MachinePublic{} // the pinned key just worked
			})
			b.sshNodeGone(ctx)
			report(err)
			return
		case errors.Is(err, errLinkChanged):
			// err is only the closed conn's noise. Reopen at once, without
			// backoff; the outcome is the next attempt's.
			b.d.Logf("map stream: %v; reopening it", errLinkChanged)
			continue
		case errors.As(err, &kc):
			wait = keyRetry.Next()
			warning := keyChangeWarning(s.url, kc)
			b.d.Logf("%s; retrying the pinned key in %v (attempt %d)", warning, wait, keyRetry.Attempts())
			b.update(r, func(st *localapi.Status) { st.Warning, st.OfferedServerKey = warning, kc.Offered })
		default:
			wait = retry.Next()
			b.d.Logf("control %s: attempt %d failed: %v; retrying in %v", s.url, retry.Attempts(), err, wait)
			b.update(r, func(st *localapi.Status) { st.LastError = err.Error() })
		}
		report(err)
		if !b.sleepOrWake(ctx, b.jitter(wait), s.linkWake) {
			return
		}
	}
}

// keyChangeWarning is front-end neutral: each front end says how to
// supply a key.
func keyChangeWarning(url string, kc ServerKeyChangedError) string {
	return fmt.Sprintf("the server at %s now offers key %s, but this node pinned %s: the new key is refused and the pinned one retried; if the server's key really changed, supply the new key explicitly",
		url, kc.Offered, kc.Pinned)
}

// attempt connects (until registered) and then holds one map stream
// until it ends; running is called when the stream's first netmap is
// applied. Connecting and opening the stream are bounded by
// attemptTimeout, the open stream by StreamTimeout between envelopes.
func (b *Backend) attempt(ctx context.Context, r *run, s *session, running func()) error {
	actx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	s.attemptMu.Lock()
	s.endAttempt = cancel
	s.attemptMu.Unlock()
	defer func() {
		s.attemptMu.Lock()
		s.endAttempt = nil
		s.attemptMu.Unlock()
	}()
	t := b.d.Clock.AfterFunc(attemptTimeout, func() { cancel(errAttemptTimeout) })
	defer t.Stop()
	var err error
	if s.client == nil {
		err = b.connect(actx, r, s)
	}
	if err == nil {
		err = b.stream(actx, r, s, t, func() { cancel(errStreamDead) }, running)
	}
	cause := context.Cause(actx)
	switch {
	case errors.Is(err, ErrNotAuthorized) && ctx.Err() == nil:
		// Not on actx: a refusal may come as actx ends (a link change, a
		// dead stream, the attempt timeout), which must not fail the probe.
		return b.expiryProbe(ctx, s, err)
	case ctx.Err() != nil:
	case cause == errAttemptTimeout:
		return fmt.Errorf("gave up after %v: %w", attemptTimeout, err)
	case cause == errStreamDead:
		return fmt.Errorf("the map stream showed no sign of life for %v: %w", StreamTimeout, err)
	case cause == errLinkChanged:
		return fmt.Errorf("%w: %w", errLinkChanged, err)
	}
	return err
}

// watchLinks follows link changes until ctx ends. The first state the
// monitor delivers is the baseline (the sockets were just bound on it); a
// later one whose addresses (outside the overlay and the node's own) and
// default interface equal the last one's is ignored (the tunnel coming up
// is no network change); otherwise Paths rebinds, and the open map stream is
// reopened at once when its connection's local address is not among the
// change's addresses (the reopened stream resyncs as on any reconnect).
func (b *Backend) watchLinks(ctx context.Context, s *session, ch <-chan LinkChange) {
	for {
		var lc LinkChange
		select {
		case <-ctx.Done():
			return
		case lc = <-ch:
		}
		changed := b.linkChanged(lc)
		b.noteWarnings() // an accepted route may cover the new LAN, or no longer
		b.followExitLAN(ctx)
		if changed {
			if b.d.Paths != nil {
				if err := b.d.Paths.Rebind(ctx, lc.Addrs); err != nil {
					b.d.Logf("rebinding after a link change: %v", err)
				}
			}
			b.reopenIfGone(s, lc.Addrs)
		}
		if lc.Seq > 0 {
			b.linkProcessed.Store(lc.Seq)
		}
	}
}

// LinkProcessed returns the highest LinkChange.Seq that watchLinks has
// finished handling (including Rebind and reopenIfGone).
func (b *Backend) LinkProcessed() uint64 { return b.linkProcessed.Load() }

// followExitLAN applies again when an exit node is in use and the host's
// LAN differs from the one last applied, the baseline included (fix
// round 2 F4: failClosedAtStart runs before the first link state).
func (b *Backend) followExitLAN(ctx context.Context) {
	b.mu.Lock()
	stale := b.desired.ExitDNS.Active && !slices.Equal(b.desired.ExitLAN, b.exitLANLocked())
	b.mu.Unlock()
	if !stale {
		return
	}
	if err := b.apply(ctx, func(*Desired) {}); err != nil {
		b.d.Logf("following the LAN for the exit node after a link change: %v", err)
	}
}

// linkChanged records lc as the last link state and reports whether it
// is a network change: not the baseline (logged) and not equal to the
// last state outside the overlay and the node's own addresses.
func (b *Backend) linkChanged(lc LinkChange) bool {
	host, l := b.hostAddrs(lc.Addrs), &b.link
	if l.seen && lc.DefaultInterface == l.iface && slices.Equal(host, l.addrs) {
		return false
	}
	baseline := !l.seen
	l.seen, l.iface, l.addrs = true, lc.DefaultInterface, host
	b.mu.Lock()
	b.hostLAN = host
	b.mu.Unlock()
	if baseline {
		b.d.Logf("network: default interface %q, addresses %v", lc.DefaultInterface, host)
		return false
	}
	b.d.Logf("link change: default interface %q, addresses %v", lc.DefaultInterface, host)
	return true
}

// reopenIfGone ends the current attempt, so the map stream reopens at
// once, when the open stream's local address is not among addrs, and
// wakes the retry backoff loop when usable addresses arrive.
func (b *Backend) reopenIfGone(s *session, addrs []netip.Prefix) {
	if len(addrs) > 0 && s.linkWake != nil {
		select {
		case s.linkWake <- struct{}{}:
		default:
		}
	}
	b.mu.Lock()
	cl := b.client
	b.mu.Unlock()
	if cl == nil {
		return
	}
	if ap, ok := cl.StreamLocalAddr(); ok && !hasAddr(addrs, ap.Addr()) {
		s.attemptMu.Lock()
		if s.endAttempt != nil {
			s.endAttempt(errLinkChanged)
		}
		s.attemptMu.Unlock()
	}
}

// hostAddrs are addrs without the overlay and the node's own addresses,
// sorted.
func (b *Backend) hostAddrs(addrs []netip.Prefix) []netip.Prefix {
	b.mu.Lock()
	ovl := slices.Concat(b.desired.OverlayPrefixes, b.desired.Addresses)
	b.mu.Unlock()
	out := slices.DeleteFunc(slices.Clone(addrs), func(a netip.Prefix) bool {
		return slices.ContainsFunc(ovl, func(o netip.Prefix) bool { return o.Contains(a.Addr()) })
	})
	slices.SortFunc(out, func(x, y netip.Prefix) int { return x.Addr().Compare(y.Addr()) })
	return out
}

// hasAddr reports whether ip is one of addrs' addresses.
func hasAddr(addrs []netip.Prefix, ip netip.Addr) bool {
	ip = ip.Unmap()
	return slices.ContainsFunc(addrs, func(p netip.Prefix) bool { return p.Addr().Unmap() == ip })
}

// connect pins the server key (trust on first use when there is no
// pin), resolves a node key staged by an unfinished rotation, registers
// (rotating the node key first for Prefs.ForceReauth), saves the state
// and brings the tunnel up with the node's own addresses and no peers.
func (b *Backend) connect(ctx context.Context, r *run, s *session) error {
	if s.pin.IsZero() {
		k, err := b.d.Control.FetchServerKey(ctx, s.url)
		if err != nil {
			return fmt.Errorf("fetching the server key: %w", err)
		}
		s.pin = k
		b.d.Logf("trusting server key %s of %s on first use", k, s.url)
		b.update(r, func(st *localapi.Status) { st.ServerKey = k })
	}
	cl := b.d.Control.Client(s.url, s.pin)
	if b.d.Rotator != nil {
		resp, done, err := b.resolveStaged(ctx, s, cl)
		if err != nil {
			return err
		}
		if done {
			return b.registered(ctx, r, s, cl, resp)
		}
	}
	if s.forceReauth {
		resp, err := b.rotate(ctx, s, cl)
		if err != nil {
			return err
		}
		return b.registered(ctx, r, s, cl, resp)
	}
	resp, err := cl.Register(ctx, b.registerRequest(b.d.Identity.NodePublic(), s.authKey, s))
	switch {
	case err != nil:
		return fmt.Errorf("registering: %w", err)
	case resp.NodeKeyExpired:
		return needAuthError{why: whyKeyExpired}
	case !resp.Authorized:
		return needAuthError{why: fmt.Sprintf("the server refused the registration (%s)", resp.Error)}
	}
	return b.registered(ctx, r, s, cl, resp)
}

// registerRequest is a Register of node key k with authKey (none for a
// probe), carrying the disco key and hostname as every Register does
// (the server refuses a zero disco key, and renames the node to an empty
// hostname's default).
func (b *Backend) registerRequest(k keys.NodePublic, authKey string, s *session) wire.RegisterRequest {
	return wire.RegisterRequest{NodeKey: k, DiscoKey: b.d.Identity.DiscoPublic(), AuthKey: authKey, Hostname: s.hostname}
}

// registered finishes a granted registration: it saves the state and
// brings the tunnel up with the node's own addresses and no peers.
func (b *Backend) registered(ctx context.Context, r *run, s *session, cl ControlClient, resp wire.RegisterResponse) error {
	if len(resp.Addresses) == 0 {
		return errors.New("registering: the server assigned no addresses")
	}
	s.st = State{ServerURL: s.url, ServerKey: s.pin, NodeID: resp.NodeID, Addresses: resp.Addresses, Hostname: s.hostname, WantRunning: true,
		TLSCA: s.tlsCA, AdvertiseRoutes: s.routes, AcceptRoutes: s.accept, NoSNAT: !s.snat,
		AdvertiseExitNode: s.advertiseExit, ExitNode: s.exitInUse(), ExitNodeAllowLAN: s.allowLAN, ExitDNSAddr: s.st.ExitDNSAddr, ExitDNSSuffix: s.st.ExitDNSSuffix}
	if err := b.d.State.Save(ctx, s.st); err != nil {
		return fmt.Errorf("saving the state: %w", err)
	}
	s.authKey = "" // registered: a re-registration needs none
	// After a move, the old server's overlay, DNS and forwarding go too:
	// the new server's first netmap sets its own, and until then the
	// routes are advertised unfiltered (the netmap's report then sends
	// them filtered by the new overlay).
	moved := s.moved
	rt := s.routing()
	if err := b.apply(ctx, func(d *Desired) {
		d.Addresses, d.Peers = resp.Addresses, nil
		if moved {
			d.OverlayPrefixes, d.DNS, d.Forward = nil, nil, Forwarding{}
		}
		d.Forward = d.Forward.within(rt) // this Up's route choices, before its first netmap
		// The exit node in use fails closed from the start: its default
		// routes go in with no peer holding them, until a netmap names it.
		d.ExtraRoutes, d.ExitDNS = nil, ExitDNS{}
		if rt.exit != "" {
			d.ExtraRoutes, d.ExitDNS = slices.Clone(defaultRoutes), ExitDNS{Active: true, AllowLAN: rt.allowLAN}
		}
	}); err != nil {
		return err
	}
	s.moved = false
	s.client = cl
	b.mu.Lock()
	if b.cur == r {
		b.client = cl
	}
	b.mu.Unlock()
	return nil
}

// resolveStaged resolves a node key staged by an unfinished rotation (a
// crash, or a rotation whose answer was lost) with one Register of the
// staged key and no auth key, before either key is used: granted
// promotes it (the server holds it: the rotation is done, and a pending
// force-reauth with it), NodeKeyExpired promotes it too (it is the
// server's key) and is terminal unless a force-reauth rotates on, a
// refusal rolls it back (the server holds the old key, or the machine is
// unknown, which the old key's own Register then tells), and an error
// decides nothing: both keys are kept and the attempt is retried. done
// reports a granted probe, whose response is the registration.
func (b *Backend) resolveStaged(ctx context.Context, s *session, cl ControlClient) (resp wire.RegisterResponse, done bool, err error) {
	next, ok, err := b.d.Rotator.Pending(ctx)
	if err != nil {
		return resp, false, fmt.Errorf("reading the staged node key: %w", err)
	}
	if !ok {
		return resp, false, nil
	}
	b.d.Logf("a node key %s is staged from an unfinished rotation; asking the server which key it holds", next)
	resp, err = cl.Register(ctx, b.registerRequest(next, "", s))
	switch {
	case err != nil:
		return resp, false, fmt.Errorf("resolving the staged node key %s (both keys kept): %w", next, err)
	case resp.Authorized, resp.NodeKeyExpired:
		if err := b.commit(ctx); err != nil {
			return resp, false, err
		}
		if resp.Authorized {
			b.d.Logf("the server holds the staged node key %s: promoted it", next)
			s.forceReauth = false
			return resp, true, nil
		}
		if !s.forceReauth {
			return resp, false, needAuthError{why: whyKeyExpired}
		}
		b.d.Logf("the server holds the staged node key %s, which has expired: promoted it and rotating again", next)
		return resp, false, nil
	}
	if err := b.d.Rotator.Abort(ctx); err != nil {
		return resp, false, fmt.Errorf("rolling back the staged node key %s: %w", next, err)
	}
	b.d.Logf("the server does not hold the staged node key %s (%s): rolled it back", next, resp.Error)
	return resp, false, nil
}

// rotate stages a new node key and registers it with the auth key,
// naming the current key as OldNodeKey while the node is registered (a
// node moving to another server registers afresh). Granted commits it; a
// refusal rolls it back (terminal: the auth key was refused); a transport
// error keeps it staged, as the server may have committed it, so the next
// attempt's probe resolves it.
func (b *Backend) rotate(ctx context.Context, s *session, cl ControlClient) (wire.RegisterResponse, error) {
	old, next, err := b.d.Rotator.RotateNodeKey(ctx)
	if err != nil {
		return wire.RegisterResponse{}, fmt.Errorf("staging a new node key: %w", err)
	}
	req := b.registerRequest(next, s.authKey, s)
	if s.st.NodeID != 0 {
		req.OldNodeKey = old
	}
	b.d.Logf("re-authenticating: rotating node key %s to %s", old, next)
	resp, err := cl.Register(ctx, req)
	if err != nil {
		return resp, fmt.Errorf("registering the new node key %s (kept staged): %w", next, err)
	}
	if !resp.Authorized {
		if err := b.d.Rotator.Abort(ctx); err != nil {
			b.d.Logf("rolling back the refused node key %s: %v", next, err)
		}
		return resp, needAuthError{why: fmt.Sprintf("the server refused the new node key (%s)", resp.Error)}
	}
	if err := b.commit(ctx); err != nil {
		return resp, err
	}
	s.forceReauth = false
	return resp, nil
}

// commit promotes the staged key and, while the data plane is up, makes
// the connection manager take it (the data plane takes it with the next
// apply, through Desired.NodeKey).
func (b *Backend) commit(ctx context.Context) error {
	if err := b.d.Rotator.Commit(ctx); err != nil {
		return fmt.Errorf("committing the new node key (staged until the next attempt): %w", err)
	}
	b.d.Logf("node key is now %s", b.d.Identity.NodePublic())
	b.mu.Lock()
	up := len(b.desired.Addresses) > 0
	b.mu.Unlock()
	if up && b.d.Paths != nil {
		if err := b.d.Paths.Rekey(ctx); err != nil {
			b.d.Logf("connection manager: taking the new node key: %v", err)
		}
	}
	return nil
}

// expiryProbe tells why the server refused a call as not authorized
// (err) with one Register of the current node key and no auth key, the
// request every restart sends: NodeKeyExpired is the expired-key warning,
// a refusal means the machine is unknown (deleted), and a granted probe
// (an admin change raced the refusal) gives one more attempt, after which
// a refusal before any netmap is terminal without another probe. A probe
// that fails, or gets no answer within attemptTimeout, is terminal with
// the generic text and its error as cause; one cut short by ctx (Down)
// returns its error. A refusal of connect's own Register (no client yet)
// is terminal with the generic text: the probe would be that same call.
func (b *Backend) expiryProbe(ctx context.Context, s *session, err error) error {
	if s.probed || s.client == nil {
		return needAuthError{why: whyRefused, cause: err}
	}
	pctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	t := b.d.Clock.AfterFunc(attemptTimeout, func() { cancel(errAttemptTimeout) })
	defer t.Stop()
	resp, perr := s.client.Register(pctx, b.registerRequest(b.d.Identity.NodePublic(), "", s))
	switch {
	case perr != nil && ctx.Err() != nil:
		return perr
	case perr != nil && context.Cause(pctx) == errAttemptTimeout:
		return needAuthError{why: whyRefused, cause: fmt.Errorf("asking the server why: no answer within %v: %w", attemptTimeout, perr)}
	case perr != nil:
		return needAuthError{why: whyRefused, cause: fmt.Errorf("asking the server why: %w", perr)}
	case resp.NodeKeyExpired:
		return needAuthError{why: whyKeyExpired}
	case !resp.Authorized:
		return needAuthError{why: whyDeleted, cause: err}
	}
	s.probed = true
	return fmt.Errorf("refused as not authorized, but the server still registers this node; trying once more: %w", err)
}

// stream opens a map stream in plan 1's Up order (apply the own addresses,
// which binds UDP, with the peers last applied, so an unchanged netmap
// changes nothing; list the local endpoints; then the map, which carries
// the current home DERP region) and applies every netmap it delivers
// until it ends: the peers, then a changed DERP map to Paths, then (after
// the status) a changed home region to the server, whose failure ends the
// stream. open bounds the stream's open: it is stopped at the first
// netmap, when a watchdog that calls dead after StreamTimeout without an
// envelope takes over.
func (b *Backend) stream(ctx context.Context, r *run, s *session, open clock.Timer, dead, running func()) error {
	if err := b.apply(ctx, func(*Desired) {}); err != nil {
		return err
	}
	eps, err := b.d.Endpoints.LocalEndpoints(ctx)
	if err != nil {
		return fmt.Errorf("listing local endpoints: %w", err)
	}
	self := b.d.Identity.NodePublic()
	var watchdog clock.Timer
	// The endpoint watcher reports pushed endpoint changes on its own map
	// calls; its failure ends the stream (sctx's cause).
	sctx, endStream := context.WithCancelCause(ctx)
	watched := make(chan struct{})
	watching := false
	defer func() {
		if watchdog != nil {
			watchdog.Stop()
		}
		endStream(nil)
		if watching {
			<-watched
		}
		b.mu.Lock()
		if b.ssh.stream == r {
			b.ssh.stream = nil // the stream is down: SSH checks key expiry by the node's clock
		}
		b.mu.Unlock()
	}()
	req := b.mapRequest(s, eps, b.homeDERP())
	req.Stream = true
	err = s.client.Map(sctx, req,
		func(nm *wire.MapResponse) error {
			if err := ctx.Err(); err != nil {
				return err // superseded by Down or another Up, or dead
			}
			if watchdog != nil {
				watchdog.Reset(StreamTimeout)
			}
			b.mu.Lock()
			b.ssh.life, b.ssh.stream = b.d.Clock.Now(), r // the stream shows life (M9)
			if !nm.KeepAlive {
				b.ssh.nm = nm // SSH decides by the newest grants at once, even if the apply below fails
			}
			b.mu.Unlock()
			if nm.KeepAlive {
				return nil
			}
			b.sshRecheck() // and its sessions are re-checked by them now (M8)
			if err := b.checkExit(ctx, s, nm); err != nil {
				return err
			}
			if err := b.saveExitDNS(ctx, s, nm); err != nil {
				return err
			}
			rt := s.routing()
			if err := b.apply(ctx, func(d *Desired) { desiredFrom(d, nm, s.st.Addresses, self, rt) }); err != nil {
				return err
			}
			if s.dropCarried() { // this netmap retried what the session before withdrew
				b.noteWarnings()
			}
			note := exitWarning(nm, rt.exit, self)
			b.mu.Lock()
			b.nm, note, b.exitNote = nm, b.exitNote, note
			b.mu.Unlock()
			if note != b.ExitNote() {
				b.noteWarnings()
			}
			b.setDERPMap(s, nm.DERPMap)
			b.update(r, func(st *localapi.Status) { st.Self, st.Peers = nm.Self, peerStatus(nm.Peers) })
			if watchdog == nil {
				s.hold(req.HomeDERP, eps, req.AdvertiseRoutes) // the server accepted the stream open
				open.Stop()
				watchdog = b.d.Clock.AfterFunc(StreamTimeout, dead)
				if ch := b.d.Endpoints.Changes(); ch != nil {
					watching = true
					go func() {
						defer close(watched)
						b.watchEndpoints(sctx, s, ch, endStream)
					}()
				}
				running()
			}
			return b.report(sctx, s, s.client, reportHome)
		})
	if cause := context.Cause(sctx); ctx.Err() == nil && cause != nil && !errors.Is(cause, context.Canceled) {
		err = cause // the endpoint watcher's report failed
	}
	if err == nil {
		err = errors.New("the server ended it")
	}
	return fmt.Errorf("map stream: %w", err)
}

// ExitNote is the exit node warning held now (exitWarning of the last
// applied netmap; "" none): front ends use it to tell that line in
// Status.Warnings apart.
func (b *Backend) ExitNote() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.exitNote
}

// checkExit checks, with the first netmap of a session, an exit node
// choice no netmap was held to check at Up: a refusal (exitPeer) keeps
// the stored choice in use and is reported as the first attempt's
// outcome (the node runs on without the new one), or, with
// RefusedExitFailsClosed and no stored one the netmap allows, keeps the
// refused one in use (failing closed) and saves it; an accepted one is saved. A failed save
// fails the netmap, and the next one checks again.
func (b *Backend) checkExit(ctx context.Context, s *session, nm *wire.MapResponse) error {
	if !s.exitCheck {
		return nil
	}
	self := b.d.Identity.NodePublic()
	if _, err := exitPeer(nm, s.exit, self); err != nil {
		storedOK := false
		if s.exitStored != "" {
			_, serr := exitPeer(nm, s.exitStored, self)
			storedOK = serr == nil
		}
		if !b.d.RefusedExitFailsClosed || storedOK {
			b.d.Logf("not using the exit node chosen: %v", err)
			s.exit, s.exitRefused, s.exitCheck = s.exitStored, fmt.Errorf("backend: %w", err), false
			return nil
		}
		b.d.Logf("the exit node chosen is refused, so internet traffic is dropped (fail closed) until another is chosen or none: %v", err)
		s.exitRefused = ExitBlockedError{fmt.Errorf("backend: %w", err)}
	} else {
		s.exitRefused = nil // a refusal before a failed save is not this netmap's
	}
	st := s.st
	st.ExitNode = s.exit
	if err := b.d.State.Save(ctx, st); err != nil {
		return fmt.Errorf("saving the exit node choice: %w", err)
	}
	s.st, s.exitCheck = st, false
	return nil
}

// saveExitDNS stores the netmap's MagicDNS address while an exit node is
// in use (State.ExitDNSAddr), when it changed, and clears it when none
// is. A failed save fails the netmap.
func (b *Backend) saveExitDNS(ctx context.Context, s *session, nm *wire.MapResponse) error {
	a, suffix := s.st.ExitDNSAddr, s.st.ExitDNSSuffix
	switch {
	case s.exitInUse() == "":
		a, suffix = netip.Addr{}, ""
	case nm.DNS != nil:
		a, suffix = nm.DNS.ServiceAddr, nm.DNS.Suffix
	}
	// MagicDNS lost while the exit node is in use: the stored address
	// stays (rework F5), so a restart still captures DNS before control
	// (failClosedAtStart) instead of leaving it on the host's resolvers.
	if a == s.st.ExitDNSAddr && suffix == s.st.ExitDNSSuffix {
		return nil
	}
	st := s.st
	st.ExitDNSAddr, st.ExitDNSSuffix = a, suffix
	if err := b.d.State.Save(ctx, st); err != nil {
		return fmt.Errorf("saving the exit node's DNS address: %w", err)
	}
	s.st = st
	return nil
}

// failClosedAtStart applies, before control is reached, what the exit
// node stored in st needs (review major 7): its default routes with no
// peer to carry them (blackholed) and, with its stored MagicDNS address,
// every name pointed there and answered SERVFAIL. Nothing leaks while
// the server is slow or unreachable; the control and DERP connections
// are made through the bypass, so they still connect. The first
// registration's and netmap's applies replace it.
func (b *Backend) failClosedAtStart(ctx context.Context, s *session, st State) error {
	if s.exitInUse() == "" || len(st.Addresses) == 0 || s.moved { // the validated choice (fix round 2 F5)
		return nil
	}
	return b.apply(ctx, func(d *Desired) {
		d.Addresses = slices.Clone(st.Addresses)
		d.ExtraRoutes, d.ExitDNS = slices.Clone(defaultRoutes), ExitDNS{Active: true, AllowLAN: s.allowLAN}
		if st.ExitDNSAddr.IsValid() {
			d.DNS = &wire.DNSConfig{ServiceAddr: st.ExitDNSAddr, Suffix: st.ExitDNSSuffix}
		}
	})
}

// bringUpStoredAtStart brings the TUN and stored overlay addresses up
// before control is reached when BringUpStoredAtStart is enabled and the
// node already has a registration on the same server with the same pinned
// key (and is not rotating its key or using an exit node, which
// failClosedAtStart handles).
func (b *Backend) bringUpStoredAtStart(ctx context.Context, s *session, st State) error {
	if !b.d.BringUpStoredAtStart || s.exitInUse() != "" || len(st.Addresses) == 0 || s.moved || s.forceReauth || s.pin != st.ServerKey {
		return nil
	}
	return b.apply(ctx, func(d *Desired) {
		d.Addresses = slices.Clone(st.Addresses)
	})
}

// releaseExit takes out, at once, the routes and DNS capture of an exit
// node this Up does not use (`--exit-node ""`, a server move, none
// chosen; fix round 2 F8), instead of leaving them until the first
// registration, which an unreachable server or a missing auth key may
// put off for good. It never trusts what was applied before (rework,
// invariant 2: a failed apply leaves the desired state stale): with the
// tunnel up the exit node's default routes and DNS go, the rest stays,
// and the router and DNS are set again whatever they last held; before
// it, the router is set to nothing and DNS turned off (what a previous
// run left goes: the router's kept table, and on Linux lochness's rule
// and table whatever the journal says). An exit node in use keeps
// failing closed.
func (b *Backend) releaseExit(ctx context.Context, s *session) error {
	if s.exitInUse() != "" {
		return nil
	}
	b.mu.Lock()
	up := len(b.desired.Addresses) > 0
	b.mu.Unlock()
	if !up {
		return b.d.Reconciler.release(ctx)
	}
	b.d.Reconciler.forget()
	moved, rt := s.moved, s.routing()
	return b.apply(ctx, func(d *Desired) {
		// As the first registration will (row 118): a move drops the old
		// server's overlay, DNS and forwarding; this Up's route choices
		// hold from now on.
		if moved {
			d.OverlayPrefixes, d.DNS, d.Forward = nil, nil, Forwarding{}
		}
		d.Forward = d.Forward.within(rt)
		d.ExtraRoutes, d.ExitDNS = nil, ExitDNS{}
		peers := clonePeers(d.Peers)
		for i := range peers {
			peers[i].AllowedIPs = slices.DeleteFunc(peers[i].AllowedIPs, netaddr.IsDefaultRoute)
		}
		d.Peers = peers
	})
}

// exitWarning is the status warning for the exit node exit (none: "") in
// netmap nm: none while the exit node is in use; otherwise its traffic
// is dropped (fail closed) and why.
func exitWarning(nm *wire.MapResponse, exit string, self keys.NodePublic) string {
	if exit == "" {
		return ""
	}
	_, err := exitPeer(nm, exit, self)
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrExitNodeNoMagicDNS):
		return fmt.Sprintf("MagicDNS is off on the server, so the exit node %s is not used: internet traffic is dropped and names outside the tailnet get SERVFAIL until it is back on (lochness up --exit-node \"\" stops using an exit node)", exit)
	}
	return fmt.Sprintf("the exit node %s is not in the netmap or offers no approved exit node: internet traffic is dropped (fail closed) until it is back (lochness up --exit-node \"\" stops using an exit node)", exit)
}

// watchEndpoints reports the node's endpoints and home region after each
// change signal on ch, debounced by endpointDebounce on the Clock so a
// burst of signals makes one report, until ctx ends. A failed report ends
// the stream through fail (ErrNotAuthorized stays terminal); the reopened
// stream carries the current state.
func (b *Backend) watchEndpoints(ctx context.Context, s *session, ch <-chan struct{}, fail context.CancelCauseFunc) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-ch:
		}
		if !b.sleep(ctx, endpointDebounce) {
			return
		}
		select { // signals during the window are covered by this report
		case <-ch:
		default:
		}
		if err := b.report(ctx, s, s.client, reportEndpoints); err != nil {
			fail(err)
			return
		}
	}
}

// reportKind is why report runs, which decides what it may skip.
type reportKind int

const (
	reportHome      reportKind = iota // a netmap arrived: only a changed home region is news
	reportEndpoints                   // the endpoints changed: skip when both equal the server's
	reportPort                        // SetListenPort moved the port: always send
)

// report tells the server the node's endpoints and home region with one
// non-streaming map call on cl (the whole state), unless kind says it
// holds them already, and records them as accepted. It is the one path
// for the netmap's home report, the endpoint watcher and SetListenPort,
// serialised by s.turn. reportHome checks for news before taking the
// turn or listing the endpoints, so a netmap with no news costs no
// LocalEndpoints call and never waits behind a report in flight (a hung
// SetListenPort would otherwise stall the stream's netmaps). The home
// region is news unless the server holds it and no report in flight may
// replace it with another; a netmap with news waits its turn. An error
// (ErrNotAuthorized is terminal) ends the stream for the first two; the
// next stream open carries the current state.
func (b *Backend) report(ctx context.Context, s *session, cl ControlClient, kind reportKind) error {
	if kind == reportHome && s.homeHeld(b.homeDERP()) && s.routesHeld(b.advertised(s)) {
		return nil
	}
	s.turn <- struct{}{}
	defer func() { <-s.turn }()
	home, routes, heldHome, heldEps, heldRoutes := s.begin(b.homeDERP, func() []netip.Prefix { return b.advertised(s) })
	defer s.end()
	newRoutes := !slices.Equal(routes, heldRoutes)
	if kind == reportHome && home == heldHome && !newRoutes {
		return nil // the report before ours sent it
	}
	eps, err := b.d.Endpoints.LocalEndpoints(ctx)
	if err != nil {
		return fmt.Errorf("listing local endpoints: %w", err)
	}
	if kind == reportEndpoints && home == heldHome && slices.Equal(eps, heldEps) && !newRoutes {
		return nil
	}
	req := b.mapRequest(s, eps, home)
	req.AdvertiseRoutes = routes
	if err := cl.Map(ctx, req, func(*wire.MapResponse) error { return nil }); err != nil {
		if kind == reportHome {
			return fmt.Errorf("reporting home DERP region %d: %w", home, err)
		}
		return fmt.Errorf("reporting endpoints %v: %w", eps, err)
	}
	switch {
	case kind == reportHome && home != heldHome:
		b.d.Logf("home DERP region %d reported", home)
	case kind == reportHome:
	default:
		b.d.Logf("endpoints %v reported", eps)
	}
	if newRoutes {
		b.d.Logf("advertised routes %v reported", routes)
	}
	s.hold(home, eps, routes)
	return nil
}

// homeHeld reports whether home needs no report: the server holds it and
// the report in flight, if any, sends it too (else that report could
// replace it on the server with the home region it read earlier).
func (s *session) homeHeld(home int) bool {
	s.heldMu.Lock()
	defer s.heldMu.Unlock()
	return home == s.home && (!s.sending || s.sendHome == home)
}

// routesHeld reports whether the advertised routes need no report, as
// homeHeld does for the home region.
func (s *session) routesHeld(routes []netip.Prefix) bool {
	s.heldMu.Lock()
	defer s.heldMu.Unlock()
	return slices.Equal(routes, s.held) && (!s.sending || slices.Equal(s.sendRoutes, routes))
}

// begin reads the home region and the advertised routes with read and
// routes and marks the turn's holder as sending them, in one step under
// heldMu (a netmap's fast path between a separate read and mark could
// skip a value this report then replaces), and returns them with what
// the server last accepted; end clears the mark. routes takes b.mu:
// nothing takes heldMu under it.
func (s *session) begin(read func() int, routes func() []netip.Prefix) (home int, rs []netip.Prefix, heldHome int, heldEps []netip.AddrPort, heldRoutes []netip.Prefix) {
	s.heldMu.Lock()
	defer s.heldMu.Unlock()
	s.sending, s.sendHome, s.sendRoutes = true, read(), routes()
	return s.sendHome, s.sendRoutes, s.home, s.eps, s.held
}

func (s *session) end() {
	s.heldMu.Lock()
	defer s.heldMu.Unlock()
	s.sending = false
}

// hold records home, eps and routes as accepted by the server.
func (s *session) hold(home int, eps []netip.AddrPort, routes []netip.Prefix) {
	s.heldMu.Lock()
	defer s.heldMu.Unlock()
	s.home, s.eps, s.held = home, eps, routes
}

// SetListenPort moves the data plane to UDP port (0 = any free port) and,
// while the node is registered, reports its new endpoints with a one-shot
// map call (report, so it never interleaves with the endpoint watcher's
// or the netmap's report), so the server pushes them to the peers. Before
// that the port only takes effect with the next apply.
//
// The loop's reports that carry news wait while this one holds the turn
// (a netmap with an unchanged home region does not), so it is
// bounded as theirs are (StreamTimeout) and ends when the loop is stopped:
// Down, Close and the next Up never wait on a hung map call. A port the
// data plane refuses is returned as its error (the device stays bound, as
// DataPlane says) and nothing is reported.
func (b *Backend) SetListenPort(ctx context.Context, port uint16) error {
	b.mu.Lock()
	cl, r := b.client, b.cur // a client is set only for the current run
	b.mu.Unlock()
	if cl == nil {
		b.applyMu.Lock()
		b.mu.Lock()
		b.desired.ListenPort = port
		b.mu.Unlock()
		b.applyMu.Unlock()
		return nil
	}
	if err := b.apply(ctx, func(d *Desired) { d.ListenPort = port }); err != nil {
		return fmt.Errorf("backend: listen port %d: %w", port, err)
	}
	rctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	defer context.AfterFunc(r.ctx, func() { cancel(errLoopStopped) })()
	t := b.d.Clock.AfterFunc(StreamTimeout, func() { cancel(errReportTimeout) })
	defer t.Stop()
	if err := b.report(rctx, r.s, cl, reportPort); err != nil {
		if cause := context.Cause(rctx); cause != nil && !errors.Is(err, cause) {
			err = fmt.Errorf("%w: %w", cause, err) // the control client may name it already
		}
		return fmt.Errorf("backend: %w", err)
	}
	return nil
}

// mapRequest is a map call's request: the node's whole state, as a map
// call replaces the disco key, endpoints, home region, routes and SSH
// host keys the server holds (so every request carries the keys).
func (b *Backend) mapRequest(s *session, eps []netip.AddrPort, home int) wire.MapRequest {
	return wire.MapRequest{NodeKey: b.d.Identity.NodePublic(), DiscoKey: b.d.Identity.DiscoPublic(), Endpoints: eps, HomeDERP: home,
		AdvertiseRoutes: b.advertised(s), SSHHostKeys: b.sshHostKeys()}
}

// advertised is the session's routes minus those the last applied
// netmap's overlay prefixes or DNS address refuse (the server would
// ignore them); a change in what is left out is logged.
func (b *Backend) advertised(s *session) []netip.Prefix {
	if len(s.routes) == 0 && !s.advertiseExit || !s.serve {
		return nil
	}
	b.mu.Lock()
	overlay, dns := b.desired.OverlayPrefixes, b.desired.DNS
	b.mu.Unlock()
	var dnsAddr netip.Addr
	if dns != nil {
		dnsAddr = dns.ServiceAddr
	}
	var out []netip.Prefix
	var refused []string
	w := s.withdrawnNow()
	for _, r := range s.offered(w) {
		if err := netaddr.ValidateAdvertisedRoute(r, overlay, dnsAddr); err != nil {
			refused = append(refused, err.Error())
			continue
		}
		out = append(out, r)
	}
	note := strings.Join(refused, "; ")
	s.routeMu.Lock()
	changed := note != s.refusedNote
	s.refusedNote = note
	s.routeMu.Unlock()
	if changed && note != "" {
		b.d.Logf("not advertising routes the tailnet refuses: %s", note)
	}
	if s.advertiseExit && !w.any() {
		out = append(out, defaultRoutes...) // the exit offer
	}
	return out
}

// homeDERP is Paths' home region, 0 without Paths.
func (b *Backend) homeDERP() int {
	if b.d.Paths == nil {
		return 0
	}
	return b.d.Paths.HomeDERP()
}

// setDERPMap hands m to Paths unless it is the map given last.
func (b *Backend) setDERPMap(s *session, m wire.DERPMap) {
	if b.d.Paths == nil || s.derpSet && derpMapEqual(s.derpMap, m) {
		return
	}
	b.d.Paths.SetDERPMap(m)
	s.derpMap, s.derpSet = m, true
}

// derpMapEqual reports whether a and b list the same regions.
func derpMapEqual(a, b wire.DERPMap) bool {
	return maps.EqualFunc(a.Regions, b.Regions, func(x, y wire.DERPRegion) bool {
		return x.ID == y.ID && x.Code == y.Code && slices.Equal(x.Nodes, y.Nodes)
	})
}

// apply changes the desired state with f and applies all of it (own
// addresses, listen port, peers); the desired state changes only once the
// Reconciler accepted it. Changes are serialised, so a slow apply never
// overwrites a newer one. The SSH service follows: started before an
// apply that admits SYNs to it, stopped after one that no longer does,
// and asked to re-check its sessions after every apply, failed ones
// included (sshAdmit, sshSettle).
func (b *Backend) apply(ctx context.Context, f func(*Desired)) error {
	b.applyMu.Lock()
	defer b.applyMu.Unlock()
	b.mu.Lock()
	d := b.desired
	b.mu.Unlock()
	f(&d)
	d.NodeKey = b.d.Identity.NodePublic()
	d.ExitLAN = nil
	if d.ExitDNS.Active {
		d.ExitLAN = b.exitLAN()
	}
	sshWant := b.sshAdmit(&d)
	err := b.d.Reconciler.Apply(ctx, d)
	if b.withdraw() && err != nil {
		b.noteWarnings()
	}
	if err != nil {
		// The service follows d even so (review of phases 3-4): SSH
		// turned off, a server change or narrowed settings must not
		// leave sessions running until the next apply that succeeds. It
		// stops only once the filter in force admits no SYN to port 22
		// (the Reconciler sets a tightening, or a toggle's deny-port-22
		// interim, before the step that failed); while it may still
		// admit some, a stopped service would hand them to the OS, so it
		// keeps serving and re-checks instead (SSH not running, it
		// refuses everyone and ends every session).
		b.sshSettle(sshWant || b.d.Reconciler.sshPortOpen())
		return err
	}
	b.mu.Lock()
	b.desired = d
	b.mu.Unlock()
	b.sshSettle(sshWant)
	b.noteWarnings()
	return nil
}

// withdraw latches the families whose forwarding the router just failed
// to set up into the current session (task 88), so its next report
// withdraws their routes, and reports whether that changed anything.
func (b *Backend) withdraw() bool {
	f := b.d.Reconciler.forwardFailure()
	if !f.any() {
		return false
	}
	b.mu.Lock()
	r := b.cur
	b.mu.Unlock()
	return r != nil && r.s.withdraw(f)
}

// exitLAN is the host's LAN prefixes (those of its addresses from the
// last link change, on every up interface, that lie inside
// netaddr.LANRanges; plan 3 row 158), which the router keeps on
// the LAN or sends through the exit node (Desired.ExitLAN; lead ruling,
// plan 3 row 132).
func (b *Backend) exitLAN() []netip.Prefix {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.exitLANLocked()
}

// exitLANLocked is exitLAN with b.mu held.
func (b *Backend) exitLANLocked() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range b.hostLAN {
		if netaddr.IsLANPrefix(p) { // inside the ranges, not just starting in one (fix round 2 F6)
			out = append(out, p.Masked())
		}
	}
	slices.SortFunc(out, comparePrefix)
	return slices.Compact(out)
}

// noteWarnings sets the status warnings from the current state: stored
// routes this node cannot serve, the routes this session withdrew because
// their family's forwarding failed (the Reconciler's ErrForwarding, with
// its command and output; NotServing lists them), and accepted routes
// covering this host's LAN. A warning is logged once
// when it appears and once when it clears, never per netmap.
func (b *Backend) noteWarnings() {
	b.warnMu.Lock()
	defer b.warnMu.Unlock()
	b.mu.Lock()
	var ws []string
	if b.unserved != "" {
		ws = append(ws, b.unserved)
	}
	for _, n := range []string{b.exitNote, b.moveNote} {
		if n != "" {
			ws = append(ws, n)
		}
	}
	b.notServing = nil
	if b.cur != nil {
		// Withdrawn (task 88): the server stops asking this node for them,
		// so peers route elsewhere or nowhere (fail closed at an exit
		// node's clients), never into this node.
		s := b.cur.s
		var fw []string
		b.notServing, fw = s.withdrawal(s.shown())
		ws = append(ws, fw...)
	}
	if w := lanCovered(peerRoutes(b.desired.Peers, slices.Concat(b.desired.OverlayPrefixes, b.desired.Addresses)), b.hostLAN); w != "" {
		ws = append(ws, w)
	}
	old := b.warnings
	b.warnings = ws
	b.mu.Unlock()
	for _, w := range ws {
		if !slices.Contains(old, w) {
			b.d.Logf("warning: %s", w)
		}
	}
	for _, w := range old {
		if !slices.Contains(ws, w) {
			b.d.Logf("warning cleared: %s", w)
		}
	}
}

// lanCovered is the warning for accepted peer routes that overlap one of
// this host's LAN prefixes (plan 3 row 100), "" when none does: the
// connection manager treats routes like the overlay, so this host's
// addresses there are not offered as endpoints and peers on that LAN are
// not reached directly.
func lanCovered(routes, lan []netip.Prefix) string {
	var hits []string
	for _, r := range routes {
		for _, a := range lan {
			if r.Overlaps(a.Masked()) {
				hits = append(hits, fmt.Sprintf("%s covers %s", r, a))
			}
		}
	}
	if len(hits) == 0 {
		return ""
	}
	return "accepted subnet routes cover this host's LAN (" + strings.Join(hits, ", ") +
		"): its addresses there are not offered to peers and peers on that LAN are not reached directly, only through DERP or public addresses"
}

// oneLine is s with its line breaks as spaces (a status warning is one
// line; a command's output may have several).
func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// routing is a session's subnet route and exit node choices, for
// desiredFrom.
type routing struct {
	advertise     []netip.Prefix // the routes this node offers
	accept        bool           // route peers' routes into the tunnel
	snat          bool           // masquerade what it forwards
	advertiseExit bool           // this node offers an exit node
	exit          string         // the exit node in use ("" = none)
	allowLAN      bool
}

func (s *session) routing() routing {
	rt := routing{accept: s.accept, snat: s.snat, exit: s.exitInUse(), allowLAN: s.allowLAN}
	if s.serve {
		w := s.withdrawnNow()
		rt.advertise, rt.advertiseExit = s.offered(w), s.advertiseExit && !w.any()
	}
	return rt
}

// offered is the session's routes without those of a family that
// failed in w.
func (s *session) offered(w fwdFailure) []netip.Prefix {
	if !w.any() {
		return s.routes
	}
	return slices.DeleteFunc(slices.Clone(s.routes), w.failed)
}

// withdraw adds the families that failed in f to the session's
// withdrawn ones and reports whether that changed them.
func (s *session) withdraw(f fwdFailure) bool {
	s.fwdMu.Lock()
	defer s.fwdMu.Unlock()
	old := s.withdrawn
	s.withdrawn = s.withdrawn.merge(f)
	return s.withdrawn != old
}

func (s *session) withdrawnNow() fwdFailure {
	s.fwdMu.Lock()
	defer s.fwdMu.Unlock()
	return s.withdrawn
}

// shown is what the status shows as withdrawn: the session's own, and
// the session before's until the first netmap (carried).
func (s *session) shown() fwdFailure {
	s.fwdMu.Lock()
	defer s.fwdMu.Unlock()
	return s.withdrawn.merge(s.carried)
}

// dropCarried forgets the session before's withdrawal and reports
// whether there was one.
func (s *session) dropCarried() bool {
	s.fwdMu.Lock()
	defer s.fwdMu.Unlock()
	had := s.carried.any()
	s.carried = fwdFailure{}
	return had
}

// withdrawal is what w withdraws from s, for the status: the routes
// (NotServing, both default routes for the exit offer) and one warning
// per failed family, or one for both when they failed together.
func (s *session) withdrawal(w fwdFailure) (routes []netip.Prefix, warnings []string) {
	if !s.serve || !w.any() {
		return nil, nil
	}
	exit := s.advertiseExit
	for _, r := range s.routes {
		if w.failed(r) {
			routes = append(routes, r)
		}
	}
	if exit {
		routes = append(routes, defaultRoutes...)
	}
	note := func(fam string, rs []netip.Prefix, err error) {
		var what string
		switch {
		case len(rs) > 0 && exit:
			what = fmt.Sprintf("the subnet routes %v and the exit node offer are", rs)
		case len(rs) > 0:
			what = fmt.Sprintf("the subnet routes %v are", rs)
		case exit:
			what = "the exit node offer is"
		default:
			return
		}
		warnings = append(warnings, oneLine(fmt.Sprintf("%sforwarding failed, so %s withdrawn (neither advertised nor served until lochness up retries; the node stays up): %v", fam, what, err)))
	}
	of := func(v6 bool) []netip.Prefix {
		return slices.DeleteFunc(slices.Clone(routes), func(p netip.Prefix) bool { return netaddr.IsDefaultRoute(p) || p.Addr().Is6() != v6 })
	}
	if w.v4 != nil && w.v4 == w.v6 { // one failure for both (a router that cannot tell the family)
		note("", slices.DeleteFunc(slices.Clone(routes), netaddr.IsDefaultRoute), w.v4)
		return routes, warnings
	}
	if w.v4 != nil {
		note("IPv4 ", of(false), w.v4)
	}
	if w.v6 != nil {
		note("IPv6 ", of(true), w.v6)
	}
	return routes, warnings
}

// exitInUse is the exit node the session uses now: a new choice only once
// a netmap allowed it.
func (s *session) exitInUse() string {
	if s.exitCheck {
		return s.exitStored
	}
	return s.exit
}

// defaultRoutes are 0.0.0.0/0 and ::/0: an exit node's offer, and what a
// node using one routes into the tunnel.
var defaultRoutes = []netip.Prefix{netaddr.DefaultRouteV4, netaddr.DefaultRouteV6}

// desiredFrom sets d from a netmap: the node's own addresses (the
// registered ones if the netmap has none), the overlay prefixes, one
// peer per netmap peer, skipping a peer with the node's own key, with the
// allowed IPs peerAllowedIPs keeps, the enforced packet filter (every
// netmap carries its rules: an empty list denies all inbound), and the
// forwarding for the routes the server serves through this node that it
// still advertises. The listen port is kept.
func desiredFrom(d *Desired, nm *wire.MapResponse, registered []netip.Prefix, self keys.NodePublic, rt routing) {
	d.Addresses, d.OverlayPrefixes, d.Peers = cmpOrSlice(nm.Self.Addresses, registered), nm.OverlayPrefixes, nil
	d.Filter = FilterSpec{Enforce: true, Rules: nm.PacketFilter}
	d.DNS = nm.DNS
	var dns netip.Addr
	if nm.DNS != nil {
		dns = nm.DNS.ServiceAddr
	}
	// The exit node in use: its default routes go into the tunnel
	// (ExtraRoutes) present or not, and only its AllowedIPs hold them, so
	// with it missing (or MagicDNS off) that traffic is dropped.
	d.ExtraRoutes, d.ExitDNS = nil, ExitDNS{}
	var exitKey keys.NodePublic
	if rt.exit != "" {
		d.ExtraRoutes, d.ExitDNS = slices.Clone(defaultRoutes), ExitDNS{Active: true, AllowLAN: rt.allowLAN}
		if e, err := exitPeer(nm, rt.exit, self); err == nil {
			exitKey = e.NodeKey
			if i := slices.IndexFunc(e.Addresses, func(a netip.Prefix) bool { return a.Addr().Is4() }); i >= 0 {
				d.ExitDNS.Via = e.Addresses[i].Addr()
			}
		}
	}
	for _, p := range nm.Peers {
		if p.NodeKey != self {
			allowed := peerAllowedIPs(p, rt, nm.OverlayPrefixes, dns)
			if p.NodeKey == exitKey {
				allowed = append(allowed, defaultRoutes...)
			}
			d.Peers = append(d.Peers, PeerConfig{NodeKey: p.NodeKey, AllowedIPs: allowed,
				Endpoints: p.Endpoints, DiscoKey: p.DiscoKey, HomeDERP: p.HomeDERP})
		}
	}
	d.Forward = Forwarding{}
	for _, r := range nm.Self.PrimaryRoutes {
		// Forward only what this node advertises and the netmap's own
		// overlay and DNS address allow: never the server's word alone
		// (a default route would masquerade everything; an overlay
		// route would forward the tailnet into itself).
		if slices.Contains(rt.advertise, r) && netaddr.ValidateAdvertisedRoute(r, nm.OverlayPrefixes, dns) == nil {
			d.Forward.IPv4 = d.Forward.IPv4 || r.Addr().Is4()
			d.Forward.IPv6 = d.Forward.IPv6 || r.Addr().Is6()
			d.Forward.Routes = append(d.Forward.Routes, r)
		}
	}
	// The exit offer the server serves: everything from the tunnel
	// forwarded and always masqueraded (internet hosts have no route back
	// to the overlay), and the exit node's DNS endpoint.
	exitServed := rt.advertiseExit && netaddr.HasExitOffer(nm.Self.PrimaryRoutes)
	if exitServed {
		d.Forward.IPv4, d.Forward.IPv6 = true, true
		d.Forward.Routes = append(d.Forward.Routes, defaultRoutes...)
		d.ExitDNS.Serve = nm.DNS != nil
	}
	if !d.Forward.IsZero() {
		d.Forward.SNAT, d.Forward.Sources = rt.snat || exitServed, nm.OverlayPrefixes
	}
}

// within is f kept to what rt still asks for: the routes rt advertises,
// with rt's SNAT choice (zero when none is left). A new Up applies it
// before its first netmap, so forwarding the user just dropped (lochness
// up --advertise-routes "") is never set up again in between.
func (f Forwarding) within(rt routing) Forwarding {
	var out Forwarding
	exit := false
	for _, r := range f.Routes {
		if slices.Contains(rt.advertise, r) || rt.advertiseExit && netaddr.IsDefaultRoute(r) {
			out.IPv4 = out.IPv4 || r.Addr().Is4()
			out.IPv6 = out.IPv6 || r.Addr().Is6()
			out.Routes = append(out.Routes, r)
			exit = exit || netaddr.IsDefaultRoute(r)
		}
	}
	if !out.IsZero() {
		out.SNAT, out.Sources = rt.snat || exit, f.Sources
	}
	return out
}

// peerAllowedIPs is what of peer p's allowed IPs the node takes: its own
// addresses always; any other prefix (a subnet route) only with
// rt.accept, and never a default route (an exit node's, plan 3 phase 7),
// one inside a route this node advertises itself (its own LAN), or one
// the netmap's overlay prefixes or DNS address refuse
// (netaddr.ValidateAdvertisedRoute): the node does not take the server's
// word that a prefix is a route.
func peerAllowedIPs(p wire.Node, rt routing, overlay []netip.Prefix, dns netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range p.AllowedIPs {
		switch {
		case slices.Contains(p.Addresses, a):
		case !rt.accept, netaddr.ValidateAdvertisedRoute(a, overlay, dns) != nil,
			slices.ContainsFunc(rt.advertise, func(own netip.Prefix) bool { return own.Bits() <= a.Bits() && own.Contains(a.Addr()) }):
			continue
		}
		out = append(out, a)
	}
	return out
}

func peerStatus(ps []wire.Node) []localapi.PeerStatus {
	out := make([]localapi.PeerStatus, len(ps))
	for i, p := range ps {
		out[i] = localapi.PeerStatus{ID: p.ID, Name: p.Name, NodeKey: p.NodeKey, Addresses: p.Addresses, Endpoints: p.Endpoints, Online: p.Online,
			Routes: p.PrimaryRoutes, SSHHostKeys: p.SSHHostKeys}
	}
	return out
}

// sleep waits d on the Clock; false if ctx ended first.
func (b *Backend) sleep(ctx context.Context, d time.Duration) bool {
	return b.sleepOrWake(ctx, d, nil)
}

// sleepOrWake waits d on the Clock or until wake fires; false if ctx ended first.
func (b *Backend) sleepOrWake(ctx context.Context, d time.Duration, wake <-chan struct{}) bool {
	t := b.d.Clock.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C():
		return true
	case <-wake:
		return true
	case <-ctx.Done():
		return false
	}
}

// jitter adds a random [0, d/4] to d. Without randomness it adds nothing:
// jitter only spreads load.
func (b *Backend) jitter(d time.Duration) time.Duration {
	var buf [8]byte
	if _, err := io.ReadFull(b.d.Random, buf[:]); err != nil {
		b.d.Logf("no jitter: %v", err)
		return d
	}
	return backoff.Jitter(d, binary.BigEndian.Uint64(buf[:]))
}

// SameServer reports whether the canonical URL next names the server
// stored: the same URL, or a move from http to https with the same host
// and the same port, default ports counted (http 80, https 443) (user
// decision 2026-11-22, for plan 3's TLS option; the pin is kept, so a
// different key still fails the handshake and is refused).
func SameServer(stored, next string) bool {
	if stored == next {
		return true
	}
	a, ok1 := strings.CutPrefix(stored, "http://")
	b, ok2 := strings.CutPrefix(next, "https://")
	return ok1 && ok2 && withPort(a, "80") == withPort(b, "443")
}

// withPort adds the default port to a canonical authority (host, host:port,
// [v6] or [v6]:port) that has none.
func withPort(authority, def string) string {
	if strings.LastIndexByte(authority, ':') > strings.LastIndexByte(authority, ']') {
		return authority
	}
	return authority + ":" + def
}

func cmpOrSlice[T any](a, b []T) []T {
	if len(a) > 0 {
		return a
	}
	return b
}
