package nebridge

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/kernel/redact"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr"
	"github.com/ryanthedev/lochness/internal/node/adapters/control"
	"github.com/ryanthedev/lochness/internal/node/adapters/dns"
	"github.com/ryanthedev/lochness/internal/node/adapters/keychainid"
	"github.com/ryanthedev/lochness/internal/node/adapters/nesettings"
	"github.com/ryanthedev/lochness/internal/node/adapters/packetfilter"
	"github.com/ryanthedev/lochness/internal/node/adapters/pathmon"
	"github.com/ryanthedev/lochness/internal/node/adapters/statestore"
	"github.com/ryanthedev/lochness/internal/node/adapters/wgdevice"
	"github.com/ryanthedev/lochness/internal/node/adapters/wgdevice/fdtun"
	"github.com/ryanthedev/lochness/internal/node/core"
	pclock "github.com/ryanthedev/lochness/internal/platform/clock"
)

// Unconfirmed is lc_settings_done's err when Swift's wait for the settings
// ran out but the utun was found (nesettings.ErrUnconfirmed).
const Unconfirmed = "unconfirmed"

// The connection manager's iOS sizes (doc.go): one receive function per
// address family plus DERP's (r = 3) and single-packet batches (b = 1),
// so wireguard-go's permanent buffer holders are F = r*b + max(b, 1) = 4;
// DERP queues of 32 packets with slots of 1536 bytes (an MTU-1280 packet
// plus WireGuard's 32 bytes fits; a slot grows to the largest packet).
const (
	iosBatchSize        = 1
	iosReadersPerFamily = 1
	iosDERPQueueLen     = 32
	iosDERPSlotSize     = 1536

	// Sleep/wake coalescing thresholds: iOS triggers micro-sleeps every 8-10s
	// while locked; skip redundant rebinds below minRebindSleep and coalesce
	// wake telemetry below minTelemetrySleep.
	minRebindSleep    = 15 * time.Second
	minTelemetrySleep = 10 * time.Second
)

// Seams of the node's adapters; tests replace them.
var (
	newControl = func(o control.Options) core.ControlConnector { return control.New(o) }
	openStates = func(dir string) (stateStore, error) { return statestore.Open(dir) }
	newConnmgr = connmgr.New
	newDevice  = wgdevice.New
	// upReturned runs on the start goroutine between Backend.Up's return
	// and up recording its outcome (tests hold that window open).
	upReturned = func() {}
)

// stateStore is the node's state store as a tunnel holds it.
type stateStore interface {
	core.StateStore
	io.Closer
}

// Kinds of StartError.
const (
	StartServerChanged = localapi.ErrorKindServerChanged // another server_url without server_key
	StartNeedsAuthKey  = localapi.ErrorKindNeedsAuthKey  // the server wants a (new) auth key
	StartState         = "state"                         // the state directory or the forget step failed
	StartIdentity      = "identity"                      // the Keychain keys could not be read or made
	StartFailed        = "failed"                        // any other failure that left the node stopped
)

// StartError is a start that ended for good (Status's bridge.start_error).
type StartError struct {
	Kind    string `json:"kind"`
	Message string `json:"message"`
}

// tunnel is one started config: its node and what the bridge records.
type tunnel struct {
	h     int32
	host  Host
	opts  Options
	pool  poolTuning
	logf  lf.Func
	url   string // the config's server URL without user info
	links *pathmon.Monitor

	life          sync.Mutex // serialises start, updatePrefs and stop
	basePrefs     core.Prefs // initial server/TLS prefs without AuthKey or ForceReauth (guarded by life)
	n             atomic.Pointer[node]
	physFootprint atomic.Int64 // latest Swift-reported Mach phys_footprint_bytes
	microWakes    atomic.Int64 // wakes after micro-sleeps (< minTelemetrySleep) coalesced out of telemetry

	mu          sync.Mutex
	upGen       uint64
	startErr    *StartError
	forgetDone  bool
	sleeping    bool
	linkChanges int
	wakes       int
	// The sleep's clock readings (wall from Options.Clock, monoNow), the
	// first Sleep since the last Wake; and the last wake's gap.
	sleptWall time.Time
	sleptMono time.Duration
	wakeGapMS *int64          // wall gap minus monotonic gap of the last sleep; nil before one
	tunDev    tun.Device      // the TUN wgdevice made last; nil before
	attach    func(int) error // tunDev's attach
	fd        int             // the last utun fd from the settings router; -1 none
	attached  bool
	// Device bring-up diagnostics (Status bridge.fd_scan_ok, utun_name,
	// fd_changes, default_interface).
	fdScanOK     *bool  // the last scanned answer had a utun fd; nil before one
	utunName     string // Name() of the utun attached last
	fdChanges    int    // router fds that differed from the one before
	defaultIface string // the last accepted path's interface; "" unsatisfied
	exitErr      string // why the config's exit_node is not used (Up's refusal); "" none; shown as exitView says
	// exitBlocked: exitErr is the fail-closed refusal (no stored exit
	// node to fall back on); it is shown only while the core's Warnings
	// still hold exitNote, the core's exit warning when it was recorded
	// (the refused choice becoming valid mid-session ends it).
	exitBlocked bool
	exitNote    string
	exitStored  string // the exit node stored when the tunnel started (before Up)
	nextReq     int64
	reqs        map[int64]chan applyReply // outstanding apply_settings requests
}

// node is a tunnel's built node core and adapters.
type node struct {
	states          stateStore
	cm              *connmgr.Conn
	paths           *paths
	live            *controlLive
	dev             *wgdevice.Device
	filter          *packetfilter.Filter // around every TUN dev creates
	dns             *dns.Resolver        // MagicDNS, the filter's local service; its OS configuration is router's dns object (osDNS)
	routes          *peerRoutes          // what the data plane routes to a peer; counts the OS packets it drops for no peer
	plane           *tunedPlane          // dev as the Reconciler drives it
	router          *nesettings.Router
	backend         *core.Backend
	telemetry       *telemetryQueue
	telemetryCancel context.CancelFunc
	telemetryDone   chan struct{}
	ctx             context.Context // ends at stop
	cancel          context.CancelFunc
	upCancel        context.CancelFunc // cancels the active launchUp (guarded by tunnel.life)
	upDone          chan struct{}      // closed when the latest launchUp (and all prior) finish (guarded by tunnel.life)
}

func newTunnel(host Host, opts Options, pool poolTuning, h int32, cfg Config) *tunnel {
	t := &tunnel{h: h, host: host, opts: opts, pool: pool, url: redact.URL(cfg.ServerURL), fd: -1, reqs: map[int64]chan applyReply{}}
	t.logf = lf.With(func(format string, args ...any) {
		msg := fmt.Sprintf(format, args...)
		host.Log(LogInfo, msg)
		if opts.Logf != nil {
			opts.Logf("%s", msg)
		}
	}, fmt.Sprintf("nebridge: tunnel %d: ", h))
	t.links = pathmon.New(t.logf)
	return t
}

// start builds the node and runs Backend.Up on a goroutine. A failure is
// recorded as the start error, with everything opened closed again. t.life
// is held.
func (t *tunnel) start(cfg Config) {
	n := &node{}
	if kind, err := t.build(n, cfg); err != nil {
		n.close(t.logf)
		t.fail(kind, err)
		return
	}
	n.ctx, n.cancel = context.WithCancel(context.Background())
	tctx, tcancel := context.WithCancel(context.Background())
	n.telemetryCancel = tcancel
	n.telemetryDone = make(chan struct{})
	t.basePrefs = core.Prefs{ServerURL: cfg.ServerURL, ServerKey: cfg.ServerKey, Hostname: cfg.Hostname,
		TLSCA: cfg.tlsCA(), SystemRoots: cfg.TLSCA == SystemRoots}
	t.n.Store(n)
	n.telemetry.enqueue(wire.TelemetryEvent{Kind: "tunnel_start"})
	go func() {
		defer close(n.telemetryDone)
		t.runTelemetry(tctx, n)
	}()
	prefs := t.basePrefs
	prefs.AuthKey = cfg.AuthKey
	prefs.ForceReauth = cfg.ForceReauth
	prefs.ExitNode = cfg.ExitNode
	prefs.AcceptRoutes = cfg.AcceptRoutes
	t.launchUp(n, prefs, false)
}

// launchUp cancels any prior Backend.Up attempt, resets stale start/exit error
// state, and runs the new Backend.Up strictly after the prior attempt finishes.
// t.life is held.
func (t *tunnel) launchUp(n *node, prefs core.Prefs, refreshStored bool) {
	if n.upCancel != nil {
		n.upCancel()
	}
	prevDone := n.upDone
	upCtx, upCancel := context.WithCancel(n.ctx)
	done := make(chan struct{})
	n.upCancel = upCancel
	n.upDone = done
	t.mu.Lock()
	t.upGen++
	gen := t.upGen
	t.startErr = nil
	t.exitErr = ""
	t.exitBlocked = false
	t.exitNote = ""
	t.mu.Unlock()
	go func() {
		defer close(done)
		defer upCancel()
		if prevDone != nil {
			<-prevDone
		}
		if upCtx.Err() != nil {
			return
		}
		t.up(n, upCtx, gen, prefs, refreshStored)
	}()
}

// updatePrefs validates prefsJSON and schedules a live Backend.Up on the
// running tunnel without tearing it down.
func (t *tunnel) updatePrefs(prefsJSON []byte) error {
	u, err := ParsePrefsUpdate(prefsJSON)
	if err != nil {
		return err
	}
	t.life.Lock()
	defer t.life.Unlock()
	n := t.n.Load()
	if n == nil || n.ctx.Err() != nil {
		return fmt.Errorf("%w: tunnel is not running", ErrState)
	}
	p := t.basePrefs
	p.ExitNode = u.ExitNode
	p.AcceptRoutes = u.AcceptRoutes
	t.logf("update prefs: %s", u)
	t.launchUp(n, p, true)
	return nil
}

// build opens n's adapters in order; on failure it returns the start
// error's kind, leaving n holding what is open.
func (t *tunnel) build(n *node, cfg Config) (string, error) {
	ks, err := keychainid.Open(secrets{t.host})
	if err != nil {
		return StartIdentity, fmt.Errorf("open the Keychain keys: %w", err)
	}
	states, err := openStates(cfg.StateDir)
	if err != nil {
		return StartState, err
	}
	n.states = states
	if cfg.ForgetServer {
		if err := t.forget(n.states); err != nil {
			return StartState, err
		}
	}
	n.cm, err = newConnmgr(connmgr.Options{NodeKey: ks, Disco: ks, BatchSize: iosBatchSize, ReadersPerFamily: iosReadersPerFamily,
		DERPQueueLen: iosDERPQueueLen, DERPSlotSize: iosDERPSlotSize, Logf: t.logf})
	if err != nil {
		return StartFailed, err
	}
	clk := t.clock()
	n.telemetry = newTelemetryQueue(cfg.StateDir, clk, t.logf)
	n.live = &controlLive{onLive: n.telemetry.signalLive}
	n.paths = &paths{Conn: n.cm, links: t.links, live: n.live}
	f := permanentHolders(iosBatchSize, iosReadersPerFamily)
	if err := t.pool.check(f); err != nil {
		return StartFailed, err
	}
	ctrl := newControl(control.Options{Machine: ks.MachinePrivate(), Logf: t.logf})
	n.router = nesettings.New(nesettings.Options{Applier: applier{t}, MTU: cfg.MTU, Clock: clk, OnTUN: t.onTUN, Logf: t.logf,
		StartDNS: t.startDNS(n.states, ctrl, cfg)})
	// The resolver answers through the filter it is the local service of;
	// its OS configuration is the settings JSON's dns object (NEDNSSettings,
	// osDNS), and it has no host resolvers (the system sends it only the
	// tailnet's names, or every name to forward through the exit node).
	n.dns = dns.New(dns.Options{OS: osDNS{n.router}, Inject: func(p []byte) error { return n.filter.Inject(p) }, Logf: t.logf})
	n.filter = packetfilter.New(packetfilter.Options{MaxFlows: iosMaxFlows, LocalService: n.dns})
	n.routes = &peerRoutes{}
	n.dev, err = newDevice(wgdevice.Options{TUN: "utun", NewTUN: t.newTUN, MTU: cfg.MTU, Bind: n.cm, Keys: ks, EndpointByKey: true,
		StagedBudget: t.pool.StagedBudget, WrapTUN: func(d tun.Device) tun.Device { return n.routes.wrap(n.filter.Wrap(d)) }, Logf: t.logf})
	if err != nil {
		return StartFailed, err
	}
	n.plane = &tunedPlane{DataPlane: n.dev, pool: t.pool, f: f, clk: clk, logf: t.logf, routes: n.routes}
	n.backend = core.NewBackend(core.BackendDeps{
		Identity:  ks,
		Rotator:   ks, // the same Store connmgr and wgdevice read the node key from
		Control:   liveConnector{ctrl, n.live},
		State:     n.states,
		Endpoints: n.cm,
		Reconciler: core.NewReconciler(core.ReconcilerDeps{DataPlane: n.plane, Router: n.router, Paths: n.paths, Filter: n.filter, DNS: n.dns,
			Logf: lf.With(t.logf, "reconciler: ")}),
		Paths:  n.paths,
		Links:  t.links,
		Clock:  clk,
		Random: rand.Reader,
		Logf:   lf.With(t.logf, "backend: "),
		// The app saved the exit node chosen: refused with none stored, it
		// blocks internet traffic as a lost one does (plan 4 row 89).
		RefusedExitFailsClosed: true,
		// Bring up stored addresses before control is reached so Connect on
		// Demand does not loop on a 30 s timeout while offline.
		BringUpStoredAtStart: true,
	})
	return "", nil
}

// startDNS is the all-names DNS a restart with an exit node in use
// applies with its default routes (nesettings.Options.StartDNS), from the
// MagicDNS address stored with the exit node (core.State.ExitDNSAddr, as
// the core's fail-closed start points the resolver at it). It also notes
// the exit node stored (exitStored). nil when no exit node is stored, the
// config deselects it, the config names another server (a move: the
// stored address is the old server's, and the core does not fail closed
// across it), or the state or the config's URL does not load (Up then
// fails on it the same way).
func (t *tunnel) startDNS(s core.StateStore, ctrl core.ControlConnector, cfg Config) *nesettings.DNS {
	st, err := s.Load(context.Background())
	if err != nil {
		t.logf("reading the stored exit node: %v", err)
		return nil
	}
	url, err := ctrl.CanonicalURL(cmp.Or(cfg.ServerURL, st.ServerURL))
	if err != nil || !core.SameServer(st.ServerURL, url) {
		return nil // a move drops the stored exit node too
	}
	t.mu.Lock()
	t.exitStored = st.ExitNode
	t.mu.Unlock()
	if st.ExitNode == "" || !st.ExitDNSAddr.IsValid() || cfg.ExitNode != nil && strings.TrimSpace(*cfg.ExitNode) == "" {
		return nil
	}
	return &nesettings.DNS{Servers: []netip.Addr{st.ExitDNSAddr}, MatchDomains: []string{st.ExitDNSSuffix}, Global: true}
}

// forget drops the stored server, pin, node ID and addresses (the
// Keychain keys stay), keeping only the hostname, so the next Up trusts
// the server's key on first use and registers again.
func (t *tunnel) forget(s core.StateStore) error {
	ctx := context.Background()
	st, err := s.Load(ctx)
	if err != nil {
		return fmt.Errorf("forget the server: %w", err)
	}
	if err := s.Save(ctx, core.State{Hostname: st.Hostname}); err != nil {
		return fmt.Errorf("forget the server: %w", err)
	}
	t.logf("forgot the server %s (node ID %d, addresses %v, pinned key %v)", st.ServerURL, st.NodeID, st.Addresses, st.ServerKey)
	t.mu.Lock()
	t.forgetDone = true
	t.mu.Unlock()
	return nil
}

// up runs Backend.Up and records its outcome when it is terminal. A key
// change or a transient failure is not: the control loop keeps retrying
// and Status shows it (warning, offered_server_key, last_error).
func (t *tunnel) up(n *node, ctx context.Context, gen uint64, p core.Prefs, refreshStored bool) {
	if refreshStored {
		if st, err := n.states.Load(ctx); err == nil {
			t.mu.Lock()
			if t.upGen == gen {
				t.exitStored = st.ExitNode
			}
			t.mu.Unlock()
		}
	}
	err := n.backend.Up(ctx, p)
	upReturned()
	switch {
	case err == nil || ctx.Err() != nil || errors.Is(err, core.ErrServerKeyChanged):
		return
	case errors.Is(err, core.ErrServerChanged):
		t.failGen(gen, StartServerChanged, err)
	case errors.Is(err, core.ErrNeedAuthKey):
		t.failGen(gen, StartNeedsAuthKey, err)
	case errors.Is(err, core.ErrExitNodeNoMagicDNS) || errors.Is(err, core.ErrExitNodeUnknown):
		// The first netmap refused the new exit node: the node runs on,
		// with the stored choice, or with none stored on the refused one,
		// failing closed (RefusedExitFailsClosed, plan 4 row 89); Status
		// says which.
		t.logf("exit node not used: %v", err)
		blocked := errors.As(err, new(core.ExitBlockedError))
		note := ""
		if blocked {
			note = n.backend.ExitNote() // before t.mu, as status reads the core; "" when it already recovered: then never shown
		}
		t.mu.Lock()
		if t.upGen == gen {
			stored := ""
			t.exitBlocked, t.exitNote = blocked, note
			if !blocked {
				stored = t.exitStored // the core fell back on it: the netmap allows it
			}
			t.exitErr = exitRefusal(derefOr(p.ExitNode), stored, blocked, err)
		}
		t.mu.Unlock()
	default:
		if s := n.backend.Status().BackendState; s == localapi.StateStarting || s == localapi.StateRunning {
			return
		}
		t.failGen(gen, StartFailed, err)
	}
}

// exitRefusal is bridge.exit_node_error for the new exit node name refused
// with err: blocked when it fails closed (core.ExitBlockedError), stored
// when the previous exit node stays in use, or neither when a live update
// rolled back against the current netmap with no exit node in use.
func exitRefusal(name, stored string, blocked bool, err error) string {
	reason := err.Error()
	if i := strings.LastIndex(reason, "--exit-node "+name+": "); i >= 0 {
		reason = reason[i+len("--exit-node "+name+": "):]
	}
	switch {
	case blocked:
		return fmt.Sprintf("Exit node %s refused: %s. Internet is blocked until you pick another exit node or turn it off.", name, reason)
	case stored != "":
		return fmt.Sprintf("Exit node %s refused: %s. Exit node %s stays in use.", name, reason, stored)
	default:
		return fmt.Sprintf("Exit node %s refused: %s.", name, reason)
	}
}

func derefOr(p *string) string {
	if p == nil {
		return ""
	}
	return strings.TrimSpace(*p)
}

// fail records a terminal start error and logs it.
func (t *tunnel) fail(kind string, err error) {
	t.logf("start: %s: %v", kind, err)
	t.mu.Lock()
	t.startErr = &StartError{Kind: kind, Message: err.Error()}
	t.mu.Unlock()
}

// failGen records a terminal error for up generation gen, ignoring stale
// completions superseded by a newer UpdatePrefs.
func (t *tunnel) failGen(gen uint64, kind string, err error) {
	t.mu.Lock()
	stale := t.upGen != gen
	if !stale {
		t.startErr = &StartError{Kind: kind, Message: err.Error()}
	}
	t.mu.Unlock()
	if !stale {
		t.logf("start: %s: %v", kind, err)
	}
}

// stop tears the node down and waits for it. Bridge.Stop calls it once
// per tunnel (it takes the tunnel out of the table first); it waits for a
// start still building.
func (t *tunnel) stop() {
	t.life.Lock()
	defer t.life.Unlock()
	if n := t.n.Load(); n != nil {
		t.mu.Lock()
		iface := t.defaultIface
		t.mu.Unlock()
		var stopMetrics map[string]int64
		if fp := t.physFootprint.Load(); fp > 0 {
			stopMetrics = map[string]int64{"phys_footprint_bytes": fp}
		}
		n.telemetry.enqueue(wire.TelemetryEvent{Kind: "tunnel_stop", Interface: iface, Metrics: stopMetrics})
		n.telemetryCancel()
		<-n.telemetryDone
		_ = t.flushTelemetry(context.Background(), n, stopFlushTimeout) // drop: best-effort flush on stop; errors already logged
		n.cancel()
		<-n.upDone        // Up has returned, so its loop, if any, is started
		n.backend.Close() // stops that loop; its Set, applying or waiting behind a settings retry, ends with its ctx (row 34)
		n.close(t.logf)
	}
	t.logf("stopped")
}

// close closes what n holds, in reverse order of build; a failure is
// logged with what was closed.
func (n *node) close(logf lf.Func) {
	if n.router != nil {
		n.router.Close()
	}
	if n.dns != nil {
		closeLogged(logf, "MagicDNS resolver", n.dns) // ends its upstream forwards
	}
	if n.dev != nil {
		closeLogged(logf, "WireGuard device", n.dev) // its TUN and its bind (the connection manager) with it
	}
	if n.cm != nil {
		closeLogged(logf, "connection manager", n.cm)
	}
	if n.states != nil {
		closeLogged(logf, "state store", n.states)
	}
}

// closeLogged closes c and logs a failure, naming what was closed.
func closeLogged(logf lf.Func, what string, c io.Closer) {
	if err := c.Close(); err != nil {
		logf("closing the %s: %v", what, err)
	}
}

// newTUN is wgdevice's NewTUN: it makes the tunnel's TUN device and, when
// the settings router already reported a utun fd, attaches it.
func (t *tunnel) newTUN(_ string, mtu int) (tun.Device, error) {
	var (
		dev    tun.Device
		attach func(int) error
		err    error
	)
	if t.opts.NewTUN != nil {
		dev, attach, err = t.opts.NewTUN(mtu)
	} else {
		d := fdtun.New(mtu)
		dev, attach = d, d.Attach
	}
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	t.tunDev, t.attach, t.attached = dev, attach, false
	fd := t.fd
	t.mu.Unlock()
	if fd >= 0 {
		t.attachFD(dev, attach, fd)
	}
	return dev, nil
}

// onTUN is the settings router's OnTUN (the first fd, then every
// different one): it attaches fd to the TUN device, or keeps it for the
// device newTUN makes next. An fd other than the last one is counted and
// logged as a change.
func (t *tunnel) onTUN(fd int) {
	t.mu.Lock()
	old := t.fd
	if old >= 0 && old != fd {
		t.fdChanges++
	}
	t.fd = fd
	dev, attach := t.tunDev, t.attach
	t.mu.Unlock()
	if old >= 0 && old != fd {
		t.logf("the utun fd changed across settings applies: %d -> %d", old, fd)
	}
	if attach != nil {
		t.attachFD(dev, attach, fd)
	}
}

// attachFD attaches fd and records whether a utun is attached; a failure
// is logged (the settings router does not offer the fd again). A failed
// Attach leaves the flag as it was: fdtun keeps the old utun when the new
// fd does not open, and keeps the new one when closing the old one fails
// (so there was one). The one failure that leaves none, Attach after the
// device's Close, cannot happen: the router is closed first, and a new
// TUN (newTUN) starts unattached.
//
// After a successful attach it records dev's name (utun_name), read here
// and not in status: Name takes fdtun's lock, which Attach holds while it
// waits for the replaced device's forwarder.
func (t *tunnel) attachFD(dev tun.Device, attach func(int) error, fd int) {
	if err := attach(fd); err != nil {
		t.logf("attach the utun fd %d: %v", fd, err)
		return
	}
	name, err := dev.Name()
	if err != nil {
		t.logf("attached the utun fd %d; its name: %v", fd, err)
	} else {
		t.logf("attached the utun fd %d (%s)", fd, name)
	}
	t.mu.Lock()
	t.attached, t.utunName = true, name
	t.mu.Unlock()
}

// applyReply is Swift's answer to one apply_settings request.
type applyReply struct {
	fd  int
	err error
}

// applier is the settings router's Applier over Host.ApplySettings and
// Bridge.SettingsDone.
type applier struct{ t *tunnel }

// Apply asks Swift to apply js and waits for its answer or for ctx's end.
func (a applier) Apply(ctx context.Context, js []byte) (int, error) {
	t := a.t
	ch := make(chan applyReply, 1)
	t.mu.Lock()
	t.nextReq++
	id := t.nextReq
	t.reqs[id] = ch
	t.mu.Unlock()
	t.host.ApplySettings(t.h, id, js) // registered first: Swift may answer before this returns
	select {
	case r := <-ch:
		return r.fd, r.err
	case <-ctx.Done():
		t.mu.Lock()
		delete(t.reqs, id)
		t.mu.Unlock()
		return -1, fmt.Errorf("apply_settings request %d: %w", id, context.Cause(ctx))
	}
}

// settingsDone answers request reqID.
func (t *tunnel) settingsDone(reqID int64, fd int, errText string) error {
	t.mu.Lock()
	ch, ok := t.reqs[reqID]
	delete(t.reqs, reqID)
	t.mu.Unlock()
	if !ok {
		return fmt.Errorf("%w: no apply_settings request %d outstanding", ErrInvalid, reqID)
	}
	r := applyReply{fd: max(fd, -1)}
	switch errText {
	case "":
	case Unconfirmed:
		r.err = fmt.Errorf("%w: Swift's wait for the settings ran out", nesettings.ErrUnconfirmed)
	default:
		r.err = fmt.Errorf("Swift: %q", errText)
	}
	if errText == "" || errText == Unconfirmed { // Swift scanned for the utun fd (it does not after a failed apply)
		t.fdScanned(reqID, r.fd)
	}
	ch <- r
	return nil
}

// fdScanned records the fd scan result of an answer (fd_scan_ok) and logs
// it.
func (t *tunnel) fdScanned(reqID int64, fd int) {
	ok := fd >= 0
	t.mu.Lock()
	t.fdScanOK = &ok
	t.mu.Unlock()
	if ok {
		t.logf("apply_settings %d: fd scan found utun fd %d", reqID, fd)
	} else {
		t.logf("apply_settings %d: fd scan found no utun fd (docs/ios.md: fd scan)", reqID)
	}
}

// linkChanged hands an NWPathMonitor update to the link monitor.
func (t *tunnel) linkChanged(pathJSON []byte) error {
	if len(pathJSON) > MaxConfigBytes {
		return fmt.Errorf("%w: path update is %d bytes, over the %d-byte limit", ErrInvalid, len(pathJSON), MaxConfigBytes)
	}
	prevSeq := t.links.Seq()
	if err := t.links.Update(pathJSON); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	var p struct{ Status, Interface string }
	_ = json.Unmarshal(pathJSON, &p) // drop: pathmon just accepted it as strict JSON of this shape
	if p.Status == pathmon.StatusUnsatisfied {
		p.Interface = "" // as pathmon reports it
	}
	t.mu.Lock()
	t.linkChanges++
	first := t.linkChanges == 1
	t.defaultIface = p.Interface // the core logs a change (backend: "link change: default interface ...")
	t.mu.Unlock()
	seq := t.links.Seq()
	if n := t.n.Load(); n != nil && (first || seq > prevSeq) {
		n.telemetry.enqueue(wire.TelemetryEvent{
			Kind:      "link_change",
			Interface: p.Interface,
			Detail:    p.Status,
			Metrics: map[string]int64{
				"link_seq": int64(seq),
				"rebinds":  int64(n.paths.rebinds.Load()),
			},
		})
	}
	return nil
}

// monoNow reads the monotonic clock (a test seam). On Darwin it stops
// while the device sleeps (R§2), the wall clock does not; their gaps
// across a sleep differ by how long Go's timers were held back.
var monoNow = func() time.Duration { return time.Since(monoBase) }

var monoBase = time.Now()

// clock is Options.Clock, or the real clock.
func (t *tunnel) clock() clock.Clock {
	if t.opts.Clock != nil {
		return t.opts.Clock
	}
	return pclock.Real{}
}

// sleep records the provider's sleep and, for the first Sleep since the
// last Wake, both clocks (a second Sleep keeps the first readings), quiets
// connmgr probing, and releases unused Go heap spans back to the OS.
func (t *tunnel) sleep() {
	wall, mono := t.clock().Now().Round(0), monoNow() // Round(0): the wall reading only
	t.mu.Lock()
	if !t.sleeping {
		t.sleptWall, t.sleptMono = wall, mono
	}
	t.sleeping = true
	t.mu.Unlock()
	if n := t.n.Load(); n != nil {
		n.cm.SetSleeping(true)
	}
	freeOSMemory()
}

// wake re-sends the current link state (pathmon.Poke). A changed state
// reaches Paths.Rebind through the node core; an unchanged one the core
// ignores, so wake calls Rebind itself when not preceded by a short
// micro-sleep (!hadSleep || wallGap >= minRebindSleep). Before the first
// link update there is nothing to do. After a Sleep it records the wake
// gap (bridge.last_wake_gap_ms); a Wake without one leaves it.
func (t *tunnel) wake() {
	wall, mono := t.clock().Now().Round(0), monoNow()
	msg := "wake (no sleep before it)"
	t.mu.Lock()
	hadSleep := t.sleeping
	var wallGap time.Duration
	var gap int64
	if hadSleep {
		wallGap = wall.Sub(t.sleptWall)
		monoGap := mono - t.sleptMono
		gap = (wallGap - monoGap).Milliseconds()
		t.wakeGapMS = &gap
		msg = fmt.Sprintf("wake: slept %d ms by the wall clock, %d ms by the monotonic clock: last_wake_gap_ms %d",
			wallGap.Milliseconds(), monoGap.Milliseconds(), gap)
	}
	t.sleeping = false
	t.wakes++
	iface := t.defaultIface
	t.mu.Unlock()
	if !hadSleep || wallGap >= minTelemetrySleep {
		t.logf("%s", msg)
	}
	n := t.n.Load()
	if n != nil {
		n.cm.SetSleeping(false)
	}
	lc, changed, ok := t.links.Poke()
	if n != nil {
		if ok && !changed && (!hadSleep || wallGap >= minRebindSleep) {
			if err := n.paths.Rebind(n.ctx, lc.Addrs); err != nil {
				t.logf("wake: rebind: %v", err) // connmgr keeps retrying the bind itself
			}
		}
		if hadSleep && wallGap < minTelemetrySleep {
			t.microWakes.Add(1)
		} else {
			m := map[string]int64{
				"rebinds":     int64(n.paths.rebinds.Load()),
				"micro_wakes": t.microWakes.Load(),
			}
			if hadSleep {
				m["wall_sleep_ms"] = wallGap.Milliseconds()
				m["wake_gap_ms"] = gap
			}
			n.telemetry.enqueue(wire.TelemetryEvent{Kind: "wake", Interface: iface, Metrics: m})
			n.telemetry.signalLive()
		}
	}
}

// paths is the connection manager as the node core sees it: SetOverlay
// keeps the link monitor's overlay filter in step (pathmon leaves overlay
// addresses out of LinkChange.Addrs, as the core's hostAddrs does), and
// Rebind is counted for Status.
type paths struct {
	*connmgr.Conn
	links   *pathmon.Monitor
	live    *controlLive
	rebinds atomic.Uint64
}

func (p *paths) SetOverlay(prefixes []netip.Prefix) {
	p.links.SetOverlay(prefixes)
	p.Conn.SetOverlay(prefixes)
}

// setDERPRoots is connmgr's SetTLSRoots; a test records it.
var setDERPRoots = (*connmgr.Conn).SetTLSRoots

func (p *paths) SetTLSRoots(pem []byte) error { return setDERPRoots(p.Conn, pem) }

func (p *paths) Rebind(ctx context.Context, addrs []netip.Prefix) error {
	p.rebinds.Add(1)
	p.live.rebound(addrs)
	return p.Conn.Rebind(ctx, addrs)
}

// secrets is keychainid's SecretStore over the Host's Keychain callbacks.
type secrets struct{ h Host }

func (s secrets) Get(name string) ([]byte, bool, error) { return s.h.SecretGet(name) }

func (s secrets) Put(name string, value []byte) (bool, error) { return s.h.SecretPut(name, value) }

func (s secrets) Replace(name string, value []byte) error { return s.h.SecretReplace(name, value) }

func (s secrets) Delete(name string) error { return s.h.SecretDelete(name) }

// osDNS is the resolver's OSConfigurator on iOS: its settings become the
// settings JSON's dns object (nesettings.Router.SetDNS), applied by Swift
// as NEDNSSettings. Restore after the router is closed (a tunnel stop
// closes the router first) is nothing to undo: the system drops the
// tunnel's settings with the tunnel.
type osDNS struct{ r *nesettings.Router }

func (o osDNS) Set(ctx context.Context, c dns.OSConfig) error {
	return o.r.SetDNS(ctx, &nesettings.DNS{Servers: c.Nameservers, MatchDomains: c.MatchDomains, SearchDomains: c.SearchDomains, Global: c.Global})
}

func (o osDNS) Restore(ctx context.Context) error {
	if err := o.r.SetDNS(ctx, nil); err != nil && !errors.Is(err, nesettings.ErrClosed) {
		return err
	}
	return nil
}

// resolve answers name from the MagicDNS resolver's records (lc_resolve):
// {"v":1,"name":<fqdn>,"addrs":[...]}, or {"v":1,"error":<why>} (with
// "name" when the name is the tailnet's but unknown).
func (t *tunnel) resolve(name string) []byte {
	var a any
	if n := t.n.Load(); n == nil {
		a = resolveError{V: 1, Error: "the tunnel did not start (see its status)"}
	} else if fqdn, addrs, err := n.dns.Lookup(name); err != nil {
		a = resolveError{V: 1, Name: fqdn, Error: err.Error()}
	} else {
		a = resolveAnswer{V: 1, Name: fqdn, Addrs: append([]netip.Addr{}, addrs...)}
	}
	out, _ := json.Marshal(a) // drop: strings and addresses always marshal
	return out
}

// pingTimeout is Ping's wait for the pong: ms milliseconds (0:
// localapi.DefaultPingTimeout), at most localapi.MaxPingTimeout; ms is
// not negative (Ping refuses that).
func pingTimeout(ms int64) time.Duration {
	if ms == 0 {
		return localapi.DefaultPingTimeout
	}
	return time.Duration(min(ms, localapi.MaxPingTimeout.Milliseconds())) * time.Millisecond
}

// pingAnswer is lc_ping's JSON: localapi.PingResult with "v".
type pingAnswer struct {
	V int `json:"v"`
	localapi.PingResult
}

// The connection manager is the core's Pinger: Backend.Ping reaches it
// through paths.
var _ core.Pinger = (*paths)(nil)

// ping pings target through the node core (lc_ping) within timeout, or
// until the tunnel stops; a failure is the answer's error.
func (t *tunnel) ping(target string, timeout time.Duration) []byte {
	a := pingAnswer{V: 1}
	if n := t.n.Load(); n == nil {
		a.Error = "the tunnel did not start (see its status)"
	} else {
		ctx, cancel := context.WithTimeout(n.ctx, timeout)
		res, err := n.backend.Ping(ctx, target)
		cancel()
		a.PingResult = res
		if err != nil {
			a.Error = err.Error()
		}
	}
	out, _ := json.Marshal(a) // drop: strings, numbers and addresses always marshal
	return out
}

// resolveAnswer and resolveError are lc_resolve's JSON.
type resolveAnswer struct {
	V     int          `json:"v"`
	Name  string       `json:"name"`
	Addrs []netip.Addr `json:"addrs"`
}

type resolveError struct {
	V     int    `json:"v"`
	Name  string `json:"name,omitempty"`
	Error string `json:"error"`
}
