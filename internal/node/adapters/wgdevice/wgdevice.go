package wgdevice

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/backoff"
	"github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/node/adapters/wgdevice/stagebudget"
	"github.com/ryanthedev/lochness/internal/node/core"
	pclock "github.com/ryanthedev/lochness/internal/platform/clock"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
)

// Userspace as Options.TUN selects the userspace netstack
// (Options.NewStackTUN, from netstackdev) instead of an OS TUN device
// (rootless; tests and the e2e harness).
const Userspace = "userspace"

// DefaultMTU is the tunnel MTU when Options.MTU is 0: the IPv6 minimum, so
// the overlay works over any path that carries IPv6.
const DefaultMTU = 1280

// While the device is bound to a UDP port other than the configured
// explicit one (a failed port change fell back), the configured port is
// retried after portRetryBase, then twice as long each time, at most
// every portRetryMax (see syncRetry).
const (
	portRetryBase = time.Second
	portRetryMax  = time.Minute
)

// PortProber is a Bind that can tell whether a UDP port can be bound now
// without touching its open sockets (connmgr.Conn). The listen-port retry
// asks it first: a rebind that fails closes the sockets and opens them
// again on the old port, which costs the Bind its state, for nothing.
type PortProber interface {
	CanListen(port uint16) error
}

var (
	// ErrNeedPrivilege is returned (wrapped) when the OS refuses to create
	// the TUN device for lack of privilege.
	ErrNeedPrivilege = errors.New("creating a TUN device needs root: run lochnessd with sudo (on Linux, CAP_NET_ADMIN is enough)")
	// ErrTUNBusy is returned (wrapped) when the TUN name is already in use.
	ErrTUNBusy = errors.New("TUN device name is already in use: the TUN belongs to another process (another lochnessd or a VPN)")
	// ErrClosed is returned by Apply after Close.
	ErrClosed = errors.New("wgdevice: device closed")
)

// Options configure New.
type Options struct {
	TUN string // OS TUN name ("utun", "utun7", "lochness0") or Userspace
	// NewTUN creates the TUN device named TUN on the first Apply with
	// addresses; nil = tun.CreateTUN. It is refused with TUN Userspace. The
	// iOS bridge passes its fd-backed TUN here.
	NewTUN func(name string, mtu int) (tun.Device, error)
	// NewStackTUN creates the userspace netstack with the device's
	// addresses; it is required with TUN Userspace and refused otherwise
	// (netstackdev.Stack.NewTUN). Netstack fixes its addresses at creation,
	// so an address change re-creates the TUN and the device.
	NewStackTUN func(addrs []netip.Addr, mtu int) (tun.Device, error)
	MTU         int       // 0 = DefaultMTU; otherwise 1280..65535
	Bind        conn.Bind // nil = conn.NewDefaultBind(), a new one per device
	Keys        interface{ NodePrivate() key.NodePrivate }
	Logf        func(format string, args ...any) // wireguard-go errors, throttled per peer; nil = discard
	// EndpointByKey names every peer's endpoint by its node key
	// (endpoint=lk:<key hex>, written when the peer is created) instead of
	// its first candidate, and turns wireguard-go's roaming off, so the
	// Bind (connmgr) alone decides where a peer's packets go.
	EndpointByKey bool
	// StagedBudget > 0 bounds the packets staged device-wide for peers
	// without a session (stagebudget): the TUN handed to wireguard-go is
	// wrapped so every Read counts its packets per peer, and at the budget
	// the peers counted earliest are flushed. 0 = off (the desktop).
	StagedBudget int
	// WrapTUN, when set, wraps every TUN the device creates (OS TUN,
	// NewTUN or the re-created netstack TUN) innermost, before the staged
	// budget's counting wrapper: OS TUN -> WrapTUN -> counting ->
	// wireguard-go, so a packet the wrapper consumes is never counted as
	// staged. The packet filter's (*packetfilter.Filter).Wrap.
	WrapTUN func(tun.Device) tun.Device
	// Clock owns the listen-port retry's timer; nil = real time.
	Clock clock.Clock
}

// wgDevice is the part of *device.Device this adapter uses; tests fake it.
type wgDevice interface {
	IpcSet(uapiConf string) error
	IpcGet() (string, error)
	Up() error
	Close()
	// DisableSomeRoamingForBrokenMobileSemantics stops wireguard-go from
	// moving a peer to the address a packet came from; it applies to the
	// peers created with an endpoint after the call.
	DisableSomeRoamingForBrokenMobileSemantics()
	// LookupPeer is the peer with public key pk, or nil.
	LookupPeer(pk device.NoisePublicKey) *device.Peer
}

// hooks are the device's links to wireguard-go; tests replace them.
type hooks struct {
	newDevice func(t tun.Device, b conn.Bind, l *device.Logger) wgDevice
	newBind   func() conn.Bind
}

var defaultHooks = hooks{
	newDevice: func(t tun.Device, b conn.Bind, l *device.Logger) wgDevice { return device.NewDevice(t, b, l) },
	newBind:   conn.NewDefaultBind,
}

// Device implements core.DataPlane on a wireguard-go device. The TUN and
// the device are created by the first Apply that has addresses. Safe for
// concurrent use.
type Device struct {
	opts  Options
	hooks hooks
	log   *limiter // wireguard-go's log, kept across netstack re-creation

	mu      sync.Mutex
	dev     wgDevice // nil until created, and after Close
	tunDev  tun.Device
	cur     core.DataPlaneConfig // what dev holds, unless dirty
	keyPub  key.NodePublic       // the public half of the private key last written to dev
	dirty   bool                 // a failed IpcSet left dev in an unknown state
	port    uint16               // bound UDP port (0 while unbound); kept across netstack re-creation
	unbound bool                 // a failed port change left dev with no socket: the next Apply binds one
	closed  bool
	bind    conn.Bind // dev's

	// The listen-port retry (syncRetry): the pending timer (nil = none),
	// the arming it belongs to (a callback of an older one does nothing),
	// its backoff, and whether an episode is under way and has logged a
	// failed try.
	retry        clock.Timer
	retryGen     uint64
	retryWait    backoff.Backoff
	retrying     bool
	retryFailLog bool

	budget  *stagebudget.Budget // nil when Options.StagedBudget is 0; set by New
	counted []core.PeerConfig   // the peers budget counts against (setPeers)
	// flushDev is the device the budget flushes peers of. It is read on
	// wireguard-go's TUN reader goroutine, which never takes mu: Close and
	// re-creation wait for that reader with mu held.
	flushDev atomic.Pointer[wgDevice] // nil whenever dev is
}

var _ core.DataPlane = (*Device)(nil)

// New checks opts and returns a Device that opens nothing yet.
func New(opts Options) (*Device, error) { return newDevice(opts, defaultHooks) }

func newDevice(opts Options, h hooks) (*Device, error) {
	switch {
	case opts.TUN == "":
		return nil, errors.New("wgdevice: no TUN name")
	case opts.Keys == nil || opts.Keys.NodePrivate().IsZero():
		return nil, errors.New("wgdevice: no node private key")
	case opts.TUN == Userspace && opts.NewStackTUN == nil:
		return nil, errors.New("wgdevice: TUN " + Userspace + " needs Options.NewStackTUN (netstackdev.Stack.NewTUN)")
	case opts.TUN != Userspace && opts.NewStackTUN != nil:
		return nil, fmt.Errorf("wgdevice: Options.NewStackTUN is only for TUN %q, not %q", Userspace, opts.TUN)
	case opts.TUN == Userspace && opts.NewTUN != nil:
		return nil, errors.New("wgdevice: Options.NewTUN is not for TUN " + Userspace + " (it takes NewStackTUN)")
	case opts.MTU == 0:
		opts.MTU = DefaultMTU
	case opts.MTU < DefaultMTU || opts.MTU > 65535:
		return nil, fmt.Errorf("wgdevice: MTU %d outside %d..65535", opts.MTU, DefaultMTU)
	}
	if opts.StagedBudget < 0 {
		return nil, fmt.Errorf("wgdevice: staged budget %d below 0", opts.StagedBudget)
	}
	if opts.NewTUN == nil {
		opts.NewTUN = tun.CreateTUN
	}
	if opts.Clock == nil {
		opts.Clock = pclock.Real{}
	}
	opts.Logf = lf.Or(opts.Logf)
	d := &Device{opts: opts, hooks: h, log: newLimiter(opts.Logf)}
	if opts.StagedBudget > 0 {
		d.budget = stagebudget.New(opts.StagedBudget, d)
	}
	return d, nil
}

// FlushStaged drops the packets wireguard-go holds staged for peer (the
// budget's Flusher). A peer the device does not have, or no device, is
// skipped.
func (d *Device) FlushStaged(peer keys.NodePublic) {
	dev := d.flushDev.Load()
	if dev == nil {
		return
	}
	if p := (*dev).LookupPeer(device.NoisePublicKey(peer.Raw32())); p != nil {
		p.FlushStagedPackets()
	}
}

// StagedFlushes is the number of peers the staged budget has flushed (0
// with no budget).
func (d *Device) StagedFlushes() uint64 {
	if d.budget == nil {
		return 0
	}
	return d.budget.Flushes()
}

// countingTUN is the TUN wireguard-go reads with a staged budget: every
// Read's packets are counted (and peers flushed) before Read returns, on
// wireguard-go's TUN reader goroutine, so a flush never races that
// reader's own stage-then-send of the batch.
type countingTUN struct {
	tun.Device
	b *stagebudget.Budget
}

func (c countingTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := c.Device.Read(bufs, sizes, offset)
	if n > 0 {
		c.b.Count(bufs[:n], sizes[:n], offset)
	}
	return n, err
}

// setPeers hands the budget peers to count against.
func (d *Device) setPeers(peers []core.PeerConfig) {
	if d.budget == nil {
		return
	}
	d.counted = peers
	ps := make([]stagebudget.Peer, len(peers))
	for i, p := range peers {
		ps[i] = stagebudget.Peer{Key: p.NodeKey, AllowedIPs: p.AllowedIPs}
	}
	d.budget.SetPeers(ps)
}

// unionPeers is a's and b's peers, one entry per key with the union of
// its allowed IPs, keys in order of first appearance. Merging keeps the
// budget's set bounded across repeated failed writes.
func unionPeers(a, b []core.PeerConfig) []core.PeerConfig {
	var out []core.PeerConfig
	idx := map[keys.NodePublic]int{}
	for _, p := range slices.Concat(a, b) {
		i, ok := idx[p.NodeKey]
		if !ok {
			i = len(out)
			idx[p.NodeKey] = i
			out = append(out, core.PeerConfig{NodeKey: p.NodeKey})
		}
		for _, ip := range p.AllowedIPs {
			if !slices.Contains(out[i].AllowedIPs, ip) {
				out[i].AllowedIPs = append(out[i].AllowedIPs, ip)
			}
		}
	}
	return out
}

// closeDev closes dev, which d no longer flushes peers of.
func (d *Device) closeDev(dev wgDevice) {
	d.flushDev.Store(nil)
	dev.Close()
}

// Apply makes the device match cfg. With no device and no addresses it
// does nothing. The first config with addresses creates the TUN and the
// device; on netstack an address change re-creates both (netstack fixes
// its addresses at creation), keeping the UDP port when cfg.ListenPort is
// 0. Otherwise a port change is made first, on its own (setPort), and
// then only the difference is written, so unchanged peers keep their
// sessions, and an identical cfg writes nothing; after a failed write the
// whole config but the port is written. Afterwards the listen-port retry
// follows the bound and the configured port (syncRetry).
func (d *Device) Apply(ctx context.Context, cfg core.DataPlaneConfig) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	defer d.syncRetry()
	if d.closed {
		return ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	priv := d.opts.Keys.NodePrivate() // read once: a rotation may swap it meanwhile
	if pub := tskey.FromNode(priv.Public()); !cfg.NodeKey.IsZero() && cfg.NodeKey != pub {
		return fmt.Errorf("wgdevice: the config wants node key %s, but the identity holds %s", cfg.NodeKey, pub)
	}
	cfg = cloneConfig(cfg) // d.cur must not change under the caller's edits
	switch {
	case d.dev == nil && len(cfg.Addresses) == 0:
		return nil
	case d.dev == nil:
		return d.create(cfg, priv)
	case d.opts.TUN == Userspace && !slices.Equal(cfg.Addresses, d.cur.Addresses):
		d.closeDev(d.dev)
		d.dev, d.tunDev = nil, nil
		return d.create(cfg, priv)
	}
	if d.unbound || cfg.ListenPort != d.cur.ListenPort {
		if err := d.setPort(cfg.ListenPort); err != nil {
			return err
		}
	}
	var conf string
	if d.dirty {
		full := cfg
		full.ListenPort = 0 // the port is setPort's: a rebind here could leave no socket
		conf = renderFull(priv.UntypedHexString(), full, d.opts.EndpointByKey)
	} else {
		conf = renderDelta(d.cur, cfg, d.opts.EndpointByKey)
		if priv.Public() != d.keyPub {
			// A rotated node key: wireguard-go keeps every peer and
			// re-handshakes with the new key.
			conf = "private_key=" + priv.UntypedHexString() + "\n" + conf
		}
	}
	if conf == "" {
		d.cur = cfg
		return nil
	}
	// While the write runs, and after it fails, the device may hold the
	// peers counted so far, cfg's or a mix: count against all of them, so
	// no staged packet goes uncounted (an over-count only flushes early).
	d.setPeers(unionPeers(d.counted, cfg.Peers))
	if err := d.dev.IpcSet(conf); err != nil {
		d.dirty = true
		return fmt.Errorf("wgdevice: configure: %w", err)
	}
	d.setPeers(cfg.Peers)
	rebound := d.dirty
	d.cur, d.dirty, d.keyPub = cfg, false, priv.Public()
	if rebound {
		return d.readPort()
	}
	return nil
}

// setPort binds the device to UDP port (0 = any free port) with an IpcSet
// of its own, so a failure touches nothing but the socket. wireguard-go
// closes the old sockets before it opens the new ones (BindUpdate), so a
// refused port (EADDRINUSE) would leave the device with none: the port
// bound before is then bound again, or any free port when that fails
// too. The peers, and their sessions, are untouched either way, and the
// port change's error is returned with the port now bound. Only when no
// port can be bound does the device stay unbound (ListenPort 0), and the
// next Apply tries again. cfg's port is recorded only once bound.
func (d *Device) setPort(port uint16) error {
	err := d.dev.IpcSet(fmt.Sprintf("listen_port=%d\n", port))
	if err == nil {
		d.cur.ListenPort, d.unbound = port, false
		return d.readPort()
	}
	err = fmt.Errorf("wgdevice: listen port %d: %w", port, err)
	var again error
	for _, p := range slices.Compact([]uint16{d.port, 0}) {
		if again = d.dev.IpcSet(fmt.Sprintf("listen_port=%d\n", p)); again == nil {
			d.unbound = false
			if rerr := d.readPort(); rerr != nil {
				return fmt.Errorf("%w; rebinding: %w", err, rerr)
			}
			return fmt.Errorf("%w; still bound to UDP port %d", err, d.port)
		}
	}
	d.port, d.unbound = 0, true
	return fmt.Errorf("%w; binding any port again: %w", err, again)
}

// create opens the TUN (or netstack) and a device configured with cfg. On
// any failure everything opened is closed again and d keeps no device.
func (d *Device) create(cfg core.DataPlaneConfig, priv key.NodePrivate) error {
	var (
		tunDev tun.Device
		err    error
	)
	if d.opts.TUN == Userspace {
		addrs := make([]netip.Addr, len(cfg.Addresses))
		for i, p := range cfg.Addresses {
			addrs[i] = p.Addr()
		}
		tunDev, err = d.opts.NewStackTUN(addrs, d.opts.MTU)
	} else {
		tunDev, err = d.opts.NewTUN(d.opts.TUN, d.opts.MTU)
	}
	if err != nil {
		return tunError(d.opts.TUN, err)
	}
	wgTUN := tunDev
	if d.opts.WrapTUN != nil {
		wgTUN = d.opts.WrapTUN(tunDev)
	}
	if d.budget != nil {
		d.budget.SetPeers(nil) // a new device stages nothing yet: no counts
		d.setPeers(cfg.Peers)  // before the write, as in Apply (wireguard-go stages only for running peers, so nothing before Up)
		wgTUN = countingTUN{Device: wgTUN, b: d.budget}
	}
	bind := d.opts.Bind
	if bind == nil {
		bind = d.hooks.newBind()
	}
	logger := &device.Logger{Verbosef: d.log.verbosef, Errorf: d.log.errorf}
	dev := d.hooks.newDevice(wgTUN, bind, logger)
	d.bind = bind
	d.flushDev.Store(&dev)
	if d.opts.EndpointByKey {
		dev.DisableSomeRoamingForBrokenMobileSemantics() // before any peer exists
	}
	full := cfg
	if full.ListenPort == 0 {
		full.ListenPort = d.port // re-creation keeps the port peers know
	}
	if err := dev.IpcSet(renderFull(priv.UntypedHexString(), full, d.opts.EndpointByKey)); err != nil {
		d.closeDev(dev)
		return fmt.Errorf("wgdevice: configure: %w", err)
	}
	if err := dev.Up(); err != nil {
		d.closeDev(dev)
		return fmt.Errorf("wgdevice: up: %w", err)
	}
	d.dev, d.tunDev, d.cur, d.dirty, d.unbound = dev, tunDev, cfg, false, false
	d.keyPub = priv.Public()
	if err := d.readPort(); err != nil {
		d.closeDev(dev)
		d.dev, d.tunDev = nil, nil
		return err
	}
	return nil
}

// readPort records the UDP port the device is bound to. A failure marks
// the device dirty, so the next Apply rewrites the whole config.
func (d *Device) readPort() error {
	port, err := boundPort(d.dev)
	if err != nil {
		d.dirty = true
		return fmt.Errorf("wgdevice: %w", err)
	}
	d.port = port
	return nil
}

// boundPort reads listen_port from the device. The UAPI dump also holds
// the private key, so neither it nor its lines go into errors or logs.
func boundPort(dev wgDevice) (uint16, error) {
	dump, err := dev.IpcGet()
	if err != nil {
		return 0, fmt.Errorf("reading device state: %w", err)
	}
	for line := range strings.Lines(dump) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "listen_port="); ok {
			port, err := strconv.ParseUint(v, 10, 16)
			if err != nil || port == 0 {
				return 0, errors.New("device reports an invalid listen port")
			}
			return uint16(port), nil
		}
	}
	return 0, errors.New("device is not bound to a UDP port")
}

// tunError names the fix for the failures a user can act on.
func tunError(name string, err error) error {
	switch {
	case errors.Is(err, fs.ErrPermission):
		return fmt.Errorf("wgdevice: TUN %q: %w (%w)", name, ErrNeedPrivilege, err)
	case errors.Is(err, syscall.EBUSY):
		return fmt.Errorf("wgdevice: TUN %q: %w (%w)", name, ErrTUNBusy, err)
	}
	return fmt.Errorf("wgdevice: creating TUN %q: %w", name, err)
}

// ListenPort is the UDP port the device is bound to, or 0 while it has no
// device or no socket.
func (d *Device) ListenPort() uint16 {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.dev == nil {
		return 0
	}
	return d.port
}

// TUNName is the name the OS gave the TUN device (on macOS "utun" becomes
// "utunN"), or Userspace on netstack. It fails while no device exists.
// Its signature fits osrouter.Deferred.
func (d *Device) TUNName() (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case d.tunDev == nil:
		return "", errors.New("wgdevice: TUN device not created yet")
	case d.opts.TUN == Userspace:
		return Userspace, nil
	}
	name, err := d.tunDev.Name()
	if err != nil {
		return "", fmt.Errorf("wgdevice: TUN name: %w", err)
	}
	return name, nil
}

// Close shuts the device, its TUN and its bind down. Later Applies fail
// with ErrClosed. Close is idempotent.
func (d *Device) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	d.stopRetry()
	if d.dev != nil {
		d.closeDev(d.dev)
		d.dev, d.tunDev = nil, nil
	}
	return nil
}

// syncRetry keeps the listen-port retry in step with the device, with mu
// held: it is pending exactly while a device is open and bound to a port
// other than the configured explicit one (cur.ListenPort != 0 and port !=
// cur.ListenPort; a failed change records its port only once bound, so
// the configured port is still the one bound before it). The port of the
// failed change is never retried: the caller was told it failed. A new
// Apply whose port binds, a configured port 0 and Close end it. The start
// of each episode is logged.
func (d *Device) syncRetry() {
	want := d.cur.ListenPort
	if d.closed || d.dev == nil || want == 0 || d.port == want {
		d.stopRetry()
		return
	}
	if d.retry != nil {
		return
	}
	if !d.retrying {
		d.retrying, d.retryFailLog = true, false
		d.retryWait = backoff.Backoff{Base: portRetryBase, Max: portRetryMax}
		if d.port == 0 {
			d.opts.Logf("wgdevice: not bound to any UDP port, configured port %d: retrying it, at most every %v", want, portRetryMax)
		} else {
			d.opts.Logf("wgdevice: bound to UDP port %d, not the configured port %d: retrying it, at most every %v", d.port, want, portRetryMax)
		}
	}
	d.retryGen++
	gen := d.retryGen
	d.retry = d.opts.Clock.AfterFunc(d.retryWait.Next(), func() { d.retryPort(gen) })
}

// stopRetry ends the listen-port retry, with mu held.
func (d *Device) stopRetry() {
	if d.retry != nil {
		d.retry.Stop()
		d.retry = nil
	}
	d.retryGen++
	d.retrying = false
}

// retryPort is the listen-port retry's timer: it binds the configured
// port once the Bind (a PortProber) says it can be bound, or tries it
// when the Bind cannot tell (a failed setPort binds the port bound before
// again). The first failed try and the recovery are logged.
func (d *Device) retryPort(gen uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if gen != d.retryGen {
		return // stopped or re-armed while this callback waited for mu
	}
	d.retry = nil
	want := d.cur.ListenPort
	var err error
	if p, ok := d.bind.(PortProber); ok {
		err = p.CanListen(want)
	}
	if err == nil {
		err = d.setPort(want)
	}
	switch {
	case err == nil:
		d.opts.Logf("wgdevice: bound to the configured UDP port %d again", want)
	case !d.retryFailLog:
		d.retryFailLog = true
		d.opts.Logf("wgdevice: retrying the configured UDP port %d: %v (later failures are not logged)", want, err)
	}
	d.syncRetry()
}

// renderFull is the whole config: it replaces every peer.
func renderFull(privateHex string, cfg core.DataPlaneConfig, byKey bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", privateHex)
	if cfg.ListenPort != 0 {
		fmt.Fprintf(&b, "listen_port=%d\n", cfg.ListenPort)
	}
	b.WriteString("replace_peers=true\n")
	for _, p := range cfg.Peers {
		writePeer(&b, p, false, byKey)
	}
	return b.String()
}

// renderDelta is what turns old's peers into cfg's: removed peers, then
// new and changed ones. Unchanged peers are not mentioned, nor is the
// port (setPort sets it first). "" means no change.
func renderDelta(old, cfg core.DataPlaneConfig, byKey bool) string {
	var b strings.Builder
	want := make(map[keys.NodePublic]bool, len(cfg.Peers))
	for _, p := range cfg.Peers {
		want[p.NodeKey] = true
	}
	had := make(map[keys.NodePublic]core.PeerConfig, len(old.Peers))
	for _, p := range old.Peers {
		had[p.NodeKey] = p
		if !want[p.NodeKey] {
			fmt.Fprintf(&b, "public_key=%s\nremove=true\n", keyHex(p.NodeKey))
		}
	}
	for _, p := range cfg.Peers {
		prev, ok := had[p.NodeKey]
		if !ok || !core.EqualPeer(prev, p) {
			writePeer(&b, p, ok, byKey)
		}
	}
	return b.String()
}

// writePeer renders one peer block. An existing peer is updated in place
// (update_only, its allowed IPs replaced), which keeps its session. Only
// the first endpoint is written: the stock bind dials one. With byKey a
// new peer gets endpoint=lk:<key hex> in the stanza that creates it,
// endpoints or not: wireguard-go fixes a peer's roaming at creation, and
// only for a peer created with an endpoint (uapi.go:262-263). An existing
// peer's endpoint never changes.
func writePeer(b *strings.Builder, p core.PeerConfig, existing, byKey bool) {
	fmt.Fprintf(b, "public_key=%s\n", keyHex(p.NodeKey))
	if existing {
		b.WriteString("update_only=true\nreplace_allowed_ips=true\n")
	}
	for _, a := range p.AllowedIPs {
		fmt.Fprintf(b, "allowed_ip=%s\n", a)
	}
	switch {
	case byKey && !existing:
		fmt.Fprintf(b, "endpoint=lk:%s\n", keyHex(p.NodeKey))
	case !byKey && len(p.Endpoints) > 0:
		fmt.Fprintf(b, "endpoint=%s\n", p.Endpoints[0])
	}
}

func cloneConfig(c core.DataPlaneConfig) core.DataPlaneConfig {
	c.Addresses = slices.Clone(c.Addresses)
	c.Peers = slices.Clone(c.Peers)
	for i := range c.Peers {
		c.Peers[i].AllowedIPs = slices.Clone(c.Peers[i].AllowedIPs)
		c.Peers[i].Endpoints = slices.Clone(c.Peers[i].Endpoints)
	}
	return c
}

func keyHex(k keys.NodePublic) string {
	raw := k.Raw32()
	return hex.EncodeToString(raw[:])
}
