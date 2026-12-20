package nebridge

import (
	"errors"
	"fmt"
	"math"
	"sync"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
)

// Log levels of Host.Log (LC_LOG_* in lochness_types.h).
const (
	LogDebug = 0
	LogInfo  = 1
	LogError = 2
)

// Host is what the Swift side does for Go. Its methods may be called from
// any goroutine, never with a Bridge lock held. ApplySettings must return
// at once; the answer comes back through Bridge.SettingsDone. SecretGet's
// value is the caller's (it is zeroed after use); SecretPut and
// SecretReplace must copy value, which is zeroed once they return.
// SecretReplace creates or overwrites an item; SecretDelete of a missing
// item succeeds.
type Host interface {
	Log(level int, msg string)
	ApplySettings(h int32, reqID int64, settingsJSON []byte)
	SecretGet(name string) (value []byte, found bool, err error)
	SecretPut(name string, value []byte) (exists bool, err error)
	SecretReplace(name string, value []byte) error
	SecretDelete(name string) error
}

// Options configure New. Every field is a test seam: the iOS framework
// passes the zero Options.
type Options struct {
	// NewTUN makes a tunnel's TUN device with mtu, and the func that
	// attaches the utun fd Swift found to it (nil = fdtun.New and its
	// Attach).
	NewTUN func(mtu int) (tun.Device, func(fd int) error, error)
	Clock  clock.Clock // nil = the real clock
	// Logf, when set, gets every log line as well (Host.Log always does).
	Logf lf.Func
}

// The errors of Bridge's methods; Code maps them to the C ABI's codes.
var (
	ErrInvalid  = errors.New("invalid argument")
	ErrNoHandle = errors.New("no such tunnel handle")
	ErrState    = errors.New("wrong state")
)

// The C ABI's error codes (LC_E* in lochness_types.h).
const (
	CodeInvalid     int32 = -1
	CodeNoHandle    int32 = -2
	CodeState       int32 = -3
	CodeNoCallbacks int32 = -4
	CodeInternal    int32 = -5
)

// Code is the C ABI code of err: 0 for nil, CodeInternal for an error
// that wraps none of ErrInvalid, ErrNoHandle, ErrState.
func Code(err error) int32 {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, ErrInvalid):
		return CodeInvalid
	case errors.Is(err, ErrNoHandle):
		return CodeNoHandle
	case errors.Is(err, ErrState):
		return CodeState
	}
	return CodeInternal
}

// Bridge is the handle table of a process's tunnels. Its lock guards the
// table only: no call into a tunnel, or out to Host, holds it.
type Bridge struct {
	host    Host
	opts    Options
	pool    poolTuning
	mu      sync.Mutex
	next    int32 // the next handle; handles below it not in tunnels were stopped
	tunnels map[int32]*tunnel
	// live is the handle from Start until its Stop returns (0 = none):
	// one tunnel at a time, since every tunnel uses the host's one
	// Keychain identity and two would register as one node and fight over
	// its endpoints (plan row 33).
	live int32
}

// New returns an empty Bridge whose tunnels talk to h. The first New of a
// process applies the iOS memory tuning (tune_ios.go), before any device
// exists.
func New(h Host, opts Options) *Bridge {
	return &Bridge{host: h, opts: opts, pool: tuning(), next: 1, tunnels: map[int32]*tunnel{}}
}

// Start checks configJSON, builds the tunnel's node and starts bringing it
// up, and returns the tunnel's handle at once: registering and every
// network step run in the background, and Status shows how they go. A node
// that cannot be built (Keychain, state directory) still gets a handle;
// its Status carries bridge.start_error. Only a config refused by
// ParseConfig, a tunnel already live (ErrState: Start again once its Stop
// has returned), or no handle left, is an error.
func (b *Bridge) Start(configJSON []byte) (int32, error) {
	cfg, err := ParseConfig(configJSON)
	if err != nil {
		return 0, fmt.Errorf("start: %w", err)
	}
	b.mu.Lock()
	if b.live != 0 {
		live := b.live
		b.mu.Unlock()
		return 0, fmt.Errorf("start: %w: already running: tunnel %d is live (one tunnel at a time; stop it first)", ErrState, live)
	}
	if b.next == math.MaxInt32 {
		b.mu.Unlock()
		return 0, fmt.Errorf("start: %w: all %d tunnel handles of this process are used", ErrState, math.MaxInt32-1)
	}
	h := b.next
	b.next++
	b.live = h
	t := newTunnel(b.host, b.opts, b.pool, h, cfg)
	t.life.Lock() // a Stop of h waits until the build is done
	b.tunnels[h] = t
	b.mu.Unlock()
	defer t.life.Unlock()
	built := false
	defer func() {
		if !built { // a panic (the shim recovers it): h was never returned, so it must not stay live
			b.mu.Lock()
			if b.tunnels[h] == t { // else a Stop of h took it and waits on t.life: h stays live until that Stop returns
				delete(b.tunnels, h)
				b.clearLive(h)
			}
			b.mu.Unlock()
		}
	}()
	t.start(cfg)
	built = true
	return h, nil
}

// SettingsDone answers the apply_settings request reqID of tunnel h with
// the utun fd (-1 when not found) and Swift's error text: "" = applied,
// Unconfirmed = Swift's wait ran out but the utun was found, anything else
// = failed.
func (b *Bridge) SettingsDone(h int32, reqID int64, fd int, errText string) error {
	return b.do(h, "settings done", func(t *tunnel) error { return t.settingsDone(reqID, fd, errText) })
}

// LinkChanged takes an NWPathMonitor update for tunnel h (pathmon's path
// JSON).
func (b *Bridge) LinkChanged(h int32, pathJSON []byte) error {
	return b.do(h, "link changed", func(t *tunnel) error { return t.linkChanged(pathJSON) })
}

// Sleep records the provider's sleep. Nothing is torn down: the system
// may suspend the extension, and Wake follows.
func (b *Bridge) Sleep(h int32) error {
	return b.do(h, "sleep", func(t *tunnel) error { t.sleep(); return nil })
}

// Wake follows the provider's wake: the connection manager rebinds its
// sockets, re-probes paths and checks its DERP connections, exactly once.
func (b *Bridge) Wake(h int32) error {
	return b.do(h, "wake", func(t *tunnel) error { t.wake(); return nil })
}

// EmitEvent enqueues a Swift-originated telemetry event JSON for tunnel h.
func (b *Bridge) EmitEvent(h int32, eventJSON []byte) error {
	return b.do(h, "emit event", func(t *tunnel) error { return t.emitEvent(eventJSON) })
}

// UpdatePrefs applies live preference changes (exit_node, accept_routes) on
// running tunnel h by safely re-invoking Backend.Up without tearing down the
// tunnel. It returns immediately after validating prefsJSON and scheduling the
// update; Status reflects the outcome.
func (b *Bridge) UpdatePrefs(h int32, prefsJSON []byte) error {
	return b.do(h, "update prefs", func(t *tunnel) error { return t.updatePrefs(prefsJSON) })
}

// Status returns tunnel h's status JSON: localapi.Status plus "v" and a
// "bridge" object (BridgeStatus).
func (b *Bridge) Status(h int32) ([]byte, error) {
	var out []byte
	err := b.do(h, "status", func(t *tunnel) error { out = t.status(); return nil })
	return out, err
}

// MaxNameBytes caps Resolve's name (a DNS name is at most 253 bytes).
const MaxNameBytes = 253

// Resolve answers name from tunnel h's MagicDNS records (the app's
// "resolve name" field, lc_resolve): {"v":1,"name":<fqdn>,"addrs":[...]}
// for a tailnet name (a bare label is looked up under the suffix), else
// {"v":1,"error":<why>}. An empty or over-long name is ErrInvalid.
func (b *Bridge) Resolve(h int32, name string) ([]byte, error) {
	if name == "" || len(name) > MaxNameBytes {
		return nil, fmt.Errorf("resolve: %w: a name of 1 to %d bytes, not %d", ErrInvalid, MaxNameBytes, len(name))
	}
	var out []byte
	err := b.do(h, "resolve", func(t *tunnel) error { out = t.resolve(name); return nil })
	return out, err
}

// Ping sends one disco ping to the peer target names on tunnel h (the
// app's per-peer ping, lc_ping) and waits up to timeoutMS for the pong (0
// = localapi.DefaultPingTimeout, at most localapi.MaxPingTimeout; a stop
// of h ends the wait). Target is a peer's name, MagicDNS name or overlay
// address. The answer is {"v":1, <localapi.PingResult fields>}: Kind,
// LatencyMS and the path for a pong, else "error" saying why (no such
// peer, no pong in time, a tunnel that did not start). An empty or
// over-long target or a negative timeout is ErrInvalid.
func (b *Bridge) Ping(h int32, target string, timeoutMS int64) ([]byte, error) {
	if target == "" || len(target) > MaxNameBytes {
		return nil, fmt.Errorf("ping: %w: a target of 1 to %d bytes, not %d", ErrInvalid, MaxNameBytes, len(target))
	}
	if timeoutMS < 0 {
		return nil, fmt.Errorf("ping: %w: negative timeout_ms %d", ErrInvalid, timeoutMS)
	}
	var out []byte
	err := b.do(h, "ping", func(t *tunnel) error { out = t.ping(target, pingTimeout(timeoutMS)); return nil })
	return out, err
}

// Stop ends tunnel h: its control loop, settings router, WireGuard device,
// connection manager and state store, and waits for them. Stopping a
// stopped tunnel is not an error; every other call on it then returns
// ErrNoHandle.
func (b *Bridge) Stop(h int32) error {
	b.mu.Lock()
	t, ok := b.tunnels[h]
	issued := b.issued(h)
	delete(b.tunnels, h)
	b.mu.Unlock()
	if !ok && !issued {
		return fmt.Errorf("stop: %w %d", ErrNoHandle, h)
	}
	if ok {
		t.stop()
		b.mu.Lock()
		b.clearLive(h)
		b.mu.Unlock()
	}
	return nil
}

// clearLive ends h's liveness, unless another handle is live by now (a
// Start admitted after h's panicking Start, say). b.mu is held.
func (b *Bridge) clearLive(h int32) {
	if b.live == h {
		b.live = 0
	}
}

// issued reports whether h was ever returned by Start. b.mu is held.
func (b *Bridge) issued(h int32) bool { return h > 0 && h < b.next }

// do runs f on tunnel h without b.mu held, or returns ErrNoHandle; op
// names the call in the error.
func (b *Bridge) do(h int32, op string, f func(*tunnel) error) error {
	b.mu.Lock()
	t, ok := b.tunnels[h]
	b.mu.Unlock()
	if !ok {
		return fmt.Errorf("%s: %w %d", op, ErrNoHandle, h)
	}
	if err := f(t); err != nil {
		return fmt.Errorf("%s: tunnel %d: %w", op, h, err)
	}
	return nil
}
