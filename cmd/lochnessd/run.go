//go:build !ios

package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	kclock "github.com/ryanthedev/lochness/internal/kernel/clock"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/kernel/netaddr"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr"
	"github.com/ryanthedev/lochness/internal/node/adapters/control"
	"github.com/ryanthedev/lochness/internal/node/adapters/dns"
	"github.com/ryanthedev/lochness/internal/node/adapters/dns/osdns"
	"github.com/ryanthedev/lochness/internal/node/adapters/instancelock"
	"github.com/ryanthedev/lochness/internal/node/adapters/ipc"
	"github.com/ryanthedev/lochness/internal/node/adapters/keystore"
	"github.com/ryanthedev/lochness/internal/node/adapters/linkmon"
	"github.com/ryanthedev/lochness/internal/node/adapters/osrouter"
	"github.com/ryanthedev/lochness/internal/node/adapters/packetfilter"
	"github.com/ryanthedev/lochness/internal/node/adapters/service"
	"github.com/ryanthedev/lochness/internal/node/adapters/servicestack"
	"github.com/ryanthedev/lochness/internal/node/adapters/sshserver"
	"github.com/ryanthedev/lochness/internal/node/adapters/statestore"
	"github.com/ryanthedev/lochness/internal/node/adapters/staticpeers"
	"github.com/ryanthedev/lochness/internal/node/adapters/wgdevice"
	"github.com/ryanthedev/lochness/internal/node/adapters/wgdevice/netstackdev"
	"github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/bypass"
	"github.com/ryanthedev/lochness/internal/platform/cliflag"
	"github.com/ryanthedev/lochness/internal/platform/clock"
	"github.com/ryanthedev/lochness/internal/platform/osjournal"
)

const usage = `usage: lochnessd [flags]

The node daemon: WireGuard device, control client, local API.

  lochnessd                       serve the local API on --socket until SIGINT
                                  or SIGTERM; "lochness up" connects the node.
                                  A node that was up before a restart comes
                                  up again (stored server, pin and address).
  lochnessd --static-peers=FILE   bring up the tunnel from a static peer file
                                  (lab/dev) and run until SIGINT or SIGTERM
  lochnessd --print-node-key      print this node's WireGuard public key
  lochnessd install-service [flags]
                                  install and start lochnessd as a system
                                  service (systemd on Linux, launchd on
                                  macOS), run as root with --socket-group
                                  lochness and the --state, --tun and
                                  --socket flags given here; needs sudo
  lochnessd uninstall-service     stop it (its routes go with it) and
                                  remove the service

Creating a TUN device needs root (sudo) or, on Linux, CAP_NET_ADMIN;
--tun=userspace needs neither.

One lochnessd runs per host (v1): a daemon with an OS TUN holds the host
lock /var/run/lochnessd.lock, and every daemon holds its state
directory's lock (DIR/lochnessd.lock); a second one is refused, naming
the running one's pid. --host-lock and $LOCHNESSD_HOST_LOCK move the host
lock for the lab and tests only.

The local API socket admits root, lochnessd's own user and the members of
--socket-group; each connection's peer credentials are checked as well.

Exit codes: 0 stopped by a signal or done, 1 error, 2 usage error.

Flags:
`

// defaults returns the default state directory and TUN name for goos.
// canForward reports whether a daemon on goos with TUN tunName can act
// as a subnet router (osrouter forwards on Linux only).
func canForward(goos, tunName string) bool { return goos == "linux" && tunName != wgdevice.Userspace }

// geteuid is os.Geteuid; a test makes the daemon root.
var geteuid = os.Geteuid

// sshHelper is sshserver.Helper; a test fakes it.
var sshHelper = sshserver.Helper

// sshDeps are the backend's mesh SSH ports (plan 8): the settings in the
// state store, whether this daemon can serve SSH (as root, which starts
// shells as local users, on an OS TUN, whose filter feeds the in-tunnel
// listener) and, when it can, the SSH server: on port 22 of the
// in-tunnel stack svc, its host key in stateDir, sessions run by this
// binary as its session helper, users looked up through the OS's tools,
// audit lines to the log and the system log. A host key that cannot be
// loaded leaves the node without a server (logged; the status says so).
// auth is the backend, set once it exists.
func sshDeps(states core.SSHStore, tunName, stateDir string, svc *servicestack.Stack, auth core.SSHAuthorizer, logger *log.Logger) core.SSHDeps {
	d := core.SSHDeps{Store: states, Capable: geteuid() == 0 && tunName != wgdevice.Userspace, HostSSHD: hostSSHD}
	if !d.Capable {
		return d
	}
	key, err := sshserver.LoadHostKey(stateDir)
	if err != nil {
		logger.Printf("warning: no mesh SSH server: %v", err)
		return d
	}
	exe, err := executable()
	if err != nil {
		logger.Printf("warning: no mesh SSH server: finding lochnessd's own binary (its session helper): %v", err)
		return d
	}
	users := sshserver.NewUsers(runtime.GOOS)
	srv := sshserver.New(sshserver.Deps{Auth: auth, HostKey: key, Users: users, Runner: sshserver.NewHelperRunner(exe, runtime.GOOS),
		Listen: func() (net.Listener, error) { return svc.Listen(core.SSHPort) }, Logf: logger.Printf, SysLog: sshserver.NewSystemLog(runtime.GOOS)})
	d.Service, d.HostKeys, d.LookupUID, d.ServeFailure = srv, srv, users.LookupUID, srv.ServeFailure
	return d
}

// lateAuth is the SSH server's authorizer, the backend, which is made
// after the server (the backend's SSH service): set before the backend
// starts, so before anything asks.
type lateAuth struct{ core.SSHAuthorizer }

// hostSSHDAddrs are where a host sshd would listen (a test points them
// at its own listener).
var hostSSHDAddrs = []string{"127.0.0.1:22", "[::1]:22"}

// hostSSHD reports whether a host sshd answers on port 22 (loopback,
// which a wildcard sshd also serves): a status warning while lochness
// SSH takes mesh port 22.
func hostSSHD() bool {
	for _, a := range hostSSHDAddrs {
		if c, err := net.DialTimeout("tcp", a, 200*time.Millisecond); err == nil {
			c.Close()
			return true
		}
	}
	return false
}

func defaults(goos string) (stateDir, tunName string) {
	if goos == "darwin" {
		return "/Library/lochness", "utun"
	}
	return "/var/lib/lochness", "lochness0"
}

// Service subcommands (the first argument).
const (
	cmdInstall   = "install-service"
	cmdUninstall = "uninstall-service"
)

// run is the whole program; main only maps its result to the exit code.
func run(args []string, stdout, stderr io.Writer) int {
	// The mesh SSH session helper (lochnessd starts it as root for each
	// session): before any flag, lock or state, so it touches nothing of
	// a running daemon's.
	if len(args) > 0 && args[0] == sshserver.HelperArg {
		return sshHelper(stderr)
	}
	var sub string
	if len(args) > 0 && (args[0] == cmdInstall || args[0] == cmdUninstall) {
		sub, args = args[0], args[1:]
	}
	defState, defTUN := defaults(runtime.GOOS)
	flags := flag.NewFlagSet("lochnessd", flag.ContinueOnError)
	state := flags.String("state", defState, "state `DIR` holding the node's keys")
	tunName := flags.String("tun", defTUN, "TUN device `NAME` (on macOS utun or utunN), or \""+wgdevice.Userspace+"\" for the rootless userspace netstack")
	static := flags.String("static-peers", "", "static peer `FILE` (JSON: addresses, listen_port, peers)")
	printKey := flags.Bool("print-node-key", false, "print the node public key (creating the keys if needed) and exit")
	socket := flags.String("socket", localapi.DefaultSocket, "local API unix socket `PATH` (mode 0660 with --socket-group, else 0600)")
	maxFlows := flags.Int("max-flows", 0, "packet filter flow table `SIZE` (0 = 4096); a tuning and lab flag (the lab sets the iOS value, 1024)")
	hostLock := flags.String("host-lock", hostLockDefault(), "host lock `PATH`, for the lab and tests only (a network namespace per node, each its own); a real host keeps the default")
	socketGroup := flags.String("socket-group", "lochness", "`GROUP` whose members may use the local API without sudo (\"\" or a group that does not exist: root and lochnessd's own user only)")
	var echo labEchoConfig
	flags.UintVar(&echo.port, "lab-echo-port", 0, "in-tunnel TCP echo on `PORT` of the node's own addresses, for the lab and tests only (0 = off)")
	flags.UintVar(&echo.conns, "lab-echo-conns", 0, "close the lab echo's listener after `N` connections (0 = never), so the port's next connection goes to the OS")
	flags.DurationVar(&echo.delay, "lab-echo-delay", 0, "open the lab echo's listener `DURATION` after the daemon starts (0 = at once), so it opens on a running, idle tunnel")
	if code, ok := cliflag.Parse(flags, args, "lochnessd", usage, stdout, stderr); !ok {
		return code
	}
	if flags.NArg() > 0 {
		return cliflag.Fail(stderr, flags, "lochnessd", usage, fmt.Sprintf("unknown argument %q", flags.Arg(0)))
	}
	if *hostLock == "" {
		return cliflag.Fail(stderr, flags, "lochnessd", usage, "--host-lock: no path")
	}
	if *maxFlows < 0 || *maxFlows > maxFlowTable {
		return cliflag.Fail(stderr, flags, "lochnessd", usage, fmt.Sprintf("--max-flows %d: want 0 to %d", *maxFlows, maxFlowTable))
	}
	if msg := echo.check(*static != ""); msg != "" {
		return cliflag.Fail(stderr, flags, "lochnessd", usage, msg)
	}
	logger := log.New(stampWriter{w: stderr, now: now}, "lochnessd: ", 0)
	if sub != "" {
		// Any flag set, whatever its value (--print-node-key=false,
		// --static-peers ""), other than the ones the service passes on.
		var other string
		flags.Visit(func(f *flag.Flag) {
			if !serviceFlags[f.Name] && other == "" {
				other = f.Name
			}
		})
		if other != "" {
			return cliflag.Fail(stderr, flags, "lochnessd", usage, sub+" takes only --state, --tun, --socket and --socket-group, not --"+other)
		}
		return manageService(sub, flags, stdout, logger)
	}
	if !*printKey { // --print-node-key only reads the keys (the lab asks one beside a running daemon)
		// Both locks before keystore.Open and any recovery, journal, router
		// or DNS work (plan 3 rows 193, 199), held until run returns.
		release, err := lockInstance(*tunName, *hostLock, *state)
		if err != nil {
			logger.Print(err)
			return 1
		}
		defer release(logger)
	}
	store, err := keystore.Open(*state)
	if errors.Is(err, fs.ErrPermission) {
		logger.Printf("%v: the state dir %s needs root: run lochnessd with sudo, or pass --state DIR", err, *state)
		return 1
	}
	if err != nil {
		logger.Print(err)
		return 1
	}
	if *printKey {
		if _, err := fmt.Fprintln(stdout, store.NodePublic()); err != nil {
			logger.Printf("printing the node key: %v", err)
			return 1
		}
		return 0
	}
	serveFn := func() error {
		return daemon(*tunName, *state, ipc.Options{Group: *socketGroup, Logf: logger.Printf}, *socket, *maxFlows, echo, store, stdout, logger)
	}
	if *static != "" {
		serveFn = func() error { return serve(*tunName, *state, *static, store, stdout, logger) }
	}
	if err := serveFn(); err != nil {
		logger.Print(err)
		return 1
	}
	return 0
}

// hostLockEnv overrides the default --host-lock, for the lab (one per
// network namespace) and tests only: a real host keeps the system path.
const hostLockEnv = "LOCHNESSD_HOST_LOCK"

// hostLockDefault is $LOCHNESSD_HOST_LOCK, or the system path.
func hostLockDefault() string {
	if p := os.Getenv(hostLockEnv); p != "" {
		return p
	}
	return instancelock.DefaultHostPath
}

// lockInstance takes the host lock at hostPath and the lock of stateDir,
// and returns their release. A userspace daemon takes no host lock: it
// installs nothing host-wide (no rule, table, iptables rule or OS DNS),
// and a rootless one could not create the system path (plan 3 row 193).
// The host lock comes first, so a second daemon on another state dir is
// refused for the host, the cause that matters.
func lockInstance(tunName, hostPath, stateDir string) (release func(*log.Logger), err error) {
	var host *instancelock.Lock
	if tunName != wgdevice.Userspace {
		host, err = instancelock.Host(hostPath)
		if errors.Is(err, fs.ErrPermission) {
			return nil, fmt.Errorf("%w: the host lock needs root: run lochnessd with sudo, or pass --tun=userspace", err)
		}
		if err != nil {
			return nil, err
		}
	}
	state, err := instancelock.StateDir(stateDir)
	if errors.Is(err, fs.ErrPermission) {
		err = fmt.Errorf("%w: the state dir %s needs root: run lochnessd with sudo, or pass --state DIR", err, stateDir)
	}
	if err != nil {
		if host != nil {
			host.Close() // drop: the state lock's error is the one returned; closing only releases the flock
		}
		return nil, err
	}
	return func(logger *log.Logger) {
		closeLogged(logger, "state directory lock", state)
		if host != nil {
			closeLogged(logger, "host lock", host)
		}
	}, nil
}

// maxFlowTable bounds --max-flows (64 B per flow: 4 MiB).
const maxFlowTable = 1 << 16

// serviceFlags are the flags install-service writes into the service
// file (all strings, so each is written as "--name", "value").
var serviceFlags = map[string]bool{"state": true, "tun": true, "socket": true, "socket-group": true}

// Seams of the service subcommands; tests replace them.
var (
	executable       = os.Executable
	installService   = service.Install
	uninstallService = service.Uninstall
)

// manageService installs or removes the system service. The service runs
// this binary (symlinks resolved) with the --state, --tun, --socket and
// --socket-group flags given on this command line; a --socket-group given
// replaces the default lochness, and an empty one ("", root-only 0600
// socket) is passed as --socket-group=.
func manageService(sub string, flags *flag.FlagSet, stdout io.Writer, logger *log.Logger) int {
	bin, err := executable()
	if err == nil {
		bin, err = filepath.EvalSymlinks(bin)
	}
	if err != nil {
		logger.Printf("%s: finding this binary: %v", sub, err)
		return 1
	}
	var args []string
	flags.Visit(func(f *flag.Flag) {
		if v := f.Value.String(); v == "" && f.Name == "socket-group" {
			args = append(args, "--socket-group=") // the root-only socket, as one argument a service file holds unquoted
		} else {
			args = append(args, "--"+f.Name, v) // another empty value is refused by the service package
		}
	})
	o := service.Options{Binary: bin, Args: args, Logf: logger.Printf}
	ctx := context.Background()
	if sub == cmdInstall {
		err = installService(ctx, o)
	} else {
		err = uninstallService(ctx, o)
	}
	if errors.Is(err, fs.ErrPermission) {
		logger.Printf("%s: %v: run sudo lochnessd %s", sub, err, sub)
		return 1
	}
	if err != nil {
		logger.Printf("%s: %v", sub, err)
		return 1
	}
	cliflag.Say(stdout, "lochnessd: %s: done (%s)\n", sub, bin)
	return 0
}

// newConnmgr is connmgr.New; a test makes it fail.
var newConnmgr = connmgr.New

// newLinkMonitor is linkmon.New; a test makes it fail.
var newLinkMonitor = linkmon.New

// now is the clock of the log lines' timestamps; a test fixes it.
var now = time.Now

// stateStore is the node's state store as the daemon holds it.
type stateStore interface {
	core.StateStore
	core.SSHStore
	io.Closer
}

// openStates is statestore.Open; a test makes its Close fail.
var openStates = func(dir string) (stateStore, error) { return statestore.Open(dir) }

// stampWriter writes each Write to w after its time, in RFC 3339 UTC with
// milliseconds, and a space. log.Logger makes one Write per line, so each
// line gets one stamp, before the logger's prefix.
type stampWriter struct {
	w   io.Writer
	now func() time.Time
}

func (s stampWriter) Write(p []byte) (int, error) {
	line := s.now().UTC().AppendFormat(make([]byte, 0, 25+len(p)), "2006-01-02T15:04:05.000Z07:00")
	line = append(append(line, ' '), p...)
	if _, err := s.w.Write(line); err != nil {
		return 0, err
	}
	return len(p), nil
}

// statsEvery is how often the connection manager's changed counters are
// logged.
const statsEvery = 60 * time.Second

// statsClock times the stats line; a test fakes it.
var statsClock kclock.Clock = clock.Real{}

// logStats logs, every statsEvery, the counters of stats (connmgr.Stats)
// that changed since the tick before, in lochness-server's stats format:
// "connmgr: stats " then, in name order, "+Name=delta" for each counter
// that rose and "Name=N" for each that fell (a reset, never an unsigned
// underflow). A tick logs only when a failure-class counter changed
// (failureChanged), so a healthy node logs nothing; each tick measures
// from the tick before, logged or not. Once the returned stop returns,
// nothing more is logged.
func logStats(stats func() connmgr.Stats, logf lf.Func) (stop func()) {
	return logCounters("connmgr", func() map[string]uint64 { return counters(stats()) }, activity, logf)
}

// logFilterStats is logStats for the packet filter's counters
// (filterCounters), as "packet filter: stats ...". Only a malformed
// packet or a flow eviction is failure-class (filterActivity): drops the
// rules decide are the policy working, which any peer can cause, so they
// never start a line on a healthy node.
func logFilterStats(stats func() packetfilter.Stats, logf lf.Func) (stop func()) {
	return logCounters("packet filter", func() map[string]uint64 { return filterCounters(stats()) }, filterActivity, logf)
}

// logCounters logs read's changed counters every statsEvery as "<label>:
// stats ..." when a counter not in act changed (logStats has the rules).
func logCounters(label string, read func() map[string]uint64, act map[string]bool, logf lf.Func) (stop func()) {
	var (
		mu      sync.Mutex
		last    = map[string]uint64{}
		stopped bool // no tick logs or re-arms after stop
		timer   kclock.Timer
	)
	tick := func() {
		mu.Lock()
		defer mu.Unlock()
		if stopped { // a tick that fired as stop ran
			return
		}
		cur := read()
		if failureChanged(last, cur, act) {
			logf("%s: stats %s", label, statsLine(last, cur))
		}
		last = cur
		timer.Reset(statsEvery)
	}
	mu.Lock()
	defer mu.Unlock()
	timer = statsClock.AfterFunc(statsEvery, tick)
	return func() {
		mu.Lock()
		defer mu.Unlock()
		stopped = true
		timer.Stop()
	}
}

// activity are the connmgr.Stats counters of normal work: DERP
// connections made, CallMeMaybes accepted, sockets rebound after a link
// change, handshake copies that arrived over both UDP and DERP (a peer
// without disco gets each over both, so every rekey adds some), and
// IPv6 UDP sends that failed with no route/family (an IPv4-only host
// probing peers' IPv6 endpoints).
// They never start a stats line on their own; they are printed in a line
// that another counter's change started. Every other counter is
// failure-class, so a new field is printed by default. (lochness-server's
// cli.activity is the same rule for its counters.)
var activity = map[string]bool{"DERPConnects": true, "CallMeMaybes": true, "Rebinds": true, "Duplicates": true, "UDPSendUnreach": true}

// filterActivity are the packet filter counters of normal work: what the
// rules allowed or denied (and the later fragments of a denied first),
// what MagicDNS answered, and flow evictions (the table has no idle
// expiry: once it has filled, every new flow evicts the least recently
// used one). DroppedMalformed alone is failure-class (a peer sending what
// does not parse).
var filterActivity = map[string]bool{"Allowed": true, "DroppedDenied": true, "DroppedFragment": true, "Consumed": true, "FlowEvictions": true}

// filterCounters are st's counters by name, without the gauges (Flows,
// MaxFlows), the flag (Enforcing) and the sum (Dropped), which
// lochness status shows.
func filterCounters(st packetfilter.Stats) map[string]uint64 {
	return map[string]uint64{"Allowed": st.Allowed, "DroppedDenied": st.DroppedDenied, "DroppedMalformed": st.DroppedMalformed,
		"DroppedFragment": st.DroppedFragment, "Consumed": st.Consumed, "FlowEvictions": st.FlowEvictions}
}

// filterStatus is the packet filter's counters for the local API's
// status.
func filterStatus(stats func() packetfilter.Stats) func() localapi.FilterStats {
	return func() localapi.FilterStats {
		st := stats()
		return localapi.FilterStats{Enforcing: st.Enforcing, Allowed: st.Allowed, Dropped: st.Dropped, DroppedDenied: st.DroppedDenied,
			DroppedMalformed: st.DroppedMalformed, DroppedFragment: st.DroppedFragment, Consumed: st.Consumed,
			Flows: st.Flows, MaxFlows: st.MaxFlows, FlowEvictions: st.FlowEvictions}
	}
}

// failureChanged reports whether a counter that is not in act changed
// from prev to now (a name missing from prev counts as 0).
func failureChanged(prev, now map[string]uint64, act map[string]bool) bool {
	for name, n := range now {
		if !act[name] && n != prev[name] {
			return true
		}
	}
	return false
}

// counters are st's fields by name (every field is a uint64 counter,
// which a test checks), so a new field is logged without a change here.
func counters(st connmgr.Stats) map[string]uint64 {
	v := reflect.ValueOf(st)
	m := make(map[string]uint64, v.NumField())
	for i := range v.NumField() {
		m[v.Type().Field(i).Name] = v.Field(i).Uint()
	}
	return m
}

// statsLine is "+Name=delta" for each counter that rose from prev to now
// and "Name=N" for each that fell, in name order, or "" when none
// changed. A name missing from prev counts as 0. (lochness-server's
// cli.statsLine is the other copy: cmd/lochnessd may not import it.)
func statsLine(prev, now map[string]uint64) string {
	var parts []string
	for _, name := range slices.Sorted(maps.Keys(now)) {
		switch p, n := prev[name], now[name]; {
		case n > p:
			parts = append(parts, fmt.Sprintf("+%s=%d", name, n-p))
		case n < p:
			parts = append(parts, fmt.Sprintf("%s=%d", name, n))
		}
	}
	return strings.Join(parts, " ")
}

// closeLogged closes c and logs a failure, naming what was closed.
func closeLogged(logger *log.Logger, what string, c io.Closer) { lf.Close(logger.Printf, what, c) }

// bypassHook is the hook that keeps the daemon's own sockets (control,
// DERP, peer UDP, the MagicDNS forwarder's host resolvers) out of its
// tunnel while an exit node's default routes point into it (plan 3
// phase 7); a userspace node, whose host routes nothing into it, gets
// none (nil).
// Its name lookups go to saved (the host's resolvers saved before an
// exit node's DNS capture; nil or empty: the OS's).
func bypassHook(tunName string, saved func() []netip.Addr) *bypass.Hook {
	if tunName == wgdevice.Userspace {
		return nil
	}
	return bypass.New(bypass.Options{Resolvers: func() []netip.AddrPort {
		if saved == nil {
			return nil
		}
		var rs []netip.AddrPort
		for _, a := range saved() {
			rs = append(rs, netip.AddrPortFrom(a, 53))
		}
		return rs
	}})
}

// hookDial is hook's Dial; nil (the adapter's own dialer) without one.
func hookDial(hook *bypass.Hook) func(ctx context.Context, network, address string) (net.Conn, error) {
	if hook == nil {
		return nil
	}
	return hook.Dial
}

// tunnelRoutes is the OS router telling hook each config's routes
// before they are installed, so the MagicDNS forwarder's upstreams on
// the overlay or behind an accepted subnet route follow the tunnel
// (bypass.Hook.DialResolver).
type tunnelRoutes struct {
	osrouter.Router
	hook *bypass.Hook
}

// Set records cfg's routes first (a resolver inside a route being added
// must already follow it), and puts the old ones back when the router
// fails (review minor 11). A failed Set may have installed part of cfg
// (one /1 half of a default route on macOS, say), so the old routes go
// back with cfg's default routes, if it has any: the hook then keeps
// refusing sockets it cannot bind (fix round 2 F9).
func (r tunnelRoutes) Set(ctx context.Context, cfg core.RouterConfig) error {
	old := r.hook.TunnelRoutes()
	r.hook.SetTunnelRoutes(cfg.Routes)
	if err := r.Router.Set(ctx, cfg); err != nil {
		for _, p := range cfg.Routes {
			if netaddr.IsDefaultRoute(p) {
				old = append(old, p)
			}
		}
		r.hook.SetTunnelRoutes(old)
		return err
	}
	return nil
}

// withTunnelRoutes is router telling hook its routes (tunnelRoutes); router
// itself without a hook.
func withTunnelRoutes(router osrouter.Router, hook *bypass.Hook) osrouter.Router {
	if hook == nil {
		return router
	}
	return tunnelRoutes{router, hook}
}

// links starts the link monitor; without one (logged) the node core
// gets no link events and notices dead connections only by their
// timeouts. Each state's default interface goes to hook (when set)
// before the core sees it, so the sockets the core makes for a change
// are bound to the new one (macOS).
func links(hook *bypass.Hook, logger *log.Logger) (core.LinkMonitor, func()) {
	o := linkmon.Options{Logf: logger.Printf}
	if hook != nil {
		o.Follow = func(lc core.LinkChange) {
			if err := hook.SetDefaultInterface(lc.DefaultInterface); err != nil {
				logger.Printf("warning: %v: new sockets are not bound to it", err)
			}
		}
	}
	m, err := newLinkMonitor(o)
	if err != nil {
		logger.Printf("warning: no link monitor (%v): network changes are noticed only by connection timeouts", err)
		return nil, func() {}
	}
	return m, func() { closeLogged(logger, "link monitor", m) }
}

// dataPlane is the node's connection manager (its UDP sockets and DERP
// connections made through hook, when set), the inbound packet filter
// and the WireGuard device that uses the manager as its Bind and the
// filter around every TUN it creates. A node that can be an exit node
// (canForward) lets its MagicDNS resolver send answers to peers through
// the filter (OutboundInject); so does a userspace node, whose netstack
// TUN cannot be woken from a parked Read (rootless: tests and dev).
// Any other node turns outbound injection on only while its in-tunnel
// TCP services hold it (InjectOnDemand).
func dataPlane(tunName string, store *keystore.Store, local packetfilter.LocalService, hook *bypass.Hook, maxFlows int, logger *log.Logger) (*connmgr.Conn, *wgdevice.Device, *packetfilter.Filter, error) {
	co := connmgr.Options{NodeKey: store, Disco: store, Dial: hookDial(hook), Logf: logger.Printf}
	if hook != nil {
		co.ListenConfig, co.LookupNetIP = hook.ListenConfig(), hook.LookupNetIP
	}
	cm, err := newConnmgr(co)
	if err != nil {
		return nil, nil, nil, err
	}
	filter := packetfilter.New(filterOptions(runtime.GOOS, tunName, local, maxFlows))
	if maxFlows != 0 {
		logger.Printf("packet filter: a flow table of %d flows", filter.Stats().MaxFlows)
	}
	o := wgdevice.Options{TUN: tunName, Keys: store, Bind: cm, EndpointByKey: true, WrapTUN: filter.Wrap, Logf: logger.Printf}
	if tunName == wgdevice.Userspace {
		o.NewStackTUN = new(netstackdev.Stack).NewTUN // the daemon reads no Net: the overlay ends in the stack
	}
	dev, err := wgdevice.New(o)
	if err != nil {
		return nil, nil, nil, err
	}
	return cm, dev, filter, nil
}

// filterOptions are dataPlane's packet filter options on goos with TUN
// tunName (dataPlane says why injection is on when).
func filterOptions(goos, tunName string, local packetfilter.LocalService, maxFlows int) packetfilter.Options {
	return packetfilter.Options{MaxFlows: maxFlows, LocalService: local, OutboundInject: canForward(goos, tunName) || tunName == wgdevice.Userspace,
		InjectOnDemand: true, MTU: wgdevice.DefaultMTU}
}

// newReconciler is the node core's Reconciler over the device, the OS
// router, the connection manager, the packet filter and the MagicDNS
// resolver (nil: none); its lines are prefixed "reconciler: " here, at
// the wiring, not in the core.
func newReconciler(dev *wgdevice.Device, router osrouter.Router, cm *connmgr.Conn, filter core.PacketFilter, res core.DNS, logger *log.Logger) *core.Reconciler {
	return core.NewReconciler(core.ReconcilerDeps{DataPlane: dev, Router: router, Paths: cm, Filter: filter, DNS: res, Logf: lf.With(logger.Printf, "reconciler: ")})
}

// late holds the device and the packet filter, which dataPlane makes
// after the resolver whose TUN name and answers need them (the resolver
// is the filter's local service). Neither is called before they are set:
// the resolver answers only packets the filter's TUN read.
type late struct {
	dev    *wgdevice.Device
	filter *packetfilter.Filter
	os     *osdns.Configurator // nil: none (magicDNS sets it)
}

// saved is the OS configurator's saved resolvers (none without one).
func (l *late) saved() []netip.Addr {
	if l.os == nil {
		return nil
	}
	return l.os.SavedResolvers()
}

func (l *late) tunName() (string, error) { return l.dev.TUNName() }
func (l *late) inject(p []byte) error    { return l.filter.Inject(p) }
func (l *late) injectOut(p []byte) error { return l.filter.InjectOutbound(p) }
func (l *late) injectWait(ctx context.Context, p []byte) error {
	return l.filter.InjectOutboundWait(ctx, p)
}
func (l *late) holdOutbound() func() { return l.filter.HoldOutbound() }

// newServiceStack is servicestack.New; a test makes it fail.
var newServiceStack = servicestack.New

// inTunnel is the node's in-tunnel TCP stack (servicestack), the packet
// filter's second local service after MagicDNS. It answers through the
// filter l holds once dataPlane made it (nothing reaches the stack
// before: it takes only packets that filter's TUN wrote), waiting for
// room in the filter's outbound queue, and holds the filter's outbound
// path only while it has a listener or connection. Its NIC has the
// tunnel's MTU.
func inTunnel(l *late) (*servicestack.Stack, error) {
	return newServiceStack(servicestack.Options{Inject: l.injectWait, Hold: l.holdOutbound, MTU: wgdevice.DefaultMTU})
}

// withServices is the packet filter port of the reconciler that also
// gives the filter's own addresses to the in-tunnel TCP stack, but only
// while the filter enforces a server's netmap: before the first netmap
// and after Down (the zero, pass-all spec; Down keeps the addresses so
// the tunnel is not re-created) the stack has none, so it takes nothing
// and its connections are aborted (servicestack.SetAddresses).
type withServices struct {
	core.PacketFilter
	svc *servicestack.Stack
}

func (w withServices) SetRules(spec core.FilterSpec, self []netip.Prefix) {
	w.PacketFilter.SetRules(spec, self)
	if !spec.Enforce {
		self = nil
	}
	w.svc.SetAddresses(self)
}

// labEchoConfig is --lab-echo-port, --lab-echo-conns and
// --lab-echo-delay: the lab's in-tunnel TCP service before SSH (plan 8
// phase 1).
type labEchoConfig struct {
	port, conns uint
	delay       time.Duration
}

// check is the flags' usage error ("" when fine): a port fits 16 bits,
// conns and delay need a port, and a static-peer node runs no in-tunnel
// service.
func (e labEchoConfig) check(static bool) string {
	switch {
	case e.port > 65535:
		return fmt.Sprintf("--lab-echo-port %d: want 0 to 65535", e.port)
	case (e.conns > 0 || e.delay != 0) && e.port == 0:
		return "--lab-echo-conns and --lab-echo-delay need --lab-echo-port"
	case e.delay < 0:
		return fmt.Sprintf("--lab-echo-delay %v: negative", e.delay)
	case e.port > 0 && static:
		return "--lab-echo-port: not with --static-peers"
	}
	return ""
}

// start opens the echo's in-tunnel listener on svc (nothing when off), at
// once or, with a delay, later (an error is then logged). The listening
// line says how many parked TUN reads the filter (wakes) has woken so far
// and how many it could not: the first listener on a running macOS utun
// must wake one (packetfilter.HoldOutbound).
func (e labEchoConfig) start(svc *servicestack.Stack, wakes func() packetfilter.WakeStats, logger *log.Logger) error {
	listen := func() error {
		ln, err := svc.Listen(uint16(e.port))
		if err != nil {
			return err
		}
		w := wakes()
		logger.Printf("lab echo: listening on in-tunnel port %d (TUN reads woken %d, wake failures %d)", e.port, w.Woken, w.Failed)
		go labEcho(ln, e.conns, logger)
		return nil
	}
	switch {
	case e.port == 0:
		return nil
	case e.delay > 0:
		time.AfterFunc(e.delay, func() {
			if err := listen(); err != nil {
				logger.Printf("lab echo: %v", err)
			}
		})
		return nil
	}
	return listen()
}

// labEcho serves ln: each connection gets back what it sends, then the
// end of the stream. After conns connections (0: never) the listener is
// closed, so the port's next connection goes on to the OS while the
// accepted ones run on.
func labEcho(ln net.Listener, conns uint, logger *log.Logger) {
	for n := uint(1); ; n++ {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		logger.Printf("lab echo: connection %d from %s", n, c.RemoteAddr())
		if n == conns {
			ln.Close()
			logger.Printf("lab echo: listener closed after %d connections", n)
		}
		go func() {
			defer c.Close()
			k, err := io.Copy(c, c)
			c.(interface{ CloseWrite() error }).CloseWrite() // drop: the copy's error is the one logged
			logger.Printf("lab echo: connection %d from %s: %d bytes echoed (%v)", n, c.RemoteAddr(), k, err)
		}()
	}
}

// recoverDNS and newOSDNS are osdns's; a test fakes them.
var (
	recoverDNS = osdns.Recover
	newOSDNS   = osdns.New
)

// recoverAtStart undoes what a crashed earlier run left on the OS, the
// router's journal first (keepExit: an exit node's blocking table is
// kept, osrouter.Recover), then, with MagicDNS on the OS (tun, the TUN's
// name, not nil), osdns's (rework minor 2:
// DNS goes back to the host's resolvers only once the router dropped the
// LAN throws, so no query reaches a LAN resolver after a kill -9 with
// --exit-node-allow-lan). It returns the router's journal. A journal
// that cannot be read is only logged: the daemon still starts.
func recoverAtStart(stateDir, tunName string, tun func() (string, error), keepExit bool, logger *log.Logger) *osjournal.Journal {
	j := osjournal.Open(stateDir, "osrouter")
	if tunName == wgdevice.Userspace {
		return j // the noop router: nothing on the OS to recover
	}
	if err := recoverOS(context.Background(), j, keepExit, logger.Printf); err != nil {
		logger.Printf("warning: %v", err)
	}
	if tun != nil {
		if err := recoverDNS(context.Background(), dnsOptions(stateDir, tun, logger)); err != nil {
			logger.Printf("warning: %v", err)
		}
	}
	return j
}

// dnsOptions is osdns's options for this host.
func dnsOptions(stateDir string, tun func() (string, error), logger *log.Logger) osdns.Options {
	return osdns.Options{GOOS: runtime.GOOS, StateDir: stateDir, TUNName: tun, Logf: logger.Printf}
}

// magicDNS is the node's MagicDNS resolver (answers go out through
// inject, the packet filter's; an exit node's answers to peers through
// injectOut; its host-resolver sockets are made through hook, when set)
// and its stop, which restores the OS
// resolver configuration at a clean stop. With an OS TUN it points the
// OS resolver configuration at the resolver (recoverAtStart has undone
// what a crashed earlier run left); a userspace node's host has no route
// to the service address, so it gets none. An OS without a configurator
// is only logged.
func magicDNS(tunName, stateDir string, tun func() (string, error), inject, injectOut func([]byte) error, hook *bypass.Hook, osConf **osdns.Configurator, logger *log.Logger) (*dns.Resolver, func()) {
	o := dns.Options{Inject: inject, InjectOut: injectOut, Logf: logger.Printf}
	if hook != nil {
		// An upstream inside the tunnel's routes follows them (tunnelRoutes);
		// any other host resolver stays off an exit node's default routes.
		o.Dial = hook.DialResolver
	}
	if tunName != wgdevice.Userspace {
		switch c, err := newOSDNS(dnsOptions(stateDir, tun, logger)); {
		case err != nil:
			logger.Printf("warning: MagicDNS names resolve only for programs that ask the service address: %v", err)
		default:
			logger.Printf("MagicDNS: the OS resolver is configured through %s", c.Mode())
			o.OS, o.HostResolvers = c, c.HostResolvers
			if osConf != nil {
				*osConf = c
			}
		}
	}
	r := dns.New(o)
	return r, func() { closeLogged(logger, "MagicDNS resolver (restoring the OS resolver configuration)", r) }
}

// routerStopTimeout bounds the removal of the routes and addresses at a
// clean stop.
const routerStopTimeout = 10 * time.Second

// recoverOS, backstopOS and deferredRouter are osrouter's; a test fakes them.
var (
	recoverOS      = osrouter.Recover
	backstopOS     = osrouter.Backstop
	deferredRouter = osrouter.Deferred
)

// osRouter returns this run's router, journaled in j (recoverAtStart's),
// and its stop: the removal of everything it installed (a clean stop
// leaves no route behind). It first runs the router's journal-independent
// backstop (keepExit: an exit node's blocking table is kept). This
// process makes its TUN lazily, at the first data-plane apply, so both
// the backstop and the router's release before it has a TUN do nothing
// while an interface named tunName exists: it is another process's (a
// running lochnessd, which refuses this one the TUN), and so are the
// rule and table 5270 (fix round 3, plan row 191).
func osRouter(j *osjournal.Journal, tunName string, tun func() (string, error), keepExit bool, logger *log.Logger) (osrouter.Router, func()) {
	if tunName != wgdevice.Userspace {
		backstopOS(context.Background(), tunName, keepExit, logger.Printf)
	}
	r := deferredRouter(tunName, tun, j)
	return r, func() {
		ctx, cancel := context.WithTimeout(context.Background(), routerStopTimeout)
		defer cancel()
		if err := r.Close(ctx); err != nil {
			logger.Printf("removing the routes and addresses at stop: %v", err)
		}
	}
}

// keepExit reports whether the node comes up again with an exit node
// chosen (its stored state), so Recover keeps a crashed run's blocking
// table; a state that cannot be read is logged and keeps nothing.
func keepExit(states core.StateStore, logger *log.Logger) bool {
	st, err := states.Load(context.Background())
	if err != nil {
		logger.Printf("warning: reading the state before recovering the routes (an exit node's blocking table is not kept): %v", err)
		return false
	}
	return st.WantRunning && st.ExitNode != ""
}

// serve brings the tunnel up from the static peer file and keeps it up
// until SIGINT or SIGTERM.
func serve(tunName, stateDir, static string, store *keystore.Store, stdout io.Writer, logger *log.Logger) error {
	cm, dev, filter, err := dataPlane(tunName, store, nil, bypassHook(tunName, nil), 0, logger)
	if err != nil {
		return err
	}
	defer closeLogged(logger, "WireGuard device", dev)
	stopStats := logStats(cm.Stats, logger.Printf) // stops before the device closes
	defer stopStats()
	stopFilterStats := logFilterStats(filter.Stats, logger.Printf)
	defer stopFilterStats()
	router, stopRouter := osRouter(recoverAtStart(stateDir, tunName, nil, false, logger), tunName, dev.TUNName, false, logger) // no MagicDNS here
	defer stopRouter()                                                                                                         // before the device closes
	rec := newReconciler(dev, router, cm, filter, nil, logger)
	// Signals are caught before "up" is printed, so whoever waits for that
	// line can always stop us cleanly.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := staticpeers.Apply(ctx, os.DirFS(filepath.Dir(static)), filepath.Base(static), rec, logger.Printf); err != nil {
		return err
	}
	cliflag.Say(stdout, "lochnessd: up: %s, UDP port %d\n", store.NodePublic(), dev.ListenPort())
	<-ctx.Done()
	return nil
}

// daemon runs the control client: the node core's Backend behind the
// local API on socket, until SIGINT or SIGTERM. A node that was up when
// the daemon stopped is brought up again with its stored server, pin and
// addresses (no auth key needed).
func daemon(tunName, stateDir string, local ipc.Options, socket string, maxFlows int, echo labEchoConfig, store *keystore.Store, stdout io.Writer, logger *log.Logger) error {
	states, err := openStates(stateDir)
	if err != nil {
		return err
	}
	defer closeLogged(logger, "state store", states)
	var l late
	osTUN := l.tunName
	if tunName == wgdevice.Userspace {
		osTUN = nil // the host has no route to the service address: no OS DNS configuration
	}
	// Recover first (the router's journal, then osdns's), before the
	// resolver saves the host's resolvers; the journal is this state
	// dir's own, so a second daemon on another state dir undoes nothing
	// of a running one's. The backstop, which is not journal-bound, waits
	// for the TUN (osRouter).
	keep := keepExit(states, logger)
	rj := recoverAtStart(stateDir, tunName, osTUN, keep, logger)
	hook := bypassHook(tunName, l.saved)
	// The link monitor first: the hook has the default interface before
	// any socket is made.
	lm, stopLinks := links(hook, logger)
	defer stopLinks()
	res, stopDNS := magicDNS(tunName, stateDir, l.tunName, l.inject, l.injectOut, hook, &l.os, logger)
	svc, err := inTunnel(&l)
	if err != nil {
		stopDNS()
		return err
	}
	defer closeLogged(logger, "in-tunnel TCP services", svc) // after the backend stops
	cm, dev, filter, err := dataPlane(tunName, store, packetfilter.Chain(res, svc), hook, maxFlows, logger)
	if err != nil {
		stopDNS()
		return err
	}
	l.dev, l.filter = dev, filter
	defer closeLogged(logger, "WireGuard device", dev)
	stopStats := logStats(cm.Stats, logger.Printf) // stops before the device closes
	defer stopStats()
	stopFilterStats := logFilterStats(filter.Stats, logger.Printf)
	defer stopFilterStats()
	// A node coming up again with an exit node chosen kept a crashed
	// run's blocking table (recoverAtStart) until the backend's first
	// apply takes it over (fail closed across the restart).
	router, stopRouter := osRouter(rj, tunName, dev.TUNName, keep, logger)
	router = withTunnelRoutes(router, hook)
	defer stopRouter() // after the backend stops, before the device closes
	defer stopDNS()    // the OS resolver configuration goes before the route to the service address
	auth := &lateAuth{}
	backend := core.NewBackend(core.BackendDeps{
		Identity:   store,
		Rotator:    store, // the same Store connmgr and wgdevice read the node key from
		Control:    control.New(control.Options{Machine: store.MachinePrivate(), Dial: hookDial(hook), Logf: logger.Printf}),
		State:      states,
		Endpoints:  cm,
		Reconciler: newReconciler(dev, router, cm, withServices{filter, svc}, res, logger),
		Paths:      cm,
		Links:      lm,
		Clock:      clock.Real{},
		Random:     rand.Reader,
		Logf:       lf.With(logger.Printf, "backend: "),
		Hostname:   os.Hostname, // a node given no name and with none stored
		// Forwarding (subnet routes) is Linux-only and needs a real TUN:
		// the userspace netstack has no OS interface to forward from.
		SubnetRouter: canForward(runtime.GOOS, tunName),
		SSH:          sshDeps(states, tunName, stateDir, svc, auth, logger),
	})
	auth.SSHAuthorizer = backend
	defer backend.Close() // before the device closes
	if err := backend.RestoreSSH(context.Background()); err != nil {
		logger.Printf("warning: %v (SSH stays off until lochness up loads them)", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	st, err := states.Load(ctx)
	if err != nil {
		return err
	}
	local.FilterStats = filterStatus(filter.Stats)
	if err := echo.start(svc, filter.WakeStats, logger); err != nil {
		return err
	}
	ln, err := ipc.Listen(socket, local)
	if err != nil {
		return err
	}
	defer closeLogged(logger, "local API socket", ln)
	cliflag.Say(stdout, "lochnessd: listening on %s, node key %s\n", socket, store.NodePublic())
	if st.WantRunning {
		go func() {
			logger.Printf("bringing the node up again on %s", st.ServerURL)
			if err := backend.Up(ctx, core.Prefs{}); err != nil {
				logger.Printf("up: %v", err)
			}
		}()
	}
	return ipc.Serve(ctx, ln, backend, local)
}
