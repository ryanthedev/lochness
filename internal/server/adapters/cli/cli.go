package cli

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"tailscale.com/types/key"

	kclock "github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/cliflag"
	"github.com/ryanthedev/lochness/internal/platform/clock"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
	"github.com/ryanthedev/lochness/internal/server/core"
)

// Files in the state directory.
const (
	DBFile      = "lochness.db"
	KeyFile     = "server.key"
	DERPKeyFile = "derp.key" // the DERP relay's key (created by serve too, for older state directories)
)

// DefaultExpiry is the lifetime of a pre-auth key without --expiry.
const DefaultExpiry = 24 * time.Hour

// serve defaults.
const (
	DefaultListen    = ":8080"
	DefaultPerIPRate = 10 // requests per second per source on /key, /control and /derp
	DefaultMaxConns  = 1000
	// DefaultMaxStreams leaves DefaultMaxConns room for register and
	// one-shot map calls next to the nodes' long-lived map streams.
	DefaultMaxStreams = 900
	// DefaultDERPRegion is the DERP region ID advertised in netmaps
	// (Tailscale's convention leaves IDs from 900 for custom regions).
	DefaultDERPRegion     = 900
	DefaultDERPRegionCode = "lochness"
	// DefaultSTUNPort is the UDP port of the STUN responder (the IANA STUN
	// port), advertised in the DERP map.
	DefaultSTUNPort = 3478
)

// Deps are what cmd/lochness-server injects. OpenStore must create the
// database when it is missing; LoadKey and LoadDERPKey must create the
// key file when it is missing (cli calls each only after checking what
// exists). Serve runs the network API for the serve command until ctx is
// done. NewRelay starts the serve command's DERP relay on k, asking admit
// for every client and holding at most maxConns client connections (0 =
// no cap; serve passes --max-conns, a pool separate from control's).
type Deps struct {
	OpenStore func(path string) (core.Store, error)
	// OpenStoreCurrent opens an existing database without changing it:
	// one of another schema version than this binary's is an error, not
	// migrated (policy check --state, which a live server's admin may run
	// with a newer binary).
	OpenStoreCurrent func(path string) (core.Store, error)
	LoadKey          func(path string) (key.MachinePrivate, error)
	LoadDERPKey      func(path string) (key.NodePrivate, error)
	NewRelay         func(k key.NodePrivate, admit func(context.Context, keys.NodePublic) bool, maxConns int, logf func(string, ...any)) (Relay, error)
	// ListenSTUN starts the serve command's STUN responder on addr (an
	// invalid address = every address; port 0 = any free port); nil = no
	// responder, and the DERP map advertises no STUN port.
	ListenSTUN func(addr netip.AddrPort, logf func(string, ...any)) (STUN, error)
	Serve      func(ctx context.Context, cfg ServeConfig) error
	Clock      kclock.Clock // nil = the wall clock
	Random     core.Random  // nil = crypto/rand
	// Stat and Lstat look at the state directory and its files; nil =
	// os.Stat and os.Lstat.
	Stat, Lstat func(name string) (fs.FileInfo, error)
	// ParseAdminAddr parses an admin API address (unix:PATH or a loopback
	// HOST:PORT; with withTLS, any IP literal HOST:PORT too) into a network
	// ("unix", "tcp", or "tls" for one served over TLS) and an address
	// (adminapi.ParseListenAddr). nil = no admin API: serve starts none
	// and --admin-url is refused.
	ParseAdminAddr func(s string, withTLS bool) (network, address string, err error)
	// LinkAccept is link accept's side of an invite (linkapi.Link.Accept
	// with key k as the link key and allowPrivate as its dial guard
	// switch); nil = link accept is unavailable.
	LinkAccept func(ctx context.Context, k key.MachinePrivate, allowPrivate bool, inv wire.LinkInvite, req wire.LinkAcceptRequest) (wire.LinkAcceptResponse, error)
	// Stdin is what link accept - reads the code from (nil = os.Stdin).
	Stdin io.Reader
}

// Relay is the embedded DERP relay (derprelay.Relay): the core evicts
// through it and hands it the link relay view, Serve mounts its Handler
// at /derp and gives it to the link channel (plan 7 Phase 4), and serve
// closes it after Serve returns. Counters are its counters by name, for
// the stats line.
type Relay interface {
	core.RelayEvictor
	core.LinkRelay
	Handler() http.Handler
	Counters() map[string]uint64
	Close() error
}

// STUN is the STUN responder (stunserver.Server); serve closes it after
// Serve returns. Counters are its counters by name, for the stats line.
type STUN interface {
	LocalAddr() netip.AddrPort
	Counters() map[string]uint64
	Close() error
}

// ServeConfig is what the serve command hands to Deps.Serve. Serve calls
// Ready with the address it listens on before it serves anything; ctx is
// cancelled by SIGINT or SIGTERM.
type ServeConfig struct {
	Listen    string // TCP host:port
	Core      *core.Service
	Key       key.MachinePrivate
	PerIPRate float64      // 0 = no rate limit
	MaxConns  int          // 0 = no cap
	DERP      http.Handler // the relay, to mount at /derp
	// LinkRelay is the relay's link forwarding, for the link channel.
	LinkRelay core.LinkRelay
	Logf      func(format string, args ...any)
	Ready     func(addr string)
	// OnCounters takes the control API's counters by name (httpapi's
	// Counters), for the stats line; Serve calls it once, before Ready.
	// serve always sets it.
	OnCounters func(counters func() map[string]uint64)
	// OnLinkCounters takes the link channel's counters by name (linkapi's
	// Counters) the same way; serve always sets it.
	OnLinkCounters func(counters func() map[string]uint64)
	// AdminNetwork and AdminAddress are where Serve runs the admin API
	// (from Deps.ParseAdminAddr); AdminNetwork "" = no admin API.
	AdminNetwork, AdminAddress string
	// TLSCert and TLSKey are the PEM files of serve --tls-cert and
	// --tls-key: "" = plain HTTP. Serve loads them before it binds
	// anything and reloads them when they change.
	TLSCert, TLSKey string
	// LinkAllowPrivate is serve --link-allow-private: the link dialers may
	// connect to non-public addresses.
	LinkAllowPrivate bool
}

// DefaultStateDir returns the state directory used without --state.
func DefaultStateDir(goos string) string {
	if goos == "darwin" {
		return "/Library/lochness-server"
	}
	return "/var/lib/lochness-server"
}

// command is one subcommand. Its flags are --state plus what flags adds.
type command struct {
	path  string // "nodes delete"
	args  string // positional synopsis
	nargs int
	help  string
	flags func(*flag.FlagSet, *opts)
	run   func(*runner, *opts) error
}

// opts are the parsed flags and arguments of a command.
type opts struct {
	state       string
	stateSet    bool // --state was given (not the default)
	reusable    bool
	ephemeral   bool
	expiry      time.Duration
	listen      string
	perIPRate   float64
	maxConns    int
	maxStreams  int
	linkImports int
	derpHost    string
	derpPort    uint
	derpRegion  int
	derpCode    string
	stunPort    uint
	ipv4Pool    netip.Prefix
	dnsAddr     netip.Addr
	dnsSuffix   string
	keyExpiry   time.Duration
	ephGrace    time.Duration
	adminListen string
	adminURL    string
	tlsCert     string
	tlsKey      string
	adminCA     string
	apiKeyFile  string
	tags        string
	telNode     string
	telKind     string
	telSince    string
	telLimit    int
	asJSON      bool
	// link commands (links.go)
	peerKey, peerURL, peerPrefix           string
	linkSrc, linkDst, linkPorts, linkProto string
	linkName, confirmKey                   string
	allowPrivate                           bool
	linkTTL                                time.Duration
	args                                   []string
}

// adminFlags are the flags of the commands that can run through a
// running server's admin API instead of the --state database.
func adminFlags(fs *flag.FlagSet, o *opts) {
	fs.StringVar(&o.adminURL, "admin-url", "", "run through a server's admin API at `URL` (unix:PATH, http://127.0.0.1:PORT, or https://HOST:PORT when it serves TLS) instead of the --state database")
	fs.StringVar(&o.apiKeyFile, "api-key-file", "", "read the admin API key for --admin-url from `PATH` (chmod 600; lochness-server apikey create)")
	fs.StringVar(&o.adminCA, "tls-ca", "", "verify an https:// --admin-url against the CA certificates (PEM) in `FILE` instead of the system roots")
}

// withAdminFlags is adminFlags plus more.
func withAdminFlags(more func(*flag.FlagSet, *opts)) func(*flag.FlagSet, *opts) {
	return func(fs *flag.FlagSet, o *opts) {
		adminFlags(fs, o)
		more(fs, o)
	}
}

var commands = append([]command{
	{path: "init", help: "create the state directory: database and server key (refuses an initialized one)", flags: func(fs *flag.FlagSet, o *opts) {
		fs.TextVar(&o.ipv4Pool, "ipv4-pool", core.DefaultIPv4Pool, fmt.Sprintf("overlay IPv4 `CIDR` node addresses come from, written as its network address, /%d to /%d, outside the special-purpose ranges; stored at init and never changed", core.MinIPv4PoolBits, core.MaxIPv4PoolBits))
		fs.TextVar(&o.dnsAddr, "dns-addr", netip.Addr{}, "IPv4 `ADDR` where nodes answer MagicDNS queries; inside the pool it is never given to a node; default the pool's highest host address (a /30 pool gets none: MagicDNS off); stored at init and never changed")
		fs.StringVar(&o.dnsSuffix, "dns-suffix", core.DefaultDNSSuffix, "MagicDNS domain `NAME`: nodes are NAME's subdomains (node.NAME); stored at init")
	}, run: (*runner).init},
	{path: "key", help: "print the server's public machine key", run: (*runner).key},
	{path: "preauthkey create", help: "create a pre-auth key and print it (shown only once)", flags: withAdminFlags(func(fs *flag.FlagSet, o *opts) {
		fs.BoolVar(&o.reusable, "reusable", false, "the key can register any number of nodes until it expires")
		fs.BoolVar(&o.ephemeral, "ephemeral", false, "nodes registered with the key are ephemeral (deleted once offline for the server's --ephemeral-grace)")
		fs.DurationVar(&o.expiry, "expiry", DefaultExpiry, "how long the key is valid")
		fs.StringVar(&o.tags, "tags", "", "ACL `TAGS` (tag:NAME,...) of the nodes the key registers; a node re-registering with a tagged key takes its tags")
	}), run: (*runner).createKey},
	{path: "preauthkey list", help: "list pre-auth keys (IDs only; secrets are not stored)", flags: adminFlags, run: (*runner).listKeys},
	{path: "nodes list", help: "list registered nodes", flags: adminFlags, run: (*runner).listNodes},
	{path: "nodes delete", args: "ID", nargs: 1, help: "delete a node; its machine needs a pre-auth key to register again", flags: adminFlags, run: (*runner).deleteNode},
	{path: "nodes expire", args: "ID", nargs: 1, help: "expire a node's key now: it drops out of every netmap until it re-authenticates (lochness up --force-reauth)", flags: adminFlags, run: (*runner).expireNode},
	{path: "nodes set-expiry", args: "ID WHEN", nargs: 2, help: "set when a node's key expires: a duration from now (720h), an RFC 3339 time, or never", flags: adminFlags, run: (*runner).setExpiry},
	{path: "nodes set-tags", args: "ID TAGS", nargs: 2, help: "set a node's ACL tags: tag:NAME,... (\"\" for none)", flags: adminFlags, run: (*runner).setTags},
	{path: "routes list", help: "list the subnet routes nodes advertise, with their state (refused routes show why; they are never approvable)", flags: adminFlags, run: (*runner).listRoutes},
	{path: "routes approve", args: "ID ROUTES", nargs: 2, help: "approve routes the node advertises (PREFIX,...): peers with --accept-routes then reach them through it", flags: adminFlags, run: (*runner).approveRoutes},
	{path: "routes revoke", args: "ID ROUTES", nargs: 2, help: "withdraw the approval of routes (PREFIX,...): peers stop routing them with the next netmap", flags: adminFlags, run: (*runner).revokeRoutes},
	{path: "policy get", help: "print the ACL policy as it was set (none set: every node may reach every other)", flags: adminFlags, run: (*runner).getPolicy},
	{path: "policy set", args: "FILE", nargs: 1, help: "make the ACL policy document in FILE the policy; a refused one leaves the old in force", flags: adminFlags, run: (*runner).setPolicy},
	{path: "policy check", args: "FILE", nargs: 1, help: "check the ACL policy document in FILE without setting it (no --state needed; with --state, also against its links)", flags: adminFlags, run: (*runner).checkPolicy},
	{path: "telemetry", help: "list stored node telemetry events (newest first)", flags: withAdminFlags(func(fs *flag.FlagSet, o *opts) {
		fs.StringVar(&o.telNode, "node", "", "filter to one node by `NAME` or decimal ID")
		fs.StringVar(&o.telKind, "kind", "", "filter to one event `KIND` (e.g. wake, link_change, health)")
		fs.StringVar(&o.telSince, "since", "", "include only events at or after `WHEN`: a duration ago (24h) or an RFC 3339 time")
		fs.IntVar(&o.telLimit, "limit", 0, "maximum number of events to show (0 = server default 200, max 1000)")
		fs.BoolVar(&o.asJSON, "json", false, "print events as JSON instead of a table")
	}), run: (*runner).listTelemetry},
	{path: "apikey create", help: "create an admin API key and print it (shown only once)", run: (*runner).createAPIKey},
	{path: "apikey list", help: "list admin API keys (IDs only; secrets are not stored)", run: (*runner).listAPIKeys},
	{path: "apikey revoke", args: "ID", nargs: 1, help: "revoke an admin API key", run: (*runner).revokeAPIKey},
	{path: "serve", help: "run the coordination server until SIGINT or SIGTERM", flags: func(fs *flag.FlagSet, o *opts) {
		fs.StringVar(&o.listen, "listen", DefaultListen, "TCP `ADDR` (host:port) to serve the control API and the DERP relay on; with no specific host (\":8080\", 0.0.0.0, ::) --derp-host is required")
		fs.Float64Var(&o.perIPRate, "per-ip-rate", DefaultPerIPRate, "requests per second per source IP (IPv6: per /64) on /key, /control and /derp; 0 = no limit")
		fs.IntVar(&o.maxConns, "max-conns", DefaultMaxConns, "concurrent control connections, map streams included, and, as a separate pool, concurrent DERP relay connections; 0 = no cap")
		fs.IntVar(&o.maxStreams, "max-streams", DefaultMaxStreams, "concurrent map streams (one per node); 0 = no cap; must be below --max-conns when both are set")
		fs.StringVar(&o.derpHost, "derp-host", "", "`HOST` (name or IP) nodes dial for the DERP relay at /derp; default: the --listen host; required when that is empty or unspecified (0.0.0.0, ::)")
		fs.UintVar(&o.derpPort, "derp-port", 0, "TCP `PORT` nodes dial for the DERP relay; 0 = the port serve listens on")
		fs.IntVar(&o.derpRegion, "derp-region-id", DefaultDERPRegion, "DERP region `ID` advertised in netmaps")
		fs.StringVar(&o.derpCode, "derp-region-code", DefaultDERPRegionCode, "DERP region `CODE` (short name) advertised in netmaps")
		fs.UintVar(&o.stunPort, "stun-port", DefaultSTUNPort, "UDP `PORT` of the STUN responder, on the --listen host (every address if that is not an IP), advertised with the DERP relay; 0 = any free port")
		fs.DurationVar(&o.keyExpiry, "key-expiry", core.DefaultKeyExpiry, "how long a node key stays valid after it is registered or rotated; 0 = keys never expire")
		fs.DurationVar(&o.ephGrace, "ephemeral-grace", core.DefaultEphemeralGrace, "how long an ephemeral node may stay offline before it is deleted")
		fs.IntVar(&o.linkImports, "link-max-imports", core.DefaultLinkMaxImports, fmt.Sprintf("nodes one link may import, 1 to %d; a larger snapshot from the linked server is refused whole (a netmap carries at most %d imported peers over all links)", wire.MaxLinkNodes, core.DefaultLinkMaxPeers))
		fs.DurationVar(&o.linkTTL, "link-stale-ttl", core.DefaultLinkStaleTTL, fmt.Sprintf("how long a linked server that cannot be reached keeps its nodes here, from its last contact, 1s to %v (an unlink drops them at once)", core.MaxLinkStaleTTL))
		fs.BoolVar(&o.allowPrivate, "link-allow-private", false, "let linked servers' URLs lead to loopback, private, link-local or shared addresses (refused otherwise, at accept and at every dial): for labs and LAN-only links")
		fs.StringVar(&o.adminListen, "admin-listen", "", "`ADDR` of the admin API: unix:PATH or a loopback HOST:PORT; with --tls-cert also any IP HOST:PORT, served over TLS; default unix:<state>/"+AdminSocket+"; off = none")
		fs.StringVar(&o.tlsCert, "tls-cert", "", "serve HTTPS (control, DERP) with the certificate chain (PEM) in `FILE`, reloaded when the file changes; needs --tls-key; the DERP relay is then advertised as https")
		fs.StringVar(&o.tlsKey, "tls-key", "", "the private key (PEM) of --tls-cert, in `FILE`")
	}, run: (*runner).serve},
}, linkCommands...)

func topUsage() string {
	var b strings.Builder
	b.WriteString("usage: lochness-server <command> [flags]\n\nThe lochness coordination server.\n\nCommands:\n")
	for _, c := range commands {
		fmt.Fprintf(&b, "  %-22s %s\n", strings.TrimSpace(c.path+" "+c.args), c.help)
	}
	b.WriteString("\nEvery command takes --state DIR (default " + DefaultStateDir(runtime.GOOS) + ").\n" +
		"\"lochness-server <command> --help\" shows its flags. Exit codes: 0 done, 1 error, 2 usage error.\n")
	return b.String()
}

// prog prefixes the usage mistakes and failures.
const prog = "lochness-server"

type runner struct {
	stdout, stderr io.Writer
	deps           Deps
}

// Run runs the lochness-server command line and returns the exit code.
func Run(args []string, stdout, stderr io.Writer, deps Deps) int {
	if deps.Clock == nil {
		deps.Clock = clock.Real{}
	}
	if deps.Random == nil {
		deps.Random = rand.Reader
	}
	if deps.Stat == nil {
		deps.Stat = os.Stat
	}
	if deps.Lstat == nil {
		deps.Lstat = os.Lstat
	}
	if deps.Stdin == nil {
		deps.Stdin = os.Stdin
	}
	r := &runner{stdout: stdout, stderr: stderr, deps: deps}

	top := flag.NewFlagSet("lochness-server", flag.ContinueOnError)
	if code, ok := cliflag.Parse(top, args, prog, topUsage(), stdout, stderr); !ok {
		return code
	}
	rest := top.Args()
	if len(rest) == 0 {
		return r.usage("missing command", topUsage())
	}
	c, n := lookup(rest)
	if c == nil {
		return r.usage(fmt.Sprintf("unknown argument %q (not a command)", strings.Join(rest[:min(len(rest), 2)], " ")), topUsage())
	}
	o := &opts{}
	fs := flag.NewFlagSet("lochness-server "+c.path, flag.ContinueOnError)
	fs.StringVar(&o.state, "state", DefaultStateDir(runtime.GOOS), "state `DIR` holding the database and server key")
	if c.flags != nil {
		c.flags(fs, o)
	}
	cmdUsage := fmt.Sprintf("usage: lochness-server %s [flags] %s\n\n%s\n\nFlags:\n", c.path, c.args, c.help)
	// Flags may come before or after the positional arguments.
	for args := rest[n:]; ; args = fs.Args()[1:] {
		if code, ok := cliflag.Parse(fs, args, prog, cmdUsage, stdout, stderr); !ok {
			return code
		}
		if fs.NArg() == 0 {
			break
		}
		o.args = append(o.args, fs.Arg(0))
	}
	fs.Visit(func(f *flag.Flag) { o.stateSet = o.stateSet || f.Name == "state" })
	if len(o.args) != c.nargs {
		return r.usage(fmt.Sprintf("%s takes %d argument(s), got %d", c.path, c.nargs, len(o.args)), cmdUsage)
	}
	err := c.run(r, o)
	var ue cliflag.UsageError
	if errors.As(err, &ue) {
		return r.usage(ue.Msg, cmdUsage)
	}
	if err != nil {
		cliflag.Say(stderr, "%s: %s: %v\n", prog, c.path, err)
	}
	return cliflag.ExitCode(err)
}

// lookup finds the command named by the first one or two words of args
// and returns it with the number of words used.
func lookup(args []string) (*command, int) {
	for i := range commands {
		words := strings.Fields(commands[i].path)
		if len(args) >= len(words) && strings.Join(args[:len(words)], " ") == commands[i].path {
			return &commands[i], len(words)
		}
	}
	return nil, 0
}

// usage prints a usage mistake that is not a bad flag: the message and
// the usage, without the flag defaults (exit 2).
func (r *runner) usage(msg, usage string) int {
	cliflag.Say(r.stderr, "%s: %s\n%s", prog, msg, usage)
	return 2
}

func (r *runner) init(o *opts) error {
	// Checked before anything is created, so that a bad pool leaves no
	// half-initialized state behind.
	if err := core.ValidateIPv4Pool(o.ipv4Pool); err != nil {
		return cliflag.UsageError{Msg: "--ipv4-pool: " + err.Error()}
	}
	if o.dnsAddr.IsValid() {
		if err := core.ValidateDNSAddr(o.dnsAddr, o.ipv4Pool); err != nil {
			return cliflag.UsageError{Msg: "--dns-addr: " + err.Error()}
		}
	}
	if err := core.ValidateDNSSuffix(o.dnsSuffix); err != nil {
		return cliflag.UsageError{Msg: "--dns-suffix: " + err.Error()}
	}
	fi, err := r.deps.Stat(o.state)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := os.MkdirAll(o.state, 0o700); err != nil {
			return err
		}
	case err != nil:
		return checkErr(o.state, err)
	case !fi.IsDir():
		return fmt.Errorf("%s is not a directory", o.state)
	case fi.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("state directory %s is writable by group or others (mode %v): chmod 700 %s", o.state, fi.Mode().Perm(), o.state)
	}
	for _, f := range []string{KeyFile, DBFile, DERPKeyFile} {
		p := filepath.Join(o.state, f)
		switch _, err := r.deps.Lstat(p); {
		case err == nil:
			return fmt.Errorf("%s is already initialized (%s exists); refusing to touch it", o.state, f)
		case !errors.Is(err, fs.ErrNotExist):
			return checkErr(p, err)
		}
	}
	k, err := r.deps.LoadKey(filepath.Join(o.state, KeyFile))
	if err != nil {
		return err
	}
	if _, err := r.deps.LoadDERPKey(filepath.Join(o.state, DERPKeyFile)); err != nil {
		return err
	}
	var pool core.Pool
	err = r.withService(o.state, core.Deps{IPv4Pool: o.ipv4Pool, DNSAddr: o.dnsAddr, DNSSuffix: o.dnsSuffix}, func(s *core.Service) (err error) {
		pool, err = s.Init(context.Background())
		return err
	})
	if err != nil {
		return err
	}
	if w := core.PoolWarning(pool.IPv4); w != "" {
		cliflag.Say(r.stderr, "%s: warning: %s\n", prog, w)
	}
	if !pool.DNSAddr.IsValid() {
		cliflag.Say(r.stderr, "%s: MagicDNS is off: a /30 pool has no host address to spare; init with --dns-addr ADDR (one of its two hosts, or an address outside it) to turn it on\n", prog)
	}
	if _, err := fmt.Fprintf(r.stdout, "initialized %s\nserver key: %s\n%s\n", o.state, tskey.FromMachine(k.Public()), core.DNSSummary(pool)); err != nil {
		return fmt.Errorf("printing the result (%s is initialized): %w", o.state, err)
	}
	return nil
}

// initialized requires both state files, so that no command but init ever
// creates a database or a server key. Only a missing file means "not
// initialized"; any other failure to look is reported as such.
func (r *runner) initialized(state string) error {
	for _, f := range []string{KeyFile, DBFile} {
		p := filepath.Join(state, f)
		_, err := r.deps.Stat(p)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return fmt.Errorf("%s is not initialized (%v): run lochness-server init --state %s", state, err, state)
		case err != nil:
			return checkErr(p, err)
		}
	}
	return nil
}

// checkErr is a failure, other than not-exist, to look at path in the
// state directory.
func checkErr(path string, err error) error {
	if errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("checking %s: %w (run as root or as the state directory's owner)", path, err)
	}
	return fmt.Errorf("checking %s: %w", path, err)
}

func (r *runner) key(o *opts) error {
	if err := r.initialized(o.state); err != nil {
		return err
	}
	k, err := r.deps.LoadKey(filepath.Join(o.state, KeyFile))
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(r.stdout, tskey.FromMachine(k.Public())); err != nil {
		return fmt.Errorf("printing the server key: %w", err)
	}
	return nil
}

// withService opens the store, runs fn on a Service over it (d with the
// store, clock and randomness filled in), and closes the store.
func (r *runner) withService(state string, d core.Deps, fn func(*core.Service) error) error {
	return r.withStore(r.deps.OpenStore, state, d, fn)
}

// withStore is withService with the store opened by open.
func (r *runner) withStore(open func(string) (core.Store, error), state string, d core.Deps, fn func(*core.Service) error) error {
	st, err := open(filepath.Join(state, DBFile))
	if err != nil {
		return err
	}
	d.Store, d.Clock, d.Random = st, r.deps.Clock, r.deps.Random
	return errors.Join(fn(core.New(d)), st.Close())
}

// service is withService for commands that need an initialized state.
func (r *runner) service(state string, fn func(*core.Service) error) error {
	if err := r.initialized(state); err != nil {
		return err
	}
	return r.withService(state, core.Deps{}, fn)
}

// readService is service on a store opened by OpenStoreCurrent: a check
// that leaves the database as it is.
func (r *runner) readService(state string, fn func(*core.Service) error) error {
	if err := r.initialized(state); err != nil {
		return err
	}
	return r.withStore(r.deps.OpenStoreCurrent, state, core.Deps{}, fn)
}

// serve runs Deps.Serve on the initialized state until SIGINT or SIGTERM,
// next to the core's background work (Service.Run: the stream hub's
// timers and the generation poll that turns other processes' admin writes
// into stream closes and pushes). The store is closed only after both
// have returned. While Serve runs, every statsEvery it logs the counters
// of the control API, the hub, the relay and the STUN responder that
// changed (statsLine), when a failure- or refusal-class one is among them
// (failureChanged).
func (r *runner) serve(o *opts) error {
	if !(o.perIPRate >= 0) || math.IsInf(o.perIPRate, 1) {
		return cliflag.UsageError{Msg: fmt.Sprintf("--per-ip-rate must be a finite number >= 0, got %v", o.perIPRate)}
	}
	switch {
	case o.maxConns < 0:
		return cliflag.UsageError{Msg: fmt.Sprintf("--max-conns must be >= 0, got %d", o.maxConns)}
	case o.maxStreams < 0:
		return cliflag.UsageError{Msg: fmt.Sprintf("--max-streams must be >= 0, got %d", o.maxStreams)}
	case o.maxConns > 0 && o.maxStreams > 0 && o.maxConns <= o.maxStreams:
		return cliflag.UsageError{Msg: fmt.Sprintf("--max-conns (%d) must be above --max-streams (%d), so that registrations and endpoint updates still get a connection when every stream slot is taken",
			o.maxConns, o.maxStreams)}
	case o.derpPort > math.MaxUint16:
		return cliflag.UsageError{Msg: fmt.Sprintf("--derp-port must be at most %d, got %d", math.MaxUint16, o.derpPort)}
	case o.stunPort > math.MaxUint16:
		return cliflag.UsageError{Msg: fmt.Sprintf("--stun-port must be at most %d, got %d", math.MaxUint16, o.stunPort)}
	case o.keyExpiry < 0:
		return cliflag.UsageError{Msg: fmt.Sprintf("--key-expiry must be >= 0, got %v", o.keyExpiry)}
	case o.ephGrace <= 0:
		return cliflag.UsageError{Msg: fmt.Sprintf("--ephemeral-grace must be positive, got %v", o.ephGrace)}
	case o.linkImports < 1 || o.linkImports > wire.MaxLinkNodes:
		return cliflag.UsageError{Msg: fmt.Sprintf("--link-max-imports must be 1 to %d, got %d", wire.MaxLinkNodes, o.linkImports)}
	case o.linkTTL < time.Second || o.linkTTL > core.MaxLinkStaleTTL:
		return cliflag.UsageError{Msg: fmt.Sprintf("--link-stale-ttl must be 1s to %v, got %v", core.MaxLinkStaleTTL, o.linkTTL)}
	case (o.tlsCert == "") != (o.tlsKey == ""):
		return cliflag.UsageError{Msg: "--tls-cert and --tls-key go together"}
	}
	if err := relayHostErr(o); err != nil {
		return err
	}
	// Refused before anything binds (the t30 shape): API keys must not
	// cross a network in clear.
	var adminNet, adminAddr string
	if o.adminListen != "off" && r.deps.ParseAdminAddr != nil {
		var err error
		adminNet, adminAddr, err = r.deps.ParseAdminAddr(cmp.Or(o.adminListen, "unix:"+filepath.Join(o.state, AdminSocket)), o.tlsCert != "")
		if err != nil {
			return cliflag.UsageError{Msg: "--admin-listen: " + err.Error()}
		}
	}
	// The relay's own fields are checked now, with a stand-in key and
	// address, so a bad flag fails before anything starts.
	if err := derpMap(o, "192.0.2.1:1", keys.NodePublicFromRaw32([32]byte{1}), 1).Validate(); err != nil {
		return cliflag.UsageError{Msg: fmt.Sprintf("DERP flags: %v", err)}
	}
	if err := r.initialized(o.state); err != nil {
		return err
	}
	k, err := r.deps.LoadKey(filepath.Join(o.state, KeyFile))
	if err != nil {
		return err
	}
	dk, err := r.deps.LoadDERPKey(filepath.Join(o.state, DERPKeyFile))
	if err != nil {
		return err
	}
	logger := log.New(r.stderr, "lochness-server: ", log.LstdFlags)
	// Signals are caught before Ready prints "serving", so whoever waits
	// for that line can always stop the server cleanly.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// The relay asks the core, which evicts through the relay: admit is
	// bound to the core once it exists, before anything is served.
	var svc *core.Service
	relay, err := r.deps.NewRelay(dk, func(ctx context.Context, k keys.NodePublic) bool { return svc.AdmitRelayClient(ctx, k) }, o.maxConns, logger.Printf)
	if err != nil {
		return err
	}
	defer lf.Close(logger.Printf, "DERP relay", relay) // also when the store cannot be opened
	var (
		stun     STUN
		stunPort uint16
	)
	if r.deps.ListenSTUN != nil {
		if stun, err = r.deps.ListenSTUN(stunAddr(o), logger.Printf); err != nil {
			return err
		}
		defer lf.Close(logger.Printf, "STUN responder", stun)
		stunPort = stun.LocalAddr().Port()
	}
	// No imported node may hold the server's or the relay's key.
	reserved := [][32]byte{tskey.FromMachine(k.Public()).Raw32(), dk.Public().Raw32()}
	d := core.Deps{Logf: logger.Printf, Hub: core.HubConfig{MaxStreams: o.maxStreams}, Relay: relay, LinkRelay: relay, KeyExpiry: o.keyExpiry, EphemeralGrace: o.ephGrace,
		ReservedKeys: reserved, LinkMaxImports: o.linkImports, LinkStaleTTL: o.linkTTL, LinkAllowPrivate: o.allowPrivate}
	return r.withService(o.state, d, func(s *core.Service) error {
		svc = s
		pool, err := s.EnsureDNS(ctx)
		if err != nil {
			return err
		}
		if err := core.ValidateIPv4Pool(pool.IPv4); err != nil && pool.IPv4.IsValid() {
			logger.Printf("warning: the stored pool is no longer accepted (%v); it keeps working, but a new lochness-server init --ipv4-pool with another pool is the fix", err)
		}
		logger.Printf("%s", core.DNSSummary(pool))
		// Closed after Serve and Run return and before the store closes:
		// it drops every relay client.
		defer lf.Close(logger.Printf, "DERP relay", relay)
		runCtx, stopRun := context.WithCancel(ctx)
		ran := make(chan struct{})
		go func() {
			defer close(ran)
			s.Run(runCtx)
		}()
		defer func() {
			stopRun()
			<-ran
		}()
		// Stopped first, as Serve returns: no stats line after serve.
		stats := startStats(r.deps.Clock, logger.Printf)
		defer stats.stop()
		stats.add("hub.", func() map[string]uint64 { return hubCounters(s.HubStats()) })
		stats.add("derp.", relay.Counters)
		if stun != nil {
			stats.add("stun.", stun.Counters)
		}
		return r.deps.Serve(ctx, ServeConfig{
			Listen: o.listen, Core: s, Key: k, PerIPRate: o.perIPRate, MaxConns: o.maxConns, DERP: relay.Handler(), LinkRelay: relay,
			Logf: logger.Printf, AdminNetwork: adminNet, AdminAddress: adminAddr, TLSCert: o.tlsCert, TLSKey: o.tlsKey, LinkAllowPrivate: o.allowPrivate,
			OnCounters:     func(counters func() map[string]uint64) { stats.add("control.", counters) },
			OnLinkCounters: func(counters func() map[string]uint64) { stats.add("link.", counters) },
			Ready: func(addr string) {
				m := derpMap(o, addr, tskey.FromNode(dk.Public()), stunPort)
				if m.IsZero() { // a --listen name that bound a wildcard
					logger.Printf("warning: no DERP relay is advertised: --listen %s bound %s, which nodes cannot dial; pass --derp-host", o.listen, addr)
				}
				s.SetDERPMap(m)
				cliflag.Say(r.stdout, "lochness-server: serving on %s, server key %s\n", addr, tskey.FromMachine(k.Public()))
			},
		})
	})
}

// stunAddr is where the STUN responder listens: the --listen host when it
// is an IP, else every address, on --stun-port.
func stunAddr(o *opts) netip.AddrPort {
	host, _, _ := net.SplitHostPort(o.listen) // drop: a --listen that does not split listens on every address, as documented above
	ip, _ := netip.ParseAddr(host)            // drop: a host that is not an IP listens on every address, as documented above
	return netip.AddrPortFrom(ip, uint16(o.stunPort))
}

// relayHostErr refuses, as a usage error, flags that leave nodes no host
// to dial for the DERP relay: a --derp-host that is an unspecified IP, or
// no --derp-host with a --listen host that is empty or unspecified
// (":8080", 0.0.0.0, ::). serve never guesses one (os.Hostname or an
// interface address may not be reachable from the nodes). A --listen that
// does not split is left to the listener to refuse.
func relayHostErr(o *opts) error {
	if o.derpHost != "" {
		if dialable(o.derpHost) {
			return nil
		}
		return cliflag.UsageError{Msg: fmt.Sprintf("--derp-host %s is not an address nodes can dial; pass a specific host name or IP", o.derpHost)}
	}
	if host, _, err := net.SplitHostPort(o.listen); err != nil || dialable(host) {
		return nil
	}
	return cliflag.UsageError{Msg: fmt.Sprintf("--listen %s has no specific host, so nodes cannot be told where the DERP relay is; pass --derp-host HOST", o.listen)}
}

// dialable reports whether host names a machine: it is not empty and not
// an unspecified IP (0.0.0.0, ::, ::ffff:0.0.0.0, or :: with a zone).
func dialable(host string) bool {
	ip, err := netip.ParseAddr(host)
	return host != "" && (err != nil || !ip.WithZone("").Unmap().IsUnspecified())
}

// derpMap is the one-region DERP map serve advertises for a relay with
// key pub on the listener bound to addr: the flags' host and port, or
// the bound ones, and the STUN responder's port (0: none). relayHostErr
// has refused the flags that give no dialable host, but a --listen name
// can still resolve to a wildcard (such as "0:8080"): that bound host
// gives the zero map.
func derpMap(o *opts, addr string, pub keys.NodePublic, stunPort uint16) wire.DERPMap {
	bhost, bport, _ := net.SplitHostPort(addr) // drop: addr is the bound listener address, always host:port
	host := cmp.Or(o.derpHost, bhost)
	if !dialable(host) {
		return wire.DERPMap{}
	}
	ip, err := netip.ParseAddr(host)
	port := uint16(o.derpPort)
	if port == 0 {
		p, _ := strconv.ParseUint(bport, 10, 16) // drop: the bound port is always a uint16
		port = uint16(p)
	}
	scheme := "http"
	if o.tlsCert != "" {
		scheme = "https" // the relay is on the TLS listener with the control API
	}
	n := wire.DERPNode{Name: fmt.Sprintf("%da", o.derpRegion), HostName: host, Scheme: scheme, Port: port, STUNPort: stunPort, PublicKey: pub}
	if err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			n.IPv4 = ip
		} else {
			n.IPv6 = ip.WithZone("")
		}
	}
	return wire.DERPMap{Regions: map[int]wire.DERPRegion{o.derpRegion: {ID: o.derpRegion, Code: o.derpCode, Nodes: []wire.DERPNode{n}}}}
}

func (r *runner) createKey(o *opts) error {
	return r.withAdmin(o, func(a admin) error {
		ctx, cancel := adminCtx()
		defer cancel()
		text, k, err := a.CreatePreAuthKey(ctx, core.PreAuthKeyOptions{Reusable: o.reusable, Ephemeral: o.ephemeral, Expiry: o.expiry, Tags: parseTags(o.tags)})
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintln(r.stdout, text); err != nil {
			return fmt.Errorf("printing the new pre-auth key %s (it was created but not shown): %w", k.ID, err)
		}
		return nil
	})
}

func (r *runner) listKeys(o *opts) error {
	return r.withAdmin(o, func(a admin) error {
		ctx, cancel := adminCtx()
		defer cancel()
		ks, err := a.ListPreAuthKeys(ctx)
		if err != nil {
			return err
		}
		now := r.deps.Clock.Now()
		var w bytes.Buffer
		fmt.Fprintln(&w, "ID\tREUSABLE\tEPHEMERAL\tUSED\tCREATED\tEXPIRES\tTAGS")
		for _, k := range ks {
			exp := stamp(k.Expires)
			if !now.Before(k.Expires) {
				exp += " (expired)"
			}
			fmt.Fprintf(&w, "%s\t%t\t%t\t%t\t%s\t%s\t%s\n", k.ID, k.Reusable, k.Ephemeral, k.Used, stamp(k.Created), exp, tagList(k.Tags))
		}
		return cliflag.WriteTable(r.stdout, w.Bytes())
	})
}

func (r *runner) listNodes(o *opts) error {
	return r.withAdmin(o, func(a admin) error {
		ctx, cancel := adminCtx()
		defer cancel()
		ns, err := a.ListNodes(ctx)
		if err != nil {
			return err
		}
		var w bytes.Buffer
		fmt.Fprintln(&w, "ID\tNAME\tADDRESSES\tNODE KEY\tKEY EXPIRY\tLAST SEEN\tTAGS")
		for _, n := range ns {
			addrs := make([]string, len(n.Addresses))
			for i, a := range n.Addresses {
				addrs[i] = a.Addr().String()
			}
			seen := "never"
			if !n.LastSeen.IsZero() {
				seen = stamp(n.LastSeen)
			}
			exp := "never"
			if !n.KeyExpiry.IsZero() {
				exp = stamp(n.KeyExpiry)
			}
			if n.Expired {
				exp += " (expired)"
			}
			fmt.Fprintf(&w, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n", n.ID, n.Name, strings.Join(addrs, ","), n.NodeKey, exp, seen, tagList(n.Tags))
		}
		return cliflag.WriteTable(r.stdout, w.Bytes())
	})
}

// nodeID parses a node ID argument.
func nodeID(arg string) (uint64, error) {
	id, err := strconv.ParseUint(arg, 10, 64)
	if err != nil || id == 0 {
		return 0, cliflag.UsageError{Msg: fmt.Sprintf("node ID %q is not a positive integer", arg)}
	}
	return id, nil
}

// nodeCmd runs op on the node of o.args[0] and prints "<done> node <id>";
// state says what happened when that print fails ("node <id> is <state>").
func (r *runner) nodeCmd(o *opts, op func(context.Context, admin, uint64) error, done, state string) error {
	id, err := nodeID(o.args[0])
	if err != nil {
		return err
	}
	return r.withAdmin(o, func(a admin) error {
		ctx, cancel := adminCtx()
		defer cancel()
		if err := op(ctx, a, id); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(r.stdout, "%s node %d\n", done, id); err != nil {
			return fmt.Errorf("printing the result (node %d is %s): %w", id, state, err)
		}
		return nil
	})
}

func (r *runner) deleteNode(o *opts) error {
	return r.nodeCmd(o, func(ctx context.Context, a admin, id uint64) error { return a.DeleteNode(ctx, id) }, "deleted", "deleted")
}

func (r *runner) expireNode(o *opts) error {
	return r.nodeCmd(o, func(ctx context.Context, a admin, id uint64) error { return a.ExpireNode(ctx, id) }, "expired the key of", "expired")
}

func (r *runner) setExpiry(o *opts) error {
	var at time.Time
	switch when := o.args[1]; {
	case when == "never":
	default:
		if d, err := time.ParseDuration(when); err == nil {
			at = r.deps.Clock.Now().Add(d)
		} else if at, err = time.Parse(time.RFC3339, when); err != nil {
			return cliflag.UsageError{Msg: fmt.Sprintf("WHEN %q is not a duration (720h), an RFC 3339 time or never", when)}
		} else if at.IsZero() { // the core reads a zero time as never
			return cliflag.UsageError{Msg: fmt.Sprintf("WHEN %q is the zero time; say never for no expiry", when)}
		}
	}
	return r.nodeCmd(o, func(ctx context.Context, a admin, id uint64) error { return a.SetNodeExpiry(ctx, id, at) }, "set the key expiry of", "updated")
}

func (r *runner) createAPIKey(o *opts) error {
	return r.service(o.state, func(s *core.Service) error {
		text, k, err := s.CreateAPIKey(context.Background())
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintln(r.stdout, text); err != nil {
			return fmt.Errorf("printing the new API key %s (it was created but not shown; revoke it): %w", k.ID, err)
		}
		return nil
	})
}

func (r *runner) listAPIKeys(o *opts) error {
	return r.service(o.state, func(s *core.Service) error {
		ks, err := s.ListAPIKeys(context.Background())
		if err != nil {
			return err
		}
		var w bytes.Buffer
		fmt.Fprintln(&w, "ID\tCREATED\tREVOKED")
		for _, k := range ks {
			fmt.Fprintf(&w, "%s\t%s\t%t\n", k.ID, stamp(k.Created), k.Revoked)
		}
		return cliflag.WriteTable(r.stdout, w.Bytes())
	})
}

func (r *runner) revokeAPIKey(o *opts) error {
	return r.service(o.state, func(s *core.Service) error {
		if err := s.RevokeAPIKey(context.Background(), o.args[0]); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(r.stdout, "revoked API key %s\n", o.args[0]); err != nil {
			return fmt.Errorf("printing the result (API key %s is revoked): %w", o.args[0], err)
		}
		return nil
	})
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }
