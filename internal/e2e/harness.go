package e2e

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"

	kclock "github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/batchconn"
	"github.com/ryanthedev/lochness/internal/node/adapters/control"
	"github.com/ryanthedev/lochness/internal/node/adapters/dns"
	"github.com/ryanthedev/lochness/internal/node/adapters/keystore"
	"github.com/ryanthedev/lochness/internal/node/adapters/osrouter"
	"github.com/ryanthedev/lochness/internal/node/adapters/packetfilter"
	"github.com/ryanthedev/lochness/internal/node/adapters/sshserver"
	"github.com/ryanthedev/lochness/internal/node/adapters/statestore"
	"github.com/ryanthedev/lochness/internal/node/adapters/wgdevice"
	"github.com/ryanthedev/lochness/internal/node/adapters/wgdevice/netstackdev"
	nodecore "github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/clock"
	"github.com/ryanthedev/lochness/internal/platform/tlstest"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
	"github.com/ryanthedev/lochness/internal/server/adapters/derprelay"
	"github.com/ryanthedev/lochness/internal/server/adapters/httpapi"
	"github.com/ryanthedev/lochness/internal/server/adapters/linkapi"
	"github.com/ryanthedev/lochness/internal/server/adapters/sqlite"
	"github.com/ryanthedev/lochness/internal/server/adapters/stunserver"
	"github.com/ryanthedev/lochness/internal/server/core"

	"golang.org/x/crypto/ssh"
	"tailscale.com/types/key"
)

// Options configure Start.
type Options struct {
	Nodes int            // nodes started (and brought up) one after another
	Hub   core.HubConfig // the server's stream hub (zero = defaults)
	// Listen gives node i (0-based, start order) its UDP sockets
	// (connmgr.Options.Listen); nil, or a nil result, = loopback UDP.
	Listen func(i int) func(network string, port uint16) (batchconn.Conn, error)
	// STUN, when set, gives the server a STUN responder on the socket it
	// returns (called at every server start), advertised with the relay
	// on that socket's port; the socket must be on the relay's address
	// (127.0.0.1) of the nodes' network. nil = no STUN.
	STUN func() net.PacketConn
	// KeyExpiry is the server's node key lifetime (core.Deps.KeyExpiry;
	// zero = keys never expire).
	KeyExpiry time.Duration
	// EphemeralGrace is how long an ephemeral node may stay offline
	// (core.Deps.EphemeralGrace; zero = core.DefaultEphemeralGrace).
	EphemeralGrace time.Duration
	// NodeClock gives node i its clock (nil, or a nil result, =
	// clock.Real), e.g. one skewed against the server's.
	NodeClock func(i int) kclock.Clock
	// DeviceClock gives node i's WireGuard device its clock, which owns
	// only the listen-port retry (wgdevice.Options.Clock; nil, or a nil
	// result, = real time). Apart from NodeClock, so a fake one moves the
	// retry without firing the backend's stream timers.
	DeviceClock func(i int) kclock.Clock
	// TLS, when set, makes the server serve HTTPS (control and DERP) with
	// a certificate for 127.0.0.1 from this CA: URL is https, the DERP
	// relay is advertised as https, and AddNode passes the CA as
	// Prefs.TLSCA. ServeTLS switches it at a restart.
	TLS *tlstest.CA
	// HostResolvers are every node's own resolvers (dns.Options;
	// nil = none), asked through DNSDial (nil = net.Dialer): an exit
	// node's DNS endpoint answers its clients from them.
	HostResolvers []netip.Addr
	DNSDial       func(ctx context.Context, network, address string) (net.Conn, error)
	// Bypass, when set, gives node i the socket Control functions its
	// sockets are made with, where cmd/lochnessd puts its bypass hook
	// (plan 3 phase 7): a nil result, or field, = none.
	Bypass func(i int) *SocketHooks
	// Links gives every node a link monitor the test drives
	// (Node.LinkChange) instead of none.
	Links bool
	// LinkStaleTTL is how long a linked server's nodes stay while its
	// feed is down (core.Deps.LinkStaleTTL; zero = the default, 1 h).
	LinkStaleTTL time.Duration
	// SSH gives node i a mesh SSH server (plan 8; nil, or a nil result,
	// = none) from these deps, the node's backend as its authorizer and a
	// new host key; the node can serve SSH (it is "root on an OS TUN") and
	// resolves users with Deps.Users. Deps.Listen is the test's injected
	// listener: no packet reaches the server through the tunnel.
	SSH func(i int) *sshserver.Deps
	// listen opens the server's listener (nil = net.Listen); a test makes
	// it die.
	listen func(network, address string) (net.Listener, error)
}

// Cluster is an in-process lochness tailnet: a real server (httpapi
// Serve on a loopback listener with the DERP relay at /derp, core with its
// generation poller running, SQLite on a temp file) and nodes on the
// userspace netstack, each with its own state directory. Everything stops
// when the test ends.
type Cluster struct {
	t         testing.TB
	opts      Options
	URL       string             // the server URL
	DERPURL   string             // the relay's URL (URL + "/derp")
	Key       keys.MachinePublic // the server's machine key
	AuthKey   string             // a reusable pre-auth key
	serverKey key.MachinePrivate
	derpKey   key.NodePrivate // the relay's key, kept across restarts
	dbPath    string
	addr      string // the server's listen address, kept across restarts
	server    *core.Service
	relay     *relayRef
	stop      func() // stops the running server and waits for it
	nodes     []*Node
	logs      *logGate
}

// logGate forwards to t.Logf until the test's cleanup starts, so that a
// goroutine still logging then (a stream writer, a node's loop) does not
// log after the test has completed.
type logGate struct {
	mu   sync.Mutex
	t    testing.TB
	done bool
}

func (g *logGate) logf(format string, args ...any) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.done {
		g.t.Logf(format, args...)
	}
}

func (g *logGate) close() {
	g.mu.Lock()
	g.done = true
	g.mu.Unlock()
}

// Node is one node of a Cluster: real keystore, statestore, connmgr (the
// Bind, on loopback UDP), wgdevice (netstack), control adapter and node
// core Backend.
// SocketHooks are a node's socket Control functions (Options.Bypass):
// its peer UDP sockets (connmgr.Options.ListenConfig), its DERP dials
// (connmgr.Options.Dial) and its control dials (control.Options.Dial).
type SocketHooks struct {
	UDP, DERP, Control func(network, address string, c syscall.RawConn) error
}

// linkFeed is a link monitor the test drives: the newest unread state
// replaces an older one, as linkmon's.
type linkFeed chan nodecore.LinkChange

func (f linkFeed) Changes() <-chan nodecore.LinkChange { return f }

type Node struct {
	t       testing.TB // the cluster's test, failed by a failed close
	dir     string
	keys    *keystore.Store
	states  *statestore.Store
	paths   *connmgr.Conn
	dev     *wgdevice.Device
	filter  *packetfilter.Filter // around dev's TUN
	dns     *dns.Resolver        // the filter's local service
	stack   *netstackdev.Stack   // dev's userspace netstack
	backend *nodecore.Backend
	stall   atomic.Bool  // control calls get a connection nobody answers (dial)
	stalls  atomic.Int32 // control calls stalled so far
	crashAt atomic.Int32 // a CrashAfter* point where rotation hangs (CrashAt)
	crashed chan struct{}
	ctlHook func(network, address string, c syscall.RawConn) error // control dials' Control (Options.Bypass)
	links   linkFeed                                               // nil: no link monitor (Options.Links)
	ssh     *sshserver.Server                                      // nil: none (Options.SSH)
}

// SSH is the node's mesh SSH server (Options.SSH; nil without one).
func (n *Node) SSH() *sshserver.Server { return n.ssh }

// sshAuth is a node's SSH authorizer, its backend, set once that exists.
type sshAuth struct{ nodecore.SSHAuthorizer }

// Fault points of a node key rotation (Node.CrashAt).
const (
	// CrashAfterStage: the new key is in node.next; the server was not
	// asked.
	CrashAfterStage = 1 + iota
	// CrashAfterGrant: the server granted (committed) the new key;
	// node.next is not renamed yet.
	CrashAfterGrant
)

// CrashAt makes the node's next key rotation hang at point until the
// node is closed, as a daemon stopped there would; the channel closes
// when the rotation reaches it. Only one point per Node.
func (n *Node) CrashAt(point int32) <-chan struct{} {
	n.crashed = make(chan struct{})
	n.crashAt.Store(point)
	return n.crashed
}

// hang blocks at point when CrashAt chose it, until ctx ends.
func (n *Node) hang(ctx context.Context, point int32) error {
	if !n.crashAt.CompareAndSwap(point, 0) {
		return nil
	}
	close(n.crashed)
	<-ctx.Done()
	return fmt.Errorf("e2e: crashed at rotation point %d: %w", point, ctx.Err())
}

// faultRotator is the node's KeyRotator with Node.CrashAt's points.
type faultRotator struct {
	nodecore.KeyRotator
	n *Node
}

func (f faultRotator) RotateNodeKey(ctx context.Context) (old, next keys.NodePublic, err error) {
	if old, next, err = f.KeyRotator.RotateNodeKey(ctx); err == nil {
		err = f.n.hang(ctx, CrashAfterStage)
	}
	return old, next, err
}

// Commit runs only after the server granted the staged key.
func (f faultRotator) Commit(ctx context.Context) error {
	if err := f.n.hang(ctx, CrashAfterGrant); err != nil {
		return err
	}
	return f.KeyRotator.Commit(ctx)
}

// Start starts the server and opts.Nodes nodes, bringing each up with the
// reusable auth key (first contact pins the server key) before starting
// the next.
func Start(t testing.TB, o Options) *Cluster {
	t.Helper()
	c := &Cluster{t: t, opts: o, serverKey: key.NewMachine(), derpKey: key.NewNode(), dbPath: filepath.Join(t.TempDir(), "lochness.db"),
		addr: "127.0.0.1:0", logs: &logGate{t: t}}
	c.Key = tskey.FromMachine(c.serverKey.Public())
	t.Cleanup(c.logs.close) // runs last: after the nodes and the server stopped
	c.startServer()
	t.Cleanup(func() { c.stop() })
	var err error
	c.AuthKey, _, err = c.server.CreatePreAuthKey(context.Background(), core.PreAuthKeyOptions{Reusable: true, Expiry: time.Hour})
	check(t, err)
	for range o.Nodes {
		c.AddNode()
	}
	return c
}

// startServer opens the store and serves it, and the DERP relay, on
// c.addr until c.stop, wired as cmd/lochness-server does.
func (c *Cluster) startServer() {
	t := c.t
	db, err := sqlite.Open(c.dbPath)
	check(t, err)
	var svc *core.Service
	relay := &relayRef{opts: derprelay.Options{Key: c.derpKey, Logf: c.logs.logf,
		Admit: func(ctx context.Context, k keys.NodePublic) bool { return svc.AdmitRelayClient(ctx, k) }}}
	check(t, relay.start())
	// Linked clusters share the host, so imported nodes keep their
	// loopback endpoints (LinkLocalEndpoints) and their URLs are on
	// loopback (LinkAllowPrivate, and AllowPrivate for the link channel).
	svc = core.New(core.Deps{Store: db, Clock: clock.Real{}, Random: rand.Reader, Logf: c.logs.logf, Hub: c.opts.Hub, Relay: relay, LinkRelay: relay,
		KeyExpiry: c.opts.KeyExpiry, EphemeralGrace: c.opts.EphemeralGrace, LinkLocalEndpoints: true, LinkAllowPrivate: true,
		LinkStaleTTL: c.opts.LinkStaleTTL, ReservedKeys: [][32]byte{c.Key.Raw32()}})
	c.server, c.relay = svc, relay
	listen := c.opts.listen
	if listen == nil {
		listen = net.Listen
	}
	ln, err := listen("tcp", c.addr)
	check(t, err)
	c.addr = ln.Addr().String()
	scheme := "http"
	if c.opts.TLS != nil {
		ln, scheme = tls.NewListener(ln, c.opts.TLS.ServerConfig("127.0.0.1")), "https"
	}
	c.URL = scheme + "://" + c.addr
	c.DERPURL = c.URL + "/derp"
	ap := netip.MustParseAddrPort(c.addr)
	var stun *stunserver.Server
	var stunPort uint16
	if c.opts.STUN != nil {
		stun, err = stunserver.New(stunserver.Options{PacketConn: c.opts.STUN(), Logf: c.logs.logf})
		check(t, err)
		stunPort = stun.LocalAddr().Port()
	}
	svc.SetDERPMap(wire.DERPMap{Regions: map[int]wire.DERPRegion{900: {ID: 900, Code: "e2e", Nodes: []wire.DERPNode{{
		Name: "900a", HostName: ap.Addr().String(), IPv4: ap.Addr(), Scheme: scheme, Port: ap.Port(), STUNPort: stunPort, PublicKey: tskey.FromNode(c.derpKey.Public()),
	}}}}})
	srv := httpapi.New(httpapi.Options{Core: c.server, Key: c.serverKey, Logf: c.logs.logf})
	srv.Handle("/derp", relay)
	link := linkapi.New(linkapi.Options{Core: c.server, Key: c.serverKey, Logf: c.logs.logf, AllowPrivate: true, Relay: relay})
	srv.Handle("POST "+wire.LinkPath, link)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); c.server.Run(ctx) }()
	go func() { defer wg.Done(); serveDone(t, ctx, srv.Serve(ctx, ln)) }()
	go func() { defer wg.Done(); link.Run(ctx) }()
	c.stop = func() {
		cancel()
		wg.Wait()
		closeChecked(t, "link channel", link)
		closeChecked(t, "DERP relay", relay)
		if stun != nil {
			closeChecked(t, "STUN responder", stun)
		}
		closeChecked(t, "server store", db)
	}
}

// StopServer stops the server (every connection closes) until
// StartServer: an outage.
func (c *Cluster) StopServer() {
	c.stop()
	c.stop = func() {}
}

// StartServer starts the server StopServer stopped, on the same address,
// store file and key.
func (c *Cluster) StartServer() { c.startServer() }

// RestartServer stops the server (every connection closes) and starts a
// new one on the same address, store file and key, as a restart of
// lochness-server serve does.
func (c *Cluster) RestartServer() {
	c.stop()
	c.startServer()
}

// ServeTLS restarts the server on the same address, store and key,
// serving HTTPS with a certificate from ca (nil = plain HTTP again), as
// an operator turning --tls-cert on (or off) does.
func (c *Cluster) ServeTLS(ca *tlstest.CA) {
	c.stop()
	c.opts.TLS = ca
	c.startServer()
}

// RestartServerNewKey restarts the server with a new machine key on the
// same address and store: to nodes that pinned the old one, a real key
// change (or a spoof).
func (c *Cluster) RestartServerNewKey() {
	c.stop()
	c.serverKey = key.NewMachine()
	c.Key = tskey.FromMachine(c.serverKey.Public())
	c.startServer()
}

// DeleteNodeCLI deletes node id as `lochness-server nodes delete` does
// from its own process: through a second store handle and Service, so the
// running server learns of it only through the store generation.
func (c *Cluster) DeleteNodeCLI(id uint64) {
	c.t.Helper()
	db, err := sqlite.Open(c.dbPath)
	check(c.t, err)
	defer closeChecked(c.t, "CLI store", db)
	check(c.t, core.New(core.Deps{Store: db, Clock: clock.Real{}, Random: rand.Reader}).DeleteNode(context.Background(), id))
}

// SetPolicyCLI sets the ACL policy as `lochness-server policy set` does
// from its own process: through a second store handle and Service, so
// the running server learns of it only through the store generation.
func (c *Cluster) SetPolicyCLI(doc string) error {
	db, err := sqlite.Open(c.dbPath)
	check(c.t, err)
	defer closeChecked(c.t, "CLI store", db)
	_, err = core.New(core.Deps{Store: db, Clock: clock.Real{}, Random: rand.Reader}).SetPolicy(context.Background(), []byte(doc))
	return err
}

// LinkCLI links c to other as `lochness-server link add-static NAME`,
// `link export NAME TAGS` and one `link allow NAME` per rule do from
// their own process: through a second store handle and Service, so the
// running server learns of it only through the store generation. The
// two clusters' servers then dial each other (linkapi).
func (c *Cluster) LinkCLI(name string, other *Cluster, exports []string, rules ...core.LinkRule) error {
	db, err := sqlite.Open(c.dbPath)
	check(c.t, err)
	defer closeChecked(c.t, "CLI store", db)
	svc := core.New(core.Deps{Store: db, Clock: clock.Real{}, Random: rand.Reader})
	pool, err := other.server.Init(context.Background())
	check(c.t, err)
	ctx := context.Background()
	_, err = svc.AddStaticLink(ctx, core.LinkOptions{Name: name, PeerKey: other.Key, URL: other.URL, Prefix: pool.IPv6})
	if err == nil {
		err = svc.SetLinkExports(ctx, name, exports)
	}
	for _, r := range rules {
		if err == nil { // the first failure stops the rest, as a script would
			err = svc.AddLinkRule(ctx, name, r)
		}
	}
	return err
}

// cliService runs fn on a Service over a second store handle, as a
// lochness-server subcommand does in its own process (the running server
// learns of its writes through the store generation).
func (c *Cluster) cliService(fn func(*core.Service) error) error {
	db, err := sqlite.Open(c.dbPath)
	check(c.t, err)
	defer closeChecked(c.t, "CLI store", db)
	return fn(core.New(core.Deps{Store: db, Clock: clock.Real{}, Random: rand.Reader, ReservedKeys: [][32]byte{c.Key.Raw32()}}))
}

// InviteCLI is `lochness-server link invite NAME --url URL [--peer-key
// KEY]` on c: the code (zero bound = unbound).
func (c *Cluster) InviteCLI(name string, bound keys.MachinePublic) (code wire.LinkInvite, err error) {
	err = c.cliService(func(s *core.Service) error {
		code, _, err = s.CreateLinkInvite(context.Background(), core.LinkInviteOptions{Name: name, URL: c.URL, ServerKey: c.Key, PeerKey: bound})
		return err
	})
	return code, err
}

// AcceptCLI is `lochness-server link accept CODE --name NAME --url URL
// [--confirm KEY]` on c, as cli runs it: the local checks, the accept over
// the link channel (to the key in the code), then the link stored here,
// active when confirm.
func (c *Cluster) AcceptCLI(code wire.LinkInvite, name string, confirm bool) error {
	return c.cliService(func(s *core.Service) error {
		ctx := context.Background()
		// The first failure stops the rest, as the CLI does.
		prefix, err := s.CheckLinkAccept(ctx, name, code.ServerKey, code.URL)
		var resp wire.LinkAcceptResponse
		if err == nil {
			l := linkapi.New(linkapi.Options{Key: c.serverKey, AllowPrivate: true})
			resp, err = l.Accept(ctx, code, wire.LinkAcceptRequest{InviteID: code.IDText(), Secret: code.Secret[:], URL: c.URL, Prefix: prefix})
		}
		if err == nil {
			_, err = s.AddAcceptedLink(ctx, core.LinkOptions{Name: name, PeerKey: code.ServerKey, URL: code.URL, Prefix: resp.Prefix}, resp.Incarnation, confirm)
		}
		return err
	})
}

// ConfirmCLI is `lochness-server link confirm NAME KEY` on c.
func (c *Cluster) ConfirmCLI(name string, k keys.MachinePublic) error {
	return c.cliService(func(s *core.Service) error { return s.ConfirmLink(context.Background(), name, k) })
}

// LinkSetupCLI is `link export NAME TAGS` and one `link allow NAME` per
// rule on c.
func (c *Cluster) LinkSetupCLI(name string, exports []string, rules ...core.LinkRule) error {
	return c.cliService(func(s *core.Service) error {
		err := s.SetLinkExports(context.Background(), name, exports)
		for _, r := range rules {
			if err == nil {
				err = s.AddLinkRule(context.Background(), name, r)
			}
		}
		return err
	})
}

// LinksCLI is what `lochness-server link list` reads on c.
func (c *Cluster) LinksCLI() (out []core.Link, err error) {
	err = c.cliService(func(s *core.Service) error { out, err = s.Links(context.Background()); return err })
	return out, err
}

// InvitesCLI is what `lochness-server link invite list` reads on c.
func (c *Cluster) InvitesCLI() (out []core.LinkInvite, err error) {
	err = c.cliService(func(s *core.Service) error { out, err = s.ListLinkInvites(context.Background()); return err })
	return out, err
}

// LinkRuleCLI adds one rule to link name as `lochness-server link allow`
// does from its own process.
func (c *Cluster) LinkRuleCLI(name string, r core.LinkRule) error {
	db, err := sqlite.Open(c.dbPath)
	check(c.t, err)
	defer closeChecked(c.t, "CLI store", db)
	return core.New(core.Deps{Store: db, Clock: clock.Real{}, Random: rand.Reader}).AddLinkRule(context.Background(), name, r)
}

// RemoveLinkCLI removes link name as `lochness-server link remove` does
// from its own process.
func (c *Cluster) RemoveLinkCLI(name string) error {
	db, err := sqlite.Open(c.dbPath)
	check(c.t, err)
	defer closeChecked(c.t, "CLI store", db)
	return core.New(core.Deps{Store: db, Clock: clock.Real{}, Random: rand.Reader}).RemoveLink(context.Background(), name)
}

// RoutesCLI approves (approve true) or revokes routes of node id as
// `lochness-server routes approve|revoke` does from its own process.
func (c *Cluster) RoutesCLI(approve bool, id uint64, routes ...netip.Prefix) error {
	db, err := sqlite.Open(c.dbPath)
	check(c.t, err)
	defer closeChecked(c.t, "CLI store", db)
	svc := core.New(core.Deps{Store: db, Clock: clock.Real{}, Random: rand.Reader})
	if approve {
		return svc.ApproveRoutes(context.Background(), id, routes)
	}
	return svc.RevokeRoutes(context.Background(), id, routes)
}

// Server is the running server core, e.g. to delete a node in process.
func (c *Cluster) Server() *core.Service { return c.server }

// Relay is the running server's DERP relay.
func (c *Cluster) Relay() *derprelay.Relay { return c.relay.cur.Load() }

// RestartRelay closes the DERP relay (every relay connection drops) and
// starts a new one with the same key, hence the same dispatch host, at
// the same /derp; the control server keeps running.
func (c *Cluster) RestartRelay() {
	c.t.Helper()
	closeChecked(c.t, "DERP relay", c.relay.cur.Load())
	check(c.t, c.relay.start())
}

// relayRef is the cluster's current relay: the /derp handler, the core's
// RelayEvictor and LinkRelay, and the link channel's relay forward to
// it, so RestartRelay can replace it (the old one's Close ends the link
// connections attached to it; they redial into the new one, which gets
// the view at the core's next poll).
type relayRef struct {
	opts derprelay.Options
	cur  atomic.Pointer[derprelay.Relay]
}

func (r *relayRef) start() error {
	relay, err := derprelay.New(r.opts)
	if err == nil {
		r.cur.Store(relay)
	}
	return err
}

func (r *relayRef) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.cur.Load().Handler().ServeHTTP(w, req)
}

func (r *relayRef) Evict(k keys.NodePublic) { r.cur.Load().Evict(k) }

func (r *relayRef) SetRelayView(v *core.RelayView) { r.cur.Load().SetRelayView(v) }

func (r *relayRef) AttachLinkOut(id core.LinkID, write func([]core.RelayFrame) error, gone func()) func() {
	return r.cur.Load().AttachLinkOut(id, write, gone)
}

func (r *relayRef) AttachLinkIn(id core.LinkID, gone func()) (func(core.RelayFrame) error, func()) {
	return r.cur.Load().AttachLinkIn(id, gone)
}

func (r *relayRef) Close() error { return r.cur.Load().Close() }

// DERPKey is the relay's DERP key (the same across RestartServer).
func (c *Cluster) DERPKey() key.NodePrivate { return c.derpKey }

// Node returns node i (0-based, in start order).
func (c *Cluster) Node(i int) *Node { return c.nodes[i] }

// AddNode starts one more node in a fresh state directory and brings it
// up with the auth key; its hostname is "node<N>".
func (c *Cluster) AddNode() *Node {
	c.t.Helper()
	n := c.openNode(len(c.nodes), c.t.TempDir())
	c.nodes = append(c.nodes, n)
	p := nodecore.Prefs{ServerURL: c.URL, AuthKey: c.AuthKey, Hostname: fmt.Sprintf("node%d", len(c.nodes))}
	if c.opts.TLS != nil {
		p.TLSCA = c.opts.TLS.PEM
	}
	err := n.backend.Up(context.Background(), p)
	check(c.t, err)
	return n
}

// Restart stops node i (as a daemon exit would: no Down) and starts it
// again on the same state directory, bringing it up without an auth key.
func (c *Cluster) Restart(i int) *Node {
	c.t.Helper()
	old := c.nodes[i]
	old.close()
	n := c.openNode(i, old.dir)
	c.nodes[i] = n
	check(c.t, n.backend.Up(context.Background(), nodecore.Prefs{}))
	return n
}

// openNode wires node i's adapters as cmd/lochnessd does, on netstack,
// with two differences. The control adapter dials through n.dial, so a
// test can stall its calls (StallControl). And BackendDeps.Links stays
// nil: linkmon watches the host's real interfaces, which every node of a
// cluster shares, so one host link change (Wi-Fi or a VPN on the machine
// running the tests) would rebind every node at once, at a time no test
// chose. A test that needs a network change makes it itself
// (Node.Rebind), and the Backend treats a nil Links as "no link events"
// (nodecore.BackendDeps).
func (c *Cluster) openNode(i int, dir string) *Node {
	t := c.t
	ks, err := keystore.Open(dir)
	check(t, err)
	states, err := statestore.Open(dir)
	check(t, err)
	o := connmgr.Options{NodeKey: ks, Disco: ks, Logf: c.logs.logf}
	if c.opts.Listen != nil {
		o.Listen = c.opts.Listen(i)
	}
	var hooks SocketHooks
	if c.opts.Bypass != nil && c.opts.Bypass(i) != nil {
		hooks = *c.opts.Bypass(i)
	}
	o.ListenConfig, o.Dial = &net.ListenConfig{Control: hooks.UDP}, (&net.Dialer{Control: hooks.DERP}).DialContext
	cm, err := connmgr.New(o)
	check(t, err)
	stack := new(netstackdev.Stack)
	// MagicDNS as cmd/lochnessd wires it for a userspace node: the
	// resolver answers through the filter it is the local service of, with
	// no OS configuration (the stack is the node's own).
	// Every node may be an exit node (SubnetRouter below), so answers to
	// peers go out through the filter's outbound injection.
	var filter *packetfilter.Filter
	do := dns.Options{Inject: func(p []byte) error { return filter.Inject(p) }, InjectOut: func(p []byte) error { return filter.InjectOutbound(p) },
		Dial: c.opts.DNSDial, Logf: c.logs.logf}
	if hr := c.opts.HostResolvers; hr != nil {
		do.HostResolvers = func() []netip.Addr { return hr }
	}
	res := dns.New(do)
	filter = packetfilter.New(packetfilter.Options{LocalService: res, OutboundInject: true, MTU: wgdevice.DefaultMTU})
	var devClock kclock.Clock
	if c.opts.DeviceClock != nil {
		devClock = c.opts.DeviceClock(i)
	}
	dev, err := wgdevice.New(wgdevice.Options{TUN: wgdevice.Userspace, NewStackTUN: stack.NewTUN, Keys: ks, Bind: cm, EndpointByKey: true,
		WrapTUN: filter.Wrap, Logf: c.logs.logf, Clock: devClock})
	check(t, err)
	n := &Node{t: t, dir: dir, keys: ks, states: states, paths: cm, dev: dev, filter: filter, dns: res, stack: stack, ctlHook: hooks.Control}
	var links nodecore.LinkMonitor // a nil interface, not a nil linkFeed: "no link events"
	if c.opts.Links {
		n.links = make(linkFeed, 1)
		links = n.links
	}
	var clk kclock.Clock = clock.Real{}
	if c.opts.NodeClock != nil && c.opts.NodeClock(i) != nil {
		clk = c.opts.NodeClock(i)
	}
	var sshDeps nodecore.SSHDeps
	auth := &sshAuth{}
	if c.opts.SSH != nil {
		if d := c.opts.SSH(i); d != nil {
			sshDeps = n.sshServer(*d, states, auth)
		}
	}
	n.backend = nodecore.NewBackend(nodecore.BackendDeps{
		Identity:  ks,
		Rotator:   faultRotator{ks, n}, // as cmd/lochnessd's, plus CrashAt's points
		Control:   control.New(control.Options{Machine: ks.MachinePrivate(), Dial: n.dial, Logf: c.logs.logf}),
		State:     states,
		Endpoints: cm,
		Reconciler: nodecore.NewReconciler(nodecore.ReconcilerDeps{DataPlane: dev, Router: osrouter.Deferred("", dev.TUNName, nil), Paths: cm,
			Filter: filter, DNS: res, Logf: c.logs.logf}),
		Paths:  cm,
		Links:  links,
		Clock:  clk,
		Random: rand.Reader,
		Logf:   c.logs.logf,
		// Userspace nodes advertise routes (the server side is what the
		// e2e tests see); their noop router forwards nothing.
		SubnetRouter: true,
		SSH:          sshDeps,
	})
	auth.SSHAuthorizer = n.backend
	t.Cleanup(n.close)
	return n
}

// sshServer makes the node's SSH server from d (Options.SSH) and the
// backend's SSH ports for it.
func (n *Node) sshServer(d sshserver.Deps, states *statestore.Store, auth *sshAuth) nodecore.SSHDeps {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	check(n.t, err)
	d.HostKey, err = ssh.NewSignerFromKey(priv)
	check(n.t, err)
	d.Auth = auth
	n.ssh = sshserver.New(d)
	lookup := func(user string) (uint32, error) {
		a, err := d.Users.Lookup(context.Background(), user)
		return a.UID, err
	}
	return nodecore.SSHDeps{Store: states, Capable: true, Service: n.ssh, HostKeys: n.ssh, LookupUID: lookup}
}

// close stops the node's control loop and closes its device and state
// store (a failed close fails t); later calls do nothing.
func (n *Node) close() {
	if n.dev == nil {
		return
	}
	n.backend.Close()
	closeChecked(n.t, "MagicDNS resolver", n.dns)
	closeChecked(n.t, "WireGuard device", n.dev)
	closeChecked(n.t, "node state store", n.states)
	n.dev = nil
}

// dial opens the node's control connections, as net.Dialer does, except
// while the test stalls them (StallControl): a control call then gets a
// connection nobody answers, like a server that accepted it and hung, and
// waits until its ctx ends (the control adapter closes the connection).
func (n *Node) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if n.stall.Load() {
		n.stalls.Add(1)
		c, _ := net.Pipe() // the other end is never read: every write blocks until c is closed
		return c, nil
	}
	return (&net.Dialer{Control: n.ctlHook}).DialContext(ctx, network, addr)
}

// LinkChange hands the node's link monitor (Options.Links) the host
// state lc, replacing one the node has not read.
func (n *Node) LinkChange(lc nodecore.LinkChange) {
	select {
	case <-n.links:
	default:
	}
	n.links <- lc
}

// StallControl makes the node's control calls from now on hang (on) or
// connect again (off); Stalled counts the calls that hung.
func (n *Node) StallControl(on bool) { n.stall.Store(on) }

// Stalled is the number of control calls that hung (StallControl).
func (n *Node) Stalled() int { return int(n.stalls.Load()) }

// Net is the node's userspace network stack (fetch it again after an
// address change, which replaces it).
func (n *Node) Net() *netstack.Net { return n.stack.Net() }

// Rebind moves the node's WireGuard socket to UDP port and reports its new
// endpoints to the server, which pushes them to the peers.
func (n *Node) Rebind(port uint16) error { return n.backend.SetListenPort(context.Background(), port) }

// ListenPort is the UDP port the node's device is bound to.
func (n *Node) ListenPort() uint16 { return n.dev.ListenPort() }

// Paths is the node's connection manager (its WireGuard Bind).
func (n *Node) Paths() *connmgr.Conn { return n.paths }

// DNSStats are the node's MagicDNS resolver counters.
func (n *Node) DNSStats() dns.Stats { return n.dns.Stats() }

// FilterStats are the node's packet filter counters.
func (n *Node) FilterStats() packetfilter.Stats { return n.filter.Stats() }

// Backend is the node's core use case.
func (n *Node) Backend() *nodecore.Backend { return n.backend }

// NodeKey is the node's WireGuard public key.
func (n *Node) NodeKey() keys.NodePublic { return n.keys.NodePublic() }

// StateDir is the node's state directory (keys and state.json).
func (n *Node) StateDir() string { return n.dir }

// serveDone reports the error a server's Serve returned while ctx was
// still live (its listener died), so the test fails with the cause
// instead of timing out against a dead server. It runs in the serving
// goroutine, which cleanup waits for, so it reports before the test
// ends. Serve returning nil, or anything after cancel, is no error.
func serveDone(t testing.TB, ctx context.Context, err error) {
	if err != nil && ctx.Err() == nil {
		t.Errorf("server: Serve: %v", err)
	}
}

// closeChecked closes c and fails t (without stopping it: this runs in
// cleanup) when that fails, naming what was closed.
func closeChecked(t testing.TB, what string, c io.Closer) {
	if err := c.Close(); err != nil {
		t.Errorf("closing the %s: %v", what, err)
	}
}

// check fails the test on err.
func check(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
