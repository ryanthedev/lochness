package core

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/kernel/netaddr"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core/policy"
)

// DefaultIPv4Pool is the overlay IPv4 pool (RFC 6598 shared address space).
var DefaultIPv4Pool = netip.MustParsePrefix("100.64.0.0/10")

// DefaultDNSSuffix is the MagicDNS domain of a server initialized without
// --dns-suffix (.internal is reserved for private use and is not
// Tailscale's ts.net, so the two split-DNS domains never overlap).
const DefaultDNSSuffix = "lochness.internal"

// MaxDNSSuffixLen leaves room under wire.MaxDNSNameLen for a node label
// and its dot, so every record name of the netmap is a valid name.
const MaxDNSSuffixLen = wire.MaxDNSNameLen - wire.MaxDNSLabelLen - 1

// The IPv4 pool sizes ValidateIPv4Pool accepts: at most /8 (16M
// addresses), at least /30 (two node addresses once the network and
// broadcast addresses are left out; a /30 gets no default MagicDNS
// address, so both stay node addresses).
const (
	MinIPv4PoolBits = 8
	MaxIPv4PoolBits = 30
)

// ValidateIPv4Pool reports why p cannot be an overlay IPv4 pool: it must
// be an IPv4 prefix (not IPv6, nor IPv4-mapped IPv6) written as its
// network address, from /MinIPv4PoolBits to /MaxIPv4PoolBits, overlapping
// no special-purpose range (netaddr.SpecialIPv4).
func ValidateIPv4Pool(p netip.Prefix) error {
	switch {
	case !p.IsValid():
		return errors.New("IPv4 pool is empty")
	case !p.Addr().Is4():
		return fmt.Errorf("IPv4 pool %s is not an IPv4 prefix", p)
	// Size before the network address, so the "did you mean" hint only
	// ever names an acceptable pool.
	case p.Bits() < MinIPv4PoolBits:
		return fmt.Errorf("IPv4 pool %s is too large: the widest allowed is /%d", p, MinIPv4PoolBits)
	case p.Bits() > MaxIPv4PoolBits:
		return fmt.Errorf("IPv4 pool %s is too small: the narrowest allowed is /%d (two node addresses)", p, MaxIPv4PoolBits)
	case p.Masked() != p:
		return fmt.Errorf("IPv4 pool %s is not a network address (did you mean %s?)", p, p.Masked())
	}
	if r, bad := netaddr.Overlapping(netaddr.SpecialIPv4, p); bad {
		return fmt.Errorf("IPv4 pool %s overlaps %s, which cannot carry an overlay", p, r)
	}
	return nil
}

// PoolWarning is a warning for a valid pool in public unicast space
// (inside no private, shared, documentation or benchmarking range): the
// internet addresses it holds become unreachable from the nodes. "" for
// any other pool.
func PoolWarning(p netip.Prefix) string {
	if netaddr.Within(netaddr.NonPublicIPv4, p) {
		return ""
	}
	return fmt.Sprintf("IPv4 pool %s is public internet address space: nodes cannot reach the internet hosts at those addresses", p)
}

// ValidateDNSAddr reports why a cannot be the MagicDNS service address of
// pool: it must be a specified IPv4 address (v1 serves MagicDNS on IPv4,
// which every node has) outside the special-purpose ranges and not the
// pool's network or broadcast address. It may lie outside the pool.
func ValidateDNSAddr(a netip.Addr, pool netip.Prefix) error {
	switch {
	case !pool.IsValid() || !pool.Addr().Is4():
		return fmt.Errorf("pool %s is not an IPv4 prefix", pool)
	case !a.IsValid():
		return errors.New("DNS address is empty")
	case !a.Is4():
		return fmt.Errorf("DNS address %s is not an IPv4 address (MagicDNS is served on IPv4)", a)
	case a.IsUnspecified():
		return fmt.Errorf("DNS address %s is unspecified", a)
	case a == pool.Masked().Addr():
		return fmt.Errorf("DNS address %s is the network address of pool %s", a, pool)
	case a == lastAddr(pool):
		return fmt.Errorf("DNS address %s is the broadcast address of pool %s", a, pool)
	}
	if r, bad := netaddr.Overlapping(netaddr.SpecialIPv4, netip.PrefixFrom(a, 32)); bad {
		return fmt.Errorf("DNS address %s is in %s", a, r)
	}
	return nil
}

// ValidateDNSSuffix reports why s cannot be the MagicDNS domain: a
// lowercase DNS name (wire.CheckDNSName) of at most MaxDNSSuffixLen bytes.
func ValidateDNSSuffix(s string) error {
	if len(s) > MaxDNSSuffixLen {
		return fmt.Errorf("DNS suffix is %d bytes, at most %d allowed", len(s), MaxDNSSuffixLen)
	}
	return wire.CheckDNSName(s)
}

// lastAddr is p's highest address (an IPv4 pool's broadcast address).
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	u := binary.BigEndian.Uint32(b[:]) | (1<<(32-p.Bits()) - 1)
	return netip.AddrFrom4([4]byte(binary.BigEndian.AppendUint32(nil, u)))
}

// topFreeHost is the highest host address of pool that is not in used,
// walking down from the broadcast address minus one; false when every
// host address is used.
func topFreeHost(pool netip.Prefix, used map[netip.Addr]bool) (netip.Addr, bool) {
	first := pool.Masked().Addr()
	for a := lastAddr(pool).Prev(); a != first; a = a.Prev() {
		if !used[a] {
			return a, true
		}
	}
	return netip.Addr{}, false
}

// Deps are the Service's ports and settings.
type Deps struct {
	Store  Store
	Clock  clock.Clock
	Random Random
	Logf   func(format string, args ...any) // nil discards
	// IPv4Pool is the pool a store gets on its first use (zero =
	// DefaultIPv4Pool); a store that has a pool keeps it. It must pass
	// ValidateIPv4Pool.
	IPv4Pool netip.Prefix
	// DNSAddr and DNSSuffix are the MagicDNS settings a store gets with
	// its pool (zero = the defaults: the pool's highest host address,
	// none for a /30, and DefaultDNSSuffix); they must pass
	// ValidateDNSAddr and ValidateDNSSuffix.
	DNSAddr   netip.Addr
	DNSSuffix string
	Hub       HubConfig // netmap stream tuning; zero fields = defaults
	// Notifier receives the Service's own change notifications (nil = its
	// hub). Tests inject one; the hub then sees none.
	Notifier Notifier
	// Relay is the embedded DERP relay, told to drop the connections of
	// every node key that stops being registered (nil = no relay).
	Relay RelayEvictor
	// KeyExpiry is how long a NodeKey stays valid after the registration
	// that binds it (a new node or a rotation); 0 = keys never expire.
	// lochness-server serve defaults to DefaultKeyExpiry.
	KeyExpiry time.Duration
	// EphemeralGrace: an ephemeral node is deleted this long after its
	// stream ended (or, at Run's start, after it was found offline) unless
	// it opened a stream meanwhile (0 = DefaultEphemeralGrace).
	EphemeralGrace time.Duration
	// LinkMaxImports caps the nodes one link may import (0 =
	// DefaultLinkMaxImports); a larger snapshot is refused whole.
	LinkMaxImports int
	// LinkMaxPeers caps the imported peers, over all links, one netmap
	// carries (0 = DefaultLinkMaxPeers); the rest are left out.
	LinkMaxPeers int
	// LinkLocalEndpoints keeps loopback, link-local, private and shared
	// (RFC 6598) endpoints of imported nodes, which ImportLink leaves out
	// otherwise: for tests and labs whose linked networks share one host
	// or LAN.
	LinkLocalEndpoints bool
	// ReservedKeys are the raw public keys no imported node may hold as
	// its node or disco key, nor a link as its peer key: lochness-server
	// serve passes its server key and its relay's key, and every link
	// command its server key.
	ReservedKeys [][32]byte
	// LinkStaleTTL is how long a link whose feed is down keeps its
	// imports, from the last contact (0 = DefaultLinkStaleTTL).
	LinkStaleTTL time.Duration
	// LinkRelay is the DERP relay's link forwarding (nil = none): Run
	// hands it a fresh RelayView every LinkPollInterval and as soon as
	// imports, links, rules, exports, tags or the policy change.
	LinkRelay LinkRelay
	// LinkAllowPrivate lets an accepted invite name a peer URL whose host
	// is a loopback, private, link-local, shared (RFC 6598) or other
	// non-public address (LinkAddrRefused), which is refused otherwise
	// (protocol-threats T18): for labs, tests and LAN-only links.
	LinkAllowPrivate bool
}

// Lifecycle defaults.
const (
	DefaultKeyExpiry      = 180 * 24 * time.Hour
	DefaultEphemeralGrace = 5 * time.Minute
)

// RelayEvictor is the DERP relay port: Evict closes every relay
// connection of a node key. It must not block for long and must not call
// back into the Service; the Service calls it without holding its locks.
type RelayEvictor interface {
	Evict(keys.NodePublic)
}

// GenerationPollInterval is how often Run checks the store's generation
// for writes made by other processes.
const GenerationPollInterval = time.Second

// Service is the server core: registration, netmaps (one-shot and
// streamed through its hub), pre-auth keys and node administration. Safe
// for concurrent use; all durable state is in the Store.
type Service struct {
	store  Store
	clock  clock.Clock
	random Random
	logf   func(format string, args ...any)
	pool4  netip.Prefix
	dns4   netip.Addr // Deps.DNSAddr
	suffix string     // Deps.DNSSuffix, defaulted
	hub    *hub
	notify Notifier
	relay  RelayEvictor
	derp   atomic.Pointer[wire.DERPMap] // shared by every netmap; never mutated
	expiry time.Duration                // Deps.KeyExpiry
	grace  time.Duration                // Deps.EphemeralGrace, defaulted

	// heldMu guards held, the node keys this server knows of, and orders
	// every in-process write that adds or removes a node key (and every
	// stream attach) against Run's reloads: a reload holds it from
	// ListNodes to the end of its diff, a writer from before its commit
	// until held is updated. Notifications and stream closes happen only
	// after it is released.
	heldMu sync.Mutex
	held   map[keys.NodePublic]uint64 // node key -> node ID, expired keys left out
	// aclFP is the policy and tags fingerprint at the last reload
	// (aclFingerprint). heldMu.
	aclFP [32]byte
	// nextExpiry is the earliest KeyExpiry after the last reload among the
	// nodes held (zero = none); Run reloads once the Clock reaches it, so
	// an expiry takes the eviction path within a poll interval. heldMu.
	nextExpiry time.Time

	// Ephemeral GC timers by node ID, armed when an ephemeral node's
	// stream ends and stopped when it opens one; an entry is its timer's
	// token, so a stale timer that fired knows it was replaced.
	// ephStopped: Run ended, so no timer is armed and no GC starts any
	// more; ephRunning counts the GCs that started, which Run waits for.
	ephMu      sync.Mutex
	eph        map[uint64]*ephTimer
	ephStopped bool
	ephRunning sync.WaitGroup

	// Log throttles (docs/errors-and-logging.md, section 5). The store
	// sites are self-healing and call Recover; Register's refusals and
	// pool exhaustion are attacker-driven (any machine that completes a
	// Noise handshake can repeat them) and never do.
	watchFails, admitFails lf.Failures
	refusals, exhausted    lf.Failures
	routeRefusals          lf.Failures // advertised routes the server ignores (node-driven)
	policyFails            lf.Failures // a stored policy that does not parse
	filterBudget           lf.Failures // policy rules left out of a netmap's filter (policy.Compiled.Dropped)
	hostKeyFails           lf.Failures // stored SSH host keys left out of netmaps (checkHostKeys)

	policy atomic.Pointer[parsedPolicy] // the last stored policy parsed

	// Links (link.go). imports maps a link's name to what it imported
	// (copy on write: replaced whole under importMu, read without it);
	// importIDs gives each imported node its ID from the reserved range.
	importMu       sync.Mutex
	imports        atomic.Pointer[map[string]*imported]
	importIDs      map[importKey]uint64 // importMu
	nextImportID   uint64               // importMu
	linkMaxImports int
	linkMaxPeers   int
	linkLocalEPs   bool
	reservedKeys   [][32]byte
	linkRuleFails  lf.Failures // a stored link rule that does not parse
	exportCap      lf.Failures // more nodes exported than a snapshot holds
	exportFails    lf.Failures // a feed's export failing (store)
	peerCap        lf.Failures // imported peers left out of a netmap (LinkMaxPeers)
	staleFails     lf.Failures // clearing stale imports from the store
	importLoads    lf.Failures // loading the stored imports at Run's start
	acceptRefusals lf.Failures // refused accepts (any dialer, while an invite is open; never recovered)
	unlinkedFeeds  lf.Failures // feeds asked for by a removed link's peer (its every redial; never recovered)
	pruneFails     lf.Failures // pruning old invites and tombstones
	linkTTL        time.Duration
	allowPrivate   bool
	lookMu         sync.Mutex
	looks          map[keys.MachinePublic]exportLook // lookMu: the feeds' shared looks by peer
	feedState                                        // the link feeds' commit tick (linkfeed.go)
	deltaDrops     lf.Failures                       // nodes of a feed's deltas left out (peer-driven; never recovered)
	commitFails    lf.Failures                       // publishing or storing a feed's deltas (store)
	linkRelay      LinkRelay                         // Deps.LinkRelay
	relayKick      chan struct{}                     // asks relayLoop for a fresh view (nil without a LinkRelay)
}

var _ Notifier = (*Service)(nil)

// New returns a Service on d.
func New(d Deps) *Service {
	s := &Service{store: d.Store, clock: d.Clock, random: d.Random, logf: lf.Or(d.Logf), pool4: d.IPv4Pool,
		dns4: d.DNSAddr, suffix: cmp.Or(d.DNSSuffix, DefaultDNSSuffix),
		held: map[keys.NodePublic]uint64{}, expiry: d.KeyExpiry, grace: cmp.Or(d.EphemeralGrace, DefaultEphemeralGrace),
		eph: map[uint64]*ephTimer{}, importIDs: map[importKey]uint64{}, looks: map[keys.MachinePublic]exportLook{}, feedState: feedState{feeds: map[*LinkImporter]bool{}}, linkMaxImports: cmp.Or(d.LinkMaxImports, DefaultLinkMaxImports),
		linkMaxPeers: cmp.Or(d.LinkMaxPeers, DefaultLinkMaxPeers),
		linkLocalEPs: d.LinkLocalEndpoints, reservedKeys: slices.Clone(d.ReservedKeys), linkTTL: cmp.Or(d.LinkStaleTTL, DefaultLinkStaleTTL),
		allowPrivate: d.LinkAllowPrivate}
	s.imports.Store(&map[string]*imported{})
	if !s.pool4.IsValid() {
		s.pool4 = DefaultIPv4Pool
	}
	s.hub = newHub(d.Hub, s.clock, s.random, s.logf)
	s.hub.build = s.buildMaps
	s.hub.ended = s.streamEnded
	s.notify = d.Notifier
	if s.notify == nil {
		s.notify = s.hub
	}
	s.relay = d.Relay
	if d.LinkRelay != nil {
		s.linkRelay, s.relayKick = d.LinkRelay, make(chan struct{}, 1)
		s.notify = relayNotifier{s.notify, s}
	}
	s.derp.Store(&wire.DERPMap{})
	return s
}

// SetDERPMap sets the DERP map every netmap carries from now on (the
// zero map: none) and pushes it to the open streams. The map is copied.
func (s *Service) SetDERPMap(m wire.DERPMap) {
	c := wire.DERPMap{}
	if len(m.Regions) > 0 {
		c.Regions = make(map[int]wire.DERPRegion, len(m.Regions))
		for id, r := range m.Regions {
			r.Nodes = slices.Clone(r.Nodes)
			c.Regions[id] = r
		}
	}
	s.derp.Store(&c)
	s.notify.NotifyAll()
}

// AdmitRelayClient reports whether node key k may use the DERP relay: it
// must belong to a registered node (deleted nodes have no row) whose key
// has not expired. Any store failure refuses, so admission fails closed.
func (s *Service) AdmitRelayClient(ctx context.Context, k keys.NodePublic) bool {
	expired := false
	err := s.store.View(ctx, func(tx Tx) error {
		n, err := tx.NodeByNodeKey(k)
		expired = err == nil && n.Expired(s.clock.Now())
		return err
	})
	if err != nil && !errors.Is(err, ErrNotFound) {
		if n, log := s.admitFails.Fail(); log {
			s.logf("core: DERP admission of %s refused: %v (store failure %d)", k, err, n)
		}
		return false
	}
	// The store answered (a registered key, or none): any outage is over.
	if n := s.admitFails.Recover(); n > 0 {
		s.logf("core: DERP admission: store recovered after %d failures", n)
	}
	return err == nil && !expired
}

// Expired reports whether node n's key has expired on the Service's
// Clock (the one rule every listing and check uses).
func (s *Service) Expired(n Node) bool { return n.Expired(s.clock.Now()) }

// NotifyNodeChanged pushes fresh netmaps showing node id's change.
func (s *Service) NotifyNodeChanged(id uint64) { s.notify.NotifyNodeChanged(id) }

// NotifyAll pushes fresh netmaps to every stream.
func (s *Service) NotifyAll() { s.notify.NotifyAll() }

// HubStats returns the stream hub's counters.
func (s *Service) HubStats() HubStats { return s.hub.snapshotStats() }

// Streams lists the nodes with an open stream, in ID order.
func (s *Service) Streams() []uint64 { return s.hub.streamIDs() }

// Init gives a new store its address pool (generating the ULA /48) and
// MagicDNS settings, and returns the pool. It is idempotent; Register
// does the same on first use.
func (s *Service) Init(ctx context.Context) (p Pool, err error) {
	err = s.store.Update(ctx, func(tx Tx) error {
		p, err = s.ensurePool(tx)
		return err
	})
	if err != nil {
		return Pool{}, fmt.Errorf("core: init: %w", err)
	}
	return p, nil
}

// ensurePool returns the store's pool, creating it if the store has none,
// with the MagicDNS settings of Deps: an explicit DNSAddr, else the
// pool's highest host address, except for a /30 (two host addresses),
// which gets none (DNSOff).
func (s *Service) ensurePool(tx Tx) (Pool, error) {
	p, err := tx.Pool()
	if err != nil || p.IPv4.IsValid() {
		return p, err
	}
	if err := ValidateIPv4Pool(s.pool4); err != nil {
		return Pool{}, err
	}
	if err := ValidateDNSSuffix(s.suffix); err != nil {
		return Pool{}, err
	}
	p = Pool{IPv4: s.pool4, DNSAddr: s.dns4, DNSSuffix: s.suffix}
	switch {
	case s.dns4.IsValid():
		if err := ValidateDNSAddr(s.dns4, s.pool4); err != nil {
			return Pool{}, err
		}
	case s.pool4.Bits() >= MaxIPv4PoolBits:
		p.DNSOff = true
	default:
		p.DNSAddr, _ = topFreeHost(s.pool4, nil) // drop: a /29 or wider pool always has a host address
	}
	// RFC 4193 ULA: fd00::/8 plus a random 40-bit global ID.
	var ula [16]byte
	ula[0] = 0xfd
	if _, err := io.ReadFull(s.random, ula[1:6]); err != nil {
		return Pool{}, fmt.Errorf("generating the ULA prefix: %w", err)
	}
	p.IPv6 = netip.PrefixFrom(netip.AddrFrom16(ula), 48)
	if err := tx.SetPool(p); err != nil {
		return Pool{}, err
	}
	s.logf("address pool: %s and %s; %s", p.IPv4, p.IPv6, DNSSummary(p))
	return p, nil
}

// DNSSummary describes p's MagicDNS settings for a log line.
func DNSSummary(p Pool) string {
	if !p.DNSAddr.IsValid() {
		return "MagicDNS off"
	}
	return fmt.Sprintf("MagicDNS at %s for %s", p.DNSAddr, p.DNSSuffix)
}

// EnsureDNS completes the MagicDNS settings of a store made before
// MagicDNS existed (lochness-server serve runs it before it listens): a
// pool without a DNS address (and not DNSOff) gets the highest host
// address no node holds, and a missing suffix gets DefaultDNSSuffix;
// both are stored once and logged. When every host address is held,
// MagicDNS stays off (warned; tried again at the next call). A store
// without a pool is left alone: ensurePool sets both with the pool. It
// returns the pool.
func (s *Service) EnsureDNS(ctx context.Context) (p Pool, err error) {
	full := false
	var chose []string
	err = s.store.Update(ctx, func(tx Tx) error {
		full, chose = false, nil
		if p, err = tx.Pool(); err != nil || !p.IPv4.IsValid() {
			return err
		}
		if p.DNSSuffix == "" {
			p.DNSSuffix = DefaultDNSSuffix
			chose = append(chose, "suffix "+p.DNSSuffix)
		}
		if !p.DNSAddr.IsValid() && !p.DNSOff {
			nodes, err := tx.Nodes()
			if err != nil {
				return err
			}
			used := map[netip.Addr]bool{}
			for _, n := range nodes {
				for _, a := range n.Addresses {
					used[a.Addr()] = true
				}
			}
			var ok bool
			if p.DNSAddr, ok = topFreeHost(p.IPv4, used); ok {
				chose = append(chose, "service address "+p.DNSAddr.String())
			}
			full = !ok
		}
		if len(chose) == 0 {
			return nil
		}
		return tx.SetPool(p)
	})
	if err != nil {
		return Pool{}, fmt.Errorf("core: MagicDNS settings: %w", err)
	}
	if len(chose) > 0 {
		s.logf("MagicDNS: stored %s for pool %s", strings.Join(chose, " and "), p.IPv4)
	}
	if full {
		s.logf("warning: MagicDNS is off: every host address of pool %s is held by a node, so none is free for the service address", p.IPv4)
	}
	return p, nil
}

// Register registers the machine (already authenticated by the control
// channel) under req.NodeKey. A machine whose NodeKey is already its own
// is answered as before (same ID and addresses; hostname and disco key
// refreshed) without looking at the auth key, unless that key has expired:
// then the answer is a refusal with NodeKeyExpired set, auth key or not,
// as an expired key must be rotated. A new machine, or a known machine
// binding a new NodeKey (a rotation, which keeps the ID and addresses),
// needs a valid pre-auth key; a rotation that names an OldNodeKey other
// than the machine's current key is refused. Every granted binding of a
// NodeKey sets KeyExpiry from Deps.KeyExpiry (none with NoExpiry). A
// refusal is a response with Authorized false and Error set, and changes
// nothing; the error result is for malformed requests (ErrInvalidRequest),
// an exhausted pool (ErrPoolExhausted) and store failures.
func (s *Service) Register(ctx context.Context, machine keys.MachinePublic, req wire.RegisterRequest) (wire.RegisterResponse, error) {
	if machine.IsZero() {
		return wire.RegisterResponse{}, fmt.Errorf("core: register: %w: zero machine key", ErrInvalidRequest)
	}
	if err := checkRequest("register", req, req.DiscoKey); err != nil {
		return wire.RegisterResponse{}, err
	}
	var resp wire.RegisterResponse
	var out regOut
	s.heldMu.Lock()
	err := s.store.Update(ctx, func(tx Tx) (err error) {
		out = regOut{}
		resp, err = s.registerTx(tx, machine, req, &out)
		return err
	})
	if err == nil && resp.Authorized {
		for k, id := range s.held {
			if id == resp.NodeID && k != req.NodeKey {
				delete(s.held, k)
			}
		}
		s.held[req.NodeKey] = resp.NodeID
		s.noteExpiryLocked(out.expiry)
	}
	s.heldMu.Unlock()
	if err != nil {
		if errors.Is(err, ErrPoolExhausted) {
			// Core is the only layer that logs pool exhaustion.
			if n, log := s.exhausted.Fail(); log {
				s.logf("register: refused %s: address pool %s is exhausted (refusal %d)", machine, out.pool, n)
			}
		}
		return wire.RegisterResponse{}, fmt.Errorf("core: register: %w", err)
	}
	if !resp.Authorized {
		// resp.Error is one of checkAuthKey's or registerTx's fixed texts;
		// it never holds the auth key.
		if n, log := s.refusals.Fail(); log {
			s.logf("register: refused %s: %s (refusal %d)", machine, resp.Error, n)
		}
		return resp, nil
	}
	s.logf("register: %s as node %d %v", machine, resp.NodeID, resp.Addresses)
	if !out.old.IsZero() {
		s.hub.closeNode(resp.NodeID)        // its stream was opened under the old node key
		s.evict([]keys.NodePublic{out.old}) // the relay admitted the old key, which is no longer registered
	}
	s.notify.NotifyNodeChanged(resp.NodeID)
	return resp, nil
}

// regOut is what Register's transaction reports besides its response.
type regOut struct {
	old    keys.NodePublic // the key a known machine gave up by binding req.NodeKey, valid when authorized
	pool   netip.Prefix    // the IPv4 pool, once read (for the exhaustion line)
	expiry time.Time       // the KeyExpiry granted
}

// registerTx is Register's transaction.
func (s *Service) registerTx(tx Tx, machine keys.MachinePublic, req wire.RegisterRequest, out *regOut) (wire.RegisterResponse, error) {
	now := s.clock.Now()
	nodes := onceNodes(tx)
	n, err := tx.NodeByMachine(machine)
	switch {
	case err == nil && n.NodeKey == req.NodeKey:
		if n.Expired(now) {
			return wire.RegisterResponse{Error: "node key has expired: register a new node key with an auth key", NodeKeyExpired: true}, nil
		}
		if n.Name, err = uniqueName(nodes, n, req.Hostname); err != nil {
			return wire.RegisterResponse{}, err
		}
		n.DiscoKey = req.DiscoKey
		out.expiry = n.KeyExpiry
		return granted(n), tx.UpdateNode(n)
	case errors.Is(err, ErrNotFound):
		n = Node{Machine: machine, Created: now}
	case err != nil:
		return wire.RegisterResponse{}, err
	}
	// Every check comes before the first write, so a refusal writes
	// nothing.
	if _, err := tx.NodeByNodeKey(req.NodeKey); err == nil {
		return refused("node key is registered to another machine"), nil
	} else if !errors.Is(err, ErrNotFound) {
		return wire.RegisterResponse{}, err
	}
	// A new machine has no current key to check OldNodeKey against: its
	// registration is a new node either way.
	if n.ID != 0 && !req.OldNodeKey.IsZero() && req.OldNodeKey != n.NodeKey {
		return refused("old node key is not this machine's current node key"), nil
	}
	k, why, err := checkAuthKey(tx, req.AuthKey, now)
	if err != nil || why != "" {
		return refused(why), err
	}
	pool, err := s.ensurePool(tx)
	if err != nil {
		return wire.RegisterResponse{}, err
	}
	out.pool = pool.IPv4
	if !k.Reusable {
		if err := tx.MarkPreAuthKeyUsed(k.ID); err != nil {
			return wire.RegisterResponse{}, err
		}
	}
	prev := n.NodeKey
	if n.Name, err = uniqueName(nodes, n, req.Hostname); err != nil {
		return wire.RegisterResponse{}, err
	}
	n.NodeKey, n.DiscoKey = req.NodeKey, req.DiscoKey
	n.AuthKeyID, n.Ephemeral = k.ID, k.Ephemeral
	// A new node takes its key's tags; a rotation keeps the node's tags
	// unless the new key carries some, which then replace them.
	if len(k.Tags) > 0 {
		n.Tags = slices.Clone(k.Tags)
	}
	n.KeyExpiry = time.Time{}
	if s.expiry > 0 && !n.NoExpiry {
		n.KeyExpiry = now.Add(s.expiry)
	}
	out.expiry = n.KeyExpiry
	if n.ID != 0 { // known machine, new node key: keeps ID and addresses
		out.old = prev
		return granted(n), tx.UpdateNode(n)
	}
	all, _ := nodes() // drop: uniqueName read the table for this new node (its Name was "") and returned any error
	if n.Addresses, err = allocate(all, pool); err != nil {
		return wire.RegisterResponse{}, err
	}
	n.ID, err = tx.InsertNode(n)
	return granted(n), err
}

func granted(n Node) wire.RegisterResponse {
	return wire.RegisterResponse{NodeID: n.ID, Addresses: slices.Clone(n.Addresses), Authorized: true}
}

func refused(why string) wire.RegisterResponse { return wire.RegisterResponse{Error: why} }

// allocate returns the lowest free IPv4 address of the pool (never the
// network or broadcast address, nor the MagicDNS address) and its IPv6 twin: the
// ULA /48 with the IPv4 address in the low 32 bits.
func allocate(nodes []Node, p Pool) ([]netip.Prefix, error) {
	used := map[netip.Addr]bool{}
	for _, n := range nodes {
		for _, a := range n.Addresses {
			used[a.Addr()] = true
		}
	}
	for a := p.IPv4.Addr().Next(); p.IPv4.Contains(a.Next()); a = a.Next() {
		if a == p.DNSAddr || used[a] {
			continue
		}
		v6, v4 := p.IPv6.Addr().As16(), a.As4()
		copy(v6[12:], v4[:])
		return []netip.Prefix{netip.PrefixFrom(a, 32), netip.PrefixFrom(netip.AddrFrom16(v6), 128)}, nil
	}
	return nil, fmt.Errorf("%w (IPv4 pool %s)", ErrPoolExhausted, p.IPv4)
}

// nodeName turns a hostname into a DNS label: its first dot-separated
// part, lowercased, with anything outside [a-z0-9] replaced by '-',
// trimmed of '-' and cut to 63 bytes; "node" if nothing is left.
func nodeName(hostname string) string {
	label, _, _ := strings.Cut(strings.ToLower(hostname), ".")
	b := []byte(label)
	for i, c := range b {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			b[i] = '-'
		}
	}
	name := strings.Trim(string(b[:min(len(b), wire.MaxDNSLabelLen)]), "-")
	if name == "" {
		return "node"
	}
	return name
}

// uniqueName is n's DNS label after a registration naming hostname:
// nodeName(hostname), or with "-2", "-3", ... when another node holds
// that (the base cut so the label stays within 63 bytes). A name n
// already holds for the same base (base or base-N) is kept without
// reading the node table, so a re-registration never renames a node and
// the common path stays a single-row write. Names in a store from before
// this rule may repeat; MagicDNS records then go to the lowest ID.
func uniqueName(all func() ([]Node, error), n Node, hostname string) (string, error) {
	base := nodeName(hostname)
	if n.Name == base || n.Name != "" && n.Name == numbered(base, n.Name) {
		return n.Name, nil
	}
	nodes, err := all()
	if err != nil {
		return "", err
	}
	taken := make(map[string]bool, len(nodes))
	for _, o := range nodes {
		if o.ID != n.ID {
			taken[o.Name] = true
		}
	}
	name := base
	for i := 2; taken[name]; i++ {
		suf := "-" + strconv.Itoa(i)
		name = strings.TrimRight(base[:min(len(base), wire.MaxDNSLabelLen-len(suf))], "-") + suf
	}
	return name, nil
}

// onceNodes reads tx's node table on its first call and returns that
// read from then on, so a registration that names a node and allocates
// it reads the table once.
func onceNodes(tx Tx) func() ([]Node, error) {
	var nodes []Node
	read := false
	return func() (ns []Node, err error) {
		if !read {
			if nodes, err = tx.Nodes(); err != nil {
				return nil, err
			}
			read = true
		}
		return nodes, nil
	}
}

// numbered is the form base-N that name has, or "" if name is not base
// with a number of 2 or more appended under uniqueName's cut.
func numbered(base, name string) string {
	i := strings.LastIndexByte(name, '-')
	if i < 0 {
		return ""
	}
	if k, err := strconv.Atoi(name[i+1:]); err != nil || k < 2 || strconv.Itoa(k) != name[i+1:] {
		return ""
	}
	suf := name[i:]
	return strings.TrimRight(base[:min(len(base), wire.MaxDNSLabelLen-len(suf))], "-") + suf
}

// checkRequest is the field check every node request passes first: v's
// own limits (ErrInvalidRequest), then a non-zero disco key
// (ErrNoDiscoKey). op names the request in the error ("core: <op>: ...").
func checkRequest(op string, v interface{ Validate() error }, disco keys.DiscoPublic) error {
	if err := v.Validate(); err != nil {
		return fmt.Errorf("core: %s: %w: %v", op, ErrInvalidRequest, err)
	}
	if disco.IsZero() {
		return fmt.Errorf("core: %s: %w", op, ErrNoDiscoKey)
	}
	return nil
}

// Map serves the netmap of an authorized machine whose current NodeKey is
// req.NodeKey and has not expired: it records the reported disco key and endpoints (in the
// order sent) and the time, and returns the node, its peers and the
// overlay prefixes, all from one transaction. Any other caller gets
// ErrNotAuthorized, and nothing is recorded. A changed disco key or
// endpoint list is pushed to every stream. req.Stream is ignored here
// (OpenStream serves streams).
func (s *Service) Map(ctx context.Context, machine keys.MachinePublic, req wire.MapRequest) (wire.MapResponse, error) {
	if err := checkRequest("map", req, req.DiscoKey); err != nil {
		return wire.MapResponse{}, err
	}
	resp, id, changed, err := s.mapTx(ctx, machine, req, s.hub.online(), false)
	if err != nil {
		return wire.MapResponse{}, err
	}
	if changed {
		s.notify.NotifyNodeChanged(id)
	}
	return resp, nil
}

// OpenStream starts a netmap stream for an authorized machine under the
// same rule as Map (and records the same fields): the first netmap and
// every later one go to sink, keepalives in between, until the returned
// end is called (the connection closed) or the hub closes sink (the node
// was deleted, the stream stalled, or the node opened another stream).
// The node shows online while the stream is open and for
// HubConfig.OfflineGrace after it ends. A refused caller gets
// ErrNotAuthorized with nothing recorded and is never in the hub; a new
// stream beyond HubConfig.MaxStreams gets ErrStreamLimit, also with
// nothing recorded. end may be called more than once.
func (s *Service) OpenStream(ctx context.Context, machine keys.MachinePublic, req wire.MapRequest, sink StreamSink) (end func(), err error) {
	if err := checkRequest("map stream", req, req.DiscoKey); err != nil {
		return nil, err
	}
	// heldMu orders the attach against Run's reloads and DeleteNode: a
	// deletion committed after the authorization below is either seen by a
	// later reload (which closes this stream) or comes after the attach.
	s.heldMu.Lock()
	epoch := s.hub.epochNow()
	resp, id, changed, err := s.mapTx(ctx, machine, req, s.hub.online(), true)
	if err != nil {
		s.heldMu.Unlock()
		return nil, err
	}
	sess, cameOnline := s.hub.attach(id, sink, &resp, epoch)
	s.held[req.NodeKey] = id
	// Every key held has its expiry noted, however the server learnt of
	// it (here: a registration this process did not make).
	s.noteExpiryLocked(resp.Self.KeyExpiry)
	s.heldMu.Unlock()
	s.cancelEphemeral(id)
	if changed || cameOnline {
		s.notify.NotifyNodeChanged(id)
	}
	return sess.end, nil
}

// mapTx is Map's transaction. For a stream it also checks the hub's stream
// cap before writing and shows the node itself online. changed reports a
// new disco key or endpoint list.
func (s *Service) mapTx(ctx context.Context, machine keys.MachinePublic, req wire.MapRequest, online map[uint64]bool, stream bool) (resp wire.MapResponse, id uint64, changed bool, err error) {
	err = s.store.Update(ctx, func(tx Tx) error {
		now := s.clock.Now() // one instant per transaction: the expiry check, LastSeen and the netmap agree
		self, err := tx.NodeByMachine(machine)
		if errors.Is(err, ErrNotFound) || err == nil && (self.NodeKey != req.NodeKey || self.Expired(now)) {
			return ErrNotAuthorized
		}
		if err != nil {
			return err
		}
		if stream {
			if err := s.hub.admit(self.ID); err != nil {
				return err
			}
			online[self.ID] = true
		}
		routes := normRoutes(req.AdvertiseRoutes)
		newRoutes := !slices.Equal(self.AdvertisedRoutes, routes)
		hostKeys := slices.Clone(req.SSHHostKeys) // checked by Validate (checkRequest)
		changed = self.DiscoKey != req.DiscoKey || !slices.Equal(self.Endpoints, req.Endpoints) || self.HomeDERP != req.HomeDERP || newRoutes ||
			!slices.Equal(self.SSHHostKeys, hostKeys)
		self.DiscoKey, self.Endpoints, self.HomeDERP, self.AdvertisedRoutes = req.DiscoKey, slices.Clone(req.Endpoints), req.HomeDERP, routes
		self.SSHHostKeys = hostKeys
		self.LastSeen = now
		if err := tx.UpdateNode(self); err != nil {
			return err
		}
		nodes, err := tx.Nodes()
		if err != nil {
			return err
		}
		s.checkHostKeys(nodes)
		pool, err := tx.Pool()
		if err != nil {
			return err
		}
		if newRoutes {
			s.noteRefusedRoutes(self, pool)
		}
		prim := primaryRoutes(nodes, pool, now)
		acl, links, err := s.resolveTx(tx, nodes, pool, now, prim)
		if err != nil {
			return err
		}
		c := s.aclFor(acl, self.ID)
		id, resp = self.ID, buildMap(self, nodes, pool, online, s.derp.Load(), now, c, prim, s.importedFor(self.ID, c, links, s.linkPeers(links, nodes)))
		return nil
	})
	switch {
	case errors.Is(err, ErrNotAuthorized):
		return wire.MapResponse{}, 0, false, ErrNotAuthorized
	case errors.Is(err, ErrStreamLimit):
		return wire.MapResponse{}, 0, false, ErrStreamLimit
	case err != nil:
		return wire.MapResponse{}, 0, false, fmt.Errorf("core: map: %w", err)
	}
	return resp, id, changed, nil
}

// buildMaps builds the netmaps of ids from one snapshot (the hub's build
// func); a deleted or expired node has no entry (its stream is closed).
func (s *Service) buildMaps(ids []uint64, online map[uint64]bool) (map[uint64]*wire.MapResponse, error) {
	out := make(map[uint64]*wire.MapResponse, len(ids))
	err := s.store.View(context.Background(), func(tx Tx) error {
		nodes, err := tx.Nodes()
		if err != nil {
			return err
		}
		s.checkHostKeys(nodes)
		pool, err := tx.Pool()
		if err != nil {
			return err
		}
		byID := make(map[uint64]int, len(nodes))
		for i, n := range nodes {
			byID[n.ID] = i
		}
		derp, now := s.derp.Load(), s.clock.Now()
		prim := primaryRoutes(nodes, pool, now)
		acl, links, err := s.resolveTx(tx, nodes, pool, now, prim)
		if err != nil {
			return err
		}
		peers := s.linkPeers(links, nodes)
		for _, id := range ids {
			if i, ok := byID[id]; ok && !nodes[i].Expired(now) {
				c := s.aclFor(acl, id)
				nm := buildMap(nodes[i], nodes, pool, online, derp, now, c, prim, s.importedFor(id, c, links, peers))
				out[id] = &nm
			}
		}
		return nil
	})
	return out, err
}

// checkHostKeys keeps of each node's stored SSH host keys only those
// wire.CheckSSHHostKeys accepts one by one, none twice and at most
// wire.MaxSSHHostKeys: keys are checked when a node sends them, but a
// row edited by hand (or by a bug) must not fail every peer's netmap (a
// node refuses a netmap holding a node that fails Node.Validate). What
// it leaves out is logged through a throttle.
func (s *Service) checkHostKeys(nodes []Node) {
	for i, n := range nodes {
		if wire.CheckSSHHostKeys(n.SSHHostKeys) == nil {
			continue
		}
		var keep []string
		for _, k := range n.SSHHostKeys {
			if len(keep) < wire.MaxSSHHostKeys && !slices.Contains(keep, k) && wire.CheckSSHHostKeys([]string{k}) == nil {
				keep = append(keep, k)
			}
		}
		nodes[i].SSHHostKeys = keep
		if c, log := s.hostKeyFails.Fail(); log {
			s.logf("core: node %d: %d of its %d stored SSH host keys are invalid, repeated or past the limit and left out of netmaps (failure %d)",
				n.ID, len(n.SSHHostKeys)-len(keep), len(n.SSHHostKeys), c)
		}
	}
}

// buildMap builds self's netmap at now under acl, self's part of the
// policy: its peers are the unexpired nodes acl lets it see, then the
// imported nodes it sees (imported, importedFor), and its packet filter
// and SSH grants are acl's; prim is the snapshot's primaryRoutes. Imported
// nodes get no MagicDNS records (plan 7 Phase 5). The DERP map, the
// filter's prefix lists and the grants' user lists are shared, not
// copied: no netmap reader modifies them.
func buildMap(self Node, nodes []Node, p Pool, online map[uint64]bool, derp *wire.DERPMap, now time.Time, acl policy.Compiled,
	prim map[uint64][]netip.Prefix, imported []wire.Node) wire.MapResponse {
	r := wire.MapResponse{Self: wireNode(self, online, now, prim[self.ID]), OverlayPrefixes: []netip.Prefix{p.IPv4, p.IPv6}, DERPMap: *derp,
		PacketFilter: acl.Filter, SSH: acl.SSH}
	for _, n := range nodes {
		if n.ID != self.ID && !n.Expired(now) && acl.Sees(n.ID) {
			r.Peers = append(r.Peers, wireNode(n, online, now, prim[n.ID]))
		}
	}
	if p.DNSAddr.IsValid() {
		r.DNS = dnsConfig(p, r.Self, r.Peers, imported)
	}
	r.Peers = append(r.Peers, imported...)
	return r
}

// dnsConfig is the MagicDNS part of a netmap: records for self, the
// peers it sees (never a node the policy hides) and the imported nodes
// it sees, first holder of a name winning (self, then local peers in ID
// order, then imports in link name order), so no import can take a local
// name. An imported node's name is LABEL.LINK (a label is unique within
// its link, a link name among links), so its record is
// LABEL.LINK.<suffix>, and it has its IPv6 address only (AAAA). A stored
// name that is not a valid label under the suffix is left out rather
// than failing the node's Validate.
func dnsConfig(p Pool, self wire.Node, peers, imported []wire.Node) *wire.DNSConfig {
	c := &wire.DNSConfig{Suffix: p.DNSSuffix, ServiceAddr: p.DNSAddr, SearchDomains: []string{p.DNSSuffix},
		Records: make(map[string][]netip.Addr, len(peers)+len(imported)+1)}
	for _, n := range slices.Concat([]wire.Node{self}, peers, imported) {
		name := n.Name + "." + p.DNSSuffix
		if _, dup := c.Records[name]; dup || len(n.Addresses) == 0 || wire.CheckDNSName(name) != nil {
			continue
		}
		as := make([]netip.Addr, len(n.Addresses))
		for i, a := range n.Addresses {
			as[i] = a.Addr()
		}
		c.Records[name] = as
	}
	return c
}

// WireNode is n as the netmap and admin listings describe it at now:
// Expired is the server's decision, and online whether n is shown online.
// It carries no routes (a netmap adds the node's primary routes).
func WireNode(n Node, online map[uint64]bool, now time.Time) wire.Node {
	return wireNode(n, online, now, nil)
}

// wireNode is WireNode with n's primary routes, which are also in its
// AllowedIPs: the only prefixes besides its own addresses a peer sends
// to it.
func wireNode(n Node, online map[uint64]bool, now time.Time, routes []netip.Prefix) wire.Node {
	return wire.Node{
		ID: n.ID, Name: n.Name, NodeKey: n.NodeKey, DiscoKey: n.DiscoKey,
		Addresses: slices.Clone(n.Addresses), AllowedIPs: slices.Concat(n.Addresses, routes), PrimaryRoutes: slices.Clone(routes),
		Endpoints: slices.Clone(n.Endpoints), Online: online[n.ID], KeyExpiry: n.KeyExpiry, HomeDERP: n.HomeDERP,
		Expired: n.Expired(now), SSHHostKeys: slices.Clone(n.SSHHostKeys),
	}
}

// ListNodes returns every registered node in ID order.
func (s *Service) ListNodes(ctx context.Context) (nodes []Node, err error) {
	err = s.store.View(ctx, func(tx Tx) error {
		nodes, err = tx.Nodes()
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("core: list nodes: %w", err)
	}
	return nodes, nil
}

// DeleteNode removes node id (ErrNotFound if there is none) and bumps
// the store generation, so a server running in another process notices.
// The machine then needs a pre-auth key to register again, and its
// addresses become free. In this process its stream is closed, every
// other node is told, and its relay connections are dropped.
func (s *Service) DeleteNode(ctx context.Context, id uint64) error {
	var gone keys.NodePublic
	s.heldMu.Lock()
	err := s.store.Update(ctx, func(tx Tx) error {
		// The key is read from the row, not from held, which is empty
		// until Run's first reload.
		nodes, err := tx.Nodes()
		if err != nil {
			return err
		}
		if i := slices.IndexFunc(nodes, func(n Node) bool { return n.ID == id }); i >= 0 {
			gone = nodes[i].NodeKey
		}
		return errors.Join(tx.DeleteNode(id), tx.BumpGeneration())
	})
	if err == nil {
		for k, kid := range s.held {
			if kid == id {
				delete(s.held, k)
			}
		}
	}
	s.heldMu.Unlock()
	if err != nil {
		return fmt.Errorf("core: delete node %d: %w", id, err)
	}
	s.logf("deleted node %d", id)
	s.removed([]heldNode{{id, gone}})
	return nil
}

// heldNode is one entry of the held set.
type heldNode struct {
	id  uint64
	key keys.NodePublic
}

// removed handles nodes that are gone, after heldMu is released: every
// stream is told, their own streams are closed and the relay drops their
// keys.
func (s *Service) removed(gone []heldNode) {
	ks := make([]keys.NodePublic, 0, len(gone))
	for _, g := range gone {
		s.notify.NotifyNodeChanged(g.id)
		s.hub.closeNode(g.id)
		ks = append(ks, g.key)
	}
	s.evict(ks)
}

// evict tells the relay (if any) to drop the connections of ks.
func (s *Service) evict(ks []keys.NodePublic) {
	if s.relay == nil {
		return
	}
	for _, k := range ks {
		s.relay.Evict(k)
	}
}

// Run does the Service's background work until ctx is done: it polls the
// store generation every GenerationPollInterval and, on each change (once
// at the start, and once the Clock reaches the next key expiry), reloads
// the registered node set and diffs it against the keys this server
// holds, so a node deleted or expired by another process (lochness-server
// nodes delete|expire) or by time loses its stream, its relay connections
// and its place in every netmap, whether or not it had a stream. The first
// reload also starts the ephemeral GC of ephemeral nodes that are offline
// and brings back the links' stored imports (loadImports); every poll
// drops the imports of links silent for the stale TTL (expireImports),
// and every LinkPruneInterval it prunes old invites and tombstones
// (pruneLinkState). With a Deps.LinkRelay it also runs the relay loop
// (relayLoop). When Run returns the hub and the ephemeral GC arm no more timers.
func (s *Service) Run(ctx context.Context) {
	defer s.hub.stop()
	defer s.stopEphemeral()
	if s.linkRelay != nil {
		relayed := make(chan struct{})
		go func() {
			defer close(relayed)
			s.relayLoop(ctx)
		}()
		defer func() { <-relayed }()
	}
	var last uint64
	var pruned time.Time
	loaded := false
	t := s.clock.NewTimer(0)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C():
		}
		gen, err := s.store.Generation(ctx)
		if err == nil && (!loaded || gen != last || s.expiryDue()) {
			var nodes []Node
			if nodes, err = s.reload(ctx, loaded); err == nil {
				if !loaded {
					s.armOffline(nodes)
					s.startImports(ctx)
				}
				last, loaded = gen, true
			}
		}
		s.expireImports(ctx)
		if now := s.clock.Now(); pruned.IsZero() || now.Sub(pruned) >= LinkPruneInterval {
			s.pruneLinkState(ctx)
			pruned = now
		}
		switch {
		case err == nil:
			if n := s.watchFails.Recover(); n > 0 {
				s.logf("core: watching the store for admin writes: recovered after %d failures", n)
			}
		case ctx.Err() == nil: // a failure while Run is stopping is not counted
			if n, log := s.watchFails.Fail(); log {
				s.logf("core: watching the store for admin writes: %v (failure %d)", err, n)
			}
		}
		t.Reset(GenerationPollInterval)
	}
}

// reload replaces the held key set with the store's unexpired keys and
// handles the nodes that are gone (deleted, expired, or re-keyed away from
// the key held). With notifyAdded (every reload but Run's first, whose
// held set is not yet the store's), a node held now but not before (its
// expiry lifted, or registered by another process) is pushed to the
// streams too. It returns the nodes read.
func (s *Service) reload(ctx context.Context, notifyAdded bool) ([]Node, error) {
	s.heldMu.Lock()
	nodes, err := s.ListNodes(ctx)
	var doc []byte
	var links []Link
	if err == nil {
		links, err = s.Links(ctx)
	}
	if err == nil {
		doc, err = s.Policy(ctx)
	}
	hasDoc := err == nil
	if errors.Is(err, ErrNotFound) {
		err = nil
	}
	if err != nil {
		s.heldMu.Unlock()
		return nil, err
	}
	// A policy or tags changed by another process change netmaps without
	// adding or removing a node: push them all. Run's first reload has no
	// fingerprint to compare with, while streams opened before it may have
	// been built from an older policy: it pushes when any stream is open.
	// (Lock order: heldMu, then the hub's.)
	fp := aclFingerprint(doc, hasDoc, nodes, links)
	aclChanged := fp != s.aclFP && (notifyAdded || len(s.hub.streamIDs()) > 0)
	s.aclFP = fp
	now := s.clock.Now()
	next := make(map[keys.NodePublic]uint64, len(nodes))
	s.nextExpiry = time.Time{}
	for _, n := range nodes {
		if n.Expired(now) {
			continue
		}
		next[n.NodeKey] = n.ID
		s.noteExpiryLocked(n.KeyExpiry)
	}
	var gone []heldNode
	for k, id := range s.held {
		if next[k] != id {
			gone = append(gone, heldNode{id, k})
		}
	}
	var added []uint64
	for k, id := range next {
		if notifyAdded && s.held[k] != id {
			added = append(added, id)
		}
	}
	s.held = next
	s.heldMu.Unlock()
	s.pruneImports(links)
	// A link's LANEndpoints set by another process: what it imported is
	// validated again (the fingerprint holds the switch, so the push
	// below carries the result). A validation that failed fails the
	// reload, after everything else in it is done: Run's next poll
	// reloads again, its fingerprint unchanged, and pushes on its own
	// what the retry changed.
	switched, rerr := s.revalidateSwitched(ctx, links)
	if aclChanged {
		s.logf("core: the policy, node tags, routes or links changed in the store; pushing fresh netmaps")
		s.notify.NotifyAll()
	} else if switched {
		s.notify.NotifyAll()
	}
	slices.Sort(added)
	for _, id := range added {
		s.notify.NotifyNodeChanged(id)
	}
	slices.SortFunc(gone, func(a, b heldNode) int { return cmp.Compare(a.id, b.id) })
	if len(gone) > 0 {
		ids := make([]uint64, len(gone))
		for i, g := range gone {
			ids[i] = g.id
		}
		s.logf("nodes %v were removed by another process or their keys expired", ids)
	}
	s.removed(gone)
	return nodes, rerr
}

// PreAuthKeyOptions configure a new pre-auth key.
type PreAuthKeyOptions struct {
	Reusable  bool          // usable any number of times until it expires
	Ephemeral bool          // nodes it registers are ephemeral (plan 3)
	Expiry    time.Duration // lifetime; must be positive
	Tags      []string      // ACL tags of the nodes it registers (policy.CheckTags)
}

// Pre-auth key text: authKeyPrefix, the 16-hex-digit ID, '-', and the
// 64-hex-digit secret.
const (
	authKeyPrefix = "lnauth-"
	idBytes       = 8
	secretBytes   = 32
)

// CreatePreAuthKey makes a pre-auth key and returns its text, which holds
// the secret and is shown only now, and its stored form.
func (s *Service) CreatePreAuthKey(ctx context.Context, o PreAuthKeyOptions) (string, PreAuthKey, error) {
	if o.Expiry <= 0 {
		return "", PreAuthKey{}, fmt.Errorf("core: create pre-auth key: %w: expiry must be positive", ErrInvalidRequest)
	}
	tags, err := policy.CheckTags(o.Tags)
	if err != nil {
		return "", PreAuthKey{}, fmt.Errorf("core: create pre-auth key: %w: %v", ErrInvalidPolicy, err)
	}
	var raw [idBytes + secretBytes]byte
	if _, err := io.ReadFull(s.random, raw[:]); err != nil {
		return "", PreAuthKey{}, fmt.Errorf("core: create pre-auth key: %w", err)
	}
	id, secret := hex.EncodeToString(raw[:idBytes]), raw[idBytes:]
	now := s.clock.Now()
	k := PreAuthKey{ID: id, Hash: sha256.Sum256(secret), Reusable: o.Reusable, Ephemeral: o.Ephemeral,
		Created: now, Expires: now.Add(o.Expiry), Tags: tags}
	if err := s.store.Update(ctx, func(tx Tx) error { return errors.Join(tx.InsertPreAuthKey(k), tx.BumpGeneration()) }); err != nil {
		return "", PreAuthKey{}, fmt.Errorf("core: create pre-auth key: %w", err)
	}
	s.logf("created pre-auth key %s", id)
	return authKeyPrefix + id + "-" + hex.EncodeToString(secret), k, nil
}

// ListPreAuthKeys returns every pre-auth key (hashes only) in creation
// order.
func (s *Service) ListPreAuthKeys(ctx context.Context) (ks []PreAuthKey, err error) {
	err = s.store.View(ctx, func(tx Tx) error {
		ks, err = tx.PreAuthKeys()
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("core: list pre-auth keys: %w", err)
	}
	return ks, nil
}

// checkAuthKey looks up and checks the pre-auth key text. why is the
// refusal reason, or "" when the key may be used. The secret is compared
// as a hash in constant time; reasons other than "invalid" are given only
// to a caller who knows the secret.
func checkAuthKey(tx Tx, text string, now time.Time) (k PreAuthKey, why string, err error) {
	if text == "" {
		return k, "an auth key is required", nil
	}
	const invalid = "invalid auth key"
	id, secret, ok := parseSecret(text, authKeyPrefix)
	if !ok {
		return k, invalid, nil
	}
	if k, err = tx.PreAuthKey(id); errors.Is(err, ErrNotFound) {
		return k, invalid, nil
	} else if err != nil {
		return k, "", err
	}
	sum := sha256.Sum256(secret)
	switch {
	case subtle.ConstantTimeCompare(sum[:], k.Hash[:]) != 1:
		return k, invalid, nil
	case !now.Before(k.Expires):
		return k, "auth key has expired", nil
	case !k.Reusable && k.Used:
		return k, "auth key has already been used", nil
	}
	return k, "", nil
}
