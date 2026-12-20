package core

import (
	"context"
	"net/netip"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// Store is the persistence port. Every use case runs in one transaction:
// Update commits all of fn's writes together, or none of them when fn (or
// the commit) fails; View runs fn on a consistent snapshot and must not
// write. Transactions are serialisable. A canceled ctx makes both fail
// without running fn. Implementations: adapters/sqlite, and the in-memory
// storetest.NewMem for tests; storetest.Run is the contract.
type Store interface {
	Update(ctx context.Context, fn func(Tx) error) error
	View(ctx context.Context, fn func(Tx) error) error
	// Generation returns the admin-write counter (Tx.BumpGeneration),
	// committed by any process sharing the store; 0 before the first bump.
	// A running server polls it to notice writes made by lochness-server
	// subcommands in other processes.
	Generation(ctx context.Context) (uint64, error)
	Close() error
}

// Tx is the set of row operations available inside a transaction. Values
// returned are copies; lookups that find nothing return ErrNotFound. Slices
// read back may be nil where an empty slice was written. Times round-trip
// to the nanosecond (location not kept); the zero time round-trips as zero.
type Tx interface {
	// Pool returns the stored address pool, or the zero Pool before the
	// first SetPool.
	Pool() (Pool, error)
	SetPool(Pool) error

	NodeByID(id uint64) (Node, error)
	NodeByMachine(keys.MachinePublic) (Node, error)
	NodeByNodeKey(keys.NodePublic) (Node, error)
	// Nodes returns every node in ascending ID order.
	Nodes() ([]Node, error)
	// InsertNode stores n under a new ID, which it returns (n.ID is
	// ignored). IDs increase and are never reused. It fails when n's
	// machine key, node key or one of its addresses is already stored.
	InsertNode(n Node) (uint64, error)
	// UpdateNode replaces the node with n.ID, under the same uniqueness
	// rules as InsertNode.
	UpdateNode(n Node) error
	DeleteNode(id uint64) error

	PreAuthKey(id string) (PreAuthKey, error)
	// PreAuthKeys returns every pre-auth key in ascending creation order
	// (ties by ID).
	PreAuthKeys() ([]PreAuthKey, error)
	// InsertPreAuthKey fails when k.ID is already stored.
	InsertPreAuthKey(k PreAuthKey) error
	MarkPreAuthKeyUsed(id string) error

	APIKey(id string) (APIKey, error)
	// APIKeys returns every admin API key, revoked ones included, in
	// ascending creation order (ties by ID).
	APIKeys() ([]APIKey, error)
	// InsertAPIKey fails when k.ID is already stored.
	InsertAPIKey(k APIKey) error
	// RevokeAPIKey marks the key revoked (ErrNotFound if there is none);
	// revoking a revoked key succeeds.
	RevokeAPIKey(id string) error

	// Policy returns the stored ACL policy document as it was set, or
	// ErrNotFound when none is (every node may then reach every other).
	Policy() ([]byte, error)
	// SetPolicy stores the policy document (checked by the caller).
	SetPolicy(doc []byte) error

	// InsertTelemetry appends events for nodeID (ignoring each event's ID
	// and NodeID) and, when maxPerNode > 0, prunes the oldest rows for
	// nodeID so at most maxPerNode remain. It fails when nodeID does not
	// exist. An empty events slice is a no-op.
	InsertTelemetry(nodeID uint64, events []TelemetryEvent, maxPerNode int) error
	// ListTelemetry returns stored telemetry events matching filter,
	// ordered newest-first (descending At, ties by descending ID).
	ListTelemetry(filter TelemetryFilter) ([]TelemetryEvent, error)

	// Links returns every link to another server, with its exports and
	// rules, in ascending name order.
	Links() ([]Link, error)
	// InsertLink stores l. It fails when l's name, peer key or prefix is
	// already stored.
	InsertLink(l Link) error
	// UpdateLink replaces the link named l.Name (ErrNotFound if there is
	// none), its exports and rules included, under InsertLink's
	// uniqueness rules.
	UpdateLink(l Link) error
	// DeleteLink removes the link and its exports, rules and imports
	// (ErrNotFound if there is none); its tombstone, if any, stays.
	DeleteLink(name string) error
	// LinkImports returns what link name imported and when its peer was
	// last heard from (ErrNotFound if there is no such link; a link that
	// never imported has none, at the zero time).
	LinkImports(name string) (LinkImports, error)
	// SetLinkImports replaces what link name imported and its last
	// contact (ErrNotFound if there is no such link).
	SetLinkImports(name string, im LinkImports) error
	// SetLinkContact sets link name's last contact alone (ErrNotFound if
	// there is no such link).
	SetLinkContact(name string, at time.Time) error

	LinkInvite(id string) (LinkInvite, error)
	// LinkInvites returns every link invite in ascending creation order
	// (ties by ID).
	LinkInvites() ([]LinkInvite, error)
	// InsertLinkInvite fails when i.ID is already stored.
	InsertLinkInvite(i LinkInvite) error
	MarkLinkInviteUsed(id string) error
	DeleteLinkInvite(id string) error

	// LinkTombstones returns the removed links' tombstones in ascending
	// removal order (ties by incarnation, then peer key).
	LinkTombstones() ([]LinkTombstone, error)
	// InsertLinkTombstone stores t; one already stored for the same peer
	// key and incarnation is replaced (its name and removal time), never
	// an error: removing a link must not fail over its tombstone.
	InsertLinkTombstone(t LinkTombstone) error
	// DeleteLinkTombstones removes the tombstones removed before t.
	DeleteLinkTombstones(before time.Time) error

	// BumpGeneration adds one to the store's generation when the
	// transaction commits. Admin writes call it (node deletion, pre-auth
	// key creation), never the per-call writes of Map.
	BumpGeneration() error
}

// Random is the randomness port (crypto/rand.Reader in production).
type Random interface {
	Read(p []byte) (int, error)
}

// Pool is the overlay address space: every node gets one IPv4 address
// from IPv4 and the matching IPv6 address in IPv6, a ULA /48 generated
// once per server. It also holds the MagicDNS settings, chosen with the
// pool and fixed for the store's life like it.
type Pool struct {
	IPv4 netip.Prefix
	IPv6 netip.Prefix
	// DNSAddr is the MagicDNS service address (inside IPv4, where
	// allocate never hands it out, or outside it); zero = MagicDNS off,
	// or, while DNSOff is false, not chosen yet (Service.EnsureDNS).
	DNSAddr netip.Addr
	// DNSOff: MagicDNS was left off on purpose (a /30 pool initialized
	// without an explicit address), so EnsureDNS never picks one.
	DNSOff bool
	// DNSSuffix is the tailnet's DNS domain; "" in a store from before
	// MagicDNS (EnsureDNS stores DefaultDNSSuffix).
	DNSSuffix string
}

// Node is a registered machine. Its row is keyed by the machine key; its
// NodeKey belongs to no other machine.
type Node struct {
	ID        uint64
	Machine   keys.MachinePublic
	NodeKey   keys.NodePublic
	DiscoKey  keys.DiscoPublic
	Name      string           // DNS label derived from the hostname
	Addresses []netip.Prefix   // one IPv4 /32 and one IPv6 /128
	Endpoints []netip.AddrPort // as the node last reported them, in order
	HomeDERP  int              // DERP region ID the node last reported; 0 = none
	Ephemeral bool             // registered with an ephemeral key: deleted after a disconnect grace
	AuthKeyID string           // the pre-auth key that authorized it
	Created   time.Time
	LastSeen  time.Time // last authorized Map; zero = never
	// KeyExpiry is when the node's current NodeKey expires; zero = never
	// (rows from before plan 3, and nodes with NoExpiry). The server
	// decides expiry on its Clock (Node.Expired).
	KeyExpiry time.Time
	// NoExpiry: expiry is disabled for this node (nodes set-expiry ID
	// never), so a rotation leaves KeyExpiry zero.
	NoExpiry bool
	// Tags are the node's ACL tags ("tag:NAME", sorted, nil = none), from
	// its pre-auth key or the admin (policy.CheckTags).
	Tags []string
	// AdvertisedRoutes are the subnet routes the node last offered
	// (MapRequest.AdvertiseRoutes; sorted, no duplicates, nil = none),
	// refused ones included: routes list shows them as refused.
	AdvertisedRoutes []netip.Prefix
	// ApprovedRoutes are the routes an admin approved for the node
	// (sorted, nil = none). A route is served while it is both approved
	// and advertised (Service routes).
	ApprovedRoutes []netip.Prefix
	// SSHHostKeys are the SSH host keys the node last published
	// (MapRequest.SSHHostKeys, wire.CheckSSHHostKeys; nil = none), passed
	// to its peers in their netmaps.
	SSHHostKeys []string
}

// Expired reports whether n's key has expired at now: a KeyExpiry that is
// set and not after now.
func (n Node) Expired(now time.Time) bool { return !n.KeyExpiry.IsZero() && !now.Before(n.KeyExpiry) }

// PreAuthKey is a pre-authorization key as stored: the public ID and the
// SHA-256 of the secret, never the secret itself.
type PreAuthKey struct {
	ID        string // 16 hex digits
	Hash      [32]byte
	Reusable  bool
	Ephemeral bool
	Used      bool
	Created   time.Time
	Expires   time.Time
	Tags      []string // given to the nodes it registers (sorted, nil = none)
}

// APIKey is an admin API key as stored: the public ID and the SHA-256 of
// the secret, never the secret itself.
type APIKey struct {
	ID      string // 16 hex digits
	Hash    [32]byte
	Created time.Time
	Revoked bool
}

// TelemetryEvent is one diagnostic event stored for a node.
type TelemetryEvent struct {
	ID         int64
	NodeID     uint64
	At         time.Time
	ReceivedAt time.Time
	Kind       string
	Interface  string
	Detail     string
	Metrics    map[string]int64
}

// TelemetryFilter selects stored telemetry events. Zero fields do not
// filter. Since is inclusive (At >= Since). Limit <= 0 imposes no cap
// at the store layer.
type TelemetryFilter struct {
	NodeID uint64
	Kind   string
	Since  time.Time
	Limit  int
}

// Link is a link to another lochness server (plan 7): the peer's server
// key (pinned: the link channel authenticates both ends with their server
// keys), the URL it is dialed at, its overlay IPv6 /48 (every node
// imported over the link must lie inside it), the tags of the local nodes
// exported to it, and the link rules that decide which traffic crosses.
type Link struct {
	Name    string // a DNS label; imported nodes are named NODE.Name
	PeerKey keys.MachinePublic
	URL     string
	Prefix  netip.Prefix
	Created time.Time
	// Pending: the admin has not confirmed the peer's key yet (a link made
	// by an invite without a bound key); a pending link carries nothing.
	Pending bool
	// Incarnation is the random ID the two servers agreed on when the
	// link was made by an invite (every feed request carries it, and a
	// removed link's is never accepted again); 0 for a static link.
	Incarnation uint64
	// Exports are the tags (sorted, nil = none) whose nodes this server
	// exports to the peer.
	Exports []string
	// Rules are the link's rules in the order added (nil = none: no
	// traffic crosses the link).
	Rules []LinkRule
	// RelayOnly: the exported nodes are sent without endpoints, the
	// imported ones reach local netmaps without theirs, and the relay
	// passes no disco over the link either way (RelayView.RelayOnly), so
	// the two sides' nodes only ever meet through the relays (plan 7
	// Phase 5 and its final review): no device is told an address on the
	// other side, not even by a peer's modified node. It keeps this
	// side's endpoints from the peer's server only when set here.
	RelayOnly bool
	// LANEndpoints: loopback, link-local, private and shared endpoints are
	// exported and imported over this link (dropped by default; for two
	// networks on one LAN).
	LANEndpoints bool
}

// LinkRule allows traffic between the link's imported nodes and local
// nodes: one side is the single selector "link:NAME", the other local
// selectors (policy.ParseLinkRule). Ports and Proto are as in a policy
// rule (nil = every port, any protocol).
type LinkRule struct {
	Src, Dst     []string
	Ports, Proto []string
}

// LinkImports is what one link imported, as stored: the nodes its peer
// sent that the server kept (as the peer sent them; they are validated
// again when loaded), and when the peer was last heard from (the stale
// TTL counts from it; zero = never).
type LinkImports struct {
	Contact time.Time
	Nodes   []wire.LinkNode
}

// LinkInvite is a link invite as stored: the public ID and the SHA-256 of
// the secret, never the secret itself, the name of the link an accept
// creates, and the key the invite is bound to (zero = any: the link then
// starts pending on this side).
type LinkInvite struct {
	ID      string // 16 hex digits
	Hash    [32]byte
	Name    string
	PeerKey keys.MachinePublic
	Created time.Time
	Expires time.Time
	Used    bool
}

// LinkTombstone is a removed link's peer key and incarnation (0 for a
// static link), kept so the incarnation is never accepted again and the
// peer is answered Unlink, with the link's name when it was removed.
// The peer key and incarnation identify it: two links of different
// peers may have held one incarnation.
type LinkTombstone struct {
	Incarnation uint64
	PeerKey     keys.MachinePublic
	Name        string
	Removed     time.Time
}
