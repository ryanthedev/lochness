package wire

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
)

// Field limits enforced by the Validate methods. Messages arrive from the
// other side of the control channel, so both ends validate what they
// receive.
const (
	MaxHostnameLen  = 255  // bytes
	MaxAuthKeyLen   = 256  // bytes
	MaxErrorLen     = 1024 // bytes
	MaxAddresses    = 8    // per node
	MaxAllowedIPs   = 1024 // per node
	MaxEndpoints    = 64   // per node
	MaxPeers        = 65536
	MaxOverlayPrefs = 8
	MaxDERPRegions  = 64
	MaxDERPNodes    = 16 // per region
	MaxDERPRegionID = 1<<31 - 1
	// MaxAdvertiseRoutes bounds the routes a node advertises
	// (MapRequest.AdvertiseRoutes) and the primary routes a netmap names
	// per node (Node.PrimaryRoutes).
	MaxAdvertiseRoutes = 64
	// Packet filter limits (MapResponse.PacketFilter): rules per netmap,
	// source prefixes per rule (every node's addresses plus a policy's
	// literal prefixes), destinations per rule (a node's addresses, its
	// primary routes and a policy's literal prefixes inside them, times a
	// rule's port ranges), destinations in all of a netmap's rules
	// together, and protocols per rule. MaxNetmapFilterDsts is what bounds
	// a filter's size (about 40 bytes per destination decoded, 60 as
	// JSON: under 1 MiB at the limit), since rules times ports times
	// routes would otherwise multiply into millions; the policy compiler
	// keeps every netmap inside it.
	//
	// MaxNetmapFilterSrcs bounds the source prefixes in all of a
	// netmap's rules together, for the same reason: a rule's sources are
	// shared by the server but repeated per rule on the wire, so rules
	// times source nodes times addresses (1024 rules from a group of
	// 1000 eight-address nodes: 8M prefixes) would otherwise multiply
	// too. 16384 keeps the sources about as large as the destinations
	// (32 bytes decoded, at most 48 as JSON: under 1 MiB), and by
	// estimate (not measured at the budget) about 1 MiB more in the iOS
	// extension's heap, where the packet filter's source index adds
	// about 40 bytes per prefix (budget: plan 4 phase 5). It allows, at one
	// node, for example 81 rules from a group of 100 dual-stack nodes, or
	// any number of rules from "*" (2 prefixes each). The per-rule
	// MaxFilterSrcPrefixes equals it.
	MaxFilterRules       = 1024
	MaxNetmapFilterSrcs  = 1 << 14
	MaxFilterSrcPrefixes = MaxNetmapFilterSrcs
	MaxNetmapFilterDsts  = 1 << 14
	MaxFilterDsts        = MaxNetmapFilterDsts
	MaxFilterProtos      = 256
)

// RegisterRequest asks the server to register the authenticated machine
// with NodeKey. AuthKey is needed for a machine the server does not know
// yet, or to bind a new NodeKey. OldNodeKey, when set on a request that
// binds a new NodeKey (a key rotation), must be the machine's current
// NodeKey or the server refuses the request; it is a consistency check,
// never a credential (an auth key is still needed).
type RegisterRequest struct {
	NodeKey    keys.NodePublic  `json:"node_key"`
	DiscoKey   keys.DiscoPublic `json:"disco_key,omitzero"`
	AuthKey    string           `json:"auth_key,omitempty"`
	Hostname   string           `json:"hostname,omitempty"`
	OldNodeKey keys.NodePublic  `json:"old_node_key,omitzero"`
}

// String formats r for logs and errors with the auth key masked: %v, %+v,
// %s and %#v print auth_key:[redacted] (auth_key: when there is none),
// never the key. JSON encoding is unchanged.
func (r RegisterRequest) String() string {
	mask := ""
	if r.AuthKey != "" {
		mask = "[redacted]"
	}
	return fmt.Sprintf("{node_key:%v disco_key:%v auth_key:%s hostname:%q old_node_key:%v}",
		r.NodeKey, r.DiscoKey, mask, r.Hostname, r.OldNodeKey)
}

// GoString keeps %#v from printing the auth key.
func (r RegisterRequest) GoString() string { return "wire.RegisterRequest" + r.String() }

// RegisterResponse is the outcome of a registration. Authorized false
// means the server refused it; Error says why. NodeKeyExpired (with
// Authorized false) means the machine's current NodeKey has expired: the
// node must rotate it (a new NodeKey and an auth key), as re-registering
// the same key is refused even with an auth key.
type RegisterResponse struct {
	NodeID         uint64         `json:"node_id,omitempty"`
	Addresses      []netip.Prefix `json:"addresses,omitempty"`
	Authorized     bool           `json:"authorized"`
	Error          string         `json:"error,omitempty"`
	NodeKeyExpired bool           `json:"node_key_expired,omitempty"`
}

// MapRequest asks for the netmap of the node with NodeKey and reports the
// node's current state: disco key, endpoints (best candidate first), home
// DERP region and the subnet routes it offers. Every field is the whole
// current value, so an authorized request replaces what the server holds:
// HomeDERP 0 records "no home region", as an empty Endpoints records no
// endpoints and an empty AdvertiseRoutes no routes.
type MapRequest struct {
	NodeKey   keys.NodePublic  `json:"node_key"`
	DiscoKey  keys.DiscoPublic `json:"disco_key,omitzero"`
	Endpoints []netip.AddrPort `json:"endpoints,omitempty"`
	HomeDERP  int              `json:"home_derp,omitempty"` // DERP region ID; 0 = none
	// AdvertiseRoutes are the subnet routes the node offers to forward
	// (lochness up --advertise-routes); an admin approves them. A prefix
	// the server refuses (netaddr.ValidateAdvertisedRoute) is ignored,
	// not a reason to refuse the request.
	AdvertiseRoutes []netip.Prefix `json:"advertise_routes,omitempty"`
	Stream          bool           `json:"stream,omitempty"`
	// SSHHostKeys are the node's own SSH host keys (plan 8:
	// CheckSSHHostKeys), which the server passes to its peers; none while
	// the node serves no SSH. An older server ignores the field.
	SSHHostKeys []string `json:"ssh_host_keys,omitempty"`
}

// MapResponse is a node's view of the tailnet: itself, its peers, the
// overlay prefixes every address is taken from and the DERP relays it may
// use. On a stream, a response with KeepAlive set carries nothing else and
// only shows the stream is alive.
type MapResponse struct {
	Self            Node           `json:"self"`
	Peers           []Node         `json:"peers,omitempty"`
	OverlayPrefixes []netip.Prefix `json:"overlay_prefixes,omitempty"`
	DERPMap         DERPMap        `json:"derp_map,omitzero"`
	// PacketFilter is the inbound filter the node enforces: a packet is
	// accepted when one rule allows it. Every netmap from a plan 3 server
	// carries it (no policy is one allow-all rule), so an empty list means
	// deny all inbound.
	PacketFilter []FilterRule `json:"packet_filter,omitempty"`
	// DNS is the node's MagicDNS configuration; nil = MagicDNS off.
	DNS *DNSConfig `json:"dns,omitempty"`
	// SSH are the node's SSH grants (plan 8), one per peer allowed in;
	// none (and from an older server, which never sends it) grants
	// nothing. An older node ignores the field.
	SSH       []SSHGrant `json:"ssh,omitempty"`
	KeepAlive bool       `json:"keep_alive,omitempty"`
}

// FilterRule allows inbound packets from an address in one of
// SrcPrefixes to one of Dsts with one of the IP protocols in Proto
// (protocol numbers; empty = any). Ports are matched for TCP, UDP and
// SCTP; other protocols match on the destination address alone.
type FilterRule struct {
	SrcPrefixes []netip.Prefix `json:"src_prefixes"`
	Dsts        []NetPortRange `json:"dsts"`
	Proto       []int          `json:"proto,omitempty"`
}

// NetPortRange is a destination: addresses in Net, ports in Ports.
type NetPortRange struct {
	Net   netip.Prefix `json:"net"`
	Ports PortRange    `json:"ports"`
}

// PortRange is the ports First to Last, both included (0-65535 = all).
type PortRange struct {
	First uint16 `json:"first"`
	Last  uint16 `json:"last"`
}

// DERPMap lists the DERP relay regions, keyed by region ID (equal to the
// region's ID field). An empty map means no relay is offered.
type DERPMap struct {
	Regions map[int]DERPRegion `json:"regions,omitempty"`
}

// IsZero reports whether m offers no region.
func (m DERPMap) IsZero() bool { return len(m.Regions) == 0 }

// DERPRegion is one relay region: relays that share their clients, so a
// node needs a connection to only one of them.
type DERPRegion struct {
	ID    int        `json:"id"`
	Code  string     `json:"code"` // short name, e.g. "lochness"
	Nodes []DERPNode `json:"nodes"`
}

// DERPNode is one relay server. A node dials HostName (or IPv4/IPv6 when
// set, skipping DNS) on Port and upgrades GET /derp to the DERP protocol
// with Scheme ("http", or "https" for TLS). PublicKey is the relay's DERP
// key, delivered over the authenticated control channel so the client can
// pin it; STUNPort 0 means the relay runs no STUN responder.
type DERPNode struct {
	Name      string          `json:"name"`
	HostName  string          `json:"host_name"`
	IPv4      netip.Addr      `json:"ipv4,omitzero"`
	IPv6      netip.Addr      `json:"ipv6,omitzero"`
	Scheme    string          `json:"scheme"`
	Port      uint16          `json:"port"`
	STUNPort  uint16          `json:"stun_port,omitempty"`
	PublicKey keys.NodePublic `json:"public_key"`
}

// Node is one node as the netmap describes it. Endpoints keep the order
// the node reported them in.
type Node struct {
	ID         uint64           `json:"id"`
	Name       string           `json:"name"`
	NodeKey    keys.NodePublic  `json:"node_key"`
	DiscoKey   keys.DiscoPublic `json:"disco_key,omitzero"`
	Addresses  []netip.Prefix   `json:"addresses,omitempty"`
	AllowedIPs []netip.Prefix   `json:"allowed_ips,omitempty"`
	Endpoints  []netip.AddrPort `json:"endpoints,omitempty"`
	Online     bool             `json:"online,omitempty"`
	KeyExpiry  time.Time        `json:"key_expiry,omitzero"` // zero = never
	HomeDERP   int              `json:"home_derp,omitempty"` // DERP region ID; 0 = none
	// PrimaryRoutes are the approved subnet routes this node forwards for
	// the tailnet (each prefix has one primary node); they are also in
	// AllowedIPs.
	PrimaryRoutes []netip.Prefix `json:"primary_routes,omitempty"`
	// Expired is the server's decision that the node's key has expired
	// (clients never compare clocks). Netmaps never list an expired node;
	// admin listings mark it.
	Expired bool `json:"expired,omitempty"`
	// SSHHostKeys are the SSH host keys the node published
	// (MapRequest.SSHHostKeys); none for a node that serves no SSH, an
	// older node and an imported one.
	SSHHostKeys []string `json:"ssh_host_keys,omitempty"`
}

// Validate checks the field limits of a registration request.
func (r RegisterRequest) Validate() error {
	if r.NodeKey.IsZero() {
		return errors.New("wire: register: zero node key")
	}
	if err := checkText("hostname", r.Hostname, MaxHostnameLen); err != nil {
		return fmt.Errorf("wire: register: %w", err)
	}
	if err := checkText("auth key", r.AuthKey, MaxAuthKeyLen); err != nil {
		return fmt.Errorf("wire: register: %w", err)
	}
	return nil
}

// Validate checks the field limits of a registration response.
func (r RegisterResponse) Validate() error {
	if r.Authorized && r.NodeKeyExpired {
		return errors.New("wire: register response: authorized with an expired node key")
	}
	if err := checkText("error", r.Error, MaxErrorLen); err != nil {
		return fmt.Errorf("wire: register response: %w", err)
	}
	if err := checkPrefixes("addresses", r.Addresses, MaxAddresses); err != nil {
		return fmt.Errorf("wire: register response: %w", err)
	}
	return nil
}

// Validate checks the field limits of a map request.
func (r MapRequest) Validate() error {
	if r.NodeKey.IsZero() {
		return errors.New("wire: map: zero node key")
	}
	if err := checkEndpoints(r.Endpoints); err != nil {
		return fmt.Errorf("wire: map: %w", err)
	}
	if err := checkRegionID("home DERP", r.HomeDERP, true); err != nil {
		return fmt.Errorf("wire: map: %w", err)
	}
	if err := checkPrefixes("advertised routes", r.AdvertiseRoutes, MaxAdvertiseRoutes); err != nil {
		return fmt.Errorf("wire: map: %w", err)
	}
	if err := CheckSSHHostKeys(r.SSHHostKeys); err != nil {
		return fmt.Errorf("wire: map: %w", err)
	}
	return nil
}

// Validate checks the field limits of a map response and of every node in
// it. A keepalive must carry nothing but KeepAlive.
func (r MapResponse) Validate() error {
	if r.KeepAlive {
		if r.Self.NodeKey.IsZero() && len(r.Peers) == 0 && len(r.OverlayPrefixes) == 0 && r.DERPMap.IsZero() && len(r.PacketFilter) == 0 && r.DNS == nil && len(r.SSH) == 0 {
			return nil
		}
		return errors.New("wire: map response: a keepalive carries a netmap")
	}
	if err := r.Self.Validate(); err != nil {
		return fmt.Errorf("wire: map response: self: %w", err)
	}
	if len(r.Peers) > MaxPeers {
		return fmt.Errorf("wire: map response: %d peers, at most %d allowed", len(r.Peers), MaxPeers)
	}
	for i, p := range r.Peers {
		if err := p.Validate(); err != nil {
			return fmt.Errorf("wire: map response: peer %d: %w", i, err)
		}
	}
	if err := checkPrefixes("overlay prefixes", r.OverlayPrefixes, MaxOverlayPrefs); err != nil {
		return fmt.Errorf("wire: map response: %w", err)
	}
	if err := r.DERPMap.Validate(); err != nil {
		return fmt.Errorf("wire: map response: %w", err)
	}
	if len(r.PacketFilter) > MaxFilterRules {
		return fmt.Errorf("wire: map response: %d packet filter rules, at most %d allowed", len(r.PacketFilter), MaxFilterRules)
	}
	dsts, srcs := 0, 0
	for i, f := range r.PacketFilter {
		if err := f.Validate(); err != nil {
			return fmt.Errorf("wire: map response: packet filter rule %d: %w", i, err)
		}
		dsts, srcs = dsts+len(f.Dsts), srcs+len(f.SrcPrefixes)
	}
	if dsts > MaxNetmapFilterDsts {
		return fmt.Errorf("wire: map response: %d packet filter destinations in all, at most %d allowed", dsts, MaxNetmapFilterDsts)
	}
	if srcs > MaxNetmapFilterSrcs {
		return fmt.Errorf("wire: map response: %d packet filter source prefixes in all, at most %d allowed", srcs, MaxNetmapFilterSrcs)
	}
	if r.DNS != nil {
		if err := r.DNS.Validate(); err != nil {
			return fmt.Errorf("wire: map response: DNS: %w", err)
		}
	}
	if err := validateSSHGrants(r.SSH); err != nil {
		return fmt.Errorf("wire: map response: %w", err)
	}
	return nil
}

// Validate checks a filter rule's limits: 1 to MaxFilterSrcPrefixes
// valid source prefixes, 1 to MaxFilterDsts destinations with a valid
// prefix and First <= Last, and at most MaxFilterProtos protocol numbers
// from 0 to 255.
func (f FilterRule) Validate() error {
	if len(f.SrcPrefixes) == 0 {
		return errors.New("no source prefixes")
	}
	if err := checkPrefixes("source prefixes", f.SrcPrefixes, MaxFilterSrcPrefixes); err != nil {
		return err
	}
	if len(f.Dsts) == 0 || len(f.Dsts) > MaxFilterDsts {
		return fmt.Errorf("%d destinations, 1 to %d allowed", len(f.Dsts), MaxFilterDsts)
	}
	for _, d := range f.Dsts {
		if !d.Net.IsValid() {
			return errors.New("destinations: invalid prefix")
		}
		if d.Ports.First > d.Ports.Last {
			return fmt.Errorf("destination %s: port range %d-%d is reversed", d.Net, d.Ports.First, d.Ports.Last)
		}
	}
	if len(f.Proto) > MaxFilterProtos {
		return fmt.Errorf("%d protocols, at most %d allowed", len(f.Proto), MaxFilterProtos)
	}
	for _, p := range f.Proto {
		if p < 0 || p > 255 {
			return fmt.Errorf("protocol %d out of range", p)
		}
	}
	return nil
}

// Validate checks a DERP map's limits: at most MaxDERPRegions regions, each
// stored under its own positive ID, with 1 to MaxDERPNodes relays that
// have a key, a port, a scheme of "http" or "https", a host name or an
// address of the right family, and short text fields.
func (m DERPMap) Validate() error {
	if len(m.Regions) > MaxDERPRegions {
		return fmt.Errorf("DERP map: %d regions, at most %d allowed", len(m.Regions), MaxDERPRegions)
	}
	for id, r := range m.Regions {
		if err := r.validate(id); err != nil {
			return fmt.Errorf("DERP region %d: %w", id, err)
		}
	}
	return nil
}

func (r DERPRegion) validate(id int) error {
	if err := checkRegionID("ID", id, false); err != nil {
		return err
	}
	if r.ID != id {
		return fmt.Errorf("stored under ID %d but has ID %d", id, r.ID)
	}
	if err := checkText("code", r.Code, MaxHostnameLen); err != nil {
		return err
	}
	if len(r.Nodes) == 0 || len(r.Nodes) > MaxDERPNodes {
		return fmt.Errorf("%d relays, 1 to %d allowed", len(r.Nodes), MaxDERPNodes)
	}
	for i, n := range r.Nodes {
		if err := n.validate(); err != nil {
			return fmt.Errorf("relay %d: %w", i, err)
		}
	}
	return nil
}

func (n DERPNode) validate() error {
	switch {
	case n.PublicKey.IsZero():
		return errors.New("zero public key")
	case n.Scheme != "http" && n.Scheme != "https":
		return fmt.Errorf("scheme %q is not http or https", n.Scheme)
	case n.Port == 0:
		return errors.New("port 0")
	case n.HostName == "" && !n.IPv4.IsValid() && !n.IPv6.IsValid():
		return errors.New("no host name or address")
	case n.IPv4.IsValid() && !n.IPv4.Is4():
		return errors.New("IPv4 address is not IPv4")
	case n.IPv6.IsValid() && (!n.IPv6.Is6() || n.IPv6.Is4In6()):
		return errors.New("IPv6 address is not IPv6")
	}
	if err := checkText("name", n.Name, MaxHostnameLen); err != nil {
		return err
	}
	return checkText("host name", n.HostName, MaxHostnameLen)
}

// checkRegionID requires 1..MaxDERPRegionID, or also 0 when zeroOK.
func checkRegionID(field string, id int, zeroOK bool) error {
	if id < 0 || id > MaxDERPRegionID || id == 0 && !zeroOK {
		return fmt.Errorf("%s region %d out of range", field, id)
	}
	return nil
}

// Validate checks the field limits of a node.
func (n Node) Validate() error {
	if n.NodeKey.IsZero() {
		return errors.New("zero node key")
	}
	if err := checkText("name", n.Name, MaxHostnameLen); err != nil {
		return err
	}
	if err := checkPrefixes("addresses", n.Addresses, MaxAddresses); err != nil {
		return err
	}
	if err := checkPrefixes("allowed IPs", n.AllowedIPs, MaxAllowedIPs); err != nil {
		return err
	}
	if err := checkPrefixes("primary routes", n.PrimaryRoutes, MaxAdvertiseRoutes); err != nil {
		return err
	}
	if err := checkRegionID("home DERP", n.HomeDERP, true); err != nil {
		return err
	}
	if err := CheckSSHHostKeys(n.SSHHostKeys); err != nil {
		return err
	}
	return checkEndpoints(n.Endpoints)
}

// checkText requires valid UTF-8 without control characters, at most max
// bytes. Errors do not echo the value (it may be an auth key).
func checkText(field, s string, max int) error {
	if len(s) > max {
		return fmt.Errorf("%s is %d bytes, at most %d allowed", field, len(s), max)
	}
	if !utf8.ValidString(s) {
		return fmt.Errorf("%s is not valid UTF-8", field)
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return fmt.Errorf("%s contains a control character", field)
		}
	}
	return nil
}

// PeerText is s without Unicode format characters (category Cf: bidi
// overrides such as U+202E, zero-width characters), which checkText
// lets through, for a log line or output that shows a peer's text.
func PeerText(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
}

func checkPrefixes(field string, ps []netip.Prefix, max int) error {
	if len(ps) > max {
		return fmt.Errorf("%d %s, at most %d allowed", len(ps), field, max)
	}
	for _, p := range ps {
		if !p.IsValid() {
			return fmt.Errorf("%s: invalid prefix", field)
		}
	}
	return nil
}

func checkEndpoints(eps []netip.AddrPort) error {
	if len(eps) > MaxEndpoints {
		return fmt.Errorf("%d endpoints, at most %d allowed", len(eps), MaxEndpoints)
	}
	for _, e := range eps {
		if !e.IsValid() || e.Port() == 0 {
			return fmt.Errorf("invalid endpoint %q", e)
		}
	}
	return nil
}
