package localapi

import (
	"fmt"
	"net/netip"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/redact"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// The local API is HTTP/1.1 over a unix socket that only the daemon's user
// may open. Request and response bodies are JSON.
const (
	// DefaultSocket is where lochnessd listens and the CLI connects
	// unless --socket says otherwise (macOS and Linux).
	DefaultSocket = "/var/run/lochnessd.sock"

	PathUp     = "/up"     // POST UpRequest -> UpResponse
	PathDown   = "/down"   // POST (no body) -> Status
	PathStatus = "/status" // GET -> Status
	PathPing   = "/ping"   // POST PingRequest -> PingResult

	// MaxRequestSize bounds a request body.
	MaxRequestSize = 64 << 10
)

// Backend states.
const (
	StateStopped      = "Stopped"      // not up (never, or after down)
	StateStarting     = "Starting"     // connecting to the server; retrying on failure
	StateRunning      = "Running"      // registered and a netmap applied
	StateNeedsAuthKey = "NeedsAuthKey" // the server wants a (new) auth key; no retry
)

// UpRequest brings the node up. ServerURL "" means the stored server.
// ServerKey zero means the stored pin, or trust on first use when there
// is none.
type UpRequest struct {
	ServerURL string             `json:"server_url,omitempty"`
	ServerKey keys.MachinePublic `json:"server_key,omitzero"`
	AuthKey   string             `json:"auth_key,omitempty"`
	Hostname  string             `json:"hostname,omitempty"` // "" = keep the registered name (else the daemon host's)
	// ForceReauth rotates the node key with AuthKey (which it needs),
	// keeping the node's ID and IP (lochness up --force-reauth).
	ForceReauth bool `json:"force_reauth,omitempty"`
	// TLSCA is the CA certificates (PEM; base64 in JSON) an https server
	// and its DERP relays must chain to (lochness up --tls-ca); nil = the
	// stored CA, or the system roots.
	TLSCA []byte `json:"tls_ca,omitempty"`
	// TLSCASystem drops a stored CA and trusts the system roots again
	// (lochness up --tls-ca system); not with TLSCA.
	TLSCASystem bool `json:"tls_ca_system,omitempty"`
	// AdvertiseRoutes are the subnet routes to offer (lochness up
	// --advertise-routes): absent (nil) = the stored ones, [] = none.
	AdvertiseRoutes []netip.Prefix `json:"advertise_routes,omitzero"`
	// AcceptRoutes routes the subnet routes peers serve (lochness up
	// --accept-routes); absent = the stored choice (off before any).
	AcceptRoutes *bool `json:"accept_routes,omitempty"`
	// SNATSubnetRoutes masquerades forwarded traffic (lochness up
	// --snat-subnet-routes); absent = the stored choice (on before any).
	SNATSubnetRoutes *bool `json:"snat_subnet_routes,omitempty"`
	// AdvertiseExitNode offers this node as an exit node (lochness up
	// --advertise-exit-node); absent = the stored choice (off before any).
	AdvertiseExitNode *bool `json:"advertise_exit_node,omitempty"`
	// ExitNode is the peer (name or overlay address) all internet traffic
	// goes through (lochness up --exit-node); absent = the stored choice,
	// "" = none.
	ExitNode *string `json:"exit_node,omitempty"`
	// ExitNodeAllowLAN lets the host's LAN resolvers answer while an exit
	// node is chosen (lochness up --exit-node-allow-lan); absent = the
	// stored choice (off before any).
	ExitNodeAllowLAN *bool `json:"exit_node_allow_lan,omitempty"`
	// The node's SSH settings (plan 8; lochness up --ssh, --ssh-users,
	// --ssh-allow-root, --ssh-allow-sftp): absent = the stored choice (off
	// and no users before any); SSHUsers [] = none. Only root may send
	// any of them: lochnessd refuses another caller's request (403).
	SSH          *bool    `json:"ssh,omitempty"`
	SSHUsers     []string `json:"ssh_users,omitzero"`
	SSHAllowRoot *bool    `json:"ssh_allow_root,omitempty"`
	SSHAllowSFTP *bool    `json:"ssh_allow_sftp,omitempty"`
}

// ChangesSSH reports whether r sets any SSH setting.
func (r UpRequest) ChangesSSH() bool {
	return r.SSH != nil || r.SSHUsers != nil || r.SSHAllowRoot != nil || r.SSHAllowSFTP != nil
}

// String formats r for logs and errors with the auth key masked: %v, %+v,
// %s and %#v print auth_key:[redacted] (auth_key: when there is none),
// never the key, and server_url without any user info (redact.URL). JSON
// encoding is unchanged.
func (r UpRequest) String() string {
	mask := ""
	if r.AuthKey != "" {
		mask = "[redacted]"
	}
	ca := "none"
	if r.TLSCA != nil {
		ca = fmt.Sprintf("%d bytes", len(r.TLSCA))
	}
	if r.TLSCASystem {
		ca = "system"
	}
	exit := "stored"
	if r.ExitNode != nil {
		exit = fmt.Sprintf("%q", *r.ExitNode)
	}
	users := "stored"
	if r.SSHUsers != nil {
		users = fmt.Sprint(r.SSHUsers)
	}
	return fmt.Sprintf("{server_url:%q server_key:%v auth_key:%s hostname:%q force_reauth:%t tls_ca:%s advertise_routes:%v accept_routes:%s snat_subnet_routes:%s advertise_exit_node:%s exit_node:%s exit_node_allow_lan:%s ssh:%s ssh_users:%s ssh_allow_root:%s ssh_allow_sftp:%s}",
		redact.URL(r.ServerURL), r.ServerKey, mask, r.Hostname, r.ForceReauth, ca, r.AdvertiseRoutes, optBool(r.AcceptRoutes), optBool(r.SNATSubnetRoutes),
		optBool(r.AdvertiseExitNode), exit, optBool(r.ExitNodeAllowLAN), optBool(r.SSH), users, optBool(r.SSHAllowRoot), optBool(r.SSHAllowSFTP))
}

// optBool shows an optional choice: "stored" when absent.
func optBool(b *bool) string {
	if b == nil {
		return "stored"
	}
	return fmt.Sprint(*b)
}

// GoString keeps %#v from printing the auth key.
func (r UpRequest) GoString() string { return "localapi.UpRequest" + r.String() }

// Kinds of UpResponse.Error, so that a front end can say how to fix it.
const (
	ErrorKindServerChanged    = "server_changed"     // a different server: supply its key explicitly
	ErrorKindNeedsAuthKey     = "needs_auth_key"     // the server wants an auth key
	ErrorKindServerKeyChanged = "server_key_changed" // the server offers another key: supply it explicitly
	ErrorKindUsage            = "usage"              // the request asks what this node cannot do (e.g. routes on a userspace TUN)
)

// UpResponse is the outcome of the first attempt to bring the node up.
// Error is empty on success; otherwise ErrorKind may name a known case.
// After a retryable failure or a server key change the daemon keeps
// retrying; Status shows how it goes.
type UpResponse struct {
	Error     string `json:"error,omitempty"`
	ErrorKind string `json:"error_kind,omitempty"`
	Status    Status `json:"status"`
}

// Status is the daemon's view of the node.
type Status struct {
	BackendState string `json:"backend_state"`
	ServerURL    string `json:"server_url,omitempty"`
	// ServerKey is the pinned server key in use.
	ServerKey keys.MachinePublic `json:"server_key,omitzero"`
	// OfferedServerKey is set while the server offers a key other than
	// the pin (the node keeps refusing it).
	OfferedServerKey keys.MachinePublic `json:"offered_server_key,omitzero"`
	Self             wire.Node          `json:"self,omitzero"`
	Peers            []PeerStatus       `json:"peers,omitempty"`
	// Warning is a problem that needs the user: a server key change or a
	// required auth key.
	Warning string `json:"warning,omitempty"`
	// Warnings are conditions of the node the user may want to fix while
	// it runs, one line each: subnet routes it does not serve (stored
	// ones it cannot forward, or routes withdrawn because their address
	// family's forwarding failed, with the cause), or accepted routes
	// covering this host's LAN.
	Warnings []string `json:"warnings,omitempty"`
	// NotServing are the routes this node advertises no more, and does
	// not forward, because setting up their family's forwarding failed
	// (both default routes when that withdrew the exit offer); Warnings
	// says why. Self.PrimaryRoutes may still list them until the server
	// has the withdrawal.
	NotServing []netip.Prefix `json:"not_serving,omitempty"`
	// LastError is the last retryable failure while the node retries.
	LastError string `json:"last_error,omitempty"`
	// Filter is the inbound packet filter's counters since the daemon
	// started; nil from a daemon that does not report them (an older one).
	Filter *FilterStats `json:"filter,omitempty"`
	// SSHEnabled: root turned mesh SSH on here (plan 8); SSHUsers are the
	// local users it allows; SSHWarnings are problems with it, one line
	// each (it cannot serve here, no users, a host sshd on port 22).
	SSHEnabled  bool     `json:"ssh_enabled,omitempty"`
	SSHUsers    []string `json:"ssh_users,omitempty"`
	SSHWarnings []string `json:"ssh_warnings,omitempty"`
}

// FilterStats are the inbound packet filter's counters (lochnessd's
// packetfilter.Stats). The Dropped* counters are by reason; Dropped is
// their sum.
type FilterStats struct {
	// Enforcing: the server's rules are in force. Without them every
	// packet passes and none is counted.
	Enforcing        bool   `json:"enforcing"`
	Allowed          uint64 `json:"allowed"`           // accepted by a rule or a tracked flow
	Dropped          uint64 `json:"dropped"`           // every dropped inbound packet
	DroppedDenied    uint64 `json:"dropped_denied"`    // no rule allowed it
	DroppedMalformed uint64 `json:"dropped_malformed"` // it did not parse
	DroppedFragment  uint64 `json:"dropped_fragment"`  // a later fragment whose first was not accepted
	Consumed         uint64 `json:"consumed"`          // answered by the node itself (MagicDNS)
	Flows            int    `json:"flows"`             // tracked flows now
	MaxFlows         int    `json:"max_flows"`         // the flow table's size
	FlowEvictions    uint64 `json:"flow_evictions"`    // flows evicted to make room
}

// PeerStatus is one peer from the last applied netmap.
type PeerStatus struct {
	ID        uint64           `json:"id"`
	Name      string           `json:"name"`
	NodeKey   keys.NodePublic  `json:"node_key"`
	Addresses []netip.Prefix   `json:"addresses,omitempty"`
	Endpoints []netip.AddrPort `json:"endpoints,omitempty"`
	Online    bool             `json:"online,omitempty"`
	// Routes are the subnet routes the peer serves (its primary routes).
	Routes []netip.Prefix `json:"routes,omitempty"`
	// Path is how packets to the peer travel now (zero when the daemon
	// has no connection manager to ask).
	Path PeerPath `json:"path,omitzero"`
	// SSHHostKeys are the SSH host keys the peer publishes (plan 8), for
	// lochness ssh's pinning; none when it serves no SSH.
	SSHHostKeys []string `json:"ssh_host_keys,omitempty"`
}

// Path kinds.
const (
	PathDirect = "direct" // UDP to Addr
	PathDERP   = "derp"   // relayed through DERP region Region
	PathNone   = "none"   // no way to reach the peer yet
)

// PeerPath is one peer's current path.
type PeerPath struct {
	Kind     string         `json:"kind,omitempty"`
	Addr     netip.AddrPort `json:"addr,omitzero"`
	Region   int            `json:"region,omitempty"`
	LastPong time.Time      `json:"last_pong,omitzero"` // zero until disco confirmed the path
	// LatencyMS is that pong's round trip in milliseconds (Millis); 0 =
	// unknown.
	LatencyMS float64 `json:"latency_ms,omitempty"`
}

// Millis is d in milliseconds rounded to the tenth, for LatencyMS: a
// positive d below 50µs is 0.1, so a sub-millisecond LAN round trip never
// reads as unknown; zero or negative d is 0.
func Millis(d time.Duration) float64 {
	if d <= 0 {
		return 0
	}
	tenths := max((d+50*time.Microsecond)/(100*time.Microsecond), 1)
	return float64(tenths) / 10
}

// Ping limits: PingRequest.TimeoutMS 0 means DefaultPingTimeout, and the
// daemon bounds it by MaxPingTimeout.
const (
	DefaultPingTimeout = 5 * time.Second
	MaxPingTimeout     = time.Minute
)

// PingRequest asks for one disco ping of a peer: Target is its name, its
// MagicDNS name (name.suffix) or one of its overlay addresses. TimeoutMS
// bounds the wait for the pong (0 = DefaultPingTimeout).
type PingRequest struct {
	Target    string `json:"target"`
	TimeoutMS int64  `json:"timeout_ms,omitempty"`
}

// PingResult is one ping's outcome. PeerName and PeerIP are set once
// Target named a peer; Error is set when no pong came (or Target named
// none). Kind is PathDirect (Addr the pong's UDP source) or PathDERP
// (Region the relay's), LatencyMS the round trip (Millis).
type PingResult struct {
	PeerName  string         `json:"peer_name,omitempty"`
	PeerIP    netip.Addr     `json:"peer_ip,omitzero"`
	Kind      string         `json:"kind,omitempty"`
	Addr      netip.AddrPort `json:"addr,omitzero"`
	Region    int            `json:"region,omitempty"`
	LatencyMS float64        `json:"latency_ms,omitempty"`
	Error     string         `json:"error,omitempty"`
}
