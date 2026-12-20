package nebridge

import (
	"encoding/json"
	"fmt"
	"path/filepath"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/redact"
	"github.com/ryanthedev/lochness/internal/kernel/strictjson"
	"github.com/ryanthedev/lochness/internal/platform/tlsroots"
)

// MaxConfigBytes caps a config JSON (and a path JSON) handed in from Swift.
const MaxConfigBytes = 1 << 20

// DefaultMTU is the MTU of a config with mtu 0 (wgdevice's DefaultMTU).
const DefaultMTU = 1280

// Config is the JSON lc_start takes. Unknown fields are refused.
type Config struct {
	V         int    `json:"v"`          // must be 1
	ServerURL string `json:"server_url"` // required
	AuthKey   string `json:"auth_key"`   // pre-auth key; never logged
	Hostname  string `json:"hostname"`
	StateDir  string `json:"state_dir"` // absolute (the App Group container)
	MTU       int    `json:"mtu"`       // 0 = DefaultMTU; otherwise DefaultMTU..65535
	// ForceReauth registers again with AuthKey even when the node holds a
	// registration.
	ForceReauth bool `json:"force_reauth"`
	// ServerKey pins the server's machine key ("mkey:" and 64 hex digits);
	// zero = trust on first use.
	ServerKey keys.MachinePublic `json:"server_key"`
	// ForgetServer drops the pin, node ID and IP once, at start (Phase 4).
	ForgetServer bool `json:"forget_server"`
	// TLSCA is the CA certificates (PEM text) an https server and its
	// DERP relays must chain to (Prefs.TLSCA); omitted = the CA stored
	// with the registration, or the system roots. Present, it must hold
	// a certificate: "" is refused. SystemRoots ("system") drops the
	// stored CA and trusts the system roots again (Prefs.SystemRoots).
	TLSCA string `json:"tls_ca"`
	// ExitNode is the peer (name, name.suffix or overlay address) all
	// internet traffic goes through (Prefs.ExitNode): "" = none; omitted
	// = the stored choice. The app always sends it, so a deselected exit
	// node is never kept. A new one needs MagicDNS on the server and an
	// approved exit offer (checked at the first netmap: Status's
	// bridge.exit_node_error says why one is not used).
	ExitNode *string `json:"exit_node"`
	// AcceptRoutes routes the subnet routes peers serve into the tunnel
	// (Prefs.AcceptRoutes); omitted = the stored choice.
	AcceptRoutes *bool `json:"accept_routes"`
}

// MaxExitNodeBytes caps exit_node (a DNS name or an address).
const MaxExitNodeBytes = 255

// SystemRoots is the tls_ca value that returns to the system roots.
const SystemRoots = "system"

// tlsCA is the config's TLSCA as Prefs.TLSCA: nil when absent or
// SystemRoots.
func (c Config) tlsCA() []byte {
	if c.TLSCA == "" || c.TLSCA == SystemRoots {
		return nil
	}
	return []byte(c.TLSCA)
}

// ParseConfig decodes and checks a config JSON. Its errors wrap ErrInvalid
// and never carry the auth key.
func ParseConfig(data []byte) (Config, error) {
	var c Config
	if len(data) > MaxConfigBytes {
		return c, fmt.Errorf("%w: config is %d bytes, over the %d-byte limit", ErrInvalid, len(data), MaxConfigBytes)
	}
	if err := strictjson.Decode(data, &c); err != nil {
		return Config{}, fmt.Errorf("%w: decode config: %w", ErrInvalid, err)
	}
	// strictjson has checked the JSON, so this second decode only tells a
	// present "tls_ca" from an absent one (or null).
	var present struct {
		TLSCA *string `json:"tls_ca"`
	}
	_ = json.Unmarshal(data, &present) // drop: strictjson has decoded this very JSON into a superset of the struct
	if present.TLSCA != nil && *present.TLSCA == "" {
		return Config{}, fmt.Errorf("%w: config tls_ca is empty (omit it to use the stored CA or the system roots)", ErrInvalid)
	}
	if _, err := tlsroots.Parse(c.tlsCA()); err != nil {
		return Config{}, fmt.Errorf("%w: config tls_ca: %w", ErrInvalid, err)
	}
	switch {
	case c.ExitNode != nil && len(*c.ExitNode) > MaxExitNodeBytes:
		return Config{}, fmt.Errorf("%w: config exit_node is %d bytes, over %d", ErrInvalid, len(*c.ExitNode), MaxExitNodeBytes)
	case c.V != 1:
		return Config{}, fmt.Errorf("%w: config version %d, want 1", ErrInvalid, c.V)
	case c.ServerURL == "":
		return Config{}, fmt.Errorf("%w: config has no server_url", ErrInvalid)
	case !filepath.IsAbs(c.StateDir):
		return Config{}, fmt.Errorf("%w: config state_dir %q is not an absolute path", ErrInvalid, c.StateDir)
	case c.MTU == 0:
		c.MTU = DefaultMTU
	case c.MTU < DefaultMTU || c.MTU > 65535:
		return Config{}, fmt.Errorf("%w: config mtu %d outside %d..65535", ErrInvalid, c.MTU, DefaultMTU)
	}
	return c, nil
}

// String prints the config with the auth key as [redacted] (empty when
// there is none) and the server URL without user info.
func (c Config) String() string {
	mask := ""
	if c.AuthKey != "" {
		mask = "[redacted]"
	}
	ca := "none"
	switch c.TLSCA {
	case "":
	case SystemRoots:
		ca = SystemRoots
	default:
		ca = fmt.Sprintf("%d bytes", len(c.TLSCA))
	}
	exit, accept := "stored", "stored"
	if c.ExitNode != nil {
		exit = fmt.Sprintf("%q", *c.ExitNode)
	}
	if c.AcceptRoutes != nil {
		accept = fmt.Sprint(*c.AcceptRoutes)
	}
	return fmt.Sprintf("{V:%d ServerURL:%q AuthKey:%s Hostname:%q StateDir:%q MTU:%d ForceReauth:%v ServerKey:%v ForgetServer:%v TLSCA:%s ExitNode:%s AcceptRoutes:%s}",
		c.V, redact.URL(c.ServerURL), mask, c.Hostname, c.StateDir, c.MTU, c.ForceReauth, c.ServerKey, c.ForgetServer, ca, exit, accept)
}

// GoString keeps %#v from printing the auth key.
func (c Config) GoString() string { return "nebridge.Config" + c.String() }

// PrefsUpdate is the JSON lc_update_prefs takes to update live preferences
// (exit_node, accept_routes) on a running tunnel without tearing it down.
// Unknown fields are refused.
type PrefsUpdate struct {
	V            int     `json:"v"` // must be 1
	ExitNode     *string `json:"exit_node"`
	AcceptRoutes *bool   `json:"accept_routes"`
}

// ParsePrefsUpdate decodes and validates a prefs update JSON. Its errors wrap
// ErrInvalid.
func ParsePrefsUpdate(data []byte) (PrefsUpdate, error) {
	var u PrefsUpdate
	if len(data) > MaxConfigBytes {
		return u, fmt.Errorf("%w: prefs update is %d bytes, over the %d-byte limit", ErrInvalid, len(data), MaxConfigBytes)
	}
	if err := strictjson.Decode(data, &u); err != nil {
		return PrefsUpdate{}, fmt.Errorf("%w: decode prefs update: %w", ErrInvalid, err)
	}
	switch {
	case u.V != 1:
		return PrefsUpdate{}, fmt.Errorf("%w: prefs update version %d, want 1", ErrInvalid, u.V)
	case u.ExitNode == nil && u.AcceptRoutes == nil:
		return PrefsUpdate{}, fmt.Errorf("%w: prefs update must specify exit_node or accept_routes", ErrInvalid)
	case u.ExitNode != nil && len(*u.ExitNode) > MaxExitNodeBytes:
		return PrefsUpdate{}, fmt.Errorf("%w: prefs update exit_node is %d bytes, over %d", ErrInvalid, len(*u.ExitNode), MaxExitNodeBytes)
	}
	return u, nil
}

// String formats a PrefsUpdate for logging (carries no secrets).
func (u PrefsUpdate) String() string {
	exit, accept := "unchanged", "unchanged"
	if u.ExitNode != nil {
		exit = fmt.Sprintf("%q", *u.ExitNode)
	}
	if u.AcceptRoutes != nil {
		accept = fmt.Sprint(*u.AcceptRoutes)
	}
	return fmt.Sprintf("{V:%d ExitNode:%s AcceptRoutes:%s}", u.V, exit, accept)
}
