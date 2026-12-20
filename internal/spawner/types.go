package spawner

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// Status describes the lifecycle state of a spawned exit node.
type Status string

const (
	StatusLaunching  Status = "launching"
	StatusReady      Status = "ready"
	StatusDestroying Status = "destroying"
	StatusFailed     Status = "failed"
)

// Region describes one deployable location for a Provider.
type Region struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	Country   string  `json:"country"`
	HourlyUSD float64 `json:"hourly_usd"`
}

// ProviderInfo is the public catalog entry returned by the portal API.
type ProviderInfo struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Regions []Region `json:"regions"`
}

// LaunchSpec is passed to Provider.Launch.
type LaunchSpec struct {
	InstanceID string
	Hostname   string
	Region     string
	ServerURL  string
	ServerKey  string
	AuthKey    string
	MaxTTL     time.Duration
}

// ProviderInstance represents a VM/Machine tracked at a cloud provider.
type ProviderInstance struct {
	ProviderID string
	InstanceID string
	Hostname   string
	Region     string
	CreatedAt  time.Time
}

// Provider provisions and destroys ephemeral exit-node VMs/Machines.
type Provider interface {
	ID() string
	DisplayName() string
	Regions() []Region
	Launch(ctx context.Context, spec LaunchSpec) (ProviderInstance, error)
	Destroy(ctx context.Context, providerID string) error
	List(ctx context.Context) ([]ProviderInstance, error)
}

// AdminClient talks to lochness-server's admin API.
type AdminClient interface {
	CreatePreAuthKey(ctx context.Context, req wire.AdminCreatePreAuthKey) (wire.AdminCreatedPreAuthKey, error)
	ListNodes(ctx context.Context) ([]wire.AdminNode, error)
	ApproveExitRoutes(ctx context.Context, nodeID uint64) error
	DeleteNode(ctx context.Context, nodeID uint64) error
}

// Instance is a persisted, user-visible ephemeral exit node managed by Manager.
type Instance struct {
	ID         string    `json:"id"`
	Provider   string    `json:"provider"`
	ProviderID string    `json:"provider_id,omitempty"`
	Region     string    `json:"region"`
	RegionName string    `json:"region_name"`
	Hostname   string    `json:"hostname"`
	NodeID     uint64    `json:"node_id,omitempty"`
	Status     Status    `json:"status"`
	Step       string    `json:"step,omitempty"`
	Error      string    `json:"error,omitempty"`
	HourlyUSD  float64   `json:"hourly_usd"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// ValidateTailnetBind refuses wildcard ("0.0.0.0", "::", "") and public IP
// bind addresses so the unauthenticated portal can never be exposed to the
// public internet.
func ValidateTailnetBind(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	if port == "" {
		return fmt.Errorf("listen address %q must include a port", addr)
	}
	if host == "" {
		return fmt.Errorf("refusing wildcard listen address %q: must bind to a specific tailnet or loopback IP", addr)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("listen host %q must be a literal IP address: %w", host, err)
	}
	if ip.IsUnspecified() {
		return fmt.Errorf("refusing unspecified listen IP %q: must bind to a specific tailnet or loopback IP", ip)
	}
	// Allow loopback (tests/local), RFC1918/ULA private (e.g. 10.0.0.1, fd00::/8),
	// and CGNAT 100.64.0.0/10. Refuse any globally routable public IP.
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	if !ip.IsLoopback() && !ip.IsPrivate() && !cgnat.Contains(ip) {
		return fmt.Errorf("refusing public listen IP %q: portal must bind only to a tailnet/private or loopback IP", ip)
	}
	return nil
}
