package spawner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const defaultFlyAPIBase = "https://api.machines.dev"

// FlyConfig configures the Fly.io Machines API provider.
type FlyConfig struct {
	Token   string
	App     string
	Image   string
	APIBase string // optional override for tests
	Client  *http.Client
}

// FlyProvider launches ephemeral exit-node Machines on Fly.io.
type FlyProvider struct {
	cfg     FlyConfig
	apiBase string
	client  *http.Client
}

// NewFlyProvider returns a Fly.io provider.
func NewFlyProvider(cfg FlyConfig) (*FlyProvider, error) {
	if cfg.Token == "" || cfg.App == "" || cfg.Image == "" {
		return nil, fmt.Errorf("fly provider requires Token, App, and Image")
	}
	base := strings.TrimRight(cfg.APIBase, "/")
	if base == "" {
		base = defaultFlyAPIBase
	}
	cli := cfg.Client
	if cli == nil {
		cli = newProviderHTTPClient()
	}
	return &FlyProvider{cfg: cfg, apiBase: base, client: cli}, nil
}

// newProviderHTTPClient returns an HTTP client with HTTP/2 health pings enabled
// so silently dead pooled connections (e.g. NAT timeout) are detected in ~20s
// instead of hanging until Linux's ~15m TCP retransmit timeout.
func newProviderHTTPClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.HTTP2 = &http.HTTP2Config{
		SendPingTimeout: 15 * time.Second,
		PingTimeout:     5 * time.Second,
	}
	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: tr,
	}
}

func (f *FlyProvider) ID() string          { return "fly" }
func (f *FlyProvider) DisplayName() string { return "Fly.io (~12s boot)" }

func (f *FlyProvider) Regions() []Region {
	const rate = 0.003
	return []Region{
		{ID: "nrt", Name: "Tokyo", Country: "JP", HourlyUSD: rate},
		{ID: "sin", Name: "Singapore", Country: "SG", HourlyUSD: rate},
		{ID: "syd", Name: "Sydney", Country: "AU", HourlyUSD: rate},
		{ID: "lhr", Name: "London", Country: "GB", HourlyUSD: rate},
		{ID: "ams", Name: "Amsterdam", Country: "NL", HourlyUSD: rate},
		{ID: "fra", Name: "Frankfurt", Country: "DE", HourlyUSD: rate},
		{ID: "cdg", Name: "Paris", Country: "FR", HourlyUSD: rate},
		{ID: "arn", Name: "Stockholm", Country: "SE", HourlyUSD: rate},
		{ID: "jnb", Name: "Johannesburg", Country: "ZA", HourlyUSD: rate},
		{ID: "gru", Name: "São Paulo", Country: "BR", HourlyUSD: rate},
		{ID: "yyz", Name: "Toronto", Country: "CA", HourlyUSD: rate},
		{ID: "ewr", Name: "Secaucus (NJ)", Country: "US", HourlyUSD: rate},
		{ID: "iad", Name: "Ashburn (VA)", Country: "US", HourlyUSD: rate},
		{ID: "ord", Name: "Chicago", Country: "US", HourlyUSD: rate},
		{ID: "dfw", Name: "Dallas", Country: "US", HourlyUSD: rate},
		{ID: "lax", Name: "Los Angeles", Country: "US", HourlyUSD: rate},
		{ID: "sjc", Name: "San Jose", Country: "US", HourlyUSD: rate},
	}
}

type flyCreateMachineReq struct {
	Name   string           `json:"name"`
	Region string           `json:"region"`
	Config flyMachineConfig `json:"config"`
}

type flyMachineConfig struct {
	Image       string            `json:"image"`
	AutoDestroy bool              `json:"auto_destroy"`
	Restart     flyRestartPolicy  `json:"restart"`
	Guest       flyGuest          `json:"guest"`
	Env         map[string]string `json:"env"`
	Metadata    map[string]string `json:"metadata"`
}

type flyRestartPolicy struct {
	Policy string `json:"policy"`
}

type flyGuest struct {
	CPUKind  string `json:"cpu_kind"`
	CPUs     int    `json:"cpus"`
	MemoryMB int    `json:"memory_mb"`
}

type flyMachineResp struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Region    string    `json:"region"`
	State     string    `json:"state"`
	CreatedAt time.Time `json:"created_at"`
	Config    struct {
		Metadata map[string]string `json:"metadata"`
	} `json:"config"`
}

func (f *FlyProvider) Launch(ctx context.Context, spec LaunchSpec) (ProviderInstance, error) {
	maxSec := int64(spec.MaxTTL.Seconds())
	if maxSec <= 0 {
		maxSec = 7200
	}
	payload := flyCreateMachineReq{
		Name:   spec.Hostname,
		Region: spec.Region,
		Config: flyMachineConfig{
			Image:       f.cfg.Image,
			AutoDestroy: true,
			Restart:     flyRestartPolicy{Policy: "no"},
			Guest:       flyGuest{CPUKind: "shared", CPUs: 1, MemoryMB: 256},
			Env: map[string]string{
				"LOCHNESS_SERVER_URL":      spec.ServerURL,
				"LOCHNESS_SERVER_KEY":      spec.ServerKey,
				"LOCHNESS_AUTH_KEY":        spec.AuthKey,
				"LOCHNESS_HOSTNAME":        spec.Hostname,
				"LOCHNESS_MAX_TTL_SECONDS": strconv.FormatInt(maxSec, 10),
			},
			Metadata: map[string]string{
				"lochness_spawner":  "1",
				"lochness_instance": spec.InstanceID,
				"lochness_hostname": spec.Hostname,
			},
		},
	}
	var resp flyMachineResp
	path := fmt.Sprintf("/v1/apps/%s/machines", f.cfg.App)
	if err := f.do(ctx, http.MethodPost, path, payload, &resp); err != nil {
		return ProviderInstance{}, fmt.Errorf("fly launch %s: %w", spec.Region, err)
	}
	created := resp.CreatedAt
	if created.IsZero() {
		created = time.Now().UTC()
	}
	return ProviderInstance{
		ProviderID: resp.ID,
		InstanceID: spec.InstanceID,
		Hostname:   spec.Hostname,
		Region:     spec.Region,
		CreatedAt:  created,
	}, nil
}

func (f *FlyProvider) Destroy(ctx context.Context, providerID string) error {
	path := fmt.Sprintf("/v1/apps/%s/machines/%s?force=true", f.cfg.App, providerID)
	err := f.do(ctx, http.MethodDelete, path, nil, nil)
	if err != nil && strings.Contains(err.Error(), "status 404") {
		return nil
	}
	return err
}

func (f *FlyProvider) List(ctx context.Context) ([]ProviderInstance, error) {
	path := fmt.Sprintf("/v1/apps/%s/machines", f.cfg.App)
	var machines []flyMachineResp
	if err := f.do(ctx, http.MethodGet, path, nil, &machines); err != nil {
		return nil, err
	}
	var out []ProviderInstance
	for _, m := range machines {
		if m.Config.Metadata["lochness_spawner"] != "1" {
			continue
		}
		if m.State == "destroyed" {
			continue
		}
		out = append(out, ProviderInstance{
			ProviderID: m.ID,
			InstanceID: m.Config.Metadata["lochness_instance"],
			Hostname:   m.Config.Metadata["lochness_hostname"],
			Region:     m.Region,
			CreatedAt:  m.CreatedAt,
		})
	}
	return out, nil
}

func (f *FlyProvider) do(ctx context.Context, method, path string, reqBody any, dst any) error {
	var body io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, f.apiBase+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+f.cfg.Token)
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }() // drop: response body already read
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return fmt.Errorf("status %d: read response: %w", resp.StatusCode, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("status %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if dst != nil {
		return json.Unmarshal(raw, dst)
	}
	return nil
}
