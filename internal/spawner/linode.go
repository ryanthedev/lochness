package spawner

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const defaultLinodeAPIBase = "https://api.linode.com"

// LinodeConfig configures the Linode (Akamai) v4 API provider.
type LinodeConfig struct {
	Token     string
	BinaryURL string // optional HTTPS URL to download lochnessd/lochness tarball on boot
	Image     string // default "linode/ubuntu24.04"
	Type      string // default "g6-nanode-1"
	APIBase   string // optional override for tests
	Client    *http.Client
}

// LinodeProvider launches ephemeral exit-node Nanodes on Linode.
type LinodeProvider struct {
	cfg     LinodeConfig
	apiBase string
	client  *http.Client
}

// NewLinodeProvider returns a Linode provider.
func NewLinodeProvider(cfg LinodeConfig) (*LinodeProvider, error) {
	if cfg.Token == "" {
		return nil, fmt.Errorf("linode provider requires Token")
	}
	if cfg.Image == "" {
		if cfg.BinaryURL == "" {
			return nil, fmt.Errorf("linode provider requires LINODE_BINARY_URL when using the default image")
		}
		cfg.Image = "linode/ubuntu24.04"
	}
	if cfg.Type == "" {
		cfg.Type = "g6-nanode-1"
	}
	base := strings.TrimRight(cfg.APIBase, "/")
	if base == "" {
		base = defaultLinodeAPIBase
	}
	cli := cfg.Client
	if cli == nil {
		cli = newProviderHTTPClient()
	}
	return &LinodeProvider{cfg: cfg, apiBase: base, client: cli}, nil
}

func (l *LinodeProvider) ID() string          { return "linode" }
func (l *LinodeProvider) DisplayName() string { return "Linode (~60s boot)" }

func (l *LinodeProvider) Regions() []Region {
	const rate = 0.0075
	return []Region{
		{ID: "ap-west", Name: "Mumbai", Country: "IN", HourlyUSD: rate},
		{ID: "in-maa", Name: "Chennai", Country: "IN", HourlyUSD: rate},
		{ID: "id-cgk", Name: "Jakarta", Country: "ID", HourlyUSD: rate},
		{ID: "jp-osa", Name: "Osaka", Country: "JP", HourlyUSD: rate},
		{ID: "ap-northeast", Name: "Tokyo", Country: "JP", HourlyUSD: rate},
		{ID: "ap-south", Name: "Singapore", Country: "SG", HourlyUSD: rate},
		{ID: "ap-southeast", Name: "Sydney", Country: "AU", HourlyUSD: rate},
		{ID: "eu-central", Name: "Frankfurt", Country: "DE", HourlyUSD: rate},
		{ID: "eu-west", Name: "London", Country: "GB", HourlyUSD: rate},
		{ID: "fr-par", Name: "Paris", Country: "FR", HourlyUSD: rate},
		{ID: "nl-ams", Name: "Amsterdam", Country: "NL", HourlyUSD: rate},
		{ID: "se-sto", Name: "Stockholm", Country: "SE", HourlyUSD: rate},
		{ID: "br-gru", Name: "São Paulo", Country: "BR", HourlyUSD: rate},
		{ID: "ca-central", Name: "Toronto", Country: "CA", HourlyUSD: rate},
		{ID: "us-east", Name: "Newark", Country: "US", HourlyUSD: rate},
		{ID: "us-west", Name: "Fremont", Country: "US", HourlyUSD: rate},
		{ID: "us-central", Name: "Dallas", Country: "US", HourlyUSD: rate},
		{ID: "us-ord", Name: "Chicago", Country: "US", HourlyUSD: rate},
		{ID: "us-sea", Name: "Seattle", Country: "US", HourlyUSD: rate},
		{ID: "us-mia", Name: "Miami", Country: "US", HourlyUSD: rate},
	}
}

type linodeCreateReq struct {
	Region   string         `json:"region"`
	Type     string         `json:"type"`
	Image    string         `json:"image"`
	Label    string         `json:"label"`
	RootPass string         `json:"root_pass"`
	Tags     []string       `json:"tags"`
	Metadata linodeMetadata `json:"metadata"`
}

type linodeMetadata struct {
	UserData string `json:"user_data"`
}

// linodeTime decodes Linode's zoneless ISO-8601 timestamps ("2018-01-01T00:01:01",
// always UTC) as well as standard RFC3339 timestamps.
type linodeTime struct{ time.Time }

func (lt *linodeTime) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "" || s == "null" || s == `""` {
		return nil
	}
	unq, err := strconv.Unquote(s)
	if err != nil {
		return err
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, unq); err == nil {
			lt.Time = t.UTC()
			return nil
		}
	}
	return fmt.Errorf("parse linode timestamp %q", unq)
}

type linodeInstance struct {
	ID      int        `json:"id"`
	Label   string     `json:"label"`
	Region  string     `json:"region"`
	Tags    []string   `json:"tags"`
	Created linodeTime `json:"created"`
}

type linodeListResp struct {
	Data []linodeInstance `json:"data"`
}

func (l *LinodeProvider) Launch(ctx context.Context, spec LaunchSpec) (ProviderInstance, error) {
	pwBytes := make([]byte, 24)
	_, _ = rand.Read(pwBytes) // drop: crypto/rand.Read never fails in Go 1.24+
	rootPass := "Ln!" + hex.EncodeToString(pwBytes)

	ttlMins := int(spec.MaxTTL.Minutes())
	if ttlMins < 15 {
		ttlMins = 120
	}
	script := buildLinodeCloudInit(spec, l.cfg.BinaryURL, ttlMins)

	payload := linodeCreateReq{
		Region:   spec.Region,
		Type:     l.cfg.Type,
		Image:    l.cfg.Image,
		Label:    spec.Hostname,
		RootPass: rootPass,
		Tags:     []string{"lochness-spawner", "lochness-id:" + spec.InstanceID},
		Metadata: linodeMetadata{
			UserData: base64.StdEncoding.EncodeToString([]byte(script)),
		},
	}
	var resp linodeInstance
	if err := l.do(ctx, http.MethodPost, "/v4/linode/instances", payload, &resp); err != nil {
		return ProviderInstance{}, fmt.Errorf("linode launch %s: %w", spec.Region, err)
	}
	created := resp.Created.Time
	if created.IsZero() {
		created = time.Now().UTC()
	}
	return ProviderInstance{
		ProviderID: strconv.Itoa(resp.ID),
		InstanceID: spec.InstanceID,
		Hostname:   spec.Hostname,
		Region:     spec.Region,
		CreatedAt:  created,
	}, nil
}

func (l *LinodeProvider) Destroy(ctx context.Context, providerID string) error {
	err := l.do(ctx, http.MethodDelete, "/v4/linode/instances/"+providerID, nil, nil)
	if err != nil && strings.Contains(err.Error(), "status 404") {
		return nil
	}
	return err
}

func (l *LinodeProvider) List(ctx context.Context) ([]ProviderInstance, error) {
	var resp linodeListResp
	if err := l.do(ctx, http.MethodGet, "/v4/linode/instances?page_size=100", nil, &resp); err != nil {
		return nil, err
	}
	var out []ProviderInstance
	for _, inst := range resp.Data {
		var hasSpawner bool
		var instID string
		for _, tag := range inst.Tags {
			if tag == "lochness-spawner" {
				hasSpawner = true
			}
			if strings.HasPrefix(tag, "lochness-id:") {
				instID = strings.TrimPrefix(tag, "lochness-id:")
			}
		}
		if !hasSpawner {
			continue
		}
		out = append(out, ProviderInstance{
			ProviderID: strconv.Itoa(inst.ID),
			InstanceID: instID,
			Hostname:   inst.Label,
			Region:     inst.Region,
			CreatedAt:  inst.Created.Time,
		})
	}
	return out, nil
}

func (l *LinodeProvider) do(ctx context.Context, method, path string, reqBody any, dst any) error {
	var body io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, l.apiBase+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+l.cfg.Token)
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := l.client.Do(req)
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

func buildLinodeCloudInit(spec LaunchSpec, binaryURL string, ttlMins int) string {
	var b strings.Builder
	b.WriteString("#!/usr/bin/env bash\nset -euo pipefail\n")
	fmt.Fprintf(&b, "shutdown -P +%d 'lochness ephemeral exit node TTL reached' &\n", ttlMins)
	b.WriteString("sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1\n")
	if binaryURL != "" {
		b.WriteString("curl -fsSL " + shellQuote(binaryURL) + " | tar -xz -C /usr/local/bin\n")
	}
	b.WriteString("mkdir -p /var/lib/lochness\n")
	b.WriteString("nohup /usr/local/bin/lochnessd --state /var/lib/lochness --max-flows 32768 >/var/log/lochnessd.log 2>&1 &\n")
	b.WriteString("for i in $(seq 1 30); do [ -S /var/run/lochnessd.sock ] && break; sleep 0.5; done\n")
	b.WriteString("printf '%s\\n' " + shellQuote(spec.AuthKey) + " | /usr/local/bin/lochness up --server " + shellQuote(spec.ServerURL))
	if spec.ServerKey != "" {
		b.WriteString(" --server-key " + shellQuote(spec.ServerKey))
	}
	b.WriteString(" --authkey - --hostname " + shellQuote(spec.Hostname) + " --advertise-exit-node\n")
	return b.String()
}

// shellQuote wraps s in POSIX single quotes so bash never expands $, `, or \.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
