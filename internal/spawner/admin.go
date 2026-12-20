package spawner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// HTTPAdminClient implements AdminClient over lochness-server's HTTP admin API.
type HTTPAdminClient struct {
	BaseURL string
	APIKey  string
	Client  *http.Client
}

// NewHTTPAdminClient returns an AdminClient targeting baseURL (http(s)://...
// or unix:/path/to/admin.sock) with Bearer apiKey.
func NewHTTPAdminClient(baseURL, apiKey string, client *http.Client) *HTTPAdminClient {
	trimmed := strings.TrimRight(baseURL, "/")
	if sock, ok := strings.CutPrefix(trimmed, "unix:"); ok {
		if client == nil {
			dialer := &net.Dialer{Timeout: 10 * time.Second}
			client = &http.Client{
				Timeout: 15 * time.Second,
				Transport: &http.Transport{
					DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
						return dialer.DialContext(ctx, "unix", sock)
					},
				},
			}
		}
		trimmed = "http://admin"
	} else if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	return &HTTPAdminClient{
		BaseURL: trimmed,
		APIKey:  apiKey,
		Client:  client,
	}
}

func (c *HTTPAdminClient) CreatePreAuthKey(ctx context.Context, req wire.AdminCreatePreAuthKey) (wire.AdminCreatedPreAuthKey, error) {
	var out wire.AdminCreatedPreAuthKey
	err := c.do(ctx, http.MethodPost, wire.AdminPathPreAuthKeys, req, http.StatusOK, &out)
	return out, err
}

func (c *HTTPAdminClient) ListNodes(ctx context.Context) ([]wire.AdminNode, error) {
	var out []wire.AdminNode
	err := c.do(ctx, http.MethodGet, wire.AdminPathNodes, nil, http.StatusOK, &out)
	return out, err
}

func (c *HTTPAdminClient) ApproveExitRoutes(ctx context.Context, nodeID uint64) error {
	path := wire.AdminPathNodes + "/" + strconv.FormatUint(nodeID, 10) + "/routes/approve"
	body := wire.AdminRoutes{
		Routes: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
		},
	}
	return c.do(ctx, http.MethodPost, path, body, http.StatusNoContent, nil)
}

func (c *HTTPAdminClient) DeleteNode(ctx context.Context, nodeID uint64) error {
	path := wire.AdminPathNodes + "/" + strconv.FormatUint(nodeID, 10)
	err := c.do(ctx, http.MethodDelete, path, nil, http.StatusNoContent, nil)
	if err != nil && strings.Contains(err.Error(), "status 404") {
		return nil
	}
	return err
}

func (c *HTTPAdminClient) do(ctx context.Context, method, path string, reqBody any, wantStatus int, dst any) error {
	var body io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("admin %s %s: marshal: %w", method, path, err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return fmt.Errorf("admin %s %s: new request: %w", method, path, err)
	}
	req.Header.Set("Authorization", "Bearer "+c.APIKey)
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Client.Do(req)
	if err != nil {
		return fmt.Errorf("admin %s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }() // drop: response body already read
	const maxAdminBody = 4 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAdminBody+1))
	if err != nil {
		return fmt.Errorf("admin %s %s: status %d: read body: %w", method, path, resp.StatusCode, err)
	}
	if len(raw) > maxAdminBody {
		return fmt.Errorf("admin %s %s: status %d: response exceeds %d bytes", method, path, resp.StatusCode, maxAdminBody)
	}
	if resp.StatusCode != wantStatus {
		return fmt.Errorf("admin %s %s: status %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if dst != nil {
		if err := json.Unmarshal(raw, dst); err != nil {
			return fmt.Errorf("admin %s %s: decode: %w", method, path, err)
		}
	}
	return nil
}
