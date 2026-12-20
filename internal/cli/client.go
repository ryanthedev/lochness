package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/platform/httpx"
)

// Client is the local API as the commands use it.
type Client interface {
	Up(ctx context.Context, req localapi.UpRequest) (localapi.UpResponse, error)
	Down(ctx context.Context) (localapi.Status, error)
	Status(ctx context.Context) (localapi.Status, error)
	Ping(ctx context.Context, req localapi.PingRequest) (localapi.PingResult, error)
}

// maxResponse bounds a local API answer (a status with a large netmap).
const maxResponse = 64 << 20

// NewClient returns a Client for the lochnessd listening on the unix
// socket path.
func NewClient(socket string) Client {
	return &httpClient{socket: socket, c: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}}}
}

type httpClient struct {
	socket string
	c      *http.Client
}

func (h *httpClient) Up(ctx context.Context, req localapi.UpRequest) (localapi.UpResponse, error) {
	var resp localapi.UpResponse
	return resp, h.do(ctx, http.MethodPost, localapi.PathUp, req, &resp)
}

func (h *httpClient) Down(ctx context.Context) (localapi.Status, error) {
	var st localapi.Status
	return st, h.do(ctx, http.MethodPost, localapi.PathDown, nil, &st)
}

func (h *httpClient) Status(ctx context.Context) (localapi.Status, error) {
	var st localapi.Status
	return st, h.do(ctx, http.MethodGet, localapi.PathStatus, nil, &st)
}

func (h *httpClient) Ping(ctx context.Context, req localapi.PingRequest) (localapi.PingResult, error) {
	var res localapi.PingResult
	return res, h.do(ctx, http.MethodPost, localapi.PathPing, req, &res)
}

// do makes one call; the host in the URL is a placeholder (the socket
// decides where it goes).
func (h *httpClient) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in) // drop: local API requests always marshal
		body = bytes.NewReader(b)
	}
	req, _ := http.NewRequestWithContext(ctx, method, "http://lochnessd"+path, body) // drop: a fixed, valid URL
	resp, err := h.c.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach lochnessd at %s (is it running? its socket admits root and lochnessd's socket group, so you may need sudo): %w", h.socket, err)
	}
	defer resp.Body.Close() // drop: closing a response body frees its connection; the error says nothing about the reply
	if resp.StatusCode != http.StatusOK {
		// CheckStatus reads at most httpx.MaxErrorBody bytes of the body.
		se := httpx.CheckStatus(resp, http.StatusOK).(*httpx.StatusError)
		return fmt.Errorf("lochnessd answered %q: %q", se.Status, se.Body)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return fmt.Errorf("reading the answer of lochnessd (%s): %w", resp.Status, err)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("malformed answer from lochnessd: %w", err)
	}
	return nil
}
