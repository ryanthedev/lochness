// Package derptest is a DERP client for tests of the relay: a manual
// "Upgrade: DERP" over TCP followed by derp.NewClient, as the node's own
// client (plan 2 phase 4) does. It exists so that tests outside derprelay
// (internal/e2e) need not import tailscale.com/derp themselves.
package derptest

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"

	"tailscale.com/derp"
	"tailscale.com/types/key"

	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/platform/httpx"
)

// Client is one DERP connection.
type Client struct {
	*derp.Client
	conn net.Conn
}

// Dial connects to the relay at rawURL (http://host:port/derp) as k. The
// upgrade is bounded by ctx's deadline, if any. It returns once the
// client's key is sent; admission happens after that, so call Admitted.
func Dial(ctx context.Context, rawURL string, k key.NodePrivate, opts ...derp.ClientOpt) (*Client, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return nil, err
	}
	c, err := upgrade(ctx, conn, u, k, opts)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return c, nil
}

func upgrade(ctx context.Context, conn net.Conn, u *url.URL, k key.NodePrivate, opts []derp.ClientOpt) (*Client, error) {
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	req := &http.Request{Method: "GET", URL: u, Host: u.Host, Header: http.Header{
		"Upgrade": {"DERP"}, "Connection": {"Upgrade"}}}
	if err := req.Write(conn); err != nil {
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return nil, err
	}
	if err := httpx.CheckStatus(resp, http.StatusSwitchingProtocols); err != nil {
		return nil, fmt.Errorf("derptest: upgrade: %w", err)
	}
	dc, err := derp.NewClient(k, conn, bufio.NewReadWriter(br, bufio.NewWriter(conn)), lf.Discard, opts...)
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	return &Client{Client: dc, conn: conn}, nil
}

// Close closes the connection.
func (c *Client) Close() error { return c.conn.Close() }

// Admitted waits for the relay's ServerInfo frame, which it sends only
// after admission allowed the client. A refused client sees its
// connection closed instead, and gets that error.
func (c *Client) Admitted() error {
	m, err := c.Recv()
	if err != nil {
		return err
	}
	if _, ok := m.(derp.ServerInfoMessage); !ok {
		return fmt.Errorf("derptest: first frame is %T, not ServerInfo", m)
	}
	return nil
}

// RecvPacket returns the next relayed packet, skipping other frames.
func (c *Client) RecvPacket() (src key.NodePublic, data []byte, err error) {
	for {
		m, err := c.Recv()
		if err != nil {
			return key.NodePublic{}, nil, err
		}
		if p, ok := m.(derp.ReceivedPacket); ok {
			return p.Source, append([]byte(nil), p.Data...), nil
		}
	}
}

// ErrStillOpen is WaitClosed's answer when the connection outlived the
// wait (WaitClosed then closes it).
var ErrStillOpen = errors.New("derptest: connection still open")

// WaitClosed reads frames until the relay closes the connection, for at
// most d (then ErrStillOpen), and returns how long it waited.
func (c *Client) WaitClosed(d time.Duration) (time.Duration, error) {
	start := time.Now()
	var expired atomic.Bool
	t := time.AfterFunc(d, func() { expired.Store(true); c.conn.Close() })
	defer t.Stop()
	for {
		if _, err := c.Recv(); err != nil {
			break
		}
	}
	if took := time.Since(start); !expired.Load() {
		return took, nil
	}
	return d, ErrStillOpen
}
