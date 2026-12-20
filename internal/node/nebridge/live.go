package nebridge

import (
	"context"
	"net/netip"
	"slices"
	"sync"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/core"
)

// controlLive is Status bridge.control_live, the provider's signal to
// clear NETunnelProvider.reasserting (docs/ios.md): the node's map stream
// has delivered an envelope (a netmap or a keepalive) and has not been
// dropped since. A stream's end drops it, and so does a Rebind whose
// addresses no longer hold the stream's local address, since the core
// then reopens the stream (core.Backend reopenIfGone, the same test);
// the reopened stream's first envelope sets it again. A late envelope of
// the dropped stream does not.
type controlLive struct {
	mu     sync.Mutex
	live   bool
	seq    uint64             // streams opened
	cur    uint64             // the stream open now (0: none)
	gone   uint64             // a stream a Rebind dropped
	client core.ControlClient // the latest client handed out
	onLive func()             // called outside mu when live flips false -> true
}

func (c *controlLive) get() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.live
}

func (c *controlLive) getClient() core.ControlClient {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.client
}

// rebound is called on every Paths.Rebind with its addresses.
func (c *controlLive) rebound(addrs []netip.Prefix) {
	c.mu.Lock()
	cl, cur := c.client, c.cur
	c.mu.Unlock()
	if cl == nil {
		return
	}
	ap, ok := cl.StreamLocalAddr() // outside c.mu: the client takes its own lock
	ip := ap.Addr().Unmap()
	if !ok || slices.ContainsFunc(addrs, func(p netip.Prefix) bool { return p.Addr().Unmap() == ip }) {
		return
	}
	c.mu.Lock()
	if c.cur == cur && cur != 0 {
		c.live, c.gone = false, cur
	}
	c.mu.Unlock()
}

func (c *controlLive) opened() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seq++
	c.cur = c.seq
	return c.seq
}

func (c *controlLive) envelope(id uint64) {
	c.mu.Lock()
	becameLive := false
	if id == c.cur && id != c.gone {
		becameLive = !c.live
		c.live = true
	}
	fn := c.onLive
	c.mu.Unlock()
	if becameLive && fn != nil {
		fn()
	}
}

func (c *controlLive) closed(id uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if id == c.cur {
		c.live, c.cur = false, 0
	}
}

// liveConnector is the node's ControlConnector with its clients'
// map streams watched by live.
type liveConnector struct {
	core.ControlConnector
	live *controlLive
}

func (l liveConnector) Client(serverURL string, serverKey keys.MachinePublic) core.ControlClient {
	cl := liveClient{l.ControlConnector.Client(serverURL, serverKey), l.live}
	l.live.mu.Lock()
	l.live.client = cl.ControlClient
	l.live.mu.Unlock()
	return cl
}

type liveClient struct {
	core.ControlClient
	live *controlLive
}

// Map passes everything through; a stream's envelopes mark it live once
// onNetmap took them.
func (l liveClient) Map(ctx context.Context, req wire.MapRequest, onNetmap func(*wire.MapResponse) error) error {
	if !req.Stream {
		return l.ControlClient.Map(ctx, req, onNetmap)
	}
	id := l.live.opened()
	defer l.live.closed(id)
	return l.ControlClient.Map(ctx, req, func(nm *wire.MapResponse) error {
		if err := onNetmap(nm); err != nil {
			return err
		}
		l.live.envelope(id)
		return nil
	})
}
