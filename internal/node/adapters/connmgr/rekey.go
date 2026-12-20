package connmgr

import (
	"context"
	"fmt"
	"net"
)

// errRekeyClosed: Rekey on a Conn that is not open.
var errRekeyClosed = fmt.Errorf("connmgr: rekey: the connection manager is not open (it takes the new key when it opens): %w", net.ErrClosed)

// loadNodeKey caches the public half of the node key Options.NodeKey
// holds now.
func (c *Conn) loadNodeKey() {
	pub := c.opts.NodeKey.NodePrivate().Public()
	c.nodePub.Store(&pub)
}

// Rekey implements core.Paths: after a node-key rotation the Conn reads
// the key Options.NodeKey now holds; disco pings carry its public half at
// once, and an open home-region DERP client is closed and a new one
// started under the new key (derpclient copies its key at New, so a
// Redial would come back under the old one, which the server evicted).
// On a Conn that is not open it only refreshes the cached key and returns
// an error matching net.ErrClosed; Open re-reads the key anyway.
func (c *Conn) Rekey(context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.loadNodeKey()
	if c.cur.Load() == nil {
		return errRekeyClosed
	}
	c.stopDERP()
	c.startDERP()
	c.opts.Logf("connmgr: rekeyed to node key %s", c.nodePub.Load().ShortString())
	return nil
}
