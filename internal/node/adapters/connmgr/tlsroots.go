package connmgr

import (
	"bytes"
	"fmt"

	"github.com/ryanthedev/lochness/internal/platform/tlsroots"
)

// SetTLSRoots implements core.Paths: the roots an https DERP relay must
// chain to (nil = the system roots). They are this Conn's own, handed to
// its DERP client as derpclient.Options.RootCAs, never derpclient's
// package-wide test hook, so two Conns in one process (e2e) never see
// each other's CA. Other roots while a DERP client is open stop it and
// start a new one (a client copies its options at New); equal roots
// change nothing. A PEM tlsroots refuses changes nothing.
func (c *Conn) SetTLSRoots(pem []byte) error {
	pool, err := tlsroots.Parse(pem)
	if err != nil {
		return fmt.Errorf("connmgr: %w", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if bytes.Equal(pem, c.rootsPEM) {
		return nil
	}
	c.rootsPEM, c.roots = bytes.Clone(pem), pool
	if c.derp.Load() != nil {
		c.stopDERP()
		c.startDERP()
		c.opts.Logf("connmgr: DERP client restarted with new TLS roots")
	}
	return nil
}
