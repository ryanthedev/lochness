//go:build !linux

package batchconn

import (
	"net"
	"net/netip"
)

// DefaultBatchSize is 1: each call moves one datagram.
const DefaultBatchSize = 1

// stdConn is the portable fallback: one datagram per call through the
// net package's allocation-free AddrPort methods (macOS: recvmsg_x could
// replace it behind the same interface).
type stdConn struct {
	uc    *net.UDPConn
	laddr netip.AddrPort
}

func newConn(uc *net.UDPConn, o Options) (Conn, error) {
	c := &stdConn{uc: uc, laddr: localAddrPort(uc)}
	o.Logf("batchconn: udp %s: single-datagram reads, batch %d", c.laddr, o.BatchSize)
	return c, nil
}

func (c *stdConn) LocalAddr() netip.AddrPort { return c.laddr }
func (c *stdConn) Close() error              { return c.uc.Close() }

// ReadBatch reads one datagram into msgs[0].
func (c *stdConn) ReadBatch(msgs []Msg) (int, error) {
	if len(msgs) == 0 {
		return 0, nil
	}
	n, addr, err := c.uc.ReadFromUDPAddrPort(msgs[0].Buf)
	if err != nil {
		return 0, err
	}
	msgs[0].N, msgs[0].Addr = n, addr
	return 1, nil
}

// WriteBatch sends msgs one datagram at a time.
func (c *stdConn) WriteBatch(msgs []Msg) (int, error) {
	for i := range msgs {
		if _, err := c.uc.WriteToUDPAddrPort(msgs[i].Buf, msgs[i].Addr); err != nil {
			return i, err
		}
	}
	return len(msgs), nil
}
