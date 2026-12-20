package batchconn

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"

	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
)

// Msg is one datagram slot. For ReadBatch, Buf is the space to read into
// (the caller's buffer, e.g. one of wireguard-go's), and ReadBatch sets N
// to the datagram's length and Addr to its source. For WriteBatch, Buf is
// the whole datagram and Addr its destination; N is ignored.
type Msg struct {
	Buf  []byte
	N    int
	Addr netip.AddrPort
}

// Conn is a UDP socket read and written a batch at a time. ReadBatch
// blocks until at least one datagram arrived and fills msgs from index 0,
// returning how many it filled; WriteBatch sends every msg in order. Both
// take caller-owned slices and allocate nothing per call. ReadBatch may be
// called by as many goroutines at once as Options.Readers, WriteBatch by
// any number. After Close both return an error matching net.ErrClosed.
type Conn interface {
	ReadBatch(msgs []Msg) (int, error)
	WriteBatch(msgs []Msg) (int, error)
	LocalAddr() netip.AddrPort
	Close() error
}

// Options configure Listen.
type Options struct {
	// BatchSize is the most msgs a ReadBatch or WriteBatch is given (> 0).
	// Linux receive offload (GRO) is enabled only when it is at least
	// MaxSegments, so that a coalesced datagram always fits once split.
	BatchSize int
	// Readers is how many goroutines may call ReadBatch at once; each has
	// its own preallocated message headers. 0 = 1.
	Readers int
	Logf    func(format string, args ...any) // nil = discard
}

// MaxSegments is the most datagrams Linux coalesces into one GRO read or
// one GSO send.
const MaxSegments = 64

// The kill switches for the Linux offloads (any strconv.ParseBool true
// value disables).
const (
	EnvDisableGRO = "LOCHNESS_DISABLE_GRO"
	EnvDisableGSO = "LOCHNESS_DISABLE_GSO"
)

// Listen opens a UDP socket for network ("udp4" or "udp6") on port (0 =
// any) through lc (nil = the zero ListenConfig), so callers control every
// socket lochness opens.
func Listen(ctx context.Context, lc *net.ListenConfig, network string, port uint16, o Options) (Conn, error) {
	switch {
	case network != "udp4" && network != "udp6":
		return nil, fmt.Errorf("batchconn: network %q is not udp4 or udp6", network)
	case o.BatchSize <= 0:
		return nil, fmt.Errorf("batchconn: batch size %d", o.BatchSize)
	}
	if lc == nil {
		lc = &net.ListenConfig{}
	}
	pc, err := lc.ListenPacket(ctx, network, net.JoinHostPort("", strconv.Itoa(int(port))))
	if err != nil {
		return nil, err
	}
	return newConn(pc.(*net.UDPConn), o.defaults()) // ListenPacket's type for udp4 and udp6
}

func (o Options) defaults() Options {
	if o.Readers <= 0 {
		o.Readers = 1
	}
	o.Logf = lf.Or(o.Logf)
	return o
}

// localAddrPort is the socket's bound address.
func localAddrPort(uc *net.UDPConn) netip.AddrPort {
	return uc.LocalAddr().(*net.UDPAddr).AddrPort()
}
