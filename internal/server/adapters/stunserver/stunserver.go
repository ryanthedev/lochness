package stunserver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/net/stun"

	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/kernel/netaddr"
)

// readRetryDelay spaces retries after a socket read error.
const readRetryDelay = 10 * time.Millisecond

// maxRequest is the largest datagram read; a binding request is far
// smaller, and a longer one is truncated and then fails to parse.
const maxRequest = 1024

// Options configure New.
type Options struct {
	ListenConfig *net.ListenConfig // nil = the zero ListenConfig
	// Addr is the UDP address to answer on; an invalid address means
	// every address, port 0 any free port.
	Addr netip.AddrPort
	// PacketConn, when set, is served instead of a socket from
	// ListenConfig and Addr (tests and the e2e harness's in-memory
	// network). The Server closes it.
	PacketConn net.PacketConn
	Logf       func(format string, args ...any) // nil = discard
}

// Stats are the responder's counters since New. Read and write errors
// are logged at counts 1, 2, 4, ... (cumulative: a spoofed-source flood
// cannot reset the throttle with good requests).
type Stats struct {
	Answered    uint64 // binding requests answered
	Ignored     uint64 // datagrams that are no binding request, or from no UDP address
	ReadErrors  uint64 // socket read errors (retried)
	WriteErrors uint64 // answers that failed to send
}

// Server answers STUN binding requests until Close.
type Server struct {
	pc   net.PacketConn
	logf func(string, ...any)
	done chan struct{}
	once sync.Once

	closed                atomic.Bool
	answered, ignored     atomic.Uint64
	readFails, writeFails lf.Failures // cumulative, never Recovered
}

// New opens the socket (or takes o.PacketConn) and starts answering.
func New(o Options) (*Server, error) {
	pc := o.PacketConn
	if pc == nil {
		lc := o.ListenConfig
		if lc == nil {
			lc = &net.ListenConfig{}
		}
		host := ""
		if o.Addr.Addr().IsValid() {
			host = o.Addr.Addr().String()
		}
		var err error
		pc, err = lc.ListenPacket(context.Background(), "udp", net.JoinHostPort(host, strconv.Itoa(int(o.Addr.Port()))))
		if err != nil {
			return nil, fmt.Errorf("stunserver: %w", err)
		}
	}
	s := &Server{pc: pc, logf: lf.Or(o.Logf), done: make(chan struct{})}
	go s.serve()
	return s, nil
}

// LocalAddr is the address the responder answers on.
func (s *Server) LocalAddr() netip.AddrPort {
	ap, _ := netip.ParseAddrPort(s.pc.LocalAddr().String()) // drop: a UDP socket's LocalAddr is always ip:port
	return ap
}

// Stats returns the counters.
func (s *Server) Stats() Stats {
	return Stats{Answered: s.answered.Load(), Ignored: s.ignored.Load(),
		ReadErrors: s.readFails.Total(), WriteErrors: s.writeFails.Total()}
}

// Close stops answering and closes the socket; it waits for the serving
// goroutine. Closing twice does nothing.
func (s *Server) Close() error {
	var err error
	s.once.Do(func() {
		s.closed.Store(true)
		err = s.pc.Close()
		<-s.done
	})
	return err
}

// serve answers until Close. A read error other than the socket's close
// is counted and retried.
func (s *Server) serve() {
	defer close(s.done)
	buf := make([]byte, maxRequest)
	for {
		n, from, err := s.pc.ReadFrom(buf)
		if err != nil {
			if s.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			if n, log := s.readFails.Fail(); log {
				s.logf("stunserver: read error %d (retrying): %v", n, err)
			}
			time.Sleep(readRetryDelay)
			continue
		}
		s.answer(buf[:n], from)
	}
}

// answer replies to a binding request b from from with from's address. A
// failed reply is counted and logged at failures 1, 2, 4, ...: the source
// may be spoofed, so a line per packet would let anyone fill the log.
func (s *Server) answer(b []byte, from net.Addr) {
	ua, ok := from.(*net.UDPAddr)
	tx, err := stun.ParseBindingRequest(b)
	if !ok || err != nil {
		s.ignored.Add(1)
		return
	}
	src := netaddr.UnmapAddrPort(ua.AddrPort())
	if _, err := s.pc.WriteTo(stun.Response(tx, src), from); err != nil {
		if n, log := s.writeFails.Fail(); log {
			s.logf("stunserver: answering %v: %v (failure %d)", src, err, n)
		}
		return
	}
	s.answered.Add(1)
}
