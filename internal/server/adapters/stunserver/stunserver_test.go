package stunserver

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/net/stun"

	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/platform/poll"
)

func listen(t *testing.T) *Server {
	t.Helper()
	s, err := New(Options{Addr: netip.MustParseAddrPort("127.0.0.1:0")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// A binding request gets the sender's address back; anything else is
// ignored and counted.
func TestAnswersBindingRequests(t *testing.T) {
	s := listen(t)
	if s.LocalAddr().Port() == 0 || s.LocalAddr().Addr() != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("local address %v", s.LocalAddr())
	}
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	srv := net.UDPAddrFromAddrPort(s.LocalAddr())
	c.WriteTo([]byte("not stun"), srv)
	tx := stun.NewTxID()
	if _, err := c.WriteTo(stun.Request(tx), srv); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	gotTx, mapped, err := stun.ParseResponse(buf[:n])
	if err != nil || gotTx != tx || mapped != c.LocalAddr().(*net.UDPAddr).AddrPort() {
		t.Fatalf("response tx %x mapped %v err %v; want %x %v", gotTx, mapped, err, tx, c.LocalAddr())
	}
	// The counter moves after the reply is written, so the client can see
	// the reply first.
	poll.Until(t, 5*time.Second, "one answered, one ignored", func() bool {
		st := s.Stats()
		return st.Answered == 1 && st.Ignored == 1
	}, func() string { return fmt.Sprintf("%+v", s.Stats()) })
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

// An unspecified address listens everywhere, through the ListenConfig.

func TestListenError(t *testing.T) {
	s := listen(t)
	if _, err := New(Options{Addr: s.LocalAddr()}); err == nil || !strings.Contains(err.Error(), "stunserver:") {
		t.Fatalf("second socket on %v: %v", s.LocalAddr(), err)
	}
}

// faultConn scripts reads and fails writes.
type faultConn struct {
	mu       sync.Mutex
	reads    []func(b []byte) (int, net.Addr, error)
	closed   chan struct{}
	writeErr error
	failW    func(n int) bool // when set, write n (from 1) fails with writeErr only if failW(n)
	writes   int
}

func (f *faultConn) ReadFrom(b []byte) (int, net.Addr, error) {
	f.mu.Lock()
	if len(f.reads) > 0 {
		r := f.reads[0]
		f.reads = f.reads[1:]
		f.mu.Unlock()
		return r(b)
	}
	f.mu.Unlock()
	<-f.closed
	return 0, nil, errors.New("use of a closed socket")
}

func (f *faultConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes++
	if f.failW != nil && !f.failW(f.writes) {
		return len(b), nil
	}
	return len(b), f.writeErr
}

func (f *faultConn) Close() error {
	close(f.closed)
	return nil
}

func (f *faultConn) LocalAddr() net.Addr              { return &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 3478} }
func (f *faultConn) SetDeadline(time.Time) error      { return nil }
func (f *faultConn) SetReadDeadline(time.Time) error  { return nil }
func (f *faultConn) SetWriteDeadline(time.Time) error { return nil }

type otherAddr struct{}

func (otherAddr) Network() string { return "other" }
func (otherAddr) String() string  { return "other" }

// Read errors are retried (counted, logged at powers of two) until the
// socket closes; a request from a non-UDP address is ignored; a failed
// answer is logged, not counted as answered; after its own Close the
// responder stops even on an error that is not net.ErrClosed; a socket
// closed under it stops it too.
func TestFaults(t *testing.T) {
	req := stun.Request(stun.NewTxID())
	from := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 7), Port: 41641}
	served := make(chan struct{})
	f := &faultConn{closed: make(chan struct{}), writeErr: errors.New("no route")}
	fail := func([]byte) (int, net.Addr, error) { return 0, nil, errors.New("ENOBUFS") }
	f.reads = []func([]byte) (int, net.Addr, error){fail, fail, fail,
		func(b []byte) (int, net.Addr, error) { return copy(b, req), otherAddr{}, nil },
		func(b []byte) (int, net.Addr, error) { return copy(b, req), from, nil },
		func([]byte) (int, net.Addr, error) { close(served); <-f.closed; return 0, nil, errors.New("closed") },
	}
	var logs logtest.Recorder
	s, err := New(Options{PacketConn: f, Logf: logs.Logf})
	if err != nil {
		t.Fatal(err)
	}
	<-served
	if st := s.Stats(); st.ReadErrors != 3 || st.Ignored != 1 || st.Answered != 0 || st.WriteErrors != 1 || f.writes != 1 {
		t.Fatalf("stats %+v, %d writes", st, f.writes)
	}
	if s.LocalAddr() != netip.MustParseAddrPort("192.0.2.1:3478") {
		t.Fatalf("local address %v", s.LocalAddr())
	}
	s.Close()
	want := []string{ // read errors 1 and 2, the failed answer
		"stunserver: read error 1 (retrying): ENOBUFS",
		"stunserver: read error 2 (retrying): ENOBUFS",
		"stunserver: answering 198.51.100.7:41641: no route (failure 1)", // from, unmapped
	}
	if got := logs.Lines(); !slices.Equal(got, want) {
		t.Fatalf("logs %q, want %q", got, want)
	}
}

func TestClosedUnderneath(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Options{PacketConn: pc})
	if err != nil {
		t.Fatal(err)
	}
	pc.Close()
	<-s.done // net.ErrClosed ends it without Close
	s.Close()
}

// An invalid address listens everywhere, through the ListenConfig.
func TestListenEverywhere(t *testing.T) {
	s, err := New(Options{ListenConfig: &net.ListenConfig{}, Addr: netip.AddrPortFrom(netip.Addr{}, 0)})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.LocalAddr().Port() == 0 || !s.LocalAddr().Addr().IsUnspecified() {
		t.Fatalf("local address %v", s.LocalAddr())
	}
}

// serveScript serves reads, then n datagrams of req from from (each
// source address a different port, as a spoofed flood would be), on f,
// and returns the server once all are served.
func serveScript(t *testing.T, f *faultConn, reads []func([]byte) (int, net.Addr, error), n int) (*Server, *logtest.Recorder) {
	t.Helper()
	req := stun.Request(stun.NewTxID())
	for i := range n {
		from := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 7), Port: 1000 + i}
		reads = append(reads, func(b []byte) (int, net.Addr, error) { return copy(b, req), from, nil })
	}
	served := make(chan struct{})
	f.reads = append(reads, func([]byte) (int, net.Addr, error) { close(served); <-f.closed; return 0, nil, errors.New("closed") })
	var logs logtest.Recorder
	s, err := New(Options{PacketConn: f, Logf: logs.Logf})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	<-served
	return s, &logs
}

// 100 failed answers make 7 lines (failures 1, 2, 4, ..., 64) and are all
// counted.
func TestP5_DW_9_3_AnswerFailuresThrottled(t *testing.T) {
	f := &faultConn{closed: make(chan struct{}), writeErr: errors.New("no route")}
	s, logs := serveScript(t, f, nil, 100)
	if st := s.Stats(); st != (Stats{WriteErrors: 100}) {
		t.Fatalf("stats %+v, want WriteErrors 100", st)
	}
	var want []string
	for _, n := range []int{1, 2, 4, 8, 16, 32, 64} {
		want = append(want, fmt.Sprintf("stunserver: answering 198.51.100.7:%d: no route (failure %d)", 1000+n-1, n))
	}
	if got := logs.Lines(); !slices.Equal(got, want) {
		t.Fatalf("logs %q, want %q", got, want)
	}
}

// Answers that succeed between the failures do not reset the throttle:
// the count is cumulative.
func TestP5_DW_9_3_InterleavedStaysThrottled(t *testing.T) {
	f := &faultConn{closed: make(chan struct{}), writeErr: errors.New("no route"), failW: func(n int) bool { return n%2 == 0 }}
	s, logs := serveScript(t, f, nil, 200)
	if st := s.Stats(); st != (Stats{Answered: 100, WriteErrors: 100}) {
		t.Fatalf("stats %+v, want Answered 100, WriteErrors 100", st)
	}
	if got := logs.Lines(); len(got) != 7 || !strings.HasSuffix(got[6], "(failure 64)") {
		t.Fatalf("%d lines %q, want 7 ending at failure 64", len(got), got)
	}
}

// The read loop's output is as on main: the error number counts from the
// first read error and is logged at 1, 2, 4, ..., with no reset by the
// good reads between.
func TestP5_DW_9_3_ReadErrorsUnchanged(t *testing.T) {
	fail := func([]byte) (int, net.Addr, error) { return 0, nil, errors.New("ENOBUFS") }
	req := stun.Request(stun.NewTxID())
	good := func(b []byte) (int, net.Addr, error) {
		return copy(b, req), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 9), Port: 9}, nil
	}
	var reads []func([]byte) (int, net.Addr, error)
	for i := range 20 {
		reads = append(reads, fail)
		if i%3 == 0 {
			reads = append(reads, good)
		}
	}
	f := &faultConn{closed: make(chan struct{})}
	s, logs := serveScript(t, f, reads, 0)
	if st := s.Stats(); st != (Stats{ReadErrors: 20, Answered: 7}) {
		t.Fatalf("stats %+v, want ReadErrors 20, Answered 7", st)
	}
	want := []string{
		"stunserver: read error 1 (retrying): ENOBUFS",
		"stunserver: read error 2 (retrying): ENOBUFS",
		"stunserver: read error 4 (retrying): ENOBUFS",
		"stunserver: read error 8 (retrying): ENOBUFS",
		"stunserver: read error 16 (retrying): ENOBUFS",
	}
	if got := logs.Lines(); !slices.Equal(got, want) {
		t.Fatalf("logs %q, want %q", got, want)
	}
}
