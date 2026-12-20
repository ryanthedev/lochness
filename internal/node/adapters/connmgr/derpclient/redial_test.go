package derpclient

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/derp"
	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/derpclient/derpfake"
)

// addrConn is a conn with a scripted local address.
type addrConn struct {
	net.Conn
	local net.Addr
}

func (a addrConn) LocalAddr() net.Addr { return a.local }

// scripted wraps a Dial so attempt i's conn reports local(i); a non-nil
// hold(i) runs before attempt i dials (to hold it back).
type scripted struct {
	mu    sync.Mutex
	times []time.Time
	hold  func(i int)
}

func (sc *scripted) dial(accept func(int, net.Conn), local func(int) net.Addr) func(ctx context.Context, network, addr string) (net.Conn, error) {
	n := 0
	pipe := derpfake.Pipe(accept)
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		sc.mu.Lock()
		i := n
		n++
		sc.times = append(sc.times, time.Now())
		hold := sc.hold
		sc.mu.Unlock()
		if hold != nil {
			hold(i)
		}
		nc, err := pipe(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return addrConn{nc, local(i)}, nil
	}
}

func (sc *scripted) dials() []time.Time {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	return append([]time.Time(nil), sc.times...)
}

func tcpAddr(s string) net.Addr { return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(s)) }

// DW-6.7: LocalAddr is the admitted conn's address (an error before one
// and for an address that is no ip:port); Redial closes the connection and
// dials again at once, without the 1 s backoff; a packet queued while no
// connection is up goes out on the new one.
func TestRedialConnected(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		relay := key.NewNode()
		sessions := make(chan *derpfake.Session, 2)
		release := make(chan struct{})
		sc := scripted{hold: func(i int) {
			if i == 1 {
				<-release
			}
		}}
		dial := sc.dial(accepter(derpfake.Relay{Key: relay}, sessions), func(i int) net.Addr {
			if i == 0 {
				return tcpAddr("192.0.2.10:40000")
			}
			return pipeAddr{}
		})
		c := newClient(t, Options{Region: region(relay.Public()), Dial: dial})
		defer c.Close()
		if _, err := c.LocalAddr(); err == nil {
			t.Fatal("LocalAddr before a connection")
		}
		s := <-sessions
		synctest.Wait()
		if la, err := c.LocalAddr(); err != nil || la != netip.MustParseAddrPort("192.0.2.10:40000") {
			t.Fatalf("LocalAddr %v %v", la, err)
		}
		c.Redial()
		synctest.Wait() // the old connection is gone; the new dial is held
		peer := key.NewNode().Public()
		c.Send(peer, []byte("queued"))
		close(release)
		s2 := <-sessions
		synctest.Wait()
		if d := sc.dials(); len(d) != 2 || d[1].Sub(d[0]) != 0 {
			t.Fatalf("redial dials %v", d)
		}
		if _, _, err := s.Next(); err == nil {
			t.Fatal("old session still open")
		}
		if dst, data, err := s2.NextPacket(); err != nil || dst != peer || string(data) != "queued" {
			t.Fatalf("after the redial: %v %q %v", dst, data, err)
		}
		if _, err := c.LocalAddr(); err == nil {
			t.Fatal("LocalAddr of a conn whose address is no ip:port")
		}
		if st := c.Stats(); st.Redials != 1 || st.Connects != 2 {
			t.Fatalf("stats %+v", st)
		}
	})
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

// Redial during a backoff wait dials at once; during a connect attempt
// that hangs (no ServerInfo) it abandons that attempt and dials at once.
func TestRedialBackoffAndConnecting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		relay := key.NewNode()
		sessions := make(chan *derpfake.Session, 1)
		var sc scripted
		dial := sc.dial(func(i int, nc net.Conn) {
			switch i {
			case 0: // refused: the client backs off 1 s
				derpfake.Relay{Key: relay, Status: 403}.Accept(nc)
				nc.Close()
			case 1: // hangs before ServerInfo
				derpfake.Relay{Key: relay, Stop: derpfake.BeforeInfo}.Accept(nc)
			default:
				accepter(derpfake.Relay{Key: relay}, sessions)(i, nc)
			}
		}, func(int) net.Addr { return tcpAddr("192.0.2.10:1") })
		var ev events
		c := newClient(t, ev.opts(Options{Region: region(relay.Public()), Dial: dial}))
		defer c.Close()
		synctest.Wait() // in the backoff
		time.Sleep(100 * time.Millisecond)
		c.Redial()
		synctest.Wait() // attempt 1 hangs
		time.Sleep(100 * time.Millisecond)
		c.Redial()
		<-sessions
		d := sc.dials()
		if len(d) != 3 || d[1].Sub(d[0]) != 100*time.Millisecond || d[2].Sub(d[1]) != 100*time.Millisecond {
			t.Fatalf("dials %v", d)
		}
		c.Redial() // a Redial between attempts is used once, not twice
	})
}

// DW-6.7: CheckAlive pings through the writer; an answered ping keeps the
// connection, an unanswered one redials after the timeout; a second
// check while one is pending, or with no connection, does nothing; Close
// ends a pending check.
func TestCheckAlive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		relay := key.NewNode()
		sessions := make(chan *derpfake.Session, 2)
		c := newClient(t, Options{Region: region(relay.Public()), Dial: derpfake.Pipe(accepter(derpfake.Relay{Key: relay}, sessions))})
		defer c.Close()
		c.CheckAlive(time.Second) // not connected yet: nothing
		s := <-sessions
		synctest.Wait()
		c.CheckAlive(3 * time.Second)
		c.CheckAlive(3 * time.Second) // pending: nothing more
		typ, b, err := s.Next()
		if err != nil || typ != derp.FramePing {
			t.Fatalf("frame %v %v", typ, err)
		}
		s.Frame(derp.FramePong, []byte{9, 9, 9, 9, 9, 9, 9, 9}) // not its payload
		s.Frame(derp.FramePong, b)
		time.Sleep(10 * time.Second)
		synctest.Wait()
		c.mu.Lock()
		pending := c.check != nil
		c.mu.Unlock()
		if st := c.Stats(); st.Redials != 0 || st.Connects != 1 || pending {
			t.Fatalf("answered ping: %+v, pending %v", st, pending)
		}
		start := time.Now()
		c.CheckAlive(3 * time.Second)
		if typ, _, err := s.Next(); err != nil || typ != derp.FramePing {
			t.Fatalf("second ping %v %v", typ, err)
		}
		go s.Discard() // never answers
		<-sessions
		if d := time.Since(start); d != 3*time.Second {
			t.Fatalf("redialed after %v, want 3 s", d)
		}
		synctest.Wait()
		if st := c.Stats(); st.Redials != 1 || st.Connects != 2 {
			t.Fatalf("unanswered ping: %+v", st)
		}
		c.CheckAlive(time.Hour)
		c.Close() // ends the pending check at once
	})
}

// A ping is not held up by a busy send queue: the writer sends it before
// the next queued packet.
func TestCheckAliveAheadOfQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		relay := key.NewNode()
		sessions := make(chan *derpfake.Session, 1)
		c := newClient(t, Options{Region: region(relay.Public()), Dial: derpfake.Pipe(accepter(derpfake.Relay{Key: relay}, sessions))})
		defer c.Close()
		s := <-sessions
		synctest.Wait()
		peer := key.NewNode().Public()
		for range 10 {
			c.Send(peer, []byte("bulk"))
		}
		synctest.Wait() // the writer is blocked writing the first packet
		c.CheckAlive(time.Minute)
		var frames []derp.FrameType
		for len(frames) < 11 {
			typ, _, err := s.Next()
			if err != nil {
				t.Fatal(err)
			}
			frames = append(frames, typ)
		}
		if i := slices.Index(frames, derp.FramePing); i < 0 || i > 2 {
			t.Fatalf("ping at %d in %v", i, frames)
		}
	})
}

// failConn fails every write once broken is set.
type failConn struct {
	net.Conn
	broken *atomic.Bool
}

func (f failConn) Write(p []byte) (int, error) {
	if f.broken.Load() {
		return 0, net.ErrClosed
	}
	return f.Conn.Write(p)
}

// A ping whose write fails closes the connection like a failed packet.
func TestCheckAlivePingWriteFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		relay := key.NewNode()
		sessions := make(chan *derpfake.Session, 2)
		var broken atomic.Bool
		pipe := derpfake.Pipe(accepter(derpfake.Relay{Key: relay}, sessions))
		dial := func(ctx context.Context, n, a string) (net.Conn, error) {
			nc, err := pipe(ctx, n, a)
			return failConn{nc, &broken}, err
		}
		c := newClient(t, Options{Region: region(relay.Public()), Dial: dial})
		defer c.Close()
		s := <-sessions
		go s.Discard()
		synctest.Wait()
		broken.Store(true)
		c.CheckAlive(time.Minute)
		synctest.Wait()
		if st := c.Stats(); st.WriteErrors != 1 || st.Disconnects != 1 {
			t.Fatalf("stats %+v", st)
		}
		broken.Store(false)
	})
}
