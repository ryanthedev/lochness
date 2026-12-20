package connmgr

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"tailscale.com/derp"
	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/batchconn"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/derpclient/derpfake"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/memnet"
	"github.com/ryanthedev/lochness/internal/node/core"
)

// derpConn is a relay conn with a scripted local address that counts the
// reads in flight (derp.Client.Recv's callers) and remembers the most.
type derpConn struct {
	net.Conn
	local    net.Addr
	inflight *atomic.Int32
	most     *atomic.Int32
}

func (c derpConn) LocalAddr() net.Addr { return c.local }

func (c derpConn) Read(p []byte) (int, error) {
	n := c.inflight.Add(1)
	defer c.inflight.Add(-1)
	for {
		m := c.most.Load()
		if n <= m || c.most.CompareAndSwap(m, n) {
			break
		}
	}
	return c.Conn.Read(p)
}

// rebindRig is an open Conn on memnet (IPv4 and IPv6, one reader each)
// whose relay sessions arrive on sessions; relay attempt i's conn has
// local address locals(i).
type rebindRig struct {
	*rig
	inflight, most atomic.Int32
}

func newRebindRig(t *testing.T, locals func(int) net.Addr, mod ...func(*Options)) *rebindRig {
	t.Helper()
	rr := &rebindRig{rig: &rig{t: t, net: memnet.New(), relay: key.NewNode(), sessions: make(chan *derpfake.Session, 8)}}
	pipe := derpfake.Pipe(func(_ int, nc net.Conn) {
		s, err := derpfake.Relay{Key: rr.relay}.Accept(nc)
		if err != nil {
			nc.Close()
			return
		}
		rr.sessions <- s
	})
	var mu sync.Mutex
	n := 0
	mod = append([]func(*Options){func(o *Options) {
		o.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			mu.Lock()
			i := n
			n++
			mu.Unlock()
			nc, err := pipe(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return derpConn{nc, locals(i), &rr.inflight, &rr.most}, nil
		}
	}}, mod...)
	rr.c, rr.fns = open(t, rr.net, hostA4, hostA6, 41641, mod...)
	return rr
}

func tcp(s string) net.Addr { return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(s)) }

// reading keeps fn reading like a wireguard-go reader goroutine and
// records its deliveries and how it ended.
type reading struct {
	mu   sync.Mutex
	got  []conn.Endpoint
	err  error
	done chan struct{}
}

func startReading(fn conn.ReceiveFunc) *reading {
	r := &reading{done: make(chan struct{})}
	go func() {
		defer close(r.done)
		bufs, sizes, eps := [][]byte{make([]byte, 2048)}, make([]int, 1), make([]conn.Endpoint, 1)
		for {
			n, err := fn(bufs, sizes, eps)
			if err != nil {
				r.mu.Lock()
				r.err = err
				r.mu.Unlock()
				return
			}
			r.mu.Lock()
			for i := range n {
				if sizes[i] > 0 {
					r.got = append(r.got, eps[i])
				}
			}
			r.mu.Unlock()
		}
	}()
	return r
}

func (r *reading) count() int {
	synctest.Wait()
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.got)
}

func (r *reading) exited() bool {
	select {
	case <-r.done:
		return true
	default:
		return false
	}
}

// DW-6.6 and DW-6.7: with every receive function blocked in a read,
// Rebind swaps the sockets in place: each UDP receive function keeps
// delivering packets that arrive at the new sockets, none returns (no
// wireguard-go reader would exit) and no read error is counted; the DERP
// connection, whose local address left the host's addresses, is redialed
// at once behind the DERP receive function, which never returns and
// delivers the new session's packets within 2 s; Recv never has two
// callers. After Close every receive function returns net.ErrClosed.
func TestDW_6_6_RebindBlockedReaders(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rr := newRebindRig(t, func(int) net.Addr { return tcp("192.0.2.1:40000") })
		v4, v6 := ap("192.0.2.2:5000"), ap("[2001:db8::2]:5000")
		rr.c.SetPeers([]core.PeerConfig{{NodeKey: peer1, Endpoints: []netip.AddrPort{v4, v6}}})
		s1 := rr.connect()
		if len(rr.fns) != 3 {
			t.Fatalf("%d receive functions", len(rr.fns))
		}
		rs := []*reading{startReading(rr.fns[0]), startReading(rr.fns[1]), startReading(rr.fns[2])}
		synctest.Wait() // all three blocked
		start := time.Now()
		if err := rr.c.Rebind(context.Background(), []netip.Prefix{pfx("198.51.100.7/24")}); err != nil {
			t.Fatal(err)
		}
		s2 := <-rr.sessions
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("redialed after %v", d)
		}
		if _, _, err := s1.Next(); err == nil {
			t.Fatal("the stale DERP connection is still open")
		}
		synctest.Wait()
		rr.net.Deliver(v4, self, wgPacket(1))
		rr.net.Deliver(v6, netip.AddrPortFrom(hostA6, 41641), wgPacket(2))
		s2.Packet(ts(peer1), wgPacket(3))
		for i, r := range rs {
			if r.count() != 1 || r.exited() {
				t.Fatalf("receive function %d: %d packets, exited %v (%v)", i, r.count(), r.exited(), r.err)
			}
		}
		if st := rr.c.Stats(); st.ReadErrors != 0 || st.Rebinds != 1 {
			t.Fatalf("stats %+v", st)
		}
		if rr.most.Load() != 1 {
			t.Fatalf("Recv had %d callers at once", rr.most.Load())
		}
		rr.c.Close()
		for i, r := range rs {
			<-r.done
			if !errors.Is(r.err, net.ErrClosed) {
				t.Fatalf("receive function %d ended with %v", i, r.err)
			}
		}
	})
}

// DW-6.7: a DERP connection whose local address cannot be read is
// redialed at once; one whose address is still the host's is pinged and
// kept when the pong comes, and redialed when none comes within
// DERPRebindPingTimeout.
func TestDW_6_7_RebindDERPChecks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		locals := []net.Addr{pipeAddr{}, tcp("192.0.2.1:40000"), tcp("192.0.2.1:40001")}
		rr := newRebindRig(t, func(i int) net.Addr { return locals[min(i, len(locals)-1)] },
			func(o *Options) { o.DERPRebindPingTimeout = 2 * time.Second })
		home := []netip.Prefix{pfx("192.0.2.1/24")}
		s := rr.connect()
		start := time.Now()
		rr.c.Rebind(context.Background(), home) // unreadable local address
		s = <-rr.sessions
		if d := time.Since(start); d != 0 {
			t.Fatalf("redialed after %v, want at once", d)
		}
		synctest.Wait()
		// Present: pinged, answered, kept.
		rr.c.Rebind(context.Background(), home)
		typ, b, err := s.Next()
		if err != nil || typ != derp.FramePing {
			t.Fatalf("frame %v %v", typ, err)
		}
		s.Frame(derp.FramePong, b)
		time.Sleep(time.Minute)
		synctest.Wait()
		select {
		case <-rr.sessions:
			t.Fatal("an answered connection was redialed")
		default:
		}
		// Present, never answered: redialed after the timeout.
		start = time.Now()
		rr.c.Rebind(context.Background(), home)
		go s.Discard()
		<-rr.sessions
		if d := time.Since(start); d != 2*time.Second {
			t.Fatalf("redialed after %v, want the 2 s ping timeout", d)
		}
		if rr.most.Load() != 1 {
			t.Fatalf("Recv had %d callers at once", rr.most.Load())
		}
	})
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

// Rebind on a closed Conn does nothing; without DERP it only swaps the
// sockets. When the old port cannot be bound again it takes any port
// (LocalEndpoints follows); when nothing can be bound it fails, its
// receive functions wait, and a later Rebind brings them back. A family
// the host lost leaves its receive function waiting until Close.
func TestRebindListenFallbacks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := memnet.New()
		var mu sync.Mutex
		fail := map[string]error{} // "udp4@port" or "udp6" -> error
		host := n.Host(hostA4, hostA6)
		listen := func(network string, port uint16) (batchconn.Conn, error) {
			mu.Lock()
			err := fail[network]
			if port != 0 && err == nil {
				err = fail[network+"@port"]
			}
			mu.Unlock()
			if err != nil {
				return nil, err
			}
			return host(network, port)
		}
		c, fns := open(t, n, hostA4, hostA6, 41641, withListen(listen))
		r4, r6 := startReading(fns[0]), startReading(fns[1])
		synctest.Wait()
		c.SetPeers([]core.PeerConfig{{NodeKey: peer1, Endpoints: aps("192.0.2.2:5000", "[2001:db8::2]:5000")}})
		setFail := func(k string, err error) { mu.Lock(); fail[k] = err; mu.Unlock() }
		setFail("udp4@port", syscall.EADDRINUSE)
		if err := c.Rebind(context.Background(), nil); err != nil {
			t.Fatal(err)
		}
		port := uint16(c.cur.Load().port.Load())
		if port == 41641 || port == 0 {
			t.Fatalf("port after the fallback: %d", port)
		}
		n.Deliver(ap("192.0.2.2:5000"), netip.AddrPortFrom(hostA4, port), wgPacket(1))
		if r4.count() != 1 {
			t.Fatal("no delivery on the fallback port")
		}
		setFail("udp4", errors.New("no sockets"))
		if err := c.Rebind(context.Background(), nil); err == nil {
			t.Fatal("Rebind without any socket succeeded")
		}
		if r4.exited() || r6.exited() {
			t.Fatal("a receive function returned while it had no socket")
		}
		setFail("udp4", nil)
		setFail("udp4@port", nil)
		setFail("udp6", syscall.EAFNOSUPPORT) // the host lost IPv6
		if err := c.Rebind(context.Background(), nil); err != nil {
			t.Fatal(err)
		}
		port = uint16(c.cur.Load().port.Load())
		n.Deliver(ap("192.0.2.2:5000"), netip.AddrPortFrom(hostA4, port), wgPacket(2))
		if r4.count() != 2 || c.cur.Load().sock(1) != nil {
			t.Fatalf("after recovering: %d packets, v6 %v", r4.count(), c.cur.Load().sock(1))
		}
		c.Close()
		<-r4.done
		<-r6.done
		if !errors.Is(r4.err, net.ErrClosed) || !errors.Is(r6.err, net.ErrClosed) {
			t.Fatalf("ended with %v, %v", r4.err, r6.err)
		}
		if err := c.Rebind(context.Background(), nil); err != nil {
			t.Fatalf("Rebind on a closed Conn: %v", err)
		}
	})
}

// When Rebind binds no socket it fails, and binding is retried in the
// background after rebindRetryBase, then twice as long each time (gate
// review: nothing retried until the next link change). Once a bind works
// the waiting receive function delivers on the new socket and the retry
// stops. A later Rebind that binds sockets first ends the retry without
// another attempt; Close ends it too.
func TestRebindRetriesBind(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := memnet.New()
		var mu sync.Mutex
		failing := false
		var logs logtest.Recorder
		host := n.Host(hostA4, netip.Addr{})
		listen := func(network string, port uint16) (batchconn.Conn, error) {
			mu.Lock()
			defer mu.Unlock()
			if failing {
				return nil, errors.New("no sockets")
			}
			return host(network, port)
		}
		logf := func(o *Options) { o.Logf = logs.Logf }
		count := func(prefix string) int {
			synctest.Wait()
			k := 0
			for _, l := range logs.Lines() {
				if strings.HasPrefix(l, prefix) {
					k++
				}
			}
			return k
		}
		setFailing := func(v bool) { mu.Lock(); failing = v; mu.Unlock() }
		c, fns := open(t, n, hostA4, netip.Addr{}, 41641, withListen(listen), logf)
		r := startReading(fns[0])
		c.SetPeers([]core.PeerConfig{{NodeKey: peer1, Endpoints: aps("192.0.2.2:5000")}})
		synctest.Wait()

		setFailing(true)
		if err := c.Rebind(context.Background(), nil); err == nil {
			t.Fatal("Rebind without any socket succeeded")
		}
		if got := count("connmgr: rebind: "); got != 1 {
			t.Fatalf("%d failed binds after Rebind", got)
		}
		time.Sleep(rebindRetryBase)
		if got := count("connmgr: rebind: "); got != 2 {
			t.Fatalf("%d failed binds after %v", got, rebindRetryBase)
		}
		time.Sleep(2*rebindRetryBase - time.Millisecond)
		if got := count("connmgr: rebind: "); got != 2 {
			t.Fatalf("retried before twice the delay: %d failed binds", got)
		}
		time.Sleep(time.Millisecond)
		if got := count("connmgr: rebind: "); got != 3 {
			t.Fatalf("%d failed binds after the doubled delay", got)
		}
		setFailing(false)
		time.Sleep(4 * rebindRetryBase)
		if got := count("connmgr: rebound UDP on port "); got != 1 || r.exited() {
			t.Fatalf("%d rebinds logged, reader exited %v", got, r.exited())
		}
		port := uint16(c.cur.Load().port.Load())
		n.Deliver(ap("192.0.2.2:5000"), netip.AddrPortFrom(hostA4, port), wgPacket(1))
		if r.count() != 1 || c.Stats().Rebinds != 1 {
			t.Fatalf("after the retry bound: %d packets, %d rebinds", r.count(), c.Stats().Rebinds)
		}
		time.Sleep(time.Hour)
		if got := count("connmgr: rebind: "); got != 3 {
			t.Fatalf("still retrying after a bind worked: %d failed binds", got)
		}

		// A later Rebind binds first: the pending retry ends unused.
		setFailing(true)
		c.Rebind(context.Background(), nil)
		setFailing(false)
		if err := c.Rebind(context.Background(), nil); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Hour)
		if f, ok := count("connmgr: rebind: "), count("connmgr: rebound UDP on port "); f != 4 || ok != 2 {
			t.Fatalf("%d failed and %d good binds", f, ok)
		}

		// Close ends a running retry.
		setFailing(true)
		c.Rebind(context.Background(), nil)
		c.Close()
		<-r.done
		if !errors.Is(r.err, net.ErrClosed) {
			t.Fatalf("reader ended with %v", r.err)
		}
		time.Sleep(time.Hour)
		if got := count("connmgr: rebind: "); got != 5 {
			t.Fatalf("retried after Close: %d failed binds", got)
		}
	})
}

// A retry that binds re-probes at once: on the old port the disco peer
// is pinged at once (not a ping interval after the pings the socketless
// round lost), and on a new port (the old one taken) Changes fires and
// LocalEndpoints lists the new port at once, without waiting for the
// next STUN retry.
func TestRebindRetryReprobes(t *testing.T) {
	for _, newPort := range []bool{false, true} {
		t.Run(fmt.Sprintf("new port %v", newPort), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := memnet.New()
				var mu sync.Mutex
				failAll, failPort := false, false
				host := n.Host(hostA4, netip.Addr{})
				listen := func(network string, port uint16) (batchconn.Conn, error) {
					mu.Lock()
					defer mu.Unlock()
					if failAll || failPort && port != 0 {
						return nil, errors.New("no sockets")
					}
					return host(network, port)
				}
				c, fns := open(t, n, hostA4, netip.Addr{}, 41641, withListen(listen))
				r := startReading(fns[0])
				cand := ap("192.0.2.2:5000")
				p := newSim(t, n, c, cand)
				c.SetPeers([]core.PeerConfig{p.peer(cand)})
				p.take()
				mu.Lock()
				failAll = true
				mu.Unlock()
				if err := c.Rebind(context.Background(), nil); err == nil {
					t.Fatal("Rebind without any socket succeeded")
				}
				synctest.Wait() // the socketless round's pings are lost
				select {
				case <-c.Changes():
				default:
				}
				mu.Lock()
				failAll, failPort = false, newPort
				mu.Unlock()
				time.Sleep(rebindRetryBase)
				synctest.Wait()
				port := uint16(c.cur.Load().port.Load())
				if newPort {
					if port == 41641 {
						t.Fatal("the retry kept the taken port")
					}
					select {
					case <-c.Changes():
					default:
						t.Fatal("no Changes signal after the retry bound a new port")
					}
					eps, err := c.LocalEndpoints(context.Background())
					if err != nil || len(eps) == 0 || slices.ContainsFunc(eps, func(e netip.AddrPort) bool { return e.Port() != port }) {
						t.Fatalf("endpoints %v (%v), want port %d", eps, err, port)
					}
				} else if port != 41641 || len(p.pings(p.take())) == 0 {
					t.Fatalf("port %d; no ping at once after the retry bound", port)
				}
				c.Close()
				<-r.done
			})
		})
	}
}

// countingListen hands out a fresh IPv4 fakeSock per bind (no IPv6), the
// i-th (from 1) with i RXQ overflows and 10*i split drops, as a new
// Linux socket starts its own counts; socks holds them in order.
func countingListen(socks *[]*fakeSock) func(string, uint16) (batchconn.Conn, error) {
	var mu sync.Mutex
	return func(network string, port uint16) (batchconn.Conn, error) {
		if network == "udp6" {
			return nil, syscall.EAFNOSUPPORT
		}
		mu.Lock()
		defer mu.Unlock()
		i := uint64(len(*socks) + 1)
		f := &fakeSock{laddr: netip.AddrPortFrom(hostA4, cmp.Or(port, 41641)), ovfl: i, splits: 10 * i}
		*socks = append(*socks, f)
		return f, nil
	}
}

// DW-15.3: the socket counters of closed sockets stay in Stats, across a
// Rebind and across Close then Open, so both are monotonic since New.
func TestP5_DW_15_3_SocketCountersFold(t *testing.T) {
	var socks []*fakeSock
	o := baseOpts()
	o.Listen = countingListen(&socks)
	c, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	want := func(when string, ovfl, splits uint64) {
		t.Helper()
		if st := c.Stats(); st.RXQOverflows != ovfl || st.SplitDrops != splits {
			t.Fatalf("%s: RXQOverflows %d, SplitDrops %d; want %d, %d", when, st.RXQOverflows, st.SplitDrops, ovfl, splits)
		}
	}
	want("before Open", 0, 0)
	if _, _, err := c.Open(0); err != nil {
		t.Fatal(err)
	}
	want("open", 1, 10)
	if err := c.Rebind(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	want("after a Rebind", 1+2, 10+20)
	c.Close()
	want("closed", 3, 30)
	c.Close() // twice: nothing more is added
	want("closed twice", 3, 30)
	if _, _, err := c.Open(0); err != nil {
		t.Fatal(err)
	}
	want("open again", 3+3, 30+30)
	if len(socks) != 3 {
		t.Fatalf("%d binds, want 3", len(socks))
	}
}

// A Stats reader racing Rebind, Close and Open never sees a counter fall
// (the fold and the socket swap are one step for it).
func TestStatsMonotonicDuringRebindAndClose(t *testing.T) {
	var socks []*fakeSock
	o := baseOpts()
	o.Listen = countingListen(&socks)
	c, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, _, err := c.Open(0); err != nil {
		t.Fatal(err)
	}
	stop := watchStats(t, c)
	for range 50 {
		c.Rebind(context.Background(), nil)
		c.Close()
		if _, _, err := c.Open(0); err != nil {
			t.Fatal(err)
		}
	}
	stop()
}

// watchStats reads c.Stats in a loop until stop, failing t when a field
// is lower than in the read before.
func watchStats(t *testing.T, c *Conn) (stop func()) {
	t.Helper()
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		prev := c.Stats()
		for {
			select {
			case <-done:
				return
			default:
			}
			now := c.Stats()
			if name := fell(prev, now); name != "" {
				t.Errorf("Stats.%s fell: %+v then %+v", name, prev, now)
				return
			}
			prev = now
		}
	})
	return func() { close(done); wg.Wait() }
}

// fell is the first field of now lower than in prev, or "".
func fell(prev, now Stats) string {
	p, n := reflect.ValueOf(prev), reflect.ValueOf(now)
	for i := range p.NumField() {
		if n.Field(i).Uint() < p.Field(i).Uint() {
			return p.Type().Field(i).Name
		}
	}
	return ""
}

func TestFell(t *testing.T) {
	if got := fell(Stats{SplitDrops: 2, Rebinds: 1}, Stats{SplitDrops: 1, Rebinds: 2}); got != "SplitDrops" {
		t.Fatalf("fell = %q", got)
	}
	if got := fell(Stats{Rebinds: 1}, Stats{Rebinds: 1}); got != "" {
		t.Fatalf("fell of equal stats = %q", got)
	}
}
