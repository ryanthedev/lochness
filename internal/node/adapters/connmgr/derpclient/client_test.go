package derpclient

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/derp"
	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/derpclient/derpfake"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
)

// Client tests run in synctest bubbles over net.Pipe: time is virtual, so
// the 10 s connect timeout, the backoff and derp.Client's 120 s read
// deadline take no real time.

func region(pin key.NodePublic) wire.DERPRegion {
	return wire.DERPRegion{ID: 900, Code: "t", Nodes: []wire.DERPNode{{Name: "900a", HostName: "derp.test", Scheme: "http", Port: 80, PublicKey: tskey.FromNode(pin)}}}
}

// events records a client's callbacks with their (virtual) times.
type events struct {
	mu      sync.Mutex
	up      []time.Time
	down    []time.Time
	packets []string
	gone    []key.NodePublic
	logs    []string         // in a snapshot: rec's lines
	rec     logtest.Recorder // what the client logged
}

func (e *events) opts(o Options) Options {
	o.Connected = func(up bool) {
		e.mu.Lock()
		defer e.mu.Unlock()
		if up {
			e.up = append(e.up, time.Now())
		} else {
			e.down = append(e.down, time.Now())
		}
	}
	o.Deliver = func(src key.NodePublic, p []byte) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.packets = append(e.packets, fmt.Sprintf("%s:%s", src.ShortString(), p))
	}
	o.PeerGone = func(k key.NodePublic) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.gone = append(e.gone, k)
	}
	o.Logf = e.rec.Logf
	return o
}

func (e *events) snapshot() events {
	e.mu.Lock()
	defer e.mu.Unlock()
	return events{up: append([]time.Time(nil), e.up...), down: append([]time.Time(nil), e.down...),
		packets: append([]string(nil), e.packets...), gone: append([]key.NodePublic(nil), e.gone...), logs: e.rec.Lines()}
}

// accepter hands every accepted session to sessions, with relay r.
func accepter(r derpfake.Relay, sessions chan<- *derpfake.Session) func(int, net.Conn) {
	return func(_ int, nc net.Conn) {
		s, err := r.Accept(nc)
		if err != nil {
			nc.Close()
			return
		}
		sessions <- s
	}
}

func newClient(t *testing.T, o Options) *Client {
	t.Helper()
	if o.Key.IsZero() {
		o.Key = key.NewNode()
	}
	c, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Packets go both ways, pings are answered, and peer-gone notices are
// passed on.
func TestRelayPacketsPingsAndPeerGone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		relay := key.NewNode()
		sessions := make(chan *derpfake.Session, 1)
		var ev events
		c := newClient(t, ev.opts(Options{Region: region(relay.Public()), Dial: derpfake.Pipe(accepter(derpfake.Relay{Key: relay}, sessions))}))
		defer c.Close()
		s := <-sessions
		synctest.Wait()
		if !c.Connected() || c.Stats().Connects != 1 {
			t.Fatalf("connected %v, stats %+v", c.Connected(), c.Stats())
		}
		if s.Client != c.o.Key.Public() {
			t.Fatal("relay saw another client key")
		}
		peer := key.NewNode().Public()
		c.Send(peer, make([]byte, derp.MaxPacketSize+1)) // dropped, not sent
		c.Send(peer, []byte("out"))
		if dst, data, err := s.NextPacket(); err != nil || dst != peer || string(data) != "out" || c.Stats().TooLong != 1 {
			t.Fatalf("relay got %v %q %v, stats %+v", dst, data, err, c.Stats())
		}
		if err := s.Packet(peer, []byte("in")); err != nil {
			t.Fatal(err)
		}
		if err := s.Ping([8]byte{1, 2, 3}); err != nil {
			t.Fatal(err)
		}
		if typ, b, err := s.Next(); err != nil || typ != derp.FramePong || b[0] != 1 || b[2] != 3 {
			t.Fatalf("pong %v %v %v", typ, b, err)
		}
		if err := s.Frame(derp.FrameKeepAlive, nil); err != nil { // ignored
			t.Fatal(err)
		}
		if err := s.PeerGone(peer); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		got := ev.snapshot()
		if len(got.packets) != 1 || got.packets[0] != peer.ShortString()+":in" || len(got.gone) != 1 || got.gone[0] != peer {
			t.Fatalf("packets %v, gone %v", got.packets, got.gone)
		}
		c.Close()
		c.Close() // twice is fine
		if c.Connected() || len(ev.snapshot().down) != 1 {
			t.Fatal("still connected after Close")
		}
	})
}

// DW-4.6: a write that blocks (the relay stopped reading) closes the conn
// at WriteTimeout; the client reconnects after its backoff. Send never
// blocks meanwhile.
func TestDW_4_6_WriteStall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		relay := key.NewNode()
		sessions := make(chan *derpfake.Session, 2)
		var ev events
		c := newClient(t, ev.opts(Options{Region: region(relay.Public()), WriteTimeout: 3 * time.Second, QueueLen: 4,
			Dial: derpfake.Pipe(accepter(derpfake.Relay{Key: relay}, sessions))}))
		defer c.Close()
		<-sessions // never read: the client's first write blocks
		synctest.Wait()
		start := time.Now()
		for i := range 100 {
			c.Send(key.NewNode().Public(), []byte{byte(i)})
		}
		if took := time.Since(start); took != 0 {
			t.Fatalf("Send blocked for %v", took)
		}
		s2 := <-sessions
		synctest.Wait()
		got := ev.snapshot()
		if len(got.down) != 1 || got.down[0].Sub(start) != 3*time.Second {
			t.Fatalf("disconnects %v, want one at +3s", got.down)
		}
		if w := got.up[1].Sub(got.down[0]); w < retryBase || w > retryBase*5/4 {
			t.Fatalf("reconnected %v after the stall, want the 1 s backoff", w)
		}
		st := c.Stats()
		if st.WriteErrors != 1 || st.SendDrops == 0 || c.QueueLen() > 4 {
			t.Fatalf("stats %+v, queue %d", st, c.QueueLen())
		}
		// The new connection sends what is still queued (the newest).
		if _, data, err := s2.NextPacket(); err != nil || data[0] < 90 {
			t.Fatalf("first packet after the reconnect %v %v", data, err)
		}
	})
}

// A pong whose write stalls also closes the conn at WriteTimeout.
func TestPongWriteStall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		relay := key.NewNode()
		sessions := make(chan *derpfake.Session, 2)
		var ev events
		c := newClient(t, ev.opts(Options{Region: region(relay.Public()), WriteTimeout: 2 * time.Second,
			Dial: derpfake.Pipe(accepter(derpfake.Relay{Key: relay}, sessions))}))
		defer c.Close()
		s := <-sessions
		start := time.Now()
		if err := s.Ping([8]byte{9}); err != nil {
			t.Fatal(err)
		}
		<-sessions
		if got := ev.snapshot(); got.down[0].Sub(start) != 2*time.Second || c.Stats().WriteErrors != 1 {
			t.Fatalf("disconnect at %v, stats %+v", got.down[0].Sub(start), c.Stats())
		}
	})
}

// DW-4.6: a relay that sends nothing after the handshake is dropped when
// derp.Client.Recv's own 120 s read deadline passes; the client
// reconnects.
func TestDW_4_6_ReadTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		relay := key.NewNode()
		sessions := make(chan *derpfake.Session, 2)
		var ev events
		c := newClient(t, ev.opts(Options{Region: region(relay.Public()), Dial: derpfake.Pipe(accepter(derpfake.Relay{Key: relay}, sessions))}))
		defer c.Close()
		s := <-sessions
		go s.Discard()
		<-sessions
		synctest.Wait()
		got := ev.snapshot()
		if d := got.down[0].Sub(got.up[0]); d != 120*time.Second {
			t.Fatalf("silent relay dropped after %v, want 120 s", d)
		}
		if len(got.up) != 2 || !strings.Contains(strings.Join(got.logs, "\n"), "timeout") {
			t.Fatalf("ups %v, logs %q", got.up, got.logs)
		}
	})
}

// DW-4.6: every way a connect attempt can hang ends at ConnectTimeout,
// and the next attempt, after the backoff, connects to a working relay.
func TestDW_4_6_ConnectTimeouts(t *testing.T) {
	const timeout = 4 * time.Second
	for _, tc := range []struct {
		name   string
		pinned bool
		stop   derpfake.Stage
		hang   bool // Dial blocks until its ctx ends
	}{
		{name: "dial never returns", pinned: true, hang: true},
		{name: "no 101", pinned: true, stop: derpfake.BeforeUpgrade},
		{name: "unpinned: 101 but no server key", stop: derpfake.BeforeGreeting},
		{name: "pinned: 101 but no ClientInfo read", pinned: true, stop: derpfake.BeforeGreeting},
		{name: "pinned: no ServerInfo", pinned: true, stop: derpfake.BeforeInfo},
		{name: "unpinned: no ServerInfo", stop: derpfake.BeforeInfo},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				relay := key.NewNode()
				pin := key.NodePublic{}
				if tc.pinned {
					pin = relay.Public()
				}
				sessions := make(chan *derpfake.Session, 2)
				good := accepter(derpfake.Relay{Key: relay}, sessions)
				bad := accepter(derpfake.Relay{Key: relay, Stop: tc.stop}, sessions)
				pipe := derpfake.Pipe(func(i int, nc net.Conn) {
					if i == 0 {
						bad(i, nc)
					} else {
						good(i, nc)
					}
				})
				attempts := 0
				dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
					attempts++
					if attempts == 1 && tc.hang {
						<-ctx.Done()
						return nil, ctx.Err()
					}
					return pipe(ctx, network, addr)
				}
				var ev events
				start := time.Now()
				c := newClient(t, ev.opts(Options{Region: region(pin), ConnectTimeout: timeout, Dial: dial}))
				defer c.Close()
				if !tc.hang {
					<-sessions // the stuck one
				}
				<-sessions
				synctest.Wait()
				got := ev.snapshot()
				if len(got.up) != 1 || c.Stats().ConnectFailures != 1 {
					t.Fatalf("ups %v, stats %+v", got.up, c.Stats())
				}
				if w := got.up[0].Sub(start) - timeout; w < retryBase || w > retryBase*5/4 {
					t.Fatalf("connected %v after the timeout, want the 1 s backoff (logs %q)", w, got.logs)
				}
				if l := got.logs[0]; !strings.Contains(l, "within 4s") && !strings.Contains(l, "timeout") && !strings.Contains(l, "deadline exceeded") {
					t.Fatalf("first attempt's log %q", got.logs[0])
				}
			})
		})
	}
}

// DW-4.7: with a pinned relay key, a relay that holds another key is
// refused, and so is one that greets with the pinned key but cannot seal
// ServerInfo with it; the relay with the pinned key is admitted.
func TestDW_4_7_Pinning(t *testing.T) {
	relay := key.NewNode()
	other := key.NewNode()
	for _, tc := range []struct {
		name  string
		relay derpfake.Relay
		ok    bool
	}{
		{"other key", derpfake.Relay{Key: other}, false},
		{"echoes the pinned key", derpfake.Relay{Key: other, Greeting: relay.Public()}, false},
		{"pinned key", derpfake.Relay{Key: relay}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sessions := make(chan *derpfake.Session, 1)
				var ev events
				c := newClient(t, ev.opts(Options{Region: region(relay.Public()), Dial: derpfake.Pipe(accepter(tc.relay, sessions))}))
				defer c.Close()
				s := <-sessions
				go s.Discard()
				synctest.Wait()
				if c.Connected() != tc.ok {
					t.Fatalf("connected %v, want %v (logs %q)", c.Connected(), tc.ok, ev.snapshot().logs)
				}
				if !tc.ok && (c.Stats().ConnectFailures != 1 || !strings.Contains(ev.snapshot().logs[0], "server info")) {
					t.Fatalf("stats %+v, logs %q", c.Stats(), ev.snapshot().logs)
				}
			})
		})
	}
}

// Attempts that fail in other ways count as failures and back off:
// a refused upgrade, a closed conn, a first frame other than ServerInfo
// and a relay that drops the client during admission (a deleted node).
// The backoff doubles to retryMax and resets after an admitted
// connection.
func TestFailuresBackOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		relay := key.NewNode()
		var mu sync.Mutex
		var times []time.Time
		sessions := make(chan *derpfake.Session, 1)
		dial := derpfake.Pipe(func(i int, nc net.Conn) {
			mu.Lock()
			times = append(times, time.Now())
			mu.Unlock()
			switch {
			case i == 0:
				derpfake.Relay{Key: relay, Status: 403}.Accept(nc)
				nc.Close()
			case i == 1:
				nc.Close()
			case i == 2:
				s, _ := derpfake.Relay{Key: relay, Stop: derpfake.BeforeInfo}.Accept(nc)
				s.Frame(derp.FrameKeepAlive, nil)
				s.Discard()
			case i < 9:
				derpfake.Relay{Key: relay, Stop: derpfake.BeforeInfo}.Accept(nc)
				nc.Close() // refused at admission
			case i == 9:
				s, _ := derpfake.Relay{Key: relay}.Accept(nc)
				sessions <- s
			default:
				derpfake.Relay{Key: relay, Stop: derpfake.BeforeInfo}.Accept(nc)
				nc.Close()
			}
		})
		var ev events
		c := newClient(t, ev.opts(Options{Region: region(relay.Public()), Dial: dial}))
		defer c.Close()
		s := <-sessions
		s.Close() // admitted, then dropped: the backoff resets
		for {
			synctest.Wait()
			mu.Lock()
			n := len(times)
			mu.Unlock()
			if n == 11 {
				break
			}
			time.Sleep(time.Second)
		}
		logs := strings.Join(ev.snapshot().logs, "\n")
		for _, want := range []string{"403", "upgrade request", "first frame is derp.KeepAliveMessage", "EOF"} {
			if !strings.Contains(logs, want) {
				t.Fatalf("logs lack %q:\n%s", want, logs)
			}
		}
		want := []time.Duration{1, 2, 4, 8, 16, 30, 30, 30, 30, 1}
		for i, w := range want {
			gap, w := times[i+1].Sub(times[i]), w*time.Second
			if gap < w || gap > w*5/4 {
				t.Fatalf("wait %d is %v, want %v plus up to a quarter", i, gap, w)
			}
		}
		if c.Stats().ConnectFailures != 10 || c.Stats().Connects != 1 {
			t.Fatalf("stats %+v", c.Stats())
		}
	})
}

// Close during the backoff wait returns at once.
func TestCloseDuringBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newClient(t, Options{Region: region(key.NewNode().Public()), Dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, net.ErrClosed
		}})
		synctest.Wait()
		start := time.Now()
		c.Close()
		if time.Since(start) != 0 {
			t.Fatal("Close waited for the backoff")
		}
	})
}

// Attempts go to the region's relays in turn.
func TestRelaysInTurn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := region(key.NewNode().Public())
		b := r.Nodes[0]
		b.Name, b.IPv4 = "900b", netip.MustParseAddr("192.0.2.7")
		r.Nodes = append(r.Nodes, b)
		var addrs []string
		c := newClient(t, Options{Region: r, Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			addrs = append(addrs, addr)
			return nil, net.ErrClosed
		}})
		time.Sleep(4 * time.Second)
		c.Close()
		if strings.Join(addrs, " ") != "derp.test:80 192.0.2.7:80 derp.test:80" {
			t.Fatalf("dialed %v", addrs)
		}
	})
}

func TestDialAddr(t *testing.T) {
	n := wire.DERPNode{HostName: "h", Port: 443}
	if got := dialAddr(n); got != "h:443" {
		t.Fatal(got)
	}
	n.IPv6 = netip.MustParseAddr("2001:db8::1")
	if got := dialAddr(n); got != "[2001:db8::1]:443" {
		t.Fatal(got)
	}
	n.IPv4 = netip.MustParseAddr("192.0.2.1")
	if got := dialAddr(n); got != "192.0.2.1:443" {
		t.Fatal(got)
	}
}

func TestNewChecks(t *testing.T) {
	if _, err := New(Options{Region: region(key.NewNode().Public())}); err == nil {
		t.Fatal("zero key accepted")
	}
	if _, err := New(Options{Key: key.NewNode(), Region: wire.DERPRegion{ID: 1}}); err == nil {
		t.Fatal("region without relays accepted")
	}
	// Defaults: a real dialer to a closed port, then Close.
	c, err := New(Options{Key: key.NewNode(), Region: wire.DERPRegion{ID: 1, Nodes: []wire.DERPNode{{Name: "x", IPv4: netip.MustParseAddr("127.0.0.1"), Port: 1, Scheme: "http"}}}})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if c.o.ConnectTimeout != DefaultConnectTimeout || c.o.WriteTimeout != DefaultWriteTimeout || c.q.Cap() != DefaultQueueLen {
		t.Fatalf("defaults %+v", c.o)
	}
}

// An https relay is reached over TLS (verified against tlsConfig's
// roots); a relay that does not speak TLS fails the handshake.
func TestHTTPS(t *testing.T) {
	cert, pool := selfSigned(t, "derp.test")
	old := tlsConfig
	tlsConfig = func(name string) *tls.Config { return &tls.Config{ServerName: name, RootCAs: pool} }
	t.Cleanup(func() { tlsConfig = old })
	synctest.Test(t, func(t *testing.T) {
		relay := key.NewNode()
		r := region(relay.Public())
		r.Nodes[0].Scheme, r.Nodes[0].Port = "https", 443
		sessions := make(chan *derpfake.Session, 1)
		dial := derpfake.Pipe(func(i int, nc net.Conn) {
			if i == 0 { // plain: the TLS handshake fails
				nc.Close()
				return
			}
			accepter(derpfake.Relay{Key: relay}, sessions)(i, tls.Server(nc, &tls.Config{Certificates: []tls.Certificate{cert}}))
		})
		var ev events
		c := newClient(t, ev.opts(Options{Region: r, Dial: dial}))
		defer c.Close()
		s := <-sessions
		synctest.Wait()
		if !c.Connected() || !strings.Contains(ev.snapshot().logs[0], "TLS") {
			t.Fatalf("connected %v, logs %q", c.Connected(), ev.snapshot().logs)
		}
		c.Send(key.NewNode().Public(), []byte("tls"))
		if _, data, err := s.NextPacket(); err != nil || string(data) != "tls" {
			t.Fatalf("%q %v", data, err)
		}
		c.Close()
		// A relay listed by address only is verified against its IP.
		r.Nodes[0].HostName, r.Nodes[0].IPv4 = "", netip.MustParseAddr("192.0.2.7")
		c2 := newClient(t, Options{Region: r, Dial: derpfake.Pipe(func(i int, nc net.Conn) {
			accepter(derpfake.Relay{Key: relay}, sessions)(i, tls.Server(nc, &tls.Config{Certificates: []tls.Certificate{cert}}))
		})})
		defer c2.Close()
		<-sessions
		synctest.Wait()
		if !c2.Connected() {
			t.Fatal("address-only https relay not verified by IP")
		}
	})
}

// A relayed packet larger than the 4 KiB reader buffer arrives intact; a
// frame over derp.Client's 1 MiB limit drops the connection, which
// reconnects.
func TestLargeFrames(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		relay := key.NewNode()
		sessions := make(chan *derpfake.Session, 2)
		got := make(chan []byte, 2)
		var ev events
		o := ev.opts(Options{Region: region(relay.Public()), Dial: derpfake.Pipe(accepter(derpfake.Relay{Key: relay}, sessions))})
		o.Deliver = func(_ key.NodePublic, p []byte) { got <- append([]byte(nil), p...) }
		c := newClient(t, o)
		defer c.Close()
		s := <-sessions
		go s.Discard()
		big := make([]byte, 10<<10)
		big[len(big)-1] = 0xab
		if err := s.Packet(key.NewNode().Public(), big); err != nil {
			t.Fatal(err)
		}
		if p := <-got; len(p) != len(big) || p[len(p)-1] != 0xab {
			t.Fatalf("large packet arrived as %d bytes", len(p))
		}
		s.Frame(derp.FrameRecvPacket, make([]byte, 1<<20+1)) // fails: the client stops reading mid-frame
		<-sessions
		synctest.Wait()
		if got := ev.snapshot(); len(got.up) != 2 || !strings.Contains(strings.Join(got.logs, "\n"), "unexpectedly large frame") {
			t.Fatalf("ups %v, logs %q", got.up, got.logs)
		}
	})
}

// A relay whose upgrade response runs past 16 KiB is refused.
func TestUpgradeResponseCapped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var ev events
		dial := derpfake.Pipe(func(_ int, nc net.Conn) {
			br := bufio.NewReader(nc)
			http.ReadRequest(br)
			fmt.Fprintf(nc, "HTTP/1.1 101 Switching Protocols\r\nX: %s\r\n\r\n", strings.Repeat("a", 20<<10))
			nc.Close()
		})
		c := newClient(t, ev.opts(Options{Region: region(key.NewNode().Public()), Dial: dial}))
		defer c.Close()
		synctest.Wait()
		if got := ev.snapshot(); c.Stats().ConnectFailures != 1 || !strings.Contains(got.logs[0], "longer than 16 KiB") {
			t.Fatalf("stats %+v, logs %q", c.Stats(), got.logs)
		}
	})
}

func selfSigned(t *testing.T, name string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		IPAddresses: []net.IP{net.ParseIP("192.0.2.7")},
		NotBefore:   time.Unix(0, 0), NotAfter: time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, pool
}

// Outside tests an https relay is verified against the system roots with
// its name.
func TestDefaultTLSConfig(t *testing.T) {
	if c := tlsConfig("derp.example"); c.ServerName != "derp.example" || c.RootCAs != nil || c.InsecureSkipVerify {
		t.Fatalf("%+v", c)
	}
}
