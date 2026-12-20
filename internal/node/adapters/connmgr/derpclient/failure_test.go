package derpclient

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/derp"
	"tailscale.com/types/key"

	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/derpclient/derpfake"
)

// firstLog runs one client against accept until its first attempt has
// ended and returns its first log line.
func firstLog(t *testing.T, pin key.NodePublic, accept func(int, net.Conn)) string {
	t.Helper()
	var logs logtest.Recorder
	c := newClient(t, Options{Region: region(pin), Dial: derpfake.Pipe(accept), Logf: logs.Logf})
	defer c.Close()
	synctest.Wait()
	l := logs.Lines()
	if len(l) == 0 || c.Stats().ConnectFailures != 1 {
		t.Fatalf("stats %+v, logs %q", c.Stats(), l)
	}
	return l[0]
}

// DW-13.1: a relay that closes during the key exchange fails the attempt
// at the "DERP handshake" stage, pinned (the client's ClientInfo write
// fails) or not (reading the relay's key fails).
func TestP5_DW_13_1_HandshakeStage(t *testing.T) {
	relay := key.NewNode()
	for _, tc := range []struct {
		name string
		pin  key.NodePublic
	}{{"pinned", relay.Public()}, {"unpinned", key.NodePublic{}}} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := firstLog(t, tc.pin, func(_ int, nc net.Conn) {
					derpfake.Relay{Key: relay, Stop: derpfake.BeforeGreeting}.Accept(nc)
					nc.Close()
				})
				if !strings.HasPrefix(l, "derp region 900 (900a): connect: DERP handshake: ") {
					t.Fatalf("log %q", l)
				}
			})
		})
	}
}

// DW-13.1: a relay that closes after the key exchange, before its
// ServerInfo, fails the attempt at the "first frame" stage.
func TestP5_DW_13_1_FirstFrameStage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		relay := key.NewNode()
		l := firstLog(t, relay.Public(), func(_ int, nc net.Conn) {
			derpfake.Relay{Key: relay, Stop: derpfake.BeforeInfo}.Accept(nc)
			nc.Close()
		})
		if !strings.HasPrefix(l, "derp region 900 (900a): connect: first frame: derp.Recv: EOF; reconnecting in ") {
			t.Fatalf("log %q", l)
		}
	})
}

// stubborn ignores Close and deadlines, so a connect attempt whose time
// ran out still sees what the relay sends late.
type stubborn struct{ net.Conn }

func (stubborn) Close() error                     { return nil }
func (stubborn) SetDeadline(time.Time) error      { return nil }
func (stubborn) SetReadDeadline(time.Time) error  { return nil }
func (stubborn) SetWriteDeadline(time.Time) error { return nil }

// lateConnect runs one connect call (no run loop) to r's first relay over
// near, wrapped in stubborn, with a 4 s ConnectTimeout.
func lateConnect(r wire.DERPRegion, near net.Conn) error {
	c := &Client{ctx: context.Background(), o: Options{Key: key.NewNode(), Region: r, ConnectTimeout: 4 * time.Second,
		Dial: func(context.Context, string, string) (net.Conn, error) { return stubborn{near}, nil }}}
	_, _, err := c.connect(r.Nodes[0], lf.Discard)
	return err
}

// DW-13.1: on the deadline path the error wraps both the context's cause
// and the stage error, so errors.As reaches a TLS error from the stage
// that was running. (crypto/tls replaces a handshake error with ctx.Err()
// once the ctx has ended, so the TLS error here comes from the record
// layer, on the upgrade read after the TLS handshake.)
func TestP5_DW_13_1_DeadlineWrapsStageError(t *testing.T) {
	cert, pool := selfSigned(t, "derp.test")
	old := tlsConfig
	tlsConfig = func(name string) *tls.Config { return &tls.Config{ServerName: name, RootCAs: pool} }
	t.Cleanup(func() { tlsConfig = old })
	synctest.Test(t, func(t *testing.T) {
		r := region(key.NewNode().Public())
		r.Nodes[0].Scheme, r.Nodes[0].Port = "https", 443
		near, far := net.Pipe()
		defer near.Close()
		go func() {
			ts := tls.Server(far, &tls.Config{Certificates: []tls.Certificate{cert}})
			http.ReadRequest(bufio.NewReader(ts))   // the TLS handshake, then the upgrade request
			time.Sleep(5 * time.Second)             // past the 4 s connect timeout
			far.Write([]byte{23, 3, 3, 0xff, 0xff}) // an oversized application-data record header
			io.Copy(io.Discard, far)                // the client's alert
		}()
		err := lateConnect(r, near)
		var rhe tls.RecordHeaderError
		if !errors.Is(err, context.DeadlineExceeded) || !errors.As(err, &rhe) ||
			!strings.HasPrefix(err.Error(), "not admitted within 4s: context deadline exceeded (upgrade response: tls: oversized record") {
			t.Fatalf("err %v", err)
		}
	})
}

// A relay whose ServerInfo arrives just after the connect timeout: the
// attempt still fails, and the error has no empty stage error in it.
func TestP5_DW_13_1_DeadlineAdmittedLate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		relay := key.NewNode()
		r := region(relay.Public())
		near, far := net.Pipe()
		defer near.Close()
		go func() {
			s, err := derpfake.Relay{Key: relay, Stop: derpfake.BeforeInfo}.Accept(far)
			if err != nil {
				return
			}
			time.Sleep(5 * time.Second)
			info, _ := json.Marshal(derp.ServerInfo{Version: derp.ProtocolVersion})
			s.Frame(derp.FrameServerInfo, relay.SealTo(s.Client, info))
			s.Discard()
		}()
		if err := lateConnect(r, near); err == nil || err.Error() != "not admitted within 4s: context deadline exceeded" ||
			!errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err %v", err)
		}
	})
}

// DW-13.2: a line tailscale's derp.Client logs reaches Logf with the
// region and relay before it.
func TestP5_DW_13_2_TailscaleLinePrefixed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		relay := key.NewNode()
		sessions := make(chan *derpfake.Session, 1)
		var logs logtest.Recorder
		c := newClient(t, Options{Region: region(relay.Public()), Dial: derpfake.Pipe(accepter(derpfake.Relay{Key: relay}, sessions)), Logf: logs.Logf})
		defer c.Close()
		s := <-sessions
		if err := s.Frame(derp.FramePeerGone, []byte{1, 2}); err != nil { // too short: dropped and logged by derp.Client
			t.Fatal(err)
		}
		synctest.Wait()
		want := []string{"derp region 900 (900a): connected", "derp region 900 (900a): [unexpected] dropping short peerGone frame from DERP server"}
		if got := logs.Lines(); !slices.Equal(got, want) {
			t.Fatalf("logs %q, want %q", got, want)
		}
	})
}

// DW-13.2: a failed write names the relay and the cause.
func TestP5_DW_13_2_WriteFailureNamesRelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		relay := key.NewNode()
		sessions := make(chan *derpfake.Session, 2)
		var broken atomic.Bool
		pipe := derpfake.Pipe(accepter(derpfake.Relay{Key: relay}, sessions))
		dial := func(ctx context.Context, n, a string) (net.Conn, error) {
			nc, err := pipe(ctx, n, a)
			return failConn{nc, &broken}, err
		}
		var logs logtest.Recorder
		c := newClient(t, Options{Region: region(relay.Public()), Dial: dial, Logf: logs.Logf})
		defer c.Close()
		s := <-sessions
		go s.Discard()
		synctest.Wait()
		broken.Store(true)
		c.Send(key.NewNode().Public(), []byte("x"))
		synctest.Wait()
		broken.Store(false)
		if l := logs.Lines(); len(l) < 2 || l[1] != "derp region 900 (900a): write failed: derp.Send: "+net.ErrClosed.Error()+"; closing the connection" {
			t.Fatalf("logs %q", l)
		}
	})
}

// DW-13.2: CheckAlive's timeout line names the relay of the admitted
// connection: here the region's second relay, after the first failed.
func TestP5_DW_13_2_CheckAliveNamesRelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		relay := key.NewNode()
		r := region(relay.Public())
		b := r.Nodes[0]
		b.Name, b.IPv4 = "900b", netip.MustParseAddr("192.0.2.7")
		r.Nodes = append(r.Nodes, b)
		sessions := make(chan *derpfake.Session, 2)
		good := accepter(derpfake.Relay{Key: relay}, sessions)
		var logs logtest.Recorder
		c := newClient(t, Options{Region: r, Logf: logs.Logf, Dial: derpfake.Pipe(func(i int, nc net.Conn) {
			if i == 0 {
				nc.Close()
				return
			}
			good(i, nc)
		})})
		defer c.Close()
		s := <-sessions
		go s.Discard() // never answers the ping
		synctest.Wait()
		c.CheckAlive(3 * time.Second)
		<-sessions
		synctest.Wait()
		if !logs.Has("derp region 900 (900b): no pong to a ping within 3s; reconnecting") || logs.Has("(900a): no pong") {
			t.Fatalf("logs %q", logs.Lines())
		}
	})
}

// DW-13.3: the reconnect line counts the attempts since the last admitted
// connection: 1, 2, 3, then 1 again after a relay admitted the client.
func TestP5_DW_13_3_ReconnectAttempts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		relay := key.NewNode()
		sessions := make(chan *derpfake.Session, 1)
		good := accepter(derpfake.Relay{Key: relay}, sessions)
		var logs logtest.Recorder
		c := newClient(t, Options{Region: region(relay.Public()), Logf: logs.Logf, Dial: derpfake.Pipe(func(i int, nc net.Conn) {
			if i < 3 || i > 3 {
				nc.Close()
				return
			}
			good(i, nc)
		})})
		defer c.Close()
		(<-sessions).Close() // admitted, then dropped
		synctest.Wait()
		re := regexp.MustCompile(`^derp region 900 \(900a\): .*; reconnecting in [0-9.]+m?s \(attempt (\d+)\)$`)
		var got []string
		for _, l := range logs.Lines() {
			if m := re.FindStringSubmatch(l); m != nil {
				got = append(got, m[1])
			}
		}
		if want := []string{"1", "2", "3", "1"}; !slices.Equal(got, want) {
			t.Fatalf("attempts %v, want %v; logs %q", got, want, logs.Lines())
		}
	})
}

// Stats carries every counter the client keeps, by name; Phase 15 folds
// each into connmgr's Stats.
func TestStatsComplete(t *testing.T) {
	var names []string
	for f := range reflect.TypeFor[Stats]().Fields() {
		names = append(names, f.Name)
	}
	want := []string{"Connects", "ConnectFailures", "Disconnects", "SendDrops", "WriteErrors", "TooLong", "Redials"}
	if !slices.Equal(names, want) {
		t.Fatalf("Stats fields %v, want %v", names, want)
	}
}
