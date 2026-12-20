package connmgr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/disco"
	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/batchconn"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/memnet"
	"github.com/ryanthedev/lochness/internal/node/core"
)

// Phase 14 of plan 5: failure context in connmgr.

var errWrite = errors.New("sendmsg: network is unreachable")

// failWrites wraps every socket o.Listen opens so its writes fail with
// errWrite while *fail is set (reads and the rest pass through).
func failWrites(fail *atomic.Bool) func(*Options) {
	return func(o *Options) {
		inner := o.Listen
		o.Listen = func(network string, port uint16) (batchconn.Conn, error) {
			bc, err := inner(network, port)
			if err != nil {
				return nil, err
			}
			return failingConn{bc, fail}, nil
		}
	}
}

type failingConn struct {
	batchconn.Conn
	fail *atomic.Bool
}

func (f failingConn) WriteBatch(msgs []batchconn.Msg) (int, error) {
	if f.fail.Load() {
		return 0, errWrite
	}
	return f.Conn.WriteBatch(msgs)
}

// matching are the lines of r that contain sub.
func matching(r *logtest.Recorder, sub string) []string {
	return slices.DeleteFunc(r.Lines(), func(l string) bool { return !strings.Contains(l, sub) })
}

// noDoublePrefix fails when a line of r has the component prefix twice.
func noDoublePrefix(t *testing.T, r *logtest.Recorder) {
	t.Helper()
	for _, l := range r.Lines() {
		if strings.Contains(l, strings.Repeat("connmgr: ", 2)) { // built, so DW-14.2's grep for the literal stays clean
			t.Fatalf("doubled prefix: %q", l)
		}
	}
}

// DW-14.1: an error Send returns to wireguard-go is counted and names the
// destination, and connmgr logs nothing for it (wireguard-go does): to a
// fixed address, and to a peer without a disco key and without a relay.
func TestP5_DW_14_1_ReturnedSendErrorNotLogged(t *testing.T) {
	var fail atomic.Bool
	var logs logtest.Recorder
	n := memnet.New()
	c, _ := open(t, n, hostA4, netip.Addr{}, 41641, failWrites(&fail), func(o *Options) { o.Logf = logs.Logf })
	c.SetPeers([]core.PeerConfig{{NodeKey: peer1, Endpoints: aps("192.0.2.2:41641")}})
	fail.Store(true)
	raw, _ := c.ParseEndpoint("192.0.2.9:7")
	err := c.Send([][]byte{transport(), transport()}, raw)
	if !errors.Is(err, errWrite) || err.Error() != "connmgr: send 2 packets to 192.0.2.9:7: sendmsg: network is unreachable" {
		t.Fatalf("Send to a fixed address = %v", err)
	}
	e1, _ := c.ParseEndpoint(lkOf(peer1))
	if err := c.Send([][]byte{transport()}, e1); !errors.Is(err, errWrite) || !strings.Contains(err.Error(), "send 1 packets to 192.0.2.2:41641: ") {
		t.Fatalf("Send to a peer = %v", err)
	}
	if st := c.Stats(); st.UDPSendErrors != 2 {
		t.Fatalf("UDPSendErrors %d, want 2", st.UDPSendErrors)
	}
	if got := matching(&logs, "send "); len(got) != 0 {
		t.Fatalf("connmgr logged a returned send error: %q", got)
	}
	fail.Store(false)
	if err := c.Send([][]byte{transport()}, raw); err != nil || c.Stats().UDPSendErrors != 2 {
		t.Fatalf("a good send: %v, %+v", err, c.Stats())
	}
}

// DW-14.1, DW-14.2: a send to a family the Conn has no socket of is
// counted; its error has one prefix and names the destination.
func TestP5_DW_14_1_NoSocketWrapped(t *testing.T) {
	c, _ := open(t, memnet.New(), hostA4, netip.Addr{}, 41641)
	raw, _ := c.ParseEndpoint("[2001:db8::2]:1")
	err := c.Send([][]byte{transport()}, raw)
	want := fmt.Sprintf("connmgr: send 1 packets to [2001:db8::2]:1: no socket of that family: %v", syscall.EAFNOSUPPORT)
	if !errors.Is(err, syscall.EAFNOSUPPORT) || err.Error() != want || c.Stats().UDPSendUnreach != 1 {
		t.Fatalf("Send = %v, want %q; %+v", err, want, c.Stats())
	}
}

// throttled is the line numbers a cumulative Failures logs for n
// failures: 1, 2, 4, ...
func throttled(n int) []int {
	var out []int
	for k := 1; k <= n; k *= 2 {
		out = append(out, k)
	}
	return out
}

// DW-14.1: Send's UDP copy for a peer without a disco key, whose packets
// the relay also took, does not return its error: it is counted and
// logged at failures 1, 2, 4, ... with the destination and family.
func TestP5_DW_14_1_RelayCopyFailureLogged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var fail atomic.Bool
		r := newRig(t, failWrites(&fail))
		r.c.SetPeers([]core.PeerConfig{{NodeKey: peer1, Endpoints: aps("192.0.2.2:41641")}})
		s := r.connect()
		go s.Discard()
		fail.Store(true)
		e1 := r.endpoint(peer1)
		for range 5 {
			if err := r.c.Send([][]byte{wgPacket(1)}, e1); err != nil {
				t.Fatalf("Send with the relay = %v", err)
			}
		}
		var want []string
		for _, k := range throttled(5) {
			want = append(want, fmt.Sprintf("connmgr: send 1 packets to 192.0.2.2:41641: %v (UDP copy for peer %s, relayed too, udp4 socket; failure %d)",
				errWrite, ts(peer1).ShortString(), k))
		}
		if got := matching(&r.logs, "send 1 packets"); !slices.Equal(got, want) {
			t.Fatalf("lines\n%q\nwant\n%q", got, want)
		}
		if st := r.c.Stats(); st.UDPSendErrors != 5 {
			t.Fatalf("UDPSendErrors %d", st.UDPSendErrors)
		}
		noDoublePrefix(t, &r.logs)
	})
}

// DW-14.1: a disco message that fails to go out over UDP is counted and
// logged at failures 1, 2, 4, ... with its type, peer, destination and
// family.
func TestP5_DW_14_1_DiscoSendFailureLogged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var fail atomic.Bool
		r := newRig(t, failWrites(&fail)) // no DERP map: no relay
		cand := ap("192.0.2.2:5000")
		p := newSim(t, r.net, r.c, cand)
		r.c.SetPeers([]core.PeerConfig{p.peer(cand)})
		synctest.Wait() // the probe loop pinged cand (while sends work) and waits
		fail.Store(true)
		before := r.c.Stats().UDPSendErrors
		s, dp := r.c.cur.Load(), r.c.tab.Load().disco[p.key()]
		msgs := []disco.Message{&disco.Ping{NodeKey: *r.c.nodePub.Load()}, &disco.Pong{Src: cand}, &disco.Ping{}, &disco.Pong{}, &disco.Ping{}}
		for _, m := range msgs {
			r.c.sendDiscoMsg(s, dp, m, cand)
		}
		short := p.node.Public().ShortString()
		want := []string{
			fmt.Sprintf("connmgr: send 1 packets to %v: %v (disco Ping to peer %s, udp4 socket; failure 1)", cand, errWrite, short),
			fmt.Sprintf("connmgr: send 1 packets to %v: %v (disco Pong to peer %s, udp4 socket; failure 2)", cand, errWrite, short),
			fmt.Sprintf("connmgr: send 1 packets to %v: %v (disco Pong to peer %s, udp4 socket; failure 4)", cand, errWrite, short),
		}
		if got := matching(&r.logs, "send 1 packets"); !slices.Equal(got, want) {
			t.Fatalf("lines\n%q\nwant\n%q", got, want)
		}
		if d := r.c.Stats().UDPSendErrors - before; d != uint64(len(msgs)) {
			t.Fatalf("UDPSendErrors +%d, want +%d", d, len(msgs))
		}
		noDoublePrefix(t, &r.logs)
	})
}

// DW-14.1: a STUN probe whose send fails is forgotten at once: counted
// and logged, never a timeout, and no "no answer" line follows.
func TestP5_DW_14_1_STUNSendFailureNotATimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fakeIfaces(t, []string{"en0"}, map[string][]net.Addr{"en0": {ipnet("192.0.2.1/24")}})
		var fail atomic.Bool
		r := newRig(t, failWrites(&fail))
		startPump(r.fns[0])
		synctest.Wait()
		fail.Store(true)
		r.c.SetDERPMap(derpMapOf(stunRegion(r.relay.Public())))
		<-r.sessions
		synctest.Wait()
		s := r.c.cur.Load()
		s.stun.mu.Lock()
		pending := len(s.stun.pending)
		s.stun.mu.Unlock()
		want := fmt.Sprintf("connmgr: send 1 packets to %v: %v (STUN probe, udp4 socket; failure 1)", stunServer, errWrite)
		if pending != 0 || s.stun.n.Load() != 0 || !slices.Equal(matching(&r.logs, "STUN"), []string{want}) {
			t.Fatalf("pending %d (n %d), logs %q", pending, s.stun.n.Load(), r.logs.Lines())
		}
		time.Sleep(stunTimeout + probeTick)
		synctest.Wait()
		st := r.c.Stats()
		if st.STUNTimeouts != 0 || st.UDPSendErrors != 1 || len(matching(&r.logs, "no answer")) != 0 {
			t.Fatalf("stats %+v, logs %q", st, r.logs.Lines())
		}
		for range 3 { // three more rounds' probes fail too: failures 2, 3 and 4, logged at 2 and 4
			time.Sleep(stunRetry)
		}
		synctest.Wait()
		if got := matching(&r.logs, "STUN probe"); len(got) != 3 || !strings.HasSuffix(got[1], "failure 2)") || !strings.HasSuffix(got[2], "failure 4)") ||
			r.c.Stats().UDPSendErrors != 4 || r.c.Stats().STUNTimeouts != 0 {
			t.Fatalf("later rounds: %q, %+v", got, r.c.Stats())
		}
	})
}

// DW-14.1: a disco message for the relay that its full send queue does
// not take is counted in DiscoSendDrops (and never displaces a queued
// packet).
func TestP5_DW_14_1_DiscoRelayQueueFull(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, func(o *Options) { o.DERPQueueLen = 2 })
		r.connect() // nobody reads the session: the writer blocks on its first packet
		s, dp := r.c.cur.Load(), &discoPeer{ep: &peerEndpoint{ts: key.NewNode().Public()}, shared: key.NewDisco().Shared(r.c.discoPub)}
		r.c.sendDiscoMsg(s, dp, &disco.Ping{}, netip.AddrPort{})
		synctest.Wait() // the writer took it and blocks
		for range 4 {
			r.c.sendDiscoMsg(s, dp, &disco.Ping{}, netip.AddrPort{})
		}
		if st := r.c.Stats(); st.DiscoSendDrops != 2 || st.UDPSendErrors != 0 {
			t.Fatalf("stats %+v, want 2 disco send drops", st)
		}
	})
}

// DW-14.2: a STUN server that stops answering logs one "no answer" line
// however many probes it misses; after an answer, the next silence logs
// again.
func TestP5_DW_14_2_STUNNoAnswerOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sr := newSTUNRig(t)
		sr.c.SetDERPMap(derpMapOf(stunRegion(sr.relay.Public())))
		<-sr.sessions
		sr.requests()
		want := fmt.Sprintf("connmgr: STUN %v: no answer within %v", stunServer, stunTimeout)
		for range 4 { // four unanswered probes, stunRetry apart
			time.Sleep(stunRetry)
		}
		synctest.Wait() // the probe due at this instant went out
		if got := matching(&sr.logs, "no answer"); !slices.Equal(got, []string{want}) || sr.c.Stats().STUNTimeouts < 4 {
			t.Fatalf("silent server: %q, %+v", got, sr.c.Stats())
		}
		txs := sr.requests()
		sr.answer(stunServer, txs[len(txs)-1], ap("203.0.113.7:61000"))
		time.Sleep(stunInterval*5/4 + stunTimeout + probeTick) // the next probe goes unanswered
		synctest.Wait()
		if got := matching(&sr.logs, "no answer"); !slices.Equal(got, []string{want, want}) {
			t.Fatalf("after an answer and another silence: %q", got)
		}
		noDoublePrefix(t, &sr.logs)
	})
}

// DW-14.2: a failing STUN server name lookup logs once while its error
// stays the same, again (with the repeats) when it changes, and once on
// recovery.
func TestP5_DW_14_2_LookupFailuresLogOnce(t *testing.T) {
	old := lookupNetIP
	t.Cleanup(func() { lookupNetIP = old })
	lookupErr := errors.New("no such host")
	lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) {
		if lookupErr != nil {
			return nil, lookupErr
		}
		return []netip.Addr{netip.MustParseAddr("192.0.2.9")}, nil
	}
	c, _ := New(baseOpts())
	var logs logtest.Recorder
	c.opts.Logf = logs.Logf
	r := wire.DERPRegion{Nodes: []wire.DERPNode{{Name: "a", HostName: "stun.test", STUNPort: 3478}}}
	for range 10 {
		c.stunServers(context.Background(), r)
	}
	lookupErr = errors.New("server misbehaving")
	c.stunServers(context.Background(), r)
	lookupErr = nil
	c.stunServers(context.Background(), r)
	c.stunServers(context.Background(), r)
	want := []string{
		"connmgr: STUN server stun.test: no such host",
		"connmgr: STUN server stun.test: server misbehaving (the previous error repeated 9 more times)",
		"connmgr: STUN server lookup ok again",
	}
	if !slices.Equal(logs.Lines(), want) {
		t.Fatalf("lines\n%q\nwant\n%q", logs.Lines(), want)
	}
	noDoublePrefix(t, &logs)
}

// DW-14.2: ten identical endpoints() failures in the change check and in
// CallMeMaybe each log once, with one prefix, and their recovery once.
func TestP5_DW_14_2_EndpointsFailuresLogOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		synctest.Wait()
		s := r.c.cur.Load()
		setList(t, func() ([]net.Interface, error) { return nil, errors.New("no netlink") })
		for range 10 {
			r.c.maybeSignal(s)
			if eps := r.c.callMeMaybeEntries(s); eps != nil {
				t.Fatalf("CallMeMaybe entries without interfaces: %v", eps)
			}
		}
		fakeIfaces(t, []string{"en0"}, map[string][]net.Addr{"en0": {ipnet("192.0.2.1/24")}})
		for range 2 {
			r.c.maybeSignal(s)
			r.c.callMeMaybeEntries(s)
		}
		want := []string{
			"connmgr: local endpoints: listing interfaces: no netlink",
			"connmgr: CallMeMaybe: listing interfaces: no netlink",
			"connmgr: local endpoints ok again",
			"connmgr: CallMeMaybe: local endpoints ok again",
		}
		if got := slices.DeleteFunc(r.logs.Lines(), func(l string) bool { return strings.Contains(l, " path ") }); !slices.Equal(got, want) {
			t.Fatalf("lines\n%q\nwant\n%q", got, want)
		}
		noDoublePrefix(t, &r.logs)
	})
}

// DW-14.2: LocalEndpoints, a port method, returns its errors with one
// connmgr prefix, as before Phase 14.
func TestP5_DW_14_2_LocalEndpointsErrorsOnePrefix(t *testing.T) {
	c, _ := New(baseOpts())
	if _, err := c.LocalEndpoints(context.Background()); err == nil || err.Error() != "connmgr: no local endpoints: the UDP socket is not bound yet" {
		t.Fatalf("closed: %v", err)
	}
	c, _ = open(t, memnet.New(), hostA4, netip.Addr{}, 41641)
	boom := errors.New("no list")
	setList(t, func() ([]net.Interface, error) { return nil, boom })
	if _, err := c.LocalEndpoints(context.Background()); !errors.Is(err, boom) || err.Error() != "connmgr: listing interfaces: no list" {
		t.Fatalf("list: %v", err)
	}
	fakeIfaces(t, []string{"en0"}, nil)
	setAddrs(t, func(*net.Interface) ([]net.Addr, error) { return nil, boom })
	if _, err := c.LocalEndpoints(context.Background()); err == nil || err.Error() != "connmgr: addresses of en0: no list" {
		t.Fatalf("addrs: %v", err)
	}
	// The no-socket send error, returned to wireguard-go, has one prefix.
	raw, _ := c.ParseEndpoint("[2001:db8::2]:1")
	want := fmt.Sprintf("connmgr: send 1 packets to [2001:db8::2]:1: no socket of that family: %v", syscall.EAFNOSUPPORT)
	if err := c.Send([][]byte{transport()}, raw); err == nil || err.Error() != want {
		t.Fatalf("no socket: %v, want %q", err, want)
	}
}

// DW-14.3: a disco peer the relay reported gone, with no direct path,
// is none in Status and in the path log, as is the region rule's nil
// link.
func TestP5_DW_14_3_GonePeerLogsNone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		p := newSim(t, r.net, r.c)
		r.c.SetPeers([]core.PeerConfig{p.peer()})
		s := r.connect()
		go s.Discard()
		time.Sleep(probeTick)
		synctest.Wait() // the round due at this instant ran
		line := "connmgr: peer " + p.node.Public().ShortString() + " path "
		if got := matching(&r.logs, line); len(got) == 0 || got[len(got)-1] != line+"derp(900)" || r.pathOf(p.key()).Kind != core.PathDERP {
			t.Fatalf("on the relay: %q, %+v", got, r.pathOf(p.key()))
		}
		if err := s.PeerGone(p.node.Public()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		time.Sleep(probeTick)
		synctest.Wait()
		got := matching(&r.logs, line)
		if got[len(got)-1] != line+"none" || r.pathOf(p.key()).Kind != core.PathNone {
			t.Fatalf("gone: %q, %+v", got, r.pathOf(p.key()))
		}
	})
}

// regionFor: no link, a link not connected, a gone peer and a reachable
// one.
func TestP5_DW_14_3_RegionFor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := &peerEndpoint{}
		if (*derpLink)(nil).regionFor(e) != 0 {
			t.Fatal("nil link")
		}
		r := newRig(t)
		r.c.SetDERPMap(derpMapOf(derpRegion(900, r.relay.Public())))
		l := r.c.derp.Load()
		if l.regionFor(e) != 0 {
			t.Fatal("not connected yet")
		}
		<-r.sessions
		synctest.Wait()
		if l.regionFor(e) != 900 {
			t.Fatal("connected")
		}
		e.gone.Store(true)
		if l.regionFor(e) != 0 {
			t.Fatal("gone")
		}
	})
}

func TestNetworkNames(t *testing.T) {
	if network(hostA4) != "udp4" || network(hostA6) != "udp6" {
		t.Fatal(network(hostA4), network(hostA6))
	}
	if discoName(&disco.CallMeMaybe{}) != "CallMeMaybe" {
		t.Fatal(discoName(&disco.CallMeMaybe{}))
	}
}
