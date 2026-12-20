package connmgr

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/net/stun"
	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/memnet"
)

var stunServer = ap("192.0.2.200:3478")

// stunRegion is region 900 with one relay whose STUN responder is at
// stunServer.
func stunRegion(relay key.NodePublic) wire.DERPRegion {
	r := derpRegion(900, relay)
	r.Nodes[0].IPv4, r.Nodes[0].STUNPort = stunServer.Addr(), stunServer.Port()
	return r
}

// stunRig is a rig with a fixed interface list (en0 192.0.2.1/24), a
// receive pump and a recording socket at the STUN server's address.
type stunRig struct {
	*rig
	in  *pump
	srv *sim // only its recording sockets are used
}

func newSTUNRig(t *testing.T) *stunRig {
	t.Helper()
	fakeIfaces(t, []string{"en0"}, map[string][]net.Addr{"en0": {ipnet("192.0.2.1/24")}})
	r := newRig(t)
	sr := &stunRig{rig: r, in: startPump(r.fns[0]), srv: newSim(t, r.net, r.c, stunServer)}
	synctest.Wait() // the first probe round (no server yet) is done
	return sr
}

// requests are the STUN binding requests the server socket got.
func (sr *stunRig) requests() []stun.TxID {
	var out []stun.TxID
	for _, d := range sr.srv.take() {
		tx, err := stun.ParseBindingRequest(d.b)
		if err != nil || d.src != self {
			sr.t.Fatalf("not a binding request from the Conn: %v %q", err, d.b)
		}
		out = append(out, tx)
	}
	return out
}

func (sr *stunRig) answer(from netip.AddrPort, tx stun.TxID, mapped netip.AddrPort) {
	sr.net.Deliver(from, self, stun.Response(tx, mapped))
	synctest.Wait()
}

func (sr *stunRig) endpoints() []netip.AddrPort {
	sr.t.Helper()
	eps, err := sr.c.LocalEndpoints(context.Background())
	if err != nil {
		sr.t.Fatal(err)
	}
	return eps
}

// signalled drains Changes and reports whether it had a signal.
func (sr *stunRig) signalled() bool {
	select {
	case <-sr.c.Changes():
		return true
	default:
		return false
	}
}

// DW-5.3 and DW-5.5: the Conn probes the home region's STUN server from
// its WireGuard socket; an answer with an unknown TxID, from another
// source, or repeated, and a binding request, are not used (it goes on through the demux, where
// it is no WireGuard message); the genuine answer puts the public
// address first in LocalEndpoints and signals Changes once; the next
// round, with the same answer, signals nothing.
func TestDW_5_3_STUN(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sr := newSTUNRig(t)
		sr.c.SetDERPMap(derpMapOf(stunRegion(sr.relay.Public())))
		<-sr.sessions
		txs := sr.requests()
		if len(txs) != 1 {
			t.Fatalf("requests %v", txs)
		}
		sr.signalled() // the home region changed
		mapped := ap("203.0.113.7:61000")
		sr.answer(stunServer, stun.NewTxID(), mapped)                       // unknown TxID
		sr.answer(ap("192.0.2.201:3478"), txs[0], mapped)                   // another source
		sr.answer(netip.AddrPortFrom(stunServer.Addr(), 9), txs[0], mapped) // another port
		sr.net.Deliver(stunServer, self, stun.Request(txs[0]))              // a request, not an answer
		synctest.Wait()
		if eps := sr.endpoints(); slices.Contains(eps, mapped) || sr.signalled() {
			t.Fatalf("spoofed answers used: %v", eps)
		}
		if st := sr.c.Stats(); st.Malformed != 4 {
			t.Fatalf("spoofed answers not passed on: %+v", st)
		}
		sr.answer(stunServer, txs[0], mapped)
		if eps := sr.endpoints(); !slices.Equal(eps, []netip.AddrPort{mapped, self}) || !sr.signalled() {
			t.Fatalf("endpoints %v", eps)
		}
		sr.answer(stunServer, txs[0], ap("203.0.113.8:1")) // a replay
		if eps := sr.endpoints(); eps[0] != mapped || sr.c.Stats().Malformed != 5 {
			t.Fatalf("replayed answer used: %v", eps)
		}
		if got := sr.in.take(); len(got) != 0 {
			t.Fatalf("STUN delivered to WireGuard: %v", got)
		}
		time.Sleep(stunInterval * 5 / 4)
		txs = sr.requests()
		if len(txs) != 1 {
			t.Fatalf("second round: %v", txs)
		}
		sr.answer(stunServer, txs[0], mapped)
		if sr.signalled() {
			t.Fatal("an unchanged answer signalled")
		}
	})
}

// A probe without an answer times out (counted) and the next round comes
// stunRetry later; an answer with an unusable address (inside the
// overlay) is taken as an answer but not used.
func TestSTUNTimeoutAndUnusable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sr := newSTUNRig(t)
		sr.c.SetOverlay([]netip.Prefix{pfx("100.64.0.0/10")})
		sr.c.SetDERPMap(derpMapOf(stunRegion(sr.relay.Public())))
		<-sr.sessions
		sr.requests()
		time.Sleep(stunTimeout + probeTick)
		if st := sr.c.Stats(); st.STUNTimeouts != 1 {
			t.Fatalf("stats %+v", st)
		}
		time.Sleep(stunRetry - stunTimeout)
		txs := sr.requests()
		if len(txs) != 1 {
			t.Fatalf("retry: %v", txs)
		}
		sr.answer(stunServer, txs[0], ap("100.64.0.5:1"))
		if eps := sr.endpoints(); !slices.Equal(eps, []netip.AddrPort{self}) || sr.c.Stats().Malformed != 0 {
			t.Fatalf("endpoints %v, %+v", eps, sr.c.Stats())
		}
	})
}

// The STUN server: the first relay with a STUN port; its IPv4 and IPv6
// addresses, each probed from the socket of its family (a family the host
// lacks is skipped); with neither, its host name's addresses (one per
// family); a failed lookup is logged and probes nothing.
func TestSTUNServers(t *testing.T) {
	old := lookupNetIP
	t.Cleanup(func() { lookupNetIP = old })
	var lookups []string
	lookupNetIP = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		lookups = append(lookups, host)
		if host == "bad.test" {
			return nil, errors.New("no such host")
		}
		return []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.9"), netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::9"), {}}, nil
	}
	c, _ := New(baseOpts())
	var logs logtest.Recorder
	c.opts.Logf = logs.Logf
	// Review minor 10: Options.LookupNetIP (the bypass hook's) is used
	// when given.
	var hooked []string
	c.opts.LookupNetIP = func(ctx context.Context, n, host string) ([]netip.Addr, error) {
		hooked = append(hooked, host)
		return lookupNetIP(ctx, n, host)
	}
	defer func() {
		if len(hooked) == 0 || len(hooked) != len(lookups) {
			t.Errorf("lookups %q, through the option %q", lookups, hooked)
		}
	}()
	nodes := []wire.DERPNode{{Name: "a", HostName: "x"}, {Name: "b", HostName: "stun.test", STUNPort: 3478}}
	if got := c.stunServers(context.Background(), wire.DERPRegion{Nodes: nodes}); !slices.Equal(got, aps("192.0.2.9:3478", "[2001:db8::9]:3478")) {
		t.Fatalf("by name: %v", got)
	}
	nodes[1].HostName = "bad.test"
	if got := c.stunServers(context.Background(), wire.DERPRegion{Nodes: nodes}); got != nil || !slices.Equal(logs.Lines(), []string{"connmgr: STUN server bad.test: no such host"}) {
		t.Fatalf("failed lookup: %v, logs %q", got, logs.Lines())
	}
	nodes[1].IPv6 = netip.MustParseAddr("2001:db8::7")
	if got := c.stunServers(context.Background(), wire.DERPRegion{Nodes: nodes}); !slices.Equal(got, aps("[2001:db8::7]:3478")) || len(lookups) != 2 {
		t.Fatalf("by address: %v (lookups %v)", got, lookups)
	}
	if got := c.stunServers(context.Background(), wire.DERPRegion{Nodes: nodes[:1]}); got != nil {
		t.Fatalf("no STUN port: %v", got)
	}
}

// Each STUN address is probed from the socket of its family, and the
// IPv4 answer is listed before the IPv6 one; a host without IPv6 skips
// the IPv6 address.
func TestSTUNFamilies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fakeIfaces(t, nil, nil)
		n := memnet.New()
		noRelay := func(o *Options) {
			o.Dial = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("no relay") }
		}
		c, fns := open(t, n, hostA4, hostA6, 41641, noRelay)
		startPump(fns[0])
		startPump(fns[1])
		srv6 := ap("[2001:db8::200]:3478")
		srv := newSim(t, n, c, srv6, stunServer)
		synctest.Wait() // the first probe round (no server yet) is done
		reg := stunRegion(key.NewNode().Public())
		reg.Nodes[0].IPv6 = srv6.Addr()
		c.SetDERPMap(derpMapOf(reg))
		got := srv.take()
		if len(got) != 2 {
			t.Fatalf("requests %v", got)
		}
		for _, d := range got {
			tx, _ := stun.ParseBindingRequest(d.b)
			mapped := ap("203.0.113.7:1")
			if d.dst == srv6 {
				mapped = ap("[2001:db8:1::7]:1")
			}
			n.Deliver(d.dst, d.src, stun.Response(tx, mapped))
		}
		synctest.Wait()
		if eps, _ := c.LocalEndpoints(context.Background()); !slices.Equal(eps, aps("203.0.113.7:1", "[2001:db8:1::7]:1")) {
			t.Fatalf("endpoints %v", eps)
		}
		c.Close()
		c4, _ := open(t, n, netip.MustParseAddr("192.0.2.3"), netip.Addr{}, 41641, noRelay)
		synctest.Wait()
		c4.SetDERPMap(derpMapOf(reg))
		if got := srv.take(); len(got) != 1 || got[0].dst != stunServer {
			t.Fatalf("IPv4-only host probed %v", got)
		}
	})
}

// A failing interface list is logged by the change check and signals
// nothing.
func TestSignalWithoutInterfaces(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t)
		synctest.Wait()
		for len(r.c.Changes()) > 0 {
			<-r.c.Changes()
		}
		setList(t, func() ([]net.Interface, error) { return nil, errors.New("no netlink") })
		r.c.maybeSignal(r.c.cur.Load())
		const want = "connmgr: local endpoints: listing interfaces: no netlink"
		if len(r.c.Changes()) != 0 || !slices.Contains(r.logs.Lines(), want) {
			t.Fatalf("signals %d, logs %q", len(r.c.Changes()), r.logs.Lines())
		}
	})
}

// A STUN server name lookup that hangs ends at Close, so Close (which
// waits for the probe loop) does not wait for the resolver.
func TestSTUNLookupEndsAtClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		old := lookupNetIP
		t.Cleanup(func() { lookupNetIP = old })
		started := make(chan struct{})
		lookupNetIP = func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		c, _ := open(t, memnet.New(), hostA4, netip.Addr{}, 41641, func(o *Options) {
			o.Dial = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("no relay") }
		})
		synctest.Wait()
		reg := derpRegion(900, key.NewNode().Public())
		reg.Nodes[0].STUNPort = 3478 // by host name only
		c.SetDERPMap(derpMapOf(reg))
		<-started
		start := time.Now()
		c.Close()
		if d := time.Since(start); d != 0 {
			t.Fatalf("Close waited %v for the lookup", d)
		}
	})
}

// DW-16.2: a STUN answer that maps to a loopback (4-in-6 too), multicast
// or link-local address is taken as the answer (not passed on, the probe
// is done) but never listed by LocalEndpoints nor signalled.
func TestP5_DW_16_2_STUNMappedUnusable(t *testing.T) {
	for _, mapped := range aps("127.0.0.1:61000", "224.0.0.1:61000", "[fe80::1]:61000", "[::ffff:127.0.0.1]:61000",
		"169.254.0.9:61000", "[ff02::1]:61000") {
		t.Run(mapped.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sr := newSTUNRig(t)
				sr.c.SetDERPMap(derpMapOf(stunRegion(sr.relay.Public())))
				<-sr.sessions
				txs := sr.requests()
				if len(txs) != 1 {
					t.Fatalf("requests %v", txs)
				}
				sr.signalled() // the home region changed
				sr.answer(stunServer, txs[0], mapped)
				if eps := sr.endpoints(); !slices.Equal(eps, []netip.AddrPort{self}) || sr.signalled() {
					t.Fatalf("endpoints %v", eps)
				}
				if st := sr.c.Stats(); st.Malformed != 0 || st.STUNTimeouts != 0 {
					t.Fatalf("the answer was not taken: %+v", st)
				}
				time.Sleep(stunTimeout + probeTick)
				if st := sr.c.Stats(); st.STUNTimeouts != 0 {
					t.Fatalf("the answered probe timed out: %+v", st)
				}
			})
		})
	}
}

// DW-16.2: one predicate for the three uses; only the interface walk
// (allowLoopback) takes loopback.
func TestP5_DW_16_2_UsableEndpoint(t *testing.T) {
	cf := &conf{overlay: []netip.Prefix{pfx("100.64.0.0/10")}}
	for _, tc := range []struct {
		ap         string
		strict, lo bool // without and with allowLoopback
	}{
		{"192.0.2.1:41641", true, true},
		{"[2001:db8::1]:41641", true, true},
		{"127.0.0.1:41641", false, true},
		{"[::1]:41641", false, true},
		{"[::ffff:127.0.0.1]:41641", false, true},
		{"192.0.2.1:0", false, false},
		{"0.0.0.0:41641", false, false},
		{"[::]:41641", false, false},
		{"224.0.0.1:41641", false, false},
		{"[ff02::1]:41641", false, false},
		{"169.254.3.4:41641", false, false},
		{"[fe80::1]:41641", false, false},
		{"100.64.0.5:41641", false, false},
	} {
		a := ap(tc.ap)
		if got, lo := cf.usableEndpoint(a, false), cf.usableEndpoint(a, true); got != tc.strict || lo != tc.lo || cf.usableCandidate(a) != tc.strict {
			t.Errorf("%v: usable %v, with loopback %v; want %v, %v", a, got, lo, tc.strict, tc.lo)
		}
	}
	if cf.usableEndpoint(netip.AddrPort{}, true) {
		t.Error("the zero AddrPort is usable")
	}
}
