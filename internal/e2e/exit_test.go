package e2e

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/ryanthedev/lochness/internal/kernel/netaddr"
	nodecore "github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/poll"
)

// fakeUpstream is a host resolver on loopback answering every A query
// with answer; got counts the queries.
type fakeUpstream struct {
	conn *net.UDPConn
	got  atomic.Int64
}

func newFakeUpstream(t *testing.T, answer netip.Addr) *fakeUpstream {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	check(t, err)
	u := &fakeUpstream{conn: c}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			u.got.Add(1)
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true})
			check(t, b.StartQuestions())
			check(t, b.Question(q))
			check(t, b.StartAnswers())
			check(t, b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 30}, dnsmessage.AResource{A: answer.As4()}))
			msg, err := b.Finish()
			check(t, err)
			c.WriteToUDP(msg, from) // drop: a lost answer only makes the client retry
		}
	}()
	t.Cleanup(func() {
		c.Close() // drop: the reader ends on the error
		<-done
	})
	return u
}

// hostResolver is the address every node's resolvers think is their
// host's resolver; dialHost sends it to u.
var hostResolver = netip.MustParseAddr("192.0.2.53")

func (u *fakeUpstream) dial(ctx context.Context, network, address string) (net.Conn, error) {
	if address != netip.AddrPortFrom(hostResolver, 53).String() {
		return nil, fmt.Errorf("no host resolver at %s", address)
	}
	return (&net.Dialer{}).DialContext(ctx, network, u.conn.LocalAddr().String())
}

// DW-7.6 and DW-7.7 (rootless e2e): client C using exit node E resolves
// a name outside the tailnet through E: C's resolver sends the query
// through the tunnel to E's DNS endpoint (no socket of C's: C's own host
// resolver is never asked), E answers from its host's resolver; tailnet
// names stay local. With E down C's names outside the tailnet go
// unanswered rather than to C's host resolver (fail closed); choosing no
// exit node sends them to the host's resolver again.
func TestP3_DW_7_6_ExitNodeDNSEndToEnd(t *testing.T) {
	answer := netip.MustParseAddr("203.0.113.7")
	up := newFakeUpstream(t, answer)
	c := Start(t, Options{Nodes: 2, HostResolvers: []netip.Addr{hostResolver}, DNSDial: up.dial})
	e, cl := c.Node(0), c.Node(1)
	yes := true
	check(t, e.Backend().Up(context.Background(), nodecore.Prefs{AdvertiseExitNode: &yes}))
	eid := e.Backend().Status().Self.ID
	poll.Until(t, 10*time.Second, "E's exit offer at the server", func() bool {
		rs, err := c.Server().ListRoutes(context.Background())
		return err == nil && len(rs) == 1 && len(rs[0].Routes) == 2
	}, func() string {
		rs, err := c.Server().ListRoutes(context.Background())
		return fmt.Sprintf("%+v %v", rs, err)
	})
	check(t, c.Server().ApproveRoutes(context.Background(), eid, []netip.Prefix{netaddr.DefaultRouteV4}))
	waitRoutes(t, cl, e, 10*time.Second, "E's exit offer at C", netaddr.DefaultRouteV4, netaddr.DefaultRouteV6)
	name := e.Backend().Status().Self.Name
	check(t, cl.Backend().Up(context.Background(), nodecore.Prefs{ExitNode: &name}))
	svc := serviceAddr(t, c)

	var rcode dnsmessage.RCode
	var got []netip.Addr
	poll.Until(t, 15*time.Second, "C resolves example.com through E", func() bool {
		var err error
		rcode, got, err = lookup(t, cl, svc, "example.com.", dnsmessage.TypeA)
		return err == nil && rcode == dnsmessage.RCodeSuccess
	}, func() string {
		return fmt.Sprintf("rcode %v, C dns %+v filter %+v, E dns %+v", rcode, cl.DNSStats(), cl.FilterStats(), e.DNSStats())
	})
	if !slices.Equal(got, []netip.Addr{answer}) {
		t.Fatalf("answer %v", got)
	}
	if cs, es := cl.DNSStats(), e.DNSStats(); cs.ViaSent == 0 || cs.ViaAnswered == 0 || cs.Forwarded != 0 || es.ExitServed == 0 {
		t.Fatalf("C %+v, E %+v: want C's query answered by E, never by C's host resolver", cs, es)
	}
	tail := cl.Backend().Status().Peers[0].Name + ".lochness.internal."
	if rcode, _, err := lookup(t, cl, svc, tail, dnsmessage.TypeA); err != nil || rcode != dnsmessage.RCodeSuccess {
		t.Fatalf("tailnet name: %v %v", rcode, err)
	}

	check(t, e.Backend().Down(context.Background()))
	before := up.got.Load()
	for range 3 {
		if rcode, got, err := lookup(t, cl, svc, "down.example.", dnsmessage.TypeA); err == nil && rcode == dnsmessage.RCodeSuccess {
			t.Fatalf("answered %v with the exit node down", got)
		}
	}
	if n := up.got.Load(); n != before || cl.DNSStats().Forwarded != 0 {
		t.Fatalf("with the exit node down a host resolver was asked (%d queries, C %+v)", n-before, cl.DNSStats())
	}

	none := ""
	check(t, cl.Backend().Up(context.Background(), nodecore.Prefs{ExitNode: &none}))
	poll.Until(t, 10*time.Second, "C resolves through its host's resolver again", func() bool {
		rcode, _, err := lookup(t, cl, svc, "example.com.", dnsmessage.TypeA)
		return err == nil && rcode == dnsmessage.RCodeSuccess && cl.DNSStats().Forwarded > 0
	}, func() string { return fmt.Sprintf("C dns %+v", cl.DNSStats()) })
}
