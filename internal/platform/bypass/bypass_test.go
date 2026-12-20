package bypass

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
)

// opt is one recorded setsockopt.
type opt struct{ level, name, value int }

// recorder is a Setsockopt that records every call and fails with err.
type recorder struct {
	mu  sync.Mutex
	got []opt
	err error
}

func (r *recorder) set(_, level, name, value int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, opt{level, name, value})
	return r.err
}

func (r *recorder) calls() []opt {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]opt(nil), r.got...)
}

// index is an InterfaceIndex knowing "en0" as 4.
func index(name string) (int, error) {
	if name == "en0" {
		return 4, nil
	}
	return 0, errors.New("no such interface")
}

// SetDefaultInterface records the name; one whose index cannot be read
// is the error and leaves the index 0 (sockets unbound); "" clears it.
func TestSetDefaultInterface(t *testing.T) {
	h := New(Options{InterfaceIndex: index})
	if err := h.SetDefaultInterface("en0"); err != nil || h.DefaultInterface() != "en0" || h.defaultIndex() != 4 {
		t.Fatalf("en0: %v %q %d", err, h.DefaultInterface(), h.defaultIndex())
	}
	if err := h.SetDefaultInterface("en9"); err == nil || !strings.Contains(err.Error(), "the default interface en9") || h.defaultIndex() != 0 {
		t.Fatalf("en9: %v, index %d", err, h.defaultIndex())
	}
	if err := h.SetDefaultInterface(""); err != nil || h.DefaultInterface() != "" || h.defaultIndex() != 0 {
		t.Fatalf("none: %v", err)
	}
	// The default lookup reads the OS's interfaces.
	lo, err := net.InterfaceByIndex(1)
	if err != nil {
		t.Skip(err)
	}
	d := New(Options{})
	if err := d.SetDefaultInterface(lo.Name); err != nil || d.defaultIndex() != 1 {
		t.Fatalf("%s: %v %d", lo.Name, err, d.defaultIndex())
	}
	if err := d.SetDefaultInterface("lochness-none0"); err == nil {
		t.Fatal("an interface that does not exist was found")
	}
}

// failingConn is a RawConn whose Control fails.
type failingConn struct{ syscall.RawConn }

func (failingConn) Control(func(uintptr)) error { return errors.New("closed") }

func TestControlRawConnFailure(t *testing.T) {
	if err := New(Options{}).Control("udp4", "0.0.0.0:0", failingConn{}); err == nil || err.Error() != "bypass: closed" {
		t.Fatalf("Control: %v", err)
	}
}

// Review (traffic leak): the MagicDNS forwarder's upstream inside the
// tunnel's routes (overlay, accepted subnet route) is dialed without the
// hook, so it follows those routes; any other (a host resolver on the
// uplink) through the hook, also while a default route is among the
// tunnel's (ignored: it would cover every address).
func TestDialResolverFollowsTunnelRoutes(t *testing.T) {
	var marked atomic.Int64
	h := New(Options{Setsockopt: func(int, int, int, int) error { marked.Add(1); return nil }, InterfaceIndex: index})
	if err := h.SetDefaultInterface("en0"); err != nil {
		t.Fatal(err)
	}
	// A UDP dial sends nothing: it needs only a route to the address.
	const upstream = "192.0.2.53:53"
	dial := func() {
		t.Helper()
		c, err := h.DialResolver(context.Background(), "udp4", upstream)
		if err != nil {
			t.Skipf("no route to %s here: %v", upstream, err)
		}
		c.Close() // drop: test cleanup
	}
	h.SetTunnelRoutes([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("192.0.2.0/24")})
	if got := h.TunnelRoutes(); len(got) != 3 || got[0] != netip.MustParsePrefix("192.0.2.0/24") || got[1].Bits() != 0 {
		t.Fatalf("recorded %v", got)
	}
	dial()
	if marked.Load() != 0 {
		t.Fatalf("an upstream inside the tunnel's routes got the hook (%d setsockopt)", marked.Load())
	}
	h.SetTunnelRoutes([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}) // the default alone covers nothing here
	dial()
	if marked.Load() != 1 {
		t.Fatalf("an upstream outside the tunnel's routes went without the hook (%d setsockopt)", marked.Load())
	}
	if _, err := h.DialResolver(context.Background(), "udp", "not-an-address"); err == nil {
		t.Fatal("a bad address dialed")
	}
}

// dnsServer answers every A query on a loopback UDP socket with 127.0.0.1
// (hand-built: one answer, a pointer to the question's name).
func dnsServer(t *testing.T) (netip.AddrPort, *atomic.Int64) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var asked atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			asked.Add(1)
			q := buf[:n]
			if n < 12 {
				continue
			}
			resp := append([]byte{}, q[:2]...)
			resp = append(resp, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0) // response, RD+RA; 1 question
			end := 12                                               // the question: the name's labels, a zero, QTYPE, QCLASS (an EDNS record after it is dropped)
			for end < n && q[end] != 0 {
				end += int(q[end]) + 1
			}
			if end+5 > n {
				continue
			}
			resp = append(resp, q[12:end+5]...)
			if q[end+2] == 1 { // QTYPE A: one answer
				resp[7] = 1
				resp = append(resp, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 127, 0, 0, 1)
			}
			pc.WriteTo(resp, from) // drop: a lost answer makes the resolver retry
		}
	}()
	t.Cleanup(func() {
		pc.Close() // drop: the reader ends on the error
		<-done
	})
	return netip.MustParseAddrPort(pc.LocalAddr().String()), &asked
}

// The server's and DERP's names are looked up at Options.Resolvers (the
// host's own resolvers, saved before an exit node's capture), through
// the hook, while it names any; with none the OS's resolver is used.
func TestDialerResolvesThroughSavedResolvers(t *testing.T) {
	srv, asked := dnsServer(t)
	var saved []netip.AddrPort
	h := New(Options{Resolvers: func() []netip.AddrPort { return saved }})
	if h.Dialer().Resolver != nil {
		t.Fatal("a resolver set with none saved")
	}
	if New(Options{}).Dialer().Resolver != nil {
		t.Fatal("a resolver set without Resolvers")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close() // drop: test cleanup
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	saved = []netip.AddrPort{srv}
	c, err := h.Dial(context.Background(), "tcp4", net.JoinHostPort("control.lochness-test.example", port))
	if err != nil {
		t.Fatal(err)
	}
	c.Close() // drop: test cleanup
	if asked.Load() == 0 {
		t.Fatal("the saved resolver was not asked")
	}
	// STUN names too (review minor 10); with none saved, the OS's.
	before := asked.Load()
	if ips, err := h.LookupNetIP(context.Background(), "ip4", "stun.lochness-test.example"); err != nil || len(ips) != 1 || asked.Load() == before {
		t.Fatalf("LookupNetIP: %v %v", ips, err)
	}
	saved = nil
	if ips, err := h.LookupNetIP(context.Background(), "ip", "localhost"); err != nil || len(ips) == 0 {
		t.Fatalf("the OS's lookup: %v %v", ips, err)
	}
}
