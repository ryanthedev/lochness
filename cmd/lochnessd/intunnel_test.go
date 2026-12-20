//go:build !ios

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/adapters/packetfilter"
	"github.com/ryanthedev/lochness/internal/node/adapters/packetfilter/match"
	"github.com/ryanthedev/lochness/internal/node/adapters/servicestack"
	"github.com/ryanthedev/lochness/internal/node/adapters/wgdevice"
	"github.com/ryanthedev/lochness/internal/node/adapters/wgdevice/netstackdev"
	"github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/poll"
)

var (
	tSelf4 = netip.MustParseAddr("100.64.0.1")
	tSelf6 = netip.MustParseAddr("fd7a:115c:a1e0::1")
	tPeer4 = netip.MustParseAddr("100.64.0.2")
	tPeer6 = netip.MustParseAddr("fd7a:115c:a1e0::2")
	tSelfs = []netip.Prefix{netip.PrefixFrom(tSelf4, 32), netip.PrefixFrom(tSelf6, 128)}
)

// The packet filter's options per platform: injection always on where
// the node can forward (Linux OS TUN) and on the userspace netstack
// (whose Read cannot be woken), on demand otherwise (macOS utun); the
// pump's buffers and the in-tunnel stack's NIC have the tunnel's MTU.
func TestFilterOptions(t *testing.T) {
	for _, c := range []struct {
		goos, tun string
		always    bool
	}{{"darwin", "utun", false}, {"linux", "lochness0", true}, {"darwin", wgdevice.Userspace, true}, {"linux", wgdevice.Userspace, true}} {
		o := filterOptions(c.goos, c.tun, nil, 7)
		if o.OutboundInject != c.always || !o.InjectOnDemand || o.MTU != wgdevice.DefaultMTU || o.MaxFlows != 7 {
			t.Errorf("%s %s: %+v", c.goos, c.tun, o)
		}
	}
}

// newStack is a netstack TUN with addrs (an "OS" or a peer).
func newStack[D any](t *testing.T, mk func([]netip.Addr, int) (D, error), addrs ...netip.Addr) D {
	t.Helper()
	dev, err := mk(addrs, wgdevice.DefaultMTU)
	if err != nil {
		t.Fatal(err)
	}
	return dev
}

// relay moves packets between a and b, as two WireGuard devices and the
// tunnel between them would (a and b each read their OS's packets).
func relay(a, b interface {
	Read([][]byte, []int, int) (int, error)
	Write([][]byte, int) (int, error)
}) {
	const off = 16
	for {
		bufs, sizes := [][]byte{make([]byte, off+65535)}, []int{0}
		n, err := a.Read(bufs, sizes, off)
		if err != nil {
			return
		}
		if n == 1 && sizes[0] > 0 {
			b.Write([][]byte{bufs[0][:off+sizes[0]]}, off)
		}
	}
}

// DW-1.1, DW-1.2, DW-1.3 at the wiring (userspace netstacks standing in
// for the OS and the peer): the target's filter, with macOS utun's
// options (injection on demand), chains MagicDNS and the in-tunnel stack
// (dataPlane's options, inTunnel, withServices, labEchoConfig). MagicDNS still resolves a name for the host; the lab
// echo on in-tunnel :22 answers the peer over IPv4 and IPv6 (10 MiB
// intact) while the host's own listener on :22 gets nothing, and logs the
// peer's exact source; after its last connection the echo's listener is
// closed and the peer's next connection to :22 reaches the host's
// listener; with no own addresses (Down) the stack takes nothing. The
// stack serves only while a netmap's filter is enforced (withServices).
func TestDW_1_3_ServicesBesideMagicDNS(t *testing.T) {
	var logs lockedBuffer
	logger := log.New(&logs, "", 0)
	var l late
	res, stopDNS := magicDNS(wgdevice.Userspace, t.TempDir(), nil, l.inject, l.injectOut, nil, nil, logger)
	defer stopDNS()
	svc, err := inTunnel(&l)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	host, peer := new(netstackdev.Stack), new(netstackdev.Stack)
	hostDev := newStack(t, host.NewTUN, tSelf4, tSelf6)
	peerDev := newStack(t, peer.NewTUN, tPeer4, tPeer6)
	defer peerDev.Close()
	// macOS utun's options: outbound injection only while the stack holds it.
	l.filter = packetfilter.New(filterOptions("darwin", "utun", packetfilter.Chain(res, svc), 0))
	w := l.filter.Wrap(hostDev)
	defer w.Close()
	go relay(w, peerDev)
	go relay(peerDev, w)
	withServices{l.filter, svc}.SetRules(core.FilterSpec{Enforce: true, Rules: []wire.FilterRule{tAllowAll}}, tSelfs) // a netmap in force
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := res.SetDNS(ctx, &wire.DNSConfig{Suffix: "lochness.internal", ServiceAddr: netip.MustParseAddr("100.100.100.100"),
		Records: map[string][]netip.Addr{"target.lochness.internal": {tSelf4}}}, tSelfs, core.ExitDNS{}); err != nil {
		t.Fatal(err)
	}
	if got := resolve(t, ctx, host, "target.lochness.internal"); got != tSelf4 {
		t.Fatalf("MagicDNS answered %v", got)
	}

	hostLn, err := host.Net().ListenTCPAddrPort(netip.AddrPortFrom(netip.Addr{}, 22)) // the host's sshd on *:22
	if err != nil {
		t.Fatal(err)
	}
	defer hostLn.Close()
	hostConns := make(chan string, 4)
	go func() {
		for {
			c, err := hostLn.Accept()
			if err != nil {
				return
			}
			hostConns <- c.RemoteAddr().String()
			c.Write([]byte("SSH-2.0-host\r\n"))
			c.Close()
		}
	}()
	if err := (labEchoConfig{port: 22, conns: 2}).start(svc, l.filter.WakeStats, logger); err != nil {
		t.Fatal(err)
	}
	// The host's netstack TUN has no File: the listener's hold could not
	// wake the parked Read (counted, logged), so a host packet (another
	// MagicDNS query) is what turns the reader to the pump here. Without
	// inTunnel's Hold no reply of the stack would leave at all.
	if want := "lab echo: listening on in-tunnel port 22 (TUN reads woken 0, wake failures 1)"; !strings.Contains(logs.String(), want) {
		t.Fatalf("log %q lacks %q", logs.String(), want)
	}
	if got := resolve(t, ctx, host, "target.lochness.internal"); got != tSelf4 {
		t.Fatalf("MagicDNS answered %v with the stack listening", got)
	}
	for i, to := range []netip.Addr{tSelf4, tSelf6} {
		c, err := peer.Net().DialContextTCPAddrPort(ctx, netip.AddrPortFrom(to, 22))
		if err != nil {
			t.Fatalf("dial %s:22: %v", to, err)
		}
		echoed(t, c, 10<<20)
		src := c.LocalAddr().(*net.TCPAddr).AddrPort()
		if want := fmt.Sprintf("lab echo: connection %d from %s\n", i+1, src); !strings.Contains(logs.String(), want) {
			t.Fatalf("log %q lacks %q (RemoteAddr not the exact source)", logs.String(), want)
		}
		c.Close()
	}
	if len(hostConns) != 0 {
		t.Fatal("the host's listener got an in-tunnel connection")
	}
	poll.Until(t, 5*time.Second, "the echo listener to close", func() bool {
		return strings.Contains(logs.String(), "lab echo: listener closed after 2 connections")
	}, logs.String)
	c, err := peer.Net().DialContextTCPAddrPort(ctx, netip.AddrPortFrom(tSelf4, 22))
	if err != nil {
		t.Fatalf("after Close: dial: %v", err)
	}
	banner, _ := io.ReadAll(c)
	c.Close()
	if string(banner) != "SSH-2.0-host\r\n" {
		t.Fatalf("after Close: %q, want the host's banner", banner)
	}
	<-hostConns

	// Down: no own addresses; a new listener takes nothing.
	withServices{l.filter, svc}.SetRules(core.FilterSpec{}, nil)
	ln, err := svc.Listen(2222)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dctx, dcancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer dcancel()
	if c, err := peer.Net().DialContextTCPAddrPort(dctx, netip.AddrPortFrom(tSelf4, 2222)); err == nil {
		c.Close()
		t.Fatal("Down: the stack took a connection")
	}
}

// echoed sends n random bytes on c and checks they come back intact.
func echoed(t *testing.T, c interface {
	io.ReadWriter
	CloseWrite() error
	SetReadDeadline(time.Time) error
}, n int) {
	t.Helper()
	data := make([]byte, n)
	rand.Read(data)
	go func() { c.Write(data); c.CloseWrite() }()
	c.SetReadDeadline(time.Now().Add(30 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil || sha256.Sum256(got) != sha256.Sum256(data) {
		t.Fatalf("%d of %d bytes back (%v)", len(got), n, err)
	}
}

// resolve asks the MagicDNS service address for name's A record from the
// host's stack and returns the first address of the answer.
func resolve(t *testing.T, ctx context.Context, host *netstackdev.Stack, name string) netip.Addr {
	t.Helper()
	c, err := host.Net().DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort("100.100.100.100:53"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	q := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		q = append(append(q, byte(len(label))), label...)
	}
	q = append(q, 0, 0, 1, 0, 1) // root, type A, class IN
	if _, err := c.Write(q); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, 512)
	n, err := c.Read(b)
	if err != nil {
		t.Fatalf("no MagicDNS answer: %v", err)
	}
	b = b[:n]
	// The answer's last record is the A record: its last 4 bytes.
	if n < len(q)+16 || b[0] != 0x12 || b[1] != 0x34 || b[3]&0x0f != 0 || !bytes.Equal(b[6:8], []byte{0, 1}) {
		t.Fatalf("answer %x", b)
	}
	return netip.AddrFrom4([4]byte(b[n-4:]))
}

// The daemon's in-tunnel stack: a failure to make it is a startup error;
// --lab-echo-port on a stack that cannot listen is one too (with a delay,
// a logged error), and one that can logs its listener, at once or after
// --lab-echo-delay.
func TestDaemonInTunnel(t *testing.T) {
	saved := newServiceStack
	t.Cleanup(func() { newServiceStack = saved })
	dir := shortDir(t)
	newServiceStack = func(servicestack.Options) (*servicestack.Stack, error) { return nil, errors.New("no stack here") }
	if code, _, errOut := runCapture("--state", filepath.Join(dir, "s1"), "--tun=userspace", "--socket", filepath.Join(dir, "d1.sock")); code != 1 || !strings.Contains(errOut, "no stack here") {
		t.Fatalf("exit %d, %q", code, errOut)
	}
	newServiceStack = func(o servicestack.Options) (*servicestack.Stack, error) {
		s, err := servicestack.New(o)
		s.Close() // Listen then fails
		return s, err
	}
	if code, _, errOut := runCapture("--state", filepath.Join(dir, "s2"), "--tun=userspace", "--socket", filepath.Join(dir, "d2.sock"), "--lab-echo-port", "22"); code != 1 || !strings.Contains(errOut, "servicestack: closed") {
		t.Fatalf("exit %d, %q", code, errOut)
	}
	stderr := startDaemon(t, filepath.Join(dir, "s3"), filepath.Join(dir, "d3.sock"), noGroup, "--lab-echo-port", "22", "--lab-echo-delay", "10ms")
	poll.Until(t, 10*time.Second, "the delayed listen's error", func() bool {
		return strings.Contains(stderr.String(), "lab echo: servicestack: closed")
	}, stderr.String)
}

// The daemon's lab echo listens at once (a userspace node pumps all the
// time: no TUN read to wake) ...
func TestDaemonLabEcho(t *testing.T) {
	dir := shortDir(t)
	stderr := startDaemon(t, filepath.Join(dir, "s"), filepath.Join(dir, "d.sock"), noGroup, "--lab-echo-port", "22", "--lab-echo-conns", "1")
	if !strings.Contains(stderr.String(), "lab echo: listening on in-tunnel port 22 (TUN reads woken 0, wake failures 0)") {
		t.Fatalf("stderr %q", stderr.String())
	}
}

// ... or after --lab-echo-delay. (One daemon per test: each stops on the
// test process's SIGINT.)
func TestDaemonLabEchoDelay(t *testing.T) {
	dir := shortDir(t)
	stderr := startDaemon(t, filepath.Join(dir, "s"), filepath.Join(dir, "d.sock"), noGroup, "--lab-echo-port", "22", "--lab-echo-delay", "10ms")
	poll.Until(t, 10*time.Second, "the delayed listener", func() bool {
		return strings.Contains(stderr.String(), "lab echo: listening on in-tunnel port 22")
	}, stderr.String)
}

// The lab echo flags' usage errors.
func TestLabEchoFlags(t *testing.T) {
	for _, c := range []struct{ args, want string }{
		{"--lab-echo-port 65536", "--lab-echo-port 65536: want 0 to 65535"},
		{"--lab-echo-conns 1", "--lab-echo-conns and --lab-echo-delay need --lab-echo-port"},
		{"--lab-echo-delay 1s", "--lab-echo-conns and --lab-echo-delay need --lab-echo-port"},
		{"--lab-echo-port 22 --lab-echo-delay -1s", "--lab-echo-delay -1s: negative"},
		{"--lab-echo-port 22 --static-peers x.json", "--lab-echo-port: not with --static-peers"},
	} {
		if code, _, errOut := runCapture(append([]string{"--state", t.TempDir()}, strings.Fields(c.args)...)...); code != 2 || !strings.Contains(errOut, c.want) {
			t.Errorf("%s: exit %d, %q", c.args, code, errOut)
		}
	}
	if (labEchoConfig{}).start(nil, nil, nil) != nil {
		t.Error("an echo with no port started")
	}
}

// Closing the echo's listener under it ends labEcho.
func TestLabEchoEnds(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { labEcho(ln, 0, log.New(io.Discard, "", 0)); close(done) }()
	ln.Close()
	<-done
}

// The in-tunnel stack diverts only packets the packet filter reads the
// same way (match.Parse, which decided the packet): whole, unfragmented
// TCP to an own address on the listening port. So a rule the filter
// applied to one port can never let a packet into the stack on another.
func FuzzDivertAgreesWithFilter(f *testing.F) {
	svc, err := servicestack.New(servicestack.Options{Inject: func(context.Context, []byte) error { return nil }, MTU: wgdevice.DefaultMTU})
	if err != nil {
		f.Fatal(err)
	}
	defer svc.Close()
	svc.SetAddresses(tSelfs)
	ln, err := svc.Listen(22)
	if err != nil {
		f.Fatal(err)
	}
	defer ln.Close()
	v4 := []byte{0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0, 100, 64, 0, 2, 100, 64, 0, 1, 0x9c, 0x40, 0, 22, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0}
	if !svc.Inbound(bytes.Clone(v4)) {
		f.Fatal("the IPv4 SYN seed is not diverted: the target would test nothing")
	}
	f.Add(v4)
	f.Add(append(append([]byte{0x60, 0, 0, 0, 0, 20, 6, 64}, append(tPeer6.AsSlice(), tSelf6.AsSlice()...)...), v4[20:]...))
	frag := append([]byte(nil), v4...)
	frag[6] = 0x20
	f.Add(frag)
	opts := append([]byte(nil), v4...)
	opts[0] = 0x46 // 4 bytes of options: the "ports" move
	f.Add(append(opts, 0, 0, 0, 0))
	f.Fuzz(func(t *testing.T, b []byte) {
		if !svc.Inbound(bytes.Clone(b)) {
			return
		}
		p, ok := match.Parse(b)
		if !ok || p.Proto != 6 || p.Frag != match.NotFragment || !p.HasPorts || p.DstPort != 22 || (p.Dst != tSelf4 && p.Dst != tSelf6) {
			t.Fatalf("diverted %x, which the filter reads as %+v (ok %v)", b, p, ok)
		}
	})
}

// The converse (plan 8): a SYN the filter admits to the in-tunnel
// service's port by FilterSpec.SSH (match.Policy.Port and From) is one
// the stack diverts, so a grant never lets a SYN through to the OS's
// listener on that port (a fragment or IPv6 extension headers would).
func FuzzAdmittedSYNsAreDiverted(f *testing.F) {
	svc, err := servicestack.New(servicestack.Options{Inject: func(context.Context, []byte) error { return nil }, MTU: wgdevice.DefaultMTU})
	if err != nil {
		f.Fatal(err)
	}
	defer svc.Close()
	svc.SetAddresses(tSelfs)
	ln, err := svc.Listen(22)
	if err != nil {
		f.Fatal(err)
	}
	defer ln.Close()
	pol := &match.Policy{Rules: match.Compile(nil), Self: []netip.Addr{tSelf4, tSelf6}, Port: 22, From: []netip.Addr{tPeer4, tPeer6}}
	v4 := []byte{0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0, 100, 64, 0, 2, 100, 64, 0, 1, 0x9c, 0x40, 0, 22, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0}
	v6 := append(append([]byte{0x60, 0, 0, 0, 0, 20, 6, 64}, append(tPeer6.AsSlice(), tSelf6.AsSlice()...)...), v4[20:]...)
	f.Add(v4)
	f.Add(v6)
	hbh := append(append([]byte{0x60, 0, 0, 0, 0, 28, 0, 64}, append(tPeer6.AsSlice(), tSelf6.AsSlice()...)...), append([]byte{6, 0, 0, 0, 0, 0, 0, 0}, v4[20:]...)...)
	f.Add(hbh) // hop-by-hop, then the SYN
	atomic := append(append([]byte{0x60, 0, 0, 0, 0, 28, 44, 64}, append(tPeer6.AsSlice(), tSelf6.AsSlice()...)...), append([]byte{6, 0, 0, 0, 0, 0, 0, 9}, v4[20:]...)...)
	f.Add(atomic) // an atomic fragment header, then the SYN
	frag := bytes.Clone(v4)
	frag[6] = 0x20
	f.Add(frag)
	f.Fuzz(func(t *testing.T, b []byte) {
		p, ok := match.Parse(b)
		if !ok || p.Proto != 6 || !p.HasPorts || p.DstPort != 22 || p.TCPFlags&match.TCPSyn == 0 || p.TCPFlags&match.TCPAck != 0 ||
			pol.Inbound(&p, match.NewFlows(8, 1), &match.Frags{}) != match.Accept {
			return
		}
		if !svc.Inbound(bytes.Clone(b)) {
			t.Fatalf("admitted %x (the filter reads %+v), which the stack leaves to the OS", b, p)
		}
	})
}
