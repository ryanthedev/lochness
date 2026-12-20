package connmgr

import (
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/batchconn"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/memnet"
	"github.com/ryanthedev/lochness/internal/node/core"
)

type nodeKeys struct{ k key.NodePrivate }

func (n nodeKeys) NodePrivate() key.NodePrivate { return n.k }

type discoKeys struct{ k key.DiscoPrivate }

func (d discoKeys) DiscoPrivate() key.DiscoPrivate { return d.k }

func baseOpts() Options {
	return Options{NodeKey: nodeKeys{key.NewNode()}, Disco: discoKeys{key.NewDisco()}}
}

var (
	hostA4 = netip.MustParseAddr("192.0.2.1")
	hostA6 = netip.MustParseAddr("2001:db8::1")
	peer1  = keys.NodePublicFromRaw32([32]byte{1})
	peer2  = keys.NodePublicFromRaw32([32]byte{2})
)

func lkOf(k keys.NodePublic) string {
	raw := k.Raw32()
	return "lk:" + hex.EncodeToString(raw[:])
}

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }
func pfx(s string) netip.Prefix  { return netip.MustParsePrefix(s) }
func aps(ss ...string) []netip.AddrPort {
	out := make([]netip.AddrPort, len(ss))
	for i, s := range ss {
		out[i] = ap(s)
	}
	return out
}

// open is a Conn on memnet host (v4, v6), opened on port.
func open(t *testing.T, n *memnet.Network, v4, v6 netip.Addr, port uint16, mod ...func(*Options)) (*Conn, []conn.ReceiveFunc) {
	t.Helper()
	o := baseOpts()
	o.Listen = n.Host(v4, v6)
	o.BatchSize = 8
	for _, m := range mod {
		m(&o)
	}
	c, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	fns, _, err := c.Open(port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c, fns
}

// packet is a WireGuard-shaped message of type typ and size bytes.
func packet(typ byte, size int) []byte {
	b := make([]byte, size)
	b[0] = typ
	return b
}

func transport() []byte { return packet(device.MessageTransportType, 64) }

// recv runs fn once with fresh buffers.
func recv(t *testing.T, fn conn.ReceiveFunc, batch int) ([]int, []conn.Endpoint) {
	t.Helper()
	bufs := make([][]byte, batch)
	for i := range bufs {
		bufs[i] = make([]byte, 1500)
	}
	sizes, eps := make([]int, batch), make([]conn.Endpoint, batch)
	n, err := fn(bufs, sizes, eps)
	if err != nil {
		t.Fatal(err)
	}
	return sizes[:n], eps[:n]
}

func TestNewValidates(t *testing.T) {
	for name, mod := range map[string]func(*Options){
		"no node key":    func(o *Options) { o.NodeKey = nil },
		"zero node key":  func(o *Options) { o.NodeKey = nodeKeys{} },
		"no disco key":   func(o *Options) { o.Disco = nil },
		"zero disco key": func(o *Options) { o.Disco = discoKeys{} },
		"negative batch": func(o *Options) { o.BatchSize = -1 },
		"negative read":  func(o *Options) { o.ReadersPerFamily = -1 },
	} {
		o := baseOpts()
		mod(&o)
		if _, err := New(o); err == nil || !strings.HasPrefix(err.Error(), "connmgr: ") {
			t.Errorf("%s: New = %v", name, err)
		}
	}
	c, err := New(baseOpts())
	if err != nil || c.BatchSize() != batchconn.DefaultBatchSize || c.opts.ReadersPerFamily != 1 {
		t.Fatalf("defaults: %v, batch %d, readers %d", err, c.BatchSize(), c.opts.ReadersPerFamily)
	}
	if err := c.SetMark(7); err != nil {
		t.Fatal(err)
	}
}

// Open binds both families on one port with ReadersPerFamily receive
// functions each, plus the DERP one; a second Open fails; Close makes every receive function
// return net.ErrClosed; Close twice is fine; peers survive a re-Open.
func TestOpenCloseReopen(t *testing.T) {
	n := memnet.New()
	c, fns := open(t, n, hostA4, hostA6, 41641, func(o *Options) { o.ReadersPerFamily = 2 })
	if len(fns) != 5 {
		t.Fatalf("%d receive functions, want 5", len(fns))
	}
	if _, _, err := c.Open(0); !errors.Is(err, conn.ErrBindAlreadyOpen) {
		t.Fatalf("second Open = %v", err)
	}
	c.SetPeers([]core.PeerConfig{{NodeKey: peer1, Endpoints: aps("192.0.2.9:1")}})
	done := make(chan error, len(fns))
	for _, fn := range fns {
		go func() {
			_, err := fn(make([][]byte, 1), make([]int, 1), make([]conn.Endpoint, 1))
			done <- err
		}()
	}
	time.Sleep(10 * time.Millisecond)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	for range fns {
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("receive after Close = %v", err)
		}
	}
	if err := c.Close(); err != nil {
		t.Fatalf("second Close = %v", err)
	}
	fns, port, err := c.Open(41641)
	if err != nil || port != 41641 || len(fns) != 5 {
		t.Fatalf("re-Open = %d fns, port %d, %v", len(fns), port, err)
	}
	if got := c.Status(); len(got) != 1 || got[0].Addr != ap("192.0.2.9:1") {
		t.Fatalf("Status after re-Open = %+v", got)
	}
}

// fakeSock is a batchconn.Conn with scripted reads and failures.
type fakeSock struct {
	mu       sync.Mutex
	laddr    netip.AddrPort
	reads    []error // returned by successive ReadBatch calls before data
	data     []batchconn.Msg
	writeErr error
	closeErr error
	ovfl     uint64
	splits   uint64
}

func (f *fakeSock) ReadBatch(msgs []batchconn.Msg) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.reads) > 0 {
		err := f.reads[0]
		f.reads = f.reads[1:]
		return 0, err
	}
	n := copy(msgs, f.data)
	for i := range n {
		msgs[i].N = copy(msgs[i].Buf, f.data[i].Buf)
	}
	return n, nil
}
func (f *fakeSock) WriteBatch(msgs []batchconn.Msg) (int, error) { return len(msgs), f.writeErr }
func (f *fakeSock) LocalAddr() netip.AddrPort                    { return f.laddr }
func (f *fakeSock) Close() error                                 { return f.closeErr }
func (f *fakeSock) RXQOverflows() uint64                         { return f.ovfl }
func (f *fakeSock) SplitDrops() uint64                           { return f.splits }

func withListen(l func(network string, port uint16) (batchconn.Conn, error)) func(*Options) {
	return func(o *Options) { o.Listen = l }
}

func TestListenBothFamilies(t *testing.T) {
	n := memnet.New()
	none := netip.Addr{}
	// Only IPv4, only IPv6: the missing family is skipped (the second
	// receive function is DERP's).
	c4, fns := open(t, n, hostA4, none, 0)
	if len(fns) != 2 || c4.cur.Load().sock(1) != nil {
		t.Fatalf("v4-only: %d fns", len(fns))
	}
	c6, fns := open(t, n, none, hostA6, 0)
	if len(fns) != 2 || c6.cur.Load().sock(0) != nil || c6.cur.Load().port.Load() == 0 {
		t.Fatalf("v6-only: %d fns", len(fns))
	}
	// Neither family.
	o := baseOpts()
	o.Listen = n.Host(none, none)
	c, _ := New(o)
	if _, _, err := c.Open(0); !errors.Is(err, syscall.EAFNOSUPPORT) {
		t.Fatalf("no family: %v", err)
	}
	// With port 0, a clash on IPv6 retries on a new port.
	if _, err := n.Listen(netip.AddrPortFrom(hostA6, 30002)); err != nil {
		t.Fatal(err)
	}
	cr, _ := open(t, n, netip.MustParseAddr("192.0.2.77"), hostA6, 0)
	if p := cr.cur.Load().port.Load(); p == 30002 || p == 0 {
		t.Fatalf("port after clash = %d", p)
	}
	// A clash on an explicit port, other errors and exhausting the retries fail.
	o.Listen = n.Host(hostA4, hostA6)
	busy, _ := New(o)
	if _, _, err := busy.Open(30002); !errors.Is(err, syscall.EADDRINUSE) || !strings.Contains(err.Error(), "udp6") {
		t.Fatalf("explicit port clash: %v", err)
	}
	boom := errors.New("boom")
	for name, l := range map[string]func(string, uint16) (batchconn.Conn, error){
		"udp4 error": func(network string, _ uint16) (batchconn.Conn, error) { return nil, boom },
		"udp6 error": func(network string, _ uint16) (batchconn.Conn, error) {
			if network == "udp6" {
				return nil, boom
			}
			return &fakeSock{laddr: ap("192.0.2.1:5")}, nil
		},
		"always in use": func(network string, _ uint16) (batchconn.Conn, error) {
			if network == "udp6" {
				return nil, syscall.EADDRINUSE
			}
			return &fakeSock{laddr: ap("192.0.2.1:5")}, nil
		},
	} {
		o := baseOpts()
		o.Listen = l
		c, _ := New(o)
		if _, _, err := c.Open(0); err == nil {
			t.Errorf("%s: Open succeeded", name)
		}
	}
	// Close reports a socket's close error.
	o = baseOpts()
	o.Listen = func(string, uint16) (batchconn.Conn, error) {
		return &fakeSock{laddr: ap("192.0.2.1:5"), closeErr: boom}, nil
	}
	c, _ = New(o)
	if _, _, err := c.Open(0); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); !errors.Is(err, boom) {
		t.Fatalf("Close = %v", err)
	}
}

// The default Listen opens real UDP sockets through ListenConfig.
func TestRealSockets(t *testing.T) {
	var lcCalls int
	var mu sync.Mutex
	o := baseOpts()
	o.ListenConfig = &net.ListenConfig{Control: func(string, string, syscall.RawConn) error {
		mu.Lock()
		lcCalls++
		mu.Unlock()
		return nil
	}}
	c, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	fns, port, err := c.Open(0)
	if err != nil || port == 0 || len(fns) == 0 || lcCalls == 0 {
		t.Fatalf("Open = %d fns, port %d, %v; ListenConfig used %d times", len(fns), port, err, lcCalls)
	}
	defer c.Close()
	// A peer at a loopback UDP socket gets our packets and we get theirs.
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	peer := pc.LocalAddr().(*net.UDPAddr).AddrPort()
	c.SetPeers([]core.PeerConfig{{NodeKey: peer1, Endpoints: []netip.AddrPort{peer}}})
	ep, _ := c.ParseEndpoint(lkOf(peer1))
	if err := c.Send([][]byte{transport()}, ep); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 100)
	pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, _, err := pc.ReadFromUDPAddrPort(buf); err != nil || n != 64 {
		t.Fatalf("peer read %d, %v", n, err)
	}
	if _, err := pc.WriteToUDPAddrPort(transport(), netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)); err != nil {
		t.Fatal(err)
	}
	sizes, eps := recv(t, fns[0], c.BatchSize())
	if sizes[0] != 64 || eps[0] != ep {
		t.Fatalf("received %v from %v, want 64 from the peer endpoint", sizes, eps)
	}
}

func TestParseEndpoint(t *testing.T) {
	c, _ := New(baseOpts())
	hexKey := strings.Repeat("ab", 32)
	e1, err := c.ParseEndpoint("lk:" + hexKey)
	if err != nil {
		t.Fatal(err)
	}
	e2, _ := c.ParseEndpoint("lk:" + hexKey)
	if e1 != e2 || e1.DstToString() != "lk:"+hexKey {
		t.Fatalf("lk endpoints %p %p %q", e1, e2, e1.DstToString())
	}
	for _, bad := range []string{"lk:zz", "lk:" + hexKey[:62], "lk:" + hexKey + "00", "nonsense", "lk:" + strings.Repeat("g", 64)} {
		if _, err := c.ParseEndpoint(bad); err == nil {
			t.Errorf("ParseEndpoint(%q) succeeded", bad)
		}
	}
	raw, err := c.ParseEndpoint("[::ffff:192.0.2.5]:7")
	if err != nil || raw.DstToString() != "192.0.2.5:7" || raw.DstIP() != netip.MustParseAddr("192.0.2.5") {
		t.Fatalf("raw endpoint %v, %v", raw, err)
	}
	if b := raw.DstToBytes(); len(b) != 6 {
		t.Fatalf("raw DstToBytes = %x", b)
	}
	for _, e := range []conn.Endpoint{e1, raw} {
		e.ClearSrc()
		if e.SrcToString() != "" || e.SrcIP().IsValid() {
			t.Errorf("%T has a source", e)
		}
	}
}

// Endpoints of a peer describe its send address.
func TestPeerEndpointDst(t *testing.T) {
	c, _ := New(baseOpts())
	c.SetPeers([]core.PeerConfig{{NodeKey: peer1, Endpoints: aps("192.0.2.5:7")}, {NodeKey: peer2}})
	e1, e2 := c.eps[peer1], c.eps[peer2]
	if e1.DstIP() != netip.MustParseAddr("192.0.2.5") || len(e1.DstToBytes()) != 6 {
		t.Fatalf("peer1 dst %v %x", e1.DstIP(), e1.DstToBytes())
	}
	if e2.DstIP().IsValid() {
		t.Fatalf("peer2 without candidates has dst %v", e2.DstIP())
	}
}

// Candidates: the first one outside the overlay is the send address;
// IPv4-mapped ones are unmapped; Status reports it, or none.
func TestDW_2_5_OverlayCandidateUnused(t *testing.T) {
	c, _ := New(baseOpts())
	c.SetOverlay([]netip.Prefix{pfx("100.64.0.0/10"), pfx("fd7a::/48")})
	c.SetPeers([]core.PeerConfig{
		{NodeKey: peer1, Endpoints: aps("100.64.0.2:41641", "[fd7a::2]:41641", "[::ffff:192.0.2.2]:41641", "192.0.2.3:1")},
		{NodeKey: peer2, Endpoints: aps("100.64.0.3:41641")},
	})
	want := []core.PeerPath{
		{NodeKey: peer1, Kind: core.PathDirect, Addr: ap("192.0.2.2:41641")},
		{NodeKey: peer2, Kind: core.PathNone},
	}
	if got := c.Status(); !slices.Equal(got, want) {
		t.Fatalf("Status = %+v, want %+v", got, want)
	}
	tab := c.tab.Load()
	if _, ok := tab.bySrc[ap("100.64.0.2:41641")]; ok {
		t.Fatal("an overlay candidate is an accepted source")
	}
	// Overlay changes apply to the existing peers.
	c.SetOverlay(nil)
	if got := c.Status(); got[1].Kind != core.PathDirect || got[1].Addr != ap("100.64.0.3:41641") {
		t.Fatalf("after SetOverlay(nil): %+v", got)
	}
}

func TestSend(t *testing.T) {
	n := memnet.New()
	c, _ := open(t, n, hostA4, netip.Addr{}, 41641)
	peer, err := n.Listen(ap("192.0.2.2:41641"))
	if err != nil {
		t.Fatal(err)
	}
	c.SetPeers([]core.PeerConfig{
		{NodeKey: peer1, Endpoints: aps("192.0.2.2:41641")},
		{NodeKey: peer2, Endpoints: aps("[2001:db8::2]:1")},
	})
	e1, _ := c.ParseEndpoint(lkOf(peer1))
	if err := c.Send([][]byte{transport(), transport()}, e1); err != nil {
		t.Fatal(err)
	}
	msgs := make([]batchconn.Msg, 4)
	for i := range msgs {
		msgs[i].Buf = make([]byte, 100)
	}
	if got, _ := peer.ReadBatch(msgs); got != 2 || msgs[0].Addr != ap("192.0.2.1:41641") {
		t.Fatalf("peer got %d from %v", got, msgs[0].Addr)
	}
	raw, _ := c.ParseEndpoint("192.0.2.2:41641")
	if err := c.Send([][]byte{transport()}, raw); err != nil {
		t.Fatal(err)
	}
	// No IPv6 socket; a peer with no candidate; a foreign endpoint type.
	e2 := c.eps[peer2]
	if err := c.Send([][]byte{transport()}, e2); !errors.Is(err, syscall.EAFNOSUPPORT) {
		t.Fatalf("send to IPv6 without a v6 socket = %v", err)
	}
	c.SetPeers([]core.PeerConfig{{NodeKey: peer1}})
	if err := c.Send([][]byte{transport()}, e1); !errors.Is(err, errNoPath) || c.Stats().NoPath != 1 {
		t.Fatalf("send without path = %v, stats %+v", err, c.Stats())
	}
	if err := c.Send(nil, &conn.StdNetEndpoint{}); !errors.Is(err, conn.ErrWrongEndpointType) {
		t.Fatalf("foreign endpoint = %v", err)
	}
	c.Close()
	if err := c.Send([][]byte{transport()}, raw); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("send after Close = %v", err)
	}
}

// More buffers than the batch (wireguard-go passes up to the TUN's batch
// size) go out in batch-sized chunks.
func TestSendChunks(t *testing.T) {
	n := memnet.New()
	c, _ := open(t, n, hostA4, netip.Addr{}, 41641, func(o *Options) { o.BatchSize = 2 })
	peer, err := n.Listen(ap("192.0.2.2:41641"))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := c.ParseEndpoint("192.0.2.2:41641")
	bufs := [][]byte{packet(4, 40), packet(4, 41), packet(4, 42)}
	if err := c.Send(bufs, raw); err != nil {
		t.Fatal(err)
	}
	msgs := make([]batchconn.Msg, 8)
	for i := range msgs {
		msgs[i].Buf = make([]byte, 100)
	}
	got, _ := peer.ReadBatch(msgs)
	if got != 3 || msgs[0].N != 40 || msgs[2].N != 42 {
		t.Fatalf("peer got %d datagrams: %+v", got, msgs[:got])
	}
}

// A socket write error reaches wireguard-go.
func TestSendWriteError(t *testing.T) {
	boom := errors.New("boom")
	o := baseOpts()
	o.Listen = func(string, uint16) (batchconn.Conn, error) {
		return &fakeSock{laddr: ap("192.0.2.1:5"), writeErr: boom}, nil
	}
	c, _ := New(o)
	if _, _, err := c.Open(0); err != nil {
		t.Fatal(err)
	}
	raw, _ := c.ParseEndpoint("192.0.2.2:1")
	if err := c.Send([][]byte{transport()}, raw); !errors.Is(err, boom) {
		t.Fatalf("Send = %v", err)
	}
}

// SetPeers drops the endpoints of removed peers; a re-added peer gets a
// new one.
func TestSetPeersForgetsRemoved(t *testing.T) {
	c, _ := New(baseOpts())
	c.SetPeers([]core.PeerConfig{{NodeKey: peer1}, {NodeKey: peer2}})
	if len(c.eps) != 2 {
		t.Fatalf("%d endpoints", len(c.eps))
	}
	c.SetPeers([]core.PeerConfig{{NodeKey: peer2}})
	if _, ok := c.eps[peer1]; ok || len(c.eps) != 1 {
		t.Fatalf("removed peer's endpoint kept: %v", c.eps)
	}
}

// Read errors other than Close are counted, logged (1st, 2nd, 4th, ...)
// and retried; overflow counters of the sockets add up in Stats, and
// stay there once the sockets close.
func TestReceiveRetriesErrors(t *testing.T) {
	src := ap("192.0.2.2:41641")
	sock := &fakeSock{laddr: ap("192.0.2.1:5"), ovfl: 3,
		reads: []error{errors.New("e1"), errors.New("e2"), errors.New("e3")},
		data:  []batchconn.Msg{{Buf: transport(), Addr: src}}}
	var logs logtest.Recorder
	o := baseOpts()
	o.BatchSize = 4
	o.Logf = logs.Logf
	o.Listen = func(network string, _ uint16) (batchconn.Conn, error) {
		if network == "udp6" {
			return nil, syscall.EAFNOSUPPORT
		}
		return sock, nil
	}
	c, _ := New(o)
	fns, _, err := c.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	c.SetPeers([]core.PeerConfig{{NodeKey: peer1, Endpoints: []netip.AddrPort{src}}})
	sizes, eps := recv(t, fns[0], 4)
	if len(sizes) != 1 || sizes[0] != 64 || eps[0] != c.eps[peer1] {
		t.Fatalf("got %v %v", sizes, eps)
	}
	st := c.Stats()
	wantLogs := []string{"connmgr: UDP read error 1 on udp4 port 5 (retrying): e1", "connmgr: UDP read error 2 on udp4 port 5 (retrying): e2"}
	if st.ReadErrors != 3 || st.RXQOverflows != 3 || !slices.Equal(logs.Lines(), wantLogs) {
		t.Fatalf("stats %+v, logs %q", st, logs.Lines())
	}
	c.Close()
	if st := c.Stats(); st.RXQOverflows != 3 {
		t.Fatalf("overflows of a closed Conn: %+v", st)
	}
}

// TestSendUDPUnreachSplit verifies that IPv6 unreachable / no-socket errors
// increment UDPSendUnreach while IPv4 unreachable errors still count as
// UDPSendErrors.
func TestSendUDPUnreachSplit(t *testing.T) {
	v4Sock := &fakeSock{laddr: ap("192.0.2.1:5"), writeErr: syscall.ENETUNREACH}
	v6Sock := &fakeSock{laddr: ap("[2001:db8::1]:5"), writeErr: syscall.ENETUNREACH}
	o := baseOpts()
	o.Listen = func(network string, _ uint16) (batchconn.Conn, error) {
		if network == "udp6" {
			return v6Sock, nil
		}
		return v4Sock, nil
	}
	c, _ := New(o)
	if _, _, err := c.Open(0); err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	s := c.cur.Load()
	if err := c.sendUDP(s, [][]byte{transport()}, ap("[2001:db8::2]:41641")); !errors.Is(err, syscall.ENETUNREACH) {
		t.Fatalf("v6 sendUDP = %v, want ENETUNREACH", err)
	}
	if err := c.sendUDP(s, [][]byte{transport()}, ap("192.0.2.2:41641")); !errors.Is(err, syscall.ENETUNREACH) {
		t.Fatalf("v4 sendUDP = %v, want ENETUNREACH", err)
	}
	// Missing sockets: IPv6 counts as UDPSendUnreach, IPv4 counts as UDPSendErrors.
	empty := &sockets{}
	if err := c.sendUDP(empty, [][]byte{transport()}, ap("[2001:db8::2]:41641")); !errors.Is(err, syscall.EAFNOSUPPORT) {
		t.Fatalf("empty v6 sendUDP = %v, want EAFNOSUPPORT", err)
	}
	if err := c.sendUDP(empty, [][]byte{transport()}, ap("192.0.2.2:41641")); !errors.Is(err, syscall.EAFNOSUPPORT) {
		t.Fatalf("empty v4 sendUDP = %v, want EAFNOSUPPORT", err)
	}

	st := c.Stats()
	if st.UDPSendUnreach != 2 || st.UDPSendErrors != 2 {
		t.Fatalf("UDPSendUnreach=%d UDPSendErrors=%d, want 2 and 2", st.UDPSendUnreach, st.UDPSendErrors)
	}
}
