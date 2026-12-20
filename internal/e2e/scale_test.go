package e2e

// Scale benchmarks (DW-1.8), skipped unless LOCHNESS_SCALE_N is set. The
// test process is the server (real core, SQLite, httpapi over Noise); it
// re-runs its own binary as the load generator, so the server's numbers
// are not mixed with the clients'. lab/scenarios/scale.sh runs them in
// the Linux lab; on macOS:
//
//	LOCHNESS_SCALE_N=1000 go test -run '^TestScaleIdleStreams$' -v ./internal/e2e
//	LOCHNESS_SCALE_N=1000 go test -run '^TestScaleStorm$' -v ./internal/e2e
//
// Environment: LOCHNESS_SCALE_N streams; LOCHNESS_SCALE_SRC source IPs
// (127.0.0.2 ... on Linux, where all of 127/8 is local; default 1, i.e.
// 127.0.0.1); LOCHNESS_SCALE_TICK the storm's BatchTick (Go duration; "0"
// = no batching; default 250ms).

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/adapters/control"
	"github.com/ryanthedev/lochness/internal/platform/clock"
	"github.com/ryanthedev/lochness/internal/platform/poll"
	"github.com/ryanthedev/lochness/internal/platform/tlstest"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
	"github.com/ryanthedev/lochness/internal/server/adapters/httpapi"
	"github.com/ryanthedev/lochness/internal/server/adapters/sqlite"
	"github.com/ryanthedev/lochness/internal/server/core"
)

const scaleRole = "LOCHNESS_SCALE_ROLE" // "client" in the load generator

// scaleServer is the server half of a scale run.
type scaleServer struct {
	svc      *core.Service
	url      string
	key      key.MachinePublic
	keysFile string
	caFile   string // the CA (PEM) of a TLS server (LOCHNESS_SCALE_TLS=1); "" = plain HTTP
	nodes    []keys.NodePublic
	machines []key.MachinePrivate
}

// startScaleServer registers n nodes straight into a new store (one
// transaction) and serves them. With trim, every netmap lists at most
// trim peers (see trimStore) and stream opens notify nobody, so the run
// measures what an idle stream costs, not O(n^2) netmap traffic.
func startScaleServer(t *testing.T, n, trim int, hub core.HubConfig) *scaleServer {
	t.Helper()
	db, err := sqlite.Open(filepath.Join(t.TempDir(), "scale.db"))
	check(t, err)
	t.Cleanup(func() { closeChecked(t, "scale store", db) })
	s := &scaleServer{}
	err = db.Update(context.Background(), func(tx core.Tx) error {
		if err := tx.SetPool(core.Pool{IPv4: core.DefaultIPv4Pool, IPv6: netip.MustParsePrefix("fd00:5ca1:e::/48")}); err != nil {
			return err
		}
		for i := range n {
			m, nk := key.NewMachine(), key.NewNode()
			s.machines = append(s.machines, m)
			s.nodes = append(s.nodes, tskey.FromNode(nk.Public()))
			v4 := netip.AddrFrom4([4]byte{100, 64 + byte(i>>16), byte(i >> 8), byte(i)})
			var v6 [16]byte
			copy(v6[:], netip.MustParseAddr("fd00:5ca1:e::").AsSlice())
			binary.BigEndian.PutUint32(v6[12:], uint32(i))
			_, err := tx.InsertNode(core.Node{Machine: tskey.FromMachine(m.Public()), NodeKey: s.nodes[i], Name: fmt.Sprintf("n%d", i),
				Addresses: []netip.Prefix{netip.PrefixFrom(v4, 32), netip.PrefixFrom(netip.AddrFrom16(v6), 128)}, Created: time.Now()})
			if err != nil {
				return err
			}
		}
		return nil
	})
	check(t, err)
	var st core.Store = db
	var notify core.Notifier
	if trim > 0 {
		st, notify = &trimStore{Store: db, max: trim}, nopNotifier{}
	}
	s.svc = core.New(core.Deps{Store: st, Clock: clock.Real{}, Random: rand.Reader, Hub: hub, Notifier: notify})
	srvKey := key.NewMachine()
	s.key = srvKey.Public()
	var ln net.Listener
	ln, err = net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	s.url = "http://" + ln.Addr().String()
	if os.Getenv("LOCHNESS_SCALE_TLS") == "1" { // plan 3 DW-2.4: the same run over TLS
		ca := tlstest.NewCA(t, "scale CA")
		ln = tls.NewListener(ln, ca.ServerConfig("127.0.0.1"))
		s.url = "https://" + ln.Addr().String()
		s.caFile = filepath.Join(t.TempDir(), "ca.pem")
		check(t, os.WriteFile(s.caFile, ca.PEM, 0o600))
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); s.svc.Run(ctx) }()
	go func() {
		defer wg.Done()
		serveDone(t, ctx, httpapi.New(httpapi.Options{Core: s.svc, Key: srvKey}).Serve(ctx, ln))
	}()
	t.Cleanup(func() { cancel(); wg.Wait() })

	var b strings.Builder
	for i, m := range s.machines {
		mt, _ := m.MarshalText()
		fmt.Fprintf(&b, "%s %s\n", mt, s.nodes[i])
	}
	s.keysFile = filepath.Join(t.TempDir(), "keys")
	check(t, os.WriteFile(s.keysFile, []byte(b.String()), 0o600))
	return s
}

// trimStore lists at most max nodes from Tx.Nodes in write
// transactions, plus the node the transaction looked up by machine key
// (the netmap's own node), so a stream's first netmap stays small; the
// first max nodes are read once (the node set does not change in a scale
// run). It is only safe while nothing builds netmaps outside Map
// (nopNotifier: no hub flushes).
type trimStore struct {
	core.Store
	max   int
	once  sync.Once
	first []core.Node
	err   error
}

func (s *trimStore) Update(ctx context.Context, fn func(core.Tx) error) error {
	return s.Store.Update(ctx, func(tx core.Tx) error { return fn(&trimTx{Tx: tx, s: s}) })
}

type trimTx struct {
	core.Tx
	s    *trimStore
	self *core.Node
}

func (t *trimTx) NodeByMachine(m keys.MachinePublic) (core.Node, error) {
	n, err := t.Tx.NodeByMachine(m)
	if err == nil {
		t.self = &n
	}
	return n, err
}

func (t *trimTx) Nodes() ([]core.Node, error) {
	t.s.once.Do(func() {
		ns, err := t.Tx.Nodes()
		t.s.first, t.s.err = ns[:min(len(ns), t.s.max)], err
	})
	out := append([]core.Node(nil), t.s.first...)
	if t.self != nil && t.self.ID > uint64(len(out)) {
		out = append(out, *t.self)
	}
	return out, t.s.err
}

type nopNotifier struct{}

func (nopNotifier) NotifyNodeChanged(uint64) {}
func (nopNotifier) NotifyAll()               {}

// loadGen is a running load-generator process.
type loadGen struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
	lines chan string
}

// startLoadGen re-runs this test binary as the client half, which opens
// one map stream per node through the real control adapter.
func startLoadGen(t *testing.T, s *scaleServer, test string) *loadGen {
	t.Helper()
	exe, err := os.Executable()
	check(t, err)
	cmd := exec.Command(exe, "-test.run=^"+test+"$", "-test.timeout=0")
	cmd.Env = append(os.Environ(), scaleRole+"=client", "LOCHNESS_SCALE_URL="+s.url, "LOCHNESS_SCALE_CA="+s.caFile,
		"LOCHNESS_SCALE_KEY="+tskey.FromMachine(s.key).String(), "LOCHNESS_SCALE_KEYS="+s.keysFile)
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	check(t, err)
	g := &loadGen{cmd: cmd, lines: make(chan string, 16)}
	g.stdin, err = cmd.StdinPipe()
	check(t, err)
	check(t, cmd.Start())
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			if l, ok := strings.CutPrefix(sc.Text(), "scale: "); ok {
				g.lines <- l
			}
		}
		close(g.lines)
	}()
	t.Cleanup(func() { g.cmd.Process.Kill(); g.cmd.Wait() })
	return g
}

// expect waits for the next line from the load generator with prefix.
func (g *loadGen) expect(t *testing.T, prefix string, limit time.Duration) string {
	t.Helper()
	select {
	case l, ok := <-g.lines:
		if !ok || !strings.HasPrefix(l, prefix) {
			t.Fatalf("load generator: got %q (open %v), want %q", l, ok, prefix)
		}
		return l
	case <-time.After(limit):
		t.Fatalf("load generator: no %q within %v", prefix, limit)
	}
	return ""
}

// finish ends the load generator (stdin EOF) and returns its stats line,
// skipping a "mark" not waited for.
func (g *loadGen) finish(t *testing.T) string {
	t.Helper()
	g.stdin.Close()
	for {
		select {
		case l, ok := <-g.lines:
			if !ok {
				t.Fatal("load generator ended without stats")
			}
			if strings.HasPrefix(l, "stats") {
				check(t, g.cmd.Wait())
				return l
			}
		case <-time.After(time.Minute):
			t.Fatal("no stats from the load generator")
		}
	}
}

// usage is the server process's memory and goroutines after two GCs.
type usage struct{ rss, heapStack, goroutines int64 }

func measure(t *testing.T) usage {
	t.Helper()
	runtime.GC()
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return usage{rss: rss(t), heapStack: int64(ms.HeapInuse + ms.StackInuse), goroutines: int64(runtime.NumGoroutine())}
}

// rss is this process's resident set size in bytes.
func rss(t *testing.T) int64 {
	t.Helper()
	if runtime.GOOS == "linux" {
		data, err := os.ReadFile("/proc/self/status")
		check(t, err)
		for l := range strings.SplitSeq(string(data), "\n") {
			if v, ok := strings.CutPrefix(l, "VmRSS:"); ok {
				kb, err := strconv.ParseInt(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), "kB")), 10, 64)
				check(t, err)
				return kb << 10
			}
		}
		t.Fatal("no VmRSS")
	}
	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(os.Getpid())).Output()
	check(t, err)
	kb, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	check(t, err)
	return kb << 10
}

func scaleN(t *testing.T) int {
	t.Helper()
	v := os.Getenv("LOCHNESS_SCALE_N")
	if v == "" {
		t.Skip("scale benchmark: set LOCHNESS_SCALE_N")
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		t.Fatalf("LOCHNESS_SCALE_N=%q", v)
	}
	return n
}

// TestScaleIdleStreams (DW-1.8): the server's RSS, heap+stack and
// goroutines per idle Noise map stream.
func TestScaleIdleStreams(t *testing.T) {
	if os.Getenv(scaleRole) == "client" {
		runLoadGen(t)
		return
	}
	n := scaleN(t)
	s := startScaleServer(t, n, 8, core.HubConfig{})
	before := measure(t)
	g := startLoadGen(t, s, "TestScaleIdleStreams")
	start := time.Now()
	g.expect(t, "ready", 10*time.Minute)
	poll.Until(t, time.Minute, "every stream in the hub", func() bool { return len(s.svc.Streams()) == n }, nil)
	opened := time.Since(start)
	time.Sleep(3 * time.Second) // let the opens' writers and handshakes finish
	after := measure(t)
	per := func(a, b int64) float64 { return float64(a-b) / float64(n) }
	t.Logf("SCALE idle n=%d tls=%v src=%s os=%s opened_in=%v rss_per_stream=%.0fB heap_stack_per_stream=%.0fB goroutines_per_stream=%.2f (rss %d->%d, heap+stack %d->%d, goroutines %d->%d)",
		n, s.caFile != "", srcCount(), runtime.GOOS, opened.Round(time.Millisecond), per(after.rss, before.rss), per(after.heapStack, before.heapStack),
		per(after.goroutines, before.goroutines), before.rss, after.rss, before.heapStack, after.heapStack, before.goroutines, after.goroutines)
	t.Log(g.finish(t))
	if n >= 1000 && per(after.heapStack, before.heapStack) > 64<<10 {
		t.Errorf("heap+stack per idle stream %.0f B, over the 64 KiB budget", per(after.heapStack, before.heapStack))
	}
}

// TestScaleStorm (DW-1.8): 1,000 node changes in 1 s against n streams
// with full netmaps: netmap builds and bytes per client for the
// LOCHNESS_SCALE_TICK BatchTick.
func TestScaleStorm(t *testing.T) {
	if os.Getenv(scaleRole) == "client" {
		runLoadGen(t)
		return
	}
	n := scaleN(t)
	tick := 250 * time.Millisecond
	if v := os.Getenv("LOCHNESS_SCALE_TICK"); v != "" {
		d, err := time.ParseDuration(v)
		check(t, err)
		tick = d
	}
	hubTick := tick
	if tick == 0 {
		hubTick = -1 // HubConfig: negative = no batching
	}
	s := startScaleServer(t, n, 0, core.HubConfig{BatchTick: hubTick})
	g := startLoadGen(t, s, "TestScaleStorm")
	g.expect(t, "ready", 10*time.Minute)
	time.Sleep(3 * time.Second) // the opens' own pushes
	g.expect(t, "mark", time.Minute)
	base := s.svc.HubStats()
	const changes = 1000
	start := time.Now()
	for i := range changes {
		s.svc.NotifyNodeChanged(uint64(i%n + 1))
		time.Sleep(time.Until(start.Add(time.Duration(i+1) * time.Second / changes)))
	}
	issued := time.Since(start)
	// Wait for the pushes to drain: no new netmap written for 2 s.
	last, quiet := s.svc.HubStats().Pushes, time.Now()
	for time.Since(quiet) < 2*time.Second {
		time.Sleep(100 * time.Millisecond)
		if p := s.svc.HubStats().Pushes; p != last {
			last, quiet = p, time.Now()
		}
	}
	st := s.svc.HubStats()
	stats := g.finish(t)
	t.Logf("SCALE storm n=%d tick=%v changes=%d issued_in=%v drained_in=%v builds=%d builds_per_client=%.1f pushes_per_client=%.1f client %s",
		n, tick, changes, issued.Round(time.Millisecond), time.Since(start).Round(time.Millisecond), st.Builds-base.Builds,
		float64(st.Builds-base.Builds)/float64(n), float64(st.Pushes-base.Pushes)/float64(n), stats)
}

func srcCount() string { return cmpOr(os.Getenv("LOCHNESS_SCALE_SRC"), "1") }

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// runLoadGen is the client half: one map stream per key in the keys
// file, at most 64 opening at once, bound to LOCHNESS_SCALE_SRC source
// IPs in turn. It prints "scale: ready" once every stream delivered its
// first netmap, "scale: mark" to start counting, and at stdin EOF
// "scale: stats ..." with the envelopes and bytes received after the mark.
func runLoadGen(t *testing.T) {
	data, err := os.ReadFile(os.Getenv("LOCHNESS_SCALE_KEYS"))
	check(t, err)
	var srvKey keys.MachinePublic
	check(t, srvKey.UnmarshalText([]byte(os.Getenv("LOCHNESS_SCALE_KEY"))))
	src, _ := strconv.Atoi(srcCount())
	url := os.Getenv("LOCHNESS_SCALE_URL")
	var ca []byte // nil: plain HTTP
	if f := os.Getenv("LOCHNESS_SCALE_CA"); f != "" {
		ca, err = os.ReadFile(f)
		check(t, err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	var envelopes, bytes atomic.Int64
	var counting atomic.Bool
	var srcMu sync.Mutex
	srcIPs := map[string]bool{} // local addresses the streams really use
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var ready sync.WaitGroup
	sem := make(chan struct{}, 64)
	for i, l := range lines {
		mt, nt, _ := strings.Cut(l, " ")
		var m key.MachinePrivate
		check(t, m.UnmarshalText([]byte(mt)))
		var nk keys.NodePublic
		check(t, nk.UnmarshalText([]byte(nt)))
		local := &net.TCPAddr{IP: net.IPv4(127, 0, 0, byte(1+i%src))}
		if src > 1 {
			local.IP = net.IPv4(127, 0, 0, byte(2+i%src))
		}
		dialer := &net.Dialer{LocalAddr: local}
		dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			srcMu.Lock()
			srcIPs[c.LocalAddr().(*net.TCPAddr).IP.String()] = true
			srcMu.Unlock()
			return &countConn{Conn: c, n: &bytes, on: &counting}, nil
		}
		conn := control.New(control.Options{Machine: m, Dial: dial})
		check(t, conn.SetTLSRoots(ca))
		cl := conn.Client(url, srvKey)
		ready.Add(1)
		sem <- struct{}{}
		go func() {
			first := true
			err := cl.Map(ctx, wire.MapRequest{DiscoKey: testDisco, NodeKey: nk, Stream: true}, func(*wire.MapResponse) error {
				if first {
					first = false
					<-sem
					ready.Done()
				} else if counting.Load() {
					envelopes.Add(1)
				}
				return nil
			})
			if first {
				fmt.Fprintf(os.Stderr, "stream %d: %v\n", i, err)
				os.Exit(1)
			}
		}()
	}
	ready.Wait()
	fmt.Printf("scale: ready %d\n", len(lines))
	time.Sleep(3 * time.Second)
	counting.Store(true)
	fmt.Println("scale: mark")
	io.Copy(io.Discard, os.Stdin)
	srcMu.Lock()
	nsrc := len(srcIPs)
	srcMu.Unlock()
	fmt.Printf("scale: stats src_ips=%d envelopes_per_client=%.1f bytes_per_client=%.0f\n",
		nsrc, float64(envelopes.Load())/float64(len(lines)), float64(bytes.Load())/float64(len(lines)))
}

// countConn counts the bytes read while on is set.
type countConn struct {
	net.Conn
	n  *atomic.Int64
	on *atomic.Bool
}

func (c *countConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.on.Load() {
		c.n.Add(int64(n))
	}
	return n, err
}
