package derprelay

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"tailscale.com/derp/derpserver"
	"testing"
	"time"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
)

// lines returns the logged lines that start with prefix.
func (e *env) lines(prefix string) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []string
	for l := range strings.SplitSeq(e.logs.String(), "\n") {
		if strings.HasPrefix(l, prefix) {
			out = append(out, l)
		}
	}
	return out
}

const lostPrefix = "derprelay: mesh connection lost: "

// recvCause matches a Recv failure's cause: its text depends on which end
// of the pipe notices first (io.ErrClosedPipe, or EOF when the server end
// closes first).
var recvCause = regexp.MustCompile(`^derp\.Recv: (EOF|io: read/write on closed pipe)$`)

// linesMatch compares got with want line by line; a want line holding
// "<recv>" accepts any Recv cause in its place.
func linesMatch(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range want {
		before, after, isRecv := strings.Cut(want[i], "<recv>")
		if !isRecv {
			if got[i] != want[i] {
				return false
			}
			continue
		}
		cause, found := strings.CutPrefix(got[i], before)
		cause, found2 := strings.CutSuffix(cause, after)
		if !found || !found2 || !recvCause.MatchString(cause) {
			return false
		}
	}
	return true
}

func matchLines(t *testing.T, got, want []string) {
	t.Helper()
	if !linesMatch(got, want) {
		t.Fatalf("lines\n%q\nwant\n%q", got, want)
	}
}

// A mesh connection whose Recv fails logs the Recv error and the attempt;
// the reconnect that follows logs the recovery once it has stayed up
// meshStable, not before: one outage is exactly a lost line, then a
// recovered line.
func TestP5_DW_9_1_RecvFailureLogged(t *testing.T) {
	clk := useMeshClock(t)
	p := usePipes(t, func(int) (bool, error) { return false, nil })
	e := newEnv(t)
	clk.expect(t, meshStable) // up
	p.last().Close()          // the mesh client's Recv fails
	clk.retry(t)
	clk.expect(t, meshStable) // up again
	clk.Advance(meshStable - time.Nanosecond)
	matchLines(t, e.lines("derprelay: mesh"), []string{
		lostPrefix + "<recv>; reconnecting (attempt 1, 0 evictions pending)",
	})
	clk.Advance(time.Nanosecond)
	waitUntil(t, "the recovery line", func() bool { return e.logged("derprelay: mesh client: recovered after 1 failures") })
	matchLines(t, e.lines("derprelay: mesh"), []string{
		lostPrefix + "<recv>; reconnecting (attempt 1, 0 evictions pending)",
		"derprelay: mesh client: recovered after 1 failures",
	})
}

// A link that connects and dies at once, every cycle, for 60 s is one
// outage: lost lines at attempts 1, 2, 4, ..., 512 and no recovered line,
// then one recovered line once a connection stays up meshStable; the next
// loss starts at attempt 1 again.
func TestMeshFlapLogsBounded(t *testing.T) {
	const cycles = 600 // 600 * meshRetry = 60 s
	clk := useMeshClock(t)
	p := usePipes(t, func(int) (bool, error) { return false, nil })
	e := newEnv(t)
	clk.expect(t, meshStable)
	start := clk.Now()
	for range cycles {
		p.last().Close() // dies right after connecting
		clk.retry(t)
		clk.expect(t, meshStable)
	}
	if got := clk.Now().Sub(start); got != 60*time.Second {
		t.Fatalf("flapped for %v, want 60s", got)
	}
	var want []string
	for n := 1; n <= cycles; n *= 2 {
		want = append(want, fmt.Sprintf("%s<recv>; reconnecting (attempt %d, 0 evictions pending)", lostPrefix, n))
	}
	matchLines(t, e.lines("derprelay: mesh"), want) // 10 lines, no recovered
	clk.Advance(meshStable)                         // the link holds
	want = append(want, fmt.Sprintf("derprelay: mesh client: recovered after %d failures", cycles))
	waitUntil(t, "the recovery line", func() bool { return len(e.lines("derprelay: mesh")) == len(want) })
	matchLines(t, e.lines("derprelay: mesh"), want)
	p.last().Close() // a new outage
	clk.retry(t)
	clk.expect(t, meshStable)
	want = append(want, lostPrefix+"<recv>; reconnecting (attempt 1, 0 evictions pending)")
	matchLines(t, e.lines("derprelay: mesh"), want)
}

// The stability window of a connection with no outage before it logs
// nothing.
func TestMeshStableWithoutOutageLogsNothing(t *testing.T) {
	clk := useMeshClock(t)
	e := newEnv(t)
	clk.expect(t, meshStable)
	clk.Advance(meshStable)
	e.relay.Close()
	clk.expect(t, meshRetry) // Close ended the connection; nothing waits on it
	if got := e.lines("derprelay: mesh"); len(got) != 0 {
		t.Fatalf("lines %q, want none", got)
	}
}

// A failed ClosePeer logs the key, the cause and how many keys went back
// to pending; they are still sent on the next connection.
func TestP5_DW_9_1_ClosePeerFailureLogged(t *testing.T) {
	clk := useMeshClock(t)
	p := usePipes(t, func(int) (bool, error) { return false, nil })
	e := newEnv(t)
	clk.expect(t, meshStable)
	k1, k2 := key.NewNode(), key.NewNode()
	c1, c2 := e.mustDial(t, k1), e.mustDial(t, k2)
	p.last().failWrites.Store(true)
	e.relay.mu.Lock() // both keys go out in one batch
	e.relay.pending[k1.Public()] = struct{}{}
	e.relay.pending[k2.Public()] = struct{}{}
	e.relay.mu.Unlock()
	e.relay.Evict(tskey.FromNode(k1.Public()))
	clk.retry(t)
	clk.expect(t, meshStable)
	for _, c := range []interface {
		WaitClosed(time.Duration) (time.Duration, error)
	}{c1, c2} {
		if _, err := c.WaitClosed(5 * time.Second); err != nil {
			t.Fatalf("eviction lost after a failed ClosePeer: %v", err)
		}
	}
	got := e.lines(lostPrefix)
	if len(got) != 1 {
		t.Fatalf("lost lines %q, want 1", got)
	}
	re := regexp.MustCompile(`^` + regexp.QuoteMeta(lostPrefix) +
		`ClosePeer (\[[^\]]+\]): write fault \(2 keys re-queued\); reconnecting \(attempt 1, 2 evictions pending\)$`)
	m := re.FindStringSubmatch(got[0])
	if m == nil {
		t.Fatalf("line %q does not match %v", got[0], re)
	}
	if m[1] != k1.Public().ShortString() && m[1] != k2.Public().ShortString() {
		t.Fatalf("line names %s, neither evicted key", m[1])
	}
	clk.Advance(meshStable)
	waitUntil(t, "the recovery line", func() bool { return e.logged("derprelay: mesh client: recovered after 1 failures") })
}

// One outage (the connection lost, then failed reconnects) logs at
// attempts 1, 2, 4, 8, ... and then its recovery once; the next outage
// starts at attempt 1 again.
func TestP5_DW_9_1_ReconnectsThrottled(t *testing.T) {
	clk := useMeshClock(t)
	p := usePipes(t, func(n int) (bool, error) {
		if n >= 2 && n <= 10 {
			return false, errors.New("no pipe")
		}
		return false, nil
	})
	e := newEnv(t)
	clk.expect(t, meshStable)
	p.last().Close()
	for range 10 { // 9 failed reconnects, then a working one
		clk.retry(t)
	}
	clk.expect(t, meshStable)
	clk.Advance(meshStable)
	waitUntil(t, "the recovery line", func() bool { return e.logged("recovered after 10 failures") })
	matchLines(t, e.lines("derprelay: mesh"), []string{
		lostPrefix + "<recv>; reconnecting (attempt 1, 0 evictions pending)",
		lostPrefix + "connecting: no pipe; reconnecting (attempt 2, 0 evictions pending)",
		lostPrefix + "connecting: no pipe; reconnecting (attempt 4, 0 evictions pending)",
		lostPrefix + "connecting: no pipe; reconnecting (attempt 8, 0 evictions pending)",
		"derprelay: mesh client: recovered after 10 failures",
	})
	p.last().Close() // a new outage
	clk.retry(t)
	clk.expect(t, meshStable)
	clk.Advance(meshStable)
	waitUntil(t, "the second recovery", func() bool { return len(e.lines("derprelay: mesh client: recovered")) == 2 })
	if got := e.lines(lostPrefix); len(got) != 5 || !strings.Contains(got[4], "(attempt 1,") {
		t.Fatalf("second outage lines %q, want a 5th at attempt 1", got)
	}
}

// Close is not an outage: the mesh client logs nothing as the relay shuts
// down.
func TestP5_DW_9_1_CloseLogsNoLoss(t *testing.T) {
	e := newEnv(t)
	e.relay.Close()
	time.Sleep(2 * meshRetry)
	if got := e.lines("derprelay: mesh"); len(got) != 0 {
		t.Fatalf("Close logged %q", got)
	}
}

// shortRecheck makes relays created by this test time their rechecks out
// after d.
func shortRecheck(t *testing.T, d time.Duration) {
	saved := recheckTimeout
	recheckTimeout = d
	t.Cleanup(func() { recheckTimeout = saved })
}

// A recheck whose Admit answers only after its timeout (here: true, late)
// is a timeout: logged as such, and the key is evicted.
func TestP5_DW_9_2_RecheckTimeout(t *testing.T) {
	shortRecheck(t, 50*time.Millisecond)
	e := newEnv(t)
	k := key.NewNode()
	kp := tskey.FromNode(k.Public())
	e.setHold(func(ctx context.Context, got keys.NodePublic) {
		if got == kp && e.askedFor(kp) == 2 {
			<-ctx.Done() // the answer (true) comes too late
		}
	})
	c := e.mustDial(t, k)
	if _, err := c.WaitClosed(5 * time.Second); err != nil {
		t.Fatalf("connection kept after a timed-out recheck: %v", err)
	}
	want := fmt.Sprintf("derprelay: admission recheck of %s timed out after 50ms; evicting", k.Public().ShortString())
	if got := e.lines("derprelay: admission recheck"); !slices.Equal(got, []string{want}) {
		t.Fatalf("lines %q, want %q", got, want)
	}
	if e.logged("no longer admitted") {
		t.Fatal("a timeout was logged as a refusal")
	}
}

// Close during a recheck: the late answer (false here) neither logs nor
// evicts.
func TestP5_DW_9_2_CloseDuringRecheck(t *testing.T) {
	e := newEnv(t)
	k := key.NewNode()
	kp := tskey.FromNode(k.Public())
	inRecheck := make(chan struct{})
	e.setHold(func(ctx context.Context, got keys.NodePublic) {
		if got == kp && e.askedFor(kp) == 2 {
			e.allow(k, false) // the recheck will answer false...
			close(inRecheck)
			<-ctx.Done() // ...once Close ends it
		}
	})
	e.mustDial(t, k)
	<-inRecheck
	e.relay.Close()
	if e.logged("admission recheck") || e.logged("no longer admitted") {
		t.Fatalf("Close during a recheck logged:\n%s", e.logs.String())
	}
	e.relay.mu.Lock()
	defer e.relay.mu.Unlock()
	if len(e.relay.pending) != 0 {
		t.Fatalf("%d evictions queued by a recheck ended by Close", len(e.relay.pending))
	}
}

// A refused recheck still logs the refusal (not a timeout) and evicts.
func TestRecheckRefusalLogged(t *testing.T) {
	e := newEnv(t)
	k := key.NewNode()
	kp := tskey.FromNode(k.Public())
	e.setHold(func(_ context.Context, got keys.NodePublic) {
		if got == kp && e.askedFor(kp) == 1 {
			e.allow(k, false) // admitted at the handshake, refused at the recheck
		}
	})
	e.allow(k, true)
	c, _ := e.dial(t, k) // the recheck may close it before Admitted reads the verdict
	if _, err := c.WaitClosed(5 * time.Second); err != nil {
		t.Fatalf("refused key kept: %v", err)
	}
	waitUntil(t, "the refusal line", func() bool {
		return e.logged(fmt.Sprintf("derprelay: %s is no longer admitted; closing its connections", k.Public().ShortString()))
	})
	if e.logged("admission recheck") {
		t.Fatal("a refusal was logged as a timeout")
	}
}

// hijack hijacks a fresh pipe through the relay's trackingWriter.
func hijack(t *testing.T, r *Relay) error {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	_, _, err := (&trackingWriter{fakeHijacker{conn: a}, r}).Hijack()
	return err
}

// Hijack's refusals of a relay that filled up after Handler's check are
// counted in Stats.Full and logged with the cap and the remote address,
// at refusals 1, 2, 4, ...
func TestP5_DW_9_4_HijackFullCountedAndLogged(t *testing.T) {
	e := newEnvOpts(t, Options{Key: key.NewNode(), MaxConns: 1})
	if err := hijack(t, e.relay); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if err := hijack(t, e.relay); !errors.Is(err, errFull) {
			t.Fatalf("hijack beyond MaxConns: %v", err)
		}
	}
	if st := e.relay.Stats(); st != (Stats{Full: 5}) {
		t.Fatalf("Stats %+v, want Full 5", st)
	}
	want := []string{
		"derprelay: refused a DERP connection from pipe: 1 open, the cap (refusal 1)",
		"derprelay: refused a DERP connection from pipe: 1 open, the cap (refusal 2)",
		"derprelay: refused a DERP connection from pipe: 1 open, the cap (refusal 4)",
	}
	if got := e.lines("derprelay: refused a DERP"); !slices.Equal(got, want) {
		t.Fatalf("lines %q, want %q", got, want)
	}
}

// Hijack's refusal of a relay closed after Handler's check is counted in
// Stats.Closed and logged.
func TestP5_DW_9_4_HijackClosedCountedAndLogged(t *testing.T) {
	e := newEnv(t)
	e.relay.Close()
	if err := hijack(t, e.relay); !errors.Is(err, errClosed) {
		t.Fatalf("hijack after Close: %v", err)
	}
	if st := e.relay.Stats(); st != (Stats{Closed: 1}) {
		t.Fatalf("Stats %+v, want Closed 1", st)
	}
	want := []string{"derprelay: refused a DERP connection from pipe: the relay is closed (refusal 1)"}
	if got := e.lines("derprelay: refused a DERP"); !slices.Equal(got, want) {
		t.Fatalf("lines %q, want %q", got, want)
	}
}

// Handler's own refusals are counted, not logged; Stats read zero before
// any traffic.
func TestP5_DW_9_4_HandlerStats(t *testing.T) {
	e := newEnvOpts(t, Options{Key: key.NewNode(), MaxConns: 1})
	if st := e.relay.Stats(); st != (Stats{}) {
		t.Fatalf("Stats before traffic %+v", st)
	}
	serve := func(upgrade string) int {
		req := httptest.NewRequest("GET", "/derp", nil)
		if upgrade != "" {
			req.Header.Set("Upgrade", upgrade)
		}
		rec := httptest.NewRecorder()
		e.relay.Handler().ServeHTTP(rec, req)
		return rec.Code
	}
	if code := serve(""); code != http.StatusUpgradeRequired {
		t.Fatalf("plain GET: %d", code)
	}
	if code := serve("websocket"); code != http.StatusUpgradeRequired {
		t.Fatalf("websocket: %d", code)
	}
	if err := hijack(t, e.relay); err != nil { // fills the relay
		t.Fatal(err)
	}
	if code := serve("DERP"); code != http.StatusServiceUnavailable {
		t.Fatalf("full: %d", code)
	}
	e.relay.Close()
	if code := serve("DERP"); code != http.StatusServiceUnavailable {
		t.Fatalf("closed: %d", code)
	}
	if st := e.relay.Stats(); st != (Stats{Full: 1, Closed: 1, BadUpgrade: 2}) {
		t.Fatalf("Stats %+v, want Full 1, Closed 1, BadUpgrade 2", st)
	}
	if got := e.lines("derprelay: refused"); len(got) != 0 {
		t.Fatalf("Handler refusals logged %q", got)
	}
}

// Each refusal reason has its own throttle: a closed relay's first
// refusal is logged even after full refusals.
func TestP5_DW_9_4_HijackReasonsThrottledApart(t *testing.T) {
	e := newEnvOpts(t, Options{Key: key.NewNode(), MaxConns: 1})
	if err := hijack(t, e.relay); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := hijack(t, e.relay); !errors.Is(err, errFull) {
			t.Fatalf("hijack beyond MaxConns: %v", err)
		}
	}
	e.relay.Close()
	if err := hijack(t, e.relay); !errors.Is(err, errClosed) {
		t.Fatalf("hijack after Close: %v", err)
	}
	if st := e.relay.Stats(); st != (Stats{Full: 2, Closed: 1}) {
		t.Fatalf("Stats %+v, want Full 2, Closed 1", st)
	}
	want := []string{
		"derprelay: refused a DERP connection from pipe: 1 open, the cap (refusal 1)",
		"derprelay: refused a DERP connection from pipe: 1 open, the cap (refusal 2)",
		"derprelay: refused a DERP connection from pipe: the relay is closed (refusal 1)",
	}
	if got := e.lines("derprelay: refused a DERP"); !slices.Equal(got, want) {
		t.Fatalf("lines %q, want %q", got, want)
	}
}

func TestMatchLines(t *testing.T) {
	want := []string{"a <recv>; b", "plain"}
	for _, got := range [][]string{
		{"a derp.Recv: EOF; b", "plain"},
		{"a derp.Recv: io: read/write on closed pipe; b", "plain"},
	} {
		if !linesMatch(got, want) {
			t.Errorf("linesMatch refused %q", got)
		}
	}
	for _, bad := range [][]string{
		{"a derp.Recv: other; b", "plain"},
		{"x derp.Recv: EOF; b", "plain"},
		{"a derp.Recv: EOF; c", "plain"},
		{"a derp.Recv: EOF; b", "other"},
		{"a derp.Recv: EOF; b"},
	} {
		if linesMatch(bad, want) {
			t.Errorf("linesMatch accepted %q", bad)
		}
	}
}

// DW-2.8: upstream derpserver's logger is limited per format: a peer
// flapping 10 times a second for 60 s, each flap one line of each of two
// formats, leaves at most one line per format per upstreamLogPeriod after
// the first (7 per format in 60 s; the bound docs/errors-and-logging.md
// section 5 records), the later ones counting what they held back. Our
// own derprelay lines are not limited by it.
func TestP3_DW_2_8_UpstreamLinesBounded(t *testing.T) {
	clk := useMeshClock(t)
	var upstream func(string, ...any)
	saved := newDERPServer
	newDERPServer = func(k key.NodePrivate, logf func(string, ...any)) *derpserver.Server {
		upstream = logf
		return saved(k, logf)
	}
	t.Cleanup(func() { newDERPServer = saved })
	e := newEnv(t)
	clk.expect(t, meshStable)
	before := len(e.lines("")) - 1 // the last element is the "" after the final newline
	for i := range 600 {
		upstream("mesh: lost %s", "peer")
		upstream("derp client %s: sender failed: %v", "mesh", i)
		clk.Advance(100 * time.Millisecond)
	}
	got := e.lines("")[before:]
	var lost, sender int
	for _, l := range got {
		switch {
		case strings.HasPrefix(l, "mesh: lost peer"):
			lost++
		case strings.HasPrefix(l, "derp client mesh: sender failed"):
			sender++
		}
	}
	if lost != 6 || sender != 6 || !strings.Contains(strings.Join(got, "\n"), "(99 similar lines suppressed)") {
		t.Fatalf("%d lost and %d sender lines, want 6 each: %q", lost, sender, got)
	}
}
