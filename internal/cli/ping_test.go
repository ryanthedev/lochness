package cli

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
)

// fakeSleep replaces sleep for the test and counts the waits.
func fakeSleep(t *testing.T) *[]time.Duration {
	t.Helper()
	var waits []time.Duration
	old := sleep
	sleep = func(d time.Duration) { waits = append(waits, d) }
	t.Cleanup(func() { sleep = old })
	return &waits
}

var (
	lan2IP   = netip.MustParseAddr("100.64.0.2")
	derpPong = localapi.PingResult{PeerName: "lan2", PeerIP: lan2IP, Kind: localapi.PathDERP, Region: 900, LatencyMS: 40.2}
	udpPong  = localapi.PingResult{PeerName: "lan2", PeerIP: lan2IP, Kind: localapi.PathDirect,
		Addr: netip.MustParseAddrPort("203.0.113.102:41641"), LatencyMS: 0.1}
	lostPong = localapi.PingResult{PeerName: "lan2", PeerIP: lan2IP, Error: "connmgr: no pong from [abc]: context deadline exceeded"}
)

// By default ping sends up to 5 pings a second apart, each waiting 5 s,
// prints each pong as it comes and stops at the first direct one, then
// the summary.
func TestPingUntilDirect(t *testing.T) {
	waits := fakeSleep(t)
	f := &fakeClient{pings: []localapi.PingResult{derpPong, derpPong, udpPong}}
	code, out, errOut := run(f, "ping", "lan2")
	want := "pong from lan2 (100.64.0.2) via derp(900) in 40.2ms\n" +
		"pong from lan2 (100.64.0.2) via derp(900) in 40.2ms\n" +
		"pong from lan2 (100.64.0.2) via direct(203.0.113.102:41641) in 100µs\n" +
		"3 pongs from lan2, round trip min/avg/max 100µs/26.8ms/40.2ms\n"
	if code != 0 || out != want || errOut != "" {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
	if len(f.pinged) != 3 || f.pinged[0] != (localapi.PingRequest{Target: "lan2", TimeoutMS: 5000}) {
		t.Fatalf("requests %+v", f.pinged)
	}
	if len(*waits) != 2 || (*waits)[0] != time.Second {
		t.Fatalf("waits %v", *waits)
	}
}

// --until-direct=false sends every ping; with it, a run whose pongs all
// came through DERP fails after the summary.
func TestPingCountAndDERPOnly(t *testing.T) {
	fakeSleep(t)
	f := &fakeClient{pings: []localapi.PingResult{udpPong, derpPong}}
	code, out, _ := run(f, "ping", "--count", "3", "--timeout", "250ms", "--until-direct=false", "lan2")
	if code != 0 || strings.Count(out, "pong from") != 3 || !strings.HasSuffix(out, "3 pongs from lan2, round trip min/avg/max 100µs/26.8ms/40.2ms\n") {
		t.Fatalf("%d %q", code, out)
	}
	if f.pinged[0].TimeoutMS != 250 {
		t.Fatalf("requests %+v", f.pinged)
	}
	f = &fakeClient{pings: []localapi.PingResult{derpPong}}
	code, out, errOut := run(f, "ping", "--count", "2", "lan2")
	if code != 1 || strings.Count(out, "via derp(900)") != 2 || !strings.Contains(out, "2 pongs") ||
		!strings.Contains(errOut, "lochness ping: no direct path to lan2 yet: every pong came through DERP") {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
}

// A lost pong is a line of its own and the next ping follows at once;
// no pong at all fails.
func TestPingLost(t *testing.T) {
	waits := fakeSleep(t)
	f := &fakeClient{pings: []localapi.PingResult{lostPong, udpPong}}
	code, out, _ := run(f, "ping", "lan2")
	if code != 0 || !strings.HasPrefix(out, "no pong from lan2 (100.64.0.2): connmgr: no pong from [abc]: context deadline exceeded\npong from lan2") || len(*waits) != 0 {
		t.Fatalf("%d %q %v", code, out, *waits)
	}
	noIP := lostPong
	noIP.PeerIP = netip.Addr{}
	f = &fakeClient{pings: []localapi.PingResult{noIP}}
	code, out, errOut := run(f, "ping", "--count", "2", "lan2")
	if code != 1 || strings.Count(out, "no pong from lan2 (-)") != 2 || !strings.Contains(errOut, "lochness ping: no pong from lan2 (-)\n") {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
}

// A target naming no peer, or a daemon that cannot be reached, fails at
// the first ping; bad flags and arguments are usage errors.
func TestPingErrors(t *testing.T) {
	fakeSleep(t)
	f := &fakeClient{pings: []localapi.PingResult{{Error: `"nope": no such peer (lochness status lists the peers)`}}}
	if code, _, errOut := run(f, "ping", "nope"); code != 1 || len(f.pinged) != 1 || !strings.Contains(errOut, "lochness ping: \"nope\": no such peer") {
		t.Fatalf("%d %q", code, errOut)
	}
	f = &fakeClient{pings: []localapi.PingResult{udpPong}, err: errors.New("cannot reach lochnessd")}
	if code, _, errOut := run(f, "ping", "lan2"); code != 1 || !strings.Contains(errOut, "cannot reach lochnessd") {
		t.Fatalf("%d %q", code, errOut)
	}
	for args, msg := range map[string]string{
		"ping":                      "missing NAME",
		"ping a b":                  `unknown argument "b"`,
		"ping --count 0 a":          "--count 0: want at least 1",
		"ping --timeout 0s a":       "--timeout 0s: want 1ms to 1m0s",
		"ping --timeout 2m a":       "--timeout 2m0s: want 1ms to 1m0s",
		"ping --timeout bogus lan2": "invalid value",
	} {
		f := &fakeClient{}
		if code, _, errOut := run(f, strings.Fields(args)...); code != 2 || !strings.Contains(errOut, msg) || f.reached {
			t.Errorf("%s: %d %q", args, code, errOut)
		}
	}
}

// Round trips print to the tenth of a millisecond; unknown is "-".
func TestMsText(t *testing.T) {
	for ms, want := range map[float64]string{0: "-", -1: "-", 0.1: "100µs", 0.15: "200µs", 12.3: "12.3ms", 2000: "2s"} {
		if got := msText(ms); got != want {
			t.Errorf("msText(%v) = %q, want %q", ms, got, want)
		}
	}
}
