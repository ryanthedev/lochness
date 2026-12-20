package e2e

// The Mac side of the iOS heap test (plan 4 Phase 5, make test-ios-heap,
// scripts/ios/heap.sh), skipped unless LOCHNESS_IOS_FIXTURE=1: a server,
// 20 netstack peers and one DERP-only peer, each with a UDP sink on port
// 7 that counts what it gets and echoes every 10th packet back; it writes
// fixtureInfo to LOCHNESS_IOS_FIXTURE_FILE and serves the simulator's
// requests on a loopback control port until POST /quit or its deadline
// (LOCHNESS_IOS_FIXTURE_TIMEOUT, default 20m):
//
//	GET  /stats                          {"received":[per peer]}
//	POST /fakes?n=N                      registers N nodes that never connect; [{"id","ip"}]
//	POST /churn?seconds=S                 every second registers or deletes one extra node (blocks S s)
//	POST /flood?dst=IP&pps=R&seconds=S    the DERP-only peer sends UDP to IP:9 at R/s (blocks S s)
//	POST /quit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/batchconn"
	"github.com/ryanthedev/lochness/internal/platform/poll"
)

// fixtureInfo is what the simulator test reads from the fixture file.
type fixtureInfo struct {
	URL     string   `json:"url"`
	AuthKey string   `json:"auth_key"`
	Control string   `json:"control"` // http://127.0.0.1:port
	Peers   []string `json:"peers"`   // overlay IPv4 of the online peers; the last is DERP-only
}

const (
	fixturePeers = 20 // netstack peers with direct UDP
	sinkPort     = 7
	echoEvery    = 10
)

func TestIOSHeapFixture(t *testing.T) {
	if os.Getenv("LOCHNESS_IOS_FIXTURE") != "1" {
		t.Skip("the iOS heap fixture runs only under scripts/ios/heap.sh (LOCHNESS_IOS_FIXTURE=1)")
	}
	out := os.Getenv("LOCHNESS_IOS_FIXTURE_FILE")
	if out == "" {
		t.Fatal("LOCHNESS_IOS_FIXTURE_FILE is not set")
	}
	timeout := 20 * time.Minute
	if v := os.Getenv("LOCHNESS_IOS_FIXTURE_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		check(t, err)
		timeout = d
	}
	c := Start(t, Options{Listen: func(i int) func(string, uint16) (batchconn.Conn, error) {
		if i == fixturePeers {
			return isolated(i) // DERP-only: its UDP goes nowhere
		}
		return nil
	}})
	for range fixturePeers + 1 {
		c.AddNode()
	}
	info := fixtureInfo{URL: c.URL, AuthKey: c.AuthKey}
	received := make([]atomic.Int64, fixturePeers+1)
	var sinks []net.PacketConn
	for i := range fixturePeers + 1 {
		n := c.Node(i)
		poll.Until(t, 30*time.Second, fmt.Sprintf("fixture node %d Running", i), func() bool {
			st := n.Backend().Status()
			return st.BackendState == "Running" && len(st.Self.Addresses) > 0
		}, nil)
		ip := selfIP(t, n)
		info.Peers = append(info.Peers, ip.String())
		pc, err := n.Net().ListenUDPAddrPort(netip.AddrPortFrom(ip, sinkPort))
		check(t, err)
		sinks = append(sinks, pc)
		go sink(pc, &received[i])
	}
	t.Cleanup(func() {
		for _, pc := range sinks {
			pc.Close()
		}
	})

	quit := make(chan struct{})
	var quitOnce atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("GET /stats", func(w http.ResponseWriter, _ *http.Request) {
		got := make([]int64, len(received))
		for i := range received {
			got[i] = received[i].Load()
		}
		writeJSON(w, map[string]any{"received": got})
	})
	mux.HandleFunc("POST /fakes", func(w http.ResponseWriter, r *http.Request) {
		n, err := strconv.Atoi(r.FormValue("n"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var out []fakeNode
		for range n {
			f, err := registerFake(c)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			out = append(out, f)
		}
		writeJSON(w, out)
	})
	mux.HandleFunc("POST /churn", func(w http.ResponseWriter, r *http.Request) {
		secs, err := strconv.Atoi(r.FormValue("seconds"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		var extra *fakeNode
		steps := 0
		for range secs {
			<-tick.C
			if extra == nil {
				f, err := registerFake(c)
				if err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				extra = &f
			} else {
				if err := c.Server().DeleteNode(r.Context(), extra.ID); err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				extra = nil
			}
			steps++
		}
		if extra != nil {
			if err := c.Server().DeleteNode(r.Context(), extra.ID); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
		writeJSON(w, map[string]int{"steps": steps})
	})
	mux.HandleFunc("POST /flood", func(w http.ResponseWriter, r *http.Request) {
		dst, err := netip.ParseAddr(r.FormValue("dst"))
		pps, err2 := strconv.Atoi(r.FormValue("pps"))
		secs, err3 := strconv.Atoi(r.FormValue("seconds"))
		if err != nil || err2 != nil || err3 != nil || pps < 100 {
			http.Error(w, fmt.Sprint("bad flood request: ", err, err2, err3), http.StatusBadRequest)
			return
		}
		from := c.Node(fixturePeers)
		conn, err := from.Net().DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(dst, 9))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer conn.Close()
		payload := make([]byte, 1000)
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		end := time.Now().Add(time.Duration(secs) * time.Second)
		sent, failed := 0, 0
		for time.Now().Before(end) {
			<-tick.C
			for range pps / 100 {
				if _, err := conn.Write(payload); err != nil {
					failed++
					continue
				}
				sent++
			}
		}
		writeJSON(w, map[string]int{"sent": sent, "failed": failed})
	})
	mux.HandleFunc("POST /quit", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]bool{"ok": true})
		http.NewResponseController(w).Flush() // drop: the client sees a short body; the reply is out before the server closes
		if quitOnce.CompareAndSwap(false, true) {
			close(quit)
		}
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	info.Control = "http://" + ln.Addr().String()

	raw, err := json.Marshal(info)
	check(t, err)
	tmp := filepath.Join(filepath.Dir(out), ".fixture.tmp")
	check(t, os.WriteFile(tmp, raw, 0o600))
	check(t, os.Rename(tmp, out))
	t.Logf("fixture ready: url %s, control %s, %d peers", info.URL, info.Control, len(info.Peers)) // never raw: it holds the auth key
	select {
	case <-quit:
	case <-time.After(timeout):
		t.Errorf("no POST /quit within %v", timeout)
	}
}

// The fixture as heap.sh runs it, but verbose, so every log line it has
// is printed: none carries the auth key the fixture file holds (plan row
// 43). It re-runs this test binary as the fixture and ends it with POST
// /quit.
func TestIOSHeapFixtureLogsNoAuthKey(t *testing.T) {
	if os.Getenv("LOCHNESS_IOS_FIXTURE") == "1" {
		t.Skip("this is the fixture's own run")
	}
	exe, err := os.Executable()
	check(t, err)
	dir := t.TempDir()
	out := filepath.Join(dir, "fixture.json")
	ctx, cancel := context.WithCancel(context.Background())
	var log bytes.Buffer
	cmd := exec.CommandContext(ctx, exe, "-test.run", "^TestIOSHeapFixture$", "-test.v", "-test.timeout", "3m")
	cmd.Env = append(os.Environ(), "LOCHNESS_IOS_FIXTURE=1", "LOCHNESS_IOS_FIXTURE_FILE="+out,
		"LOCHNESS_IOS_FIXTURE_TIMEOUT=2m", "TMPDIR="+dir)
	cmd.Stdout, cmd.Stderr = &log, &log
	check(t, cmd.Start())
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() { cancel(); <-done }) // a failed check kills the fixture and waits for it
	var info fixtureInfo
	poll.Until(t, 2*time.Minute, "the fixture file", func() bool {
		raw, err := os.ReadFile(out)
		return err == nil && json.Unmarshal(raw, &info) == nil
	}, nil)
	if !strings.HasPrefix(info.AuthKey, "lnauth-") {
		t.Fatalf("fixture file auth key %q, want a pre-auth key", info.AuthKey)
	}
	resp, err := http.Post(info.Control+"/quit", "", nil)
	check(t, err)
	resp.Body.Close()
	select {
	case err := <-done:
		done <- err // for the cleanup
		if err != nil {
			t.Fatalf("fixture: %v; its log:\n%s", err, strings.ReplaceAll(log.String(), info.AuthKey, "<the auth key>"))
		}
	case <-time.After(2 * time.Minute):
		t.Fatal("the fixture did not end after POST /quit")
	}
	text := log.String()
	if !strings.Contains(text, "fixture ready: url "+info.URL) {
		t.Fatalf("no ready line in the fixture's log:\n%s", strings.ReplaceAll(text, info.AuthKey, "<the auth key>"))
	}
	if n := strings.Count(text, info.AuthKey); n > 0 {
		t.Fatalf("the fixture's verbose log carries the auth key %d times:\n%s", n, strings.ReplaceAll(text, info.AuthKey, "<the auth key>"))
	}
}

// sink counts the datagrams pc gets and echoes every echoEvery-th one.
func sink(pc net.PacketConn, n *atomic.Int64) {
	buf := make([]byte, 2048)
	for {
		size, from, err := pc.ReadFrom(buf)
		if err != nil {
			return // closed at the fixture's end
		}
		if n.Add(1)%echoEvery == 0 {
			pc.WriteTo(buf[:size], from) // drop: a lost echo is what the simulator side measures
		}
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v) // drop: the client sees a short body
}
