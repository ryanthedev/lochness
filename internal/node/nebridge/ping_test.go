package nebridge

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// Ping (lc_ping): a target naming no peer answers the core's no-such-peer
// error; a known peer that never answers (its only path is a relay
// nobody listens at) answers its name and overlay address with the timeout's
// error; a stop ends a ping in flight; an empty or over-long target, a
// negative timeout or an unknown handle is refused; a tunnel that did not
// build says so. Every answer carries "v":1 and PingResult's fields.
func TestPing(t *testing.T) {
	f := newFakeServer(t)
	exit := peer9(9, "exit")
	exit.DiscoKey = keys.DiscoPublicFromRaw32([32]byte{9})
	exit.HomeDERP = 900
	// A relay nobody listens at: the ping goes through the relay client,
	// and no pong ever comes.
	relay := wire.DERPMap{Regions: map[int]wire.DERPRegion{900: {ID: 900, Code: "test", Nodes: []wire.DERPNode{{
		Name: "900a", HostName: "relay.test", IPv4: netip.MustParseAddr("127.0.0.1"), Scheme: "http", Port: 1,
		PublicKey: keys.NodePublicFromRaw32([32]byte{7})}}}}}
	f.set(func(f *fakeServer) { f.dns, f.peers, f.derpMap = dns9(svc9), []wire.Node{exit}, relay })
	b, _, _ := testBridge(t, Options{})
	h := startT(t, b, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)
	waitStatus(t, b, h, "Running with the peer", func(st status) bool { return running(st) && len(st.Peers) == 1 })

	ping := func(target string, ms int64) pingAnswer {
		t.Helper()
		js, err := b.Ping(h, target, ms)
		if err != nil {
			t.Fatalf("Ping(%q, %d): %v", target, ms, err)
		}
		if !strings.HasPrefix(string(js), `{"v":1,`) {
			t.Fatalf("Ping(%q) = %s, want v 1 first", target, js)
		}
		var a pingAnswer
		if err := json.Unmarshal(js, &a); err != nil {
			t.Fatalf("Ping(%q) = %s: %v", target, js, err)
		}
		return a
	}

	if a := ping("nobody", 50); a.PeerName != "" || !strings.Contains(a.Error, "no such peer") {
		t.Fatalf("ping of an unknown peer = %+v", a)
	}
	want := netip.MustParseAddr("100.64.0.9")
	for _, target := range []string{"exit", "EXIT.lochness.internal.", "100.64.0.9"} {
		start := time.Now()
		a := ping(target, 50)
		if a.PeerName != "exit" || a.PeerIP != want || a.Kind != "" || a.LatencyMS != 0 || !strings.Contains(a.Error, "deadline exceeded") {
			t.Fatalf("ping of %q with no pong = %+v", target, a)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("a 50 ms ping took %v", d)
		}
	}

	for _, c := range []struct {
		target string
		ms     int64
	}{{"", 0}, {strings.Repeat("a", MaxNameBytes+1), 0}, {"exit", -1}} {
		if _, err := b.Ping(h, c.target, c.ms); Code(err) != CodeInvalid {
			t.Errorf("Ping(%d-byte target, %d) = %v, want ErrInvalid", len(c.target), c.ms, err)
		}
	}
	if _, err := b.Ping(h+100, "exit", 0); Code(err) != CodeNoHandle {
		t.Errorf("Ping on no handle = %v", err)
	}

	// A stop ends a ping waiting out a minute.
	done := make(chan pingAnswer, 1)
	go func() {
		js, _ := b.Ping(h, "exit", localapi.MaxPingTimeout.Milliseconds())
		var a pingAnswer
		json.Unmarshal(js, &a) // drop: an empty answer fails the check below
		done <- a
	}()
	time.Sleep(50 * time.Millisecond)
	if err := b.Stop(h); err != nil {
		t.Fatal(err)
	}
	select {
	case a := <-done:
		if a.PeerName != "exit" || a.Error == "" {
			t.Fatalf("ping ended by a stop = %+v", a)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a stop did not end the ping in flight")
	}

	tn := newTunnel(&testHost{}, Options{}, poolTuning{}, 1, Config{})
	if js := string(tn.ping("exit", time.Second)); js != `{"v":1,"error":"the tunnel did not start (see its status)"}` {
		t.Fatalf("ping before a node: %s", js)
	}
}

// pingTimeout: 0 is the default wait, a positive one is its milliseconds,
// capped at the maximum.
func TestPingTimeout(t *testing.T) {
	for ms, want := range map[int64]time.Duration{
		0:                         localapi.DefaultPingTimeout,
		250:                       250 * time.Millisecond,
		61_000:                    localapi.MaxPingTimeout,
		9_223_372_036_854_775_807: localapi.MaxPingTimeout,
	} {
		if got := pingTimeout(ms); got != want {
			t.Errorf("pingTimeout(%d) = %v, want %v", ms, got, want)
		}
	}
}
