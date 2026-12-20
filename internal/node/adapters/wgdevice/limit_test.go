package wgdevice

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/platform/poll"
)

// wireguard-go formats as its device package writes them.
const (
	fmtSendData      = "%v - Failed to send data packets: %v"
	fmtInitiation    = "%v - Received handshake initiation"
	fmtSendResponse  = "%v - Failed to send handshake response: %v"
	fmtDecodeInit    = "Failed to decode initiation message"
	fmtKeepalive     = "%v - Sending keepalive packet"
	fmtRoutineFormat = "Routine: decryption worker %d - started"
	// Spelled out, not the production constants, so a typo there fails.
	wgResponse          = "%v - Received handshake response"
	wgGiveUp            = "%s - Handshake did not complete after %d attempts, giving up"
	wgInvalidInitiation = "Received invalid initiation message from %s"
	wgInvalidResponse   = "Received invalid response message from %s"
)

// fakePeer prints as wireguard-go's *Peer does.
type fakePeer string

func (p fakePeer) String() string { return "peer(" + string(p) + "…" + string(p) + ")" }

var errSend = errors.New("sendmsg: network is unreachable")

// linesWith are the recorded lines containing sub.
func linesWith(r *logtest.Recorder, sub string) []string {
	var out []string
	for _, l := range r.Lines() {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return out
}

func allPrefixed(t *testing.T, r *logtest.Recorder) {
	t.Helper()
	for _, l := range r.Lines() {
		if !strings.HasPrefix(l, "wireguard: ") {
			t.Fatalf("line without the wireguard prefix: %q", l)
		}
	}
}

// DW-12.3: two peers failing at once each get their own powers-of-two
// run; a handshake response from A recovers A only, logging the run's
// length, and A's next failure logs as count 1 again.
func TestP5_DW_12_3_PerPeerRecovering(t *testing.T) {
	var logs logtest.Recorder
	l := newLimiter(logs.Logf)
	a, b := fakePeer("AAAA"), fakePeer("BBBB")
	for range 1000 {
		l.errorf(fmtSendData, a, errSend)
		l.errorf(fmtSendData, b, errSend)
	}
	for _, p := range []fakePeer{a, b} {
		got := linesWith(&logs, p.String())
		if len(got) > 11 || len(got) != 10 {
			t.Fatalf("%s: %d lines, want 10 (at most 11): %q", p, len(got), got)
		}
		if want := "wireguard: " + p.String() + " - Failed to send data packets: " + errSend.Error() + " (failure 512)"; got[9] != want {
			t.Fatalf("last line %q, want %q", got[9], want)
		}
	}
	l.verbosef(wgResponse, a)
	if got, want := linesWith(&logs, "recovered"), []string{"wireguard: peer(AAAA…AAAA): recovered after 1000 failures (Failed to send data packets)"}; !slices.Equal(got, want) {
		t.Fatalf("recovery %q, want %q", got, want)
	}
	l.errorf(fmtSendData, a, errSend)
	for range 24 {
		l.errorf(fmtSendData, b, errSend)
	}
	all := logs.Lines()
	if got := all[len(all)-2:]; got[0] != "wireguard: peer(AAAA…AAAA) - Failed to send data packets: "+errSend.Error()+" (failure 1)" ||
		got[1] != "wireguard: peer(BBBB…BBBB) - Failed to send data packets: "+errSend.Error()+" (failure 1024)" {
		t.Fatalf("after recovery: %q", got)
	}
	l.verbosef(wgResponse, a) // one failure since
	l.verbosef(wgResponse, a) // none: nothing to say
	if got := linesWith(&logs, "recovered"); len(got) != 2 || !strings.Contains(got[1], "recovered after 1 failures") {
		t.Fatalf("recoveries %q", got)
	}
	allPrefixed(t, &logs)
}

// DW-12.3: a received handshake initiation is no recovery signal, so a
// peer whose response send keeps failing stays throttled.
func TestP5_DW_12_3_InitiationNeverResets(t *testing.T) {
	var logs logtest.Recorder
	l := newLimiter(logs.Logf)
	c := fakePeer("CCCC")
	for range 100 {
		l.verbosef(fmtInitiation, c)
		l.errorf(fmtSendResponse, c, errSend)
	}
	if n := len(logs.Lines()); n > 8 || n != 7 {
		t.Fatalf("%d lines, want 7 (at most 8): %q", n, logs.Lines())
	}
	allPrefixed(t, &logs)
}

// DW-12.3: a peerless (attacker-reachable) failure is cumulative: no
// handshake response resets it.
func TestP5_DW_12_3_PeerlessCumulative(t *testing.T) {
	var logs logtest.Recorder
	l := newLimiter(logs.Logf)
	for i := range 1000 {
		l.errorf(fmtDecodeInit)
		if i%10 == 0 {
			l.verbosef(wgResponse, fakePeer("DDDD"))
		}
		l.verbosef(wgInvalidInitiation, "192.0.2.7:41641")
	}
	if got := linesWith(&logs, fmtDecodeInit); len(got) > 11 || len(got) != 10 || !strings.HasSuffix(got[9], "(failure 512)") {
		t.Fatalf("decode lines %q", got)
	}
	if got := linesWith(&logs, "Received invalid initiation message from"); len(got) != 10 || got[0] != "wireguard: Received invalid initiation message from 192.0.2.7:41641 (failure 1)" {
		t.Fatalf("invalid-initiation lines %q", got)
	}
	if got := linesWith(&logs, "recovered"); len(got) != 0 {
		t.Fatalf("recovered %q", got)
	}
}

// DW-12.3: of wireguard-go's Verbosef lines only the handshake give-up and
// the invalid-message lines reach Logf (throttled, prefixed); the rest is
// discarded, and a response line with no peer does nothing.
func TestP5_DW_12_3_Verbosef(t *testing.T) {
	var logs logtest.Recorder
	l := newLimiter(logs.Logf)
	a := fakePeer("AAAA")
	l.verbosef(fmtKeepalive, a)
	l.verbosef(fmtRoutineFormat, 3)
	l.verbosef(fmtInitiation, a)
	verbosef := l.verbosef // a func value: vet would flag the missing argument
	verbosef(wgResponse)
	l.verbosef(wgGiveUp, a, 20)
	l.verbosef(wgInvalidResponse, "192.0.2.8:41641")
	want := []string{
		"wireguard: peer(AAAA…AAAA) - Handshake did not complete after 20 attempts, giving up (failure 1)",
		"wireguard: Received invalid response message from 192.0.2.8:41641 (failure 1)",
	}
	if got := logs.Lines(); !slices.Equal(got, want) {
		t.Fatalf("logs %q, want %q", got, want)
	}
	l.verbosef(wgResponse, a) // the give-up was a's: it recovers
	if got := linesWith(&logs, "recovered"); !slices.Equal(got, []string{"wireguard: peer(AAAA…AAAA): recovered after 1 failures (Handshake did not complete after %d attempts, giving up)"}) {
		t.Fatalf("recovery %q", got)
	}
}

// Past maxLimitPeers peers, a new peer's failures share their format's
// peerless run (and so never recover), while peers that already have
// entries keep them.
func TestP5_DW_12_3_PeerCap(t *testing.T) {
	var logs logtest.Recorder
	l := newLimiter(logs.Logf)
	for i := range maxLimitPeers {
		l.errorf(fmtSendData, fakePeer(fmt.Sprint(i)), errSend)
	}
	extra := fakePeer("over")
	l.errorf(fmtSendData, extra, errSend)
	l.errorf(fmtSendData, fakePeer("other"), errSend)
	if len(l.peers) != maxLimitPeers || l.peerless[fmtSendData].Total() != 2 {
		t.Fatalf("%d peers, %d peerless", len(l.peers), l.peerless[fmtSendData].Total())
	}
	l.errorf(fmtSendData, fakePeer("0"), errSend) // has its entry: run 2
	if got := logs.Lines(); !strings.HasSuffix(got[len(got)-1], "(failure 2)") || !strings.Contains(got[len(got)-1], "peer(0…0)") {
		t.Fatalf("capped peer's entry lost: %q", got[len(got)-1])
	}
	n := len(logs.Lines())
	l.verbosef(wgResponse, extra)
	if len(logs.Lines()) != n {
		t.Fatalf("a peer past the cap recovered: %q", logs.Lines()[n:])
	}
}

// The device hands wireguard-go the limiter for both log funcs, and keeps
// it across netstack re-creation (a run does not restart with the device).
func TestP5_DW_12_3_DeviceWiring(t *testing.T) {
	var logs logtest.Recorder
	h := newHarness(t, Options{TUN: Userspace, Logf: logs.Logf})
	cfg := cfgWith()
	if err := h.dev.Apply(bg, cfg); err != nil {
		t.Fatal(err)
	}
	first := h.last().logger
	first.Errorf(fmtSendData, fakePeer("AAAA"), errSend)
	first.Verbosef(fmtKeepalive, fakePeer("AAAA"))
	cfg.Addresses = []netip.Prefix{netip.MustParsePrefix("100.64.0.99/32")}
	if err := h.dev.Apply(bg, cfg); err != nil {
		t.Fatal(err)
	}
	if h.last().logger == first {
		t.Fatal("netstack not re-created")
	}
	h.last().logger.Errorf(fmtSendData, fakePeer("AAAA"), errSend)
	h.last().logger.Verbosef(wgGiveUp, fakePeer("BBBB"), 20)
	got := logs.Lines()
	if len(got) != 3 || !strings.HasSuffix(got[1], "(failure 2)") || !strings.Contains(got[2], "giving up") {
		t.Fatalf("logs %q", got)
	}
}

// The recovery signal matches what a real wireguard-go device logs: on a
// real handshake, the initiator recovers a failure counted against the
// peer's name as wireguard-go prints it.
func TestP5_DW_12_3_RealHandshakeRecovers(t *testing.T) {
	var logs logtest.Recorder
	a := newMeshNodeLog(t, logs.Logf, "100.64.0.1/32")
	b := newMeshNode(t, "100.64.0.2/32")
	raw := b.key.Public().Raw32()
	b64 := base64.StdEncoding.EncodeToString(raw[:])
	name := "peer(" + b64[0:4] + "…" + b64[39:43] + ")"
	a.dev.log.errorf(fmtSendData, name, errSend)
	connect(a, b)
	a.mustPing(b.addr(0))
	want := "wireguard: " + name + ": recovered after 1 failures (Failed to send data packets)"
	poll.Until(t, 5*time.Second, "the recovery line", func() bool { return logs.Has(want) },
		func() string { return fmt.Sprint(logs.Lines()) })
}
