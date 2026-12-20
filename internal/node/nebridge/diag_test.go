package nebridge

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
)

// The device bring-up diagnostics in bridge (fd_scan_ok, utun_name,
// fd_changes, default_interface) appear in Status and change as the host
// attaches a utun, re-applies with a new fd and reports a path.
func TestP4_DW_7_3_Diagnostics(t *testing.T) {
	newFakeServer(t)
	clk := clock.NewFake(time.Unix(1_700_000_000, 0))
	b, host, tuns := testBridge(t, Options{Clock: clk})
	host.hold.Store(true)
	h := startT(t, b, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)

	raw, err := b.Status(h)
	check(t, err)
	for _, field := range []string{`"utun_name":""`, `"fd_changes":0`, `"default_interface":""`} {
		if !bytes.Contains(raw, []byte(field)) {
			t.Fatalf("status before any answer lacks %s: %s", field, raw)
		}
	}
	if bytes.Contains(raw, []byte(`"fd_scan_ok"`)) {
		t.Fatalf("fd_scan_ok before any scanned answer: %s", raw)
	}

	// advance runs the fake clock on a goroutine: the router's retry blocks
	// inside Advance until its apply is answered (TestSettingsDoneOutcomes).
	advance := func(d time.Duration) func() {
		done := make(chan struct{})
		go func() { defer close(done); clk.Advance(d) }()
		return func() {
			t.Helper()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("Advance did not return")
			}
		}
	}
	diag := func(what string, cond func(BridgeStatus) bool) BridgeStatus {
		t.Helper()
		return waitStatus(t, b, h, what, func(st status) bool { return cond(st.Bridge) }).Bridge
	}
	scan := func(bs BridgeStatus) string {
		if bs.FDScanOK == nil {
			return "none"
		}
		if *bs.FDScanOK {
			return "ok"
		}
		return "failed"
	}

	// An unconfirmed apply ran the scan: fd 7 attached, its name recorded.
	r := host.takePending(t)
	check(t, b.SettingsDone(h, r.id, 7, Unconfirmed))
	bs := diag("fd 7 attached", func(bs BridgeStatus) bool { return bs.TUNAttached })
	if scan(bs) != "ok" || bs.UTUNName != "loopbackTun1" || bs.FDChanges != 0 {
		t.Fatalf("after fd 7: %+v", bs)
	}
	// A failed apply ran no scan: fd_scan_ok stays.
	wait := advance(2 * time.Second) // retry 1 (1 s)
	r = host.takePending(t)
	check(t, b.SettingsDone(h, r.id, -1, "the system said no"))
	wait()
	if bs := statusOf(t, b, h).Bridge; scan(bs) != "ok" {
		t.Fatalf("a failed apply changed fd_scan_ok: %+v", bs)
	}
	// An applied answer without an fd: the scan failed.
	wait = advance(3 * time.Second) // retry 2 (2 s)
	r = host.takePending(t)
	check(t, b.SettingsDone(h, r.id, -1, ""))
	wait()
	if bs := statusOf(t, b, h).Bridge; scan(bs) != "failed" || !host.has("fd scan found no utun fd") {
		t.Fatalf("after a scan with no fd: %+v, logs %q", bs, host.lines())
	}
	// The re-apply brings a new fd: a change, attached, scan ok again.
	wait = advance(5 * time.Second) // retry 3 (4 s)
	r = host.takePending(t)
	check(t, b.SettingsDone(h, r.id, 8, ""))
	wait()
	bs = diag("fd 8", func(bs BridgeStatus) bool { return bs.FDChanges == 1 })
	if scan(bs) != "ok" || !bs.TUNAttached || bs.UTUNName != "loopbackTun1" ||
		!host.has("the utun fd changed across settings applies: 7 -> 8") || !host.has("fd scan found utun fd 8") ||
		!host.has("attached the utun fd 8 (loopbackTun1)") {
		t.Fatalf("after fd 8: %+v, logs %q", bs, host.lines())
	}
	if got := tuns.attached(); len(got) != 2 || got[0] != 7 || got[1] != 8 {
		t.Fatalf("attach calls %v, want [7 8]", got)
	}

	// Paths: the interface of a satisfied path, then "" when unsatisfied.
	check(t, b.LinkChanged(h, []byte(`{"v":1,"status":"satisfied","interface":"en0","expensive":false}`)))
	if bs := statusOf(t, b, h).Bridge; bs.DefaultInterface != "en0" {
		t.Fatalf("after en0: %+v", bs)
	}
	check(t, b.LinkChanged(h, []byte(`{"v":1,"status":"satisfied","interface":"en0","expensive":true}`)))
	check(t, b.LinkChanged(h, []byte(`{"v":1,"status":"unsatisfied","interface":"en0"}`)))
	if bs := statusOf(t, b, h).Bridge; bs.DefaultInterface != "" || bs.LinkChanges != 3 {
		t.Fatalf("after unsatisfied: %+v", bs)
	}
	// A refused path update changes nothing.
	if err := b.LinkChanged(h, []byte(`{"v":1,"status":"satisfied","interface":"pdp_ip0","extra":1}`)); Code(err) != CodeInvalid {
		t.Fatalf("malformed path = %v", err)
	}
	if bs := statusOf(t, b, h).Bridge; bs.DefaultInterface != "" || bs.LinkChanges != 3 {
		t.Fatalf("after a refused path: %+v", bs)
	}
}

// namelessTUN is a TUN whose Name fails.
type namelessTUN struct{ tun.Device }

func (namelessTUN) Name() (string, error) { return "", errors.New("no name") }

// A utun whose name cannot be read is still attached; the failure is
// logged and utun_name stays empty. The first fd is not a change.
func TestDiagnosticsUTUNNameFailure(t *testing.T) {
	host := &testHost{}
	tn := newTunnel(host, Options{NewTUN: func(int) (tun.Device, func(int) error, error) {
		return namelessTUN{tuntest.NewChannelTUN().TUN()}, func(int) error { return nil }, nil
	}}, poolTuning{}, 1, Config{})
	dev, err := tn.newTUN("utun", 1280)
	check(t, err)
	defer dev.Close()
	tn.onTUN(5)
	tn.mu.Lock()
	attached, name, changes := tn.attached, tn.utunName, tn.fdChanges
	tn.mu.Unlock()
	if !attached || name != "" || changes != 0 || !host.has("attached the utun fd 5; its name: no name") {
		t.Fatalf("attached %v name %q changes %d, logs %q", attached, name, changes, host.lines())
	}
}
