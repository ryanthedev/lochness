package wgdevice

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/node/core"
)

// portModel answers the fake device's listen_port writes as the OS would:
// a port another process holds is refused with EADDRINUSE (wireguard-go
// has closed the old sockets by then, so the device is left unbound), any
// other port is bound, and port 0 binds the free port anyPort, unless
// noFree. The bound port shows in the device's dump.
type portModel struct {
	f       *fakeWG
	held    map[uint16]bool
	anyPort uint16
	noFree  bool
}

func (m *portModel) ipc(s string) error {
	for line := range strings.Lines(s) {
		v, ok := strings.CutPrefix(strings.TrimSpace(line), "listen_port=")
		if !ok {
			continue
		}
		n, err := strconv.ParseUint(v, 10, 16)
		if err != nil {
			return err
		}
		port := uint16(n)
		if port == 0 {
			port = m.anyPort
		}
		if m.held[port] || n == 0 && m.noFree {
			m.f.dump = "private_key=00\n"
			return syscall.EADDRINUSE
		}
		m.f.dump = fmt.Sprintf("private_key=00\nlisten_port=%d\n", port)
	}
	return nil
}

// probeBind is a Bind that is a PortProber: can answers each probe, and
// the probes are recorded with the clock's time.
type probeBind struct {
	conn.Bind
	clk    *clock.Fake
	can    func(port uint16) error
	probes []time.Time
}

func (b *probeBind) CanListen(port uint16) error {
	b.probes = append(b.probes, b.clk.Now())
	return b.can(port)
}

type retryRig struct {
	h    *harness
	f    *fakeWG
	clk  *clock.Fake
	logs *logtest.Recorder
	m    *portModel
}

// newRetryRig is a device on an OS TUN fake with Bind bind (nil: the
// stock bind), its fake clock and log, created with peer B on UDP port
// port (0: any free port, 41641).
func newRetryRig(t *testing.T, port uint16, bind conn.Bind) *retryRig {
	t.Helper()
	r := &retryRig{clk: clock.NewFake(time.Unix(1e9, 0)), logs: &logtest.Recorder{},
		m: &portModel{held: map[uint16]bool{}, anyPort: 41641}}
	if b, ok := bind.(*probeBind); ok {
		b.clk = r.clk
	}
	r.h = newHarness(t, Options{TUN: "lochness0", Clock: r.clk, Logf: r.logs.Logf, Bind: bind})
	r.h.next = func(f *fakeWG) { r.m.f, f.ipc = f, r.m.ipc }
	if err := r.h.dev.Apply(bg, r.cfg(port)); err != nil {
		t.Fatal(err)
	}
	r.f = r.h.last()
	r.m.anyPort = 50001 // the next free port differs from the first
	return r
}

func (r *retryRig) cfg(port uint16) core.DataPlaneConfig {
	c := cfgWith(peerB)
	c.ListenPort = port
	return c
}

// portSets are the listen_port writes since the first n IpcSet calls.
func (r *retryRig) portSets(n int) []string {
	var out []string
	for _, s := range r.f.sets[n:] {
		if strings.HasPrefix(s, "listen_port=") {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

func (r *retryRig) count(sub string) int {
	return len(slices.DeleteFunc(r.logs.Lines(), func(l string) bool { return !strings.Contains(l, sub) }))
}

// failChange makes a change from the configured port to 6000 fail while
// 6000 and the configured port are both held elsewhere: the device falls
// back to any free port (50001).
func (r *retryRig) failChange(t *testing.T, configured uint16) {
	t.Helper()
	r.m.held[6000], r.m.held[configured] = true, true
	err := r.h.dev.Apply(bg, r.cfg(6000))
	if !strings.Contains(fmt.Sprint(err), "wgdevice: listen port 6000: address already in use; still bound to UDP port 50001") {
		t.Fatalf("change to 6000 = %v", err)
	}
	if p := r.h.dev.ListenPort(); p != 50001 {
		t.Fatalf("ListenPort = %d after the fallback, want 50001", p)
	}
}

// DW-8.5: a device on explicit port 5000 is changed to 6000 while both
// are held elsewhere: the change fails, the device falls back to a free
// port and its configured port stays 5000; while 5000 is held, each retry
// fails and rebinds the fallback port; once 5000 is freed the device is
// bound to it again within portRetryMax; 6000 is never tried again, and
// the episode logs its start, its first failed try and its recovery, once
// each.
func TestP3_DW_8_5_ReturnsToConfiguredPort(t *testing.T) {
	r := newRetryRig(t, 5000, nil)
	if p := r.h.dev.ListenPort(); p != 5000 {
		t.Fatalf("ListenPort = %d, want 5000", p)
	}
	n := len(r.f.sets)
	r.failChange(t, 5000)
	if r.h.dev.cur.ListenPort != 5000 {
		t.Fatalf("configured port %d after the failed change, want 5000", r.h.dev.cur.ListenPort)
	}
	if r.count("wgdevice: bound to UDP port 50001, not the configured port 5000: retrying it, at most every 1m0s") != 1 {
		t.Fatalf("log %q lacks the episode's start", r.logs.Lines())
	}
	// An Apply of the configured port changes nothing and does not
	// restart the retry.
	if err := r.h.dev.Apply(bg, r.cfg(5000)); err != nil {
		t.Fatal(err)
	}
	for range 3 { // 1 s, 2 s, 4 s: 5000 is still held
		r.clk.Advance(4 * time.Second)
	}
	if got := r.portSets(n); !slices.Equal(got, []string{"listen_port=6000", "listen_port=5000", "listen_port=0",
		"listen_port=5000", "listen_port=50001", "listen_port=5000", "listen_port=50001", "listen_port=5000", "listen_port=50001"}) {
		t.Fatalf("listen_port writes %q", got)
	}
	if p := r.h.dev.ListenPort(); p != 50001 {
		t.Fatalf("ListenPort = %d while 5000 is held", p)
	}
	if r.count("wgdevice: retrying the configured UDP port 5000: wgdevice: listen port 5000: address already in use; still bound to UDP port 50001 (later failures are not logged)") != 1 ||
		r.count("retrying the configured") != 1 {
		t.Fatalf("log %q: want the first failed try once", r.logs.Lines())
	}
	delete(r.m.held, 5000)
	r.clk.Advance(portRetryMax)
	if p := r.h.dev.ListenPort(); p != 5000 {
		t.Fatalf("ListenPort = %d a retry bound after 5000 was freed, want 5000", p)
	}
	if r.count("wgdevice: bound to the configured UDP port 5000 again") != 1 {
		t.Fatalf("log %q lacks the recovery", r.logs.Lines())
	}
	n = len(r.f.sets)
	r.clk.Advance(time.Hour)
	if got := r.portSets(n); len(got) != 0 {
		t.Fatalf("writes %q after the device is back on its port", got)
	}
	if all := r.portSets(0); len(slices.DeleteFunc(all, func(s string) bool { return s != "listen_port=6000" })) != 1 {
		t.Fatalf("6000 written more than once: %q", r.portSets(0))
	}
}

// DW-8.5: the retry backs off from portRetryBase doubling to portRetryMax;
// a Bind that is a PortProber is asked first, so a held port costs no
// rebind at all, and the first probe that says yes binds the port.
func TestP3_DW_8_5_ProbesWithBackoff(t *testing.T) {
	b := &probeBind{Bind: conn.NewDefaultBind(), can: func(uint16) error { return syscall.EADDRINUSE }}
	r := newRetryRig(t, 5000, b)
	r.failChange(t, 5000)
	start, n := r.clk.Now(), len(r.f.sets)
	r.clk.Advance(5 * time.Minute)
	var gaps []time.Duration
	prev := start
	for _, at := range b.probes {
		gaps = append(gaps, at.Sub(prev))
		prev = at
	}
	s, m := time.Second, time.Minute
	if want := []time.Duration{s, 2 * s, 4 * s, 8 * s, 16 * s, 32 * s, m, m, m, m}; !slices.Equal(gaps, want[:len(gaps)]) || len(gaps) < 8 {
		t.Fatalf("probes %v apart, want %v", gaps, want)
	}
	if got := r.portSets(n); len(got) != 0 {
		t.Fatalf("a refused probe rebound: %q", got)
	}
	if r.count("wgdevice: retrying the configured UDP port 5000: address already in use (later failures are not logged)") != 1 {
		t.Fatalf("log %q", r.logs.Lines())
	}
	b.can = func(uint16) error { return nil }
	delete(r.m.held, 5000)
	r.clk.Advance(portRetryMax)
	if got := r.portSets(n); !slices.Equal(got, []string{"listen_port=5000"}) || r.h.dev.ListenPort() != 5000 {
		t.Fatalf("writes %q, ListenPort %d, want one bind of 5000", got, r.h.dev.ListenPort())
	}
}

// DW-8.5: a configured port 0 starts no retry, wherever the device is bound.
func TestP3_DW_8_5_PortZeroNeverRetries(t *testing.T) {
	r := newRetryRig(t, 0, nil)
	r.failChange(t, 41641)
	n := len(r.f.sets)
	r.clk.Advance(time.Hour)
	if got := r.portSets(n); len(got) != 0 || r.count("retrying") != 0 || r.h.dev.retry != nil {
		t.Fatalf("writes %q, log %q", got, r.logs.Lines())
	}
}

// DW-8.5: a new port change that binds ends a pending retry (the new
// change wins), and so does Close; a callback of the old arming that
// was already waiting for the lock does nothing.
func TestP3_DW_8_5_NewPortOrCloseStopsRetry(t *testing.T) {
	r := newRetryRig(t, 5000, nil)
	r.failChange(t, 5000)
	gen := r.h.dev.retryGen
	if err := r.h.dev.Apply(bg, r.cfg(7000)); err != nil {
		t.Fatal(err)
	}
	delete(r.m.held, 5000)
	n := len(r.f.sets)
	r.h.dev.retryPort(gen)
	r.clk.Advance(time.Hour)
	if got := r.portSets(n); len(got) != 0 || r.h.dev.ListenPort() != 7000 || r.h.dev.retry != nil {
		t.Fatalf("after a new port: writes %q, ListenPort %d", got, r.h.dev.ListenPort())
	}

	r = newRetryRig(t, 5000, nil)
	r.failChange(t, 5000)
	gen = r.h.dev.retryGen
	if err := r.h.dev.Close(); err != nil {
		t.Fatal(err)
	}
	delete(r.m.held, 5000)
	n = len(r.f.sets)
	r.h.dev.retryPort(gen)
	r.clk.Advance(time.Hour)
	if got := r.portSets(n); len(got) != 0 || r.h.dev.retry != nil {
		t.Fatalf("after Close: writes %q", got)
	}
}

// A new change that fails too leaves the retry of the configured port
// pending, unrestarted: its port is never tried again.
func TestFailedSecondChangeKeepsRetry(t *testing.T) {
	r := newRetryRig(t, 5000, nil)
	r.failChange(t, 5000)
	timer := r.h.dev.retry
	r.m.held[7000] = true
	if err := r.h.dev.Apply(bg, r.cfg(7000)); err == nil {
		t.Fatal("change to a held 7000 succeeded")
	}
	if r.h.dev.retry != timer || r.h.dev.cur.ListenPort != 5000 || r.count("not the configured port") != 1 {
		t.Fatalf("retry rearmed or configured port moved: %v, %d, log %q", r.h.dev.retry == timer, r.h.dev.cur.ListenPort, r.logs.Lines())
	}
	delete(r.m.held, 5000)
	n := len(r.f.sets)
	r.clk.Advance(portRetryMax)
	if got := r.portSets(n); !slices.Equal(got, []string{"listen_port=5000"}) {
		t.Fatalf("writes %q, want 5000 once and never 6000 or 7000", got)
	}
}

// A device left with no socket (no port at all could be bound) retries its
// configured port too, and binds it once it is free.
func TestUnboundDeviceRetriesConfiguredPort(t *testing.T) {
	r := newRetryRig(t, 5000, nil)
	r.m.held[6000], r.m.held[5000], r.m.noFree = true, true, true
	if err := r.h.dev.Apply(bg, r.cfg(6000)); err == nil || r.h.dev.ListenPort() != 0 {
		t.Fatalf("Apply = %v, ListenPort %d, want unbound", err, r.h.dev.ListenPort())
	}
	if r.count("wgdevice: not bound to any UDP port, configured port 5000: retrying it, at most every 1m0s") != 1 || r.count("bound to UDP port 0") != 0 {
		t.Fatalf("log %q lacks the unbound episode's start", r.logs.Lines())
	}
	r.clk.Advance(time.Second)
	if p := r.h.dev.ListenPort(); p != 0 {
		t.Fatalf("ListenPort = %d", p)
	}
	delete(r.m.held, 5000)
	r.clk.Advance(2 * time.Second)
	if p := r.h.dev.ListenPort(); p != 5000 {
		t.Fatalf("ListenPort = %d, want 5000", p)
	}
}
