package wgdevice

import (
	"errors"
	"strings"
	"syscall"
	"testing"
)

// portHarness is a device on an OS TUN fake, created with peer B and
// bound (by the fake's dump) to 41641.
func portHarness(t *testing.T) (*harness, *fakeWG) {
	t.Helper()
	h := newHarness(t, Options{TUN: "lochness0"})
	if err := h.dev.Apply(bg, cfgWith(peerB)); err != nil {
		t.Fatal(err)
	}
	return h, h.last()
}

// setsSince are the IpcSet calls f got after the first n.
func setsSince(f *fakeWG, n int) []string { return f.sets[n:] }

// Plan 2 row 106: a port change the bind refuses (wireguard-go has closed
// the old sockets by then) binds the old port again; the error is
// returned, ListenPort is the port bound, the peers are left alone (no
// full rewrite), and an Apply of the old config writes nothing.
func TestFailedPortChangeKeepsOldPort(t *testing.T) {
	h, f := portHarness(t)
	n := len(f.sets)
	f.setErrs = []error{syscall.EADDRINUSE, nil}
	cfg := cfgWith(peerB, peerC)
	cfg.ListenPort = 5000
	err := h.dev.Apply(bg, cfg)
	if !errors.Is(err, syscall.EADDRINUSE) || err.Error() != "wgdevice: listen port 5000: address already in use; still bound to UDP port 41641" {
		t.Fatalf("Apply = %v", err)
	}
	if got := setsSince(f, n); len(got) != 2 || got[0] != "listen_port=5000\n" || got[1] != "listen_port=41641\n" {
		t.Fatalf("IpcSet calls %q, want the port change, then the old port, and no peer change", got)
	}
	if p := h.dev.ListenPort(); p != 41641 {
		t.Fatalf("ListenPort = %d", p)
	}
	n = len(f.sets)
	if err := h.dev.Apply(bg, cfgWith(peerB)); err != nil || len(f.sets) != n {
		t.Fatalf("old config: %v, IpcSet calls %q", err, setsSince(f, n))
	}
	// The next change is a delta, not a full rewrite: the sessions stay.
	if err := h.dev.Apply(bg, cfgWith(peerB, peerC)); err != nil {
		t.Fatal(err)
	}
	if got := setsSince(f, n); len(got) != 1 || strings.Contains(got[0], "replace_peers") || !strings.HasPrefix(got[0], "public_key="+keyHex(peerC.NodeKey)) {
		t.Fatalf("IpcSet calls %q, want peer C's delta alone", got)
	}
}

// When the old port is gone too, any free port is bound, and ListenPort
// reports it.
func TestFailedPortChangeFallsBackToAnyPort(t *testing.T) {
	h, f := portHarness(t)
	n := len(f.sets)
	f.setErrs = []error{syscall.EADDRINUSE, syscall.EADDRINUSE, nil}
	f.dump = "listen_port=50001\n"
	cfg := cfgWith(peerB)
	cfg.ListenPort = 5000
	if err := h.dev.Apply(bg, cfg); !errors.Is(err, syscall.EADDRINUSE) || !strings.HasSuffix(err.Error(), "; still bound to UDP port 50001") {
		t.Fatalf("Apply = %v", err)
	}
	if got := setsSince(f, n); len(got) != 3 || got[1] != "listen_port=41641\n" || got[2] != "listen_port=0\n" {
		t.Fatalf("IpcSet calls %q", got)
	}
	if p := h.dev.ListenPort(); p != 50001 {
		t.Fatalf("ListenPort = %d, want the port bound", p)
	}
}

// When no port can be bound, ListenPort is 0 and the next Apply binds one
// even though its config is unchanged; trying once more while unbound
// tries port 0 only once.
func TestFailedPortChangeLeavesUnboundUntilNextApply(t *testing.T) {
	h, f := portHarness(t)
	f.setErrs = []error{syscall.EADDRINUSE, syscall.EADDRINUSE, syscall.ENOBUFS}
	cfg := cfgWith(peerB)
	cfg.ListenPort = 5000
	err := h.dev.Apply(bg, cfg)
	if !errors.Is(err, syscall.EADDRINUSE) || !errors.Is(err, syscall.ENOBUFS) || !strings.Contains(err.Error(), "; binding any port again: ") {
		t.Fatalf("Apply = %v", err)
	}
	if p := h.dev.ListenPort(); p != 0 {
		t.Fatalf("ListenPort = %d while unbound", p)
	}
	n := len(f.sets)
	f.setErrs = []error{syscall.EADDRINUSE, syscall.EADDRINUSE}
	if err := h.dev.Apply(bg, cfg); !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("Apply = %v", err)
	}
	if got := setsSince(f, n); len(got) != 2 || got[1] != "listen_port=0\n" {
		t.Fatalf("IpcSet calls %q, want the port, then port 0 once", got)
	}
	n = len(f.sets)
	if err := h.dev.Apply(bg, cfgWith(peerB)); err != nil {
		t.Fatal(err)
	}
	if got := setsSince(f, n); len(got) != 1 || got[0] != "listen_port=0\n" {
		t.Fatalf("IpcSet calls %q, want a bind of the unchanged config's port", got)
	}
	if p := h.dev.ListenPort(); p != 41641 {
		t.Fatalf("ListenPort = %d", p)
	}
}

// A port read that fails after the old port is bound again marks the
// device dirty (as any failed read does) and returns both errors.
func TestFailedPortChangeReadFails(t *testing.T) {
	h, f := portHarness(t)
	boom := errors.New("boom")
	f.setErrs = []error{syscall.EADDRINUSE, nil}
	f.getErr = boom
	cfg := cfgWith(peerB)
	cfg.ListenPort = 5000
	if err := h.dev.Apply(bg, cfg); !errors.Is(err, syscall.EADDRINUSE) || !errors.Is(err, boom) || !strings.Contains(err.Error(), "; rebinding: wgdevice: reading device state") {
		t.Fatalf("Apply = %v", err)
	}
	f.getErr = nil
	if err := h.dev.Apply(bg, cfgWith(peerB)); err != nil {
		t.Fatal(err)
	}
	if got := f.sets[len(f.sets)-1]; !strings.Contains(got, "replace_peers=true\n") {
		t.Fatalf("got %q, want the full config", got)
	}
}

// The rewrite after a failed write leaves the port to setPort: a port
// change on a dirty device binds once, before the rewrite, which has no
// listen_port line (a refused port there would leave no socket).
func TestDirtyRewriteLeavesPortToSetPort(t *testing.T) {
	h, f := portHarness(t)
	f.setErrs = []error{errors.New("boom")}
	if err := h.dev.Apply(bg, cfgWith(peerB, peerC)); err == nil {
		t.Fatal("Apply succeeded, want the write to fail")
	}
	n := len(f.sets)
	cfg := cfgWith(peerB, peerC)
	cfg.ListenPort = 5000
	if err := h.dev.Apply(bg, cfg); err != nil {
		t.Fatal(err)
	}
	got := setsSince(f, n)
	if len(got) != 2 || got[0] != "listen_port=5000\n" || !strings.Contains(got[1], "replace_peers=true\n") || strings.Contains(got[1], "listen_port") {
		t.Fatalf("IpcSet calls %q, want the port alone, then a rewrite without it", got)
	}
}
