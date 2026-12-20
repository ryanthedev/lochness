package connmgr

import (
	"errors"
	"net/netip"
	"syscall"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/memnet"
)

// Conn is the PortProber wgdevice's listen-port retry asks.
var _ interface{ CanListen(uint16) error } = (*Conn)(nil)

// CanListen (plan 3 DW-8.5) probes a port through Options.Listen without
// touching the open sockets: a port held elsewhere, on either family, is
// refused with the listen's error; a free one is bound and closed again
// at once, so it can be probed, and opened, again.
func TestCanListen(t *testing.T) {
	n := memnet.New()
	c, _ := open(t, n, hostA4, hostA6, 30010)
	if _, err := n.Listen(netip.AddrPortFrom(hostA6, 30011)); err != nil {
		t.Fatal(err)
	}
	for _, port := range []uint16{30010, 30011} {
		if err := c.CanListen(port); !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatalf("CanListen(%d) of a held port = %v, want EADDRINUSE", port, err)
		}
	}
	for range 2 {
		if err := c.CanListen(30012); err != nil {
			t.Fatalf("CanListen of a free port = %v", err)
		}
	}
	if p := c.cur.Load().port.Load(); p != 30010 {
		t.Fatalf("the open sockets moved to port %d", p)
	}
	other, _ := open(t, n, hostA4, hostA6, 30012) // the probe left nothing bound
	if p := other.cur.Load().port.Load(); p != 30012 {
		t.Fatalf("bound to %d after the probe", p)
	}
	// A family the host lacks is skipped, as Open skips it.
	v4only, _ := open(t, n, netip.MustParseAddr("192.0.2.9"), netip.Addr{}, 0)
	if err := v4only.CanListen(30013); err != nil {
		t.Fatalf("v4-only CanListen = %v", err)
	}
}

// A successful probe through the default listen path writes nothing to
// the user's logger, while the real Open on the same path does log its
// bind lines.
func TestCanListenLogsNothing(t *testing.T) {
	rec := &logtest.Recorder{}
	o := baseOpts()
	o.Logf = rec.Logf
	c, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.CanListen(0); err != nil {
		t.Fatalf("CanListen(0) = %v", err)
	}
	if l := rec.Lines(); len(l) != 0 {
		t.Fatalf("the probe logged %q", l)
	}
	if _, _, err := c.Open(0); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if len(rec.Lines()) == 0 {
		t.Fatal("Open logged nothing: the probe check proves nothing")
	}
}
