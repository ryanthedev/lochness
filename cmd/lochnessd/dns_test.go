//go:build !ios

package main

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ryanthedev/lochness/internal/node/adapters/dns/osdns"
	"github.com/ryanthedev/lochness/internal/node/adapters/keystore"
	"github.com/ryanthedev/lochness/internal/node/adapters/linkmon"
	"github.com/ryanthedev/lochness/internal/node/adapters/osrouter"
	"github.com/ryanthedev/lochness/internal/node/adapters/packetfilter"
	"github.com/ryanthedev/lochness/internal/node/adapters/wgdevice"
	"github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/bypass"
	"github.com/ryanthedev/lochness/internal/platform/osjournal"
)

// With an OS TUN, magicDNS recovers a crashed run's journal (a failure is
// a warning) and configures the OS through osdns (an OS without one is a
// warning, and the resolver still answers); a userspace node gets no OS
// configuration at all.
func TestMagicDNSWiring(t *testing.T) {
	savedRecover, savedNew, savedOS := recoverDNS, newOSDNS, recoverOS
	t.Cleanup(func() { recoverDNS, newOSDNS, recoverOS = savedRecover, savedNew, savedOS })
	recoverOS = func(context.Context, *osjournal.Journal, bool, func(string, ...any)) error { return nil }
	dir := t.TempDir()
	var recovered, made int
	recoverDNS = func(_ context.Context, o osdns.Options) error {
		recovered++
		if o.StateDir != dir {
			t.Errorf("state dir %s", o.StateDir)
		}
		return errors.New("osdns: os-state-dns.json is corrupt")
	}
	newOSDNS = func(o osdns.Options) (*osdns.Configurator, error) {
		made++
		o.GOOS, o.Root = "darwin", t.TempDir()
		return osdns.New(o)
	}
	var buf bytes.Buffer
	logger := log.New(&buf, "", 0)
	var conf *osdns.Configurator
	r, stop := magicDNS("lochness0", dir, func() (string, error) { return "lochness0", nil }, func([]byte) error { return nil }, nil, nil, &conf, logger)
	stop()
	if l := (late{os: conf}); conf == nil || l.saved() != nil || (&late{}).saved() != nil {
		t.Fatalf("configurator %v: saved resolvers before any capture", conf)
	}
	recoverAtStart(dir, "lochness0", func() (string, error) { return "lochness0", nil }, false, logger) // recovers the DNS journal (TestRecoverAtStartOrder)
	if r == nil || recovered != 1 || made != 1 || !strings.Contains(buf.String(), "warning: osdns: os-state-dns.json is corrupt") ||
		!strings.Contains(buf.String(), "MagicDNS: the OS resolver is configured through /etc/resolver files") {
		t.Fatalf("recovered %d, made %d, log %q", recovered, made, buf.String())
	}

	buf.Reset()
	newOSDNS = func(osdns.Options) (*osdns.Configurator, error) { return nil, osdns.ErrUnsupported }
	_, stop = magicDNS("lochness0", dir, nil, nil, nil, nil, nil, logger)
	stop()
	if !strings.Contains(buf.String(), "warning: MagicDNS names resolve only for programs that ask the service address: osdns: no OS resolver configuration") {
		t.Fatalf("log %q", buf.String())
	}

	recovered, made = 0, 0
	_, stop = magicDNS(wgdevice.Userspace, dir, nil, nil, nil, nil, nil, logger)
	stop()
	if recovered != 0 || made != 0 {
		t.Fatalf("userspace: recovered %d, made %d", recovered, made)
	}
}

// late reaches the device and filter set after the resolver was made.
func TestLate(t *testing.T) {
	l := late{dev: new(wgdevice.Device), filter: packetfilter.New(packetfilter.Options{})}
	if _, err := l.tunName(); err == nil {
		t.Error("a device with no TUN yet named one")
	}
	if err := l.inject([]byte{0x45}); !errors.Is(err, packetfilter.ErrNoTUN) {
		t.Errorf("inject before a TUN: %v", err)
	}
	if err := l.injectOut([]byte{0x45}); !errors.Is(err, packetfilter.ErrNoOutboundInject) {
		t.Errorf("outbound inject on a filter without it: %v", err)
	}
}

// DW-7.3 at the wiring: an OS-TUN node gets a bypass hook (a userspace
// one none), and its link monitor hands each default interface to the
// hook before the core sees it; one the hook cannot look up is a
// warning.
func TestP3_DW_7_3_BypassWiring(t *testing.T) {
	if bypassHook(wgdevice.Userspace, nil) != nil || hookDial(nil) != nil {
		t.Fatal("a userspace node got a bypass hook")
	}
	hook := bypassHook("lochness0", nil)
	if hook == nil || hookDial(hook) == nil || hook.Dialer().Resolver != nil {
		t.Fatal("no bypass hook for an OS TUN, or one with a resolver and nothing saved")
	}
	saved := bypassHook("lochness0", func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("192.0.2.53")} })
	if saved.Dialer().Resolver == nil {
		t.Fatal("the saved resolvers do not reach the hook's lookups")
	}
	old := newLinkMonitor
	t.Cleanup(func() { newLinkMonitor = old })
	lo, err := net.InterfaceByIndex(1)
	if err != nil {
		t.Skip(err)
	}
	newLinkMonitor = func(o linkmon.Options) (*linkmon.Monitor, error) {
		o.Follow(core.LinkChange{DefaultInterface: "lochness-none9"})
		o.Follow(core.LinkChange{DefaultInterface: lo.Name})
		return nil, errors.New("no routes")
	}
	var buf bytes.Buffer
	_, stop := links(hook, log.New(&buf, "", 0))
	stop()
	if hook.DefaultInterface() != lo.Name || !strings.Contains(buf.String(), "warning: bypass: the default interface lochness-none9") {
		t.Fatalf("default interface %q, log %q", hook.DefaultInterface(), buf.String())
	}
}

// fakeRouter records the configs it was given.
type fakeRouter struct {
	sets []core.RouterConfig
	err  error
}

func (f *fakeRouter) Set(_ context.Context, cfg core.RouterConfig) error {
	f.sets = append(f.sets, cfg)
	return f.err
}
func (f *fakeRouter) Close(context.Context) error { return nil }

// Review (traffic leak): the router tells the bypass hook each config's
// routes before installing them, so a MagicDNS upstream behind an
// accepted subnet route dials without the hook (following the tunnel),
// and one outside them with it; without a hook the router is unchanged.
func TestTunnelRoutesReachTheHook(t *testing.T) {
	fr := &fakeRouter{}
	if withTunnelRoutes(fr, nil) != osrouter.Router(fr) {
		t.Fatal("a router without a hook was wrapped")
	}
	var marks atomic.Int64
	hook := bypass.New(bypass.Options{Setsockopt: func(int, int, int, int) error { marks.Add(1); return nil },
		InterfaceIndex: func(string) (int, error) { return 4, nil }})
	if err := hook.SetDefaultInterface("en0"); err != nil {
		t.Fatal(err)
	}
	r := withTunnelRoutes(fr, hook)
	cfg := core.RouterConfig{Routes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("0.0.0.0/0")}}
	if err := r.Set(context.Background(), cfg); err != nil || len(fr.sets) != 1 {
		t.Fatalf("Set: %v, %d sets", err, len(fr.sets))
	}
	c, err := hook.DialResolver(context.Background(), "udp4", "192.0.2.53:53")
	if err != nil {
		t.Skip(err)
	}
	c.Close() // drop: test cleanup
	if marks.Load() != 0 {
		t.Fatal("an upstream behind an accepted route got the hook")
	}
	if err := r.Set(context.Background(), core.RouterConfig{}); err != nil {
		t.Fatal(err)
	}
	c, err = hook.DialResolver(context.Background(), "udp4", "192.0.2.53:53")
	if err != nil {
		t.Fatal(err)
	}
	c.Close() // drop: test cleanup
	if marks.Load() != 1 {
		t.Fatal("an upstream outside the tunnel's routes went without the hook")
	}
	// A failed Set puts the routes before it back.
	fr.err = errors.New("route add: busy")
	overlay := core.RouterConfig{Routes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	if err := r.Set(context.Background(), overlay); err == nil || len(hook.TunnelRoutes()) != 0 {
		t.Fatalf("failed Set: %v, recorded %v", err, hook.TunnelRoutes())
	}
	// Fix round 2 F9: a failed Set with default routes may have put part
	// of them in: the hook keeps them (refusing unbound sockets).
	if err := r.Set(context.Background(), cfg); err == nil || !slices.Contains(hook.TunnelRoutes(), netip.MustParsePrefix("0.0.0.0/0")) ||
		slices.Contains(hook.TunnelRoutes(), netip.MustParsePrefix("192.0.2.0/24")) {
		t.Fatalf("failed exit Set: %v, recorded %v", err, hook.TunnelRoutes())
	}
}

// --max-flows sets the packet filter's table (logged); out of range it is
// a usage error.
func TestMaxFlowsFlag(t *testing.T) {
	store, err := keystore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	_, dev, filter, err := dataPlane(wgdevice.Userspace, store, nil, nil, 1024, log.New(&buf, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close() // drop: test cleanup
	if filter.Stats().MaxFlows != 1024 || !strings.Contains(buf.String(), "packet filter: a flow table of 1024 flows") {
		t.Fatalf("max flows %d, log %q", filter.Stats().MaxFlows, buf.String())
	}
	for _, v := range []string{"-1", "65537"} {
		if code, _, errOut := runCapture("--state", t.TempDir(), "--max-flows", v); code != 2 || !strings.Contains(errOut, "--max-flows "+v+": want 0 to 65536") {
			t.Fatalf("--max-flows %s: exit %d, %q", v, code, errOut)
		}
	}
}
