package wgdevice

// Unit tests through the hooks seam: fake TUNs, a fake wireguard device.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/tuntest"
	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/node/core"
)

type fakeWG struct {
	sets    []string
	setErrs []error // returned by successive IpcSet calls; nil once used up
	dump    string
	getErr  error
	upErr   error
	closed  int
	logger  *device.Logger
	bind    conn.Bind
	events  []string // "roaming-off" and "set", in call order
	lookups atomic.Int32
	onSet   func()             // runs inside each IpcSet, before it returns
	ipc     func(string) error // when set, answers each IpcSet in place of setErrs
}

func (f *fakeWG) DisableSomeRoamingForBrokenMobileSemantics() {
	f.events = append(f.events, "roaming-off")
}

func (f *fakeWG) IpcSet(s string) error {
	f.sets = append(f.sets, s)
	f.events = append(f.events, "set")
	if f.onSet != nil {
		f.onSet()
	}
	if f.ipc != nil {
		return f.ipc(s)
	}
	if len(f.setErrs) == 0 {
		return nil
	}
	err := f.setErrs[0]
	f.setErrs = f.setErrs[1:]
	return err
}
func (f *fakeWG) IpcGet() (string, error)                       { return f.dump, f.getErr }
func (f *fakeWG) LookupPeer(device.NoisePublicKey) *device.Peer { f.lookups.Add(1); return nil }
func (f *fakeWG) Up() error                                     { return f.upErr }
func (f *fakeWG) Close()                                        { f.closed++ }

// harness is a Device on fake hooks; every created device is recorded.
type harness struct {
	dev     *Device
	created []*fakeWG
	next    func(*fakeWG) // configures each new fake before use
	tunErr  error
	tuns    int
	stacks  [][]netip.Addr
	binds   int
}

func newHarness(t *testing.T, opts Options) *harness {
	t.Helper()
	h := &harness{}
	if opts.Keys == nil {
		opts.Keys = staticKey(key.NewNode())
	}
	if opts.TUN != Userspace && opts.NewTUN == nil {
		opts.NewTUN = func(name string, mtu int) (tun.Device, error) {
			h.tuns++
			if h.tunErr != nil {
				return nil, h.tunErr
			}
			return tuntest.NewChannelTUN().TUN(), nil
		}
	}
	if opts.TUN == Userspace && opts.NewStackTUN == nil {
		opts.NewStackTUN = func(addrs []netip.Addr, mtu int) (tun.Device, error) {
			h.stacks = append(h.stacks, addrs)
			if h.tunErr != nil {
				return nil, h.tunErr
			}
			return tuntest.NewChannelTUN().TUN(), nil
		}
	}
	hk := hooks{
		newDevice: func(_ tun.Device, b conn.Bind, l *device.Logger) wgDevice {
			f := &fakeWG{dump: "private_key=00\nlisten_port=41641\n", logger: l, bind: b}
			if h.next != nil {
				h.next(f)
			}
			h.created = append(h.created, f)
			return f
		},
		newBind: func() conn.Bind { h.binds++; return conn.NewDefaultBind() },
	}
	if opts.Clock == nil {
		// The fake dump's port may differ from a configured one, which
		// arms the listen-port retry: on a fake clock it never fires
		// unless the test moves it.
		opts.Clock = clock.NewFake(time.Unix(1e9, 0))
	}
	d, err := newDevice(opts, hk)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() }) // drop: Close never fails; it stops a pending retry
	h.dev = d
	return h
}

func (h *harness) last() *fakeWG { return h.created[len(h.created)-1] }

var (
	bg      = context.Background()
	selfV4  = netip.MustParsePrefix("100.64.0.1/32")
	peerKey = keys.NodePublicFromRaw32([32]byte{0xb})
	peerB   = core.PeerConfig{
		NodeKey:    peerKey,
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")},
		Endpoints:  []netip.AddrPort{netip.MustParseAddrPort("192.0.2.2:41641"), netip.MustParseAddrPort("192.0.2.22:41641")},
	}
	peerC = core.PeerConfig{
		NodeKey:    keys.NodePublicFromRaw32([32]byte{0xc}),
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.3/32")},
	}
)

func cfgWith(peers ...core.PeerConfig) core.DataPlaneConfig {
	return core.DataPlaneConfig{Addresses: []netip.Prefix{selfV4}, Peers: peers}
}

func TestNewValidatesOptions(t *testing.T) {
	k := staticKey(key.NewNode())
	cases := map[string]Options{
		"no TUN":      {Keys: k},
		"no keys":     {TUN: Userspace, NewStackTUN: fakeStack},
		"zero key":    {TUN: Userspace, NewStackTUN: fakeStack, Keys: staticKey(key.NodePrivate{})},
		"MTU too low": {TUN: Userspace, NewStackTUN: fakeStack, Keys: k, MTU: 1279},
		"MTU too big": {TUN: Userspace, NewStackTUN: fakeStack, Keys: k, MTU: 65536},
		// The netstack constructor goes with Userspace, and only with it.
		"Userspace without NewStackTUN": {TUN: Userspace, Keys: k},
		"NewStackTUN for an OS TUN":     {TUN: "utun", NewStackTUN: fakeStack, Keys: k},
		"NewTUN for Userspace":          {TUN: Userspace, NewStackTUN: fakeStack, NewTUN: tun.CreateTUN, Keys: k},
	}
	for name, opts := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := New(opts); err == nil || !strings.HasPrefix(err.Error(), "wgdevice: ") {
				t.Fatalf("New = %v, want an error", err)
			}
		})
	}
	d, err := New(Options{TUN: Userspace, NewStackTUN: fakeStack, Keys: k})
	if err != nil || d.opts.MTU != DefaultMTU {
		t.Fatalf("New = %v, MTU %d, want MTU %d", err, d.opts.MTU, DefaultMTU)
	}
	d, err = New(Options{TUN: "utun", Keys: k, MTU: 1420})
	if err != nil || d.opts.MTU != 1420 {
		t.Fatalf("New = %v, MTU %d, want 1420", err, d.opts.MTU)
	}
}

// Edge case: no addresses means no TUN and no device yet; Apply is nil.
func TestEmptyAddressesNoDevice(t *testing.T) {
	h := newHarness(t, Options{TUN: "utun"})
	if err := h.dev.Apply(bg, core.DataPlaneConfig{Peers: []core.PeerConfig{peerB}}); err != nil {
		t.Fatal(err)
	}
	if h.tuns != 0 || len(h.created) != 0 {
		t.Fatalf("created %d TUN(s), %d device(s) without addresses", h.tuns, len(h.created))
	}
	if h.dev.ListenPort() != 0 || h.dev.tunDev != nil {
		t.Fatal("ListenPort/TUN set without a device")
	}
	if _, err := h.dev.TUNName(); err == nil {
		t.Fatal("TUNName without a TUN succeeded")
	}
}

func TestFirstApplyCreatesWithFullConfig(t *testing.T) {
	h := newHarness(t, Options{TUN: "lochness0"})
	cfg := cfgWith(peerB, peerC)
	cfg.ListenPort = 41641
	if err := h.dev.Apply(bg, cfg); err != nil {
		t.Fatal(err)
	}
	f := h.last()
	want := "private_key=" + h.dev.opts.Keys.NodePrivate().UntypedHexString() + "\nlisten_port=41641\nreplace_peers=true\n" +
		"public_key=" + keyHex(peerB.NodeKey) + "\nallowed_ip=100.64.0.2/32\nendpoint=192.0.2.2:41641\n" +
		"public_key=" + keyHex(peerC.NodeKey) + "\nallowed_ip=100.64.0.3/32\n"
	if len(f.sets) != 1 || f.sets[0] != want {
		t.Fatalf("IpcSet calls %q\nwant [%q]", f.sets, want)
	}
	if h.tuns != 1 || h.binds != 1 || h.dev.ListenPort() != 41641 {
		t.Fatalf("tuns %d binds %d port %d", h.tuns, h.binds, h.dev.ListenPort())
	}
	name, err := h.dev.TUNName()
	if err != nil || name != "loopbackTun1" {
		t.Fatalf("TUNName = %q, %v", name, err)
	}
	if len(h.stacks) != 0 {
		t.Fatal("netstack created for an OS TUN")
	}
}

// Edge case: an identical config is a no-op: no UAPI write.
func TestIdenticalApplyNoIpcSet(t *testing.T) {
	h := newHarness(t, Options{TUN: "lochness0"})
	cfg := cfgWith(peerB)
	if err := h.dev.Apply(bg, cfg); err != nil {
		t.Fatal(err)
	}
	if err := h.dev.Apply(bg, cfgWith(peerB)); err != nil {
		t.Fatal(err)
	}
	if n := len(h.last().sets); n != 1 {
		t.Fatalf("%d IpcSet calls, want 1", n)
	}
}

func TestDeltaRendering(t *testing.T) {
	h := newHarness(t, Options{TUN: "lochness0"})
	if err := h.dev.Apply(bg, cfgWith(peerB, peerC)); err != nil {
		t.Fatal(err)
	}
	changedC := peerC
	changedC.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("100.64.0.3/32"), netip.MustParsePrefix("10.0.0.0/8")}
	changedC.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::3]:41641")}
	newD := core.PeerConfig{NodeKey: keys.NodePublicFromRaw32([32]byte{0xd}), AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.4/32")}}
	cfg := cfgWith(changedC, newD) // B removed, C changed, D new
	cfg.ListenPort = 5000
	if err := h.dev.Apply(bg, cfg); err != nil {
		t.Fatal(err)
	}
	want := "public_key=" + keyHex(peerB.NodeKey) + "\nremove=true\n" +
		"public_key=" + keyHex(peerC.NodeKey) + "\nupdate_only=true\nreplace_allowed_ips=true\nallowed_ip=100.64.0.3/32\nallowed_ip=10.0.0.0/8\nendpoint=[2001:db8::3]:41641\n" +
		"public_key=" + keyHex(newD.NodeKey) + "\nallowed_ip=100.64.0.4/32\n"
	f := h.last()
	if got := f.sets[len(f.sets)-2]; got != "listen_port=5000\n" { // the port first, on its own
		t.Fatalf("port change %q", got)
	}
	if got := f.sets[len(f.sets)-1]; got != want {
		t.Fatalf("delta\n%q\nwant\n%q", got, want)
	}
	// A real TUN keeps its device when addresses change (the router moves
	// them); the change itself writes nothing to the device.
	cfg.Addresses = []netip.Prefix{netip.MustParsePrefix("100.64.0.9/32")}
	if err := h.dev.Apply(bg, cfg); err != nil {
		t.Fatal(err)
	}
	if len(h.created) != 1 || len(f.sets) != 3 {
		t.Fatalf("%d devices, %d IpcSet calls after an OS TUN address change, want 1 and 3", len(h.created), len(f.sets))
	}
}

func TestNetstackAddressChangeKeepsPort(t *testing.T) {
	h := newHarness(t, Options{TUN: Userspace})
	if err := h.dev.Apply(bg, cfgWith(peerB)); err != nil {
		t.Fatal(err)
	}
	first := h.last()
	cfg := cfgWith(peerB)
	cfg.Addresses = append(cfg.Addresses, netip.MustParsePrefix("fd7a::1/128"))
	if err := h.dev.Apply(bg, cfg); err != nil {
		t.Fatal(err)
	}
	if first.closed != 1 || len(h.created) != 2 {
		t.Fatalf("old device closed %d times, %d devices, want 1 and 2", first.closed, len(h.created))
	}
	if got := h.stacks[1]; len(got) != 2 || got[1] != netip.MustParseAddr("fd7a::1") {
		t.Fatalf("netstack addresses %v", got)
	}
	if s := h.last().sets[0]; !strings.Contains(s, "listen_port=41641\n") {
		t.Fatalf("re-created device not given the old port:\n%s", s)
	}
	if name, err := h.dev.TUNName(); err != nil || name != Userspace {
		t.Fatalf("TUNName = %q, %v, want %q", name, err, Userspace)
	}
	if h.dev.tunDev == nil {
		t.Fatal("no TUN held on netstack")
	}
}

func TestProvidedBindIsUsed(t *testing.T) {
	b := conn.NewDefaultBind()
	h := newHarness(t, Options{TUN: Userspace, Bind: b})
	if err := h.dev.Apply(bg, cfgWith()); err != nil {
		t.Fatal(err)
	}
	if h.binds != 0 || h.last().bind != b {
		t.Fatal("Options.Bind not passed to the device")
	}
}

func TestLogfReceivesDeviceErrors(t *testing.T) {
	var got []string
	h := newHarness(t, Options{TUN: Userspace, Logf: func(f string, a ...any) { got = append(got, fmt.Sprintf(f, a...)) }})
	if err := h.dev.Apply(bg, cfgWith()); err != nil {
		t.Fatal(err)
	}
	h.last().logger.Errorf("boom %d", 1)
	h.last().logger.Verbosef("chatty")
	if len(got) != 1 || got[0] != "wireguard: boom 1 (failure 1)" {
		t.Fatalf("Logf got %q", got)
	}
	d, _ := New(Options{TUN: Userspace, NewStackTUN: fakeStack, Keys: staticKey(key.NewNode())})
	d.opts.Logf("discarded") // the nil default discards
}

// DW-3.5: TUN creation refused with EPERM or EACCES maps to the privilege
// error naming sudo and CAP_NET_ADMIN.
func TestDW_3_5_TUNPermissionErrors(t *testing.T) {
	for _, errno := range []error{syscall.EPERM, syscall.EACCES} {
		h := newHarness(t, Options{TUN: "utun"})
		h.tunErr = errno
		err := h.dev.Apply(bg, cfgWith())
		if !errors.Is(err, ErrNeedPrivilege) || !errors.Is(err, errno) {
			t.Fatalf("%v: Apply = %v, want ErrNeedPrivilege wrapping it", errno, err)
		}
		if msg := err.Error(); !strings.Contains(msg, "sudo") || !strings.Contains(msg, "CAP_NET_ADMIN") {
			t.Fatalf("message %q does not name sudo and CAP_NET_ADMIN", msg)
		}
		if len(h.created) != 0 || h.dev.ListenPort() != 0 {
			t.Fatal("device created after a TUN failure")
		}
	}
}

// Edge case: TUN name taken. The error says another process holds it and
// no longer suggests another --tun: v1 runs one lochnessd per host, so a
// second one on another TUN does not help (plan 3 row 193).
func TestTUNBusy(t *testing.T) {
	h := newHarness(t, Options{TUN: "lochness0"})
	h.tunErr = syscall.EBUSY
	err := h.dev.Apply(bg, cfgWith())
	if !errors.Is(err, ErrTUNBusy) || !strings.Contains(err.Error(), "another process") || strings.Contains(err.Error(), "--tun") {
		t.Fatalf("Apply = %v, want ErrTUNBusy naming another process, without --tun", err)
	}
}

func TestTUNOtherError(t *testing.T) {
	h := newHarness(t, Options{TUN: Userspace})
	boom := errors.New("boom")
	h.tunErr = boom
	err := h.dev.Apply(bg, cfgWith())
	if !errors.Is(err, boom) || errors.Is(err, ErrNeedPrivilege) || !strings.Contains(err.Error(), "creating TUN") {
		t.Fatalf("Apply = %v", err)
	}
	h.tunErr = nil // the next Apply tries again
	if err := h.dev.Apply(bg, cfgWith()); err != nil {
		t.Fatal(err)
	}
}

func TestCreateFailuresCloseEverything(t *testing.T) {
	boom := errors.New("boom")
	cases := map[string]struct {
		setup func(*fakeWG)
		want  string
	}{
		"configure":     {func(f *fakeWG) { f.setErrs = []error{boom} }, "configure"},
		"up":            {func(f *fakeWG) { f.upErr = boom }, "up"},
		"read state":    {func(f *fakeWG) { f.getErr = boom }, "reading device state"},
		"no port":       {func(f *fakeWG) { f.dump = "private_key=00\n" }, "not bound"},
		"invalid port":  {func(f *fakeWG) { f.dump = "listen_port=0\n" }, "invalid listen port"},
		"port overflow": {func(f *fakeWG) { f.dump = "listen_port=70000\n" }, "invalid listen port"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, Options{TUN: Userspace})
			h.next = tc.setup
			err := h.dev.Apply(bg, cfgWith())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Apply = %v, want %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "private_key") {
				t.Fatal("error leaks the UAPI dump")
			}
			if h.last().closed != 1 || h.dev.ListenPort() != 0 || h.dev.tunDev != nil {
				t.Fatal("failed creation left a device behind")
			}
			h.next = nil
			if err := h.dev.Apply(bg, cfgWith()); err != nil || len(h.created) != 2 {
				t.Fatalf("retry: %v, %d devices", err, len(h.created))
			}
		})
	}
}

// A failed update leaves the device in an unknown state, so the next Apply
// rewrites the whole config (replace_peers) even when cfg did not change.
func TestFailedUpdateRewritesFullConfig(t *testing.T) {
	h := newHarness(t, Options{TUN: "lochness0"})
	if err := h.dev.Apply(bg, cfgWith(peerB)); err != nil {
		t.Fatal(err)
	}
	f := h.last()
	boom := errors.New("boom")
	f.setErrs = []error{boom}
	if err := h.dev.Apply(bg, cfgWith(peerB, peerC)); !errors.Is(err, boom) {
		t.Fatalf("Apply = %v, want boom", err)
	}
	if err := h.dev.Apply(bg, cfgWith(peerB, peerC)); err != nil {
		t.Fatal(err)
	}
	if got := f.sets[len(f.sets)-1]; !strings.HasPrefix(got, "private_key=") || !strings.Contains(got, "replace_peers=true\n") {
		t.Fatalf("after a failure got %q, want the full config", got)
	}
	// Reading the port after the rewrite can fail too: dirty again.
	f.getErr = boom
	f.setErrs = []error{boom}
	h.dev.Apply(bg, cfgWith(peerB))
	if err := h.dev.Apply(bg, cfgWith(peerB)); !errors.Is(err, boom) || !strings.Contains(err.Error(), "reading device state") {
		t.Fatalf("Apply = %v, want the port read error", err)
	}
	f.getErr = nil
	if err := h.dev.Apply(bg, cfgWith(peerB)); err != nil {
		t.Fatal(err)
	}
	if got := f.sets[len(f.sets)-1]; !strings.Contains(got, "replace_peers=true\n") {
		t.Fatalf("got %q, want the full config again", got)
	}
}

func TestTUNNameError(t *testing.T) {
	h := newHarness(t, Options{TUN: "lochness0"})
	h.dev.opts.NewTUN = func(string, int) (tun.Device, error) {
		return badNameTUN{tuntest.NewChannelTUN().TUN()}, nil
	}
	if err := h.dev.Apply(bg, cfgWith()); err != nil {
		t.Fatal(err)
	}
	if _, err := h.dev.TUNName(); err == nil || !strings.Contains(err.Error(), "TUN name") {
		t.Fatalf("TUNName = %v, want an error", err)
	}
}

type badNameTUN struct{ tun.Device }

func (badNameTUN) Name() (string, error) { return "", errors.New("no name") }

func TestCloseAndContext(t *testing.T) {
	h := newHarness(t, Options{TUN: Userspace})
	ctx, cancel := context.WithCancel(bg)
	cancel()
	if err := h.dev.Apply(ctx, cfgWith()); !errors.Is(err, context.Canceled) {
		t.Fatalf("Apply with a cancelled ctx = %v", err)
	}
	if err := h.dev.Apply(bg, cfgWith()); err != nil {
		t.Fatal(err)
	}
	if err := h.dev.Close(); err != nil {
		t.Fatal(err)
	}
	if err := h.dev.Close(); err != nil {
		t.Fatal(err)
	}
	if h.last().closed != 1 {
		t.Fatalf("device closed %d times, want 1", h.last().closed)
	}
	if err := h.dev.Apply(bg, cfgWith()); !errors.Is(err, ErrClosed) {
		t.Fatalf("Apply after Close = %v, want ErrClosed", err)
	}
	if h.dev.ListenPort() != 0 || h.dev.tunDev != nil {
		t.Fatal("closed device still reports a port or holds its TUN")
	}
}

// The default hooks reach the real OS: an invalid macOS/Linux TUN name
// fails in wireguard-go without privilege.
func TestDefaultTUNHookInvalidName(t *testing.T) {
	d, err := New(Options{TUN: "bad name with spaces and far too long", Keys: staticKey(key.NewNode())})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Apply(bg, cfgWith()); err == nil {
		d.Close()
		t.Fatal("Apply with an invalid TUN name succeeded")
	}
}

// Apply keeps its own copy: a caller that edits a peer in place and
// applies again gets the edit written.
func TestApplyCopiesConfig(t *testing.T) {
	h := newHarness(t, Options{TUN: "lochness0"})
	cfg := cfgWith(core.PeerConfig{
		NodeKey:    peerB.NodeKey,
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")},
		Endpoints:  []netip.AddrPort{netip.MustParseAddrPort("192.0.2.2:41641")},
	})
	if err := h.dev.Apply(bg, cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Peers[0].Endpoints[0] = netip.MustParseAddrPort("192.0.2.99:41641")
	if err := h.dev.Apply(bg, cfg); err != nil {
		t.Fatal(err)
	}
	f := h.last()
	if len(f.sets) != 2 || !strings.Contains(f.sets[1], "endpoint=192.0.2.99:41641\n") {
		t.Fatalf("IpcSet calls %q, want the edited endpoint written", f.sets)
	}
}

// fakeStack is a NewStackTUN for tests that never create a device.
func fakeStack([]netip.Addr, int) (tun.Device, error) { return tuntest.NewChannelTUN().TUN(), nil }
