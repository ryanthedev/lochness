//go:build !ios

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/adapters/packetfilter"
	"github.com/ryanthedev/lochness/internal/node/adapters/sshserver"
	"github.com/ryanthedev/lochness/internal/node/adapters/statestore"
	"github.com/ryanthedev/lochness/internal/node/adapters/wgdevice"
	"github.com/ryanthedev/lochness/internal/node/adapters/wgdevice/netstackdev"
	"github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/clock"
)

// The daemon can serve SSH only as root on an OS TUN; then it has the
// SSH server as service, host key provider, user lookup and serve-failure
// report (its host key created in the state dir). Without a host key or its own binary
// it has no server, logged.
func TestP8_SSHDeps(t *testing.T) {
	saved, savedExe := geteuid, executable
	t.Cleanup(func() { geteuid, executable = saved, savedExe })
	var logs bytes.Buffer
	logger := log.New(&logs, "", 0)
	for _, c := range []struct {
		euid int
		tun  string
		want bool
	}{{0, "utun", true}, {0, "lochness0", true}, {0, wgdevice.Userspace, false}, {501, "utun", false}} {
		geteuid = func() int { return c.euid }
		dir := t.TempDir()
		d := sshDeps(nil, c.tun, dir, nil, nil, logger)
		served := d.Service != nil && d.HostKeys != nil && d.LookupUID != nil && d.ServeFailure != nil
		if d.Capable != c.want || served != c.want || d.HostSSHD == nil {
			t.Errorf("euid %d %s: %+v", c.euid, c.tun, d)
		}
		if _, err := os.Stat(filepath.Join(dir, sshserver.HostKeyFile)); (err == nil) != c.want {
			t.Errorf("euid %d %s: host key %v", c.euid, c.tun, err)
		}
		if c.want && (len(d.HostKeys.HostKeys()) != 1 || wire.CheckSSHHostKeys(d.HostKeys.HostKeys()) != nil) {
			t.Errorf("host keys %q", d.HostKeys.HostKeys())
		}
		if c.want && d.ServeFailure() != "" { // the server's, not started: nothing failing
			t.Errorf("serve failure %q", d.ServeFailure())
		}
	}
	geteuid = func() int { return 0 }
	if d := sshDeps(nil, "utun", filepath.Join(t.TempDir(), "missing"), nil, nil, logger); d.Service != nil || !d.Capable ||
		!strings.Contains(logs.String(), "warning: no mesh SSH server: sshserver: host key") {
		t.Errorf("no host key: %+v %q", d, logs.String())
	}
	executable = func() (string, error) { return "", errors.New("no /proc") }
	if d := sshDeps(nil, "utun", t.TempDir(), nil, nil, logger); d.Service != nil || !strings.Contains(logs.String(), "its session helper): no /proc") {
		t.Errorf("no binary: %+v %q", d, logs.String())
	}
}

// run dispatches the session helper before anything else (no flags,
// locks or state).
func TestP8_RunDispatchesHelper(t *testing.T) {
	saved := sshHelper
	t.Cleanup(func() { sshHelper = saved })
	sshHelper = func(io.Writer) int { return 42 }
	if code := run([]string{sshserver.HelperArg, "--state", "/nonexistent"}, io.Discard, io.Discard); code != 42 {
		t.Fatal(code)
	}
}

// hostSSHD sees a listener on the loopback port 22 addresses (here a
// test listener standing in), and nothing once it is gone.
func TestP8_HostSSHD(t *testing.T) {
	saved := hostSSHDAddrs
	t.Cleanup(func() { hostSSHDAddrs = saved })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hostSSHDAddrs = []string{"[::1]:1", ln.Addr().String()}
	if !hostSSHD() {
		t.Fatal("a listening sshd not seen")
	}
	ln.Close()
	if hostSSHD() {
		t.Fatal("a closed port seen as an sshd")
	}
}

// meshSSH runs a real Backend on the daemon's state store and wiring
// (root, an OS TUN, a granted peer) with the stored SSH settings set,
// and returns what the peer's connection to mesh port 22 answers, the
// status and how many packets the in-tunnel stack took. A host sshd
// listens on *:22.
func meshSSH(t *testing.T, set core.SSHSettings) (banner string, st localapi.Status, taken uint64) {
	t.Helper()
	saved := geteuid
	t.Cleanup(func() { geteuid = saved })
	geteuid = func() int { return 0 }
	dir := t.TempDir()
	states, err := statestore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer states.Close()
	if err := states.SaveSSH(context.Background(), set); err != nil {
		t.Fatal(err)
	}
	var l late
	svc, err := inTunnel(&l)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	host, peer := new(netstackdev.Stack), new(netstackdev.Stack)
	hostDev := newStack(t, host.NewTUN, tSelf4, tSelf6)
	peerDev := newStack(t, peer.NewTUN, tPeer4, tPeer6)
	defer peerDev.Close()
	l.filter = packetfilter.New(filterOptions("linux", "lochness0", packetfilter.Chain(svc), 0))
	w := l.filter.Wrap(hostDev)
	defer w.Close()
	go relay(w, peerDev)
	go relay(peerDev, w)
	hostLn, err := host.Net().ListenTCPAddrPort(netip.AddrPortFrom(netip.Addr{}, 22)) // the host's sshd on *:22
	if err != nil {
		t.Fatal(err)
	}
	defer hostLn.Close()
	go func() {
		for {
			c, err := hostLn.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("SSH-2.0-host\r\n"))
			c.Close()
		}
	}()

	ctl := &fakeControl{nm: wire.MapResponse{
		Self:            wire.Node{ID: 1, Name: "target", NodeKey: tSelfKey, Addresses: tSelfs},
		Peers:           []wire.Node{{ID: 2, Name: "peer", NodeKey: tPeerKey, Addresses: tPeers, AllowedIPs: tPeers}},
		OverlayPrefixes: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fd7a:115c:a1e0::/48")},
		PacketFilter:    []wire.FilterRule{tAllowAll},
		SSH:             []wire.SSHGrant{{PeerID: 2, Users: []string{"alice"}}},
	}}
	node := &fakeNode{}
	auth := &lateAuth{}
	b := core.NewBackend(core.BackendDeps{Identity: node, Control: ctl, State: node, Endpoints: node,
		Reconciler: core.NewReconciler(core.ReconcilerDeps{DataPlane: node, Router: node, Filter: withServices{l.filter, svc}}), Clock: clock.Real{}, Random: rand.Reader,
		SSH: sshDeps(states, "lochness0", dir, svc, auth, log.New(io.Discard, "", 0))})
	auth.SSHAuthorizer = b
	defer b.Close()
	if err := b.RestoreSSH(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := b.Up(ctx, core.Prefs{ServerURL: "http://ctl.test", AuthKey: "k"}); err != nil {
		t.Fatal(err)
	}
	defer b.Down(context.Background())
	c, err := peer.Net().DialContextTCPAddrPort(ctx, netip.AddrPortFrom(tSelf4, 22))
	if err != nil {
		t.Fatalf("dial mesh :22: %v", err)
	}
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	line := make([]byte, 64)
	n, _ := io.ReadAtLeast(c, line, len("SSH-2.0-host\r\n"))
	c.Close()
	return string(line[:n]), b.Status(), svc.Stats().Taken
}

// DW-3.3 at the wiring (with Phase 4's server): SSH is off here, so no
// listener is opened on the in-tunnel stack, the filter admits nothing
// for SSH, and the granted peer's connection to mesh port 22 falls
// through to the OS (the host's sshd).
func TestP8_DW_3_3_DaemonServesNoSSH(t *testing.T) {
	banner, st, taken := meshSSH(t, core.SSHSettings{Users: []string{"alice"}})
	if banner != "SSH-2.0-host\r\n" || st.SSHEnabled || taken != 0 {
		t.Fatalf("mesh :22 answered %q (want the host's sshd), enabled %v, the in-tunnel stack took %d packets", banner, st.SSHEnabled, taken)
	}
}

// Phase 4 at the wiring: SSH on (stored, loaded at daemon start, no
// --ssh on this Up): the granted peer's mesh port 22 is lochness's SSH
// server, inside the tunnel, while the host sshd keeps *:22.
func TestP8_DaemonServesSSH(t *testing.T) {
	banner, st, taken := meshSSH(t, core.SSHSettings{Enabled: true, Users: []string{"alice"}})
	if !strings.HasPrefix(banner, "SSH-2.0-lochness\r\n") || !st.SSHEnabled || taken == 0 || len(st.SSHWarnings) != 0 {
		t.Fatalf("mesh :22 answered %q (want lochness), enabled %v, warnings %q, the in-tunnel stack took %d packets", banner, st.SSHEnabled, st.SSHWarnings, taken)
	}
}
