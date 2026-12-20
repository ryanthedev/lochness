package nebridge

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/netaddr"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/adapters/control"
	"github.com/ryanthedev/lochness/internal/node/adapters/dns"
	"github.com/ryanthedev/lochness/internal/node/adapters/nesettings"
	"github.com/ryanthedev/lochness/internal/node/adapters/statestore"
	"github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/poll"
)

var (
	svc9    = netip.MustParseAddr("10.213.255.254")
	subnet9 = netip.MustParsePrefix("10.1.0.0/16")
)

// peer9 is a peer named name at 100.64.0.(n) offering an approved
// exit node (both default routes primary) or, with route, that subnet.
func peer9(n byte, name string, routes ...netip.Prefix) wire.Node {
	var raw [32]byte
	raw[0], raw[31] = n, 9
	a := netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, 0, n}), 32)
	return wire.Node{ID: uint64(n), Name: name, NodeKey: keys.NodePublicFromRaw32(raw), Addresses: []netip.Prefix{a},
		AllowedIPs: slices.Concat([]netip.Prefix{a}, routes), PrimaryRoutes: routes}
}

func dns9(svc netip.Addr) *wire.DNSConfig {
	return &wire.DNSConfig{Suffix: "lochness.internal", ServiceAddr: svc, SearchDomains: []string{"lochness.internal"},
		Records: map[string][]netip.Addr{"exit.lochness.internal": {netip.MustParseAddr("100.64.0.9")}}}
}

// settings9 is one apply_settings JSON as nesettings renders it.
type settings9 struct {
	IncludedRoutes []netip.Prefix `json:"included_routes"`
	DNS            *struct {
		Servers      []netip.Addr `json:"servers"`
		MatchDomains []string     `json:"match_domains"`
		Global       bool         `json:"global"`
	} `json:"dns"`
}

func (h *testHost) settings(t *testing.T) []settings9 {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]settings9, len(h.applied))
	for i, js := range h.applied {
		if err := json.Unmarshal([]byte(js), &out[i]); err != nil {
			t.Fatalf("settings %s: %v", js, err)
		}
	}
	return out
}

func (s settings9) exit() bool {
	return slices.Contains(s.IncludedRoutes, netaddr.DefaultRouteV4) && slices.Contains(s.IncludedRoutes, netaddr.DefaultRouteV6) &&
		s.DNS != nil && s.DNS.Global && slices.Equal(s.DNS.MatchDomains, []string{""})
}

// waitApplied waits until the last apply satisfies cond.
func waitApplied(t *testing.T, host *testHost, what string, cond func(settings9) bool) settings9 {
	t.Helper()
	var last settings9
	poll.Until(t, 10*time.Second, what, func() bool {
		ss := host.settings(t)
		if len(ss) == 0 {
			return false
		}
		last = ss[len(ss)-1]
		return cond(last)
	}, func() string { host.mu.Lock(); defer host.mu.Unlock(); return strings.Join(host.applied, "\n") })
	return last
}

// blockedExit reports whether s routes both default routes into the
// tunnel and sends every name into it (the exit node failing closed).
func (s settings9) blockedExit(svc netip.Addr) bool {
	return s.exit() && slices.Equal(s.DNS.Servers, []netip.Addr{svc})
}

var blockedSvc = netip.MustParseAddr("192.0.2.53") // nesettings' blocked DNS

// DW-9.1 and plan 4 row 89 (lead ruling): exit_node in the config while
// the server runs no MagicDNS is refused with an error naming MagicDNS
// (bridge.exit_node_error, logged); the tunnel stays Running for the
// tailnet but, with no exit node stored, internet traffic fails closed:
// both default routes into the tunnel and every name to an address no
// peer holds (no DNS leak). A restart with that choice still saved comes
// up the same way from its first apply; exit_node "" clears the block.
func TestP4_DW_9_1_ExitNodeNoMagicDNS(t *testing.T) {
	f := newFakeServer(t)
	f.set(func(f *fakeServer) {
		f.peers = []wire.Node{peer9(9, "exit", netaddr.DefaultRouteV4, netaddr.DefaultRouteV6)}
	})
	dir := t.TempDir()
	b, host, _ := testBridge(t, Options{})
	h := startT(t, b, fakeURL, dir, `,"auth_key":"`+testAuthKey+`","exit_node":"exit"`)
	st := waitStatus(t, b, h, "the exit node refused", func(st status) bool { return st.Bridge.ExitNodeError != "" })
	want := "Exit node exit refused: MagicDNS is off on the server; an exit node needs it to carry DNS. Internet is blocked until you pick another exit node or turn it off."
	if st.Bridge.ExitNodeError != want || !host.has("exit node not used: ") || st.BackendState != "Running" {
		t.Fatalf("status %+v", st)
	}
	waitApplied(t, host, "the refused exit node failing closed", func(s settings9) bool { return s.blockedExit(blockedSvc) })
	if raw, _ := b.Status(h); bytes.Contains(raw, []byte(testAuthKey)) {
		t.Fatalf("status carries the auth key: %s", raw)
	}
	check(t, b.Stop(h))
	if st := loadState(t, dir); st.ExitNode != "exit" {
		t.Fatalf("stored exit node %q, want the refused choice saved", st.ExitNode)
	}

	// Restart with the choice still saved, the server not answering yet:
	// the first apply already blocks.
	f.set(func(f *fakeServer) { f.down = true })
	host.mu.Lock()
	host.applied = nil
	host.mu.Unlock()
	h = startT(t, b, fakeURL, dir, `,"exit_node":"exit"`)
	waitApplied(t, host, "the restart failing closed", func(settings9) bool { return true })
	for i, s := range host.settings(t) {
		if !s.blockedExit(blockedSvc) {
			t.Fatalf("apply %d after the restart does not block: %+v", i, s)
		}
	}
	check(t, b.Stop(h))

	// None clears the block.
	f.set(func(f *fakeServer) { f.down = false })
	h = startT(t, b, fakeURL, dir, `,"exit_node":""`)
	waitStatus(t, b, h, "Running", func(st status) bool { return running(st) && st.Bridge.SettingsApplied })
	if s := host.settings(t); s[len(s)-1].DNS != nil || slices.Contains(s[len(s)-1].IncludedRoutes, netaddr.DefaultRouteV4) {
		t.Fatalf("exit node off still blocks: %+v", s[len(s)-1])
	}
}

// Row 89: an exit_node that names no exit offer, with none stored, fails
// closed the same way (MagicDNS on: every name to its address, answered
// SERVFAIL); with a valid one stored the stored one stays in use and the
// message says so; picking a valid one clears the block.
func TestExitNodeUnknown(t *testing.T) {
	f := newFakeServer(t)
	f.set(func(f *fakeServer) { f.dns = dns9(svc9) })
	dir := t.TempDir()
	b, host, _ := testBridge(t, Options{})
	h := startT(t, b, fakeURL, dir, `,"auth_key":"`+testAuthKey+`","exit_node":"nobody"`)
	st := waitStatus(t, b, h, "the exit node refused", func(st status) bool { return st.Bridge.ExitNodeError != "" })
	if want := "Exit node nobody refused: " + core.ErrExitNodeUnknown.Error() + ". Internet is blocked until you pick another exit node or turn it off."; st.Bridge.ExitNodeError != want {
		t.Fatalf("exit_node_error %q", st.Bridge.ExitNodeError)
	}
	waitApplied(t, host, "the refused exit node failing closed", func(s settings9) bool { return s.blockedExit(svc9) })
	check(t, b.Stop(h))

	// The refused choice is stored now but no fallback: another refused
	// pick blocks too (never "nobody stays in use").
	h = startT(t, b, fakeURL, dir, `,"exit_node":"other"`)
	st = waitStatus(t, b, h, "the second refusal", func(st status) bool { return st.Bridge.ExitNodeError != "" })
	if want := "Exit node other refused: " + core.ErrExitNodeUnknown.Error() + ". Internet is blocked until you pick another exit node or turn it off."; st.Bridge.ExitNodeError != want {
		t.Fatalf("exit_node_error %q", st.Bridge.ExitNodeError)
	}
	check(t, b.Stop(h))

	f.set(func(f *fakeServer) {
		f.peers = []wire.Node{peer9(9, "exit", netaddr.DefaultRouteV4, netaddr.DefaultRouteV6)}
	})
	h = startT(t, b, fakeURL, dir, `,"exit_node":"exit"`)
	st = waitStatus(t, b, h, "Running on exit", running)
	check(t, b.Stop(h))
	if st.Bridge.ExitNodeError != "" || loadState(t, dir).ExitNode != "exit" {
		t.Fatalf("a valid pick: %+v", st)
	}

	h = startT(t, b, fakeURL, dir, `,"exit_node":"nobody"`)
	st = waitStatus(t, b, h, "the exit node refused", func(st status) bool { return st.Bridge.ExitNodeError != "" })
	if want := "Exit node nobody refused: " + core.ErrExitNodeUnknown.Error() + ". Exit node exit stays in use."; st.Bridge.ExitNodeError != want {
		t.Fatalf("exit_node_error %q", st.Bridge.ExitNodeError)
	}
}

// exitRefusal without the core's "--exit-node NAME: " prefix keeps the
// whole error as the reason; derefOr of nil (no exit_node) is "".
func TestExitRefusalText(t *testing.T) {
	if got := exitRefusal("x", "", true, errors.New("odd")); got != "Exit node x refused: odd. Internet is blocked until you pick another exit node or turn it off." {
		t.Fatal(got)
	}
	if v := " e "; derefOr(nil) != "" || derefOr(&v) != "e" {
		t.Fatal("derefOr")
	}
}

// Finding D: the stored exit node's MagicDNS address is start DNS only
// for the same server (canonical URL; http to https on the same host and port counted the same),
// never across a move, nor when the config's URL does not parse.
func TestStartDNSSameServerOnly(t *testing.T) {
	dir := t.TempDir()
	s, err := statestore.Open(dir)
	check(t, err)
	t.Cleanup(func() { check(t, s.Close()) })
	check(t, s.Save(context.Background(), core.State{ServerURL: "http://a.example", ExitNode: "exit", ExitDNSAddr: svc9, ExitDNSSuffix: "lochness.internal"}))
	tn := newTunnel(&testHost{secrets: map[string][]byte{}}, Options{Logf: t.Logf}, poolTuning{}, 1, Config{ServerURL: "http://a.example"})
	ctrl := control.New(control.Options{})
	for _, c := range []struct {
		url  string
		want bool
	}{{"http://A.example:80/", true}, {"https://a.example:80", true}, {"https://a.example", false}, {"", true}, {"http://b.example", false}, {"ftp://a.example", false}} {
		tn.exitStored = ""
		got := tn.startDNS(s, ctrl, Config{ServerURL: c.url})
		if (got != nil) != c.want || c.want && (tn.exitStored != "exit" || !slices.Equal(got.Servers, []netip.Addr{svc9})) {
			t.Errorf("%q: start DNS %+v, stored %q; want %v", c.url, got, tn.exitStored, c.want)
		}
	}
}

// DW-9.1 through the bridge: an exit node and accepted routes yield both
// default routes, the subnet and the service address in included_routes
// and all-names DNS at the netmap's ServiceAddr; restarted with the exit
// peer gone, the very first settings already carry the default routes
// and global DNS (fail closed before control answers) and keep them; with
// MagicDNS also off the global dns object is kept, never null; with no
// exit node and MagicDNS off, dns is null. The prefs reach the state.
func TestP4_DW_9_1_BridgeExitNodeAndRoutes(t *testing.T) {
	f := newFakeServer(t)
	exit, router := peer9(9, "exit", netaddr.DefaultRouteV4, netaddr.DefaultRouteV6), peer9(10, "router", subnet9)
	f.set(func(f *fakeServer) { f.dns, f.peers = dns9(svc9), []wire.Node{exit, router} })
	dir := t.TempDir()
	b, host, _ := testBridge(t, Options{})
	h := startT(t, b, fakeURL, dir, `,"auth_key":"`+testAuthKey+`","exit_node":"exit","accept_routes":true`)
	s := waitApplied(t, host, "exit node settings", settings9.exit)
	for _, p := range []netip.Prefix{subnet9, netip.PrefixFrom(svc9, 32)} {
		if !slices.Contains(s.IncludedRoutes, p) {
			t.Fatalf("included_routes %v lacks %v", s.IncludedRoutes, p)
		}
	}
	if !slices.Equal(s.DNS.Servers, []netip.Addr{svc9}) {
		t.Fatalf("dns servers %v", s.DNS.Servers)
	}
	waitStatus(t, b, h, "Running", running)
	check(t, b.Stop(h))
	if st := loadState(t, dir); st.ExitNode != "exit" || !st.AcceptRoutes {
		t.Fatalf("stored prefs %+v", st)
	}

	// Restart with the exit peer gone: fail closed from the first apply.
	f.set(func(f *fakeServer) { f.peers = []wire.Node{router} })
	host.mu.Lock()
	host.applied = nil
	host.mu.Unlock()
	h = startT(t, b, fakeURL, dir, `,"exit_node":"exit","accept_routes":true`)
	st := waitStatus(t, b, h, "Running without the exit peer", func(st status) bool { return running(st) && st.Bridge.SettingsApplied })
	ss := host.settings(t)
	if len(ss) == 0 {
		t.Fatal("no apply after the restart")
	}
	for i, s := range ss {
		if !s.exit() {
			t.Fatalf("apply %d after the restart lost the exit node's routes or DNS: %+v", i, s)
		}
	}
	if len(st.Warnings) == 0 {
		t.Fatalf("no warning for the missing exit node: %+v", st)
	}
	check(t, b.Stop(h))
	if host.has("closing the MagicDNS resolver") {
		t.Fatalf("a stop logged a resolver close failure: %q", host.lines())
	}

	// MagicDNS off too: the all-names DNS stays.
	f.set(func(f *fakeServer) { f.dns = nil })
	h = startT(t, b, fakeURL, dir, `,"exit_node":"exit"`)
	waitStatus(t, b, h, "Running with MagicDNS off", func(st status) bool { return running(st) && st.Bridge.SettingsApplied })
	for i, s := range host.settings(t) {
		if !s.exit() {
			t.Fatalf("apply %d with MagicDNS off dropped the exit node's DNS or routes: %+v", i, s)
		}
	}
	check(t, b.Stop(h))

	// No exit node, MagicDNS off: dns null, no default route.
	host.mu.Lock()
	host.applied = nil
	host.mu.Unlock()
	h = startT(t, b, fakeURL, dir, `,"exit_node":""`)
	waitApplied(t, host, "settings without the exit node, with the stored accepted route", func(s settings9) bool {
		return slices.Contains(s.IncludedRoutes, subnet9)
	})
	waitStatus(t, b, h, "Running", running)
	for i, s := range host.settings(t) {
		if s.DNS != nil || slices.Contains(s.IncludedRoutes, netaddr.DefaultRouteV4) || slices.Contains(s.IncludedRoutes, netaddr.DefaultRouteV6) {
			t.Fatalf("apply %d with the exit node deselected and MagicDNS off: %+v", i, s)
		}
	}
}

// osDNS turns the resolver's OSConfig into the router's dns object;
// Restore clears it, and after the router closed (a stop) it is nothing.
func TestOSDNS(t *testing.T) {
	fails := failApplier{errors.New("swift says no")}
	r := nesettings.New(nesettings.Options{Applier: fails})
	o := osDNS{r}
	ctx := context.Background()
	if err := o.Set(ctx, dns.OSConfig{Nameservers: []netip.Addr{svc9}, MatchDomains: []string{"x"}}); !errors.Is(err, fails.err) {
		t.Fatalf("Set = %v", err)
	}
	if err := o.Restore(ctx); !errors.Is(err, fails.err) {
		t.Fatalf("Restore with the apply failing = %v", err)
	}
	r.Close()
	if err := o.Restore(ctx); err != nil {
		t.Fatalf("Restore after Close = %v", err)
	}
}

type failApplier struct{ err error }

func (a failApplier) Apply(context.Context, []byte) (int, error) { return -1, a.err }

// Resolve (lc_resolve): a tailnet name or a bare label gives its
// addresses; the suffix none; an unknown or outside name an error; an
// empty or over-long name or an unknown handle is refused; a tunnel that
// did not build says so.
func TestResolve(t *testing.T) {
	f := newFakeServer(t)
	f.set(func(f *fakeServer) { f.dns = dns9(svc9) })
	ch := tuntest.NewChannelTUN()
	b, _, _ := testBridge(t, Options{
		NewTUN: func(int) (tun.Device, func(int) error, error) {
			return ch.TUN(), func(int) error { return nil }, nil
		},
	})
	h := startT(t, b, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)
	waitStatus(t, b, h, "Running", running)
	poll.Until(t, 10*time.Second, "MagicDNS applied", func() bool {
		js, err := b.Resolve(h, "exit")
		return err == nil && !bytes.Contains(js, []byte("MagicDNS is off"))
	}, nil)
	for name, want := range map[string]string{
		"exit":                     `{"v":1,"name":"exit.lochness.internal","addrs":["100.64.0.9"]}`,
		"EXIT.lochness.internal.":  `{"v":1,"name":"exit.lochness.internal","addrs":["100.64.0.9"]}`,
		"lochness.internal":        `{"v":1,"name":"lochness.internal","addrs":[]}`,
		"nobody.lochness.internal": `{"v":1,"name":"nobody.lochness.internal","error":"dns: no such tailnet name: nobody.lochness.internal"}`,
		"example.com":              `{"v":1,"error":"dns: not a tailnet name: \"example.com\" is not under lochness.internal"}`,
	} {
		js, err := b.Resolve(h, name)
		if err != nil || string(js) != want {
			t.Errorf("Resolve(%q) = %s %v, want %s", name, js, err, want)
		}
	}
	// Exercise the DNS->filter Inject callback wired in tunnel.build.
	selfAddr := statusOf(t, b, h).Self.Addresses[0].Addr()
	// Minimal DNS A query for "exit.lochness.internal." (header 12B + qname + qtype/qclass).
	qPayload := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		4, 'e', 'x', 'i', 't', 8, 'l', 'o', 'c', 'h', 'n', 'e', 's', 's', 8, 'i', 'n', 't', 'e', 'r', 'n', 'a', 'l', 0,
		0x00, 0x01, 0x00, 0x01,
	}
	pkt := make([]byte, 20+8+len(qPayload))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8], pkt[9] = 64, 17 // TTL=64, UDP
	copy(pkt[12:16], selfAddr.AsSlice())
	copy(pkt[16:20], svc9.AsSlice())
	binary.BigEndian.PutUint16(pkt[20:22], 12345)
	binary.BigEndian.PutUint16(pkt[22:24], 53)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(qPayload)))
	copy(pkt[28:], qPayload)
	b.mu.Lock()
	tun := b.tunnels[h]
	b.mu.Unlock()
	reply := make(chan []byte, 1)
	go func() { reply <- <-ch.Inbound }()
	if !tun.n.Load().dns.Outbound(pkt) {
		t.Fatal("dns.Outbound did not handle local MagicDNS query")
	}
	select {
	case resp := <-reply:
		if len(resp) < 28 {
			t.Fatalf("injected DNS reply too short: %d bytes", len(resp))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for injected DNS reply")
	}

	for _, name := range []string{"", strings.Repeat("a", MaxNameBytes+1)} {
		if _, err := b.Resolve(h, name); Code(err) != CodeInvalid {
			t.Errorf("Resolve of a %d-byte name = %v", len(name), err)
		}
	}
	if _, err := b.Resolve(h+100, "exit"); Code(err) != CodeNoHandle {
		t.Errorf("Resolve on no handle = %v", err)
	}
	// A tunnel whose node did not build.
	tn := newTunnel(&testHost{}, Options{}, poolTuning{}, 1, Config{})
	if js := tn.resolve("exit"); !strings.Contains(string(js), `"error":"the tunnel did not start`) {
		t.Fatalf("resolve before a node: %s", js)
	}
}

// peerRoutes counts the OS packets no peer's AllowedIPs cover (wireguard-go
// drops them): every packet before the first Apply, then only those
// outside the hosts and prefixes of the last successful one; packets the
// filter took (size 0) and short ones are not counted.
func TestNoPeerDropped(t *testing.T) {
	r := &peerRoutes{}
	ch := tuntest.NewChannelTUN()
	dev := r.wrap(ch.TUN())
	defer dev.Close()
	read := func(pkts ...[]byte) {
		t.Helper()
		for _, p := range pkts {
			go func() { ch.Outbound <- p }() // unbuffered: Read takes it
			bufs, sizes := [][]byte{make([]byte, 16+1500)}, []int{0}
			if n, err := dev.Read(bufs, sizes, 16); err != nil || n != 1 {
				t.Fatalf("Read = %d %v", n, err)
			}
		}
	}
	v4 := func(dst string) []byte {
		p := make([]byte, 20)
		p[0] = 0x45
		copy(p[16:], netip.MustParseAddr(dst).AsSlice())
		return p
	}
	v6 := func(dst string) []byte {
		p := make([]byte, 40)
		p[0] = 0x60
		copy(p[24:], netip.MustParseAddr(dst).AsSlice())
		return p
	}
	read(v4("100.64.0.9"))
	if r.dropped.Load() != 1 {
		t.Fatalf("before any Apply: %d dropped", r.dropped.Load())
	}
	r.set([]core.PeerConfig{{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.9/32"), subnet9}},
		{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("fd7a::9/128")}}})
	read(v4("100.64.0.9"), v4("10.1.2.3"), v6("fd7a::9"), v4("203.0.113.9"), v6("2001:db8::1"), []byte{0x45, 0})
	if r.dropped.Load() != 3 {
		t.Fatalf("dropped %d, want 3 (203.0.113.9 and 2001:db8::1 added)", r.dropped.Load())
	}
	r.set([]core.PeerConfig{{AllowedIPs: []netip.Prefix{netaddr.DefaultRouteV4, netaddr.DefaultRouteV6}}})
	read(v4("203.0.113.9"), v6("2001:db8::1"))
	if r.dropped.Load() != 3 {
		t.Fatalf("an exit peer's default routes did not cover: %d dropped", r.dropped.Load())
	}
	if _, ok := destination(make([]byte, 40), 20, 30); ok {
		t.Fatal("destination past the buffer")
	}
	if _, ok := destination(make([]byte, 40), 0, 0); ok {
		t.Fatal("destination of an empty packet")
	}
}

// Config's exit_node and accept_routes: absent = nil (the stored choice),
// present = that value; an over-long exit_node is refused; String shows
// both.
func TestConfigExitNodeAndAcceptRoutes(t *testing.T) {
	base := `{"v":1,"server_url":"http://x","state_dir":"/tmp/s"`
	c, err := ParseConfig([]byte(base + `}`))
	if err != nil || c.ExitNode != nil || c.AcceptRoutes != nil {
		t.Fatalf("absent: %+v %v", c, err)
	}
	if s := c.String(); !strings.Contains(s, "ExitNode:stored AcceptRoutes:stored") {
		t.Fatalf("String %s", s)
	}
	c, err = ParseConfig([]byte(base + `,"exit_node":"","accept_routes":false}`))
	if err != nil || c.ExitNode == nil || *c.ExitNode != "" || c.AcceptRoutes == nil || *c.AcceptRoutes {
		t.Fatalf("present: %+v %v", c, err)
	}
	if s := c.String(); !strings.Contains(s, `ExitNode:"" AcceptRoutes:false`) {
		t.Fatalf("String %s", s)
	}
	if _, err := ParseConfig([]byte(base + `,"exit_node":"` + strings.Repeat("a", MaxExitNodeBytes+1) + `"}`)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("long exit_node = %v", err)
	}
}

// A state store that does not load gives no StartDNS (logged); Up then
// fails on the same Load, so the start ends with that error.
func TestStartDNSLoadFailure(t *testing.T) {
	newFakeServer(t)
	useStates(t, func(s stateStore) stateStore { return failingStates{stateStore: s, load: errors.New("disk on fire")} })
	b, host, _ := testBridge(t, Options{})
	h := startT(t, b, fakeURL, t.TempDir(), `,"auth_key":"`+testAuthKey+`"`)
	waitStatus(t, b, h, "the start error", func(st status) bool { return st.Bridge.StartError != nil })
	if !host.has("reading the stored exit node: disk on fire") {
		t.Fatalf("logs %q", host.lines())
	}
}

// DW-9.7 (Go side): a status carrying an exit_node_error (a new choice
// refused, failing closed: it stands in place of the core's warning for
// the missing exit node, plan 4 row 99) holds no trace of the auth key
// the config carried, nor do the logs (testBridge's cleanup checks every
// line).
func TestP4_DW_9_7_StatusCarriesNoSecret(t *testing.T) {
	f := newFakeServer(t)
	f.set(func(f *fakeServer) {
		f.dns, f.peers = dns9(svc9), []wire.Node{peer9(9, "exit", netaddr.DefaultRouteV4, netaddr.DefaultRouteV6)}
	})
	dir := t.TempDir()
	b, _, _ := testBridge(t, Options{})
	h := startT(t, b, fakeURL, dir, `,"auth_key":"`+testAuthKey+`","exit_node":"exit"`)
	waitStatus(t, b, h, "Running", running)
	check(t, b.Stop(h))
	f.set(func(f *fakeServer) { f.peers = nil })
	h = startT(t, b, fakeURL, dir, `,"auth_key":"`+testAuthKey+`","exit_node":"nobody"`)
	st := waitStatus(t, b, h, "the refusal", func(st status) bool { return running(st) && st.Bridge.ExitNodeError != "" })
	raw, err := b.Status(h)
	check(t, err)
	if bytes.Contains(raw, []byte(testAuthKey)) || bytes.Contains(raw, []byte("lnauth-")) {
		t.Fatalf("status carries the auth key: %s", raw)
	}
	if len(st.Warnings) != 0 || !strings.Contains(st.Bridge.ExitNodeError, "nobody") {
		t.Fatalf("warnings %q, exit_node_error %q", st.Warnings, st.Bridge.ExitNodeError)
	}
}

// The no-peer counter's Read allocates nothing per packet once a table is
// published (the TUN read path's 0 allocs/op).
func TestNoPeerCounterAllocs(t *testing.T) {
	r := &peerRoutes{}
	r.set([]core.PeerConfig{{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.9/32"), subnet9}}})
	pkt := make([]byte, 16+20)
	pkt[16] = 0x45
	copy(pkt[16+16:], []byte{203, 0, 113, 9})
	dev := &countingTUN{Device: oneShotTUN{pkt}, r: r}
	bufs, sizes := [][]byte{pkt}, []int{0}
	if n := testing.AllocsPerRun(1000, func() {
		if _, err := dev.Read(bufs, sizes, 16); err != nil {
			t.Fatal(err)
		}
	}); n != 0 {
		t.Fatalf("Read allocates %v per call", n)
	}
	if r.dropped.Load() < 1000 {
		t.Fatalf("dropped %d", r.dropped.Load())
	}
}

// oneShotTUN reads its one packet (in place) every time.
type oneShotTUN struct{ pkt []byte }

func (o oneShotTUN) Read(_ [][]byte, sizes []int, offset int) (int, error) {
	sizes[0] = len(o.pkt) - offset
	return 1, nil
}
func (oneShotTUN) File() *os.File                   { return nil }
func (oneShotTUN) Write([][]byte, int) (int, error) { return 0, nil }
func (oneShotTUN) MTU() (int, error)                { return 1280, nil }
func (oneShotTUN) Name() (string, error)            { return "one", nil }
func (oneShotTUN) Events() <-chan tun.Event         { return nil }
func (oneShotTUN) Close() error                     { return nil }
func (oneShotTUN) BatchSize() int                   { return 1 }
