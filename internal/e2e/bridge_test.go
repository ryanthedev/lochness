package e2e

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"runtime"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/node/adapters/statestore"
	nodecore "github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/node/nebridge"
	"github.com/ryanthedev/lochness/internal/platform/poll"
)

// bridgeFD is the utun fd the fake Swift host reports for every apply.
const bridgeFD = 7

// bridgeHost is a fake Swift side for one Bridge: a Keychain map, the log
// lines Host.Log got, and an apply_settings that answers at once with
// bridgeFD, unless hold is set (the request then stays outstanding).
type bridgeHost struct {
	b          atomic.Pointer[nebridge.Bridge]
	hold       atomic.Bool
	mu         sync.Mutex
	logs       []string
	secrets    map[string][]byte
	applies    []string // every settings JSON asked for
	answerErrs []error
}

func (h *bridgeHost) Log(level int, msg string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.logs = append(h.logs, fmt.Sprint(level, " ", msg))
}

func (h *bridgeHost) ApplySettings(t int32, reqID int64, js []byte) {
	h.mu.Lock()
	h.applies = append(h.applies, string(js))
	h.mu.Unlock()
	if h.hold.Load() {
		return
	}
	if err := h.b.Load().SettingsDone(t, reqID, bridgeFD, ""); err != nil {
		h.mu.Lock()
		h.answerErrs = append(h.answerErrs, err)
		h.mu.Unlock()
	}
}

func (h *bridgeHost) SecretGet(name string) ([]byte, bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	v, ok := h.secrets[name]
	return bytes.Clone(v), ok, nil // the caller zeroes what it gets
}

func (h *bridgeHost) SecretPut(name string, value []byte) (bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.secrets[name]; ok {
		return true, nil
	}
	h.secrets[name] = bytes.Clone(value)
	return false, nil
}

func (h *bridgeHost) SecretReplace(name string, value []byte) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.secrets[name] = bytes.Clone(value)
	return nil
}

func (h *bridgeHost) SecretDelete(name string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.secrets, name)
	return nil
}

// keychain is a copy of the fake Keychain.
func (h *bridgeHost) keychain() map[string][]byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	return maps.Clone(h.secrets)
}

func (h *bridgeHost) heldApplies() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.applies)
}

// chanTUN is a bridge node's TUN: a tuntest channel TUN whose inbound
// packets a goroutine drains. It answers ICMP echo requests itself (the
// channel TUN has no IP stack) and queues everything else on replies.
// Close stops that goroutine and waits for it.
type chanTUN struct {
	tun.Device
	ch      *tuntest.ChannelTUN
	replies chan []byte
	closed  chan struct{}
	once    sync.Once
	wg      sync.WaitGroup
}

func newChanTUN() *chanTUN {
	ch := tuntest.NewChannelTUN()
	c := &chanTUN{Device: ch.TUN(), ch: ch, replies: make(chan []byte, 64), closed: make(chan struct{})}
	c.wg.Go(c.drain)
	return c
}

func (c *chanTUN) drain() {
	for {
		select {
		case <-c.closed:
			return
		case p := <-c.ch.Inbound:
			if r, ok := echoReply(p); ok {
				select {
				case c.ch.Outbound <- r:
				case <-c.closed:
					return
				}
				continue
			}
			select {
			case c.replies <- p:
			default: // nobody waits for it
			}
		}
	}
}

func (c *chanTUN) Close() error {
	c.once.Do(func() { close(c.closed) })
	err := c.Device.Close()
	c.wg.Wait()
	return err
}

// bridgeTUNs makes a bridge node's TUNs (nebridge.Options.NewTUN) and
// records the fds attached to them.
type bridgeTUNs struct {
	mu  sync.Mutex
	cur *chanTUN
	fds []int
}

func (b *bridgeTUNs) newTUN(int) (tun.Device, func(int) error, error) {
	c := newChanTUN()
	b.mu.Lock()
	b.cur = c
	b.mu.Unlock()
	return c, func(fd int) error {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.fds = append(b.fds, fd)
		return nil
	}, nil
}

func (b *bridgeTUNs) current() *chanTUN {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.cur
}

// bridgeNode is a nebridge.Bridge with a fake host and channel TUNs,
// joining a Cluster; its tunnels keep their state in dir.
type bridgeNode struct {
	t    *testing.T
	c    *Cluster
	host *bridgeHost
	tuns *bridgeTUNs
	b    *nebridge.Bridge
	dir  string
}

func newBridgeNode(t *testing.T, c *Cluster) *bridgeNode {
	bn := &bridgeNode{t: t, c: c, host: &bridgeHost{secrets: map[string][]byte{}}, tuns: &bridgeTUNs{}, dir: t.TempDir()}
	bn.b = nebridge.New(bn.host, nebridge.Options{NewTUN: bn.tuns.newTUN, Logf: c.logs.logf})
	bn.host.b.Store(bn.b)
	t.Cleanup(func() {
		bn.host.mu.Lock()
		defer bn.host.mu.Unlock()
		for _, err := range bn.host.answerErrs {
			t.Errorf("answering an apply: %v", err)
		}
		for _, l := range bn.host.logs {
			if strings.Contains(l, c.AuthKey) || strings.Contains(l, "lnauth-") {
				t.Errorf("log line carries an auth key: %q", l)
			}
		}
	})
	return bn
}

// start starts a tunnel on server url with the config fields in extra
// (",\"k\":v" pairs); it is stopped when the test ends.
func (bn *bridgeNode) start(url, extra string) int32 {
	bn.t.Helper()
	h, err := bn.b.Start(fmt.Appendf(nil, `{"v":1,"server_url":%q,"state_dir":%q,"hostname":"phone"%s}`, url, bn.dir, extra))
	if err != nil {
		bn.t.Fatal(err)
	}
	bn.t.Cleanup(func() { bn.stop(h) })
	return h
}

func (bn *bridgeNode) stop(h int32) {
	if err := bn.b.Stop(h); err != nil {
		bn.t.Errorf("stop %d: %v", h, err)
	}
}

// bridgeStatus is lc_status's JSON.
type bridgeStatus struct {
	localapi.Status
	V      int                   `json:"v"`
	Bridge nebridge.BridgeStatus `json:"bridge"`
}

func (bn *bridgeNode) status(h int32) bridgeStatus {
	bn.t.Helper()
	raw, err := bn.b.Status(h)
	if err != nil {
		bn.t.Fatal(err)
	}
	var st bridgeStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		bn.t.Fatalf("status %s: %v", raw, err)
	}
	return st
}

// waitFor polls tunnel h's status until cond holds.
func (bn *bridgeNode) waitFor(h int32, what string, cond func(bridgeStatus) bool) bridgeStatus {
	bn.t.Helper()
	var st bridgeStatus
	poll.Until(bn.t, 20*time.Second, what, func() bool { st = bn.status(h); return cond(st) },
		func() string { raw, _ := bn.b.Status(h); return string(raw) })
	return st
}

func (bn *bridgeNode) waitRunning(h int32, peers int) bridgeStatus {
	bn.t.Helper()
	return bn.waitFor(h, fmt.Sprintf("bridge tunnel %d Running with %d peers", h, peers), func(st bridgeStatus) bool {
		return st.BackendState == localapi.StateRunning && len(st.Peers) == peers && st.Bridge.TUNAttached
	})
}

// states loads the tunnel state from bn.dir (no tunnel may be running
// on it: the store is locked).
func (bn *bridgeNode) states() nodecore.State {
	bn.t.Helper()
	s, err := statestore.Open(bn.dir)
	check(bn.t, err)
	defer closeChecked(bn.t, "bridge state store", s)
	st, err := s.Load(context.Background())
	check(bn.t, err)
	return st
}

var bridgeSeq atomic.Uint32

// ping sends one ICMP echo from src to dst through the bridge node's TUN
// and waits up to timeout for its reply.
func (bn *bridgeNode) ping(src, dst netip.Addr, timeout time.Duration) error {
	c := bn.tuns.current()
	seq := uint16(bridgeSeq.Add(1))
	payload := []byte("lochness-bridge-" + fmt.Sprint(seq))
	deadline := time.After(timeout)
	select {
	case c.ch.Outbound <- icmp4(src, dst, 8, 0x4c4e, seq, payload):
	case <-deadline:
		return fmt.Errorf("ping %v: the device read no packet", dst)
	}
	for {
		select {
		case p := <-c.replies:
			if s, _, typ, _, rseq, body, ok := parseICMP4(p); ok && s == dst && typ == 0 && rseq == seq && bytes.Equal(body, payload) {
				return nil
			}
		case <-deadline:
			return fmt.Errorf("ping %v: no reply within %v", dst, timeout)
		}
	}
}

// mustPing is mustPing for the bridge node (retried for up to 15 s).
func (bn *bridgeNode) mustPing(src, dst netip.Addr) {
	bn.t.Helper()
	var err error
	for range 15 {
		if err = bn.ping(src, dst, time.Second); err == nil {
			return
		}
	}
	bn.t.Fatal(err)
}

// v4 is the first IPv4 address of addrs.
func v4(t *testing.T, addrs []netip.Prefix) netip.Addr {
	t.Helper()
	for _, a := range addrs {
		if a.Addr().Is4() {
			return a.Addr()
		}
	}
	t.Fatalf("no IPv4 address in %v", addrs)
	return netip.Addr{}
}

// icmp4 is an IPv4 ICMP echo (typ 8) or echo reply (typ 0) packet.
func icmp4(src, dst netip.Addr, typ byte, id, seq uint16, payload []byte) []byte {
	p := make([]byte, 28+len(payload))
	p[0], p[8], p[9] = 0x45, 64, 1
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	copy(p[12:16], src.AsSlice())
	copy(p[16:20], dst.AsSlice())
	binary.BigEndian.PutUint16(p[10:], ^sum16(p[:20]))
	ic := p[20:]
	ic[0] = typ
	binary.BigEndian.PutUint16(ic[4:], id)
	binary.BigEndian.PutUint16(ic[6:], seq)
	copy(ic[8:], payload)
	binary.BigEndian.PutUint16(ic[2:], ^sum16(ic))
	return p
}

// parseICMP4 reads an IPv4 ICMP echo or echo reply packet.
func parseICMP4(p []byte) (src, dst netip.Addr, typ byte, id, seq uint16, payload []byte, ok bool) {
	if len(p) < 28 || p[0] != 0x45 || p[9] != 1 {
		return
	}
	src, _ = netip.AddrFromSlice(p[12:16])
	dst, _ = netip.AddrFromSlice(p[16:20])
	ic := p[20:]
	return src, dst, ic[0], binary.BigEndian.Uint16(ic[4:]), binary.BigEndian.Uint16(ic[6:]), ic[8:], true
}

// echoReply is the reply to an ICMP echo request p.
func echoReply(p []byte) ([]byte, bool) {
	src, dst, typ, id, seq, payload, ok := parseICMP4(p)
	if !ok || typ != 8 {
		return nil, false
	}
	return icmp4(dst, src, 0, id, seq, payload), true
}

// sum16 is the internet checksum's one's-complement sum (RFC 1071).
func sum16(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return uint16(s)
}

// pingBoth pings every netstack node of c from the bridge node, and the
// bridge node from each of them, over IPv4.
func pingBoth(t *testing.T, c *Cluster, bn *bridgeNode, self netip.Addr) {
	t.Helper()
	for i := range c.nodes {
		bn.mustPing(self, v4(t, c.Node(i).Backend().Status().Self.Addresses))
		mustPing(t, c.Node(i), self)
	}
}

// goroutinesBack waits until the process runs at most base + slack
// goroutines.
func goroutinesBack(t *testing.T, base, slack int) {
	t.Helper()
	poll.Until(t, 10*time.Second, fmt.Sprintf("at most %d goroutines (baseline %d + %d)", base+slack, base, slack),
		func() bool { return runtime.NumGoroutine() <= base+slack },
		func() string {
			var b strings.Builder
			pprof.Lookup("goroutine").WriteTo(&b, 1) //nolint: a strings.Builder write cannot fail
			return fmt.Sprintf("%d goroutines:\n%s", runtime.NumGoroutine(), b.String())
		})
}

// settled is the process's goroutine count once c's nodes reach each
// other (their DERP connections and paths, and their goroutines, are up).
func settled(t *testing.T, c *Cluster) int {
	t.Helper()
	pingAll(t, c)
	return runtime.NumGoroutine()
}

// peerSlack is what a stopped bridge node leaves in the process: each
// netstack node keeps it as a WireGuard peer (its netmap still lists the
// node), and wireguard-go runs 2 goroutines per peer
// (ref/wireguard-go/device/peer.go:208-209); plus 2 for a server-side
// stream or relay connection still closing.
func peerSlack(c *Cluster) int { return 2*len(c.nodes) + 2 }

// DW-4.1: the bridge node registers with the reusable key, gets a
// settings apply carrying its overlay address, and after the fake
// SettingsDone pings both netstack peers and is pinged by them; its status
// shows Running, 2 peers and the utun attached.
func TestP4_DW_4_1_BridgeNodeJoinsAndPings(t *testing.T) {
	c := Start(t, Options{Nodes: 2})
	bn := newBridgeNode(t, c)
	h := bn.start(c.URL, `,"auth_key":"`+c.AuthKey+`"`)
	st := bn.waitRunning(h, 2)
	self := v4(t, st.Self.Addresses)
	var applied bool
	bn.host.mu.Lock()
	applies := slices.Clone(bn.host.applies)
	bn.host.mu.Unlock()
	for _, js := range applies {
		var s struct{ Addresses []netip.Prefix }
		if json.Unmarshal([]byte(js), &s) == nil && slices.Contains(s.Addresses, netip.PrefixFrom(self, 32)) {
			applied = true
		}
	}
	if !applied {
		t.Fatalf("no apply_settings carried %v: %q", self, applies)
	}
	pingBoth(t, c, bn, self)
	st = bn.status(h)
	if st.BackendState != localapi.StateRunning || len(st.Peers) != 2 || !st.Bridge.TUNAttached || !st.Bridge.SettingsApplied || st.Bridge.StartError != nil {
		t.Fatalf("status %+v", st)
	}
	bn.tuns.mu.Lock()
	fds := slices.Clone(bn.tuns.fds)
	bn.tuns.mu.Unlock()
	if len(fds) == 0 || fds[0] != bridgeFD {
		t.Fatalf("attached fds %v, want %d first", fds, bridgeFD)
	}
	if st.ServerKey != c.Key {
		t.Fatalf("server key %v, want the cluster's %v", st.ServerKey, c.Key)
	}
}

// DW-4.2: after Stop, a second Start without an auth key comes back with
// the same IP (keys from the fake Keychain, state from the state dir) and
// pings again; each Stop returns the process to its goroutine baseline.
func TestP4_DW_4_2_RestartKeepsIPNoLeak(t *testing.T) {
	c := Start(t, Options{Nodes: 2})
	bn := newBridgeNode(t, c)
	base := settled(t, c)
	h := bn.start(c.URL, `,"auth_key":"`+c.AuthKey+`"`)
	first := bn.waitRunning(h, 2)
	self := v4(t, first.Self.Addresses)
	pingBoth(t, c, bn, self)
	bn.stop(h)
	goroutinesBack(t, base, peerSlack(c))

	h2 := bn.start(c.URL, "")
	again := bn.waitRunning(h2, 2)
	if !slices.Equal(again.Self.Addresses, first.Self.Addresses) || again.Self.ID != first.Self.ID {
		t.Fatalf("after a restart: node %d %v, want node %d %v", again.Self.ID, again.Self.Addresses, first.Self.ID, first.Self.Addresses)
	}
	pingBoth(t, c, bn, self)
	bn.stop(h2)
	goroutinesBack(t, base, peerSlack(c))
}

// DW-4.3: Wake rebinds the connection manager exactly once, whether the
// link state changed (through the core) or not (nebridge itself); an
// unsatisfied then satisfied path keeps the node up and pinging.
func TestP4_DW_4_3_WakeRebindsAndLinkFlap(t *testing.T) {
	c := Start(t, Options{Nodes: 2})
	bn := newBridgeNode(t, c)
	h := bn.start(c.URL, `,"auth_key":"`+c.AuthKey+`"`)
	self := v4(t, bn.waitRunning(h, 2).Self.Addresses)
	rebinds := func(want uint64, what string) {
		t.Helper()
		st := bn.waitFor(h, fmt.Sprintf("%d rebinds (%s)", want, what), func(st bridgeStatus) bool { return st.Bridge.Rebinds >= want })
		if st.Bridge.Rebinds != want {
			t.Fatalf("%s: %d rebinds, want %d", what, st.Bridge.Rebinds, want)
		}
	}
	link := func(js string) {
		t.Helper()
		if err := bn.b.LinkChanged(h, []byte(js)); err != nil {
			t.Fatal(err)
		}
	}
	const wifi, cell = `{"v":1,"status":"satisfied","interface":"en0"}`, `{"v":1,"status":"satisfied","interface":"pdp_ip0"}`
	link(wifi) // the baseline: no rebind
	check(t, bn.b.Wake(h))
	rebinds(1, "wake on an unchanged network")
	link(cell)
	rebinds(2, "a new default interface")
	check(t, bn.b.Wake(h))
	rebinds(3, "wake after the change was seen")
	link(`{"v":1,"status":"unsatisfied"}`)
	rebinds(4, "network lost")
	link(wifi)
	rebinds(5, "network back")
	pingBoth(t, c, bn, self)
	if st := bn.status(h); st.BackendState != localapi.StateRunning || st.Bridge.Wakes != 2 || st.Bridge.LinkChanges != 4 {
		t.Fatalf("status %+v", st)
	}
}

// DW-4.4 (e2e part): Stop with an apply_settings request outstanding
// returns promptly and leaves no goroutine behind; a rejected auth key
// ends in the need-auth state, recorded as start_error.
func TestP4_DW_4_4_StopWithApplyOutstanding(t *testing.T) {
	c := Start(t, Options{Nodes: 2})
	bn := newBridgeNode(t, c)
	base := settled(t, c)
	bn.host.hold.Store(true)
	h := bn.start(c.URL, `,"auth_key":"`+c.AuthKey+`"`)
	poll.Until(t, 20*time.Second, "an apply_settings request", func() bool { return bn.host.heldApplies() > 0 }, nil)
	start := time.Now()
	bn.stop(h)
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("Stop with an apply outstanding took %v", took)
	}
	goroutinesBack(t, base, peerSlack(c))
}

func TestP4_DW_4_4_RejectedAuthKey(t *testing.T) {
	c := Start(t, Options{Nodes: 1})
	bn := newBridgeNode(t, c)
	h := bn.start(c.URL, `,"auth_key":"lnauth-not-a-real-key"`)
	st := bn.waitFor(h, "need-auth state", func(st bridgeStatus) bool { return st.Bridge.StartError != nil })
	if st.BackendState != localapi.StateNeedsAuthKey || st.Bridge.StartError.Kind != nebridge.StartNeedsAuthKey || st.Warning == "" {
		t.Fatalf("status %+v, start_error %+v", st, st.Bridge.StartError)
	}
}

// DW-4.8 (e2e part): trust on first use pins the advertised key and a
// restart keeps it; a matching server_key registers; a server_key the
// server does not hold never registers and is never replaced.
func TestP4_DW_4_8_TrustOnFirstUseAndRestart(t *testing.T) {
	c := Start(t, Options{Nodes: 1})
	bn := newBridgeNode(t, c)
	h := bn.start(c.URL, `,"auth_key":"`+c.AuthKey+`"`)
	if st := bn.waitRunning(h, 1); st.ServerKey != c.Key {
		t.Fatalf("pinned %v, want %v", st.ServerKey, c.Key)
	}
	bn.stop(h)
	if st := bn.states(); st.ServerKey != c.Key || st.NodeID == 0 {
		t.Fatalf("saved state %+v, want pin %v", st, c.Key)
	}
	h = bn.start(c.URL, "")
	if st := bn.waitRunning(h, 1); st.ServerKey != c.Key {
		t.Fatalf("after a restart pinned %v, want %v", st.ServerKey, c.Key)
	}
}

func TestP4_DW_4_8_ExplicitServerKey(t *testing.T) {
	c := Start(t, Options{Nodes: 1})
	bn := newBridgeNode(t, c)
	h := bn.start(c.URL, fmt.Sprintf(`,"auth_key":%q,"server_key":%q`, c.AuthKey, c.Key))
	if st := bn.waitRunning(h, 1); st.ServerKey != c.Key {
		t.Fatalf("pinned %v, want %v", st.ServerKey, c.Key)
	}

	wrong := newBridgeNode(t, c)
	other := keys.MachinePublic{}
	check(t, other.UnmarshalText([]byte("mkey:"+strings.Repeat("5a", 32))))
	h = wrong.start(c.URL, fmt.Sprintf(`,"auth_key":%q,"server_key":%q`, c.AuthKey, other))
	st := wrong.waitFor(h, "the key change warning", func(st bridgeStatus) bool { return st.OfferedServerKey == c.Key })
	if st.BackendState != localapi.StateStarting || st.ServerKey != other || st.Warning == "" || st.Bridge.StartError != nil {
		t.Fatalf("status %+v, start_error %+v", st, st.Bridge.StartError)
	}
	wrong.stop(h)
	if st := wrong.states(); st.NodeID != 0 || !st.ServerKey.IsZero() {
		t.Fatalf("a refused key saved state %+v", st)
	}
}

// DW-4.9 (e2e part): another server_url without server_key is refused and
// changes nothing; with the other server's key the node registers there
// anew; forget_server re-pins the same server by trust on first use and
// gets the same node back without an auth key, and against a fresh
// server needs an auth key and then registers a new node.
func TestP4_DW_4_9_ServerChangeRefused(t *testing.T) {
	c := Start(t, Options{Nodes: 1})
	bn := newBridgeNode(t, c)
	h := bn.start(c.URL, `,"auth_key":"`+c.AuthKey+`"`)
	bn.waitRunning(h, 1)
	bn.stop(h)
	before := bn.states()

	h = bn.start("http://127.0.0.1:1", "")
	st := bn.waitFor(h, "server_changed", func(st bridgeStatus) bool { return st.Bridge.StartError != nil })
	if st.Bridge.StartError.Kind != nebridge.StartServerChanged || st.BackendState != localapi.StateStopped || len(st.Peers) != 0 || st.Bridge.TUNAttached {
		t.Fatalf("status %+v, start_error %+v", st, st.Bridge.StartError)
	}
	bn.stop(h)
	if after := bn.states(); !equalState(after, before) {
		t.Fatalf("state changed by a refused move: %+v, was %+v", after, before)
	}

	c2 := Start(t, Options{})
	h = bn.start(c2.URL, fmt.Sprintf(`,"auth_key":%q,"server_key":%q`, c2.AuthKey, c2.Key))
	moved := bn.waitRunning(h, 0)
	if moved.Self.ID == before.NodeID || slices.Equal(moved.Self.Addresses, before.Addresses) || moved.ServerKey != c2.Key {
		t.Fatalf("after the move: node %d %v key %v; was node %d %v", moved.Self.ID, moved.Self.Addresses, moved.ServerKey, before.NodeID, before.Addresses)
	}
}

func TestP4_DW_4_9_ForgetServer(t *testing.T) {
	c := Start(t, Options{Nodes: 1})
	bn := newBridgeNode(t, c)
	h := bn.start(c.URL, `,"auth_key":"`+c.AuthKey+`"`)
	first := bn.waitRunning(h, 1)
	if first.Bridge.ForgetDone {
		t.Fatal("forget_done without forget_server")
	}
	bn.stop(h)
	keychain := bn.host.keychain()

	h = bn.start(c.URL, `,"forget_server":true`)
	st := bn.waitRunning(h, 1)
	if !st.Bridge.ForgetDone || st.Self.ID != first.Self.ID || !slices.Equal(st.Self.Addresses, first.Self.Addresses) || st.ServerKey != c.Key {
		t.Fatalf("after forget: %+v; first %+v", st, first)
	}
	if !maps.EqualFunc(bn.host.keychain(), keychain, bytes.Equal) {
		t.Fatal("forget_server changed the Keychain items")
	}
	bn.stop(h)

	c2 := Start(t, Options{})
	h = bn.start(c2.URL, `,"forget_server":true`)
	st = bn.waitFor(h, "need-auth on a fresh server", func(st bridgeStatus) bool { return st.Bridge.StartError != nil })
	if !st.Bridge.ForgetDone || st.Bridge.StartError.Kind != nebridge.StartNeedsAuthKey {
		t.Fatalf("status %+v, start_error %+v", st, st.Bridge.StartError)
	}
	bn.stop(h)
	h = bn.start(c2.URL, `,"forget_server":true,"auth_key":"`+c2.AuthKey+`"`)
	if st := bn.waitRunning(h, 0); st.Self.ID == 0 || st.ServerKey != c2.Key {
		t.Fatalf("on the fresh server: %+v", st)
	}

	fresh := newBridgeNode(t, c)
	h = fresh.start(c.URL, `,"forget_server":true,"auth_key":"`+c.AuthKey+`"`)
	if st := fresh.waitRunning(h, 2); !st.Bridge.ForgetDone {
		t.Fatalf("forget_server on a fresh state dir: %+v", st)
	}
}

func equalState(a, b nodecore.State) bool {
	return a.ServerURL == b.ServerURL && a.ServerKey == b.ServerKey && a.NodeID == b.NodeID && slices.Equal(a.Addresses, b.Addresses) && a.Hostname == b.Hostname
}
