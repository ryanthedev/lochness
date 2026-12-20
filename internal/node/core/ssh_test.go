package core

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/localapi"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

var (
	t0      = time.Unix(1e9, 0)
	alice   = nodeKey(2)
	bob     = nodeKey(3)
	srcA4   = ap("100.64.0.2:40000")
	srcA6   = ap("[fd00::2]:40000")
	srcB4   = ap("100.64.0.3:40000")
	sshKey1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g"
)

// sshNetmap is a netmap with SSH: peer 2 (alice's node, both families)
// is granted alice and root with sftp; peer 3 (bob's node) holds no
// grant; the overlay is 100.64.0.0/10 and fd00::/48.
func sshNetmap() *wire.MapResponse {
	nm := netmap(
		wire.Node{ID: 2, Name: "a", NodeKey: alice, Addresses: pfxs("100.64.0.2/32", "fd00::2/128"), AllowedIPs: pfxs("100.64.0.2/32", "fd00::2/128")},
		wire.Node{ID: 3, Name: "b", NodeKey: bob, Addresses: pfxs("100.64.0.3/32"), AllowedIPs: pfxs("100.64.0.3/32", "10.9.0.0/24")},
	)
	nm.OverlayPrefixes = pfxs("100.64.0.0/10", "fd00::/48")
	nm.SSH = []wire.SSHGrant{{PeerID: 2, Users: []string{"alice", "root", "toor"}, SFTP: true}}
	return nm
}

// uids is a LookupUID: alice 501, root and toor 0, anyone else unknown.
func uids(user string) (uint32, error) {
	switch user {
	case "alice":
		return 501, nil
	case "root", "toor":
		return 0, nil
	}
	return 0, errors.New("unknown user")
}

// liveView is a view in which SSH runs with nm, alice allowed locally
// with sftp, the stream open and just heard from.
func liveView(nm *wire.MapResponse) sshView {
	return sshView{nm: nm, self: selfKey, set: SSHSettings{Enabled: true, Users: []string{"alice"}, AllowSFTP: true}, runs: true,
		now: t0, life: t0, streamUp: true, lookup: uids}
}

// DW-3.1: every edge case denies by default; only an exact own address
// of a granted, local, unexpired peer, for a user both the grant and the
// node allow, gets in.
func TestP8_DW_3_1_AuthorizeTable(t *testing.T) {
	peerA := PeerInfo{ID: 2, Name: "a", NodeKey: alice.String()}
	cases := []struct {
		name string
		mod  func(v *sshView, nm *wire.MapResponse)
		src  netip.AddrPort
		user string
		peer bool     // AllowPeer
		want Decision // Authorize
	}{
		{"granted peer, IPv4", nil, srcA4, "alice", true, Decision{Allow: true, Peer: peerA, SFTP: true}},
		{"granted peer, IPv6", nil, srcA6, "alice", true, Decision{Allow: true, Peer: peerA, SFTP: true}},
		{"granted peer, v4-mapped source", nil, ap("[::ffff:100.64.0.2]:40000"), "alice", true, Decision{Allow: true, Peer: peerA, SFTP: true}},
		{"sftp: not allowed locally", func(v *sshView, _ *wire.MapResponse) { v.set.AllowSFTP = false }, srcA4, "alice", true, Decision{Allow: true, Peer: peerA}},
		{"sftp: not granted", func(_ *sshView, nm *wire.MapResponse) { nm.SSH[0].SFTP = false }, srcA4, "alice", true, Decision{Allow: true, Peer: peerA}},
		{"SSH does not run (off, unable or no netmap)", func(v *sshView, _ *wire.MapResponse) { v.runs = false }, srcA4, "alice", false, Decision{}},
		{"no netmap", func(v *sshView, _ *wire.MapResponse) { v.nm = nil }, srcA4, "alice", false, Decision{}},
		{"peer without a grant", nil, srcB4, "alice", false, Decision{}},
		{"grant removed", func(_ *sshView, nm *wire.MapResponse) { nm.SSH = nil }, srcA4, "alice", false, Decision{}},
		{"invalid source", nil, netip.AddrPort{}, "alice", false, Decision{}},
		{"source in a peer's route only (exit or subnet router)", nil, ap("10.9.0.7:40000"), "alice", false, Decision{}},
		{"overlay source no peer owns (an exit peer's spoof)", nil, ap("100.64.0.99:40000"), "alice", false, Decision{}},
		{"the node's own address", func(_ *sshView, nm *wire.MapResponse) {
			nm.SSH = append(nm.SSH, wire.SSHGrant{PeerID: 7, Users: []string{"alice"}})
		},
			ap("100.64.0.1:40000"), "alice", false, Decision{}},
		{"address claimed by two peers", func(_ *sshView, nm *wire.MapResponse) {
			nm.Peers[1].Addresses = append(nm.Peers[1].Addresses, pfx("100.64.0.2/32"))
		}, srcA4, "alice", false, Decision{}},
		{"address outside the overlay (linked) with a forged grant", func(_ *sshView, nm *wire.MapResponse) {
			nm.Peers = append(nm.Peers, wire.Node{ID: 9, Name: "x.link", NodeKey: nodeKey(9), Addresses: pfxs("fd7a:1::9/128")})
			nm.SSH = append(nm.SSH, wire.SSHGrant{PeerID: 9, Users: []string{"alice"}})
		}, ap("[fd7a:1::9]:40000"), "alice", false, Decision{}},
		{"imported peer ID inside the overlay with a forged grant", func(_ *sshView, nm *wire.MapResponse) {
			nm.Peers = append(nm.Peers, wire.Node{ID: importedIDBase + 1, Name: "x.link", NodeKey: nodeKey(9), Addresses: pfxs("fd00::9/128")})
			nm.SSH = append(nm.SSH, wire.SSHGrant{PeerID: importedIDBase + 1, Users: []string{"alice"}})
		}, ap("[fd00::9]:40000"), "alice", false, Decision{}},
		{"peer ID 0", func(_ *sshView, nm *wire.MapResponse) { nm.Peers[0].ID = 0 }, srcA4, "alice", false, Decision{}},
		{"expired peer", func(_ *sshView, nm *wire.MapResponse) { nm.Peers[0].Expired = true }, srcA4, "alice", false, Decision{}},
		{"peer holding the node's own key", func(_ *sshView, nm *wire.MapResponse) { nm.Peers[0].NodeKey = selfKey }, srcA4, "alice", false, Decision{}},
		{"user not in the grant", nil, srcA4, "carol", true, Decision{}},
		{"user granted, not in the local list", nil, srcA4, "toor", true, Decision{}},
		{"no local user at all", func(v *sshView, _ *wire.MapResponse) { v.set.Users = nil }, srcA4, "alice", false, Decision{}},
		{"root by name without allow_root", func(v *sshView, _ *wire.MapResponse) { v.set.Users = []string{"root"} }, srcA4, "root", false, Decision{}},
		{"root by name with allow_root", func(v *sshView, _ *wire.MapResponse) { v.set.Users, v.set.AllowRoot = []string{"root"}, true },
			srcA4, "root", true, Decision{Allow: true, Peer: peerA, SFTP: true}},
		{"uid 0 alias without allow_root", func(v *sshView, _ *wire.MapResponse) { v.set.Users = []string{"toor"} }, srcA4, "toor", true, Decision{}},
		{"uid 0 alias with allow_root", func(v *sshView, _ *wire.MapResponse) { v.set.Users, v.set.AllowRoot = []string{"toor"}, true },
			srcA4, "toor", true, Decision{Allow: true, Peer: peerA, SFTP: true}},
		{"user the lookup cannot resolve", func(_ *sshView, nm *wire.MapResponse) {}, srcA4, "ghost", true, Decision{}},
		{"no lookup", func(v *sshView, _ *wire.MapResponse) { v.lookup = nil }, srcA4, "alice", true, Decision{}},
	}
	for _, c := range cases {
		nm := sshNetmap()
		v := liveView(nm)
		if c.name == "user the lookup cannot resolve" {
			v.set.Users = []string{"alice", "ghost"}
			nm.SSH[0].Users = append(nm.SSH[0].Users, "ghost")
		}
		if c.mod != nil {
			c.mod(&v, nm)
		}
		if _, ok := v.allowPeer(c.src); ok != c.peer {
			t.Errorf("%s: AllowPeer %v, want %v", c.name, ok, c.peer)
		}
		if got := v.authorize(c.src, c.user, true); got != c.want {
			t.Errorf("%s: Authorize %+v, want %+v", c.name, got, c.want)
		}
	}
}

// DW-3.4: a new session needs the control stream heard from within
// StreamTimeout (118 s): at the bound it is allowed, a nanosecond past it
// refused, and with no life ever refused. Recheck ignores staleness (it
// refuses new sessions only).
func TestP8_DW_3_4_StreamLiveness(t *testing.T) {
	if StreamTimeout != 118*time.Second {
		t.Fatalf("StreamTimeout %v, want 118 s", StreamTimeout)
	}
	for _, c := range []struct {
		name string
		age  time.Duration
		zero bool
		want bool
	}{
		{"below the bound", StreamTimeout - time.Nanosecond, false, true},
		{"at the bound", StreamTimeout, false, true},
		{"above the bound", StreamTimeout + time.Nanosecond, false, false},
		{"never heard from", 0, true, false},
	} {
		v := liveView(sshNetmap())
		v.life = t0.Add(-c.age)
		if c.zero {
			v.life = time.Time{}
		}
		if _, ok := v.allowPeer(srcA4); ok != c.want {
			t.Errorf("%s: AllowPeer %v, want %v", c.name, ok, c.want)
		}
		if d := v.authorize(srcA4, "alice", true); d.Allow != c.want {
			t.Errorf("%s: Authorize %v, want %v", c.name, d.Allow, c.want)
		}
		if d := v.authorize(srcA4, "alice", false); !d.Allow {
			t.Errorf("%s: a live session's recheck refused", c.name)
		}
	}
}

// DW-3.4: while the control stream is not open, a caller whose key
// expired by the node's clock is refused (at KeyExpiry itself too); a
// key expiring a nanosecond later, or none, is not. While the stream is
// open the server's word stands (it removes expired nodes itself).
func TestP8_DW_3_4_KeyExpiry(t *testing.T) {
	for _, c := range []struct {
		name     string
		expiry   time.Time
		streamUp bool
		want     bool
	}{
		{"stream down, expires later", t0.Add(time.Nanosecond), false, true},
		{"stream down, expires now", t0, false, false},
		{"stream down, expired", t0.Add(-time.Nanosecond), false, false},
		{"stream down, never expires", time.Time{}, false, true},
		{"stream open, expired", t0.Add(-time.Hour), true, true},
	} {
		nm := sshNetmap()
		nm.Peers[0].KeyExpiry = c.expiry
		v := liveView(nm)
		v.streamUp = c.streamUp
		if _, ok := v.allowPeer(srcA4); ok != c.want {
			t.Errorf("%s: AllowPeer %v, want %v", c.name, ok, c.want)
		}
		if d := v.authorize(srcA4, "alice", true); d.Allow != c.want {
			t.Errorf("%s: Authorize %v, want %v", c.name, d.Allow, c.want)
		}
		if d := v.authorize(srcA4, "alice", false); !d.Allow {
			t.Errorf("%s: a live session's recheck refused", c.name)
		}
	}
}

// The filter's SSH sources: the own addresses of the peers allowed at
// least one user, sorted; nothing for a peer whose granted users the node
// does not allow, or one the identity rule refuses.
func TestP8_SSHAdmitted(t *testing.T) {
	nm := sshNetmap()
	nm.Peers = append(nm.Peers, wire.Node{ID: 4, Name: "c", NodeKey: nodeKey(4), Addresses: pfxs("100.64.0.4/32", "10.0.0.4/32")})
	nm.SSH = append(nm.SSH, wire.SSHGrant{PeerID: 4, Users: []string{"alice"}}, wire.SSHGrant{PeerID: 3, Users: []string{"carol"}})
	v := liveView(nm)
	want := []netip.Addr{netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("100.64.0.4"), netip.MustParseAddr("fd00::2")}
	if got := v.admitted(); !slices.Equal(got, want) {
		t.Fatalf("admitted %v, want %v", got, want)
	}
}

// DW-3.1: Recheck flags exactly the sessions no longer allowed as they
// were: grant gone, peer gone, node key changed, user lost (grant or
// local list), sftp lost; an unchanged session and one that keeps what
// it had are not flagged.
func TestP8_DW_3_1_Recheck(t *testing.T) {
	sess := func(id SessionID, src netip.AddrPort, user string, sftp bool) ActiveSession {
		return ActiveSession{ID: id, Src: src, User: user, SFTP: sftp, NodeKey: alice.String()}
	}
	active := []ActiveSession{sess(1, srcA4, "alice", true), sess(2, srcA6, "alice", false)}
	for _, c := range []struct {
		name string
		mod  func(v *sshView, nm *wire.MapResponse)
		want []SessionID
	}{
		{"nothing changed", nil, nil},
		{"grant vanished", func(_ *sshView, nm *wire.MapResponse) { nm.SSH = nil }, []SessionID{1, 2}},
		{"peer gone", func(_ *sshView, nm *wire.MapResponse) { nm.Peers = nm.Peers[1:] }, []SessionID{1, 2}},
		{"node key changed", func(_ *sshView, nm *wire.MapResponse) { nm.Peers[0].NodeKey = nodeKey(8) }, []SessionID{1, 2}},
		{"user lost from the grant", func(_ *sshView, nm *wire.MapResponse) { nm.SSH[0].Users = []string{"root"} }, []SessionID{1, 2}},
		{"user lost locally", func(v *sshView, _ *wire.MapResponse) { v.set.Users = []string{"bob"} }, []SessionID{1, 2}},
		{"sftp lost from the grant", func(_ *sshView, nm *wire.MapResponse) { nm.SSH[0].SFTP = false }, []SessionID{1}},
		{"sftp lost locally", func(v *sshView, _ *wire.MapResponse) { v.set.AllowSFTP = false }, []SessionID{1}},
		{"SSH stopped", func(v *sshView, _ *wire.MapResponse) { v.runs = false }, []SessionID{1, 2}},
		{"stale stream and expired key: live sessions stay", func(v *sshView, nm *wire.MapResponse) {
			v.life, v.streamUp, nm.Peers[0].KeyExpiry = t0.Add(-time.Hour), false, t0.Add(-time.Hour)
		}, nil},
	} {
		nm := sshNetmap()
		v := liveView(nm)
		if c.mod != nil {
			c.mod(&v, nm)
		}
		if got := v.recheck(active); !slices.Equal(got, c.want) {
			t.Errorf("%s: flagged %v, want %v", c.name, got, c.want)
		}
	}
}

func TestP8_SSHSettingsCheck(t *testing.T) {
	many := make([]string, wire.MaxSSHUsers+1)
	for i := range many {
		many[i] = "u" + strings.Repeat("x", i%5) + string(rune('a'+i%26)) + string(rune('a'+i/26))
	}
	for _, c := range []struct {
		users []string
		want  string
	}{
		{nil, ""},
		{[]string{"alice", "bob"}, ""},
		{[]string{"alice", "-x"}, "SSH user 1:"},
		{[]string{"alice", "alice"}, `SSH user "alice" is listed twice`},
		{many, "SSH users, at most"},
	} {
		err := SSHSettings{Users: c.users}.Check()
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%v: %v, want %q", c.users, err, c.want)
		}
	}
}

// sshRig is a Backend's SSH ports in one fake: the settings store, the
// service (recording its calls in order) and the host key provider.
type sshRig struct {
	mu       sync.Mutex
	set      SSHSettings
	saves    int
	loadErr  error
	saveErr  error
	startErr error
	calls    []string
	keys     []string
	sshd     bool
	failure  string // ServeFailure's answer
}

func (r *sshRig) LoadSSH(context.Context) (SSHSettings, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.set, r.loadErr
}

func (r *sshRig) SaveSSH(_ context.Context, s SSHSettings) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.saveErr != nil {
		return r.saveErr
	}
	r.set, r.saves = s, r.saves+1
	return nil
}

func (r *sshRig) call(c string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, c)
}

func (r *sshRig) Start() error {
	r.call("start")
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.startErr
}
func (r *sshRig) Stop()    { r.call("stop") }
func (r *sshRig) Recheck() { r.call("recheck") }

func (r *sshRig) HostKeys() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.keys
}

func (r *sshRig) serveFailure() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.failure
}

func (r *sshRig) hostSSHD() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sshd
}

// callList is the service calls so far, consecutive rechecks as one.
func (r *sshRig) callList() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Compact(slices.Clone(r.calls))
}

func (r *sshRig) stored() SSHSettings {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.set
}

func (r *sshRig) with(f func(r *sshRig)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f(r)
}

// sshBubble runs f against a Backend with SSH ports: the rig as store,
// host key provider and (with service) the service; capable as given.
// The netmaps are sshNetmap's.
func sshBubble(t *testing.T, capable, service bool, f func(t *testing.T, h *harness, r *sshRig)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, 1)
		r := &sshRig{keys: []string{sshKey1}}
		d := SSHDeps{Store: r, Capable: capable, HostKeys: r, LookupUID: uids, HostSSHD: r.hostSSHD, ServeFailure: r.serveFailure}
		if service {
			d.Service = r
		}
		h.b = NewBackend(BackendDeps{Identity: h, Control: h, State: h, Endpoints: h, Reconciler: NewReconciler(ReconcilerDeps{DataPlane: h, Router: h, Filter: h}),
			Clock: h.clk, Random: &xorshift{1}, Logf: h.logs.Logf, SSH: d})
		h.serve(sshNetmap)
		defer h.downAtEnd()
		f(t, h, r)
	})
}

var ssh4, ssh6 = netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("fd00::2")

// Root turns SSH on with lochness up: the settings are saved, the
// service starts before the netmap's filter admits SYNs to port 22 from
// the granted peer's addresses, the status shows it, and every map
// request carries the host keys. Narrowing the users re-applies at once
// (no peer is allowed a user: nobody admitted) and has the service
// re-check its sessions; --ssh=false takes the admission away first and
// then stops the service; the keys are no longer sent.
func TestP8_SSHTurnedOnAndOff(t *testing.T) {
	sshBubble(t, true, true, func(t *testing.T, h *harness, r *sshRig) {
		if err := h.up(Prefs{ServerURL: "http://ctl", AuthKey: "k", SSH: on(), SSHUsers: []string{"alice"}, SSHAllowSFTP: on()}); err != nil {
			t.Fatal(err)
		}
		if got := r.stored(); !got.equal(SSHSettings{Enabled: true, Users: []string{"alice"}, AllowSFTP: true}) {
			t.Fatalf("stored %+v", got)
		}
		if f := h.lastFilter(); !f.Enforce || !f.SSH || !slices.Equal(f.SSHFrom, []netip.Addr{ssh4, ssh6}) {
			t.Fatalf("filter %+v", f)
		}
		if c := r.callList(); len(c) == 0 || c[0] != "start" {
			t.Fatalf("service calls %v", c)
		}
		if !h.logs.Has("SSH: serving mesh port 22") {
			t.Fatalf("logs %q", h.logText())
		}
		st := h.b.Status()
		if !st.SSHEnabled || !slices.Equal(st.SSHUsers, []string{"alice"}) || st.SSHWarnings != nil {
			t.Fatalf("status %v %v %q", st.SSHEnabled, st.SSHUsers, st.SSHWarnings)
		}
		for _, req := range get(h, func() []wire.MapRequest { return slices.Clone(h.reqs) }) {
			if !slices.Equal(req.SSHHostKeys, []string{sshKey1}) {
				t.Fatalf("a map request without the host keys: %+v", req)
			}
		}
		if d := h.b.Authorize(srcA4, "alice"); !d.Allow || !d.SFTP || d.Peer.ID != 2 {
			t.Fatalf("Authorize %+v", d)
		}

		if err := h.up(Prefs{SSHUsers: []string{}}); err != nil {
			t.Fatal(err)
		}
		if f := h.lastFilter(); !f.SSH || f.SSHFrom != nil {
			t.Fatalf("no users: filter %+v", f)
		}
		if st := h.b.Status(); !slices.Contains(st.SSHWarnings, "SSH is on but allows no local user: sudo lochness up --ssh-users NAME[,NAME...]") {
			t.Fatalf("warnings %q", st.SSHWarnings)
		}
		if _, ok := h.b.AllowPeer(srcA4); ok {
			t.Fatal("allowed with no local user")
		}

		n := len(get(h, func() []wire.MapRequest { return h.reqs }))
		if err := h.up(Prefs{SSH: off()}); err != nil {
			t.Fatal(err)
		}
		if f := h.lastFilter(); f.SSH || f.SSHFrom != nil {
			t.Fatalf("off: filter %+v", f)
		}
		if c := r.callList(); c[len(c)-1] != "stop" || !slices.Contains(c, "recheck") {
			t.Fatalf("service calls %v", c)
		}
		for _, req := range get(h, func() []wire.MapRequest { return slices.Clone(h.reqs[n:]) }) {
			if req.SSHHostKeys != nil {
				t.Fatalf("host keys sent with SSH off: %+v", req)
			}
		}
		if st := h.b.Status(); st.SSHEnabled || st.SSHWarnings != nil {
			t.Fatalf("status %+v", st)
		}
	})
}

// DW-3.3: with SSH off (nothing stored), no service is started, no SYN
// admitted to port 22 by SSH (the rules decide it), no host key sent,
// and AllowPeer refuses everyone.
func TestP8_DW_3_3_DisabledAdmitsNothing(t *testing.T) {
	sshBubble(t, true, true, func(t *testing.T, h *harness, r *sshRig) {
		if err := h.up(Prefs{ServerURL: "http://ctl", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		h.send(push{nm: sshNetmap()})
		if f := h.lastFilter(); !f.Enforce || f.SSH || f.SSHFrom != nil {
			t.Fatalf("filter %+v", f)
		}
		if c := r.callList(); c != nil {
			t.Fatalf("service calls %v", c)
		}
		if req := h.lastReq(); req.SSHHostKeys != nil {
			t.Fatalf("host keys sent: %+v", req)
		}
		if _, ok := h.b.AllowPeer(srcA4); ok {
			t.Fatal("AllowPeer with SSH off")
		}
		if st := h.b.Status(); st.SSHEnabled || st.SSHUsers != nil || st.SSHWarnings != nil {
			t.Fatalf("status %+v", st)
		}
	})
}

// DW-3.3: SSH enabled on a daemon with no SSH server (plan 8 before phase
// 4): nothing serves, so nothing is admitted and mesh port 22 stays the
// OS's; the status says why. The keys are still published (they do not
// depend on the server), and the authorizer answers.
func TestP8_DW_3_3_NoServiceServesNothing(t *testing.T) {
	sshBubble(t, true, false, func(t *testing.T, h *harness, r *sshRig) {
		r.with(func(r *sshRig) { r.sshd = true })
		if err := h.up(Prefs{ServerURL: "http://ctl", AuthKey: "k", SSH: on(), SSHUsers: []string{"alice"}}); err != nil {
			t.Fatal(err)
		}
		if f := h.lastFilter(); f.SSH || f.SSHFrom != nil {
			t.Fatalf("filter %+v", f)
		}
		st := h.b.Status()
		if !slices.Equal(st.SSHWarnings, []string{"SSH is on but this lochnessd has no SSH server: mesh port 22 still goes to the OS"}) {
			t.Fatalf("warnings %q (a host sshd is no news while the OS keeps port 22)", st.SSHWarnings)
		}
		if _, ok := h.b.AllowPeer(srcA4); !ok {
			t.Fatal("the authorizer refused a granted peer")
		}
	})
}

// SSH stored as on, on a daemon that cannot serve it (not root, or a
// userspace TUN): it never runs or publishes keys, the status says why,
// and turning it on there is a usage error; its users may still be set.
func TestP8_SSHNotCapable(t *testing.T) {
	sshBubble(t, false, true, func(t *testing.T, h *harness, r *sshRig) {
		r.with(func(r *sshRig) { r.set = SSHSettings{Enabled: true, Users: []string{"alice"}} })
		if err := h.up(Prefs{ServerURL: "http://ctl", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		if f := h.lastFilter(); f.SSH || r.callList() != nil || h.lastReq().SSHHostKeys != nil {
			t.Fatalf("filter %+v, calls %v, keys %v", f, r.callList(), h.lastReq().SSHHostKeys)
		}
		if st := h.b.Status(); !slices.Equal(st.SSHWarnings, []string{"SSH is on but this lochnessd cannot serve it: it needs root and an OS TUN (not --tun=userspace)"}) {
			t.Fatalf("warnings %q", st.SSHWarnings)
		}
		if _, ok := h.b.AllowPeer(srcA4); ok {
			t.Fatal("allowed on a daemon that cannot serve SSH")
		}
		if err := h.up(Prefs{SSH: on()}); !errors.Is(err, ErrNoSSH) {
			t.Fatalf("enable: %v", err)
		}
		if err := h.up(Prefs{SSHUsers: []string{"bob"}}); err != nil || !slices.Equal(r.stored().Users, []string{"bob"}) {
			t.Fatalf("users: %v, %+v", err, r.stored())
		}
	})
}

// Up's SSH settings are checked before anything changes: a node without
// an SSH store refuses all of them; bad users, and a store that cannot
// load or save, fail Up with the cause.
func TestP8_SSHPrefsRefused(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		for _, p := range []Prefs{{SSH: off()}, {SSHUsers: []string{}}, {SSHAllowRoot: on()}, {SSHAllowSFTP: on()}} {
			p.ServerURL, p.AuthKey = "http://ctl", "k"
			if err := h.up(p); !errors.Is(err, ErrNoSSH) {
				t.Fatalf("%v: %v", p, err)
			}
		}
		if h.registerCount() != 0 {
			t.Fatal("registered after a refusal")
		}
		if st := h.b.Status(); st.SSHEnabled || st.SSHWarnings != nil {
			t.Fatalf("status %+v", st)
		}
	})
	sshBubble(t, true, true, func(t *testing.T, h *harness, r *sshRig) {
		if err := h.up(Prefs{ServerURL: "http://ctl", AuthKey: "k", SSHUsers: []string{"-bad"}}); err == nil || !strings.Contains(err.Error(), "backend: --ssh-users: SSH user 0:") {
			t.Fatalf("bad user: %v", err)
		}
		r.with(func(r *sshRig) { r.loadErr = errors.New("disk on fire") })
		if err := h.up(Prefs{ServerURL: "http://ctl", AuthKey: "k"}); err == nil || err.Error() != "backend: loading the SSH settings: disk on fire" {
			t.Fatalf("load: %v", err)
		}
		r.with(func(r *sshRig) { r.loadErr, r.saveErr = nil, errors.New("read-only") })
		if err := h.up(Prefs{ServerURL: "http://ctl", AuthKey: "k", SSH: on()}); err == nil || err.Error() != "backend: saving the SSH settings: read-only" {
			t.Fatalf("save: %v", err)
		}
		if h.registerCount() != 0 {
			t.Fatal("registered after a refusal")
		}
		// Unchanged settings are not saved again.
		r.with(func(r *sshRig) { r.saveErr = nil })
		if err := h.up(Prefs{ServerURL: "http://ctl", AuthKey: "k", SSH: off()}); err != nil || r.saves != 0 {
			t.Fatalf("unchanged: %v, %d saves", err, r.saves)
		}
	})
}

// A change of server key (or a move to another server) turns SSH off
// unless that Up turns it on: a new server must not inherit the shell
// service (T1). The status says so until SSH is turned on again; the
// sessions under the old server end (the netmap view is dropped) and
// the service stops.
func TestP8_SSHServerChangeTurnsOff(t *testing.T) {
	sshBubble(t, true, true, func(t *testing.T, h *harness, r *sshRig) {
		if err := h.up(Prefs{ServerURL: "http://ctl", AuthKey: "k", SSH: on(), SSHUsers: []string{"alice"}}); err != nil {
			t.Fatal(err)
		}
		active := []ActiveSession{{ID: 1, Src: srcA4, User: "alice", NodeKey: alice.String()}}
		if got := h.b.Recheck(active); got != nil {
			t.Fatalf("flagged %v", got)
		}
		h.set(func() { h.serverKey = pinQ })
		if err := h.up(Prefs{ServerKey: pinQ}); err != nil {
			t.Fatal(err)
		}
		if r.stored().Enabled {
			t.Fatal("SSH still on after a server key change")
		}
		note := "SSH was turned off: this node moved to another server or server key; sudo lochness up --ssh turns it on again"
		if st := h.b.Status(); st.SSHEnabled || !slices.Equal(st.SSHWarnings, []string{note}) {
			t.Fatalf("status %v %q", st.SSHEnabled, st.SSHWarnings)
		}
		if got := h.b.Recheck(active); !slices.Equal(got, []SessionID{1}) {
			t.Fatalf("flagged %v after a server change", got)
		}
		if c := r.callList(); c[len(c)-1] != "stop" {
			t.Fatalf("service calls %v", c)
		}
		if !h.logs.Has("SSH: turned off: the node moves to another server or server key") {
			t.Fatalf("logs %q", h.logText())
		}
		if err := h.up(Prefs{SSH: on()}); err != nil {
			t.Fatal(err)
		}
		if st := h.b.Status(); !st.SSHEnabled || st.SSHWarnings != nil {
			t.Fatalf("on again: %v %q", st.SSHEnabled, st.SSHWarnings)
		}
		// A move with --ssh keeps it on.
		h.set(func() { h.serverKey = pinP })
		if err := h.up(Prefs{ServerURL: "http://other", ServerKey: pinP, AuthKey: "k", SSH: on()}); err != nil {
			t.Fatal(err)
		}
		if !r.stored().Enabled {
			t.Fatal("a move with --ssh turned SSH off")
		}
	})
}

// DW-3.1: Down ends every session (Recheck flags all, and the service
// re-checks before the data plane changes), takes the admission away and
// then stops the service; the authorizer allows nobody after it.
func TestP8_DW_3_1_RecheckDown(t *testing.T) {
	sshBubble(t, true, true, func(t *testing.T, h *harness, r *sshRig) {
		if err := h.up(Prefs{ServerURL: "http://ctl", AuthKey: "k", SSH: on(), SSHUsers: []string{"alice"}}); err != nil {
			t.Fatal(err)
		}
		r.with(func(r *sshRig) { r.calls = nil })
		if err := h.b.Down(context.Background()); err != nil {
			t.Fatal(err)
		}
		if c := r.callList(); !slices.Equal(c, []string{"recheck", "stop"}) {
			t.Fatalf("service calls %v", c)
		}
		if f := h.lastFilter(); f.Enforce || f.SSH {
			t.Fatalf("filter %+v", f)
		}
		active := []ActiveSession{{ID: 1, Src: srcA4, User: "alice", NodeKey: alice.String()}}
		if got := h.b.Recheck(active); !slices.Equal(got, []SessionID{1}) {
			t.Fatalf("flagged %v after Down", got)
		}
		if d := h.b.Authorize(srcA4, "alice"); d.Allow {
			t.Fatal("allowed after Down")
		}
	})
}

// A netmap without the grant: the next apply admits nobody and the
// service re-checks its sessions (which Recheck then flags).
func TestP8_SSHGrantRemoved(t *testing.T) {
	sshBubble(t, true, true, func(t *testing.T, h *harness, r *sshRig) {
		if err := h.up(Prefs{ServerURL: "http://ctl", AuthKey: "k", SSH: on(), SSHUsers: []string{"alice"}}); err != nil {
			t.Fatal(err)
		}
		r.with(func(r *sshRig) { r.calls = nil })
		nm := sshNetmap()
		nm.SSH = nil
		h.send(push{nm: nm})
		if f := h.lastFilter(); !f.SSH || f.SSHFrom != nil {
			t.Fatalf("filter %+v", f)
		}
		if c := r.callList(); !slices.Equal(c, []string{"recheck"}) {
			t.Fatalf("service calls %v", c)
		}
		active := []ActiveSession{{ID: 1, Src: srcA4, User: "alice", NodeKey: alice.String()}}
		if got := h.b.Recheck(active); !slices.Equal(got, []SessionID{1}) {
			t.Fatalf("flagged %v", got)
		}
	})
}

// A service that fails to start: nothing is admitted, the status shows
// why, the failure is logged once while it repeats, and the next netmap
// tries again.
func TestP8_SSHStartFails(t *testing.T) {
	sshBubble(t, true, true, func(t *testing.T, h *harness, r *sshRig) {
		r.with(func(r *sshRig) { r.startErr = errors.New("port 22 taken") })
		if err := h.up(Prefs{ServerURL: "http://ctl", AuthKey: "k", SSH: on(), SSHUsers: []string{"alice"}}); err != nil {
			t.Fatal(err)
		}
		h.send(push{nm: sshNetmap()})
		if f := h.lastFilter(); f.SSH {
			t.Fatalf("filter %+v", f)
		}
		if st := h.b.Status(); !slices.Contains(st.SSHWarnings, "SSH did not start: port 22 taken") {
			t.Fatalf("warnings %q", st.SSHWarnings)
		}
		if n := strings.Count(h.logText(), "SSH: starting the service: port 22 taken"); n != 1 {
			t.Fatalf("logged %d times: %q", n, h.logText())
		}
		r.with(func(r *sshRig) { r.startErr = nil })
		h.send(push{nm: sshNetmap()})
		if f := h.lastFilter(); !f.SSH || !slices.Equal(f.SSHFrom, []netip.Addr{ssh4, ssh6}) {
			t.Fatalf("filter %+v", f)
		}
		if st := h.b.Status(); st.SSHWarnings != nil {
			t.Fatalf("warnings %q", st.SSHWarnings)
		}
	})
}

// The status warns of a host sshd on port 22 while lochness SSH serves
// mesh port 22; peers' host keys are in the peer list.
func TestP8_SSHStatus(t *testing.T) {
	sshBubble(t, true, true, func(t *testing.T, h *harness, r *sshRig) {
		r.with(func(r *sshRig) { r.sshd = true })
		h.serve(func() *wire.MapResponse {
			nm := sshNetmap()
			nm.Peers[0].SSHHostKeys = []string{sshKey1}
			return nm
		})
		if err := h.up(Prefs{ServerURL: "http://ctl", AuthKey: "k", SSH: on(), SSHUsers: []string{"alice"}}); err != nil {
			t.Fatal(err)
		}
		st := h.b.Status()
		if !slices.Equal(st.SSHWarnings, []string{"a host sshd listens on port 22: lochness SSH answers mesh port 22 in its place (the LAN still reaches the host sshd)"}) {
			t.Fatalf("warnings %q", st.SSHWarnings)
		}
		if len(st.Peers) == 0 || !slices.Equal(st.Peers[0].SSHHostKeys, []string{sshKey1}) {
			t.Fatalf("peers %+v", st.Peers)
		}
	})
}

// Plan 8 row 26: while the started service's listener keeps failing,
// the status warns with its error; once it serves again (or when no
// service ever started) it does not.
func TestP8_SSHStatusServeFailure(t *testing.T) {
	const why = "accept broke"
	want := "SSH cannot accept connections (retrying): " + why
	sshBubble(t, true, true, func(t *testing.T, h *harness, r *sshRig) {
		r.with(func(r *sshRig) { r.failure = why })
		if err := h.up(Prefs{ServerURL: "http://ctl", AuthKey: "k", SSH: on(), SSHUsers: []string{"alice"}}); err != nil {
			t.Fatal(err)
		}
		if st := h.b.Status(); !slices.Equal(st.SSHWarnings, []string{want}) {
			t.Fatalf("failing: warnings %q", st.SSHWarnings)
		}
		r.with(func(r *sshRig) { r.failure = "" })
		if st := h.b.Status(); st.SSHWarnings != nil {
			t.Fatalf("recovered: warnings %q", st.SSHWarnings)
		}
	})
	// A start that failed is reported as such, not as a serve failure.
	sshBubble(t, true, true, func(t *testing.T, h *harness, r *sshRig) {
		r.with(func(r *sshRig) { r.failure, r.startErr = why, errors.New("no port") })
		_ = h.up(Prefs{ServerURL: "http://ctl", AuthKey: "k", SSH: on(), SSHUsers: []string{"alice"}})
		st := h.b.Status()
		if slices.Contains(st.SSHWarnings, want) || !slices.ContainsFunc(st.SSHWarnings, func(w string) bool { return strings.HasPrefix(w, "SSH did not start: ") }) {
			t.Fatalf("start failed: warnings %q", st.SSHWarnings)
		}
	})
}

// Host keys the server would refuse (and with them the whole map
// request) are not sent; that is logged once while it lasts.
func TestP8_SSHInvalidHostKeys(t *testing.T) {
	sshBubble(t, true, true, func(t *testing.T, h *harness, r *sshRig) {
		r.with(func(r *sshRig) { r.keys = []string{sshKey1 + " root@host"} })
		if err := h.up(Prefs{ServerURL: "http://ctl", AuthKey: "k", SSH: on(), SSHUsers: []string{"alice"}}); err != nil {
			t.Fatal(err)
		}
		h.send(push{nm: sshNetmap()})
		for _, req := range get(h, func() []wire.MapRequest { return slices.Clone(h.reqs) }) {
			if req.SSHHostKeys != nil {
				t.Fatalf("invalid keys sent: %+v", req)
			}
		}
		if n := strings.Count(h.logText(), "SSH: not publishing the host keys, which are invalid:"); n != 1 {
			t.Fatalf("logged %d times: %q", n, h.logText())
		}
	})
}

// DW-3.4 through the Backend: keepalives count as life, so a quiet but
// healthy stream keeps new sessions allowed past StreamTimeout of
// netmap silence; once the stream is down, an expired caller is refused
// by the node's clock while an unexpired one is still allowed.
func TestP8_DW_3_4_BackendLiveness(t *testing.T) {
	sshBubble(t, true, true, func(t *testing.T, h *harness, r *sshRig) {
		h.serve(func() *wire.MapResponse {
			nm := sshNetmap()
			nm.Peers[0].KeyExpiry = t0.Add(10 * time.Minute)
			nm.SSH = append(nm.SSH, wire.SSHGrant{PeerID: 3, Users: []string{"alice"}})
			return nm
		})
		if err := h.up(Prefs{ServerURL: "http://ctl", AuthKey: "k", SSH: on(), SSHUsers: []string{"alice"}}); err != nil {
			t.Fatal(err)
		}
		for range 3 {
			h.advance(100 * time.Second)
			h.send(push{nm: &wire.MapResponse{KeepAlive: true}})
		}
		if _, ok := h.b.AllowPeer(srcA4); !ok {
			t.Fatal("refused on a stream kept alive past StreamTimeout of netmap silence")
		}
		for range 4 { // past peer 2's key expiry, the stream kept open
			h.advance(100 * time.Second)
			h.send(push{nm: &wire.MapResponse{KeepAlive: true}})
		}
		if _, ok := h.b.AllowPeer(srcA4); !ok {
			t.Fatal("an open stream's netmap was second-guessed by the clock")
		}
		h.send(push{err: errors.New("connection reset")})
		if _, ok := h.b.AllowPeer(srcA4); ok {
			t.Fatal("an expired caller allowed while the stream is down")
		}
		if _, ok := h.b.AllowPeer(srcB4); !ok {
			t.Fatal("an unexpired caller refused while the stream is down")
		}
	})
}

// The SSH admission is part of the filter's order: equal specs need the
// same SSH sources; a change of them alone tightens (fewer sources) or
// loosens (more), turning it on or off is mixed with an interim that
// admits nobody to port 22, and a change of both sources and rules
// combines them, with an interim admitting only what both sides admit.
func TestP8_FilterOrderSSH(t *testing.T) {
	a4, b4, c4 := netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("100.64.0.3"), netip.MustParseAddr("100.64.0.4")
	r22, r80 := rule("100.64.0.2/32", 22), rule("100.64.0.3/32", 80)
	ssh := func(from []netip.Addr, rs ...wire.FilterRule) FilterSpec {
		return FilterSpec{Enforce: true, Rules: rs, SSH: true, SSHFrom: from}
	}
	self := pfxs("100.64.0.1/32")
	for _, c := range []struct {
		name      string
		old, next FilterSpec
		order     int
		interim   FilterSpec
	}{
		{"same", ssh([]netip.Addr{a4}, r22), ssh([]netip.Addr{a4}, r22), filterTighten, FilterSpec{}},
		{"fewer sources", ssh([]netip.Addr{a4, b4}, r22), ssh([]netip.Addr{a4}, r22), filterTighten, FilterSpec{}},
		{"more sources", ssh([]netip.Addr{a4}, r22), ssh([]netip.Addr{a4, b4}, r22), filterLoosen, FilterSpec{}},
		{"other sources", ssh([]netip.Addr{a4, b4}, r22), ssh([]netip.Addr{a4, c4}, r22), filterMixed, ssh([]netip.Addr{a4}, r22)},
		{"fewer sources, more rules", ssh([]netip.Addr{a4, b4}, r22), ssh([]netip.Addr{a4}, r22, r80), filterMixed, ssh([]netip.Addr{a4}, r22)},
		{"more sources, fewer rules", ssh([]netip.Addr{a4}, r22, r80), ssh([]netip.Addr{a4, b4}, r22), filterMixed, ssh([]netip.Addr{a4}, r22)},
		{"SSH turns on", enforce(r22), ssh([]netip.Addr{a4}, r22), filterMixed, ssh(nil, r22)},
		{"SSH turns off", ssh([]netip.Addr{a4}, r22), enforce(r22), filterMixed, ssh(nil, r22)},
		{"SSH turns on, rules swap", enforce(r22), ssh([]netip.Addr{a4}, r80), filterMixed, ssh(nil)},
		{"rules swap under the same SSH", ssh([]netip.Addr{a4}, r22), ssh([]netip.Addr{a4}, r80), filterMixed, ssh([]netip.Addr{a4})},
		{"Down", ssh([]netip.Addr{a4}, r22), FilterSpec{}, filterLoosen, FilterSpec{}},
	} {
		order, interim := filterOrder(c.old, self, c.next, self)
		if order != c.order || !interim.equal(c.interim) || interim.Enforce != c.interim.Enforce {
			t.Errorf("%s: order %d interim %+v, want %d %+v", c.name, order, interim, c.order, c.interim)
		}
	}
	if (FilterSpec{Enforce: true, SSH: true}).equal(enforce()) || !(FilterSpec{SSH: true}).equal(FilterSpec{}) {
		t.Error("equal ignores the SSH admission while enforcing, or minds it while passing all")
	}
}

// --ssh-allow-root is stored; a re-apply after a settings change that
// fails (the data plane is failing) is logged, and the next netmap's
// apply catches up.
func TestP8_SSHAllowRootAndReapplyFailure(t *testing.T) {
	sshBubble(t, true, true, func(t *testing.T, h *harness, r *sshRig) {
		if err := h.up(Prefs{ServerURL: "http://ctl", AuthKey: "k", SSH: on(), SSHUsers: []string{"alice", "root"}, SSHAllowRoot: on()}); err != nil {
			t.Fatal(err)
		}
		if !r.stored().AllowRoot {
			t.Fatalf("stored %+v", r.stored())
		}
		if d := h.b.Authorize(srcA4, "root"); !d.Allow {
			t.Fatal("root refused with --ssh-allow-root")
		}
		h.set(func() { h.dpErr = errors.New("device gone") })
		nm := sshNetmap()
		nm.Peers = nm.Peers[:1] // a peer change: the data plane is called, and fails
		h.send(push{nm: nm})
		h.up(Prefs{SSHAllowRoot: off()}) // drop: the connect fails too; the re-apply's log line is what is tested
		if !h.logs.Has("SSH: applying the new settings: reconciler: data plane: device gone (the next netmap applies them)") {
			t.Fatalf("logs %q", h.logText())
		}
		if d := h.b.Authorize(srcA4, "root"); d.Allow {
			t.Fatal("root allowed after --ssh-allow-root=false")
		}
		h.set(func() { h.dpErr = nil })
	})
}

// M8: a netmap that revokes a grant reaches the service's sessions even
// when its apply fails (a failing data plane): the authorizer already
// decides by it, and the service is asked to re-check at once.
func TestP8_SSHRevocationWhenApplyFails(t *testing.T) {
	sshBubble(t, true, true, func(t *testing.T, h *harness, r *sshRig) {
		if err := h.up(Prefs{ServerURL: "http://ctl", AuthKey: "k", SSH: on(), SSHUsers: []string{"alice"}}); err != nil {
			t.Fatal(err)
		}
		r.with(func(r *sshRig) { r.calls = nil })
		h.set(func() { h.dpErr = errors.New("device gone") })
		defer h.set(func() { h.dpErr = nil }) // before downAtEnd
		nm := sshNetmap()
		nm.SSH, nm.Peers = nil, nm.Peers[:1] // revoked, and a peer change: the data plane is called, and fails
		h.send(push{nm: nm})
		if c := r.callList(); !slices.Contains(c, "recheck") {
			t.Fatalf("service calls %v: the revocation never reached the sessions", c)
		}
		active := []ActiveSession{{ID: 1, Src: srcA4, User: "alice", NodeKey: alice.String()}}
		if got := h.b.Recheck(active); !slices.Equal(got, []SessionID{1}) {
			t.Fatalf("flagged %v", got)
		}
	})
}

// Row 17: the settings load at daemon start, before any Up: the status
// shows them; a store that fails is RestoreSSH's error; a node without a
// store has nothing to load.
func TestP8_RestoreSSH(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, 1)
		r := &sshRig{set: SSHSettings{Enabled: true, Users: []string{"alice"}}}
		h.b = NewBackend(BackendDeps{Identity: h, Control: h, State: h, Endpoints: h, Reconciler: NewReconciler(ReconcilerDeps{DataPlane: h, Router: h, Filter: h}),
			Clock: h.clk, Random: &xorshift{1}, Logf: h.logs.Logf, SSH: SSHDeps{Store: r, Capable: true, Service: r}})
		if st := h.b.Status(); st.SSHEnabled {
			t.Fatal("enabled before the restore")
		}
		if err := h.b.RestoreSSH(context.Background()); err != nil {
			t.Fatal(err)
		}
		if st := h.b.Status(); !st.SSHEnabled || !slices.Equal(st.SSHUsers, []string{"alice"}) {
			t.Fatalf("status %+v", st)
		}
		r.with(func(r *sshRig) { r.loadErr = errors.New("ssh.json is owned by uid 501") })
		if err := h.b.RestoreSSH(context.Background()); err == nil || !strings.Contains(err.Error(), "uid 501") {
			t.Fatal(err)
		}
		if err := NewBackend(BackendDeps{}).RestoreSSH(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
}

// Review of phases 3-4: an Up that changes the SSH settings or the
// server reaches the service even when its re-apply fails (a failing
// data plane): --ssh=false and a server key change stop it (their
// sessions with it), narrowed settings have it re-check its sessions,
// which the authorizer then flags.
func TestP8_SSHUpReachesServiceWhenApplyFails(t *testing.T) {
	for _, c := range []struct {
		name string
		up   Prefs
		key  keys.MachinePublic // the server's key for the Up (zero: unchanged)
		want string             // the last service call
	}{
		{"ssh off", Prefs{SSH: off()}, keys.MachinePublic{}, "stop"},
		{"root no longer allowed", Prefs{SSHAllowRoot: off()}, keys.MachinePublic{}, "recheck"},
		{"user removed", Prefs{SSHUsers: []string{"bob"}}, keys.MachinePublic{}, "recheck"},
		{"server key change", Prefs{ServerKey: pinQ}, pinQ, "stop"},
	} {
		t.Run(c.name, func(t *testing.T) {
			sshBubble(t, true, true, func(t *testing.T, h *harness, r *sshRig) {
				if err := h.up(Prefs{ServerURL: "http://ctl", AuthKey: "k", SSH: on(), SSHUsers: []string{"alice", "root"}, SSHAllowRoot: on()}); err != nil {
					t.Fatal(err)
				}
				h.set(func() { h.dpErr = errors.New("device gone") })
				defer h.set(func() { h.dpErr = nil })
				nm := sshNetmap()
				nm.Peers = nm.Peers[:1] // a peer change: the data plane is called, and fails
				h.send(push{nm: nm})
				r.with(func(r *sshRig) { r.calls = nil })
				if !c.key.IsZero() {
					h.set(func() { h.serverKey = c.key })
				}
				h.up(c.up) // drop: the connect fails too; the service calls are what is tested
				if !h.logs.Has("SSH: applying the new settings: reconciler: data plane: device gone") {
					t.Fatalf("logs %q", h.logText())
				}
				if calls := r.callList(); len(calls) == 0 || calls[len(calls)-1] != c.want {
					t.Fatalf("service calls %v, want %s last", calls, c.want)
				}
				// Stopped only with port 22 closed by the filter in force:
				// a stopped service would hand admitted SYNs to the OS.
				if f := h.lastFilter(); c.want == "stop" && (!f.Enforce || f.SSH && len(f.SSHFrom) > 0) {
					t.Fatalf("stopped under a filter admitting port 22: %+v", f)
				}
				active := []ActiveSession{{ID: 1, Src: srcA4, User: "root", NodeKey: alice.String()}}
				if c.name == "user removed" {
					active[0].User = "alice"
				}
				if got := h.b.Recheck(active); !slices.Equal(got, []SessionID{1}) {
					t.Fatalf("flagged %v", got)
				}
			})
		})
	}
}

// Without an enforced netmap an SSH settings change applies nothing, but
// a service still serving re-checks its sessions.
func TestP8_SSHReapplyWithoutNetmapRechecks(t *testing.T) {
	sshBubble(t, true, true, func(t *testing.T, h *harness, r *sshRig) {
		h.b.mu.Lock()
		h.b.ssh.serving = true
		h.b.mu.Unlock()
		h.b.sshReapply(t.Context())
		if c := r.callList(); !slices.Equal(c, []string{"recheck"}) {
			t.Fatalf("service calls %v", c)
		}
		h.b.mu.Lock()
		h.b.ssh.serving = false
		h.b.mu.Unlock()
	})
}

// Close (a daemon shutdown) stops the service, so its sessions end, and
// the authorizer allows nobody after it.
func TestP8_SSHCloseStopsService(t *testing.T) {
	sshBubble(t, true, true, func(t *testing.T, h *harness, r *sshRig) {
		if err := h.up(Prefs{ServerURL: "http://ctl", AuthKey: "k", SSH: on(), SSHUsers: []string{"alice"}}); err != nil {
			t.Fatal(err)
		}
		if d := h.b.Authorize(srcA4, "alice"); !d.Allow {
			t.Fatal("alice refused before Close")
		}
		r.with(func(r *sshRig) { r.calls = nil })
		h.b.Close()
		if c := r.callList(); !slices.Equal(c, []string{"stop"}) {
			t.Fatalf("service calls %v", c)
		}
		if d := h.b.Authorize(srcA4, "alice"); d.Allow {
			t.Fatal("alice allowed after Close")
		}
	})
}

// Down whose apply fails leaves the filter admitting granted peers to
// port 22 (its loosening comes last): the service keeps serving, so no
// SYN reaches the OS, and re-checks, ending every session (SSH no longer
// runs, so the authorizer refuses everyone).
func TestP8_SSHDownApplyFailsKeepsService(t *testing.T) {
	sshBubble(t, true, true, func(t *testing.T, h *harness, r *sshRig) {
		if err := h.up(Prefs{ServerURL: "http://ctl", AuthKey: "k", SSH: on(), SSHUsers: []string{"alice"}}); err != nil {
			t.Fatal(err)
		}
		r.with(func(r *sshRig) { r.calls = nil })
		h.set(func() { h.dpErr = errors.New("device gone") })
		defer h.set(func() { h.dpErr = nil })
		if err := h.b.Down(context.Background()); err == nil {
			t.Fatal("Down succeeded with a failing data plane")
		}
		if f := h.lastFilter(); !f.SSH || len(f.SSHFrom) == 0 {
			t.Fatalf("filter %+v: the test needs port 22 still admitted", f)
		}
		if c := r.callList(); slices.Contains(c, "stop") || !slices.Contains(c, "recheck") {
			t.Fatalf("service calls %v", c)
		}
		active := []ActiveSession{{ID: 1, Src: srcA4, User: "alice", NodeKey: alice.String()}}
		if got := h.b.Recheck(active); !slices.Equal(got, []SessionID{1}) {
			t.Fatalf("flagged %v after a failed Down", got)
		}
		if _, ok := h.b.AllowPeer(srcA4); ok {
			t.Fatal("AllowPeer after a failed Down")
		}
	})
}

// sshPortOpen: no filter, one passing all, or one admitting SSH from
// some peer may pass a SYN to port 22; rules alone, or SSH from nobody
// (a toggle's interim), do not.
func TestP8_SSHPortOpen(t *testing.T) {
	a := []netip.Addr{netip.MustParseAddr("100.64.0.2")}
	for _, c := range []struct {
		filter bool
		last   FilterSpec
		open   bool
	}{
		{false, FilterSpec{}, true},
		{true, FilterSpec{}, true},
		{true, FilterSpec{Enforce: true, SSH: true, SSHFrom: a}, true},
		{true, FilterSpec{Enforce: true, SSH: true}, false},
		{true, FilterSpec{Enforce: true}, false},
	} {
		r := &Reconciler{lastFlt: c.last}
		if c.filter {
			r.filter = nopFilter{}
		}
		if got := r.sshPortOpen(); got != c.open {
			t.Errorf("filter %v, last %+v: open %v", c.filter, c.last, got)
		}
	}
}

type nopFilter struct{}

func (nopFilter) SetRules(FilterSpec, []netip.Prefix) {}

// Final review B: the node deleted (or expired) on the server stops the
// loop in NeedsAuthKey, and SSH stops as at Down: every session is
// re-checked (and flagged), the admission goes, then the service stops,
// and the authorizer allows nobody (no new login until the stream's
// liveness would have run out).
func TestP8_SSHNodeDeletedStopsSSH(t *testing.T) {
	sshBubble(t, true, true, func(t *testing.T, h *harness, r *sshRig) {
		h.deletedOnProbe()
		if err := h.up(Prefs{ServerURL: "http://ctl", AuthKey: "k", SSH: on(), SSHUsers: []string{"alice"}}); err != nil {
			t.Fatal(err)
		}
		r.with(func(r *sshRig) { r.calls = nil })
		h.set(func() {
			h.mapFn = func(context.Context) (*wire.MapResponse, error) {
				return nil, fmt.Errorf("control: map: %w", ErrNotAuthorized)
			}
		})
		h.send(push{err: errors.New("stream closed by the server")})
		h.advanceWait()
		if s := h.b.Status(); s.BackendState != localapi.StateNeedsAuthKey {
			t.Fatalf("state %s", s.BackendState)
		}
		if c := r.callList(); !slices.Equal(c, []string{"recheck", "stop"}) {
			t.Fatalf("service calls %v", c)
		}
		if f := h.lastFilter(); f.SSH || len(f.SSHFrom) != 0 {
			t.Fatalf("filter %+v", f)
		}
		active := []ActiveSession{{ID: 1, Src: srcA4, User: "alice", NodeKey: alice.String()}}
		if got := h.b.Recheck(active); !slices.Equal(got, []SessionID{1}) {
			t.Fatalf("flagged %v after the node was deleted", got)
		}
		if d := h.b.Authorize(srcA4, "alice"); d.Allow {
			t.Fatal("allowed after the node was deleted")
		}
	})
}
