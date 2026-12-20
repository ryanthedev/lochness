package core_test

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

// mapOf is machine i's one-shot netmap (node key i), checked against the
// wire limits the node applies.
func (e *env) mapOf(t *testing.T, i byte) wire.MapResponse {
	t.Helper()
	resp, err := e.svc.Map(t.Context(), storetest.MachineKey(int(i)), wire.MapRequest{NodeKey: storetest.NodeKey(int(i)), DiscoKey: storetest.DiscoKey(int(i))})
	if err != nil {
		t.Fatal(err)
	}
	if err := resp.Validate(); err != nil {
		t.Fatalf("netmap of %d fails wire validation: %v", i, err)
	}
	return resp
}

func peerIDs(nm wire.MapResponse) []uint64 {
	var out []uint64
	for _, p := range nm.Peers {
		out = append(out, p.ID)
	}
	return out
}

func (e *env) setPolicy(t *testing.T, doc string) {
	t.Helper()
	if _, err := e.svc.SetPolicy(t.Context(), []byte(doc)); err != nil {
		t.Fatal(err)
	}
}

// joinAll registers machines 1..n (node key i) with one reusable key.
func (e *env) joinAll(t *testing.T, n byte) {
	t.Helper()
	key := e.authKey(t, core.PreAuthKeyOptions{Reusable: true})
	for i := byte(1); i <= n; i++ {
		mustAuthorized(t, e.register(t, i, i, key))
	}
}

var allAddrs = []string{"0.0.0.0/0", "::/0"}

func prefixStrings(ps []netip.Prefix) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return out
}

// DW-3.1 (core): without a policy every netmap lists every peer and
// carries one allow-all rule for the node's own addresses; a policy
// filters the peers both ways and ships the compiled rules, and a node no
// rule names gets no peers and an empty filter (deny all).
func TestP3_DW_3_1_NetmapsCarryThePolicy(t *testing.T) {
	e := newEnv(t, "")
	e.joinAll(t, 3)
	nm := e.mapOf(t, 1)
	if !slices.Equal(peerIDs(nm), []uint64{2, 3}) || len(nm.PacketFilter) != 1 ||
		!slices.Equal(prefixStrings(nm.PacketFilter[0].SrcPrefixes), allAddrs) || len(nm.PacketFilter[0].Dsts) != 2 {
		t.Fatalf("no policy: peers %v filter %+v", peerIDs(nm), nm.PacketFilter)
	}
	for i, d := range nm.PacketFilter[0].Dsts {
		if d.Net != nm.Self.Addresses[i] || d.Ports != (wire.PortRange{First: 0, Last: 65535}) {
			t.Fatalf("allow-all destination %d = %+v, want own address %s, every port", i, d, nm.Self.Addresses[i])
		}
	}
	if _, err := e.svc.Policy(t.Context()); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("Policy before any is set: %v", err)
	}

	e.setPolicy(t, `{"rules": [{"src": ["node:1"], "dst": ["node:2"], "ports": ["22"], "comment": "1 to 2 ssh"}]}`)
	one, two, three := e.mapOf(t, 1), e.mapOf(t, 2), e.mapOf(t, 3)
	if !slices.Equal(peerIDs(one), []uint64{2}) || one.PacketFilter != nil {
		t.Fatalf("node 1: peers %v filter %+v", peerIDs(one), one.PacketFilter)
	}
	if !slices.Equal(peerIDs(two), []uint64{1}) || len(two.PacketFilter) != 1 {
		t.Fatalf("node 2: peers %v filter %+v", peerIDs(two), two.PacketFilter)
	}
	f := two.PacketFilter[0]
	if !slices.Equal(f.SrcPrefixes, one.Self.Addresses) || !slices.Equal(f.Proto, []int{6, 17}) || len(f.Dsts) != 2 ||
		f.Dsts[0] != (wire.NetPortRange{Net: two.Self.Addresses[0], Ports: wire.PortRange{First: 22, Last: 22}}) {
		t.Fatalf("node 2 rule %+v", f)
	}
	if three.Peers != nil || three.PacketFilter != nil {
		t.Fatalf("node 3 (no rule): peers %v filter %+v", peerIDs(three), three.PacketFilter)
	}
	if doc, err := e.svc.Policy(t.Context()); err != nil || !strings.Contains(string(doc), `"comment": "1 to 2 ssh"`) {
		t.Fatalf("Policy = %q, %v", doc, err)
	}
	if !e.logs.Has("policy set: 0 groups, 1 rules") {
		t.Fatalf("logs %v", e.logs.Lines())
	}
	// A document without rules denies all.
	e.setPolicy(t, `{}`)
	if nm := e.mapOf(t, 1); nm.Peers != nil || nm.PacketFilter != nil {
		t.Fatalf("{}: %+v", nm)
	}
}

// DW-3.2 (core): an invalid policy is refused with the field named, the
// old one stays in force and nothing is pushed; CheckPolicy stores
// nothing.
func TestP3_DW_3_2_InvalidPolicyKeepsTheOld(t *testing.T) {
	notes := &recNotifier{}
	e := newEnvDeps(t, func(d *core.Deps) { d.Notifier = notes })
	e.joinAll(t, 2)
	e.setPolicy(t, `{"rules": [{"src": ["*"], "dst": ["node:1"]}]}`)
	pushes := notes.allCount()
	for _, bad := range []string{`{"rules": [{"src": ["group:x"], "dst": ["*"]}]}`, `{"rules": [{"src": ["*"], "dst": ["*"], "comments": "x"}]}`, `nope`} {
		_, err := e.svc.SetPolicy(t.Context(), []byte(bad))
		if !errors.Is(err, core.ErrInvalidPolicy) || !strings.HasPrefix(err.Error(), "invalid policy: ") {
			t.Fatalf("SetPolicy(%s): %v", bad, err)
		}
		if err := core.CheckPolicy([]byte(bad)); !errors.Is(err, core.ErrInvalidPolicy) {
			t.Fatalf("CheckPolicy(%s): %v", bad, err)
		}
	}
	if doc, _ := e.svc.Policy(t.Context()); string(doc) != `{"rules": [{"src": ["*"], "dst": ["node:1"]}]}` || notes.allCount() != pushes {
		t.Fatalf("after refusals: policy %q, pushes %d -> %d", doc, pushes, notes.allCount())
	}
	if nm := e.mapOf(t, 2); !slices.Equal(peerIDs(nm), []uint64{1}) {
		t.Fatalf("old policy not in force: %v", peerIDs(nm))
	}
	if err := core.CheckPolicy([]byte(`{"rules": []}`)); err != nil {
		t.Fatal(err)
	}
	if doc, _ := e.svc.Policy(t.Context()); string(doc) != `{"rules": [{"src": ["*"], "dst": ["node:1"]}]}` {
		t.Fatal("CheckPolicy stored its document")
	}
}

// The policy never fails open: a store failure reading it fails the
// netmap build (no netmap without its policy), and a stored document
// that no longer parses denies everything, logged once per throttle
// step, until a valid one is set.
func TestP3_PolicyFailsClosed(t *testing.T) {
	e := newEnv(t, "")
	e.joinAll(t, 2)
	e.store.set("Policy")
	if _, err := e.svc.Map(t.Context(), storetest.MachineKey(1), wire.MapRequest{NodeKey: storetest.NodeKey(1), DiscoKey: storetest.DiscoKey(1)}); !errors.Is(err, errFault) ||
		!strings.Contains(err.Error(), "reading the policy") {
		t.Fatalf("Map with the policy unreadable: %v", err)
	}
	if _, err := e.svc.Policy(t.Context()); !errors.Is(err, errFault) {
		t.Fatalf("Policy: %v", err)
	}
	e.store.set()
	if err := e.store.Update(t.Context(), func(tx core.Tx) error { return tx.SetPolicy([]byte(`{"rules": "corrupt"}`)) }); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if nm := e.mapOf(t, 1); nm.Peers != nil || nm.PacketFilter != nil {
			t.Fatalf("corrupt stored policy: %+v", nm)
		}
	}
	n := 0
	for _, l := range e.logs.Lines() {
		if strings.Contains(l, "the stored policy (20 bytes) does not parse, so every node is denied everything") {
			n++
		}
	}
	if n != 1 { // the parse is cached per document: one line, not one per netmap
		t.Fatalf("%d corrupt-policy lines: %v", n, e.logs.Lines())
	}
	e.setPolicy(t, `{"rules": [{"src": ["*"], "dst": ["*"]}]}`)
	if nm := e.mapOf(t, 1); !slices.Equal(peerIDs(nm), []uint64{2}) || !e.logs.Has("the stored policy parses again after 1 failures") {
		t.Fatalf("after a valid policy: %v %v", peerIDs(nm), e.logs.Lines())
	}
	// SetPolicy's own store failures change nothing.
	for _, op := range []string{"SetPolicy", "BumpGeneration"} {
		e.store.set(op)
		if _, err := e.svc.SetPolicy(t.Context(), []byte(`{}`)); !errors.Is(err, errFault) || !strings.HasPrefix(err.Error(), "core: set policy: ") {
			t.Fatalf("%s failing: %v", op, err)
		}
	}
	e.store.set()
	if nm := e.mapOf(t, 1); !slices.Equal(peerIDs(nm), []uint64{2}) {
		t.Fatal("a failed SetPolicy changed the policy")
	}
}

// Streams: the first netmap and every push carry the policy; setting one
// pushes fresh netmaps at once, so a hidden peer leaves its netmap; a
// hub flush whose policy read fails retries.
func TestP3_DW_3_2_StreamsFollowThePolicy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHubEnv(t, core.HubConfig{BatchTick: 250 * time.Millisecond})
		for i := byte(1); i <= 3; i++ {
			e.join(t, i)
		}
		e.setPolicy(t, `{"rules": [{"src": ["node:1"], "dst": ["node:2", "node:3"]}]}`)
		k1, _ := e.open(t, 1)
		k2, _ := e.open(t, 2)
		if got := peerIDs(*k1.last(t)); !slices.Equal(got, []uint64{2, 3}) {
			t.Fatalf("first netmap of 1: peers %v", got)
		}
		e.advance(time.Second)
		e.setPolicy(t, `{"rules": [{"src": ["node:1"], "dst": ["node:3"]}]}`)
		e.advance(time.Second)
		if got := peerIDs(*k1.last(t)); !slices.Equal(got, []uint64{3}) {
			t.Fatalf("after hiding 2 from 1: peers %v", got)
		}
		if nm := k2.last(t); nm.Peers != nil || nm.PacketFilter != nil {
			t.Fatalf("2 after the change: %+v", nm)
		}
		e.store.set("Policy")
		e.svc.NotifyAll()
		e.advance(time.Second)
		if !e.logs.Has("reading the policy: injected fault") {
			t.Fatalf("logs %v", e.logs.Lines())
		}
		e.store.set()
	})
}

// Tags: a node takes its pre-auth key's tags; a rotation with an untagged
// key keeps them and one with a tagged key replaces them; the admin can
// tag a node registered with an untagged key, and the policy follows.
func TestP3_DW_3_1_Tags(t *testing.T) {
	e := newEnv(t, "")
	if _, _, err := e.svc.CreatePreAuthKey(t.Context(), core.PreAuthKeyOptions{Expiry: time.Hour, Tags: []string{"web"}}); !errors.Is(err, core.ErrInvalidPolicy) ||
		!strings.Contains(err.Error(), `tag "web" does not start with tag:`) {
		t.Fatalf("bad tag: %v", err)
	}
	text, k, err := e.svc.CreatePreAuthKey(t.Context(), core.PreAuthKeyOptions{Reusable: true, Expiry: time.Hour, Tags: []string{"tag:web", "tag:a", "tag:web"}})
	if err != nil || !slices.Equal(k.Tags, []string{"tag:a", "tag:web"}) {
		t.Fatalf("tagged key %+v %v", k, err)
	}
	if ks, _ := e.svc.ListPreAuthKeys(t.Context()); !slices.Equal(ks[0].Tags, k.Tags) {
		t.Fatalf("listed key tags %v", ks[0].Tags)
	}
	mustAuthorized(t, e.register(t, 1, 1, text))
	plain := e.authKey(t, core.PreAuthKeyOptions{Reusable: true})
	mustAuthorized(t, e.register(t, 2, 2, plain))
	tags := func(i int) []string { return e.nodes(t)[i].Tags }
	if !slices.Equal(tags(0), []string{"tag:a", "tag:web"}) || tags(1) != nil {
		t.Fatalf("tags %v %v", tags(0), tags(1))
	}
	e.setPolicy(t, `{"rules": [{"src": ["tag:ops"], "dst": ["tag:web"]}]}`)
	if nm := e.mapOf(t, 1); nm.Peers != nil {
		t.Fatalf("untagged 2 matched tag:ops: %v", peerIDs(nm))
	}
	// The admin tags node 2 (its key was untagged).
	if err := e.svc.SetNodeTags(t.Context(), 2, []string{"tag:ops"}); err != nil {
		t.Fatal(err)
	}
	if nm := e.mapOf(t, 1); !slices.Equal(peerIDs(nm), []uint64{2}) || len(nm.PacketFilter) != 1 {
		t.Fatalf("after tagging 2: %v %+v", peerIDs(nm), nm.PacketFilter)
	}
	// Rotations: untagged key keeps the tags, a tagged key replaces them.
	mustAuthorized(t, e.register(t, 2, 12, plain))
	if !slices.Equal(tags(1), []string{"tag:ops"}) {
		t.Fatalf("rotation with an untagged key: %v", tags(1))
	}
	mustAuthorized(t, e.register(t, 2, 22, text))
	if !slices.Equal(tags(1), []string{"tag:a", "tag:web"}) {
		t.Fatalf("rotation with a tagged key: %v", tags(1))
	}
	// Clearing; refusals.
	if err := e.svc.SetNodeTags(t.Context(), 1, nil); err != nil || tags(0) != nil {
		t.Fatalf("clear: %v %v", err, tags(0))
	}
	if err := e.svc.SetNodeTags(t.Context(), 1, []string{"tag:Bad"}); !errors.Is(err, core.ErrInvalidPolicy) {
		t.Fatalf("bad tag: %v", err)
	}
	if err := e.svc.SetNodeTags(t.Context(), 9, []string{"tag:x"}); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("unknown node: %v", err)
	}
	e.store.set("BumpGeneration")
	if err := e.svc.SetNodeTags(t.Context(), 1, []string{"tag:x"}); !errors.Is(err, errFault) || tags(0) != nil {
		t.Fatalf("store failure: %v %v", err, tags(0))
	}
	e.store.set()
}

// An expired node is in no rule: its addresses leave the others' source
// lists.
func TestP3_ExpiredNodeLeavesTheRules(t *testing.T) {
	e := newEnvDeps(t, func(d *core.Deps) { d.KeyExpiry = time.Hour })
	e.joinAll(t, 2)
	if err := e.svc.SetNodeExpiry(t.Context(), 2, t0.Add(10*time.Hour)); err != nil {
		t.Fatal(err)
	}
	e.setPolicy(t, `{"rules": [{"src": ["*"], "dst": ["node:2"]}, {"src": ["node:1"], "dst": ["node:2"]}]}`)
	if f := e.mapOf(t, 2).PacketFilter; len(f) != 2 || len(f[1].SrcPrefixes) != 2 {
		t.Fatalf("before expiry: %+v", f)
	}
	e.clock.Advance(2 * time.Hour) // node 1 expires
	if f := e.mapOf(t, 2).PacketFilter; len(f) != 1 || !slices.Equal(prefixStrings(f[0].SrcPrefixes), allAddrs) {
		t.Fatalf("after node 1 expired: %+v", f)
	}
}

// DW-3.2 (core): a policy or tags set by another process reach the
// running server through its generation poll, which then pushes every
// netmap; an admin write that changes neither pushes nothing extra, and
// the first reload records the baseline without pushing.
func TestP3_DW_3_2_OtherProcessPolicy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPollEnv(t)
		p.join(t, 1)
		synctest.Wait()
		p.poll()
		synctest.Wait()
		if p.notes.allCount() != 0 {
			t.Fatalf("first reload pushed %d times", p.notes.allCount())
		}
		step := func(what string, write func() error, want int) {
			t.Helper()
			before := p.notes.allCount()
			if err := write(); err != nil {
				t.Fatal(err)
			}
			p.poll()
			synctest.Wait()
			if got := p.notes.allCount() - before; got != want {
				t.Fatalf("%s: %d pushes, want %d (logs %v)", what, got, want, p.logs.Lines())
			}
		}
		step("policy set elsewhere", func() error { _, err := p.cli.SetPolicy(t.Context(), []byte(`{}`)); return err }, 1)
		step("tags set elsewhere", func() error { return p.cli.SetNodeTags(t.Context(), 1, []string{"tag:x"}) }, 1)
		step("a pre-auth key created elsewhere", func() error {
			_, _, err := p.cli.CreatePreAuthKey(t.Context(), core.PreAuthKeyOptions{Expiry: time.Hour})
			return err
		}, 0)
		if !p.logs.Has("the policy, node tags, routes or links changed in the store; pushing fresh netmaps") {
			t.Fatalf("logs %v", p.logs.Lines())
		}
		// A reload that cannot read the policy fails like any store failure.
		p.store.set("Policy")
		step("policy unreadable", func() error { _, err := p.cli.SetPolicy(t.Context(), []byte(`{"rules": []}`)); return err }, 0)
		if !p.logs.Has("watching the store for admin writes: core: policy: injected fault") {
			t.Fatalf("logs %v", p.logs.Lines())
		}
		p.store.set()
		step("readable again", func() error { return nil }, 1)
	})
}

// Review fix 3: a policy set by another process after a stream opened
// but before Run's first reload reaches that stream: the first reload
// pushes while any stream is open.
func TestP3_FirstReloadPushesOpenStreams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHubEnv(t, core.HubConfig{BatchTick: 250 * time.Millisecond})
		e.join(t, 1)
		e.join(t, 2)
		k1, _ := e.open(t, 1)
		e.advance(time.Second) // the open's own push
		if got := peerIDs(*k1.last(t)); !slices.Equal(got, []uint64{2}) {
			t.Fatalf("before: peers %v", got)
		}
		k1.reset()
		cli := core.New(core.Deps{Store: e.store.Store, Clock: e.clock, Random: storetest.NewSeqRand(100)})
		if _, err := cli.SetPolicy(t.Context(), []byte(`{"rules": [{"src": ["node:1"], "dst": ["node:1"]}]}`)); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); e.svc.Run(ctx) }()
		synctest.Wait()
		e.advance(time.Second) // the first reload
		e.advance(time.Second) // its push
		cancel()
		<-done
		if nm := k1.last(t); nm.Peers != nil || len(k1.maps()) != 1 {
			t.Fatalf("after Run's first reload: peers %v (logs %v)", peerIDs(*nm), e.logs.Lines())
		}
	})
}

// Lead ruling on row 41: SetPolicy reports a policy that allows nothing
// at the registered nodes; with no nodes, only one without rules.
func TestP3_SetPolicyReportsAllowsNothing(t *testing.T) {
	e := newEnv(t, "")
	for doc, want := range map[string]bool{`{}`: true, `{"rules": [{"src": ["tag:x"], "dst": ["*"]}]}`: false} {
		if set, err := e.svc.SetPolicy(t.Context(), []byte(doc)); err != nil || set.AllowsNothing != want {
			t.Fatalf("no nodes, %s: %+v %v", doc, set, err)
		}
	}
	e.joinAll(t, 2)
	for doc, want := range map[string]bool{`{}`: true, `{"rules": [{"src": ["tag:x"], "dst": ["*"]}]}`: true,
		`{"rules": [{"src": ["node:1"], "dst": ["node:2"]}]}`: false} {
		if set, err := e.svc.SetPolicy(t.Context(), []byte(doc)); err != nil || set.AllowsNothing != want {
			t.Fatalf("%s: %+v %v", doc, set, err)
		}
	}
	if !e.logs.Has("policy set: it allows no traffic between the registered nodes") {
		t.Fatalf("logs %v", e.logs.Lines())
	}
	e.store.set("Nodes")
	if _, err := e.svc.SetPolicy(t.Context(), []byte(`{}`)); !errors.Is(err, errFault) {
		t.Fatalf("Nodes failing: %v", err)
	}
	e.store.set()
}

// DW-7.8: PolicyWarnings names "internet" for a literal default route
// destination; an invalid document has none.
func TestP3_DW_7_8_PolicyWarnings(t *testing.T) {
	if ws := core.PolicyWarnings([]byte(`{"rules": [{"src": ["*"], "dst": ["::/0"]}]}`)); len(ws) != 1 || !strings.Contains(ws[0], `"internet"`) {
		t.Fatalf("warnings %q", ws)
	}
	if ws := core.PolicyWarnings([]byte(`{`)); ws != nil {
		t.Fatalf("invalid policy warned: %q", ws)
	}
}
