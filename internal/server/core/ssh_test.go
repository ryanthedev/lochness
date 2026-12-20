package core_test

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/policy"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

// sshGrants are the grants of nm as "peer:users[:sftp]" strings.
func sshGrants(nm *wire.MapResponse) []string {
	var out []string
	for _, g := range nm.SSH {
		s := strings.Join(append([]string{string(rune('0' + g.PeerID))}, g.Users...), ":")
		if g.SFTP {
			s += ":sftp"
		}
		out = append(out, s)
	}
	return out
}

// mapKeys is machine i's one-shot netmap reporting host keys ks.
func (e *env) mapKeys(t *testing.T, i byte, ks ...string) (wire.MapResponse, error) {
	t.Helper()
	return e.svc.Map(t.Context(), storetest.MachineKey(int(i)), wire.MapRequest{NodeKey: storetest.NodeKey(int(i)), DiscoKey: storetest.DiscoKey(int(i)), SSHHostKeys: ks})
}

func (e *env) tag(t *testing.T, tags map[uint64][]string) {
	t.Helper()
	for id, ts := range tags {
		if err := e.svc.SetNodeTags(t.Context(), id, ts); err != nil {
			t.Fatal(err)
		}
	}
}

// DW-2.2: a grant is in the target's netmap only, for the listed sources
// only; the policy's packet filter is what its rules alone make (no
// tcp/22 rule comes of a grant), and a tcp/22 rule grants nothing. A
// policy of ssh rules alone does not report that it allows nothing.
func TestP8_DW_2_2_NetmapGrants(t *testing.T) {
	e := newEnv(t, "")
	e.joinAll(t, 3)
	e.tag(t, map[uint64][]string{1: {"tag:dev"}, 2: {"tag:web"}})
	const rules = `"rules": [{"src": ["*"], "dst": ["*"], "ports": ["22"], "proto": ["tcp"]}]`
	e.setPolicy(t, `{`+rules+`}`)
	plain := map[byte]wire.MapResponse{1: e.mapOf(t, 1), 2: e.mapOf(t, 2), 3: e.mapOf(t, 3)}
	for i, nm := range plain {
		if nm.SSH != nil {
			t.Fatalf("a tcp/22 rule gave node %d grants %v", i, sshGrants(&nm))
		}
	}
	e.setPolicy(t, `{`+rules+`, "ssh": [{"src": ["tag:dev"], "dst": ["tag:web"], "users": ["alice", "root"], "sftp": true}]}`)
	for i, want := range map[byte][]string{1: nil, 2: {"1:alice:root:sftp"}, 3: nil} {
		nm := e.mapOf(t, i)
		if got := sshGrants(&nm); !slices.Equal(got, want) {
			t.Errorf("node %d: grants %v, want %v", i, got, want)
		}
		a, _ := json.Marshal(nm.PacketFilter)       // drop: a filter always marshals
		b, _ := json.Marshal(plain[i].PacketFilter) // drop: a filter always marshals
		if string(a) != string(b) {
			t.Errorf("node %d: the ssh rule changed the filter:\n%s\n%s", i, a, b)
		}
	}

	// ssh rules alone: no filter at all, the pair sees each other, and
	// SetPolicy does not say the policy allows nothing.
	set, err := e.svc.SetPolicy(t.Context(), []byte(`{"ssh": [{"src": ["node:1"], "dst": ["node:2"], "users": ["alice"]}]}`))
	if err != nil || set.AllowsNothing || e.logs.Has("it allows no traffic") {
		t.Fatalf("ssh-only policy: %+v, %v, logs %v", set, err, e.logs.Lines())
	}
	one, two, three := e.mapOf(t, 1), e.mapOf(t, 2), e.mapOf(t, 3)
	if one.PacketFilter != nil || two.PacketFilter != nil || !slices.Equal(peerIDs(one), []uint64{2}) || !slices.Equal(peerIDs(two), []uint64{1}) ||
		three.Peers != nil || !slices.Equal(sshGrants(&two), []string{"1:alice"}) || one.SSH != nil || three.SSH != nil {
		t.Fatalf("ssh only: 1 %+v\n2 %+v\n3 %+v", one, two, three)
	}
	// One that grants nothing at the registered nodes does.
	if set, err := e.svc.SetPolicy(t.Context(), []byte(`{"ssh": [{"src": ["tag:none"], "dst": ["node:2"], "users": ["alice"]}]}`)); err != nil || !set.AllowsNothing {
		t.Fatalf("ssh policy granting nothing: %+v, %v", set, err)
	}
	// A policy that SSH-links "*" or a linked network is refused, the
	// field named.
	for doc, want := range map[string]string{
		`{"ssh": [{"src": ["*"], "dst": ["node:2"], "users": ["a"]}]}`:        `ssh[0].src[0]: "*": ssh rules name`,
		`{"ssh": [{"src": ["link:bob"], "dst": ["node:2"], "users": ["a"]}]}`: `ssh[0].src[0]: "link:bob": ssh rules name`,
	} {
		if _, err := e.svc.SetPolicy(t.Context(), []byte(doc)); !errors.Is(err, core.ErrInvalidPolicy) || !strings.Contains(err.Error(), want) {
			t.Errorf("SetPolicy(%s) = %v, want %q", doc, err, want)
		}
	}
}

// DW-2.3: on a stream, removing the rule removes the grant from the next
// netmap; deleting the granted node removes it too. A grant shows
// nothing for an expired source.
func TestP8_DW_2_3_RuleRemovedOnStream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHubEnv(t, core.HubConfig{BatchTick: 250 * time.Millisecond})
		for i := byte(1); i <= 3; i++ {
			e.join(t, i)
		}
		const grant = `{"src": ["node:1", "node:3"], "dst": ["node:2"], "users": ["alice"]}`
		e.setPolicy(t, `{"ssh": [`+grant+`]}`)
		k2, _ := e.open(t, 2)
		if got := sshGrants(k2.last(t)); !slices.Equal(got, []string{"1:alice", "3:alice"}) {
			t.Fatalf("first netmap of 2: grants %v", got)
		}
		e.advance(time.Second)
		e.setPolicy(t, `{"rules": [{"src": ["*"], "dst": ["*"]}]}`)
		e.advance(time.Second)
		if nm := k2.last(t); nm.SSH != nil || !slices.Equal(peerIDs(*nm), []uint64{1, 3}) {
			t.Fatalf("after removing the ssh rule: grants %v, peers %v", sshGrants(nm), peerIDs(*nm))
		}
		e.setPolicy(t, `{"ssh": [`+grant+`]}`)
		e.advance(time.Second)
		if err := e.svc.DeleteNode(t.Context(), 3); err != nil {
			t.Fatal(err)
		}
		e.advance(time.Second)
		if got := sshGrants(k2.last(t)); !slices.Equal(got, []string{"1:alice"}) {
			t.Fatalf("after deleting node 3: grants %v", got)
		}
	})
}

// DW-2.3 (expiry): a node whose key expired gets no grant anywhere.
func TestP8_ExpiredNodeNoGrant(t *testing.T) {
	e := newEnvDeps(t, func(d *core.Deps) { d.KeyExpiry = time.Hour })
	key := e.authKey(t, core.PreAuthKeyOptions{Reusable: true, Expiry: 3 * time.Hour})
	mustAuthorized(t, e.register(t, 1, 1, key))
	e.clock.Advance(30 * time.Minute)
	mustAuthorized(t, e.register(t, 2, 2, key))
	e.setPolicy(t, `{"ssh": [{"src": ["node:1"], "dst": ["node:2"], "users": ["alice"]}]}`)
	if nm := e.mapOf(t, 2); !slices.Equal(sshGrants(&nm), []string{"1:alice"}) {
		t.Fatalf("before expiry: %v", sshGrants(&nm))
	}
	e.clock.Advance(45 * time.Minute) // node 1's key expired, node 2's not
	if nm := e.mapOf(t, 2); nm.SSH != nil || nm.Peers != nil {
		t.Fatalf("after node 1 expired: grants %v, peers %v", sshGrants(&nm), peerIDs(nm))
	}
}

// DW-2.4: host keys go from a node's map request to the store and into
// its peers' netmaps (pushed on streams when they change, and cleared
// when the node stops sending them); bad keys are refused and nothing is
// recorded.
func TestP8_DW_2_4_HostKeysRoundTrip(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHubEnv(t, core.HubConfig{BatchTick: 250 * time.Millisecond})
		e.join(t, 1)
		e.join(t, 2)
		k2, _ := e.open(t, 2)
		e.advance(time.Second)
		ks := []string{storetest.SSHHostKey(1), storetest.SSHHostKey(2)}
		nm, err := e.mapKeys(t, 1, ks...)
		if err != nil || !slices.Equal(nm.Self.SSHHostKeys, ks) || nm.Peers[0].SSHHostKeys != nil {
			t.Fatalf("node 1's netmap: %+v, %v", nm, err)
		}
		if got := e.nodes(t)[0].SSHHostKeys; !slices.Equal(got, ks) {
			t.Fatalf("stored keys %v", got)
		}
		e.advance(time.Second)
		if p, ok := peer(*k2.last(t), 1); !ok || !slices.Equal(p.SSHHostKeys, ks) {
			t.Fatalf("node 2's stream: peer 1 %+v", p)
		}
		pushes := len(k2.maps())
		// The same keys again change nothing and push nothing.
		if _, err := e.mapKeys(t, 1, ks...); err != nil {
			t.Fatal(err)
		}
		e.advance(time.Second)
		if len(k2.maps()) != pushes {
			t.Fatalf("unchanged keys pushed %d netmaps", len(k2.maps())-pushes)
		}
		// Bad keys: refused, the stored ones kept.
		for name, bad := range map[string][]string{
			"comment": {ks[0] + " root@host"},
			"newline": {ks[0] + "\n"},
			"five":    {storetest.SSHHostKey(1), storetest.SSHHostKey(2), storetest.SSHHostKey(3), storetest.SSHHostKey(4), storetest.SSHHostKey(5)},
			"repeat":  {ks[0], ks[0]},
		} {
			if _, err := e.mapKeys(t, 1, bad...); !errors.Is(err, core.ErrInvalidRequest) || !strings.Contains(err.Error(), "SSH host key") {
				t.Errorf("%s: %v, want ErrInvalidRequest", name, err)
			}
			if _, err := e.svc.OpenStream(t.Context(), storetest.MachineKey(1), wire.MapRequest{NodeKey: storetest.NodeKey(1), DiscoKey: storetest.DiscoKey(1),
				SSHHostKeys: bad}, newSink()); !errors.Is(err, core.ErrInvalidRequest) {
				t.Errorf("%s: stream %v, want ErrInvalidRequest", name, err)
			}
		}
		if got := e.nodes(t)[0].SSHHostKeys; !slices.Equal(got, ks) {
			t.Fatalf("keys after refusals %v", got)
		}
		// A new key is pushed; none (an older node, or SSH turned off)
		// clears them.
		if _, err := e.mapKeys(t, 1, storetest.SSHHostKey(3)); err != nil {
			t.Fatal(err)
		}
		e.advance(time.Second)
		if p, _ := peer(*k2.last(t), 1); !slices.Equal(p.SSHHostKeys, []string{storetest.SSHHostKey(3)}) {
			t.Fatalf("after a key change: %v", p.SSHHostKeys)
		}
		e.mapOf(t, 1)
		e.advance(time.Second)
		if p, _ := peer(*k2.last(t), 1); p.SSHHostKeys != nil || e.nodes(t)[0].SSHHostKeys != nil {
			t.Fatalf("after a request without keys: %v", p.SSHHostKeys)
		}
	})
}

// DW-2.5: linked nodes never appear in grants: an imported node a link
// rule lets in is in the netmap, without host keys and without a grant,
// while a local source of the same ssh rule's tag is granted.
func TestP8_DW_2_5_LinkedNoGrant(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, []string{"tag:x"}, core.LinkRule{Src: []string{"link:bob"}, Dst: []string{"tag:web"}})
	e.importBob(t, linkNode(1), linkNode(2))
	e.setPolicy(t, `{"rules": [{"src": ["*"], "dst": ["*"]}], "ssh": [{"src": ["tag:laptop", "tag:x"], "dst": ["tag:web"], "users": ["alice"]}]}`)
	nm := e.mapOf(t, 1)
	imported := 0
	for _, p := range nm.Peers {
		if p.ID >= policy.ImportedIDBase {
			imported++
			if p.SSHHostKeys != nil {
				t.Errorf("imported peer %d has host keys", p.ID)
			}
		}
	}
	if imported != 2 {
		t.Fatalf("node 1 sees %d imported peers: %v", imported, peerIDs(nm))
	}
	for _, g := range nm.SSH {
		if uint64(g.PeerID) >= policy.ImportedIDBase {
			t.Fatalf("a grant names imported node %d", g.PeerID)
		}
	}
	if got := sshGrants(&nm); !slices.Equal(got, []string{"2:alice"}) {
		t.Fatalf("node 1 grants %v", got)
	}
}

// Host keys read back from the store are checked again: a stored key that
// is no longer valid (a row edited by hand, a bug) is left out of every
// netmap with a log line, never failing the netmap (a node refuses a
// netmap holding a node that fails Node.Validate); the valid keys, at
// most wire.MaxSSHHostKeys and none twice, are kept. That holds for the
// one-shot map and for the hub's streams.
func TestP8_StoredHostKeysRechecked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newHubEnv(t, core.HubConfig{BatchTick: 250 * time.Millisecond})
		e.join(t, 1)
		e.join(t, 2)
		k2, _ := e.open(t, 2)
		e.advance(time.Second)
		good := []string{storetest.SSHHostKey(1), storetest.SSHHostKey(2), storetest.SSHHostKey(3), storetest.SSHHostKey(4)}
		stored := []string{good[0], good[0] + " root@host", good[0], "ssh-ed25519 !!!", good[1], good[2], good[3], storetest.SSHHostKey(5)}
		if err := e.store.Update(t.Context(), func(tx core.Tx) error {
			ns, err := tx.Nodes()
			if err != nil {
				return err
			}
			ns[0].SSHHostKeys = stored
			return tx.UpdateNode(ns[0])
		}); err != nil {
			t.Fatal(err)
		}
		e.svc.NotifyAll()
		e.advance(time.Second)
		nm := e.mapOf(t, 2)
		if err := nm.Validate(); err != nil {
			t.Fatalf("node 2's netmap fails Validate: %v", err)
		}
		if p, _ := peer(nm, 1); !slices.Equal(p.SSHHostKeys, good) {
			t.Fatalf("node 2's map: peer 1's keys %q, want %q", p.SSHHostKeys, good)
		}
		if p, _ := peer(*k2.last(t), 1); !slices.Equal(p.SSHHostKeys, good) {
			t.Fatalf("node 2's stream: peer 1's keys %q, want %q", p.SSHHostKeys, good)
		}
		if !e.logs.Has("core: node 1: 4 of its 8 stored SSH host keys are invalid, repeated or past the limit and left out of netmaps (failure 1)") {
			t.Fatalf("logs %q", e.logs.Lines())
		}
	})
}
