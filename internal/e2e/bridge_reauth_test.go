package e2e

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/node/adapters/keychainid"
	"github.com/ryanthedev/lochness/internal/node/nebridge"
	"github.com/ryanthedev/lochness/internal/platform/poll"
)

// Plan 4 Phase 9 (DW-9.6): the iOS Re-authenticate start end to end. The
// bridge's Host port is the C ABI's callbacks one to one (cmd/lochness-ios
// maps secret_get/put/replace/delete onto it), so bridgeHost's map is the
// fake Keychain behind them.

// startNoHostname starts a tunnel whose config carries no hostname (the
// app sends the saved one; DW-9.6 proves the core keeps the stored name
// when there is none); it is stopped when the test ends.
func (bn *bridgeNode) startNoHostname(url, extra string) int32 {
	bn.t.Helper()
	h, err := bn.b.Start(fmt.Appendf(nil, `{"v":1,"server_url":%q,"state_dir":%q%s}`, url, bn.dir, extra))
	if err != nil {
		bn.t.Fatal(err)
	}
	bn.t.Cleanup(func() { bn.stop(h) })
	return h
}

// keychainNodeKey is the public half of the node key in the fake
// Keychain's lochness.node, read the way the bridge reads it.
func (bn *bridgeNode) keychainNodeKey() keys.NodePublic {
	bn.t.Helper()
	st, err := keychainid.Open(mapSecrets(bn.host.keychain()))
	check(bn.t, err)
	return st.NodePublic()
}

// mapSecrets is a keychainid.SecretStore over a Keychain copy (Open only
// reads it: both keys exist).
type mapSecrets map[string][]byte

func (m mapSecrets) Get(name string) ([]byte, bool, error) {
	v, ok := m[name]
	return bytes.Clone(v), ok, nil
}

func (m mapSecrets) Put(name string, value []byte) (bool, error) {
	if _, ok := m[name]; ok {
		return true, nil
	}
	m[name] = bytes.Clone(value)
	return false, nil
}

func (m mapSecrets) Replace(name string, value []byte) error {
	m[name] = bytes.Clone(value)
	return nil
}

func (m mapSecrets) Delete(name string) error {
	delete(m, name)
	return nil
}

// logged reports whether a Host.Log line contains text.
func (bn *bridgeNode) logged(text string) bool {
	bn.host.mu.Lock()
	defer bn.host.mu.Unlock()
	return slices.ContainsFunc(bn.host.logs, func(l string) bool { return strings.Contains(l, text) })
}

// waitExpired waits for tunnel h to show the core's expiry warning.
func (bn *bridgeNode) waitExpired(h int32) bridgeStatus {
	bn.t.Helper()
	return bn.waitFor(h, "the key expired warning", func(st bridgeStatus) bool {
		return st.BackendState == localapi.StateNeedsAuthKey && strings.Contains(st.Warning, "node key expired") && strings.Contains(st.Warning, "--force-reauth")
	})
}

// waitReauthRunning waits for tunnel h to run with peers peers and fails
// at once if a status before that shows NeedsAuthKey or a start error
// (the app takes either as the rotation's terminal outcome, DW-9.5), or
// the tunnel up while lochness.node still holds the old key old.
func (bn *bridgeNode) waitReauthRunning(h int32, peers int, old keys.NodePublic) bridgeStatus {
	bn.t.Helper()
	var st bridgeStatus
	poll.Until(bn.t, 20*time.Second, "the re-authenticated tunnel Running", func() bool {
		st = bn.status(h)
		if st.BackendState == localapi.StateNeedsAuthKey || st.Bridge.StartError != nil {
			bn.t.Fatalf("a terminal-looking status before Running: %+v, start_error %+v", st.Status, st.Bridge.StartError)
		}
		// The app also takes a tunnel that is up (settings applied) as the
		// grant: by then the rotation is committed (lochness.node is new).
		if st.Bridge.TUNAttached && st.Bridge.SettingsApplied && bn.keychainNodeKey() == old {
			bn.t.Fatalf("tunnel up before the rotation was granted: %+v", st.Status)
		}
		return st.BackendState == localapi.StateRunning && len(st.Peers) == peers && st.Bridge.TUNAttached
	}, func() string { raw, _ := bn.b.Status(h); return string(raw) })
	return st
}

func TestP4_DW_9_6_BridgeReauthKeepsIDIPAndName(t *testing.T) {
	c := Start(t, Options{Nodes: 1, KeyExpiry: 24 * time.Hour})
	bn := newBridgeNode(t, c)
	h := bn.start(c.URL, `,"auth_key":"`+c.AuthKey+`"`)
	first := bn.waitRunning(h, 1)
	if first.Self.Name != "phone" || bn.keychainNodeKey() != first.Self.NodeKey {
		t.Fatalf("first registration: %+v, Keychain key %v", first.Self, bn.keychainNodeKey())
	}
	oldItem := bn.host.keychain()[keychainid.NodeKeyItem]

	check(t, c.Server().ExpireNode(context.Background(), first.Self.ID))
	bn.waitExpired(h)
	bn.stop(h)

	h = bn.startNoHostname(c.URL, `,"force_reauth":true,"auth_key":"`+c.AuthKey+`"`)
	st := bn.waitReauthRunning(h, 1, first.Self.NodeKey)
	newKey := st.Self.NodeKey
	if st.Self.ID != first.Self.ID || !slices.Equal(st.Self.Addresses, first.Self.Addresses) || st.Self.Name != "phone" || newKey == first.Self.NodeKey {
		t.Fatalf("after re-auth: %+v; first %+v", st.Self, first.Self)
	}
	kc := bn.host.keychain()
	if _, staged := kc[keychainid.NodeNextItem]; staged || bytes.Equal(kc[keychainid.NodeKeyItem], oldItem) || bn.keychainNodeKey() != newKey {
		t.Fatalf("Keychain after re-auth: items %v, lochness.node holds %v, want %v", slices.Sorted(maps.Keys(kc)), bn.keychainNodeKey(), newKey)
	}
	if row := serverNode(t, c, st.Self.ID); row.NodeKey != newKey || row.Name != "phone" || time.Until(row.KeyExpiry) < 23*time.Hour {
		t.Fatalf("server row %+v: want key %v, name phone and a fresh expiry", row, newKey)
	}
	if want := fmt.Sprintf("backend: re-authenticating: rotating node key %s to %s", first.Self.NodeKey, newKey); !bn.logged(want) {
		t.Fatalf("no log line %q (docs/ios.md M-9.4 step 3)", want)
	}
	waitPeerKey(t, c.Node(0), newKey)
	pingBoth(t, c, bn, v4(t, st.Self.Addresses))

	// A later start without force_reauth (an on-demand restart) presents
	// the new key: no rotation, same node.
	bn.stop(h)
	h = bn.startNoHostname(c.URL, "")
	if again := bn.waitRunning(h, 1); again.Self.NodeKey != newKey || again.Self.ID != first.Self.ID || again.Self.Name != "phone" {
		t.Fatalf("restart after re-auth: %+v, want key %v", again.Self, newKey)
	}

	// The app's own start config carries the saved hostname: the same
	// name, unchanged, through a second expiry and re-auth.
	check(t, c.Server().ExpireNode(context.Background(), first.Self.ID))
	bn.waitExpired(h)
	bn.stop(h)
	h = bn.start(c.URL, `,"force_reauth":true,"auth_key":"`+c.AuthKey+`"`)
	if st := bn.waitReauthRunning(h, 1, newKey); st.Self.ID != first.Self.ID || st.Self.Name != "phone" || st.Self.NodeKey == newKey {
		t.Fatalf("second re-auth with the hostname: %+v (previous key %v)", st.Self, newKey)
	}
}

func TestP4_DW_9_6_BridgeReauthRefusedKeepsOldKey(t *testing.T) {
	c := Start(t, Options{Nodes: 1, KeyExpiry: 24 * time.Hour})
	bn := newBridgeNode(t, c)
	h := bn.start(c.URL, `,"auth_key":"`+c.AuthKey+`"`)
	first := bn.waitRunning(h, 1)
	bn.stop(h)
	check(t, c.Server().ExpireNode(context.Background(), first.Self.ID))
	before := bn.host.keychain()

	h = bn.startNoHostname(c.URL, `,"force_reauth":true,"auth_key":"lnauth-not-a-real-key"`)
	st := bn.waitFor(h, "the refused re-auth", func(st bridgeStatus) bool { return st.Bridge.StartError != nil })
	if st.BackendState != localapi.StateNeedsAuthKey || st.Bridge.StartError.Kind != nebridge.StartNeedsAuthKey {
		t.Fatalf("status %+v, start_error %+v", st.Status, st.Bridge.StartError)
	}
	bn.stop(h)
	if after := bn.host.keychain(); !maps.EqualFunc(after, before, bytes.Equal) {
		t.Fatalf("a refused re-auth changed the Keychain: items %v, were %v", slices.Sorted(maps.Keys(after)), slices.Sorted(maps.Keys(before)))
	}
	if k := bn.keychainNodeKey(); k != first.Self.NodeKey {
		t.Fatalf("lochness.node holds %v, want the old key %v", k, first.Self.NodeKey)
	}

	// A later start without force_reauth still presents the old key: the
	// server knows it (expired), and its row is unchanged.
	h = bn.startNoHostname(c.URL, "")
	// The first status in the need-auth state already carries the start
	// error (task 79: the bridge shows them together).
	st = bn.waitFor(h, "the need-auth state", func(st bridgeStatus) bool { return st.BackendState == localapi.StateNeedsAuthKey })
	if !strings.Contains(st.Warning, "node key expired") || st.Bridge.StartError == nil || st.Bridge.StartError.Kind != nebridge.StartNeedsAuthKey {
		t.Fatalf("plain start of the expired node: %+v, start_error %+v", st.Status, st.Bridge.StartError)
	}
	if row := serverNode(t, c, first.Self.ID); row.NodeKey != first.Self.NodeKey {
		t.Fatalf("server row key %v, want the old %v", row.NodeKey, first.Self.NodeKey)
	}
	bn.stop(h)
	if after := bn.host.keychain(); !maps.EqualFunc(after, before, bytes.Equal) {
		t.Fatal("the plain start changed the Keychain")
	}
}

// A force_reauth start with no auth key (the Keychain item gone) is
// refused before the control loop: the status the app's TunnelStarter
// must take as the terminal NeedsAuthKey outcome (DW-9.5).
func TestP4_DW_9_6_BridgeReauthWithoutKey(t *testing.T) {
	c := Start(t, Options{Nodes: 1})
	bn := newBridgeNode(t, c)
	h := bn.start(c.URL, `,"auth_key":"`+c.AuthKey+`"`)
	bn.waitRunning(h, 1)
	bn.stop(h)
	before := bn.host.keychain()
	h = bn.startNoHostname(c.URL, `,"force_reauth":true`)
	st := bn.waitFor(h, "the refused re-auth", func(st bridgeStatus) bool { return st.Bridge.StartError != nil })
	// The need-auth state with it (task 79), as after the control loop.
	if st.BackendState != localapi.StateNeedsAuthKey || st.Bridge.StartError.Kind != nebridge.StartNeedsAuthKey || st.Warning != st.Bridge.StartError.Message {
		t.Fatalf("status %+v, start_error %+v", st.Status, st.Bridge.StartError)
	}
	bn.stop(h)
	if !maps.EqualFunc(bn.host.keychain(), before, bytes.Equal) {
		t.Fatal("a refused re-auth changed the Keychain")
	}
}
