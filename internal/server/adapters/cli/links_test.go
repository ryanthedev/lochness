package cli

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
)

// The link commands on the --state database: add-static checks its
// flags (usage errors) and the core its fields; export, allow and
// remove name a stored link; list shows this server's key and /48 (what
// the other side's add-static needs), each link and its rules.
func TestP7_1_LinkCommands(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	key := strings.TrimSpace(h.mustRun(t, "key", "--state", dir))
	pool := h.pool(t, dir).IPv6
	peer := "mkey:" + strings.Repeat("ab", 32)
	add := []string{"link", "add-static", "--state", dir, "bob", "--peer-key", peer, "--url", "http://192.0.2.2:8080", "--prefix", "fd44:5555:6666::/48"}
	if out := h.mustRun(t, add...); out != "added link bob to http://192.0.2.2:8080 (fd44:5555:6666::/48); it exports nothing and allows nothing until link export and link allow\n" {
		t.Fatalf("add-static printed %q", out)
	}
	if out := h.mustRun(t, "link", "export", "--state", dir, "bob", "tag:b,tag:a"); out != "link bob exports tag:a,tag:b\n" {
		t.Fatalf("export printed %q", out)
	}
	if out := h.mustRun(t, "link", "allow", "--state", dir, "bob", "--src", "link:bob", "--dst", "tag:a", "--ports", "22,443", "--proto", "tcp"); out != "link bob allows link:bob -> tag:a ports 22,443 proto tcp\n" {
		t.Fatalf("allow printed %q", out)
	}
	h.mustRun(t, "link", "allow", "--state", dir, "bob", "--src", "*", "--dst", "link:bob")
	out := h.mustRun(t, "link", "list", "--state", dir)
	if !strings.Contains(out, "this server: key "+key+", prefix "+pool.String()+"\n") {
		t.Errorf("list misses this server's line:\n%s", out)
	}
	for _, want := range []string{"bob active fd44:5555:6666::/48 http://192.0.2.2:8080 " + peer + " never 0 0 tag:a,tag:b",
		"bob link:bob -> tag:a ports 22,443 proto tcp", "bob * -> link:bob"} {
		if !hasRow(out, want) {
			t.Errorf("list misses %q:\n%s", want, out)
		}
	}
	if out := h.mustRun(t, "link", "export", "--state", dir, "bob", ""); out != "link bob exports -\n" {
		t.Fatalf("export of none printed %q", out)
	}
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"link", "add-static", "--state", dir, "carol", "--peer-key", "nope", "--prefix", "fd77::/48"}, 2, `--peer-key "nope"`},
		{[]string{"link", "add-static", "--state", dir, "carol", "--peer-key", peer, "--prefix", "fd77::"}, 2, `--prefix "fd77::"`},
		{add, 1, `a link named "bob" exists`},
		{[]string{"link", "export", "--state", dir, "carol", "tag:a"}, 1, "not found"},
		{[]string{"link", "export", "--state", dir, "bob", "a"}, 1, "invalid link"},
		{[]string{"link", "allow", "--state", dir, "bob", "--src", "*", "--dst", "*"}, 1, `must be exactly "link:bob"`},
		{[]string{"link", "allow", "--state", dir, "carol", "--src", "link:carol", "--dst", "*"}, 1, "not found"},
		{[]string{"link", "allow", "--state", dir, "bob", "--src", "*", "--dst", "link:bob", "--ports", "22"}, 1, "filters are inbound only"},
		{[]string{"link", "add-static", "--state", dir, "self", "--peer-key", key, "--url", "http://s", "--prefix", "fd78::/48"}, 1, "this server's own key"},
		{[]string{"link", "remove", "--state", dir, "carol"}, 1, "not found"},
	} {
		if code, _, errOut := h.run(c.args...); code != c.code || !strings.Contains(errOut, c.want) {
			t.Errorf("%v: %d %q, want %d %q", c.args, code, errOut, c.code, c.want)
		}
	}
	// Stdout failures say the change is made.
	for _, args := range [][]string{
		{"link", "add-static", "--state", dir, "carol", "--peer-key", "mkey:" + strings.Repeat("cd", 32), "--url", "http://c", "--prefix", "fd77::/48"},
		{"link", "export", "--state", dir, "carol", "tag:x"},
		{"link", "allow", "--state", dir, "carol", "--src", "link:carol", "--dst", "*"},
		{"link", "list", "--state", dir},
		{"link", "remove", "--state", dir, "carol"},
	} {
		if code, errOut := h.runTo(&recordFail{}, args...); code != 1 || !strings.Contains(errOut, "stdout closed") {
			t.Errorf("%v: %d %q", args, code, errOut)
		}
	}
	if out := h.mustRun(t, "link", "remove", "--state", dir, "bob"); out != "removed link bob\n" {
		t.Fatalf("remove printed %q", out)
	}
	if out := h.mustRun(t, "link", "list", "--state", dir); strings.Contains(out, "bob") {
		t.Fatalf("list after remove:\n%s", out)
	}
}

// link list fails cleanly when the key, the pool or the links cannot be
// read.
func TestP7_1_LinkListFailures(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	h.deps.LoadKey = func(string) (key.MachinePrivate, error) { return key.MachinePrivate{}, errors.New("no key") }
	if code, _, errOut := h.run("link", "list", "--state", dir); code != 1 || !strings.Contains(errOut, "no key") {
		t.Fatalf("key: %d %q", code, errOut)
	}
	if code, _, errOut := h.run("link", "add-static", "--state", dir, "bob", "--peer-key", "mkey:"+strings.Repeat("ab", 32), "--url", "http://b", "--prefix", "fd44::/48"); code != 1 || !strings.Contains(errOut, "no key") {
		t.Fatalf("add-static without the key: %d %q", code, errOut)
	}
	missing := filepath.Join(t.TempDir(), "none")
	if code, _, errOut := h.run("link", "add-static", "--state", missing, "bob", "--peer-key", "mkey:"+strings.Repeat("ab", 32), "--url", "http://b", "--prefix", "fd44::/48"); code != 1 || !strings.Contains(errOut, "not initialized") {
		t.Fatalf("add-static on no state: %d %q", code, errOut)
	}
	h = newHarness()
	dir = h.initState(t)
	for _, broken := range []string{"Update", "View"} {
		h.stores.mu.Lock()
		h.stores.broken = broken
		h.stores.mu.Unlock()
		if code, _, errOut := h.run("link", "list", "--state", dir); code != 1 || !strings.Contains(errOut, "store is broken") {
			t.Errorf("%s broken: %d %q", broken, code, errOut)
		}
	}
}

// --link-max-imports reaches the core (a larger snapshot is refused
// whole) and is checked against 1..wire.MaxLinkNodes.
func TestP7_1_ServeLinkMaxImports(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	var importErr error
	h.deps.Serve = func(ctx context.Context, cfg ServeConfig) error {
		peer := keys.MachinePublicFromRaw32([32]byte{9})
		if _, err := cfg.Core.AddStaticLink(ctx, core.LinkOptions{Name: "bob", PeerKey: peer, URL: "http://b", Prefix: netip.MustParsePrefix("fd44::/48")}); err != nil {
			return err
		}
		node := func(i byte) wire.LinkNode {
			return wire.LinkNode{Name: "n", NodeKey: keys.NodePublicFromRaw32([32]byte{i}), DiscoKey: keys.DiscoPublicFromRaw32([32]byte{i}),
				Addr: netip.AddrFrom16([16]byte{0xfd, 0x44, 15: i})}
		}
		_, importErr = cfg.Core.ImportLink(ctx, core.Link{Name: "bob", PeerKey: peer}, []wire.LinkNode{node(1), node(2)})
		cfg.Ready("127.0.0.1:1")
		return nil
	}
	base := []string{"serve", "--state", dir, "--listen", "127.0.0.1:0"}
	h.mustRun(t, append(base, "--link-max-imports", "1")...)
	if !errors.Is(importErr, core.ErrImportRefused) || !strings.Contains(importErr.Error(), "cap of 1") {
		t.Fatalf("import over --link-max-imports 1: %v", importErr)
	}
	for _, bad := range []string{"0", "1025"} {
		if code, _, errOut := h.run(append(base, "--link-max-imports", bad)...); code != 2 || !strings.Contains(errOut, "--link-max-imports must be 1 to 1024") {
			t.Errorf("--link-max-imports %s: exit %d, %q", bad, code, errOut)
		}
	}
}

// Plan 7 Phase 5: link relay-only and link lan-endpoints set the
// link's switches (link list shows them under OPTIONS); export, allow
// and list print the link's warnings on stderr, after the change; policy
// check (with an initialized --state) and policy set (on the --state)
// warn of a literal prefix overlapping a linked /48.
func TestP7_5_LinkSwitchesAndWarnings(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	h.mustRun(t, "link", "add-static", "--state", dir, "bob", "--peer-key", "mkey:"+strings.Repeat("ab", 32), "--url", "http://192.0.2.2:8080", "--prefix", "fd44:5555:6666::/48")
	code, out, errOut := h.run("link", "export", "--state", dir, "bob", "tag:a")
	if code != 0 || out != "link bob exports tag:a\n" || errOut != "lochness-server: warning: link bob exports tag:a but has no rules: nothing crosses it (link allow bob)\n" {
		t.Fatalf("export: %d %q %q", code, out, errOut)
	}
	if code, _, errOut := h.run("link", "allow", "--state", dir, "bob", "--src", "*", "--dst", "link:bob"); code != 0 || errOut != "" {
		t.Fatalf("allow: %d %q", code, errOut)
	}
	for _, c := range []struct {
		args []string
		out  string
	}{
		{[]string{"relay-only", "bob", "on"}, "link bob is relay-only: this server sends and gives out no endpoints over it and its relay passes no disco,\n" +
			"so its pairs meet through both relays (it cannot recall endpoints sent before, and a pair already on a\n" +
			"direct path keeps it while in use: turn this on before exporting; the other server sends this side its\n" +
			"endpoints unless it is relay-only there too)\n"},
		{[]string{"lan-endpoints", "bob", "on"}, "link bob LAN endpoints on\n"},
	} {
		if out := h.mustRun(t, append(append([]string{"link"}, c.args[0], "--state", dir), c.args[1:]...)...); out != c.out {
			t.Fatalf("%v printed %q", c.args, out)
		}
	}
	if out := h.mustRun(t, "link", "list", "--state", dir); !hasRow(out, "never 0 0 tag:a relay-only,lan-endpoints") {
		t.Fatalf("list:\n%s", out)
	}
	if out := h.mustRun(t, "link", "relay-only", "--state", dir, "bob", "off"); out != "link bob is no longer relay-only: endpoints cross it, and pairs may go direct\n" {
		t.Fatalf("off printed %q", out)
	}
	h.mustRun(t, "link", "lan-endpoints", "--state", dir, "bob", "off")
	if out := h.mustRun(t, "link", "list", "--state", dir); !hasRow(out, "never 0 0 tag:a -") {
		t.Fatalf("list:\n%s", out)
	}
	// Rules but no exports: list warns.
	h.mustRun(t, "link", "export", "--state", dir, "bob", "")
	if code, _, errOut := h.run("link", "list", "--state", dir); code != 0 || !strings.Contains(errOut, "warning: link bob has rules but exports nothing") {
		t.Fatalf("list: %d %q", code, errOut)
	}
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"link", "relay-only", "--state", dir, "bob", "yes"}, 2, `"yes": want on or off`},
		{[]string{"link", "lan-endpoints", "--state", dir, "bob", "1"}, 2, `"1": want on or off`},
		{[]string{"link", "relay-only", "--state", dir, "carol", "on"}, 1, "not found"},
		{[]string{"link", "lan-endpoints", "--state", dir, "carol", "on"}, 1, "not found"},
	} {
		if code, _, errOut := h.run(c.args...); code != c.code || !strings.Contains(errOut, c.want) {
			t.Errorf("%v: %d %q, want %d %q", c.args, code, errOut, c.code, c.want)
		}
	}
	for _, args := range [][]string{{"link", "relay-only", "--state", dir, "bob", "on"}, {"link", "lan-endpoints", "--state", dir, "bob", "on"},
		{"link", "allow", "--state", dir, "bob", "--src", "*", "--dst", "link:bob"}} {
		if code, errOut := h.runTo(&recordFail{}, args...); code != 1 || !strings.Contains(errOut, "stdout closed") {
			t.Errorf("%v: %d %q", args, code, errOut)
		}
	}

	// Policies: a literal overlapping bob's /48.
	f := writePolicy(t, `{"rules": [{"src": ["fd44::/16"], "dst": ["*"]}]}`)
	want := "lochness-server: warning: rules[0].src: fd44::/16 overlaps link bob's fd44:5555:6666::/48"
	for _, args := range [][]string{{"policy", "check", "--state", dir, f}, {"policy", "set", "--state", dir, f}} {
		if code, _, errOut := h.run(args...); code != 0 || !strings.Contains(errOut, want) {
			t.Errorf("%v: %d %q", args[:2], code, errOut)
		}
	}
	// policy check opens the state with OpenStoreCurrent, never OpenStore
	// (which migrates): a database it refuses is said, the check passes.
	saved := h.deps.OpenStore
	h.deps.OpenStore = func(string) (core.Store, error) {
		t.Error("policy check opened the store to migrate it")
		return nil, errors.New("no")
	}
	if code, _, errOut := h.run("policy", "check", "--state", dir, f); code != 0 || !strings.Contains(errOut, want) {
		t.Errorf("check through OpenStoreCurrent: %d %q", code, errOut)
	}
	h.deps.OpenStoreCurrent = func(string) (core.Store, error) {
		return nil, errors.New("database schema version 9, this lochness-server's is 10")
	}
	if code, _, errOut := h.run("policy", "check", "--state", dir, f); code != 0 || !strings.Contains(errOut, "could not check the policy against the links: database schema version 9") {
		t.Errorf("check on an older schema: %d %q", code, errOut)
	}
	h.deps.OpenStore, h.deps.OpenStoreCurrent = saved, h.stores.open
	// Without --state, policy check reads no state (not even an
	// initialized default); with a --state that is not initialized, it
	// says so and the check still passes.
	h.deps.Stat = func(string) (fs.FileInfo, error) {
		t.Error("policy check without --state looked at a state")
		return nil, fs.ErrNotExist
	}
	if code, _, errOut := h.run("policy", "check", f); code != 0 || errOut != "" {
		t.Errorf("check without --state: %d %q", code, errOut)
	}
	h.deps.Stat = os.Stat
	if code, _, errOut := h.run("policy", "check", "--state", filepath.Join(t.TempDir(), "none"), f); code != 0 || !strings.Contains(errOut, "could not check the policy against the links") || !strings.Contains(errOut, "not initialized") {
		t.Errorf("check with an uninitialized state: %d %q", code, errOut)
	}

	// Failures: the warnings cannot be read after the change (the change
	// is made), the links cannot be read for a policy (said, not fatal),
	// the state cannot be opened for policy check.
	h.stores.mu.Lock()
	h.stores.broken, h.stores.okViews = "View", 0
	h.stores.mu.Unlock()
	if code, out, errOut := h.run("link", "export", "--state", dir, "bob", "tag:a"); code != 1 || out == "" || !strings.Contains(errOut, "(the change is made) core: link warnings: store is broken") {
		t.Errorf("export, warnings broken: %d %q %q", code, out, errOut)
	}
	for _, args := range [][]string{{"policy", "check", "--state", dir, f}, {"policy", "set", "--state", dir, f}} {
		if code, _, errOut := h.run(args...); code != 0 || !strings.Contains(errOut, "warning: could not check the policy against the links: core: policy link warnings: store is broken") {
			t.Errorf("%v, links broken: %d %q", args[:2], code, errOut)
		}
	}
	h.stores.mu.Lock()
	h.stores.okViews = 1 // link list's statuses, then its warnings fail
	h.stores.mu.Unlock()
	if code, out, errOut := h.run("link", "list", "--state", dir); code != 1 || !strings.Contains(out, "bob") || !strings.Contains(errOut, "core: link warnings: store is broken") {
		t.Errorf("list, warnings broken: %d %q %q", code, out, errOut)
	}
	h.stores.mu.Lock()
	h.stores.broken, h.stores.fail = "", errors.New("cannot open")
	h.stores.mu.Unlock()
	if code, _, errOut := h.run("policy", "check", "--state", dir, f); code != 0 || !strings.Contains(errOut, "warning: could not check the policy against the links") || !strings.Contains(errOut, "cannot open") {
		t.Errorf("check, state not opened: %d %q", code, errOut)
	}
}
