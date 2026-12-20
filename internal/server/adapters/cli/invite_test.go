package cli

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
	"github.com/ryanthedev/lochness/internal/server/core"
)

// acceptAt makes link accept's dial answer from the inviter's state dir
// (its core, as its serve would): the accepter is authenticated by its
// key.
func (h *harness) acceptAt(t *testing.T, inviter string) {
	h.deps.LinkAccept = func(ctx context.Context, k key.MachinePrivate, _ bool, inv wire.LinkInvite, req wire.LinkAcceptRequest) (wire.LinkAcceptResponse, error) {
		st, err := h.stores.open(filepath.Join(inviter, DBFile))
		if err != nil {
			return wire.LinkAcceptResponse{}, err
		}
		svc := core.New(core.Deps{Store: st, Clock: h.clock, Random: rand.Reader, LinkAllowPrivate: true})
		resp, why, err := svc.AcceptLinkInvite(ctx, tskey.FromMachine(k.Public()), req)
		if why != "" {
			return resp, errors.New(why)
		}
		return resp, err
	}
}

var codeRE = regexp.MustCompile(`lnk1-[a-z2-7]+`)

// The invite flow on the CLI: alice invites, bob accepts (both links
// pending), each confirms the other's key; a code is single use; a bound
// invite and --confirm make the links active in one step.
func TestP7_2_InviteAcceptConfirm(t *testing.T) {
	h := newHarness()
	alice, bob := h.initState(t), h.initState(t)
	aliceKey := strings.TrimSpace(h.mustRun(t, "key", "--state", alice))
	bobKey := strings.TrimSpace(h.mustRun(t, "key", "--state", bob))
	out := h.mustRun(t, "link", "invite", "--state", alice, "bob", "--url", "http://198.51.100.1:8080")
	code := codeRE.FindString(out)
	if code == "" || !strings.Contains(out, "link confirm bob THEIR_KEY") || !strings.Contains(out, "This server's key is "+aliceKey+": send it by another channel") {
		t.Fatalf("invite printed %q", out)
	}
	if out := h.mustRun(t, "link", "invite", "list", "--state", alice); !hasRow(out, "bob false") {
		t.Fatalf("invite list:\n%s", out)
	}
	h.acceptAt(t, alice)
	out = h.mustRun(t, "link", "accept", "--state", bob, code, "--name", "alice", "--url", "http://198.51.100.2:8080")
	for _, want := range []string{"linked to alice at http://198.51.100.1:8080", "pending here", "The code names alice's key as " + aliceKey,
		"by another channel than the code", "link confirm alice THEIR_KEY", "This server's key is " + bobKey + ": send it"} {
		if !strings.Contains(out, want) {
			t.Errorf("accept printed %q, misses %q", out, want)
		}
	}
	// No ready-made confirm of the code's key: with a swapped code it
	// would activate the attacker's link unchecked.
	if strings.Contains(out, "link confirm alice "+aliceKey) {
		t.Errorf("accept printed a ready-made confirm: %q", out)
	}
	for dir, want := range map[string]string{alice: "bob pending", bob: "alice pending"} {
		if out := h.mustRun(t, "link", "list", "--state", dir); !hasRow(out, want) || !hasRow(out, "never 0 0 -") {
			t.Errorf("list:\n%s\nmisses %q", out, want)
		}
	}
	// Single use.
	if code, _, errOut := h.run("link", "accept", "--state", h.initState(t), code, "--name", "alice", "--url", "http://c"); code != 1 || !strings.Contains(errOut, "already used") {
		t.Fatalf("second accept: %d %q", code, errOut)
	}
	if code, _, errOut := h.run("link", "confirm", "--state", alice, "bob", aliceKey); code != 1 || !strings.Contains(errOut, "do not confirm") {
		t.Fatalf("confirming the wrong key: %d %q", code, errOut)
	}
	if out := h.mustRun(t, "link", "confirm", "--state", alice, "bob", bobKey); out != "link bob is active: "+bobKey+" confirmed\n" {
		t.Fatalf("confirm printed %q", out)
	}
	h.mustRun(t, "link", "confirm", "--state", bob, "alice", aliceKey)
	// What serve records of the peer shows: its last contact.
	st, _ := h.stores.open(filepath.Join(alice, DBFile))
	if err := st.Update(t.Context(), func(tx core.Tx) error { return tx.SetLinkContact("bob", t0) }); err != nil {
		t.Fatal(err)
	}
	if out := h.mustRun(t, "link", "list", "--state", alice); !hasRow(out, "bob active") || !hasRow(out, stamp(t0)+" 0 0") {
		t.Fatalf("list after confirm:\n%s", out)
	}

	// One step: a bound invite and --confirm.
	carol := h.initState(t)
	carolKey := strings.TrimSpace(h.mustRun(t, "key", "--state", carol))
	out = h.mustRun(t, "link", "invite", "--state", alice, "carol", "--url", "http://198.51.100.1:8080", "--peer-key", carolKey, "--expiry", "24h")
	if !strings.Contains(out, "Only "+carolKey+" may accept it") {
		t.Fatalf("bound invite printed %q", out)
	}
	out = h.mustRun(t, "link", "accept", "--state", carol, codeRE.FindString(out), "--name", "alice", "--url", "http://198.51.100.3:8080", "--confirm", aliceKey)
	if !strings.Contains(out, "active here") || !strings.Contains(out, "bound to it, so the link is active there") {
		t.Fatalf("one-step accept printed %q", out)
	}
	if out := h.mustRun(t, "link", "list", "--state", alice); !hasRow(out, "carol active") {
		t.Fatalf("list:\n%s", out)
	}
	out = h.mustRun(t, "link", "invite", "--state", alice, "dave", "--url", "http://a")
	id := regexp.MustCompile(`invite ([0-9a-f]{16})`).FindStringSubmatch(out)[1]
	if out := h.mustRun(t, "link", "invite", "revoke", "--state", alice, id); out != "revoked link invite "+id+"\n" {
		t.Fatalf("revoke printed %q", out)
	}
	h.clock.Advance(25 * time.Hour)
	if out := h.mustRun(t, "link", "invite", "list", "--state", alice); !strings.Contains(out, "(expired)") || !strings.Contains(out, carolKey) {
		t.Fatalf("invite list:\n%s", out)
	}
}

func TestP7_2_InviteAcceptRefusals(t *testing.T) {
	h := newHarness()
	alice, bob := h.initState(t), h.initState(t)

	code := codeRE.FindString(h.mustRun(t, "link", "invite", "--state", alice, "bob", "--url", "http://a"))
	other := "mkey:" + strings.Repeat("ab", 32)
	accept := func(extra ...string) []string {
		return append([]string{"link", "accept", "--state", bob, code, "--name", "alice", "--url", "http://b"}, extra...)
	}
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"link", "invite", "--state", alice, "carol"}, 2, "--url is required"},
		{[]string{"link", "invite", "--state", alice, "carol", "--url", "http://a", "--expiry", "0s"}, 2, "--expiry must be positive"},
		{[]string{"link", "invite", "--state", alice, "carol", "--url", "http://a", "--peer-key", "x"}, 2, `--peer-key "x"`},
		{[]string{"link", "invite", "--state", alice, "bob", "--url", "http://a"}, 1, "is open"},
		{[]string{"link", "invite", "revoke", "--state", alice, "0000000000000000"}, 1, "not found"},
		{[]string{"link", "accept", "--state", bob, "lnk1-nope", "--name", "alice", "--url", "http://b"}, 2, "invite code"},
		{[]string{"link", "accept", "--state", bob, code, "--url", "http://b"}, 2, "--name is required"},
		{[]string{"link", "accept", "--state", bob, code, "--name", "alice"}, 2, "--url is required"},
		{accept("--confirm", "x"), 2, `--confirm "x"`},
		{accept("--confirm", other), 1, "is not the key in the code"},
		{accept(), 1, "not available"},
		{[]string{"link", "confirm", "--state", alice, "bob", "x"}, 2, `KEY "x"`},
		{[]string{"link", "confirm", "--state", alice, "bob", other}, 1, "not found"},
	} {
		if code, _, errOut := h.run(c.args...); code != c.code || !strings.Contains(errOut, c.want) {
			t.Errorf("%v: %d %q, want %d %q", c.args, code, errOut, c.code, c.want)
		}
	}
	// The dial fails: nothing is stored here.
	h.deps.LinkAccept = func(context.Context, key.MachinePrivate, bool, wire.LinkInvite, wire.LinkAcceptRequest) (wire.LinkAcceptResponse, error) {
		return wire.LinkAcceptResponse{}, errors.New("handshake failed")
	}
	if code, _, errOut := h.run(accept()...); code != 1 || !strings.Contains(errOut, "accepting the invite at http://a: handshake failed") {
		t.Fatalf("dial failure: %d %q", code, errOut)
	}
	// The inviter answers with an incarnation this server refuses.
	h.deps.LinkAccept = func(context.Context, key.MachinePrivate, bool, wire.LinkInvite, wire.LinkAcceptRequest) (wire.LinkAcceptResponse, error) {
		return wire.LinkAcceptResponse{Prefix: h.pool(t, alice).IPv6}, nil
	}
	if code, _, errOut := h.run(accept()...); code != 1 || !strings.Contains(errOut, "cannot store it") {
		t.Fatalf("store refusal: %d %q", code, errOut)
	}
	if out := h.mustRun(t, "link", "list", "--state", bob); strings.Contains(out, "alice") {
		t.Fatalf("a failed accept stored a link:\n%s", out)
	}
	// A name taken here fails before any dial.
	h.mustRun(t, "link", "add-static", "--state", bob, "alice", "--peer-key", other, "--url", "http://x", "--prefix", "fd77::/48")
	if code, _, errOut := h.run(accept()...); code != 1 || !strings.Contains(errOut, `a link named "alice" exists`) {
		t.Fatalf("taken name: %d %q", code, errOut)
	}
	if code, _, errOut := h.run("link", "accept", "--state", filepath.Join(t.TempDir(), "none"), code, "--name", "a", "--url", "http://b"); code != 1 || !strings.Contains(errOut, "not initialized") {
		t.Fatalf("no state: %d %q", code, errOut)
	}
	// A code whose URL is not scheme://HOST[:PORT] fails before any dial.
	inv, err := wire.ParseLinkInvite(code)
	if err != nil {
		t.Fatal(err)
	}
	inv.URL = "http://user@a"
	h.deps.LinkAccept = func(context.Context, key.MachinePrivate, bool, wire.LinkInvite, wire.LinkAcceptRequest) (wire.LinkAcceptResponse, error) {
		t.Error("dialed a code with a bad URL")
		return wire.LinkAcceptResponse{}, errors.New("dialed")
	}
	if code, _, errOut := h.run("link", "accept", "--state", bob, inv.String(), "--name", "carol", "--url", "http://b"); code != 1 || !strings.Contains(errOut, `the code's URL "http://user@a"`) {
		t.Fatalf("bad URL in the code: %d %q", code, errOut)
	}

}

// Stdout failures say the change is made.
func TestP7_2_InviteStdoutFailures(t *testing.T) {
	h := newHarness()
	alice, bob := h.initState(t), h.initState(t)
	bobKey := strings.TrimSpace(h.mustRun(t, "key", "--state", bob))
	code := codeRE.FindString(h.mustRun(t, "link", "invite", "--state", alice, "bob", "--url", "http://a"))
	h.acceptAt(t, alice)
	for _, args := range [][]string{
		{"link", "invite", "--state", alice, "carol", "--url", "http://a"},
		{"link", "invite", "list", "--state", alice},
		{"link", "accept", "--state", bob, code, "--name", "alice", "--url", "http://b"},
		{"link", "confirm", "--state", alice, "bob", bobKey},
	} {
		if code, errOut := h.runTo(&recordFail{}, args...); code != 1 || !strings.Contains(errOut, "stdout closed") {
			t.Errorf("%v: %d %q", args, code, errOut)
		}
	}
	id := regexp.MustCompile(`([0-9a-f]{16}) +carol`).FindStringSubmatch(h.mustRun(t, "link", "invite", "list", "--state", alice))[1]
	if code, errOut := h.runTo(&recordFail{}, "link", "invite", "revoke", "--state", alice, id); code != 1 || !strings.Contains(errOut, "stdout closed") {
		t.Errorf("revoke: %d %q", code, errOut)
	}
	h.stores.mu.Lock()
	h.stores.broken = "View"
	h.stores.mu.Unlock()
	if code, _, errOut := h.run("link", "invite", "list", "--state", alice); code != 1 || !strings.Contains(errOut, "store is broken") {
		t.Errorf("invite list with the store broken: %d %q", code, errOut)
	}
}

// serve's link flags: the stale TTL's range, and --link-allow-private
// reaching the link channel.
func TestP7_2_ServeLinkFlags(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	for _, ttl := range []string{"0s", "73h"} {
		if code, _, errOut := h.run("serve", "--state", dir, "--listen", "127.0.0.1:0", "--link-stale-ttl", ttl); code != 2 || !strings.Contains(errOut, "--link-stale-ttl must be") {
			t.Errorf("ttl %s: %d %q", ttl, code, errOut)
		}
	}
	var got bool
	h.serveOnce(t, "127.0.0.1:1", func(cfg ServeConfig) { got = cfg.LinkAllowPrivate }, "--state", dir, "--listen", "127.0.0.1:0", "--link-allow-private", "--link-stale-ttl", "2h")
	if !got {
		t.Fatal("--link-allow-private did not reach Serve")
	}
}

// hasRow reports whether the table out has the words of row in a line,
// in order, separated by any run of spaces.
func hasRow(out, row string) bool {
	return regexp.MustCompile(`(^|\s)` + strings.Join(strings.Fields(regexp.QuoteMeta(row)), `\s+`) + `(\s|$)`).MatchString(out)
}

// errReader fails every read.
type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("stdin broken") }

// link accept reads the code from stdin (-) or a file (@PATH), so it
// stays out of shell history and ps; a code given as the argument still
// works, with a warning.
func TestP7_2_AcceptCodeFromStdinOrFile(t *testing.T) {
	h := newHarness()
	alice := h.initState(t)
	h.acceptAt(t, alice)
	invite := func(name string) string {
		return codeRE.FindString(h.mustRun(t, "link", "invite", "--state", alice, name, "--url", "http://198.51.100.1:8080"))
	}
	accept := func(arg string) (int, string, string) {
		return h.run("link", "accept", "--state", h.initState(t), arg, "--name", "alice", "--url", "http://198.51.100.2:8080")
	}
	const warning = "warning: a code passed as an argument is visible"
	h.deps.Stdin = strings.NewReader("  " + invite("b1") + "  \n")
	if code, out, errOut := accept("-"); code != 0 || !strings.Contains(out, "linked to alice") || strings.Contains(errOut, warning) {
		t.Fatalf("from stdin: %d %q %q", code, out, errOut)
	}
	path := filepath.Join(t.TempDir(), "code")
	if err := os.WriteFile(path, []byte(invite("b2")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := accept("@" + path); code != 0 || !strings.Contains(out, "linked to alice") || strings.Contains(errOut, warning) {
		t.Fatalf("from a file: %d %q %q", code, out, errOut)
	}
	if code, out, errOut := accept(invite("b3")); code != 0 || !strings.Contains(out, "linked to alice") || !strings.Contains(errOut, warning) {
		t.Fatalf("as the argument: %d %q %q", code, out, errOut)
	}
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		stdin io.Reader
		arg   string
		code  int
		want  string
	}{
		{strings.NewReader("\n"), "-", 2, "stdin holds no invite code"},
		{errReader{}, "-", 1, "reading stdin: stdin broken"},
		{nil, "@" + filepath.Join(t.TempDir(), "none"), 1, "no such file"},
		{nil, "@" + empty, 2, "holds no invite code"},
	} {
		h.deps.Stdin = c.stdin
		if code, _, errOut := accept(c.arg); code != c.code || !strings.Contains(errOut, c.want) {
			t.Errorf("%q: %d %q, want %d %q", c.arg, code, errOut, c.code, c.want)
		}
	}
}
