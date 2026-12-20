package e2e

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/poll"
	"github.com/ryanthedev/lochness/internal/server/adapters/adminapi"
	"github.com/ryanthedev/lochness/internal/server/core"
)

// waitPeerSet waits up to limit for n's netmap to list exactly the node
// keys want.
func waitPeerSet(t *testing.T, n *Node, limit time.Duration, what string, want ...keys.NodePublic) {
	t.Helper()
	slices.SortFunc(want, func(a, b keys.NodePublic) int { return strings.Compare(a.String(), b.String()) })
	poll.Until(t, limit, what, func() bool {
		got := peerKeys(n)
		slices.SortFunc(got, func(a, b keys.NodePublic) int { return strings.Compare(a.String(), b.String()) })
		return slices.Equal(got, want)
	}, func() string { return fmt.Sprintf("peers %v, want %v", peerKeys(n), want) })
}

func nodeSel(n *Node) string { return fmt.Sprintf("node:%d", n.Backend().Status().Self.ID) }

// DW-3.2: a policy that hides B from A takes B out of A's netmap within
// 5 s, without restarts; an invalid policy is refused and the old one
// stays in force; a policy set by `lochness-server policy set` in another
// process reaches the running nodes within the generation poll plus 5 s.
func TestP3_DW_3_2_PolicyChangesReachNodes(t *testing.T) {
	c := Start(t, Options{Nodes: 3})
	a, b, x := c.Node(0), c.Node(1), c.Node(2)
	waitPeerSet(t, a, 10*time.Second, "every peer before any policy", b.NodeKey(), x.NodeKey())

	hide := fmt.Sprintf(`{"rules": [{"src": [%q], "dst": [%q]}, {"src": [%q], "dst": [%q]}]}`, nodeSel(a), nodeSel(x), nodeSel(b), nodeSel(x))
	_, err := c.Server().SetPolicy(t.Context(), []byte(hide))
	check(t, err)
	waitPeerSet(t, a, 5*time.Second, "B gone from A's netmap", x.NodeKey())
	waitPeerSet(t, b, 5*time.Second, "A gone from B's netmap", x.NodeKey())
	waitPeerSet(t, x, 5*time.Second, "X still seeing both", a.NodeKey(), b.NodeKey())

	if _, err := c.Server().SetPolicy(t.Context(), []byte(`{"rules": [{"src": ["*"], "dst": ["group:missing"]}]}`)); err == nil ||
		!strings.Contains(err.Error(), `"group:missing" is not defined`) {
		t.Fatalf("invalid policy: %v", err)
	}
	if doc, err := c.Server().Policy(t.Context()); err != nil || string(doc) != hide {
		t.Fatalf("policy after the refusal: %q %v", doc, err)
	}
	waitPeerSet(t, a, time.Second, "the old policy still in force", x.NodeKey())

	start := time.Now()
	check(t, c.SetPolicyCLI(`{"rules": [{"src": ["*"], "dst": ["*"]}]}`))
	waitPeerSet(t, a, core.GenerationPollInterval+5*time.Second, "B back in A's netmap from another process's policy", b.NodeKey(), x.NodeKey())
	t.Logf("another process's policy reached A in %v", time.Since(start))
	if err := c.SetPolicyCLI(`nope`); err == nil {
		t.Fatal("the other process accepted an invalid policy")
	}
}

// DW-3.5 (e2e): a commented policy set through the admin API (policy set
// --admin-url) is in force, reads back with its comment, and an unknown
// field is refused with the field named while the old policy stays.
func TestP3_DW_3_5_CommentedPolicyThroughAdminAPI(t *testing.T) {
	c := Start(t, Options{Nodes: 2})
	a, b := c.Node(0), c.Node(1)
	srv := httptest.NewServer(adminapi.New(c.Server(), t.Logf))
	defer srv.Close()
	key, _, err := c.Server().CreateAPIKey(t.Context())
	check(t, err)
	put := func(doc string) (int, string) {
		req, err := http.NewRequest("PUT", srv.URL+wire.AdminPathPolicy, strings.NewReader(doc))
		check(t, err)
		req.Header.Set("Authorization", "Bearer "+key)
		resp, err := srv.Client().Do(req)
		check(t, err)
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		check(t, err)
		return resp.StatusCode, string(body)
	}
	denyAll := `{"rules": [], "groups": {}}`
	if code, body := put(denyAll); code != 200 || strings.TrimSpace(body) != `{"allows_nothing":true}` {
		t.Fatalf("deny all: %d %s", code, body)
	}
	waitPeerSet(t, a, 5*time.Second, "no peers under a deny-all policy")
	commented := fmt.Sprintf(`{"rules": [{"src": [%q], "dst": [%q], "ports": ["22"], "comment": "A may ssh to B"}]}`, nodeSel(a), nodeSel(b))
	if code, body := put(commented); code != 200 || strings.TrimSpace(body) != `{}` {
		t.Fatalf("commented: %d %s", code, body)
	}
	waitPeerSet(t, a, 5*time.Second, "B in A's netmap under the commented rule", b.NodeKey())
	if doc, err := c.Server().Policy(t.Context()); err != nil || !strings.Contains(string(doc), `"comment": "A may ssh to B"`) {
		t.Fatalf("stored policy %q %v", doc, err)
	}
	if code, body := put(strings.Replace(commented, `"comment"`, `"comments"`, 1)); code != 400 || !strings.Contains(body, `unknown field "comments"`) {
		t.Fatalf("misspelt field: %d %s", code, body)
	}
	if doc, _ := c.Server().Policy(t.Context()); string(doc) != commented {
		t.Fatalf("the refused policy replaced the old: %q", doc)
	}
	waitPeerSet(t, a, time.Second, "the commented policy still in force", b.NodeKey())
}
