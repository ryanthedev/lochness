package e2e

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/poll"
	"github.com/ryanthedev/lochness/internal/server/adapters/adminapi"
)

// adminDo sends one admin API request with the bearer key and wants code.
func adminDo(t *testing.T, h http.Handler, key, method, path string, want int) {
	t.Helper()
	w := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("Authorization", "Bearer "+key)
	h.ServeHTTP(w, req)
	if w.Code != want {
		t.Fatalf("%s %s = %d %s, want %d", method, path, w.Code, w.Body, want)
	}
}

// DW-1.7 (e2e): a delete through the admin API closes the node's relay
// connection within 1 s (and refuses its reconnect), and an expiry
// through it closes a running node's control stream within 1 s and ends
// the node in the "key expired" need-auth state.
func TestP3_DW_1_7_AdminAPIDeleteAndExpireEvict(t *testing.T) {
	c := Start(t, Options{Nodes: 1})
	h := adminapi.New(c.Server(), t.Logf)
	key, _, err := c.Server().CreateAPIKey(t.Context())
	check(t, err)

	r := registerRelayNode(t, c)
	dc, err := dialRelay(t, c, r.nodeKey)
	check(t, err)
	adminDo(t, h, key, "DELETE", wire.AdminPathNodes+"/"+strconv.FormatUint(r.id, 10), http.StatusNoContent)
	if _, err := dc.WaitClosed(time.Second); err != nil {
		t.Fatalf("relay connection open 1 s after the admin API delete: %v", err)
	}
	if _, err := dialRelay(t, c, r.nodeKey); err == nil {
		t.Fatal("a deleted node reconnected to the relay")
	}

	n := c.Node(0)
	id := n.Backend().Status().Self.ID
	poll.Until(t, 5*time.Second, "the node's control stream", func() bool { return slices.Contains(c.Server().Streams(), id) },
		func() string { return "" })
	adminDo(t, h, key, "POST", wire.AdminPathNodes+"/"+strconv.FormatUint(id, 10)+"/expire", http.StatusNoContent)
	poll.Until(t, time.Second, "the expired node's stream to close", func() bool { return !slices.Contains(c.Server().Streams(), id) },
		func() string { return "" })
	poll.Until(t, 10*time.Second, "the key expired state", func() bool {
		st := n.Backend().Status()
		return st.BackendState == localapi.StateNeedsAuthKey && st.Warning != ""
	}, func() string { return n.Backend().Status().Warning })
}

// DW-1.11 (e2e): a running node whose key expires shows the "key
// expired" warning (from its one Register probe), not the "deleted?"
// text.
func TestP3_DW_1_11_RunningNodeExpiredWarning(t *testing.T) {
	c := Start(t, Options{Nodes: 1})
	n := c.Node(0)
	check(t, c.Server().ExpireNode(t.Context(), n.Backend().Status().Self.ID))
	poll.Until(t, 10*time.Second, "the key expired warning", func() bool {
		st := n.Backend().Status()
		return st.BackendState == localapi.StateNeedsAuthKey && strings.HasPrefix(st.Warning, "node key expired; run lochness up --force-reauth") &&
			!strings.Contains(st.Warning, "deleted")
	}, func() string { return n.Backend().Status().Warning })
}
