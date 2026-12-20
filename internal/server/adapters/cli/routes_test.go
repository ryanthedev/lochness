package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
)

// advertise makes node 1 (registerNode) advertise routes, as its map
// calls do.
func (h *harness) advertise(t *testing.T, dir string, routes ...string) {
	t.Helper()
	st, _ := h.stores.open(filepath.Join(dir, DBFile))
	svc := core.New(core.Deps{Store: st, Clock: h.clock, Random: h.deps.Random})
	req := wire.MapRequest{DiscoKey: testDisco, NodeKey: keys.NodePublicFromRaw32([32]byte{1})}
	for _, r := range routes {
		req.AdvertiseRoutes = append(req.AdvertiseRoutes, netip.MustParsePrefix(r))
	}
	if _, err := svc.Map(t.Context(), keys.MachinePublicFromRaw32([32]byte{1}), req); err != nil {
		t.Fatal(err)
	}
}

// DW-6.4 (cli, --state): routes list shows a refused route with its
// reason and approve refuses it; an advertised route is approved and
// revoked, the list following.
func TestP3_DW_6_4_RoutesCommands(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	h.registerNode(t, dir)
	h.advertise(t, dir, "10.0.1.0/24", "100.64.0.0/10")
	out := h.mustRun(t, "routes", "list", "--state", dir)
	for _, want := range []string{"ID  NAME  ROUTE          STATE", "1   n1    10.0.1.0/24    advertised, not approved",
		"1   n1    100.64.0.0/10  refused: route 100.64.0.0/10 overlaps the overlay range 100.64.0.0/10"} {
		if !strings.Contains(out, want) {
			t.Fatalf("routes list lacks %q:\n%s", want, out)
		}
	}
	if code, _, errOut := h.run("routes", "approve", "1", "100.64.0.0/10", "--state", dir); code != 1 || !strings.Contains(errOut, "overlaps the overlay range") {
		t.Fatalf("approve refused: %d %q", code, errOut)
	}
	if out := h.mustRun(t, "routes", "approve", "1", "10.0.1.0/24", "--state", dir); out != "approved the routes of node 1\n" {
		t.Fatalf("approve printed %q", out)
	}
	if out := h.mustRun(t, "routes", "list", "--state", dir); !strings.Contains(out, "10.0.1.0/24    primary") {
		t.Fatalf("after approval:\n%s", out)
	}
	if out := h.mustRun(t, "routes", "revoke", "1", "10.0.1.0/24", "--state", dir); out != "revoked the routes of node 1\n" {
		t.Fatalf("revoke printed %q", out)
	}
	for _, args := range [][]string{{"routes", "approve", "1", "10.0.1.x/24"}, {"routes", "revoke", "1", "nope"}, {"routes", "approve", "x", "10.0.1.0/24"}} {
		if code, _, errOut := h.run(append(args, "--state", dir)...); code != 2 || !strings.Contains(errOut, "usage") {
			t.Errorf("%v: %d %q", args, code, errOut)
		}
	}
}

func TestRouteState(t *testing.T) {
	p := netip.MustParsePrefix("10.0.0.0/8")
	for rt, want := range map[wire.AdminRoute]string{
		{Prefix: p, Refused: "why", Advertised: true}:                "refused: why",
		{Prefix: p, Primary: true, Approved: true, Advertised: true}: "primary",
		{Prefix: p, Approved: true, Advertised: true}:                "approved (another node is primary)",
		{Prefix: p, Approved: true}:                                  "approved, not advertised",
		{Prefix: p, Advertised: true}:                                "advertised, not approved",
	} {
		if got := routeState(rt, false); got != want {
			t.Errorf("%+v: %q, want %q", rt, got, want)
		}
	}
	// Review fix (2026-11-24): an expired router's approved route is not
	// served by anyone through it; before, it read "another node is
	// primary".
	for rt, want := range map[wire.AdminRoute]string{
		{Prefix: p, Approved: true, Advertised: true}: "approved, node key expired (not served)",
		{Prefix: p, Approved: true}:                   "approved, node key expired (not served)",
		{Prefix: p, Advertised: true}:                 "advertised, not approved",
		{Prefix: p, Refused: "why", Approved: true}:   "refused: why",
	} {
		if got := routeState(rt, true); got != want {
			t.Errorf("expired %+v: %q, want %q", rt, got, want)
		}
	}
}

// The routes commands over --admin-url send the admin API's requests.
func TestRoutesAdminURL(t *testing.T) {
	h := newHarness()
	h.deps.ParseAdminAddr = fakeParse
	var bodies []string
	f := &fakeAdmin{routes: map[string]func(http.ResponseWriter, []byte){
		"GET " + wire.AdminPathRoutes: func(w http.ResponseWriter, _ []byte) {
			json.NewEncoder(w).Encode([]wire.AdminNodeRoutes{{ID: 4, Name: "r4", Routes: []wire.AdminRoute{{Prefix: netip.MustParsePrefix("10.0.1.0/24"), Advertised: true, Approved: true, Primary: true}}}})
		},
		"POST " + wire.AdminPathNodes + "/4/routes/approve": func(w http.ResponseWriter, b []byte) { bodies = append(bodies, string(b)); w.WriteHeader(204) },
		"POST " + wire.AdminPathNodes + "/4/routes/revoke":  func(w http.ResponseWriter, b []byte) { bodies = append(bodies, string(b)); w.WriteHeader(204) },
	}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	adm := []string{"--admin-url", srv.URL, "--api-key-file", writeKeyFile(t, "lnapi-secret", 0o600)}
	if out := h.mustRun(t, append([]string{"routes", "list"}, adm...)...); !strings.Contains(out, "4   r4    10.0.1.0/24  primary") {
		t.Fatalf("remote routes list:\n%s", out)
	}
	h.mustRun(t, append([]string{"routes", "approve", "4", "10.0.1.0/24, 10.0.2.0/24"}, adm...)...)
	h.mustRun(t, append([]string{"routes", "revoke", "4", "10.0.1.0/24"}, adm...)...)
	if len(bodies) != 2 || bodies[0] != `{"routes":["10.0.1.0/24","10.0.2.0/24"]}` || bodies[1] != `{"routes":["10.0.1.0/24"]}` {
		t.Fatalf("bodies %q", bodies)
	}
	if code, _, errOut := h.run(append([]string{"routes", "approve", "5", "10.0.1.0/24"}, adm...)...); code != 1 || !strings.Contains(errOut, "404") {
		t.Fatalf("remote refusal: %d %q", code, errOut)
	}
	h.stores.broken = "View"
	if code, _, errOut := h.run("routes", "list", "--state", h.initState(t)); code != 1 || !strings.Contains(errOut, "broken") {
		t.Fatalf("list on a broken store: %d %q", code, errOut)
	}
}
