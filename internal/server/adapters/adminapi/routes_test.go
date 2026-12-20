package adminapi

import (
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

// DW-6.4 (admin API): routes list shows a refused route with its reason;
// approving it is a 400 naming why, approving an advertised one and
// revoking it are 204, and the listing follows.
func TestP3_DW_6_4_RouteEndpoints(t *testing.T) {
	e := newEnv(t)
	id := e.register(t, 1)
	if _, err := e.svc.Map(t.Context(), storetest.MachineKey(1), wire.MapRequest{NodeKey: storetest.NodeKey(1), DiscoKey: storetest.DiscoKey(1),
		AdvertiseRoutes: []netip.Prefix{netip.MustParsePrefix("10.0.1.0/24"), netip.MustParsePrefix("0.0.0.0/0")}}); err != nil {
		t.Fatal(err)
	}
	list := func() []wire.AdminNodeRoutes {
		t.Helper()
		code, body := e.do(t, "GET", wire.AdminPathRoutes, e.key, "")
		var out []wire.AdminNodeRoutes
		if err := json.Unmarshal([]byte(body), &out); code != 200 || err != nil {
			t.Fatalf("GET routes: %d %s %v", code, body, err)
		}
		return out
	}
	l := list()
	if len(l) != 1 || l[0].ID != id || len(l[0].Routes) != 2 || !strings.Contains(l[0].Routes[0].Refused, "--advertise-exit-node") ||
		l[0].Routes[1] != (wire.AdminRoute{Prefix: netip.MustParsePrefix("10.0.1.0/24"), Advertised: true}) {
		t.Fatalf("routes %+v", l)
	}
	path := wire.AdminPathNodes + "/1/routes/"
	for _, c := range []struct {
		op, body string
		code     int
		want     string
	}{
		{"approve", `{"routes": ["0.0.0.0/0"]}`, 400, "--advertise-exit-node"},
		{"approve", `{"routes": ["10.0.9.0/24"]}`, 400, "does not advertise"},
		{"approve", `{"routes": "x"}`, 400, "routes"},
		{"revoke", `{"routes": ["10.0.1.0/24"]}`, 400, "is not approved"},
		{"approve", `{"routes": ["10.0.1.0/24"]}`, 204, ""},
	} {
		if code, body := e.do(t, "POST", path+c.op, e.key, c.body); code != c.code || !strings.Contains(body, c.want) {
			t.Errorf("%s %s: %d %s", c.op, c.body, code, body)
		}
	}
	if l := list(); !l[0].Routes[1].Approved || !l[0].Routes[1].Primary {
		t.Fatalf("after approval %+v", l)
	}
	if code, body := e.do(t, "POST", path+"revoke", e.key, `{"routes": ["10.0.1.0/24"]}`); code != 204 {
		t.Fatalf("revoke: %d %s", code, body)
	}
	if l := list(); l[0].Routes[1].Approved {
		t.Fatalf("after revocation %+v", l)
	}
	if !e.logs.Has("adminapi: approve routes node 1") || !e.logs.Has("adminapi: revoke routes node 1") {
		t.Fatalf("logs %v", e.logs.Lines())
	}
	if code, _ := e.do(t, "POST", wire.AdminPathNodes+"/7/routes/approve", e.key, `{"routes": ["10.0.1.0/24"]}`); code != 404 {
		t.Fatalf("unknown node: %d", code)
	}
	srv := New(e.svc, e.logs.Logf)
	rec := httptest.NewRecorder()
	e.store.fail = true
	srv.mux.ServeHTTP(rec, httptest.NewRequest("GET", wire.AdminPathRoutes, nil))
	e.store.fail = false
	if rec.Code != 500 {
		t.Fatalf("GET routes with a failing store: %d", rec.Code)
	}
}
