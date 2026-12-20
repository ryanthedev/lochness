package adminapi

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core/policy"
)

const commented = `{"rules": [{"src": ["tag:a"], "dst": ["*"], "comment": "a to all"}]}`

// DW-3.5 (admin API): policy check and set accept a commented policy,
// which reads back as set; a non-string or over-long comment and an
// unknown field are refused with 400 naming the field, and the policy
// in force stays. GET answers 204 before any policy is set.
func TestP3_DW_3_5_PolicyRoutes(t *testing.T) {
	e := newEnv(t)
	if code, body := e.do(t, "GET", wire.AdminPathPolicy, e.key, ""); code != 204 || body != "" {
		t.Fatalf("GET with no policy: %d %q", code, body)
	}
	if code, body := e.do(t, "POST", wire.AdminPathPolicyCheck, e.key, commented); code != 204 {
		t.Fatalf("check: %d %s", code, body)
	}
	if code, _ := e.do(t, "GET", wire.AdminPathPolicy, e.key, ""); code != 204 {
		t.Fatal("check stored the policy")
	}
	if code, body := e.do(t, "PUT", wire.AdminPathPolicy, e.key, commented); code != 200 || strings.TrimSpace(body) != `{}` {
		t.Fatalf("set: %d %s", code, body)
	}
	if code, body := e.do(t, "GET", wire.AdminPathPolicy, e.key, ""); code != 200 || body != commented {
		t.Fatalf("GET: %d %q", code, body)
	}
	if !e.logs.Has("adminapi: set the policy (") {
		t.Fatalf("logs %v", e.logs.Lines())
	}
	for _, c := range []struct{ body, want string }{
		{`{"rules": [{"src": ["*"], "dst": ["*"], "comment": 1}]}`, "comment of type string"},
		{`{"rules": [{"src": ["*"], "dst": ["*"], "comment": "` + strings.Repeat("x", policy.MaxComment+1) + `"}]}`, "rules[0].comment: 257 bytes, at most 256 allowed"},
		{`{"rules": [{"src": ["*"], "dst": ["*"], "comments": "x"}]}`, `unknown field "comments"`},
		{strings.Repeat(" ", policy.MaxSize+1), "body over 1048576 bytes"},
	} {
		for _, route := range []struct{ method, path string }{{"POST", wire.AdminPathPolicyCheck}, {"PUT", wire.AdminPathPolicy}} {
			code, body := e.do(t, route.method, route.path, e.key, c.body)
			if code != 400 || !strings.Contains(body, c.want) {
				t.Errorf("%s %s %.40q: %d %s", route.method, route.path, c.body, code, body)
			}
		}
	}
	if _, body := e.do(t, "GET", wire.AdminPathPolicy, e.key, ""); body != commented {
		t.Fatalf("a refused policy replaced the old: %q", body)
	}
	// Lead ruling on row 41: the answer says when the policy set allows
	// nothing, so the CLI can warn over --admin-url too.
	e.register(t, 1)
	for doc, want := range map[string]string{`{}`: `{"allows_nothing":true}`, `{"rules": [{"src": ["tag:none"], "dst": ["*"]}]}`: `{"allows_nothing":true}`,
		`{"rules": [{"src": ["*"], "dst": ["*"]}]}`: `{}`} {
		if code, body := e.do(t, "PUT", wire.AdminPathPolicy, e.key, doc); code != 200 || strings.TrimSpace(body) != want {
			t.Errorf("PUT %s: %d %s, want %s", doc, code, body, want)
		}
	}
	// A store failure past the key check: 500.
	srv := New(e.svc, e.logs.Logf)
	for _, c := range []struct{ method, path, body string }{{"GET", wire.AdminPathPolicy, ""}, {"PUT", wire.AdminPathPolicy, `{}`}} {
		rec := httptest.NewRecorder()
		e.store.fail = true
		srv.mux.ServeHTTP(rec, httptest.NewRequest(c.method, c.path, strings.NewReader(c.body)))
		e.store.fail = false
		if rec.Code != 500 {
			t.Errorf("%s %s with a failing store: %d", c.method, c.path, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	srv.mux.ServeHTTP(rec, httptest.NewRequest("POST", wire.AdminPathPolicyCheck, errReader{}))
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "reading the body: broken body") {
		t.Fatalf("unreadable body: %d %s", rec.Code, rec.Body)
	}
}

// Node tags and tagged pre-auth keys through the admin API; listings show
// tags.
func TestP3_DW_3_1_TagRoutes(t *testing.T) {
	e := newEnv(t)
	id := e.register(t, 1)
	if code, body := e.do(t, "POST", wire.AdminPathNodes+"/"+itoa(id)+"/tags", e.key, `{"tags": ["tag:b", "tag:a"]}`); code != 204 {
		t.Fatalf("set tags: %d %s", code, body)
	}
	_, body := e.do(t, "GET", wire.AdminPathNodes, e.key, "")
	var ns []wire.AdminNode
	if err := json.Unmarshal([]byte(body), &ns); err != nil || strings.Join(ns[0].Tags, ",") != "tag:a,tag:b" {
		t.Fatalf("listed tags: %s", body)
	}
	for _, c := range []struct {
		path, body string
		want       int
	}{
		{"/" + itoa(id) + "/tags", `{"tags": ["web"]}`, 400},
		{"/" + itoa(id) + "/tags", `{"tag": []}`, 400},
		{"/99/tags", `{"tags": []}`, 404},
	} {
		if code, body := e.do(t, "POST", wire.AdminPathNodes+c.path, e.key, c.body); code != c.want {
			t.Errorf("%s %s: %d %s", c.path, c.body, code, body)
		}
	}
	code, body := e.do(t, "POST", wire.AdminPathPreAuthKeys, e.key, `{"expiry": "1h", "tags": ["tag:web"]}`)
	var ck wire.AdminCreatedPreAuthKey
	if err := json.Unmarshal([]byte(body), &ck); code != 200 || err != nil || strings.Join(ck.PreAuthKey.Tags, ",") != "tag:web" {
		t.Fatalf("tagged key: %d %s", code, body)
	}
	if code, body := e.do(t, "POST", wire.AdminPathPreAuthKeys, e.key, `{"expiry": "1h", "tags": ["web"]}`); code != 400 || !strings.Contains(body, "invalid policy") {
		t.Fatalf("bad key tag: %d %s", code, body)
	}
	_, body = e.do(t, "GET", wire.AdminPathPreAuthKeys, e.key, "")
	var ks []wire.AdminPreAuthKey
	if err := json.Unmarshal([]byte(body), &ks); err != nil || len(ks) != 2 || strings.Join(ks[1].Tags, ",") != "tag:web" {
		t.Fatalf("listed keys: %s", body)
	}
}
