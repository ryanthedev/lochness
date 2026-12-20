package spawner

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHTTPPortalAndAPI(t *testing.T) {
	admin := newFakeAdmin()
	fp := newFakeProvider("fly")
	fp.onLaunch = func(spec LaunchSpec) { admin.register(spec.Hostname) }

	m, err := NewManager(ManagerConfig{
		ServerURL:    "https://vpn.example.com",
		JoinTimeout:  2 * time.Second,
		PollInterval: 10 * time.Millisecond,
		Admin:        admin,
		Providers:    []Provider{fp},
		Logf:         func(string, ...any) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := m.Handler()

	// GET / serves embedded HTML.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Exit Node Portal") {
		t.Fatalf("GET / = %d %q", rec.Code, rec.Body.String())
	}

	// POST /api/launch without JSON content-type is rejected (CSRF guard).
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/launch", bytes.NewBufferString(`{"provider":"fly","region":"nrt","ttl":"1h"}`)))
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("POST /api/launch without Content-Type = %d, want 415", rec.Code)
	}

	// POST /api/launch
	rec = httptest.NewRecorder()
	launchReq := httptest.NewRequest(http.MethodPost, "/api/launch", bytes.NewBufferString(`{"provider":"fly","region":"nrt","ttl":"1h"}`))
	launchReq.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(rec, launchReq)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST /api/launch = %d %s", rec.Code, rec.Body.String())
	}
	var launched Instance
	if err := json.Unmarshal(rec.Body.Bytes(), &launched); err != nil {
		t.Fatal(err)
	}
	m.Wait()

	// GET /api/state shows ready instance.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/state", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"ready"`) {
		t.Fatalf("GET /api/state = %d %s", rec.Code, rec.Body.String())
	}

	// POST /api/instances/{id}/extend
	rec = httptest.NewRecorder()
	extReq := httptest.NewRequest(http.MethodPost, "/api/instances/"+launched.ID+"/extend", bytes.NewBufferString(`{"delta":"1h"}`))
	extReq.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(rec, extReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST extend = %d %s", rec.Code, rec.Body.String())
	}

	// DELETE /api/instances/{id}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/instances/"+launched.ID, nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE = %d %s", rec.Code, rec.Body.String())
	}
}
