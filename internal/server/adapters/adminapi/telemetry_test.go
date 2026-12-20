package adminapi

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

func (e *env) recordTelemetry(t *testing.T, nodeIdx int, events ...wire.TelemetryEvent) {
	t.Helper()
	_, err := e.svc.RecordTelemetry(t.Context(), storetest.MachineKey(nodeIdx), wire.TelemetryRequest{
		NodeKey: storetest.NodeKey(nodeIdx),
		Events:  events,
	})
	if err != nil {
		t.Fatal(err)
	}
}

// DW-2.2: adminapi serves GET /api/v1/telemetry with node (ID or name), kind,
// since (RFC3339 or Go duration), and limit query params, returning JSON
// []wire.AdminTelemetryEvent and 400 on bad since or limit.
func TestDW_2_2_TelemetryEndpoint(t *testing.T) {
	e := newEnv(t)

	// Unauthenticated request is rejected with 401.
	if code, _ := e.do(t, "GET", wire.AdminPathTelemetry, "", ""); code != http.StatusUnauthorized {
		t.Fatalf("no key: status %d, want 401", code)
	}

	// Empty list returns JSON [].
	code, body := e.do(t, "GET", wire.AdminPathTelemetry, e.key, "")
	if code != http.StatusOK || strings.TrimSpace(body) != "[]" {
		t.Fatalf("empty telemetry: status %d, body %q", code, body)
	}

	id1 := e.register(t, 1)
	id2 := e.register(t, 2)
	e.recordTelemetry(t, 1,
		wire.TelemetryEvent{At: t0.Add(-2 * time.Hour), Kind: "wake", Interface: "en0", Detail: "old"},
		wire.TelemetryEvent{At: t0.Add(-30 * time.Minute), Kind: "health", Metrics: map[string]int64{"heap_bytes": 2048}},
	)
	e.recordTelemetry(t, 2,
		wire.TelemetryEvent{At: t0.Add(-10 * time.Minute), Kind: "wake", Interface: "pdp_ip0", Detail: "cell"},
	)

	getEvents := func(query string) []wire.AdminTelemetryEvent {
		t.Helper()
		c, b := e.do(t, "GET", wire.AdminPathTelemetry+query, e.key, "")
		if c != http.StatusOK {
			t.Fatalf("GET %s: status %d, body %q", query, c, b)
		}
		var out []wire.AdminTelemetryEvent
		if err := json.Unmarshal([]byte(b), &out); err != nil {
			t.Fatalf("GET %s: unmarshal: %v", query, err)
		}
		return out
	}

	// All events, newest first.
	all := getEvents("")
	if len(all) != 3 || all[0].NodeID != id2 || all[1].Kind != "health" || all[2].Detail != "old" {
		t.Fatalf("all events = %+v", all)
	}

	// Filter by node ID and by node name.
	byID := getEvents("?node=" + strconv.FormatUint(id1, 10))
	if len(byID) != 2 || byID[0].NodeID != id1 || byID[1].NodeID != id1 {
		t.Fatalf("by node ID = %+v", byID)
	}
	byName := getEvents("?node=" + all[0].NodeName)
	if len(byName) != 1 || byName[0].NodeID != id2 {
		t.Fatalf("by node name = %+v", byName)
	}

	// Filter by kind.
	byKind := getEvents("?kind=wake")
	if len(byKind) != 2 || byKind[0].Kind != "wake" || byKind[1].Kind != "wake" {
		t.Fatalf("by kind = %+v", byKind)
	}

	// Filter by since as Go duration (1h ago relative to e.clock == t0).
	byDur := getEvents("?since=1h")
	if len(byDur) != 2 {
		t.Fatalf("since=1h = %+v", byDur)
	}

	// Filter by since as RFC3339 timestamp.
	byTS := getEvents("?since=" + t0.Add(-20*time.Minute).Format(time.RFC3339))
	if len(byTS) != 1 || byTS[0].NodeID != id2 {
		t.Fatalf("since=RFC3339 = %+v", byTS)
	}

	// Filter by limit.
	byLimit := getEvents("?limit=1")
	if len(byLimit) != 1 || byLimit[0].NodeID != id2 {
		t.Fatalf("limit=1 = %+v", byLimit)
	}

	// Bad since and bad limit return 400.
	for _, bad := range []string{
		"?since=not-a-time",
		"?since=0s",
		"?since=-5m",
		"?limit=abc",
		"?limit=0",
		"?limit=-3",
	} {
		if c, b := e.do(t, "GET", wire.AdminPathTelemetry+bad, e.key, ""); c != http.StatusBadRequest {
			t.Errorf("GET %s: status %d (%q), want 400", bad, c, b)
		}
	}

	// Store failure inside ListTelemetry (after CheckAPIKey succeeds) returns 500.
	views := 0
	e.store.onView = func() {
		views++
		if views == 2 {
			e.store.fail = true
		}
	}
	if c, _ := e.do(t, "GET", wire.AdminPathTelemetry, e.key, ""); c != http.StatusInternalServerError {
		t.Fatalf("store failure: status %d, want 500", c)
	}
}
