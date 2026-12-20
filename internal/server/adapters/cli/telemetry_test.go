package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
)

func (h *harness) recordTelemetry(t *testing.T, dir string, events ...wire.TelemetryEvent) {
	t.Helper()
	st, _ := h.stores.open(filepath.Join(dir, DBFile))
	svc := core.New(core.Deps{Store: st, Clock: h.clock, Random: h.deps.Random})
	_, err := svc.RecordTelemetry(t.Context(), keys.MachinePublicFromRaw32([32]byte{1}), wire.TelemetryRequest{
		NodeKey: keys.NodePublicFromRaw32([32]byte{1}),
		Events:  events,
	})
	if err != nil {
		t.Fatal(err)
	}
}

// DW-2.3 (--state): lochness-server telemetry prints a table or --json,
// supports --node, --kind, --since (duration or RFC3339), and --limit,
// and reports usage/write/store errors cleanly.
func TestDW_2_3_TelemetryState(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	h.registerNode(t, dir)
	now := h.clock.Now()
	h.recordTelemetry(t, dir,
		wire.TelemetryEvent{
			At:        now.Add(-2 * time.Hour),
			Kind:      "wake",
			Interface: "en0",
			Detail:    "screen on",
			Metrics:   map[string]int64{"wake_gap_ms": 500, "rebinds": 1},
		},
		wire.TelemetryEvent{
			At:   now.Add(-10 * time.Minute),
			Kind: "tunnel_start",
		},
	)

	// Default table output: header, sorted metrics, "-" for empty cells, newest first.
	out := h.mustRun(t, "telemetry", "--state", dir)
	for _, want := range []string{
		"AT", "NODE", "KIND", "INTERFACE", "DETAIL", "METRICS",
		stamp(now.Add(-10*time.Minute)) + "  n1    tunnel_start  -          -          -",
		stamp(now.Add(-2*time.Hour)) + "  n1    wake          en0        screen on  rebinds=1 wake_gap_ms=500",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("telemetry table lacks %q:\n%s", want, out)
		}
	}

	// Filters: --node, --kind, --since (duration & RFC3339), --limit.
	if out := h.mustRun(t, "telemetry", "--state", dir, "--node", "n1", "--kind", "wake"); !strings.Contains(out, "wake") || strings.Contains(out, "tunnel_start") {
		t.Fatalf("--node/--kind filter:\n%s", out)
	}
	if out := h.mustRun(t, "telemetry", "--state", dir, "--since", "1h"); !strings.Contains(out, "tunnel_start") || strings.Contains(out, "wake") {
		t.Fatalf("--since 1h filter:\n%s", out)
	}
	if out := h.mustRun(t, "telemetry", "--state", dir, "--since", now.Add(-30*time.Minute).Format(time.RFC3339)); !strings.Contains(out, "tunnel_start") || strings.Contains(out, "wake") {
		t.Fatalf("--since RFC3339 filter:\n%s", out)
	}
	if out := h.mustRun(t, "telemetry", "--state", dir, "--limit", "1"); !strings.Contains(out, "tunnel_start") || strings.Contains(out, "wake") {
		t.Fatalf("--limit 1 filter:\n%s", out)
	}

	// --json prints valid JSON array of AdminTelemetryEvent.
	jsonOut := h.mustRun(t, "telemetry", "--state", dir, "--json")
	var decoded []wire.AdminTelemetryEvent
	if err := json.Unmarshal([]byte(jsonOut), &decoded); err != nil {
		t.Fatalf("unmarshal --json: %v\n%s", err, jsonOut)
	}
	if len(decoded) != 2 || decoded[0].Kind != "tunnel_start" || decoded[1].Kind != "wake" {
		t.Fatalf("--json decoded = %+v", decoded)
	}

	// Usage errors exit with code 2.
	for _, bad := range [][]string{
		{"telemetry", "--state", dir, "--limit", "-1"},
		{"telemetry", "--state", dir, "--since", "nope"},
		{"telemetry", "--state", dir, "--since", "0s"},
		{"telemetry", "--state", dir, "--since", "-10m"},
	} {
		if code, _, errOut := h.run(bad...); code != 2 || !strings.Contains(errOut, "usage") {
			t.Errorf("%v: exit %d, %q", bad, code, errOut)
		}
	}

	// Write failure on --json exits with code 1.
	var errOut bytes.Buffer
	if code := Run([]string{"telemetry", "--state", dir, "--json"}, failWriter{}, &errOut, h.deps); code != 1 || !strings.Contains(errOut.String(), "stdout closed") {
		t.Fatalf("--json write failure: exit %d, %q", code, errOut.String())
	}

	// Store failure exits with code 1.
	h.stores.broken = "View"
	if code, _, errStr := h.run("telemetry", "--state", dir); code != 1 || !strings.Contains(errStr, "broken") {
		t.Fatalf("store failure: exit %d, %q", code, errStr)
	}
}

// DW-2.3 (--admin-url): lochness-server telemetry queries GET /api/v1/telemetry
// with encoded query params, formats table (including node ID fallback when
// NodeName is empty) and --json, and surfaces remote errors.
func TestDW_2_3_TelemetryAdminURL(t *testing.T) {
	h := newHarness()
	h.deps.ParseAdminAddr = fakeParse
	now := h.clock.Now()

	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != wire.AdminPathTelemetry {
			http.NotFound(w, r)
			return
		}
		gotQuery = r.URL.RawQuery
		if r.URL.Query().Get("kind") == "fail" {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode([]wire.AdminTelemetryEvent{
			{
				ID:        7,
				NodeID:    42,
				NodeName:  "",
				At:        now,
				Kind:      "link_change",
				Interface: "pdp_ip0",
				Detail:    "roam",
				Metrics:   map[string]int64{"link_seq": 3},
			},
		})
	}))
	defer srv.Close()

	adm := []string{"--admin-url", srv.URL, "--api-key-file", writeKeyFile(t, "lnapi-secret", 0o600)}
	out := h.mustRun(t, append([]string{"telemetry", "--node", "42", "--kind", "link_change", "--since", "2h", "--limit", "50"}, adm...)...)
	if !strings.Contains(out, "42    link_change  pdp_ip0    roam    link_seq=3") {
		t.Fatalf("remote telemetry table:\n%s", out)
	}
	wantSince := now.Add(-2 * time.Hour).UTC().Format(time.RFC3339Nano)
	for _, part := range []string{"node=42", "kind=link_change", "limit=50", "since=" + strings.ReplaceAll(wantSince, ":", "%3A")} {
		if !strings.Contains(gotQuery, part) {
			t.Fatalf("query %q missing %q", gotQuery, part)
		}
	}

	// --json over --admin-url.
	jsonOut := h.mustRun(t, append([]string{"telemetry", "--json"}, adm...)...)
	if !strings.Contains(jsonOut, `"link_change"`) {
		t.Fatalf("remote --json:\n%s", jsonOut)
	}

	// Remote 500 surfaces as exit 1.
	if code, _, errOut := h.run(append([]string{"telemetry", "--kind", "fail"}, adm...)...); code != 1 || !strings.Contains(errOut, "500") {
		t.Fatalf("remote 500: exit %d, %q", code, errOut)
	}
}
