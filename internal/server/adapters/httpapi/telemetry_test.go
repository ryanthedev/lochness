package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

func (e *env) pipeReq(t *testing.T, machine key.MachinePrivate, route string, body any) wire.Response {
	t.Helper()
	cli, finish, done := e.pipeCall(t, machine)
	nc, err := handshake(cli, finish)
	if err != nil {
		t.Fatal(err)
	}
	resp := call(t, nc, route, body)
	waitDone(t, done, 5*time.Second, route)
	return resp
}

// DW-2.1: httpapi dispatches wire.RouteTelemetry to core.Service.RecordTelemetry,
// and handles malformed JSON, invalid requests, and ErrNotAuthorized through
// existing refusal counters and throttled logging.
func TestDW_2_1_TelemetryRoute(t *testing.T) {
	e := newEnv(t, Options{})
	machine := key.NewMachine()
	reg := registerReq(1, e.authKey)
	if resp := e.pipeReq(t, machine, wire.RouteRegister, reg); resp.Error != "" {
		t.Fatalf("register: %s", resp.Error)
	}

	// 1. Valid batch persists and returns Accepted count.
	req := wire.TelemetryRequest{
		NodeKey: reg.NodeKey,
		Events: []wire.TelemetryEvent{
			{At: t0.Add(time.Second), Kind: "wake", Interface: "en0", Detail: "screen on", Metrics: map[string]int64{"wake_gap_ms": 420}},
			{At: t0.Add(2 * time.Second), Kind: "health", Metrics: map[string]int64{"heap_bytes": 1024}},
		},
	}
	resp := e.pipeReq(t, machine, wire.RouteTelemetry, req)
	if resp.Route != wire.RouteTelemetry || resp.Error != "" {
		t.Fatalf("valid telemetry: route=%q err=%q", resp.Route, resp.Error)
	}
	var tr wire.TelemetryResponse
	if err := json.Unmarshal(resp.Body, &tr); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if tr.Accepted != 2 {
		t.Fatalf("accepted = %d, want 2", tr.Accepted)
	}
	stored, err := e.core.ListTelemetry(context.Background(), core.TelemetryQuery{})
	if err != nil || len(stored) != 2 {
		t.Fatalf("stored = %d, err = %v", len(stored), err)
	}
	if s := e.s.Stats(); s.BadRequest != 0 || s.NotAuthorized != 0 {
		t.Fatalf("unexpected refusal counters after valid call: %+v", s)
	}

	// 2. Malformed JSON increments BadRequest and logs through throttled logger
	// with routeLabel("telemetry") == "telemetry" (unquoted).
	seen := len(e.logs.Lines())
	takeLogs := func() []string {
		all := e.logs.Lines()
		got := all[seen:]
		seen = len(all)
		return got
	}
	resp = e.pipeReq(t, machine, wire.RouteTelemetry, "not-an-object")
	if resp.Route != wire.RouteTelemetry || resp.Error != "malformed telemetry request" {
		t.Fatalf("malformed json: route=%q err=%q", resp.Route, resp.Error)
	}
	if s := e.s.Stats(); s.BadRequest != 1 {
		t.Fatalf("BadRequest = %d, want 1", s.BadRequest)
	}
	lines := takeLogs()
	if len(lines) != 1 || !strings.Contains(lines[0], ": telemetry: refused: malformed telemetry request") {
		t.Fatalf("malformed log = %v", lines)
	}

	// 3. Invalid request (empty events) increments BadRequest and never quotes caller input.
	resp = e.pipeReq(t, machine, wire.RouteTelemetry, wire.TelemetryRequest{NodeKey: reg.NodeKey})
	if resp.Error != "invalid request" {
		t.Fatalf("invalid request: err=%q", resp.Error)
	}
	if s := e.s.Stats(); s.BadRequest != 2 {
		t.Fatalf("BadRequest = %d, want 2", s.BadRequest)
	}
	lines = takeLogs()
	if len(lines) != 1 || !strings.Contains(lines[0], ": telemetry: refused: invalid request (refusal 2)") {
		t.Fatalf("invalid log = %v", lines)
	}
	// 3rd BadRequest is throttled (1, 2, 4, ...).
	_ = e.pipeReq(t, machine, wire.RouteTelemetry, wire.TelemetryRequest{NodeKey: reg.NodeKey})
	if lines := takeLogs(); len(lines) != 0 {
		t.Fatalf("3rd BadRequest should be throttled, got %v", lines)
	}

	// 4. Unknown machine and mismatched node key return ErrNotAuthorized and increment NotAuthorized.
	unknown := key.NewMachine()
	resp = e.pipeReq(t, unknown, wire.RouteTelemetry, req)
	if resp.Error != wire.ErrNotAuthorized {
		t.Fatalf("unknown machine: err=%q", resp.Error)
	}
	badNodeReq := req
	badNodeReq.NodeKey = keys.NodePublicFromRaw32([32]byte{9, 9})
	resp = e.pipeReq(t, machine, wire.RouteTelemetry, badNodeReq)
	if resp.Error != wire.ErrNotAuthorized {
		t.Fatalf("mismatched node key: err=%q", resp.Error)
	}
	if s := e.s.Stats(); s.NotAuthorized != 2 {
		t.Fatalf("NotAuthorized = %d, want 2", s.NotAuthorized)
	}
	lines = takeLogs()
	if len(lines) != 2 || !strings.Contains(lines[0], ": telemetry: refused: not authorized (refusal 1)") {
		t.Fatalf("not authorized logs = %v", lines)
	}
}

type failTelemetryStore struct {
	core.Store
	fail bool
}

func (f *failTelemetryStore) Update(ctx context.Context, fn func(core.Tx) error) error {
	if f.fail {
		return errors.New("disk full")
	}
	return f.Store.Update(ctx, fn)
}

func TestDW_2_1_TelemetryStoreError(t *testing.T) {
	fs := &failTelemetryStore{Store: storetest.NewMem()}
	e := newEnv(t, Options{}, func(d *core.Deps) { d.Store = fs })
	machine := key.NewMachine()
	reg := registerReq(1, e.authKey)
	if resp := e.pipeReq(t, machine, wire.RouteRegister, reg); resp.Error != "" {
		t.Fatalf("register: %s", resp.Error)
	}
	fs.fail = true
	before := len(e.logs.Lines())
	resp := e.pipeReq(t, machine, wire.RouteTelemetry, wire.TelemetryRequest{
		NodeKey: reg.NodeKey,
		Events:  []wire.TelemetryEvent{{At: t0, Kind: "wake"}},
	})
	if resp.Error != "internal server error" {
		t.Fatalf("store error: err=%q", resp.Error)
	}
	lines := e.logs.Lines()[before:]
	if len(lines) != 1 || !strings.Contains(lines[0], "disk full") {
		t.Fatalf("store error log = %v", lines)
	}
}
