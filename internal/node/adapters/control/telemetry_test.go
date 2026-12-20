package control

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/core"
)

func sampleTelemetryReq() wire.TelemetryRequest {
	return wire.TelemetryRequest{
		NodeKey: nodeKey,
		Events: []wire.TelemetryEvent{
			{
				At:        time.Date(2026, 11, 27, 14, 0, 0, 0, time.UTC),
				Kind:      "tunnel_start",
				Interface: "en0",
				Detail:    "started",
				Metrics:   map[string]int64{"heap_bytes": 1024},
			},
			{
				At:      time.Date(2026, 11, 27, 14, 5, 0, 0, time.UTC),
				Kind:    "health",
				Metrics: map[string]int64{"goroutines": 12, "phys_footprint_bytes": 8192},
			},
		},
	}
}

func TestDW_3_1_SendTelemetrySuccess(t *testing.T) {
	f, url := newFakeServer(t)
	var got wire.TelemetryRequest
	var gotRoute string
	f.answer = func(req wire.Request) (string, any, string) {
		gotRoute = req.Route
		if err := json.Unmarshal(req.Body, &got); err != nil {
			t.Errorf("unmarshal telemetry req: %v", err)
		}
		return req.Route, wire.TelemetryResponse{Accepted: len(got.Events)}, ""
	}
	_, cl := newClient(t, f, url, Options{})
	tc, ok := cl.(TelemetryClient)
	if !ok {
		t.Fatalf("client %T does not implement TelemetryClient", cl)
	}
	want := sampleTelemetryReq()
	resp, err := tc.SendTelemetry(context.Background(), want)
	if err != nil {
		t.Fatalf("SendTelemetry: %v", err)
	}
	if gotRoute != wire.RouteTelemetry {
		t.Fatalf("route %q, want %q", gotRoute, wire.RouteTelemetry)
	}
	if resp.Accepted != len(want.Events) {
		t.Fatalf("accepted %d, want %d", resp.Accepted, len(want.Events))
	}
	if got.NodeKey != want.NodeKey || len(got.Events) != len(want.Events) || got.Events[0].Kind != "tunnel_start" || got.Events[1].Metrics["phys_footprint_bytes"] != 8192 {
		t.Fatalf("server got %+v, want %+v", got, want)
	}
}

func TestDW_3_1_SendTelemetryValidationAndErrors(t *testing.T) {
	t.Run("invalid request rejected before dial", func(t *testing.T) {
		f, url := newFakeServer(t)
		dialed := false
		f.answer = func(req wire.Request) (string, any, string) {
			dialed = true
			return req.Route, wire.TelemetryResponse{Accepted: 1}, ""
		}
		_, cl := newClient(t, f, url, Options{})
		tc := cl.(TelemetryClient)
		if _, err := tc.SendTelemetry(context.Background(), wire.TelemetryRequest{}); err == nil || !strings.Contains(err.Error(), "zero node key") {
			t.Fatalf("err = %v, want zero node key", err)
		}
		if dialed {
			t.Fatal("invalid request should not have dialed server")
		}
	})

	t.Run("not authorized", func(t *testing.T) {
		f, url := newFakeServer(t)
		f.answer = func(req wire.Request) (string, any, string) {
			return req.Route, nil, wire.ErrNotAuthorized
		}
		_, cl := newClient(t, f, url, Options{})
		_, err := cl.(TelemetryClient).SendTelemetry(context.Background(), sampleTelemetryReq())
		if !errors.Is(err, core.ErrNotAuthorized) {
			t.Fatalf("err = %v, want ErrNotAuthorized", err)
		}
	})

	t.Run("invalid response accepted out of range", func(t *testing.T) {
		f, url := newFakeServer(t)
		f.answer = func(req wire.Request) (string, any, string) {
			return req.Route, wire.TelemetryResponse{Accepted: wire.MaxTelemetryBatch + 1}, ""
		}
		_, cl := newClient(t, f, url, Options{})
		_, err := cl.(TelemetryClient).SendTelemetry(context.Background(), sampleTelemetryReq())
		if err == nil || !strings.Contains(err.Error(), "out of range") {
			t.Fatalf("err = %v, want out of range", err)
		}
	})

	t.Run("rate limit 429 retried", func(t *testing.T) {
		f, url := newFakeServer(t)
		f.limit = 1
		f.retryAfter = "1"
		f.answer = func(req wire.Request) (string, any, string) {
			return req.Route, wire.TelemetryResponse{Accepted: 2}, ""
		}
		origSleep := sleep
		sleep = func(context.Context, time.Duration) error { return nil }
		t.Cleanup(func() { sleep = origSleep })

		_, cl := newClient(t, f, url, Options{})
		resp, err := cl.(TelemetryClient).SendTelemetry(context.Background(), sampleTelemetryReq())
		if err != nil {
			t.Fatalf("SendTelemetry after 429: %v", err)
		}
		if resp.Accepted != 2 {
			t.Fatalf("accepted %d, want 2", resp.Accepted)
		}
	})
}
