package wire

import (
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
)

func TestDW_1_1_TelemetryConstants(t *testing.T) {
	if RouteTelemetry != "telemetry" {
		t.Fatalf("RouteTelemetry = %q, want %q", RouteTelemetry, "telemetry")
	}
	if AdminPathTelemetry != "/api/v1/telemetry" {
		t.Fatalf("AdminPathTelemetry = %q, want %q", AdminPathTelemetry, "/api/v1/telemetry")
	}
}

func TestDW_1_1_TelemetryRequestValidate(t *testing.T) {
	nk := keys.NodePublicFromRaw32([32]byte{1})
	ts := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	validEv := TelemetryEvent{
		At:        ts,
		Kind:      "health",
		Interface: "en0",
		Detail:    "periodic snapshot",
		Metrics:   map[string]int64{"phys_footprint_bytes": 14_000_000, "goroutines": 42},
	}

	// Valid single event and max-size batch.
	if err := (TelemetryRequest{NodeKey: nk, Events: []TelemetryEvent{validEv}}).Validate(); err != nil {
		t.Fatalf("valid single event rejected: %v", err)
	}
	maxBatch := make([]TelemetryEvent, MaxTelemetryBatch)
	for i := range maxBatch {
		maxBatch[i] = TelemetryEvent{At: ts, Kind: "wake"}
	}
	if err := (TelemetryRequest{NodeKey: nk, Events: maxBatch}).Validate(); err != nil {
		t.Fatalf("valid max batch rejected: %v", err)
	}

	tooManyMetrics := make(map[string]int64, MaxTelemetryMetrics+1)
	for i := range MaxTelemetryMetrics + 1 {
		tooManyMetrics[fmt.Sprintf("m%d", i)] = int64(i)
	}

	cases := []struct {
		name string
		req  TelemetryRequest
		want string
	}{
		{
			name: "zero node key",
			req:  TelemetryRequest{Events: []TelemetryEvent{validEv}},
			want: "zero node key",
		},
		{
			name: "empty batch",
			req:  TelemetryRequest{NodeKey: nk},
			want: "0 events",
		},
		{
			name: "over max batch",
			req:  TelemetryRequest{NodeKey: nk, Events: make([]TelemetryEvent, MaxTelemetryBatch+1)},
			want: fmt.Sprintf("%d events", MaxTelemetryBatch+1),
		},
		{
			name: "zero timestamp",
			req:  TelemetryRequest{NodeKey: nk, Events: []TelemetryEvent{{Kind: "wake"}}},
			want: "zero timestamp",
		},
		{
			name: "empty kind",
			req:  TelemetryRequest{NodeKey: nk, Events: []TelemetryEvent{{At: ts}}},
			want: "empty kind",
		},
		{
			name: "kind too long",
			req:  TelemetryRequest{NodeKey: nk, Events: []TelemetryEvent{{At: ts, Kind: strings.Repeat("a", MaxTelemetryKindLen+1)}}},
			want: "kind is",
		},
		{
			name: "kind control char",
			req:  TelemetryRequest{NodeKey: nk, Events: []TelemetryEvent{{At: ts, Kind: "a\nb"}}},
			want: "control character",
		},
		{
			name: "interface too long",
			req:  TelemetryRequest{NodeKey: nk, Events: []TelemetryEvent{{At: ts, Kind: "link_change", Interface: strings.Repeat("e", MaxTelemetryInterfaceLen+1)}}},
			want: "interface is",
		},
		{
			name: "detail too long",
			req:  TelemetryRequest{NodeKey: nk, Events: []TelemetryEvent{{At: ts, Kind: "tunnel_stop", Detail: strings.Repeat("x", MaxTelemetryDetailLen+1)}}},
			want: "detail is",
		},
		{
			name: "detail invalid utf8",
			req:  TelemetryRequest{NodeKey: nk, Events: []TelemetryEvent{{At: ts, Kind: "tunnel_stop", Detail: "\xff"}}},
			want: "not valid UTF-8",
		},
		{
			name: "too many metrics",
			req:  TelemetryRequest{NodeKey: nk, Events: []TelemetryEvent{{At: ts, Kind: "health", Metrics: tooManyMetrics}}},
			want: "metrics, at most",
		},
		{
			name: "empty metric key",
			req:  TelemetryRequest{NodeKey: nk, Events: []TelemetryEvent{{At: ts, Kind: "health", Metrics: map[string]int64{"": 1}}}},
			want: "empty metric key",
		},
		{
			name: "metric key too long",
			req:  TelemetryRequest{NodeKey: nk, Events: []TelemetryEvent{{At: ts, Kind: "health", Metrics: map[string]int64{strings.Repeat("k", MaxTelemetryMetricKeyLen+1): 1}}}},
			want: "metric key is",
		},
		{
			name: "metric key control char",
			req:  TelemetryRequest{NodeKey: nk, Events: []TelemetryEvent{{At: ts, Kind: "health", Metrics: map[string]int64{"k\x00": 1}}}},
			want: "control character",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.req.Validate()
			if err == nil {
				t.Fatalf("Validate() = nil, want error containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %q, want substring %q", err.Error(), tc.want)
			}
		})
	}
}

func TestDW_1_1_TelemetryResponseValidate(t *testing.T) {
	for _, n := range []int{0, 1, MaxTelemetryBatch} {
		if err := (TelemetryResponse{Accepted: n}).Validate(); err != nil {
			t.Fatalf("Accepted=%d rejected: %v", n, err)
		}
	}
	for _, n := range []int{-1, MaxTelemetryBatch + 1} {
		if err := (TelemetryResponse{Accepted: n}).Validate(); err == nil {
			t.Fatalf("Accepted=%d accepted, want error", n)
		}
	}
}

func TestDW_1_1_TelemetryJSONRoundTrip(t *testing.T) {
	nk := keys.NodePublicFromRaw32([32]byte{9})
	ts := time.Date(2026, 11, 27, 13, 0, 0, 123456789, time.UTC)
	rx := ts.Add(2 * time.Second)

	req := TelemetryRequest{
		NodeKey: nk,
		Events: []TelemetryEvent{{
			At:        ts,
			Kind:      "wake",
			Interface: "pdp_ip0",
			Detail:    "resumed",
			Metrics:   map[string]int64{"wake_gap_ms": 45000, "rebinds": 1},
		}},
	}
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	var gotReq TelemetryRequest
	if err := json.Unmarshal(b, &gotReq); err != nil {
		t.Fatal(err)
	}
	if gotReq.NodeKey != req.NodeKey || len(gotReq.Events) != 1 ||
		!gotReq.Events[0].At.Equal(ts) || gotReq.Events[0].Kind != "wake" ||
		gotReq.Events[0].Interface != "pdp_ip0" || gotReq.Events[0].Detail != "resumed" ||
		!maps.Equal(gotReq.Events[0].Metrics, req.Events[0].Metrics) {
		t.Fatalf("req round-trip = %+v, want %+v", gotReq, req)
	}

	adminEv := AdminTelemetryEvent{
		ID:         7,
		NodeID:     3,
		NodeName:   "iphone",
		At:         ts,
		ReceivedAt: rx,
		Kind:       "health",
		Interface:  "en0",
		Detail:     "ok",
		Metrics:    map[string]int64{"heap_bytes": 8_000_000},
	}
	b, err = json.Marshal(adminEv)
	if err != nil {
		t.Fatal(err)
	}
	var gotAdmin AdminTelemetryEvent
	if err := json.Unmarshal(b, &gotAdmin); err != nil {
		t.Fatal(err)
	}
	if gotAdmin.ID != adminEv.ID || gotAdmin.NodeID != adminEv.NodeID || gotAdmin.NodeName != adminEv.NodeName ||
		!gotAdmin.At.Equal(adminEv.At) || !gotAdmin.ReceivedAt.Equal(adminEv.ReceivedAt) ||
		gotAdmin.Kind != adminEv.Kind || gotAdmin.Interface != adminEv.Interface || gotAdmin.Detail != adminEv.Detail ||
		!maps.Equal(gotAdmin.Metrics, adminEv.Metrics) {
		t.Fatalf("admin round-trip = %+v, want %+v", gotAdmin, adminEv)
	}
}
