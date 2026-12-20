package core_test

import (
	"errors"
	"fmt"
	"maps"
	"strconv"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

func TestDW_1_3_RecordTelemetry_Validation(t *testing.T) {
	e := newEnv(t, "")
	ts := e.clock.Now()
	nk := storetest.NodeKey(1)

	if _, err := e.svc.RecordTelemetry(t.Context(), keys.MachinePublic{}, wire.TelemetryRequest{
		NodeKey: nk,
		Events:  []wire.TelemetryEvent{{At: ts, Kind: "wake"}},
	}); !errors.Is(err, core.ErrInvalidRequest) {
		t.Fatalf("zero machine key: got %v, want ErrInvalidRequest", err)
	}
	if _, err := e.svc.RecordTelemetry(t.Context(), storetest.MachineKey(1), wire.TelemetryRequest{
		NodeKey: nk,
	}); !errors.Is(err, core.ErrInvalidRequest) {
		t.Fatalf("empty events: got %v, want ErrInvalidRequest", err)
	}
}

func TestDW_1_3_RecordTelemetry_AuthRefusal(t *testing.T) {
	e := newEnvDeps(t, func(d *core.Deps) { d.KeyExpiry = time.Hour })

	reg := e.register(t, 1, 1, e.authKey(t, core.PreAuthKeyOptions{}))
	mustAuthorized(t, reg)
	ts := e.clock.Now()
	ev := wire.TelemetryEvent{At: ts, Kind: "wake"}

	// Unknown machine.
	if _, err := e.svc.RecordTelemetry(t.Context(), storetest.MachineKey(99), wire.TelemetryRequest{
		NodeKey: storetest.NodeKey(99),
		Events:  []wire.TelemetryEvent{ev},
	}); !errors.Is(err, core.ErrNotAuthorized) {
		t.Fatalf("unknown machine: got %v, want ErrNotAuthorized", err)
	}

	// Mismatched node key.
	if _, err := e.svc.RecordTelemetry(t.Context(), storetest.MachineKey(1), wire.TelemetryRequest{
		NodeKey: storetest.NodeKey(2),
		Events:  []wire.TelemetryEvent{ev},
	}); !errors.Is(err, core.ErrNotAuthorized) {
		t.Fatalf("mismatched node key: got %v, want ErrNotAuthorized", err)
	}

	// Expired node key.
	e.clock.Advance(2 * time.Hour)
	if _, err := e.svc.RecordTelemetry(t.Context(), storetest.MachineKey(1), wire.TelemetryRequest{
		NodeKey: storetest.NodeKey(1),
		Events:  []wire.TelemetryEvent{ev},
	}); !errors.Is(err, core.ErrNotAuthorized) {
		t.Fatalf("expired node key: got %v, want ErrNotAuthorized", err)
	}
}

func TestDW_1_3_RecordTelemetry_ValidAndPrune(t *testing.T) {
	e := newEnv(t, "")
	key := e.authKey(t, core.PreAuthKeyOptions{Reusable: true})
	reg := e.register(t, 1, 1, key)
	mustAuthorized(t, reg)

	base := e.clock.Now()
	// Insert 1050 events in batches of 50 -> server prunes to MaxTelemetryPerNode (1000).
	total := core.MaxTelemetryPerNode + 50
	for off := 0; off < total; off += 50 {
		batch := make([]wire.TelemetryEvent, 50)
		for j := range batch {
			n := off + j
			batch[j] = wire.TelemetryEvent{
				At:        base.Add(time.Duration(n) * time.Second),
				Kind:      "health",
				Interface: "en0",
				Detail:    fmt.Sprintf("ev-%d", n),
				Metrics:   map[string]int64{"seq": int64(n)},
			}
		}
		resp, err := e.svc.RecordTelemetry(t.Context(), storetest.MachineKey(1), wire.TelemetryRequest{
			NodeKey: storetest.NodeKey(1),
			Events:  batch,
		})
		if err != nil {
			t.Fatalf("RecordTelemetry off=%d: %v", off, err)
		}
		if resp.Accepted != len(batch) {
			t.Fatalf("Accepted = %d, want %d", resp.Accepted, len(batch))
		}
	}

	got, err := e.svc.ListTelemetry(t.Context(), core.TelemetryQuery{Limit: 2000})
	if err != nil {
		t.Fatalf("ListTelemetry: %v", err)
	}
	if len(got) != core.MaxTelemetryPerNode {
		t.Fatalf("len = %d, want %d", len(got), core.MaxTelemetryPerNode)
	}
	if got[0].Detail != fmt.Sprintf("ev-%d", total-1) {
		t.Fatalf("newest = %q, want ev-%d", got[0].Detail, total-1)
	}
	if got[len(got)-1].Detail != "ev-50" {
		t.Fatalf("oldest kept = %q, want ev-50", got[len(got)-1].Detail)
	}
	if got[0].NodeID != reg.NodeID || got[0].NodeName != "host-1" {
		t.Fatalf("enrichment = id:%d name:%q, want id:%d name:host-1", got[0].NodeID, got[0].NodeName, reg.NodeID)
	}
	if !got[0].ReceivedAt.Equal(base) {
		t.Fatalf("ReceivedAt = %v, want %v", got[0].ReceivedAt, base)
	}
}

func TestDW_1_3_ListTelemetry_FiltersAndLimits(t *testing.T) {
	e := newEnv(t, "")
	key := e.authKey(t, core.PreAuthKeyOptions{Reusable: true})
	r1 := e.register(t, 1, 1, key)
	r2 := e.register(t, 2, 2, key)
	mustAuthorized(t, r1)
	mustAuthorized(t, r2)
	t0 := e.clock.Now()

	// Insert 250 events on node 1 to test default limit (200).
	for off := 0; off < 250; off += 50 {
		batch := make([]wire.TelemetryEvent, 50)
		for j := range batch {
			n := off + j
			batch[j] = wire.TelemetryEvent{
				At:      t0.Add(time.Duration(n) * time.Second),
				Kind:    "health",
				Detail:  fmt.Sprintf("n1-%d", n),
				Metrics: map[string]int64{"n": int64(n)},
			}
		}
		if _, err := e.svc.RecordTelemetry(t.Context(), storetest.MachineKey(1), wire.TelemetryRequest{
			NodeKey: storetest.NodeKey(1),
			Events:  batch,
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Insert 2 events on node 2.
	if _, err := e.svc.RecordTelemetry(t.Context(), storetest.MachineKey(2), wire.TelemetryRequest{
		NodeKey: storetest.NodeKey(2),
		Events: []wire.TelemetryEvent{
			{At: t0.Add(300 * time.Second), Kind: "wake", Interface: "pdp_ip0", Detail: "n2-wake", Metrics: map[string]int64{"wake_gap_ms": 1200}},
			{At: t0.Add(301 * time.Second), Kind: "tunnel_stop", Detail: "user"},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Default limit (200).
	def, err := e.svc.ListTelemetry(t.Context(), core.TelemetryQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if len(def) != core.DefaultTelemetryLimit {
		t.Fatalf("default limit len = %d, want %d", len(def), core.DefaultTelemetryLimit)
	}

	// Filter by node name.
	byName, err := e.svc.ListTelemetry(t.Context(), core.TelemetryQuery{Node: "host-2"})
	if err != nil {
		t.Fatal(err)
	}
	if len(byName) != 2 || byName[0].NodeName != "host-2" || byName[0].NodeID != r2.NodeID {
		t.Fatalf("byName = %+v", byName)
	}
	if !maps.Equal(byName[1].Metrics, map[string]int64{"wake_gap_ms": 1200}) {
		t.Fatalf("byName[1].Metrics = %v", byName[1].Metrics)
	}

	// Filter by decimal node ID.
	byID, err := e.svc.ListTelemetry(t.Context(), core.TelemetryQuery{Node: strconv.FormatUint(r1.NodeID, 10), Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(byID) != 5 || byID[0].NodeName != "host-1" {
		t.Fatalf("byID = %+v", byID)
	}

	// Filter by unknown node (name and numeric ID) -> empty slice, no error.
	for _, sel := range []string{"does-not-exist", "99999"} {
		unknown, err := e.svc.ListTelemetry(t.Context(), core.TelemetryQuery{Node: sel})
		if err != nil || len(unknown) != 0 {
			t.Fatalf("unknown node %q = %+v, %v", sel, unknown, err)
		}
	}

	// Filter by kind and since.
	byKindSince, err := e.svc.ListTelemetry(t.Context(), core.TelemetryQuery{
		Kind:  "wake",
		Since: t0.Add(300 * time.Second),
	})
	if err != nil || len(byKindSince) != 1 || byKindSince[0].Detail != "n2-wake" {
		t.Fatalf("byKindSince = %+v, %v", byKindSince, err)
	}
}

func TestDW_1_3_TelemetryStoreFaults(t *testing.T) {
	e := newEnv(t, "")
	e.register(t, 1, 1, e.authKey(t, core.PreAuthKeyOptions{}))
	req := wire.TelemetryRequest{
		NodeKey: storetest.NodeKey(1),
		Events:  []wire.TelemetryEvent{{At: e.clock.Now(), Kind: "wake"}},
	}

	for _, op := range []string{"NodeByMachine", "InsertTelemetry"} {
		e.store.set(op)
		if _, err := e.svc.RecordTelemetry(t.Context(), storetest.MachineKey(1), req); !errors.Is(err, errFault) {
			t.Fatalf("RecordTelemetry fault %s: got %v, want errFault", op, err)
		}
		e.store.set("")
	}
	for _, op := range []string{"Nodes", "ListTelemetry"} {
		e.store.set(op)
		if _, err := e.svc.ListTelemetry(t.Context(), core.TelemetryQuery{}); !errors.Is(err, errFault) {
			t.Fatalf("ListTelemetry fault %s: got %v, want errFault", op, err)
		}
		e.store.set("")
	}
}
