package core

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strconv"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

const (
	// MaxTelemetryPerNode is the per-node ring-buffer cap enforced on
	// every RecordTelemetry write.
	MaxTelemetryPerNode = 1000
	// DefaultTelemetryLimit is the default page size for ListTelemetry
	// when TelemetryQuery.Limit <= 0.
	DefaultTelemetryLimit = 200
	// MaxTelemetryLimit is the maximum page size for ListTelemetry.
	MaxTelemetryLimit = 1000
)

// TelemetryQuery filters ListTelemetry results. Zero fields do not
// filter. Node matches either a node's exact name or its decimal ID.
type TelemetryQuery struct {
	Node  string
	Kind  string
	Since time.Time
	Limit int
}

// RecordTelemetry validates and persists a batch of telemetry events
// from an authorized, non-expired node. Unknown machines, mismatched
// node keys, and expired node keys are refused with ErrNotAuthorized.
func (s *Service) RecordTelemetry(ctx context.Context, machine keys.MachinePublic, req wire.TelemetryRequest) (wire.TelemetryResponse, error) {
	if machine.IsZero() {
		return wire.TelemetryResponse{}, fmt.Errorf("core: telemetry: %w: zero machine key", ErrInvalidRequest)
	}
	if err := req.Validate(); err != nil {
		return wire.TelemetryResponse{}, fmt.Errorf("core: telemetry: %w: %v", ErrInvalidRequest, err)
	}
	err := s.store.Update(ctx, func(tx Tx) error {
		now := s.clock.Now()
		self, err := tx.NodeByMachine(machine)
		if errors.Is(err, ErrNotFound) || err == nil && (self.NodeKey != req.NodeKey || self.Expired(now)) {
			return ErrNotAuthorized
		}
		if err != nil {
			return err
		}
		rows := make([]TelemetryEvent, len(req.Events))
		for i, e := range req.Events {
			rows[i] = TelemetryEvent{
				At:         e.At,
				ReceivedAt: now,
				Kind:       e.Kind,
				Interface:  e.Interface,
				Detail:     e.Detail,
				Metrics:    maps.Clone(e.Metrics),
			}
		}
		return tx.InsertTelemetry(self.ID, rows, MaxTelemetryPerNode)
	})
	if err != nil {
		return wire.TelemetryResponse{}, fmt.Errorf("core: telemetry: %w", err)
	}
	return wire.TelemetryResponse{Accepted: len(req.Events)}, nil
}

// ListTelemetry returns stored telemetry events matching q, ordered
// newest-first and enriched with each node's current Name. Limit
// defaults to DefaultTelemetryLimit (200) and is capped at
// MaxTelemetryLimit (1000).
func (s *Service) ListTelemetry(ctx context.Context, q TelemetryQuery) ([]wire.AdminTelemetryEvent, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = DefaultTelemetryLimit
	} else if limit > MaxTelemetryLimit {
		limit = MaxTelemetryLimit
	}
	var out []wire.AdminTelemetryEvent
	err := s.store.View(ctx, func(tx Tx) error {
		nodes, err := tx.Nodes()
		if err != nil {
			return err
		}
		names := make(map[uint64]string, len(nodes))
		for _, n := range nodes {
			names[n.ID] = n.Name
		}
		var nodeID uint64
		if q.Node != "" {
			id, ok := resolveTelemetryNode(nodes, q.Node)
			if !ok {
				out = []wire.AdminTelemetryEvent{}
				return nil
			}
			nodeID = id
		}
		rows, err := tx.ListTelemetry(TelemetryFilter{
			NodeID: nodeID,
			Kind:   q.Kind,
			Since:  q.Since,
			Limit:  limit,
		})
		if err != nil {
			return err
		}
		out = make([]wire.AdminTelemetryEvent, len(rows))
		for i, r := range rows {
			out[i] = wire.AdminTelemetryEvent{
				ID:         r.ID,
				NodeID:     r.NodeID,
				NodeName:   names[r.NodeID],
				At:         r.At,
				ReceivedAt: r.ReceivedAt,
				Kind:       r.Kind,
				Interface:  r.Interface,
				Detail:     r.Detail,
				Metrics:    maps.Clone(r.Metrics),
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("core: list telemetry: %w", err)
	}
	return out, nil
}

// resolveTelemetryNode resolves a node selector by exact name first,
// then by positive decimal node ID.
func resolveTelemetryNode(nodes []Node, selector string) (uint64, bool) {
	for _, n := range nodes {
		if n.Name == selector {
			return n.ID, true
		}
	}
	if id, err := strconv.ParseUint(selector, 10, 64); err == nil && id > 0 {
		for _, n := range nodes {
			if n.ID == id {
				return n.ID, true
			}
		}
	}
	return 0, false
}
