package wire

import (
	"errors"
	"fmt"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
)

// Telemetry field limits enforced by Validate. Both the node and the
// server check these bounds so a misbehaving or compromised node cannot
// exhaust server memory or disk.
const (
	MaxTelemetryBatch        = 64  // events per TelemetryRequest
	MaxTelemetryKindLen      = 64  // bytes
	MaxTelemetryInterfaceLen = 64  // bytes
	MaxTelemetryDetailLen    = 512 // bytes
	MaxTelemetryMetrics      = 32  // keys per event
	MaxTelemetryMetricKeyLen = 64  // bytes
)

// TelemetryEvent is one diagnostic event reported by a node (lifecycle,
// roaming, reasserting, or periodic health snapshot). Secrets never
// enter telemetry events.
type TelemetryEvent struct {
	At        time.Time        `json:"at"`
	Kind      string           `json:"kind"`
	Interface string           `json:"interface,omitempty"`
	Detail    string           `json:"detail,omitempty"`
	Metrics   map[string]int64 `json:"metrics,omitempty"`
}

// TelemetryRequest is the body of RouteTelemetry. NodeKey must match
// the authenticated machine's current, non-expired node key.
type TelemetryRequest struct {
	NodeKey keys.NodePublic  `json:"node_key"`
	Events  []TelemetryEvent `json:"events"`
}

// TelemetryResponse is the server's answer to RouteTelemetry.
type TelemetryResponse struct {
	Accepted int `json:"accepted"`
}

// AdminTelemetryEvent is one stored telemetry event as returned by
// AdminPathTelemetry, enriched with the server-assigned ID, receipt
// time, and current node name.
type AdminTelemetryEvent struct {
	ID         int64            `json:"id"`
	NodeID     uint64           `json:"node_id"`
	NodeName   string           `json:"node_name"`
	At         time.Time        `json:"at"`
	ReceivedAt time.Time        `json:"received_at"`
	Kind       string           `json:"kind"`
	Interface  string           `json:"interface,omitempty"`
	Detail     string           `json:"detail,omitempty"`
	Metrics    map[string]int64 `json:"metrics,omitempty"`
}

// Validate checks the field limits of a telemetry request.
func (r TelemetryRequest) Validate() error {
	if r.NodeKey.IsZero() {
		return errors.New("wire: telemetry: zero node key")
	}
	if len(r.Events) == 0 || len(r.Events) > MaxTelemetryBatch {
		return fmt.Errorf("wire: telemetry: %d events, 1 to %d allowed", len(r.Events), MaxTelemetryBatch)
	}
	for i, e := range r.Events {
		if err := e.Validate(); err != nil {
			return fmt.Errorf("wire: telemetry: event %d: %w", i, err)
		}
	}
	return nil
}

// Validate checks the field limits of a single telemetry event.
func (e TelemetryEvent) Validate() error {
	if e.At.IsZero() {
		return errors.New("zero timestamp")
	}
	if e.Kind == "" {
		return errors.New("empty kind")
	}
	if err := checkText("kind", e.Kind, MaxTelemetryKindLen); err != nil {
		return err
	}
	if err := checkText("interface", e.Interface, MaxTelemetryInterfaceLen); err != nil {
		return err
	}
	if err := checkText("detail", e.Detail, MaxTelemetryDetailLen); err != nil {
		return err
	}
	if len(e.Metrics) > MaxTelemetryMetrics {
		return fmt.Errorf("%d metrics, at most %d allowed", len(e.Metrics), MaxTelemetryMetrics)
	}
	for k := range e.Metrics {
		if k == "" {
			return errors.New("empty metric key")
		}
		if err := checkText("metric key", k, MaxTelemetryMetricKeyLen); err != nil {
			return err
		}
	}
	return nil
}

// Validate checks the field limits of a telemetry response.
func (r TelemetryResponse) Validate() error {
	if r.Accepted < 0 || r.Accepted > MaxTelemetryBatch {
		return fmt.Errorf("wire: telemetry response: accepted %d out of range", r.Accepted)
	}
	return nil
}
