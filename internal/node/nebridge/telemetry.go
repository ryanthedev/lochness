package nebridge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"sync"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/kernel/strictjson"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/adapters/control"
	"github.com/ryanthedev/lochness/internal/platform/atomicfs"
)

const (
	telemetryQueueFileName = "telemetry-queue.json"
	maxTelemetryQueue      = 200
	defaultHealthInterval  = 5 * time.Minute
	telemetryRetryDelay    = 30 * time.Second
	stopFlushTimeout       = 2 * time.Second
	flushCallTimeout       = 10 * time.Second
)

// telemetryQueueFile is the on-disk JSON form of telemetry-queue.json.
type telemetryQueueFile struct {
	V      int                   `json:"v"`
	Events []wire.TelemetryEvent `json:"events"`
}

// emittedEvent is the strict JSON payload accepted by Bridge.EmitEvent / lc_emit_event.
type emittedEvent struct {
	V         int              `json:"v"`
	At        time.Time        `json:"at"`
	Kind      string           `json:"kind"`
	Interface string           `json:"interface"`
	Detail    string           `json:"detail"`
	Metrics   map[string]int64 `json:"metrics"`
}

// telemetryQueue is a persistent, bounded FIFO queue of diagnostic events
// buffered in StateDir/telemetry-queue.json until the node is awake,
// Running, and has a live control stream.
type telemetryQueue struct {
	path string
	clk  clock.Clock
	logf lf.Func

	mu     sync.Mutex
	events []wire.TelemetryEvent
	notify chan struct{}
	liveCh chan struct{}
}

func newTelemetryQueue(stateDir string, clk clock.Clock, logf lf.Func) *telemetryQueue {
	q := &telemetryQueue{
		path:   filepath.Join(stateDir, telemetryQueueFileName),
		clk:    clk,
		logf:   logf,
		notify: make(chan struct{}, 1),
		liveCh: make(chan struct{}, 1),
	}
	q.load()
	return q
}

func (q *telemetryQueue) load() {
	data, err := atomicfs.Read(q.path, 0o600)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			q.logf("telemetry: read queue: %v", err)
		}
		return
	}
	var f telemetryQueueFile
	if err := json.Unmarshal(data, &f); err != nil || f.V != 1 {
		q.logf("telemetry: ignoring corrupt queue file")
		return
	}
	valid := make([]wire.TelemetryEvent, 0, min(len(f.Events), maxTelemetryQueue))
	for _, ev := range f.Events {
		if ev.Validate() == nil {
			valid = append(valid, ev)
		}
	}
	if len(valid) > maxTelemetryQueue {
		valid = valid[len(valid)-maxTelemetryQueue:]
	}
	q.events = valid
}

func (q *telemetryQueue) enqueue(ev wire.TelemetryEvent) {
	if ev.At.IsZero() {
		ev.At = q.clk.Now().UTC()
	}
	q.mu.Lock()
	q.events = append(q.events, ev)
	if len(q.events) > maxTelemetryQueue {
		q.events = q.events[len(q.events)-maxTelemetryQueue:]
	}
	q.saveLocked()
	q.mu.Unlock()
	select {
	case q.notify <- struct{}{}:
	default:
	}
}

func (q *telemetryQueue) signalLive() {
	select {
	case q.liveCh <- struct{}{}:
	default:
	}
}

func (q *telemetryQueue) peek(maxN int) []wire.TelemetryEvent {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := min(len(q.events), maxN)
	if n == 0 {
		return nil
	}
	out := make([]wire.TelemetryEvent, n)
	copy(out, q.events[:n])
	return out
}

func (q *telemetryQueue) drop(n int) {
	q.mu.Lock()
	if n > len(q.events) {
		n = len(q.events)
	}
	q.events = q.events[n:]
	q.saveLocked()
	q.mu.Unlock()
}

func (q *telemetryQueue) saveLocked() {
	data, _ := json.Marshal(telemetryQueueFile{V: 1, Events: q.events}) // drop: wire.TelemetryEvent always marshals
	if err := atomicfs.Replace(q.path, data, 0o600); err != nil {
		q.logf("telemetry: save queue: %v", err)
	}
}

// runTelemetry flushes queued events when awake & Running & control_live,
// and emits 5-minute awake health snapshots.
func (t *tunnel) runTelemetry(ctx context.Context, n *node) {
	clk := t.clock()
	health := clk.NewTimer(defaultHealthInterval)
	defer health.Stop()
	retry := clk.NewTimer(telemetryRetryDelay)
	retry.Stop()
	defer retry.Stop()

	backingOff := false
	tryFlush := func() {
		if err := t.flushTelemetry(ctx, n, flushCallTimeout); err != nil {
			backingOff = true
			retry.Reset(telemetryRetryDelay)
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-n.telemetry.notify:
			if !backingOff {
				tryFlush()
			}
		case <-n.telemetry.liveCh:
			backingOff = false
			retry.Stop()
			tryFlush()
		case <-retry.C():
			backingOff = false
			tryFlush()
		case <-health.C():
			health.Reset(defaultHealthInterval)
			if t.isSleeping() {
				continue
			}
			n.telemetry.enqueue(t.healthEvent(n))
			if !backingOff {
				tryFlush()
			}
		}
	}
}

// flushTelemetry sends queued batches while awake, Running, and control_live.
// Returns nil when not ready to send (offline or sleeping) so no radio wake occurs.
func (t *tunnel) flushTelemetry(ctx context.Context, n *node, callTimeout time.Duration) error {
	for {
		if t.isSleeping() || !n.live.get() {
			return nil
		}
		st := n.backend.Status()
		if st.BackendState != localapi.StateRunning || st.Self.NodeKey.IsZero() {
			return nil
		}
		sender, ok := n.live.getClient().(control.TelemetryClient)
		if !ok {
			return nil
		}
		batch := n.telemetry.peek(wire.MaxTelemetryBatch)
		if len(batch) == 0 {
			return nil
		}
		callCtx, cancel := context.WithTimeout(ctx, callTimeout)
		_, err := sender.SendTelemetry(callCtx, wire.TelemetryRequest{
			NodeKey: st.Self.NodeKey,
			Events:  batch,
		})
		cancel()
		if err != nil {
			t.logf("telemetry: send %d events: %v", len(batch), err)
			return err
		}
		n.telemetry.drop(len(batch))
	}
}

func (t *tunnel) isSleeping() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.sleeping
}

func countPeerPaths(peers []localapi.PeerStatus) (direct, derp int64) {
	for _, p := range peers {
		switch p.Path.Kind {
		case localapi.PathDirect:
			direct++
		case localapi.PathDERP:
			derp++
		}
	}
	return direct, derp
}

func (t *tunnel) healthEvent(n *node) wire.TelemetryEvent {
	st := n.backend.Status()
	peersDirect, peersDERP := countPeerPaths(st.Peers)
	sample := []metrics.Sample{{Name: heapObjects}}
	metrics.Read(sample)
	m := map[string]int64{
		"heap_bytes":      int64(sample[0].Value.Uint64()),
		"goroutines":      int64(runtime.NumGoroutine()),
		"peers_direct":    peersDirect,
		"peers_derp":      peersDERP,
		"staged_flushes":  int64(n.dev.StagedFlushes()),
		"no_peer_dropped": int64(n.routes.dropped.Load()),
		"filter_dropped":  int64(n.filter.Stats().Dropped),
		"micro_wakes":     t.microWakes.Load(),
	}
	if fp := t.physFootprint.Load(); fp > 0 {
		m["phys_footprint_bytes"] = fp
	}
	t.mu.Lock()
	iface := t.defaultIface
	t.mu.Unlock()
	return wire.TelemetryEvent{
		At:        t.clock().Now().UTC(),
		Kind:      "health",
		Interface: iface,
		Metrics:   m,
	}
}

func (t *tunnel) emitEvent(eventJSON []byte) error {
	if len(eventJSON) > MaxConfigBytes {
		return fmt.Errorf("%w: event is %d bytes, over the %d-byte limit", ErrInvalid, len(eventJSON), MaxConfigBytes)
	}
	var ev emittedEvent
	if err := strictjson.Decode(eventJSON, &ev); err != nil {
		return fmt.Errorf("%w: decode event: %w", ErrInvalid, err)
	}
	if ev.V != 1 {
		return fmt.Errorf("%w: event version %d, want 1", ErrInvalid, ev.V)
	}
	if ev.At.IsZero() {
		ev.At = t.clock().Now().UTC()
	}
	we := wire.TelemetryEvent{
		At:        ev.At,
		Kind:      ev.Kind,
		Interface: ev.Interface,
		Detail:    ev.Detail,
		Metrics:   ev.Metrics,
	}
	if err := we.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if fp, ok := we.Metrics["phys_footprint_bytes"]; ok && fp > 0 {
		t.physFootprint.Store(fp)
	}
	if n := t.n.Load(); n != nil {
		n.telemetry.enqueue(we)
	}
	return nil
}
