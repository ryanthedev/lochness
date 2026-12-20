package nebridge

import (
	"encoding/json"
	"runtime"
	"runtime/metrics"
	"slices"
	"strings"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
)

// BridgeStatus is the "bridge" object of Status.
type BridgeStatus struct {
	Handle              int32  `json:"handle"`
	ServerURL           string `json:"server_url"` // the config's, without user info
	Sleeping            bool   `json:"sleeping"`
	LinkChanges         int    `json:"link_changes"`
	Wakes               int    `json:"wakes"`
	SettingsApplied     bool   `json:"settings_applied"`     // the latest settings are applied and confirmed
	SettingsUnconfirmed bool   `json:"settings_unconfirmed"` // the last apply came back unconfirmed
	TUNAttached         bool   `json:"tun_attached"`         // the utun fd is attached to the TUN device
	TUNDropped          uint64 `json:"tun_dropped"`          // packets written before the utun was attached
	Rebinds             uint64 `json:"rebinds"`              // Paths.Rebind calls (link changes and wakes)
	Goroutines          int    `json:"goroutines"`           // of the process
	HeapBytes           uint64 `json:"heap_bytes"`           // live and unswept heap objects of the process
	// StartError is a start that ended for good; omitted when none, or
	// once the node is Running.
	StartError *StartError `json:"start_error,omitempty"`
	ForgetDone bool        `json:"forget_done"` // forget_server's cleared state was saved
	// Device bring-up diagnostics (docs/ios.md). FDScanOK: the last
	// apply_settings answer that ran Swift's utun fd scan (a completed or
	// unconfirmed apply) found an fd; omitted before the first such answer.
	// UTUNName: the attached utun's name ("" before an attach). FDChanges:
	// how often the utun fd differed from the one before across settings
	// applies. DefaultInterface: the last path update's interface ("" when
	// unsatisfied or before the first update).
	FDScanOK         *bool  `json:"fd_scan_ok,omitempty"`
	UTUNName         string `json:"utun_name"`
	FDChanges        int    `json:"fd_changes"`
	DefaultInterface string `json:"default_interface"`
	// Roaming and sleep (docs/ios.md, Phase 8). ControlLive: the map
	// stream delivered an envelope and was not dropped since (controlLive);
	// the provider clears reasserting on it. LastWakeGapMS: across the last
	// Sleep-Wake pair, the wall clock's gap minus the monotonic clock's
	// (how long Go's timers were held back); omitted before the first pair.
	ControlLive   bool   `json:"control_live"`
	LastWakeGapMS *int64 `json:"last_wake_gap_ms,omitempty"`
	// LinkSeq is the newest post-baseline link change delivered by pathmon;
	// LinkProcessed is the newest LinkSeq Backend.watchLinks finished
	// handling (Rebind + reopenIfGone). Swift clears reasserting only once
	// LinkProcessed >= LinkSeq so control_live is never stale.
	LinkSeq       uint64 `json:"link_seq,omitempty"`
	LinkProcessed uint64 `json:"link_processed,omitempty"`
	// The staged-packet budget and buffer pools (MEMORY.md): peers flushed
	// by the budget, the budget G (0 = off), wireguard-go's per-pool cap C
	// (0 = uncapped), and C - (G + N + F + H) at the current netmap of N
	// peers (0 when uncapped; below 0, Warning says so).
	StagedFlushes uint64 `json:"staged_flushes"`
	StagedBudget  int    `json:"staged_budget"`
	PoolCap       int    `json:"pool_cap"`
	PoolHeadroom  int    `json:"pool_headroom"`
	// The packet filter (plan 3 Phase 4): inbound packets dropped (by no
	// rule, malformed, or a fragment without its first), the flows in the
	// table now, its size, and the flows evicted to make room.
	FilterDropped       uint64 `json:"filter_dropped"`
	FilterFlows         int    `json:"filter_flows"`
	FilterMaxFlows      int    `json:"filter_max_flows"`
	FilterFlowEvictions uint64 `json:"filter_flow_evictions"`
	// NoPeerDropped counts packets from the OS whose destination no peer
	// covers (dropped by wireguard-go): internet traffic while a chosen
	// exit node is missing, say (plan 4 Phase 9).
	NoPeerDropped uint64 `json:"no_peer_dropped"`
	// ExitNodeError is why the config's exit_node is not used (the first
	// netmap refused it: MagicDNS off, or no such exit node): the node
	// runs on with the stored exit node, or, with none to fall back on,
	// fails closed, and then the error stands in place of the core's exit
	// warning while that warning lasts (exitView). Omitted when none.
	ExitNodeError string `json:"exit_node_error,omitempty"`
}

// status is Status's JSON.
type status struct {
	V int `json:"v"`
	localapi.Status
	Bridge BridgeStatus `json:"bridge"`
}

// heapObjects is the runtime metric HeapBytes reports.
const heapObjects = "/memory/classes/heap/objects:bytes"

func (t *tunnel) status() []byte {
	st := localapi.Status{BackendState: localapi.StateStopped}
	bs := BridgeStatus{StagedBudget: t.pool.StagedBudget, PoolCap: t.pool.PoolCap}
	f := permanentHolders(iosBatchSize, iosReadersPerFamily)
	bs.PoolHeadroom = t.pool.headroom(0, f)
	// The start error before the core's status: Up publishes the
	// need-auth state before it returns and up records the start error
	// after, so this order never pairs a start error with an older state
	// (pairAuth covers the other gap).
	t.mu.Lock()
	startErr := t.startErr
	t.mu.Unlock()
	if n := t.n.Load(); n != nil {
		st = n.backend.Status()
		rs := n.router.State()
		bs.SettingsApplied, bs.SettingsUnconfirmed, bs.Rebinds = rs.Applied, rs.Unconfirmed, n.paths.rebinds.Load()
		bs.ControlLive = n.live.get()
		bs.LinkProcessed = n.backend.LinkProcessed()
		peers, h := n.plane.headroom()
		bs.StagedFlushes, bs.PoolHeadroom = n.dev.StagedFlushes(), h
		fs := n.filter.Stats()
		bs.FilterDropped, bs.FilterFlows, bs.FilterMaxFlows, bs.FilterFlowEvictions = fs.Dropped, fs.Flows, fs.MaxFlows, fs.FlowEvictions
		bs.NoPeerDropped = n.routes.dropped.Load()
		startErr = pairAuth(&st, startErr)
		if h < 0 { // after the core's own warning (a server key change), never in its place
			st.Warning = strings.TrimPrefix(st.Warning+"; "+poolWarning(t.pool, peers, f, h), "; ")
		}
	}
	t.mu.Lock()
	bs.Handle, bs.ServerURL, bs.Sleeping, bs.LinkChanges, bs.Wakes = t.h, t.url, t.sleeping, t.linkChanges, t.wakes
	bs.LinkSeq = t.links.Seq()
	bs.TUNAttached, bs.ForgetDone = t.attached, t.forgetDone
	bs.UTUNName, bs.FDChanges, bs.DefaultInterface = t.utunName, t.fdChanges, t.defaultIface
	bs.ExitNodeError, st.Warnings = exitView(t.exitErr, t.exitBlocked, t.exitNote, st.Warnings)
	if t.wakeGapMS != nil {
		g := *t.wakeGapMS
		bs.LastWakeGapMS = &g
	}
	if t.fdScanOK != nil {
		ok := *t.fdScanOK
		bs.FDScanOK = &ok
	}
	if d, ok := t.tunDev.(interface{ Dropped() uint64 }); ok {
		bs.TUNDropped = d.Dropped()
	}
	if startErr != nil && st.BackendState != localapi.StateRunning {
		e := *startErr
		bs.StartError = &e
	}
	t.mu.Unlock()
	bs.Goroutines = runtime.NumGoroutine()
	sample := []metrics.Sample{{Name: heapObjects}}
	metrics.Read(sample)
	bs.HeapBytes = sample[0].Value.Uint64()
	out, _ := json.Marshal(status{V: 1, Status: st, Bridge: bs}) // drop: every field's type marshals without error
	return out
}

// pairAuth makes the need-auth state and a needs_auth_key start error
// show together (task 79, plan 3 row 51), whichever was published first:
// the core's NeedsAuthKey (set before Up returns, or by the control loop
// after an Up that already returned) gets the start error Up's refusal
// records (same text: the core's warning is that error's), and a
// needs_auth_key start error without the state (Up refused before the
// control loop: a force-reauth with no auth key) gets the state and its
// message as the warning. It returns the start error to show.
func pairAuth(st *localapi.Status, se *StartError) *StartError {
	switch {
	case st.BackendState == localapi.StateNeedsAuthKey && (se == nil || se.Kind != StartNeedsAuthKey):
		return &StartError{Kind: StartNeedsAuthKey, Message: st.Warning}
	case se != nil && se.Kind == StartNeedsAuthKey && st.BackendState != localapi.StateNeedsAuthKey && st.BackendState != localapi.StateRunning:
		st.BackendState, st.Warning = localapi.StateNeedsAuthKey, se.Message
	}
	return se
}

// exitView is bridge.exit_node_error and the core's warnings to show
// (plan 4 rows 89, 99): a fail-closed refusal (blocked) shows only while
// ws still hold note, the core's exit warning it was recorded with, and
// then in that warning's place (one line); once the core drops or
// changes it (the refused exit node became usable, or is lost for
// another reason), the refusal is gone and the core's warning stands.
// A refusal with a stored exit node in use is shown as it is.
func exitView(exitErr string, blocked bool, note string, ws []string) (string, []string) {
	if !blocked || exitErr == "" {
		return exitErr, ws
	}
	i := slices.Index(ws, note)
	if note == "" || i < 0 {
		return "", ws
	}
	return exitErr, slices.Delete(slices.Clone(ws), i, i+1)
}
