package core

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// fakePaths records SetDERPMap calls and picks the home region as
// connmgr does: the current one while the map has it, else the lowest ID.
type fakePaths struct {
	mu        sync.Mutex
	maps      []wire.DERPMap
	home      int
	status    []PeerPath
	rebinds   [][]netip.Prefix
	rebindErr error
	rekeys    int
	rekeyErr  error
	roots     [][]byte
	rootsErr  error
}

func (f *fakePaths) SetTLSRoots(pem []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.rootsErr != nil {
		return f.rootsErr
	}
	f.roots = append(f.roots, pem)
	return nil
}

func (f *fakePaths) Rekey(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rekeys++
	return f.rekeyErr
}

func (f *fakePaths) rekeyCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rekeys
}

func (f *fakePaths) Rebind(_ context.Context, addrs []netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rebinds = append(f.rebinds, addrs)
	return f.rebindErr
}

func (f *fakePaths) rebindCalls() [][]netip.Prefix {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.rebinds)
}

func (f *fakePaths) SetOverlay([]netip.Prefix) {}
func (f *fakePaths) SetPeers([]PeerConfig)     {}
func (f *fakePaths) Status() []PeerPath {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.status)
}
func (f *fakePaths) SetDERPMap(m wire.DERPMap) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.maps = append(f.maps, m)
	if _, ok := m.Regions[f.home]; !ok {
		f.home = 0
		if len(m.Regions) > 0 {
			f.home = slices.Min(slices.Collect(maps.Keys(m.Regions)))
		}
	}
}
func (f *fakePaths) HomeDERP() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.home
}
func (f *fakePaths) setCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.maps)
}

func derpMap(ids ...int) wire.DERPMap {
	m := wire.DERPMap{Regions: map[int]wire.DERPRegion{}}
	for _, id := range ids {
		m.Regions[id] = wire.DERPRegion{ID: id, Code: "r", Nodes: []wire.DERPNode{{Name: "a", HostName: "derp.test", Scheme: "http", Port: 80,
			PublicKey: keys.NodePublicFromRaw32([32]byte{byte(id)})}}}
	}
	return m
}

// withPaths gives h's Backend a fake Paths and serves netmaps carrying
// *dm (read at each map call).
func withPaths(h *harness, dm *wire.DERPMap) *fakePaths {
	p := &fakePaths{}
	d := h.b.d
	d.Paths = p
	h.b = NewBackend(d)
	h.mapFn = func(context.Context) (*wire.MapResponse, error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		nm := netmap(h.peers...)
		nm.DERPMap = *dm
		return nm, nil
	}
	return p
}

// onceReqs are the one-shot map calls' requests.
func (h *harness) onceReqs() []wire.MapRequest {
	return get(h, func() []wire.MapRequest {
		var out []wire.MapRequest
		for _, r := range h.reqs {
			if !r.Stream {
				out = append(out, r)
			}
		}
		return out
	})
}

func (h *harness) lastStreamReq() wire.MapRequest {
	return get(h, func() wire.MapRequest {
		for i := len(h.reqs) - 1; i >= 0; i-- {
			if h.reqs[i].Stream {
				return h.reqs[i]
			}
		}
		return wire.MapRequest{}
	})
}

// DW-4.5: a netmap with a new DERP map reaches SetDERPMap, an unchanged
// one does not; a changed HomeDERP() gives exactly one non-streaming map
// call carrying it (with the endpoints and disco key, since a map call
// replaces them); every later map call (stream reopen, endpoint change)
// carries the current home region.
func TestDW_4_5_DERPMapAndHomeReport(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		dm := derpMap(900)
		p := withPaths(h, &dm)
		hp := peer(2)
		hp.HomeDERP = 900
		h.peers = []wire.Node{hp}
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		if r := h.lastStreamReq(); r.HomeDERP != 0 {
			t.Fatalf("stream opened with home %d before any DERP map", r.HomeDERP)
		}
		once := h.onceReqs()
		if p.setCount() != 1 || len(once) != 1 || once[0].HomeDERP != 900 || !slices.Equal(once[0].Endpoints, h.eps) || once[0].DiscoKey != selfDisc {
			t.Fatalf("%d SetDERPMap, one-shot calls %+v", p.setCount(), once)
		}
		if got := h.lastDP().Peers[0].HomeDERP; got != 900 {
			t.Fatalf("peer's home region %d reached the data plane config", got)
		}
		if !strings.Contains(h.logText(), "home DERP region 900 reported") {
			t.Fatal(h.logText())
		}
		// The same map again: nothing.
		h.send(push{nm: &wire.MapResponse{Self: netmap().Self, Peers: h.peers, DERPMap: derpMap(900)}})
		if p.setCount() != 1 || len(h.onceReqs()) != 1 {
			t.Fatalf("unchanged map: %d SetDERPMap, %d one-shot calls", p.setCount(), len(h.onceReqs()))
		}
		// A new map moves the home region: one SetDERPMap, one report.
		h.send(push{nm: &wire.MapResponse{Self: netmap().Self, Peers: h.peers, DERPMap: derpMap(901)}})
		if once := h.onceReqs(); p.setCount() != 2 || len(once) != 2 || once[1].HomeDERP != 901 {
			t.Fatalf("moved home: %d SetDERPMap, one-shot calls %+v", p.setCount(), once)
		}
		// A changed map that keeps the home region: SetDERPMap, no report.
		h.send(push{nm: &wire.MapResponse{Self: netmap().Self, Peers: h.peers, DERPMap: derpMap(900, 901)}})
		if p.setCount() != 3 || len(h.onceReqs()) != 2 {
			t.Fatalf("same home: %d SetDERPMap, %d one-shot calls", p.setCount(), len(h.onceReqs()))
		}
		// A reconnect opens the stream with the home region and, its
		// netmap's map unchanged, calls neither.
		dm = derpMap(900, 901)
		h.send(push{err: errors.New("server restarted")})
		h.advanceWait()
		if r := h.lastStreamReq(); r.HomeDERP != 901 || p.setCount() != 3 || len(h.onceReqs()) != 2 {
			t.Fatalf("reconnect: stream home %d, %d SetDERPMap, %d one-shot calls", r.HomeDERP, p.setCount(), len(h.onceReqs()))
		}
		// An endpoint change carries the home region too.
		if err := h.b.SetListenPort(t.Context(), 4242); err != nil {
			t.Fatal(err)
		}
		if once := h.onceReqs(); len(once) != 3 || once[2].HomeDERP != 901 {
			t.Fatalf("endpoint change %+v", once)
		}
	})
}

// A home report the server refuses as not authorized is terminal, as on
// any map call.
func TestHomeReportNotAuthorizedIsTerminal(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		h.deletedOnProbe() // the node was deleted: the expiry probe is refused
		dm := derpMap(900)
		withPaths(h, &dm)
		h.onceErr = func(context.Context, wire.MapRequest) error { return ErrNotAuthorized }
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		if s := h.b.Status(); s.BackendState != localapi.StateNeedsAuthKey {
			t.Fatalf("status %+v", s)
		}
		maps := h.mapCount()
		h.advance(retryMax)
		if h.mapCount() != maps {
			t.Fatal("retried after the refusal")
		}
	})
}

// A home report that fails otherwise ends the stream; the reopened
// stream carries the home region, so it is not reported again. Listing
// the endpoints for the report can fail the same way.
func TestHomeReportErrorReopensStream(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		dm := wire.DERPMap{}
		p := withPaths(h, &dm)
		fail := true
		h.onceErr = func(context.Context, wire.MapRequest) error {
			if fail {
				fail = false
				return errors.New("boom")
			}
			return nil
		}
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		if len(h.onceReqs()) != 0 || p.setCount() != 1 {
			t.Fatalf("no home yet: %d one-shot calls, %d SetDERPMap", len(h.onceReqs()), p.setCount())
		}
		h.set(func() { h.epsErr = errors.New("no interfaces") })
		h.send(push{nm: &wire.MapResponse{Self: netmap().Self, DERPMap: derpMap(900)}})
		if s := h.b.Status(); !strings.Contains(s.LastError, "listing local endpoints: no interfaces") {
			t.Fatalf("status %+v", s)
		}
		h.set(func() { h.epsErr = nil })
		dm = derpMap(900)
		h.advanceWait() // the reopened stream carries 900: nothing to report
		if r := h.lastStreamReq(); r.HomeDERP != 900 || len(h.onceReqs()) != 0 {
			t.Fatalf("reopen: home %d, one-shot %+v", r.HomeDERP, h.onceReqs())
		}
		// Another region: the report fails once, the stream ends and
		// reopens with it.
		h.send(push{nm: &wire.MapResponse{Self: netmap().Self, DERPMap: derpMap(800)}})
		if s := h.b.Status(); !strings.Contains(s.LastError, "reporting home DERP region 800: boom") {
			t.Fatalf("status %+v", s)
		}
		dm = derpMap(800)
		h.advanceWait()
		if r := h.lastStreamReq(); r.HomeDERP != 800 || len(h.onceReqs()) != 1 || h.b.Status().LastError != "" {
			t.Fatalf("reopen: home %d, one-shot %+v, %+v", r.HomeDERP, h.onceReqs(), h.b.Status())
		}
	})
}

// A home report runs inside the stream's netmap callback, so the stream
// is not read meanwhile (the control client waits out rate limits, up to
// about 3 min). It runs on the attempt's context, which the stream
// watchdog cancels: a report that outlasts StreamTimeout ends the stream
// like a dead one, and the reopened stream carries the home region, so
// the worst case is one reopen.
func TestHomeReportBoundedByStreamWatchdog(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		dm := derpMap(900)
		withPaths(h, &dm)
		var block atomic.Bool
		block.Store(true)
		h.onceErr = func(ctx context.Context, _ wire.MapRequest) error {
			if block.Load() {
				<-ctx.Done() // a report stuck in rate-limit waits
				return ctx.Err()
			}
			return nil
		}
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		if n := len(h.onceReqs()); n != 1 || h.mapCount() != 2 {
			t.Fatalf("%d one-shot calls, %d map calls", n, h.mapCount())
		}
		h.advance(StreamTimeout - time.Second)
		if s := h.b.Status(); s.LastError != "" || s.BackendState != localapi.StateRunning {
			t.Fatalf("status while the report waits %+v", s)
		}
		h.advance(time.Second)
		if s := h.b.Status(); !strings.Contains(s.LastError, "no sign of life") || !strings.Contains(s.LastError, "reporting home DERP region 900") {
			t.Fatalf("status after StreamTimeout %+v", s)
		}
		block.Store(false)
		h.advanceWait()
		if r := h.lastStreamReq(); r.HomeDERP != 900 || len(h.onceReqs()) != 1 || h.b.Status().LastError != "" {
			t.Fatalf("reopen: home %d, one-shot %+v, %+v", r.HomeDERP, h.onceReqs(), h.b.Status())
		}
	})
}

// Status shows each peer's current path from Paths; a peer Paths does
// not list has none.
func TestStatusShowsPaths(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		dm := wire.DERPMap{}
		p := withPaths(h, &dm)
		h.peers = []wire.Node{peer(2), peer(3)}
		p.status = []PeerPath{{NodeKey: nodeKey(2), Kind: PathDERP, Region: 900, Latency: 1234 * time.Microsecond}, {NodeKey: nodeKey(9), Kind: PathDirect}}
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		ps := h.b.Status().Peers
		if ps[0].Path != (localapi.PeerPath{Kind: localapi.PathDERP, Region: 900, LatencyMS: 1.2}) || ps[1].Path != (localapi.PeerPath{}) {
			t.Fatalf("paths %+v", ps)
		}
	})
}
