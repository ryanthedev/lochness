package core

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// since returns the events after the first n.
func (h *harness) since(n int) []string { return h.eventList()[n:] }

// DW-1.6: a stream that delivers nothing (no netmap, no keepalive) for
// StreamTimeout is taken as dead and reopened; every envelope, keepalives
// included, restarts that clock.
func TestDW_1_6_DeadStreamReconnects(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		h.advance(StreamTimeout - time.Second)
		h.send(push{nm: &wire.MapResponse{KeepAlive: true}})
		h.advance(StreamTimeout - time.Second)
		if h.mapCount() != 1 || h.b.Status().LastError != "" {
			t.Fatalf("reconnected although a keepalive came: %d maps, %+v", h.mapCount(), h.b.Status())
		}
		h.advance(time.Second)
		if s := h.b.Status(); !strings.Contains(s.LastError, "no sign of life for 1m58s") || s.BackendState != localapi.StateRunning {
			t.Fatalf("dead stream not noticed: %+v", s)
		}
		h.advanceWait()
		if h.mapCount() != 2 || h.b.Status().LastError != "" {
			t.Fatalf("not reopened: %d maps, %+v", h.mapCount(), h.b.Status())
		}
	})
}

// DW-1.6: after a server restart (every stream breaks at once) two nodes'
// first reconnect delays differ by jitter, and both resync.
func TestDW_1_6_RestartJitterAndResync(t *testing.T) {
	var waits []time.Duration
	for _, seed := range []uint64{1, 2} {
		bubble(t, seed, func(t *testing.T, h *harness) {
			h.peers = []wire.Node{peer(2)}
			if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
				t.Fatal(err)
			}
			h.send(push{err: errors.New("server restarted")})
			w := h.lastWait()
			if w < retryBase || w > retryBase+retryBase/4 {
				t.Fatalf("first reconnect after %v", w)
			}
			waits = append(waits, w)
			h.set(func() { h.peers = []wire.Node{peer(2), peer(3)} }) // the new server's snapshot
			h.advanceWait()
			if s := h.b.Status(); s.BackendState != localapi.StateRunning || len(s.Peers) != 2 || len(h.lastDP().Peers) != 2 {
				t.Fatalf("not resynced: %+v", s)
			}
		})
	}
	if waits[0] == waits[1] {
		t.Fatalf("both nodes wait %v: no jitter", waits[0])
	}
}

// DW-1.11: every reconnect runs plan 1's Up order: Reconciler.Apply with
// the own addresses and the peers last applied (kept), then
// LocalEndpoints, then the map stream. The data plane is made dirty so
// the reconcile shows as a DataPlane call.
func TestDW_1_11_ReconnectOrder(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		h.peers = []wire.Node{peer(2)}
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		h.set(func() { h.dpErr = errors.New("boom") })
		h.send(push{nm: netmap(peer(2), peer(3))}) // refused: the stream ends, the data plane is dirty
		h.set(func() { h.dpErr = nil })
		n := len(h.eventList())
		h.advanceWait()
		// The netmap the stream then brings equals what was just applied,
		// so it makes no further DataPlane call.
		want := []string{"apply 2 addr 1 peer", "endpoints", "map [192.0.2.1:41641]"}
		if got := h.since(n); !slices.Equal(got, want) {
			t.Fatalf("reconnect calls:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	})
}

// DW-1.11: a reconnect whose netmap did not change touches the data plane
// not at all, so no peer is removed and peer sessions survive.
func TestDW_1_11_UnchangedReconnectKeepsPeers(t *testing.T) {
	bubble(t, 3, func(t *testing.T, h *harness) {
		h.peers = []wire.Node{peer(2), peer(3)}
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		applies := h.dpCount()
		for range 3 {
			h.send(push{err: errors.New("server restarted")})
			h.advanceWait()
		}
		if h.dpCount() != applies || h.mapCount() != 4 {
			t.Fatalf("%d data plane calls (want %d), %d maps", h.dpCount(), applies, h.mapCount())
		}
	})
}

// DW-1.5 (node half): a stream refused at the server's stream cap is a
// plain error, retried with the growing jittered backoff until a slot is
// free.
func TestDW_1_5_StreamLimitRetries(t *testing.T) {
	bubble(t, 2, func(t *testing.T, h *harness) {
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		limited := errors.New(`control: the server refused the map request: "stream limit"`)
		h.set(func() { h.mapFn = func(context.Context) (*wire.MapResponse, error) { return nil, limited } })
		h.send(push{err: errors.New("dropped")})
		var waits []time.Duration
		for range 3 {
			waits = append(waits, h.advanceWait())
		}
		if !(waits[0] < waits[1] && waits[1] < waits[2]) || !strings.Contains(h.b.Status().LastError, "stream limit") {
			t.Fatalf("waits %v, status %+v", waits, h.b.Status())
		}
		h.set(func() {
			h.mapFn = func(context.Context) (*wire.MapResponse, error) { return netmap(), nil }
		})
		h.advanceWait()
		if s := h.b.Status(); s.LastError != "" || s.BackendState != localapi.StateRunning {
			t.Fatalf("status %+v", s)
		}
	})
}

// SetListenPort before Up only records the port; while up it applies the
// port (kept by later netmaps) and reports the new endpoints with a
// one-shot map call. Its failures are returned.
func TestSetListenPort(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		if err := h.b.SetListenPort(context.Background(), 4000); err != nil || h.dpCount() != 0 {
			t.Fatalf("before Up: %v, %d applies", err, h.dpCount())
		}
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		if p := h.lastDP().ListenPort; p != 4000 {
			t.Fatalf("Up applied port %d", p)
		}
		h.set(func() { h.eps = eps("192.0.2.1:5000") })
		n := len(h.eventList())
		if err := h.b.SetListenPort(context.Background(), 5000); err != nil {
			t.Fatal(err)
		}
		if got := h.since(n); !slices.Equal(got, []string{"apply 2 addr 0 peer", "endpoints", "map-once [192.0.2.1:5000]"}) {
			t.Fatalf("calls %q", got)
		}
		h.send(push{nm: netmap(peer(2))})
		if d := h.lastDP(); d.ListenPort != 5000 || len(d.Peers) != 1 {
			t.Fatalf("a push dropped the port: %+v", d)
		}
		boom := errors.New("boom")
		for i, c := range []struct {
			name string
			f    func()
		}{
			{"apply", func() { h.dpErr = boom }},
			{"endpoints", func() { h.epsErr = boom }},
			{"map", func() { h.mapFn = func(context.Context) (*wire.MapResponse, error) { return nil, boom } }},
		} {
			name := c.name
			h.set(c.f)
			if err := h.b.SetListenPort(context.Background(), uint16(6000+i)); err == nil || !strings.Contains(err.Error(), "boom") {
				t.Fatalf("%s failing: %v", name, err)
			}
			h.set(func() {
				h.dpErr, h.epsErr = nil, nil
				h.mapFn = func(context.Context) (*wire.MapResponse, error) { return netmap(peer(2)), nil }
			})
		}
	})
}

func eps(s ...string) []netip.AddrPort {
	var out []netip.AddrPort
	for _, e := range s {
		out = append(out, ap(e))
	}
	return out
}

// A reconnect whose first apply fails (the data plane stays dirty and
// keeps failing) reports the error and backs off; a stream that ends
// without an error is still an ended stream.
func TestReconnectApplyFailsAndCleanEnd(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		h.send(push{clean: true})
		if s := h.b.Status(); !strings.Contains(s.LastError, "map stream: the server ended it") {
			t.Fatalf("status %+v", s)
		}
		h.advanceWait()
		h.set(func() { h.dpErr = errors.New("boom") })
		h.send(push{nm: netmap(peer(2))})
		maps := h.mapCount()
		h.advanceWait()
		if s := h.b.Status(); !strings.Contains(s.LastError, "data plane: boom") || h.mapCount() != maps {
			t.Fatalf("status %+v, maps %d (want %d: no Map before the apply works)", s, h.mapCount(), maps)
		}
		h.set(func() { h.dpErr = nil })
	})
}
