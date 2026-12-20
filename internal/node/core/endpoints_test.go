package core

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// signal is a non-blocking, coalesced change signal, as connmgr sends;
// it then lets the watcher arm its debounce timer.
func (h *harness) signal() {
	select {
	case h.changes <- struct{}{}:
	default:
	}
	synctest.Wait()
}

// changing gives h's EndpointSource a change channel.
func changing(h *harness) {
	h.changes = make(chan struct{}, 1)
}

// DW-5.5: the node's only trigger is the EndpointSource's Changes: a
// burst of signals within the debounce window makes one non-streaming
// map call with the new endpoints and the home region; a signal with
// nothing new makes none.
func TestDW_5_5_ChangesDebounced(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		changing(h)
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		if n := len(h.onceReqs()); n != 0 {
			t.Fatalf("%d one-shot calls after up", n)
		}
		mapped := ap("203.0.113.7:61000")
		h.set(func() { h.eps = []netip.AddrPort{mapped, ap("192.0.2.1:41641")} })
		for range 4 { // a burst inside the window
			h.signal()
			h.advance(endpointDebounce / 5)
		}
		if n := len(h.onceReqs()); n != 0 {
			t.Fatalf("%d calls before the window ended", n)
		}
		h.advance(endpointDebounce)
		once := h.onceReqs()
		if len(once) != 1 || !slices.Equal(once[0].Endpoints, h.eps) || once[0].DiscoKey != selfDisc {
			t.Fatalf("one-shot calls %+v", once)
		}
		if !strings.Contains(h.logText(), "endpoints [203.0.113.7:61000 192.0.2.1:41641] reported") {
			t.Fatal(h.logText())
		}
		// Nothing new: no call.
		h.signal()
		h.advance(2 * endpointDebounce)
		if n := len(h.onceReqs()); n != 1 {
			t.Fatalf("%d one-shot calls after an empty change", n)
		}
		// A reopened stream carries the endpoints; signals still work.
		h.send(push{err: errors.New("server restarted")})
		h.advance(2 * time.Second) // the retry wait (1 s plus jitter)
		if r := h.lastStreamReq(); !slices.Equal(r.Endpoints, h.eps) {
			t.Fatalf("reopened with %v", r.Endpoints)
		}
		h.set(func() { h.eps = []netip.AddrPort{ap("192.0.2.1:41641")} })
		h.signal()
		h.advance(endpointDebounce)
		if once := h.onceReqs(); len(once) != 2 || !slices.Equal(once[1].Endpoints, h.eps) {
			t.Fatalf("one-shot calls %+v", once)
		}
	})
}

// A home region change is reported once: by the netmap's home report,
// and the change signal that follows finds nothing new.
func TestHomeChangeReportedOnce(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		changing(h)
		dm := derpMap(900)
		withPaths(h, &dm)
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		h.signal()
		h.advance(endpointDebounce)
		if once := h.onceReqs(); len(once) != 1 || once[0].HomeDERP != 900 {
			t.Fatalf("one-shot calls %+v", once)
		}
	})
}

// A failed change report ends the stream; the reopened stream carries
// the new endpoints. A failed endpoint listing does too. A report the
// server refuses as not authorized is terminal.
func TestChangeReportErrors(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		h.deletedOnProbe() // the node was deleted: the expiry probe is refused
		changing(h)
		fail := errors.New("boom")
		h.onceErr = func(context.Context, wire.MapRequest) error { return fail }
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		h.set(func() { h.eps = []netip.AddrPort{ap("203.0.113.7:61000")} })
		h.signal()
		h.advance(endpointDebounce)
		if s := h.b.Status(); !strings.Contains(s.LastError, "reporting endpoints [203.0.113.7:61000]: boom") {
			t.Fatalf("status %+v", s)
		}
		h.advance(2 * time.Second) // the retry wait (1 s plus jitter)
		if r := h.lastStreamReq(); !slices.Equal(r.Endpoints, h.eps) || h.b.Status().LastError != "" {
			t.Fatalf("reopen %v, %+v", r.Endpoints, h.b.Status())
		}
		h.set(func() { h.epsErr = errors.New("no interfaces") })
		h.signal()
		h.advance(endpointDebounce)
		if s := h.b.Status(); !strings.Contains(s.LastError, "listing local endpoints: no interfaces") {
			t.Fatalf("status %+v", s)
		}
		h.set(func() { h.epsErr = nil; h.eps = []netip.AddrPort{ap("203.0.113.8:61000")} })
		h.advance(2 * time.Second) // the retry wait (1 s plus jitter)
		fail = ErrNotAuthorized
		h.set(func() { h.eps = []netip.AddrPort{ap("203.0.113.9:61000")} })
		h.signal()
		h.advance(endpointDebounce)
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

// The watcher stops with its stream, whether it waits for a signal or
// inside the debounce window.
func TestChangeWatcherStopsWithStream(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		changing(h)
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		h.signal()
		h.advance(time.Millisecond) // inside the window
		h.send(push{err: errors.New("server restarted")})
		h.advance(2 * time.Second) // the retry wait (1 s plus jitter)
		h.set(func() { h.eps = []netip.AddrPort{ap("203.0.113.7:61000")} })
		h.advance(endpointDebounce)
		if n := len(h.onceReqs()); n != 0 {
			t.Fatalf("%d one-shot calls from a stopped watcher", n)
		}
	})
}
