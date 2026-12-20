package core

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// fakeLinks is a LinkMonitor the test feeds.
type fakeLinks struct{ ch chan LinkChange }

func (f *fakeLinks) Changes() <-chan LinkChange { return f.ch }

// withLinks gives h's Backend a fake Paths and a fake LinkMonitor.
func withLinks(h *harness) (*fakePaths, *fakeLinks) {
	dm := derpMap()
	p := withPaths(h, &dm)
	l := &fakeLinks{ch: make(chan LinkChange)}
	d := h.b.d
	d.Links = l
	h.b = NewBackend(d)
	return p, l
}

// link delivers lc and lets the loop run.
func (l *fakeLinks) link(lc LinkChange) {
	l.ch <- lc
	synctest.Wait()
}

func streamOpens(h *harness) int {
	return get(h, func() int {
		n := 0
		for _, r := range h.reqs {
			if r.Stream {
				n++
			}
		}
		return n
	})
}

// DW-6.7 (core): the monitor's first state is the baseline (logged, no
// rebind); every later link change rebinds Paths with its addresses; a
// change whose addresses do not hold the open stream's local address
// restarts the stream at once (no backoff wait, no LastError) and it
// resyncs; one that holds it does not; a repeated change, or one that
// differs only inside the overlay (the tunnel coming up), is ignored; a
// Rebind error is logged.
func TestDW_6_7_LinkChangeRestartsStream(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		paths, links := withLinks(h)
		h.set(func() { h.streamAt = ap("192.0.2.1:50000") })
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		links.link(LinkChange{DefaultInterface: "eth0", Addrs: pfxs("192.0.2.1/24")})
		if got := paths.rebindCalls(); len(got) != 0 || !strings.Contains(h.logText(), `network: default interface "eth0", addresses [192.0.2.1/24]`) {
			t.Fatalf("baseline: rebinds %v, logs:\n%s", got, h.logText())
		}
		lan := pfxs("192.0.2.1/24", "127.0.0.1/8")
		links.link(LinkChange{DefaultInterface: "eth0", Addrs: lan})
		if got := paths.rebindCalls(); len(got) != 1 || !slices.Equal(got[0], lan) {
			t.Fatalf("rebinds %v", got)
		}
		if n := streamOpens(h); n != 1 {
			t.Fatalf("stream reopened although its address is kept: %d opens", n)
		}
		// The tunnel's own address appears: no network change.
		links.link(LinkChange{DefaultInterface: "eth0", Addrs: append(pfxs("100.64.0.1/32"), lan...)})
		links.link(LinkChange{DefaultInterface: "eth0", Addrs: lan})
		if got := paths.rebindCalls(); len(got) != 1 {
			t.Fatalf("rebinds after no-op changes: %v", got)
		}
		// The stream's address goes away: reopened at once.
		waits := len(h.clk.waits())
		paths.mu.Lock()
		paths.rebindErr = errors.New("no socket")
		paths.mu.Unlock()
		h.set(func() { h.streamAt = ap("198.51.100.5:50001") })
		links.link(LinkChange{DefaultInterface: "wlan0", Addrs: pfxs("198.51.100.5/24")})
		if n := streamOpens(h); n != 2 {
			t.Fatalf("stream not reopened: %d opens", n)
		}
		if got := h.clk.waits()[waits:]; len(got) != 0 {
			t.Fatalf("backoff waits %v before the reopen", got)
		}
		st := h.b.Status()
		if st.BackendState != "Running" || st.LastError != "" {
			t.Fatalf("status %+v", st)
		}
		logs := h.logText()
		for _, want := range []string{`link change: default interface "wlan0", addresses [198.51.100.5/24]`,
			"rebinding after a link change: no socket", "reopening it"} {
			if !strings.Contains(logs, want) {
				t.Fatalf("logs lack %q:\n%s", want, logs)
			}
		}
		// The address of the reopened stream is kept: nothing more.
		links.link(LinkChange{DefaultInterface: "wlan0", Addrs: pfxs("198.51.100.5/24", "198.51.100.6/24")})
		if n := streamOpens(h); n != 2 {
			t.Fatalf("%d opens", n)
		}
	})
}

// A link change before registration (no client) or while no stream is
// open only rebinds; one whose stream address is unknown does not
// restart the stream.
func TestLinkChangeWithoutStream(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		paths, links := withLinks(h)
		block := make(chan struct{})
		h.register = func(ctx context.Context, _ wire.RegisterRequest) (wire.RegisterResponse, error) {
			select {
			case <-block:
			case <-ctx.Done():
				return wire.RegisterResponse{}, ctx.Err()
			}
			return wire.RegisterResponse{NodeID: 7, Addresses: selfAddr, Authorized: true}, nil
		}
		done := make(chan error, 1)
		go func() { done <- h.b.Up(context.Background(), Prefs{ServerURL: "http://s", AuthKey: "k"}) }()
		synctest.Wait()
		links.link(LinkChange{Addrs: pfxs("192.0.2.0/24")}) // the baseline
		links.link(LinkChange{Addrs: pfxs("192.0.2.1/24")})
		close(block)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		links.link(LinkChange{Addrs: pfxs("192.0.2.2/24")}) // stream address unknown (streamAt unset)
		if got := paths.rebindCalls(); len(got) != 2 || streamOpens(h) != 1 {
			t.Fatalf("rebinds %v, %d opens", got, streamOpens(h))
		}
	})
}

// With a nil LinkMonitor, or one whose channel is nil, nothing watches
// links: no rebind ever happens.
func TestNilLinkMonitor(t *testing.T) {
	for _, tc := range []struct {
		name  string
		links LinkMonitor
	}{{"nil monitor", nil}, {"nil channel", &fakeLinks{}}} {
		t.Run(tc.name, func(t *testing.T) {
			bubble(t, 1, func(t *testing.T, h *harness) {
				dm := derpMap()
				paths := withPaths(h, &dm)
				d := h.b.d
				d.Links = tc.links
				h.b = NewBackend(d)
				if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if got := paths.rebindCalls(); len(got) != 0 {
					t.Fatalf("rebinds %v", got)
				}
			})
		})
	}
}

// hostAddrs drops overlay and own addresses and sorts the rest.
func TestHostAddrs(t *testing.T) {
	b := NewBackend(BackendDeps{})
	b.desired = Desired{Addresses: pfxs("100.64.0.1/32"), OverlayPrefixes: pfxs("fd00::/48")}
	got := b.hostAddrs(pfxs("192.0.2.9/24", "100.64.0.1/32", "fd00::5/128", "10.0.0.1/8"))
	if !slices.Equal(got, pfxs("10.0.0.1/8", "192.0.2.9/24")) {
		t.Fatalf("host addrs %v", got)
	}
	if !hasAddr(pfxs("192.0.2.9/24"), netip.MustParseAddr("::ffff:192.0.2.9")) || hasAddr(pfxs("192.0.2.9/24"), netip.MustParseAddr("192.0.2.10")) {
		t.Fatal("hasAddr")
	}
}

// LinkProcessed advances to lc.Seq once watchLinks has finished handling it.
func TestLinkProcessedSequence(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		_, links := withLinks(h)
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		links.link(LinkChange{DefaultInterface: "en0", Addrs: pfxs("192.0.2.1/24"), Seq: 0})
		if got := h.b.LinkProcessed(); got != 0 {
			t.Fatalf("after baseline LinkProcessed = %d, want 0", got)
		}
		links.link(LinkChange{DefaultInterface: "pdp_ip0", Addrs: pfxs("198.51.100.1/24"), Seq: 1})
		if got := h.b.LinkProcessed(); got != 1 {
			t.Fatalf("after change LinkProcessed = %d, want 1", got)
		}
		links.link(LinkChange{DefaultInterface: "pdp_ip0", Addrs: pfxs("198.51.100.1/24"), Seq: 2})
		if got := h.b.LinkProcessed(); got != 2 {
			t.Fatalf("after unchanged seq LinkProcessed = %d, want 2", got)
		}
	})
}

// BringUpStoredAtStart brings up stored addresses before control is reached
// (so iOS Connect on Demand doesn't loop while offline), skips when the
// pinned server key is being replaced, and logs (without failing start) if
// the router apply fails.
func TestBringUpStoredAtStart(t *testing.T) {
	t.Run("brings up stored addresses while server unreachable", func(t *testing.T) {
		bubble(t, 1, func(t *testing.T, h *harness) {
			d := h.b.d
			d.BringUpStoredAtStart = true
			h.b = NewBackend(d)
			h.st = State{
				ServerURL: "http://s",
				ServerKey: h.serverKey,
				NodeID:    7,
				Addresses: selfAddr,
			}
			block := make(chan struct{})
			h.register = func(ctx context.Context, _ wire.RegisterRequest) (wire.RegisterResponse, error) {
				select {
				case <-block:
				case <-ctx.Done():
					return wire.RegisterResponse{}, ctx.Err()
				}
				return wire.RegisterResponse{NodeID: 7, Addresses: selfAddr, Authorized: true}, nil
			}
			done := make(chan error, 1)
			go func() { done <- h.b.Up(context.Background(), Prefs{ServerURL: "http://s"}) }()
			synctest.Wait()
			// Before registration completes, stored addresses are already applied.
			if len(h.dpCalls) == 0 || !slices.Equal(h.dpCalls[len(h.dpCalls)-1].Addresses, selfAddr) {
				t.Fatalf("data plane calls while offline = %+v, want %v", h.dpCalls, selfAddr)
			}
			close(block)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("skips when replacing server key and logs apply failure", func(t *testing.T) {
		bubble(t, 1, func(t *testing.T, h *harness) {
			d := h.b.d
			d.BringUpStoredAtStart = true
			h.b = NewBackend(d)
			h.st = State{
				ServerURL: "http://s",
				ServerKey: h.serverKey,
				NodeID:    7,
				Addresses: selfAddr,
			}
			// Replacing pinned key: must NOT apply stored addresses before control.
			block := make(chan struct{})
			h.register = func(ctx context.Context, _ wire.RegisterRequest) (wire.RegisterResponse, error) {
				select {
				case <-block:
				case <-ctx.Done():
					return wire.RegisterResponse{}, ctx.Err()
				}
				return wire.RegisterResponse{NodeID: 7, Addresses: selfAddr, Authorized: true}, nil
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- h.b.Up(ctx, Prefs{ServerURL: "http://s", ServerKey: pinQ}) }()
			synctest.Wait()
			if len(h.dpCalls) != 0 {
				t.Fatalf("applied stored addresses despite key change: %+v", h.dpCalls)
			}
			cancel()
			<-done
			close(block)

			// Apply error at start is logged and retried at registration.
			h.dpErr = errors.New("boom")
			ctx2, cancel2 := context.WithCancel(context.Background())
			done2 := make(chan error, 1)
			go func() { done2 <- h.b.Up(ctx2, Prefs{ServerURL: "http://s"}) }()
			synctest.Wait()
			cancel2()
			<-done2
			if !h.logs.Has("bringing up the stored addresses before connecting") {
				t.Fatalf("missing log: %v", h.logs.Lines())
			}
		})
	})
}
