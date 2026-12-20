package core

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// failClosedRig is an exitRig whose Backend has RefusedExitFailsClosed
// (the iOS bridge).
func failClosedRig(h *harness) *exitRig {
	x := newExitRig(h, false)
	d := h.b.d
	d.RefusedExitFailsClosed = true
	h.b = NewBackend(d)
	return x
}

// Plan 4 row 89 (lead ruling), core: with RefusedExitFailsClosed and no
// exit node stored, a new exit node the first netmap refuses (MagicDNS
// off, or no such offer) is used anyway: Up reports the refusal, the node
// is Running, the default routes are in the router with no peer holding
// them (blackholed), DNS is captured (exit DNS active, no Via), the
// status warns that internet traffic is dropped, and the choice is saved.
func TestP4_Row89_RefusedExitFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name string
		nm   func() *wire.MapResponse
		want error
	}{
		{"MagicDNS off", func() *wire.MapResponse { nm := exitNetmap(exitPeerNode(2)); nm.DNS = nil; return nm }, ErrExitNodeNoMagicDNS},
		{"no such offer", func() *wire.MapResponse { return exitNetmap(exitPeerNode(2)) }, ErrExitNodeUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bubble(t, 1, func(t *testing.T, h *harness) {
				x := failClosedRig(h)
				h.serve(tc.nm)
				err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, ExitNode: str("p9")})
				if !errors.Is(err, tc.want) || !errors.As(err, new(ExitBlockedError)) {
					t.Fatalf("up: %v, want a blocked %v", err, tc.want)
				}
				if s := h.b.Status(); s.BackendState != "Running" || len(s.Warnings) != 1 || !strings.Contains(s.Warnings[0], "exit node p9") ||
					!strings.Contains(s.Warnings[0], "dropped") {
					t.Fatalf("status %s, warnings %q", s.BackendState, s.Warnings)
				}
				if rs := x.router.last().Routes; !hasDefault(rs) {
					t.Fatalf("router routes %v: want the default routes (fail closed)", rs)
				}
				for _, p := range h.lastPeers() {
					if hasDefault(p.AllowedIPs) {
						t.Fatalf("peer %+v holds a default route: %v", p, p.AllowedIPs)
					}
				}
				if e := x.lastExit(); !e.Active || e.Via.IsValid() {
					t.Fatalf("exit DNS %+v: want captured with no Via", e)
				}
				if st := h.state(); st.ExitNode != "p9" {
					t.Fatalf("stored exit node %q, want the refused choice", st.ExitNode)
				}
				if !strings.Contains(h.logText(), "internet traffic is dropped (fail closed)") {
					t.Fatalf("logs %s", h.logText())
				}
			})
		})
	}
}

// Row 89: the refused choice saved, a restart that sends it again (the
// app always sends exit_node) fails closed before control is reached,
// with the server unreachable: the default routes go in at once and the
// stored MagicDNS address captures every name.
func TestP4_Row89_RefusedExitRestartFailsClosed(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		x := failClosedRig(h)
		svc := netip.MustParseAddr("100.127.255.254")
		h.st = State{ServerURL: "http://s", ServerKey: pinP, NodeID: 7, Addresses: selfAddr, WantRunning: true, ExitNode: "p9", ExitDNSAddr: svc, ExitDNSSuffix: "lochness.internal"}
		h.set(func() {
			h.register = func(context.Context, wire.RegisterRequest) (wire.RegisterResponse, error) {
				return wire.RegisterResponse{}, errors.New("server unreachable")
			}
		})
		if err := h.up(Prefs{ExitNode: str("p9")}); err == nil {
			t.Fatal("up reached an unreachable server")
		}
		if rc := x.router.last(); !hasDefault(rc.Routes) || len(x.dns.cfgs) == 0 || x.dns.cfgs[0] == nil || x.dns.cfgs[0].ServiceAddr != svc || !x.dns.exit[0].Active {
			t.Fatalf("before control: router %+v, dns %+v %+v", rc, x.dns.cfgs, x.dns.exit)
		}
	})
}

// Row 89: a stored, still-valid exit node keeps being used when a new
// choice is refused, with RefusedExitFailsClosed too (nothing blocked,
// the store unchanged); a failed save of a refused choice fails that
// netmap and the next one saves it.
func TestP4_Row89_StoredExitKeptAndSaveRetried(t *testing.T) {
	t.Run("stored kept", func(t *testing.T) {
		bubble(t, 1, func(t *testing.T, h *harness) {
			failClosedRig(h)
			h.serve(func() *wire.MapResponse { return exitNetmap(exitPeerNode(2)) })
			if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, ExitNode: str("p2")}); err != nil {
				t.Fatal(err)
			}
			h.downAtEnd()
			h.b = NewBackend(h.b.d) // a new start: no netmap held
			if err := h.up(Prefs{ExitNode: str("p9")}); !errors.Is(err, ErrExitNodeUnknown) || errors.As(err, new(ExitBlockedError)) {
				t.Fatalf("up: %v, want a refusal that is not blocked", err)
			}
			if st := h.state(); st.ExitNode != "p2" {
				t.Fatalf("stored %q, want p2 kept", st.ExitNode)
			}
			if ws := h.b.Status().Warnings; len(ws) != 0 || !hasDefault(h.lastPeers()[0].AllowedIPs) {
				t.Fatalf("warnings %q, exit peer %v: want p2 in use", ws, h.lastPeers()[0].AllowedIPs)
			}
		})
	})
	t.Run("save retried", func(t *testing.T) {
		bubble(t, 1, func(t *testing.T, h *harness) {
			failClosedRig(h)
			opens := 0
			h.serve(func() *wire.MapResponse {
				h.mu.Lock()
				if opens++; opens == 1 {
					h.saveErr = errors.New("disk full")
				} else {
					h.saveErr = nil
				}
				h.mu.Unlock()
				return exitNetmap(exitPeerNode(2))
			})
			h.b.Up(context.Background(), Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, ExitNode: str("p9")}) // drop: the first attempt fails on the save, the retry is what counts
			synctest.Wait()
			h.advance(h.lastWait())
			if st := h.state(); st.ExitNode != "p9" {
				t.Fatalf("state %+v", st)
			}
			if !strings.Contains(h.logText(), "saving the exit node choice: disk full") {
				t.Fatalf("logs %s", h.logText())
			}
		})
	})
}

// Row 89: "stored" is not "still valid": a refused choice saved before
// (or a stored exit node now gone) is no fallback, so a second refused
// pick blocks too and is the one saved. A refusal whose save failed is
// dropped when the retry's netmap accepts the choice: it is saved and no
// warning stays (Up reports the first attempt: the failed save).
func TestP4_Row89_StoredButInvalidBlocks(t *testing.T) {
	t.Run("stored refused", func(t *testing.T) {
		bubble(t, 1, func(t *testing.T, h *harness) {
			x := failClosedRig(h)
			h.st = State{ServerURL: "http://s", ServerKey: pinP, NodeID: 7, Addresses: selfAddr, ExitNode: "pa"}
			h.serve(func() *wire.MapResponse { return exitNetmap(exitPeerNode(2)) })
			err := h.up(Prefs{ExitNode: str("pb")})
			if !errors.Is(err, ErrExitNodeUnknown) || !errors.As(err, new(ExitBlockedError)) {
				t.Fatalf("up: %v, want blocked", err)
			}
			if st := h.state(); st.ExitNode != "pb" || !hasDefault(x.router.last().Routes) {
				t.Fatalf("stored %q, routes %v", st.ExitNode, x.router.last().Routes)
			}
		})
	})
	t.Run("accepted after a failed save", func(t *testing.T) {
		bubble(t, 1, func(t *testing.T, h *harness) {
			failClosedRig(h)
			opens := 0
			h.serve(func() *wire.MapResponse {
				h.mu.Lock()
				defer h.mu.Unlock()
				if opens++; opens == 1 {
					h.saveErr = errors.New("disk full")
					return exitNetmap()
				}
				h.saveErr = nil
				return exitNetmap(exitPeerNode(2))
			})
			first := make(chan error, 1)
			go func() { first <- h.b.Up(context.Background(), Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, ExitNode: str("p2")}) }()
			synctest.Wait()
			h.advance(h.lastWait())
			if err := <-first; !strings.Contains(fmt.Sprint(err), "disk full") {
				t.Fatalf("up: %v", err)
			}
			if st, ws := h.state(), h.b.Status().Warnings; st.ExitNode != "p2" || len(ws) != 0 {
				t.Fatalf("stored %q, warnings %q", st.ExitNode, ws)
			}
		})
	})
}
