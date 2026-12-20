package core

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// Plan 3 phase 7 rework, invariant 2 (third review, finding 6): a
// release never trusts the desired state. A fail-closed apply that failed
// at the router left the desired state without the exit node, though the
// router may hold part of it; up --exit-node "" then sets the router (and
// DNS) all the same, without the default routes, the tunnel kept.
func TestP3RW_ReleaseAfterAFailedFailClosed(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		x := newExitRig(h, false)
		h.serve(func() *wire.MapResponse { return exitNetmap(exitPeerNode(2)) })
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP}); err != nil {
			t.Fatal(err)
		}
		h.set(func() {
			h.register = func(context.Context, wire.RegisterRequest) (wire.RegisterResponse, error) {
				return wire.RegisterResponse{}, errors.New("server unreachable")
			}
			h.mapFn = func(context.Context) (*wire.MapResponse, error) { return nil, errors.New("server unreachable") }
			h.st.ExitNode, h.st.WantRunning = "p2", true // chosen and checked by an earlier run
		})
		x.router.err = errors.New("router busy")
		h.up(Prefs{}) // drop: unreachable; the fail-closed apply fails at the router
		x.router.err = nil
		n := len(x.router.calls)
		h.up(Prefs{ExitNode: str("")}) // drop: unreachable
		if len(x.router.calls) == n {
			t.Fatal("the dropped exit node was not released: the router was not set")
		}
		if rc := x.router.last(); hasDefault(rc.Routes) || len(rc.Addresses) == 0 {
			t.Fatalf("released to %+v", rc)
		}
		if x.lastExit().Active {
			t.Fatalf("exit DNS %+v", x.lastExit())
		}
		h.downAtEnd()
	})
}

// Invariant 2: Down sets the router and DNS again even when the last
// apply recorded the same config (it may have failed half way since).
func TestP3RW_DownSetsTheRouterAgain(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		x := newExitRig(h, false)
		h.serve(func() *wire.MapResponse { return exitNetmap(exitPeerNode(2)) })
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, ExitNode: str("p2")}); err != nil {
			t.Fatal(err)
		}
		h.downAtEnd()
		n, d := len(x.router.calls), len(x.dns.cfgs)
		h.downAtEnd()
		if len(x.router.calls) != n+1 || len(x.dns.cfgs) != d+1 || hasDefault(x.router.last().Routes) {
			t.Fatalf("a second Down: router %+v, dns %d -> %d", x.router.calls[n:], d, len(x.dns.cfgs))
		}
	})
}

// Rework F5: MagicDNS lost while the exit node is in use keeps the stored
// DNS address and suffix (a restart still captures DNS before control);
// no exit node clears them.
func TestP3RW_F5_ExitDNSKeptWhenMagicDNSIsLost(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		newExitRig(h, false)
		withDNS := true
		h.serve(func() *wire.MapResponse {
			nm := exitNetmap(exitPeerNode(2))
			if !withDNS {
				nm.DNS = nil
			}
			return nm
		})
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ServerKey: pinP, ExitNode: str("p2")}); err != nil {
			t.Fatal(err)
		}
		st := h.state()
		if !st.ExitDNSAddr.IsValid() || st.ExitDNSSuffix == "" {
			t.Fatalf("stored %+v", st)
		}
		withDNS = false
		nm := exitNetmap(exitPeerNode(2))
		nm.DNS = nil
		h.send(push{nm: nm})
		if got := h.state(); got.ExitDNSAddr != st.ExitDNSAddr || got.ExitDNSSuffix != st.ExitDNSSuffix {
			t.Fatalf("MagicDNS lost: stored %+v, want %v %q kept", got, st.ExitDNSAddr, st.ExitDNSSuffix)
		}
		if err := h.up(Prefs{ExitNode: str("")}); err != nil {
			t.Fatal(err)
		}
		if got := h.state(); got.ExitDNSAddr.IsValid() || got.ExitDNSSuffix != "" {
			t.Fatalf("no exit node: stored %+v", got)
		}
		h.downAtEnd()
	})
}

// Review round 3, minor 3: Down releases the exit node's routes and DNS
// before it reads the state, so a damaged state file still releases them
// (and the Down fails, naming the state).
func TestP3RW3_DownReleasesBeforeLoadingTheState(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		x := newExitRig(h, false)
		h.st = State{ServerURL: "http://s", ServerKey: pinP, NodeID: 7, Addresses: selfAddr, WantRunning: true, ExitNode: "p2"}
		h.loadErr = errors.New("state file damaged")
		err := h.b.Down(context.Background())
		if err == nil || !strings.Contains(err.Error(), "loading the state: state file damaged") {
			t.Fatalf("Down: %v", err)
		}
		if len(x.router.calls) != 1 || len(x.router.last().Routes)+len(x.router.last().Addresses) != 0 || len(x.dns.cfgs) != 1 || x.dns.cfgs[0] != nil {
			t.Fatalf("router %+v, dns %+v: not released", x.router.calls, x.dns.cfgs)
		}
		h.loadErr = nil
	})
}
