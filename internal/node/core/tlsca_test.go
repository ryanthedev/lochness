package core

import (
	"errors"
	"fmt"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"slices"
	"strings"
	"testing"
)

var (
	caA = []byte("-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n")
	caB = []byte("-----BEGIN CERTIFICATE-----\nB\n-----END CERTIFICATE-----\n")
)

func rootsEqual(a, b [][]byte) bool { return slices.EqualFunc(a, b, slices.Equal) }

// DW-2.6: Prefs.TLSCA reaches both ports before any call to the server,
// is saved with the registration and survives a restart: a later Up
// without one (a daemon restart, a plain `lochness up`) hands the stored
// CA to both ports again.
func TestP3_DW_2_6_TLSCAPersistsAcrossRestart(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		p := withPaths(h, &wire.DERPMap{})
		if err := h.up(Prefs{ServerURL: "https://server", AuthKey: "k", TLSCA: caA}); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(h.state().TLSCA, caA) {
			t.Fatalf("saved state %+v lacks the CA", h.state())
		}
		h.downAtEnd()
		// "Restart": a fresh Backend over the same state store and ports.
		d := h.b.d
		h.b = NewBackend(d)
		if err := h.up(Prefs{}); err != nil {
			t.Fatal(err)
		}
		h.downAtEnd()
		if want := [][]byte{caA, caA}; !rootsEqual(h.roots, want) || !rootsEqual(p.roots, want) {
			t.Fatalf("roots control %q paths %q, want %q twice", h.roots, p.roots, caA)
		}
		if !slices.Equal(h.state().TLSCA, caA) {
			t.Fatalf("state after restart %+v", h.state())
		}
	})
}

// A given CA replaces the stored one; a move to another server (with its
// key) drops the stored CA, so a move without one is back on the system
// roots (nil).
func TestTLSCAReplacedAndDroppedOnMove(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		h.st = State{ServerURL: "https://a", ServerKey: pinP, NodeID: 7, Addresses: selfAddr, TLSCA: caA}
		if err := h.up(Prefs{TLSCA: caB}); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(h.state().TLSCA, caB) {
			t.Fatalf("state %+v, want CA B", h.state())
		}
		if err := h.up(Prefs{ServerURL: "https://b", ServerKey: pinQ, AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		h.downAtEnd()
		if want := [][]byte{caB, nil}; !rootsEqual(h.roots, want) {
			t.Fatalf("roots %q, want B then nil", h.roots)
		}
		if h.state().TLSCA != nil {
			t.Fatalf("a move kept the old server's CA: %+v", h.state())
		}
	})
}

// A CA a port refuses fails Up before anything is fetched or started;
// the error names the port.
func TestTLSCARefusedFailsUp(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		h.rootsErr = errors.New("control: no certificate in the CA PEM")
		err := h.up(Prefs{ServerURL: "https://server", AuthKey: "k", TLSCA: []byte("x")})
		if err == nil || !strings.Contains(err.Error(), "backend: the TLS CA: control: no certificate") {
			t.Fatalf("Up = %v", err)
		}
		h.rootsErr = nil
		p := withPaths(h, &wire.DERPMap{})
		p.rootsErr = errors.New("connmgr: no certificate in the CA PEM")
		err = h.up(Prefs{ServerURL: "https://server", AuthKey: "k", TLSCA: []byte("x")})
		if err == nil || !strings.Contains(err.Error(), "backend: the TLS CA for DERP: connmgr:") {
			t.Fatalf("Up = %v", err)
		}
		if evs := h.eventList(); len(evs) != 0 || h.b.Status().BackendState != "Stopped" {
			t.Fatalf("a refused CA acted: %v %+v", evs, h.b.Status())
		}
	})
}

// p3p2 follow-up 7 (plan 3 row 30): SystemRoots drops the stored CA on the
// same server: both ports get the system roots (nil), the state no longer
// holds the CA, and a later plain Up (a restart) stays on the system roots.
func TestTLSCASystemRootsClearsStored(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		p := withPaths(h, &wire.DERPMap{})
		var logs []string
		logf := h.b.d.Logf
		h.b.d.Logf = func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)); logf(f, a...) }
		h.st = State{ServerURL: "https://a", ServerKey: pinP, NodeID: 7, Addresses: selfAddr, TLSCA: caA}
		if err := h.up(Prefs{SystemRoots: true}); err != nil {
			t.Fatal(err)
		}
		if st := h.state(); st.TLSCA != nil || st.NodeID != 7 || st.ServerURL != "https://a" {
			t.Fatalf("state %+v, want the same registration without a CA", st)
		}
		if !slices.ContainsFunc(logs, func(l string) bool { return strings.Contains(l, "trusting the system roots, not the stored TLS CA (") }) {
			t.Errorf("no log of the dropped CA: %q", logs)
		}
		h.downAtEnd()
		d := h.b.d
		h.b = NewBackend(d)
		if err := h.up(Prefs{}); err != nil {
			t.Fatal(err)
		}
		h.downAtEnd()
		if want := [][]byte{nil, nil}; !rootsEqual(h.roots, want) || !rootsEqual(p.roots, want) {
			t.Fatalf("roots control %q paths %q, want the system roots twice", h.roots, p.roots)
		}
	})
}

// SystemRoots with a TLSCA too is refused before anything is set or
// fetched; SystemRoots with nothing stored only sets the system roots.
func TestTLSCASystemRootsConflicts(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		err := h.up(Prefs{ServerURL: "https://server", AuthKey: "k", TLSCA: caA, SystemRoots: true})
		if err == nil || !strings.Contains(err.Error(), "a TLS CA and the system roots both asked for") {
			t.Fatalf("Up = %v", err)
		}
		if evs := h.eventList(); len(evs) != 0 || len(h.roots) != 0 {
			t.Fatalf("a refused Up acted: %v, roots %q", evs, h.roots)
		}
		if err := h.up(Prefs{ServerURL: "https://server", AuthKey: "k", SystemRoots: true}); err != nil {
			t.Fatal(err)
		}
		h.downAtEnd()
		if !rootsEqual(h.roots, [][]byte{nil}) || h.state().TLSCA != nil {
			t.Fatalf("roots %q, state %+v", h.roots, h.state())
		}
	})
}
