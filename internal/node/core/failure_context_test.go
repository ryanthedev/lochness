package core

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// linesWith are the logged lines that contain sub.
func (h *harness) linesWith(sub string) []string {
	return slices.DeleteFunc(h.logs.Lines(), func(l string) bool { return !strings.Contains(l, sub) })
}

// DW-11.1: each retry line names the server and the attempt number, and
// the cause and the delay.
func TestP5_DW_11_1_RetryLineCountsAttempts(t *testing.T) {
	bubble(t, 3, func(t *testing.T, h *harness) {
		h.st = State{ServerURL: "http://server", ServerKey: pinP, NodeID: 7, Addresses: selfAddr}
		h.register = func(context.Context, wire.RegisterRequest) (wire.RegisterResponse, error) {
			return wire.RegisterResponse{}, errors.New("boom")
		}
		if err := h.up(Prefs{}); err == nil {
			t.Fatal("Up succeeded")
		}
		h.advanceWait()
		h.advanceWait()
		for i, want := range []string{
			"control http://server: attempt 1 failed: registering: boom; retrying in 1s",
			"control http://server: attempt 2 failed: registering: boom; retrying in 2s",
			"control http://server: attempt 3 failed: registering: boom; retrying in 4s",
		} {
			if got := h.linesWith("failed: "); len(got) != 3 || got[i] != want {
				t.Fatalf("retry lines %q, want line %d = %q", got, i, want)
			}
		}
		if s := h.b.Status(); s.LastError != "registering: boom" {
			t.Fatalf("LastError %q: the count belongs to the log line only", s.LastError)
		}
	})
}

// DW-11.1: the attempt count starts again at 1 after a netmap arrived.
func TestP5_DW_11_1_AttemptCountResetsAfterSuccess(t *testing.T) {
	bubble(t, 3, func(t *testing.T, h *harness) {
		h.st = State{ServerURL: "http://server", ServerKey: pinP, NodeID: 7, Addresses: selfAddr}
		fail := true
		h.register = func(context.Context, wire.RegisterRequest) (wire.RegisterResponse, error) {
			if fail {
				return wire.RegisterResponse{}, errors.New("boom")
			}
			return wire.RegisterResponse{NodeID: 7, Addresses: selfAddr, Authorized: true}, nil
		}
		h.up(Prefs{})
		h.advanceWait() // attempt 2 fails too
		h.set(func() { fail = false })
		h.advanceWait() // attempt 3 runs
		if s := h.b.Status(); s.BackendState != localapi.StateRunning {
			t.Fatalf("status %+v", s)
		}
		h.send(push{err: errors.New("stream cut")})
		got := h.linesWith("failed: ")
		if len(got) != 3 || !strings.HasPrefix(got[2], "control http://server: attempt 1 failed: ") || !strings.Contains(got[2], "stream cut") {
			t.Fatalf("retry lines %q, want the third to restart at attempt 1", got)
		}
	})
}

// DW-11.1: the key-change line carries the pinned-key retry's count.
func TestP5_DW_11_1_KeyChangeLineCountsAttempts(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		h.st = State{ServerURL: "http://server", ServerKey: pinP, NodeID: 7, Addresses: selfAddr, WantRunning: true}
		changed := ServerKeyChangedError{Pinned: pinP, Offered: pinQ}
		h.register = func(context.Context, wire.RegisterRequest) (wire.RegisterResponse, error) {
			return wire.RegisterResponse{}, changed
		}
		h.up(Prefs{})
		h.advanceWait()
		h.advanceWait()
		got := h.linesWith("retrying the pinned key in ")
		if len(got) != 3 {
			t.Fatalf("key-change lines %q", got)
		}
		for i, l := range got {
			if !strings.HasSuffix(l, fmt.Sprintf(" (attempt %d)", i+1)) || !strings.Contains(l, pinQ.String()) {
				t.Fatalf("line %d = %q, want it to end with (attempt %d)", i, l, i+1)
			}
		}
		if w := h.b.Status().Warning; strings.Contains(w, "attempt") {
			t.Fatalf("Warning %q: the count belongs to the log line only", w)
		}
	})
}

// DW-11.2: a map call refused as not authorized shows its route text in
// Status.Warning, on one line, and the error matches both sentinels.
func TestP5_DW_11_2_NotAuthorizedCauseInWarning(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		h.deletedOnProbe() // the node was deleted: the expiry probe is refused
		h.mapFn = func(context.Context) (*wire.MapResponse, error) {
			return nil, fmt.Errorf("control: map: %w", ErrNotAuthorized)
		}
		err := h.up(Prefs{ServerURL: "http://server", AuthKey: "k"})
		if !errors.Is(err, ErrNeedAuthKey) || !errors.Is(err, ErrNotAuthorized) {
			t.Fatalf("Up = %v, want it to match ErrNeedAuthKey and ErrNotAuthorized", err)
		}
		s := h.b.Status()
		want := "the server no longer serves this node (was it deleted on the server?): map stream: control: map: not authorized; a valid auth key is required to register"
		if s.BackendState != localapi.StateNeedsAuthKey || s.Warning != want {
			t.Fatalf("status %+v, want Warning %q", s, want)
		}
	})
}

// A not-authorized answer that raced a link change (its error carries
// errLinkChanged too) still stops the loop, as before needAuthError
// unwrapped.
func TestNotAuthorizedRacingLinkChangeStops(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		h.deletedOnProbe() // the node was deleted: the expiry probe is refused
		raced := false
		h.mapFn = func(context.Context) (*wire.MapResponse, error) {
			if raced { // a regression reopened: fail fast rather than spin
				return nil, errors.New("reopened after not authorized")
			}
			raced = true
			return nil, fmt.Errorf("%w: %w", errLinkChanged, fmt.Errorf("control: map: %w", ErrNotAuthorized))
		}
		if err := h.up(Prefs{ServerURL: "http://server", AuthKey: "k"}); !errors.Is(err, ErrNeedAuthKey) {
			t.Fatalf("Up = %v", err)
		}
		maps := h.mapCount()
		h.advance(attemptTimeout)
		if s := h.b.Status(); s.BackendState != localapi.StateNeedsAuthKey || h.mapCount() != maps {
			t.Fatalf("status %+v, %d maps (was %d): the loop went on", s, h.mapCount(), maps)
		}
	})
}

func TestP5_DW_11_2_NeedAuthErrorUnwrap(t *testing.T) {
	refused := needAuthError{why: "the server refused the registration (invalid auth key)"}
	if got := refused.Error(); got != "the server refused the registration (invalid auth key); a valid auth key is required to register" {
		t.Fatalf("without a cause: %q", got)
	}
	if refused.Unwrap() != nil || errors.Is(refused, ErrNotAuthorized) {
		t.Fatal("a refusal without a cause unwraps to something")
	}
	cause := &wrapped{msg: "line one\nline two"}
	e := needAuthError{why: "why", cause: cause}
	if got := e.Error(); got != "why: line one line two; a valid auth key is required to register" {
		t.Fatalf("Error = %q, want the cause on one line", got)
	}
	var w *wrapped
	if !errors.As(e, &w) || w != cause || !errors.Is(e, ErrNeedAuthKey) {
		t.Fatalf("errors.As/Is through needAuthError: %v", e)
	}
}

type wrapped struct{ msg string }

func (w *wrapped) Error() string { return w.msg }

// Down names the step whose state access failed.
func TestDownNamesTheStateStep(t *testing.T) {
	boom := errors.New("boom")
	for name, c := range map[string]struct {
		setup func(h *harness)
		want  string
	}{
		"load": {func(h *harness) { h.loadErr = boom }, "backend: down: loading the state: boom"},
		"save": {func(h *harness) { h.saveErr = boom }, "backend: down: saving the state: boom"},
	} {
		t.Run(name, func(t *testing.T) {
			bubble(t, 1, func(t *testing.T, h *harness) {
				if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
					t.Fatal(err)
				}
				h.set(func() { c.setup(h) })
				if err := h.b.Down(context.Background()); err == nil || err.Error() != c.want || !errors.Is(err, boom) {
					t.Fatalf("Down = %v, want %q", err, c.want)
				}
				h.set(func() { h.loadErr, h.saveErr = nil, nil })
			})
		})
	}
}
