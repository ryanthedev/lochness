package core

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// fakeRot is an Identity and a KeyRotator (keystore's role) whose keys
// are numbered; err* make the named call fail.
type fakeRot struct {
	mu                                   sync.Mutex
	cur, next                            keys.NodePublic
	staged                               bool
	n                                    byte
	calls                                []string
	rotErr, pendErr, commitErr, abortErr error
}

func newFakeRot() *fakeRot { return &fakeRot{cur: selfKey} }

func (f *fakeRot) MachinePublic() keys.MachinePublic {
	return keys.MachinePublicFromRaw32([32]byte{0xe1})
}
func (f *fakeRot) DiscoPublic() keys.DiscoPublic { return selfDisc }
func (f *fakeRot) NodePublic() keys.NodePublic {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cur
}

func (f *fakeRot) call(name string) {
	f.calls = append(f.calls, name)
}

func (f *fakeRot) RotateNodeKey(context.Context) (old, next keys.NodePublic, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.call("rotate")
	if f.rotErr != nil {
		return old, next, f.rotErr
	}
	if f.staged {
		return old, next, errors.New("a key is staged")
	}
	f.n++
	f.next, f.staged = keys.NodePublicFromRaw32([32]byte{0x50, f.n}), true
	return f.cur, f.next, nil
}

func (f *fakeRot) Pending(context.Context) (keys.NodePublic, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.next, f.staged, f.pendErr
}

func (f *fakeRot) Commit(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.call("commit")
	if f.commitErr != nil {
		return f.commitErr
	}
	if f.staged {
		f.cur, f.staged = f.next, false
	}
	return nil
}

func (f *fakeRot) Abort(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.call("abort")
	if f.abortErr != nil {
		return f.abortErr
	}
	f.staged = false
	return nil
}

func (f *fakeRot) callList() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.calls, " ")
}

// stage leaves a staged key, as a crash in a rotation does.
func (f *fakeRot) stage() keys.NodePublic {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	f.next, f.staged = keys.NodePublicFromRaw32([32]byte{0x50, f.n}), true
	return f.next
}

// withRot rebuilds h's Backend with rot as its Identity and Rotator.
func withRot(h *harness, rot *fakeRot) {
	d := h.b.d
	d.Identity, d.Rotator = rot, rot
	h.b = NewBackend(d)
}

// server is a scripted control server for the rotation tests: it holds
// one node key, grants a Register of that key without an auth key (or
// answers NodeKeyExpired while expired), a Register of another key with
// an auth key (binding it), and refuses the rest; Map serves only the
// held key, not while expired.
type server struct {
	mu      sync.Mutex
	key     keys.NodePublic
	expired bool
	known   bool
	lose    bool // the next rotation commits and then fails like a lost answer
}

func (s *server) install(h *harness) {
	h.set(func() {
		h.register = func(_ context.Context, req wire.RegisterRequest) (wire.RegisterResponse, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			ok := wire.RegisterResponse{NodeID: 7, Addresses: selfAddr, Authorized: true}
			switch {
			case s.known && req.NodeKey == s.key && s.expired:
				return wire.RegisterResponse{Error: "node key has expired", NodeKeyExpired: true}, nil
			case s.known && req.NodeKey == s.key:
				return ok, nil
			case req.AuthKey == "":
				return wire.RegisterResponse{Error: "an auth key is required"}, nil
			case s.known && !req.OldNodeKey.IsZero() && req.OldNodeKey != s.key:
				return wire.RegisterResponse{Error: "old node key is not this machine's current node key"}, nil
			}
			s.key, s.expired, s.known = req.NodeKey, false, true
			if s.lose {
				s.lose = false
				return wire.RegisterResponse{}, errors.New("connection reset")
			}
			return ok, nil
		}
		h.mapFn = func(context.Context) (*wire.MapResponse, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.expired || !s.known {
				return nil, ErrNotAuthorized
			}
			return netmap(), nil
		}
	})
}

func (s *server) expire() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expired = true
}

func (h *harness) registersCopy() []wire.RegisterRequest {
	return get(h, func() []wire.RegisterRequest { return append([]wire.RegisterRequest(nil), h.registers...) })
}

// DW-1.10: --force-reauth without a rotator fails Up, saying so; without
// an auth key it asks for one; nothing is sent.
func TestP3_DW_1_10_ForceReauthNeeds(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ForceReauth: true})
		if !errors.Is(err, ErrNoRotator) || !strings.Contains(err.Error(), "--force-reauth") {
			t.Fatalf("Up without a rotator = %v", err)
		}
		withRot(h, newFakeRot())
		if err := h.up(Prefs{ServerURL: "http://s", ForceReauth: true}); !errors.Is(err, ErrNeedAuthKey) {
			t.Fatalf("Up without an auth key = %v", err)
		}
		if h.registerCount() != 0 {
			t.Fatal("a refused Up registered")
		}
	})
}

// DW-1.7 / DW-1.11 (node): a running node whose key expires gets
// ErrNotAuthorized from its stream, sends exactly one Register probe with
// its current key and no auth key (disco key and hostname kept), and ends
// in StateNeedsAuthKey with the key-expired warning and no retry loop;
// --force-reauth then rotates (it never sees NodeKeyExpired), names the
// old key, is granted, and the data plane and Paths take the new key.
func TestP3_DW_1_7_ExpiredThenForceReauth(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		dm := derpMap(900)
		paths := withPaths(h, &dm)
		rot := newFakeRot()
		withRot(h, rot)
		srv := &server{}
		srv.install(h)
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", Hostname: "box"}); err != nil {
			t.Fatal(err)
		}
		regs := h.registerCount()
		srv.expire()
		h.send(push{err: errors.New("stream closed: node expired")})
		h.advanceWait() // the reopen is refused
		s := h.b.Status()
		if s.BackendState != localapi.StateNeedsAuthKey || !strings.Contains(s.Warning, whyKeyExpired) {
			t.Fatalf("status %+v", s)
		}
		rs := h.registersCopy()
		if len(rs) != regs+1 || rs[regs].NodeKey != selfKey || rs[regs].AuthKey != "" || rs[regs].DiscoKey != selfDisc || rs[regs].Hostname != "box" {
			t.Fatalf("probe %+v (%d registers)", rs[regs:], len(rs))
		}
		maps := h.mapCount()
		h.advance(time.Hour)
		if h.mapCount() != maps || h.registerCount() != regs+1 {
			t.Fatal("calls after the terminal state")
		}
		if err := h.up(Prefs{AuthKey: "k2", ForceReauth: true}); err != nil {
			t.Fatal(err)
		}
		rs = h.registersCopy()
		last := rs[len(rs)-1]
		if last.NodeKey == selfKey || last.AuthKey != "k2" || last.OldNodeKey != selfKey || rot.NodePublic() != last.NodeKey {
			t.Fatalf("rotation %+v, identity %v", last, rot.NodePublic())
		}
		if s := h.b.Status(); s.BackendState != localapi.StateRunning || h.lastDP().NodeKey != last.NodeKey {
			t.Fatalf("after force-reauth: %+v, data plane key %v", s, h.lastDP().NodeKey)
		}
		if paths.rekeyCount() != 1 || rot.callList() != "rotate commit" {
			t.Fatalf("rekeys %d, rotator calls %q", paths.rekeyCount(), rot.callList())
		}
		if h.state().NodeID != 7 {
			t.Fatalf("state %+v", h.state())
		}
	})
}

// DW-1.11: the probe's answers, each with exactly one probe and no calls
// after: a refusal gives the deleted text, a failing probe the generic
// text with its error as cause; a granted probe gives one more attempt,
// and a second ErrNotAuthorized before a netmap is terminal with the
// generic text and no second probe.
func TestP3_DW_1_11_ProbeAnswers(t *testing.T) {
	cases := []struct {
		name    string
		answer  func(wire.RegisterRequest) (wire.RegisterResponse, error)
		want    string
		probes  int
		attempt int // extra attempts after the first refusal
	}{
		{"expired", func(wire.RegisterRequest) (wire.RegisterResponse, error) {
			return wire.RegisterResponse{NodeKeyExpired: true}, nil
		}, whyKeyExpired, 1, 0},
		{"deleted", func(wire.RegisterRequest) (wire.RegisterResponse, error) {
			return wire.RegisterResponse{Error: "an auth key is required"}, nil
		}, whyDeleted, 1, 0},
		{"error", func(wire.RegisterRequest) (wire.RegisterResponse, error) {
			return wire.RegisterResponse{}, errors.New("probe: connection refused")
		}, whyRefused + ": asking the server why: probe: connection refused", 1, 0},
		{"granted", func(wire.RegisterRequest) (wire.RegisterResponse, error) {
			return wire.RegisterResponse{NodeID: 7, Addresses: selfAddr, Authorized: true}, nil
		}, whyRefused + ": map stream", 1, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			bubble(t, 1, func(t *testing.T, h *harness) {
				if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
					t.Fatal(err)
				}
				regs, maps := h.registerCount(), h.mapCount()
				h.set(func() {
					h.register = func(_ context.Context, req wire.RegisterRequest) (wire.RegisterResponse, error) { return c.answer(req) }
					h.mapFn = func(context.Context) (*wire.MapResponse, error) { return nil, ErrNotAuthorized }
				})
				h.send(push{err: errors.New("closed")})
				h.advanceWait() // the reopen is refused
				if c.attempt > 0 {
					h.advanceWait()
				}
				s := h.b.Status()
				if s.BackendState != localapi.StateNeedsAuthKey || !strings.HasPrefix(s.Warning, c.want) {
					t.Fatalf("status %+v, want warning %q", s, c.want)
				}
				if h.registerCount() != regs+c.probes || h.mapCount() != maps+1+c.attempt {
					t.Fatalf("%d probes, %d maps", h.registerCount()-regs, h.mapCount()-maps)
				}
				h.advance(time.Hour)
				if h.registerCount() != regs+c.probes || h.mapCount() != maps+1+c.attempt {
					t.Fatal("calls after the terminal state")
				}
			})
		})
	}
}

// DW-1.11: a granted probe followed by a served netmap clears the probe
// mark, so a later refusal probes again.
func TestProbeMarkClearedByNetmap(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		refuse := true
		h.set(func() {
			h.mapFn = func(context.Context) (*wire.MapResponse, error) {
				if refuse {
					refuse = false
					return nil, ErrNotAuthorized
				}
				return netmap(), nil
			}
		})
		h.send(push{err: errors.New("closed")})
		h.advanceWait() // refused; the probe is granted
		h.advanceWait() // one more attempt: served
		if s := h.b.Status(); s.BackendState != localapi.StateRunning {
			t.Fatalf("after the retry: %+v", s)
		}
		regs := h.registerCount()
		h.set(func() { refuse = true })
		h.send(push{err: errors.New("closed")})
		h.advanceWait()
		if h.registerCount() != regs+1 {
			t.Fatal("no probe after a netmap was served")
		}
		h.advanceWait()
	})
}

// DW-1.11: a restart of an expired node gets NodeKeyExpired from
// connect's Register and shows the same warning.
func TestP3_DW_1_11_RestartExpired(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		h.register = func(context.Context, wire.RegisterRequest) (wire.RegisterResponse, error) {
			return wire.RegisterResponse{Error: "node key has expired", NodeKeyExpired: true}, nil
		}
		err := h.up(Prefs{ServerURL: "http://s"})
		if !errors.Is(err, ErrNeedAuthKey) || !strings.Contains(h.b.Status().Warning, whyKeyExpired) {
			t.Fatalf("Up = %v, status %+v", err, h.b.Status())
		}
	})
}

// DW-1.13: a key staged at start is resolved by one Register with the
// staged key and no auth key, before the data plane is applied; each
// answer decides: granted promotes it (no other Register), NodeKeyExpired
// promotes it and is terminal with the expired warning, a refusal rolls
// it back (the old key's own Register follows), and an error keeps both
// keys (Starting, retried). No "deleted?" warning ever comes from it.
func TestP3_DW_1_13_StagedProbe(t *testing.T) {
	cases := []struct {
		name   string
		answer func(staged keys.NodePublic, req wire.RegisterRequest) (wire.RegisterResponse, error)
		calls  string
		state  string
		cur    func(staged keys.NodePublic) keys.NodePublic
	}{
		{"granted", func(staged keys.NodePublic, req wire.RegisterRequest) (wire.RegisterResponse, error) {
			if req.NodeKey == staged && req.AuthKey == "" {
				return wire.RegisterResponse{NodeID: 7, Addresses: selfAddr, Authorized: true}, nil
			}
			return wire.RegisterResponse{Error: "unexpected"}, nil
		}, "commit", localapi.StateRunning, func(s keys.NodePublic) keys.NodePublic { return s }},
		{"expired", func(keys.NodePublic, wire.RegisterRequest) (wire.RegisterResponse, error) {
			return wire.RegisterResponse{NodeKeyExpired: true}, nil
		}, "commit", localapi.StateNeedsAuthKey, func(s keys.NodePublic) keys.NodePublic { return s }},
		{"refused", func(staged keys.NodePublic, req wire.RegisterRequest) (wire.RegisterResponse, error) {
			if req.NodeKey == staged {
				return wire.RegisterResponse{Error: "an auth key is required"}, nil
			}
			return wire.RegisterResponse{NodeID: 7, Addresses: selfAddr, Authorized: true}, nil
		}, "abort", localapi.StateRunning, func(keys.NodePublic) keys.NodePublic { return selfKey }},
		{"transport error", func(keys.NodePublic, wire.RegisterRequest) (wire.RegisterResponse, error) {
			return wire.RegisterResponse{}, errors.New("dial: connection refused")
		}, "", localapi.StateStarting, func(keys.NodePublic) keys.NodePublic { return selfKey }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			bubble(t, 1, func(t *testing.T, h *harness) {
				rot := newFakeRot()
				withRot(h, rot)
				staged := rot.stage()
				h.register = func(_ context.Context, req wire.RegisterRequest) (wire.RegisterResponse, error) {
					return c.answer(staged, req)
				}
				h.st = State{ServerURL: "http://s", ServerKey: pinP, NodeID: 7, Addresses: selfAddr, WantRunning: true}
				h.up(Prefs{}) // drop: the outcome is in Status
				rs := h.registersCopy()
				if len(rs) == 0 || rs[0].NodeKey != staged || rs[0].AuthKey != "" || rs[0].DiscoKey != selfDisc {
					t.Fatalf("first Register %+v", rs)
				}
				if ev := h.eventList(); len(ev) > 0 && strings.HasPrefix(ev[0], "apply") {
					t.Fatal("the data plane was applied before the probe")
				}
				s := h.b.Status()
				if s.BackendState != c.state || rot.callList() != c.calls || rot.NodePublic() != c.cur(staged) || strings.Contains(s.Warning, "deleted") {
					t.Fatalf("status %+v, calls %q, key %v", s, rot.callList(), rot.NodePublic())
				}
				switch c.name {
				case "granted":
					if len(rs) != 1 {
						t.Fatalf("%d Registers after a granted probe", len(rs))
					}
				case "expired":
					if !strings.Contains(s.Warning, whyKeyExpired) {
						t.Fatal(s.Warning)
					}
				case "refused":
					if len(rs) != 2 || rs[1].NodeKey != selfKey {
						t.Fatalf("after the rollback: %+v", rs)
					}
				case "transport error":
					if _, ok, _ := rot.Pending(context.Background()); !ok || !strings.Contains(s.LastError, "both keys kept") {
						t.Fatalf("staged key lost or no LastError: %+v", s)
					}
				}
			})
		})
	}
}

// DW-1.13: a rotation whose answer is lost (the server committed it and
// the connection broke) keeps the staged key; the next attempt's probe
// is granted and promotes it, with no second Register of the (single-use)
// auth key.
func TestP3_DW_1_13_LostAnswer(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		rot := newFakeRot()
		withRot(h, rot)
		srv := &server{}
		srv.install(h)
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		srv.mu.Lock()
		srv.lose = true
		srv.mu.Unlock()
		if err := h.up(Prefs{AuthKey: "single-use", ForceReauth: true}); err == nil || !strings.Contains(err.Error(), "kept staged") {
			t.Fatalf("Up with a lost answer = %v", err)
		}
		if _, ok, _ := rot.Pending(context.Background()); !ok {
			t.Fatal("the staged key was dropped on a transport error")
		}
		h.advanceWait()
		if s := h.b.Status(); s.BackendState != localapi.StateRunning || rot.NodePublic() != srv.key {
			t.Fatalf("after the retry: %+v, key %v (server %v)", s, rot.NodePublic(), srv.key)
		}
		withKey := 0
		for _, r := range h.registersCopy() {
			if r.AuthKey == "single-use" {
				withKey++
			}
		}
		if withKey != 1 || rot.callList() != "rotate commit" {
			t.Fatalf("%d registers with the auth key, calls %q", withKey, rot.callList())
		}
	})
}

// A force-reauth that finds a staged key the server holds as expired
// promotes it and rotates on (the user asked for a new key); one the
// server granted completes the force-reauth.
func TestStagedKeyWithForceReauth(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		rot := newFakeRot()
		withRot(h, rot)
		staged := rot.stage()
		srv := &server{key: staged, known: true, expired: true}
		srv.install(h)
		h.st = State{ServerURL: "http://s", ServerKey: pinP, NodeID: 7, Addresses: selfAddr}
		if err := h.up(Prefs{AuthKey: "k", ForceReauth: true}); err != nil {
			t.Fatal(err)
		}
		if rot.callList() != "commit rotate commit" || rot.NodePublic() == staged || rot.NodePublic() != srv.key {
			t.Fatalf("calls %q, key %v", rot.callList(), rot.NodePublic())
		}
	})
}

// --force-reauth and the server URL: a changed URL without --server-key
// is refused (ErrServerChanged), nothing sent; with it the move runs and
// the node registers afresh under a new key with no OldNodeKey.
func TestP3_DW_1_7_ForceReauthServerChange(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		rot := newFakeRot()
		withRot(h, rot)
		h.st = State{ServerURL: "http://old", ServerKey: pinP, NodeID: 9, Addresses: selfAddr}
		if err := h.up(Prefs{ServerURL: "http://new", AuthKey: "k", ForceReauth: true}); !errors.Is(err, ErrServerChanged) || h.registerCount() != 0 {
			t.Fatalf("Up = %v, %d registers", err, h.registerCount())
		}
		if err := h.up(Prefs{ServerURL: "http://new", ServerKey: pinQ, AuthKey: "k", ForceReauth: true}); err != nil {
			t.Fatal(err)
		}
		r := h.registersCopy()[0]
		if r.NodeKey == selfKey || !r.OldNodeKey.IsZero() || r.AuthKey != "k" || h.state().ServerURL != "http://new" {
			t.Fatalf("register %+v, state %+v", r, h.state())
		}
	})
}

// Rotation failures: a refused rotation rolls the key back and asks for a
// valid auth key; rotator failures are reported, a staged key kept when
// the commit fails; a failed Rekey is logged, not fatal.
func TestRotationFailures(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		rot := newFakeRot()
		withRot(h, rot)
		h.register = func(_ context.Context, req wire.RegisterRequest) (wire.RegisterResponse, error) {
			if req.AuthKey == "bad" {
				return wire.RegisterResponse{Error: "invalid auth key"}, nil
			}
			return wire.RegisterResponse{NodeID: 7, Addresses: selfAddr, Authorized: true}, nil
		}
		err := h.up(Prefs{ServerURL: "http://s", AuthKey: "bad", ForceReauth: true})
		if !errors.Is(err, ErrNeedAuthKey) || !strings.Contains(err.Error(), "refused the new node key (invalid auth key)") || rot.callList() != "rotate abort" {
			t.Fatalf("refused rotation: %v, calls %q", err, rot.callList())
		}
		rot.abortErr = errors.New("keychain locked")
		h.up(Prefs{ServerURL: "http://s", AuthKey: "bad", ForceReauth: true}) // drop: the abort failure is logged
		if !strings.Contains(h.logText(), "rolling back the refused node key") {
			t.Fatal("abort failure not logged")
		}
		rot.abortErr, rot.staged = nil, false
		rot.rotErr = errors.New("disk full")
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ForceReauth: true}); err == nil || !strings.Contains(err.Error(), "staging a new node key: disk full") {
			t.Fatalf("rotate failure: %v", err)
		}
		rot.rotErr = nil
		rot.commitErr = errors.New("rename failed")
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k", ForceReauth: true}); err == nil || !strings.Contains(err.Error(), "committing the new node key") {
			t.Fatalf("commit failure: %v", err)
		}
		if _, ok, _ := rot.Pending(context.Background()); !ok {
			t.Fatal("a failed commit dropped the staged key")
		}
		h.b.Close()
		rot.commitErr = nil
		rot.pendErr = errors.New("keychain unreadable")
		if err := h.up(Prefs{ServerURL: "http://s"}); err == nil || !strings.Contains(err.Error(), "reading the staged node key") {
			t.Fatalf("pending failure: %v", err)
		}
		rot.pendErr = nil
		h.b.Close()
		// A staged key the server refuses, whose rollback fails.
		h.register = func(_ context.Context, req wire.RegisterRequest) (wire.RegisterResponse, error) {
			return wire.RegisterResponse{Error: "an auth key is required"}, nil
		}
		rot.abortErr = errors.New("keychain locked")
		if err := h.up(Prefs{ServerURL: "http://s"}); err == nil || !strings.Contains(err.Error(), "rolling back the staged node key") {
			t.Fatalf("rollback failure: %v", err)
		}
		h.b.Close()
		rot.abortErr = nil
		// A staged key the server holds, whose promotion fails: retried.
		h.register = func(context.Context, wire.RegisterRequest) (wire.RegisterResponse, error) {
			return wire.RegisterResponse{NodeID: 7, Addresses: selfAddr, Authorized: true}, nil
		}
		rot.commitErr = errors.New("rename failed")
		if err := h.up(Prefs{ServerURL: "http://s"}); err == nil || !strings.Contains(err.Error(), "committing the new node key") {
			t.Fatalf("promotion failure: %v", err)
		}
		h.b.Close()
		rot.commitErr = nil
		rot.staged = false
	})
}

// A rotation while the data plane is up tells Paths; a failing Rekey is
// logged and the node keeps going.
func TestRekeyFailureLogged(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		dm := derpMap(900)
		paths := withPaths(h, &dm)
		paths.rekeyErr = errors.New("connmgr: closed")
		rot := newFakeRot()
		withRot(h, rot)
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		if err := h.up(Prefs{AuthKey: "k", ForceReauth: true}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(h.logText(), "taking the new node key: connmgr: closed") {
			t.Fatalf("logs:\n%s", h.logText())
		}
	})
}

// Review M1a: connect's own Register refused as not authorized (the
// control client maps the wire error on every route) has no client to
// probe with: it is terminal with the generic text, no panic, no probe.
func TestRegisterNotAuthorizedNoProbe(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		h.register = func(context.Context, wire.RegisterRequest) (wire.RegisterResponse, error) {
			return wire.RegisterResponse{}, fmt.Errorf("control: register: %w", ErrNotAuthorized)
		}
		err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"})
		s := h.b.Status()
		if !errors.Is(err, ErrNeedAuthKey) || s.BackendState != localapi.StateNeedsAuthKey || !strings.HasPrefix(s.Warning, whyRefused) {
			t.Fatalf("Up = %v, status %+v", err, s)
		}
		if n := h.registerCount(); n != 1 {
			t.Fatalf("%d Registers, want the refused one only", n)
		}
	})
}

// Review M1b: a refusal that arrives as the attempt's context ends (here
// the attempt timeout) is still asked about: the probe runs on its own
// context, so it is not failed by the attempt's cancellation.
func TestProbeOutlivesAttemptCancel(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		h.set(func() {
			h.register = func(ctx context.Context, _ wire.RegisterRequest) (wire.RegisterResponse, error) {
				if err := ctx.Err(); err != nil {
					return wire.RegisterResponse{}, err
				}
				return wire.RegisterResponse{NodeKeyExpired: true}, nil
			}
			h.mapFn = func(ctx context.Context) (*wire.MapResponse, error) {
				<-ctx.Done() // the reopen hangs until the attempt is given up
				return nil, ErrNotAuthorized
			}
		})
		h.send(push{err: errors.New("closed")})
		h.advanceWait()           // the reopen starts and hangs
		h.advance(attemptTimeout) // given up: the refusal comes with a dead attempt context
		if s := h.b.Status(); s.BackendState != localapi.StateNeedsAuthKey || !strings.HasPrefix(s.Warning, whyKeyExpired) {
			t.Fatalf("status %+v, want the expired warning", s)
		}
	})
}

// Review M1c: a probe that never answers (after the first netmap, when
// the attempt timer no longer runs) is bounded by attemptTimeout: the
// node ends in the generic need-auth state instead of hanging.
func TestProbeBounded(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		h.set(func() {
			h.register = func(ctx context.Context, _ wire.RegisterRequest) (wire.RegisterResponse, error) {
				<-ctx.Done()
				return wire.RegisterResponse{}, ctx.Err()
			}
		})
		regs := h.registerCount()
		h.send(push{err: ErrNotAuthorized}) // the open stream (past its first netmap) is refused
		if h.registerCount() != regs+1 {
			t.Fatalf("%d probes", h.registerCount()-regs)
		}
		h.advance(attemptTimeout)
		s := h.b.Status()
		if s.BackendState != localapi.StateNeedsAuthKey || !strings.HasPrefix(s.Warning, whyRefused+": asking the server why: no answer within 2m0s") {
			t.Fatalf("status %+v after the probe's deadline", s)
		}
	})
}

// A probe cut short by Down is no need-auth verdict: the node just stops.
func TestProbeCutByDown(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		h.set(func() {
			h.register = func(ctx context.Context, _ wire.RegisterRequest) (wire.RegisterResponse, error) {
				<-ctx.Done()
				return wire.RegisterResponse{}, ctx.Err()
			}
		})
		h.send(push{err: ErrNotAuthorized})
		if err := h.b.Down(context.Background()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if s := h.b.Status(); s.BackendState == localapi.StateNeedsAuthKey || s.Warning != "" {
			t.Fatalf("status %+v after a Down during the probe", s)
		}
	})
}

// The node's name (plan 3 row 20 ruling): an explicit hostname wins, else
// the stored one, else BackendDeps.Hostname, which is called only when
// neither is there. A re-auth with no name keeps the stored one even
// though the OS name differs, and a move to another server drops it with
// the rest of the state.
func TestHostnameOrder(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		calls := 0
		h.b.d.Hostname = func() (string, error) { calls++; return "os-name", nil }
		rot := newFakeRot()
		withRot(h, rot)
		if err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"}); err != nil {
			t.Fatal(err)
		}
		if got := h.registersCopy()[0].Hostname; got != "os-name" || calls != 1 || h.state().Hostname != "os-name" {
			t.Fatalf("first up registered %q (%d calls), stored %q", got, calls, h.state().Hostname)
		}
		if err := h.up(Prefs{Hostname: "lan2"}); err != nil {
			t.Fatal(err)
		}
		if got := h.registersCopy()[1].Hostname; got != "lan2" || h.state().Hostname != "lan2" {
			t.Fatalf("explicit name registered %q, stored %q", got, h.state().Hostname)
		}
		if err := h.up(Prefs{AuthKey: "k2", ForceReauth: true}); err != nil {
			t.Fatal(err)
		}
		rs := h.registersCopy()
		if last := rs[len(rs)-1]; last.OldNodeKey.IsZero() || last.Hostname != "lan2" || h.state().Hostname != "lan2" || calls != 1 {
			t.Fatalf("re-auth registered %+v (%d OS-name calls), stored %q", last, calls, h.state().Hostname)
		}
		if err := h.up(Prefs{ServerURL: "http://t", ServerKey: pinQ, AuthKey: "k3"}); err != nil {
			t.Fatal(err)
		}
		rs = h.registersCopy()
		if last := rs[len(rs)-1]; last.Hostname != "os-name" || calls != 2 {
			t.Fatalf("a move registered %q (%d OS-name calls)", last.Hostname, calls)
		}
	})
}

// A failing OS name fails only an Up that needs it: one with no name
// given or stored. A node with a stored name never asks.
func TestHostnameError(t *testing.T) {
	bubble(t, 1, func(t *testing.T, h *harness) {
		h.b.d.Hostname = func() (string, error) { return "", errors.New("uname failed") }
		err := h.up(Prefs{ServerURL: "http://s", AuthKey: "k"})
		if err == nil || !strings.Contains(err.Error(), "this host's name: uname failed (pass --hostname)") || h.registerCount() != 0 {
			t.Fatalf("Up = %v after %d registers", err, h.registerCount())
		}
		h.st = State{ServerURL: "http://s", ServerKey: pinP, NodeID: 7, Addresses: selfAddr, Hostname: "box"}
		if err := h.up(Prefs{}); err != nil {
			t.Fatal(err)
		}
		if got := h.registersCopy()[0].Hostname; got != "box" {
			t.Fatalf("registered %q, want the stored box", got)
		}
	})
}
