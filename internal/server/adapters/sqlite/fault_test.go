package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

var errFault = errors.New("injected fault")

// faults counts the fallible calls the store makes through the seams and
// fails call number failAt (1-based; 0 = never).
type faults struct {
	n, failAt int
}

func (f *faults) step() error {
	f.n++
	if f.n == f.failAt {
		return errFault
	}
	return nil
}

type faultConn struct {
	conn
	f *faults
}

func (c faultConn) begin(ctx context.Context, readOnly bool) (txn, error) {
	if err := c.f.step(); err != nil {
		return nil, err
	}
	t, err := c.conn.begin(ctx, readOnly)
	return faultTxn{t, c.f}, err
}

type faultTxn struct {
	txn
	f *faults
}

func (t faultTxn) exec(ctx context.Context, q string, args ...any) (sql.Result, error) {
	if err := t.f.step(); err != nil {
		return nil, err
	}
	res, err := t.txn.exec(ctx, q, args...)
	return faultResult{res, t.f}, err
}

func (t faultTxn) query(ctx context.Context, q string, args ...any) (rows, error) {
	if err := t.f.step(); err != nil {
		return nil, err
	}
	r, err := t.txn.query(ctx, q, args...)
	return faultRows{r, t.f}, err
}

func (t faultTxn) commit() error {
	if err := t.f.step(); err != nil {
		t.txn.rollback()
		return err
	}
	return t.txn.commit()
}

type faultRows struct {
	rows
	f *faults
}

func (r faultRows) Scan(dest ...any) error {
	if err := r.f.step(); err != nil {
		return err
	}
	return r.rows.Scan(dest...)
}

func (r faultRows) Err() error {
	if err := r.f.step(); err != nil {
		return err
	}
	return r.rows.Err()
}

type faultResult struct {
	sql.Result
	f *faults
}

func (r faultResult) LastInsertId() (int64, error) {
	if err := r.f.step(); err != nil {
		return 0, err
	}
	return r.Result.LastInsertId()
}

func (r faultResult) RowsAffected() (int64, error) {
	if err := r.f.step(); err != nil {
		return 0, err
	}
	return r.Result.RowsAffected()
}

// TestFaultSweep fails every fallible call of every use case in turn: each
// failure surfaces as an error wrapping the fault, and the database is
// left as it was.
func TestFaultSweep(t *testing.T) {
	type op func(t *testing.T, svc *core.Service, key string) error
	ops := map[string]op{
		"register new": func(t *testing.T, svc *core.Service, key string) error {
			_, err := svc.Register(t.Context(), storetest.MachineKey(2), wire.RegisterRequest{DiscoKey: testDisco, NodeKey: storetest.NodeKey(2), AuthKey: key})
			return err
		},
		"register new key": func(t *testing.T, svc *core.Service, key string) error {
			_, err := svc.Register(t.Context(), storetest.MachineKey(1), wire.RegisterRequest{DiscoKey: testDisco, NodeKey: storetest.NodeKey(7), AuthKey: key})
			return err
		},
		"register again": func(t *testing.T, svc *core.Service, _ string) error {
			_, err := svc.Register(t.Context(), storetest.MachineKey(1), wire.RegisterRequest{DiscoKey: testDisco, NodeKey: storetest.NodeKey(1)})
			return err
		},
		"map": func(t *testing.T, svc *core.Service, _ string) error {
			_, err := svc.Map(t.Context(), storetest.MachineKey(1), wire.MapRequest{DiscoKey: testDisco, NodeKey: storetest.NodeKey(1)})
			return err
		},
		"list nodes": func(t *testing.T, svc *core.Service, _ string) error {
			_, err := svc.ListNodes(t.Context())
			return err
		},
		"delete node": func(t *testing.T, svc *core.Service, _ string) error { return svc.DeleteNode(t.Context(), 1) },
		"create key": func(t *testing.T, svc *core.Service, _ string) error {
			_, _, err := svc.CreatePreAuthKey(t.Context(), core.PreAuthKeyOptions{Expiry: time.Hour})
			return err
		},
		"list keys": func(t *testing.T, svc *core.Service, _ string) error {
			_, err := svc.ListPreAuthKeys(t.Context())
			return err
		},
		"init fresh": func(t *testing.T, svc *core.Service, _ string) error { _, err := svc.Init(t.Context()); return err },
		"set policy": func(t *testing.T, svc *core.Service, _ string) error {
			_, err := svc.SetPolicy(t.Context(), []byte(`{"rules": []}`))
			return err
		},
		"get policy": func(t *testing.T, svc *core.Service, _ string) error {
			_, err := svc.Policy(t.Context())
			if errors.Is(err, core.ErrNotFound) {
				return nil
			}
			return err
		},
		"set tags": func(t *testing.T, svc *core.Service, _ string) error {
			return svc.SetNodeTags(t.Context(), 1, []string{"tag:x"})
		},
		"record telemetry": func(t *testing.T, svc *core.Service, _ string) error {
			_, err := svc.RecordTelemetry(t.Context(), storetest.MachineKey(1), wire.TelemetryRequest{
				NodeKey: storetest.NodeKey(1),
				Events:  []wire.TelemetryEvent{{At: time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC), Kind: "wake", Metrics: map[string]int64{"rebinds": 1}}},
			})
			return err
		},
		"add link": func(t *testing.T, svc *core.Service, _ string) error {
			_, err := svc.AddStaticLink(t.Context(), core.LinkOptions{Name: "carol", PeerKey: storetest.MachineKey(201), URL: "http://c", Prefix: netip.MustParsePrefix("fd77::/48")})
			return err
		},
		"link exports": func(t *testing.T, svc *core.Service, _ string) error {
			return svc.SetLinkExports(t.Context(), "bob", []string{"tag:y"})
		},
		"link rule": func(t *testing.T, svc *core.Service, _ string) error {
			return svc.AddLinkRule(t.Context(), "bob", core.LinkRule{Src: []string{"link:bob"}, Dst: []string{"*"}, Ports: []string{"22"}})
		},
		"remove link": func(t *testing.T, svc *core.Service, _ string) error { return svc.RemoveLink(t.Context(), "bob") },
		"list links": func(t *testing.T, svc *core.Service, _ string) error {
			_, err := svc.Links(t.Context())
			return err
		},
		"create invite": func(t *testing.T, svc *core.Service, _ string) error {
			_, _, err := svc.CreateLinkInvite(t.Context(), core.LinkInviteOptions{Name: "gina", URL: "http://d", ServerKey: storetest.MachineKey(250)})
			return err
		},
		"list invites": func(t *testing.T, svc *core.Service, _ string) error {
			_, err := svc.ListLinkInvites(t.Context())
			return err
		},
		"revoke invite": func(t *testing.T, svc *core.Service, _ string) error {
			return svc.RevokeLinkInvite(t.Context(), sweepCode.IDText())
		},
		"accept invite": func(t *testing.T, svc *core.Service, _ string) error {
			_, why, err := svc.AcceptLinkInvite(t.Context(), storetest.MachineKey(202), wire.LinkAcceptRequest{InviteID: sweepCode.IDText(),
				Secret: sweepCode.Secret[:], URL: "https://e.example", Prefix: netip.MustParsePrefix("fd99::/48")})
			if why != "" {
				t.Fatal(why)
			}
			return err
		},
		"confirm link": func(t *testing.T, svc *core.Service, _ string) error {
			return svc.ConfirmLink(t.Context(), "frank", storetest.MachineKey(204))
		},
		"remove invited link": func(t *testing.T, svc *core.Service, _ string) error { return svc.RemoveLink(t.Context(), "frank") },
		"check accept": func(t *testing.T, svc *core.Service, _ string) error {
			_, err := svc.CheckLinkAccept(t.Context(), "erin", storetest.MachineKey(203), "https://erin.example")
			return err
		},
		"add accepted link": func(t *testing.T, svc *core.Service, _ string) error {
			_, err := svc.AddAcceptedLink(t.Context(), core.LinkOptions{Name: "erin", PeerKey: storetest.MachineKey(203), URL: "http://e", Prefix: netip.MustParsePrefix("fdaa::/48")}, 77, true)
			return err
		},
		"link statuses": func(t *testing.T, svc *core.Service, _ string) error {
			_, err := svc.LinkStatuses(t.Context())
			return err
		},
		"import": func(t *testing.T, svc *core.Service, _ string) error {
			_, err := svc.ImportLink(t.Context(), core.Link{Name: "bob", PeerKey: storetest.MachineKey(200)}, []wire.LinkNode{{Name: "n",
				NodeKey: storetest.NodeKey(90), DiscoKey: storetest.DiscoKey(90), Addr: netip.MustParseAddr("fd44:5555:6666::9")}})
			return err
		},
		"link contact": func(t *testing.T, svc *core.Service, _ string) error {
			return svc.LinkContact(t.Context(), core.Link{Name: "bob", PeerKey: storetest.MachineKey(200)})
		},
		"unlinked": func(t *testing.T, svc *core.Service, _ string) error {
			return svc.Unlinked(t.Context(), core.Link{Name: "bob", PeerKey: storetest.MachineKey(200)})
		},
		"caller": func(t *testing.T, svc *core.Service, _ string) error {
			_, err := svc.Caller(t.Context(), storetest.MachineKey(200))
			return err
		},
		"list telemetry": func(t *testing.T, svc *core.Service, _ string) error {
			_, err := svc.ListTelemetry(t.Context(), core.TelemetryQuery{Node: "seed", Kind: "wake", Since: time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC), Limit: 10})
			return err
		},
	}
	for name, run := range ops {
		t.Run(name, func(t *testing.T) {
			for k := 1; ; k++ {
				s := openTemp(t)
				svc := newService(s)
				key := authKey(t, svc, false)
				if name != "init fresh" {
					seed(t, svc)
					seedLink(t, svc)
					seedInvites(t, svc)
				}
				if name == "list telemetry" {
					if _, err := svc.RecordTelemetry(t.Context(), storetest.MachineKey(1), wire.TelemetryRequest{
						NodeKey: storetest.NodeKey(1),
						Events:  []wire.TelemetryEvent{{At: time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC), Kind: "wake"}},
					}); err != nil {
						t.Fatal(err)
					}
				}
				before := dump(t, s)
				f := &faults{failAt: k}
				s.db = faultConn{s.db, f}
				err := run(t, svc, key)
				s.db = s.db.(faultConn).conn
				if f.n < k { // the op made fewer than k calls: every call has failed once
					if err != nil {
						t.Fatalf("unfaulted run: %v", err)
					}
					if k == 1 {
						t.Fatal("op made no fallible calls")
					}
					return
				}
				if !errors.Is(err, errFault) {
					t.Fatalf("call %d failing: err = %v, want the fault", k, err)
				}
				if after := dump(t, s); after != before {
					t.Fatalf("call %d failing changed the database", k)
				}
			}
		})
	}
}

// Every fallible call of opening a new database fails cleanly.
func TestMigrateFaultSweep(t *testing.T) {
	for k := 1; ; k++ {
		db, _ := sql.Open("sqlite", filepath.Join(t.TempDir(), "m.db"))
		f := &faults{failAt: k}
		s, err := open(t.Context(), faultConn{sqlDB{db}, f}, migrations)
		if f.n < k {
			if err != nil {
				t.Fatal(err)
			}
			s.Close()
			return
		}
		if !errors.Is(err, errFault) {
			t.Fatalf("call %d failing: err = %v", k, err)
		}
	}
}

// seedLink adds link bob exporting tag:x with two rules.
func seedLink(t *testing.T, svc *core.Service) {
	t.Helper()
	_, err := svc.AddStaticLink(t.Context(), core.LinkOptions{Name: "bob", PeerKey: storetest.MachineKey(200), URL: "https://bob:8080", Prefix: netip.MustParsePrefix("fd44:5555:6666::/48")})
	if err == nil {
		err = svc.SetLinkExports(t.Context(), "bob", []string{"tag:x"})
	}
	for _, r := range []core.LinkRule{{Src: []string{"link:bob"}, Dst: []string{"tag:x"}, Ports: []string{"443"}, Proto: []string{"tcp"}}, {Src: []string{"*"}, Dst: []string{"link:bob"}}} {
		if err == nil {
			err = svc.AddLinkRule(t.Context(), "bob", r)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
}

// sweepCode is an open invite for "dave" (seedInvites).
var sweepCode wire.LinkInvite

// seedInvites leaves a pending link "frank" (an accepted invite, with
// its incarnation), a removed one's tombstone, an import of bob's, and an
// open invite for "dave" (sweepCode).
func seedInvites(t *testing.T, svc *core.Service) {
	t.Helper()
	hank, _, err := svc.CreateLinkInvite(t.Context(), core.LinkInviteOptions{Name: "hank", URL: "http://h", ServerKey: storetest.MachineKey(250)})
	if err != nil {
		t.Fatal(err)
	}
	if _, why, err := svc.AcceptLinkInvite(t.Context(), storetest.MachineKey(205), wire.LinkAcceptRequest{InviteID: hank.IDText(), Secret: hank.Secret[:],
		URL: "https://h.example", Prefix: netip.MustParsePrefix("fd66::/48")}); err != nil || why != "" {
		t.Fatal(why, err)
	}
	if err := svc.RemoveLink(t.Context(), "hank"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ImportLink(t.Context(), core.Link{Name: "bob", PeerKey: storetest.MachineKey(200)}, []wire.LinkNode{{Name: "m",
		NodeKey: storetest.NodeKey(91), DiscoKey: storetest.DiscoKey(91), Addr: netip.MustParseAddr("fd44:5555:6666::8")}}); err != nil {
		t.Fatal(err)
	}
	code, _, err := svc.CreateLinkInvite(t.Context(), core.LinkInviteOptions{Name: "frank", URL: "http://f", ServerKey: storetest.MachineKey(250)})
	if err != nil {
		t.Fatal(err)
	}
	_, why, err := svc.AcceptLinkInvite(t.Context(), storetest.MachineKey(204), wire.LinkAcceptRequest{InviteID: code.IDText(), Secret: code.Secret[:],
		URL: "https://f.example", Prefix: netip.MustParsePrefix("fd55::/48")})
	if err != nil || why != "" {
		t.Fatal(why, err)
	}
	if sweepCode, _, err = svc.CreateLinkInvite(t.Context(), core.LinkInviteOptions{Name: "dave", URL: "http://d", ServerKey: storetest.MachineKey(250)}); err != nil {
		t.Fatal(err)
	}
}
