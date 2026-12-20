package core_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

func (t faultTx) LinkImports(name string) (core.LinkImports, error) {
	if err := t.f.failing("LinkImports"); err != nil {
		return core.LinkImports{}, err
	}
	return t.Tx.LinkImports(name)
}

func (t faultTx) SetLinkImports(name string, im core.LinkImports) error {
	if err := t.f.failing("SetLinkImports"); err != nil {
		return err
	}
	return t.Tx.SetLinkImports(name, im)
}

func (t faultTx) SetLinkContact(name string, at time.Time) error {
	if err := t.f.failing("SetLinkContact"); err != nil {
		return err
	}
	return t.Tx.SetLinkContact(name, at)
}

func (t faultTx) LinkInvite(id string) (core.LinkInvite, error) {
	if err := t.f.failing("LinkInvite"); err != nil {
		return core.LinkInvite{}, err
	}
	return t.Tx.LinkInvite(id)
}

func (t faultTx) LinkInvites() ([]core.LinkInvite, error) {
	if err := t.f.failing("LinkInvites"); err != nil {
		return nil, err
	}
	return t.Tx.LinkInvites()
}

func (t faultTx) InsertLinkInvite(i core.LinkInvite) error {
	if err := t.f.failing("InsertLinkInvite"); err != nil {
		return err
	}
	return t.Tx.InsertLinkInvite(i)
}

func (t faultTx) MarkLinkInviteUsed(id string) error {
	if err := t.f.failing("MarkLinkInviteUsed"); err != nil {
		return err
	}
	return t.Tx.MarkLinkInviteUsed(id)
}

func (t faultTx) DeleteLinkInvite(id string) error {
	if err := t.f.failing("DeleteLinkInvite"); err != nil {
		return err
	}
	return t.Tx.DeleteLinkInvite(id)
}

func (t faultTx) LinkTombstones() ([]core.LinkTombstone, error) {
	if err := t.f.failing("LinkTombstones"); err != nil {
		return nil, err
	}
	return t.Tx.LinkTombstones()
}

func (t faultTx) InsertLinkTombstone(ts core.LinkTombstone) error {
	if err := t.f.failing("InsertLinkTombstone"); err != nil {
		return err
	}
	return t.Tx.InsertLinkTombstone(ts)
}

var (
	aliceKey  = storetest.MachineKey(300) // this server's key, in the codes it prints
	bobURL    = "https://bob.example:8080"
	aliceURL  = "https://alice.example:8443"
	otherKey  = storetest.MachineKey(201) // a server that is not bob
	otherPref = netip.MustParsePrefix("fd77::/48")
)

func inviteOpts(name string) core.LinkInviteOptions {
	return core.LinkInviteOptions{Name: name, URL: aliceURL, ServerKey: aliceKey}
}

func (e *linkEnv) invite(t *testing.T, o core.LinkInviteOptions) wire.LinkInvite {
	t.Helper()
	code, _, err := e.svc.CreateLinkInvite(t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// acceptReq is bob's accept of code.
func acceptReq(code wire.LinkInvite) wire.LinkAcceptRequest {
	return wire.LinkAcceptRequest{InviteID: code.IDText(), Secret: code.Secret[:], URL: bobURL, Prefix: bobPrefix}
}

func (e *linkEnv) gen(t *testing.T) uint64 {
	t.Helper()
	g, err := e.store.Generation(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func (e *linkEnv) mustLink(t *testing.T, name string) core.Link {
	t.Helper()
	links, err := e.svc.Links(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range links {
		if l.Name == name {
			return l
		}
	}
	t.Fatalf("no link %q in %+v", name, links)
	return core.Link{}
}

// The code carries the server's key and URL and the invite's ID and
// secret, and round-trips through its text; the store holds the secret's
// hash only; the write bumps the generation.
func TestP7_2_CreateLinkInvite(t *testing.T) {
	e := newLinkEnv(t)
	g := e.gen(t)
	code, inv, err := e.svc.CreateLinkInvite(t.Context(), inviteOpts("bob"))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := wire.ParseLinkInvite(code.String())
	if err != nil || parsed != code || !code.Confirm || code.ServerKey != aliceKey || code.URL != aliceURL {
		t.Fatalf("code %+v (parsed %+v, %v)", code, parsed, err)
	}
	if inv.ID != code.IDText() || inv.Hash != sha256.Sum256(code.Secret[:]) || inv.Name != "bob" || !inv.PeerKey.IsZero() ||
		!inv.Created.Equal(t0) || !inv.Expires.Equal(t0.Add(core.DefaultLinkInviteExpiry)) || inv.Used {
		t.Fatalf("invite %+v", inv)
	}
	if e.gen(t) != g+1 || !e.logs.Has("link bob: invite "+inv.ID+" created") {
		t.Fatal("no generation bump or log")
	}
	is, err := e.svc.ListLinkInvites(t.Context())
	if err != nil || len(is) != 1 || is[0].ID != inv.ID || is[0].Hash != inv.Hash {
		t.Fatalf("ListLinkInvites = %+v, %v", is, err)
	}
	// Bound: the code says no confirmation is needed.
	o := inviteOpts("carol")
	o.PeerKey, o.Expiry = otherKey, core.MaxLinkInviteExpiry
	code, inv, err = e.svc.CreateLinkInvite(t.Context(), o)
	if err != nil || code.Confirm || inv.PeerKey != otherKey || !inv.Expires.Equal(t0.Add(24*time.Hour)) {
		t.Fatalf("bound invite %+v %+v %v", code, inv, err)
	}
	if err := e.svc.RevokeLinkInvite(t.Context(), inv.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RevokeLinkInvite(t.Context(), inv.ID); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("revoking twice: %v", err)
	}
	if is, _ := e.svc.ListLinkInvites(t.Context()); len(is) != 1 {
		t.Fatalf("after revoke: %+v", is)
	}
}

// countRand fills each Read with a counter's next value, so no two reads
// repeat (SeqRand's one-byte counter wraps).
type countRand struct {
	mu sync.Mutex
	n  uint64
}

func (r *countRand) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.n++
	clear(p)
	for i := range min(len(p), 8) {
		p[i] = byte(r.n >> (8 * i))
	}
	return len(p), nil
}

func TestP7_2_CreateLinkInviteRefusals(t *testing.T) {
	e := newLinkEnv(t, func(d *core.Deps) { d.ReservedKeys, d.Random = [][32]byte{aliceKey.Raw32()}, &countRand{} })
	e.link(t, nil)
	e.invite(t, inviteOpts("carol"))
	mod := func(f func(*core.LinkInviteOptions)) core.LinkInviteOptions { o := inviteOpts("dave"); f(&o); return o }
	for name, o := range map[string]core.LinkInviteOptions{
		"bad name":       mod(func(o *core.LinkInviteOptions) { o.Name = "Dave!" }),
		"bad URL":        mod(func(o *core.LinkInviteOptions) { o.URL = "ftp://x" }),
		"long expiry":    mod(func(o *core.LinkInviteOptions) { o.Expiry = core.MaxLinkInviteExpiry + 1 }),
		"negative":       mod(func(o *core.LinkInviteOptions) { o.Expiry = -time.Second }),
		"no server key":  mod(func(o *core.LinkInviteOptions) { o.ServerKey = keys.MachinePublic{} }),
		"a link's name":  mod(func(o *core.LinkInviteOptions) { o.Name = "bob" }),
		"an open invite": mod(func(o *core.LinkInviteOptions) { o.Name = "carol" }),
		"own key":        mod(func(o *core.LinkInviteOptions) { o.PeerKey = aliceKey }),
		"a link's key":   mod(func(o *core.LinkInviteOptions) { o.PeerKey = bobKey }),
	} {
		if _, _, err := e.svc.CreateLinkInvite(t.Context(), o); !errors.Is(err, core.ErrInvalidLink) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// An expired invite is not open: its name is free again.
	e.clock.Advance(core.DefaultLinkInviteExpiry)
	e.invite(t, inviteOpts("carol"))
	// At most MaxLinkInvites open.
	for i := 1; i < core.MaxLinkInvites; i++ {
		e.invite(t, inviteOpts(fmt.Sprintf("x%d", i)))
	}
	if _, _, err := e.svc.CreateLinkInvite(t.Context(), inviteOpts("y")); !errors.Is(err, core.ErrInvalidLink) || !strings.Contains(err.Error(), "open invites") {
		t.Fatalf("over the cap: %v", err)
	}
	// Store failures (with room for one more invite).
	if err := e.svc.RevokeLinkInvite(t.Context(), mustInvites(t, e)[len(mustInvites(t, e))-1].ID); err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"Update", "Links", "LinkInvites", "InsertLinkInvite"} {
		e.store.set(op)
		if _, _, err := e.svc.CreateLinkInvite(t.Context(), inviteOpts("z")); !errors.Is(err, errFault) {
			t.Errorf("%s failing: %v", op, err)
		}
	}
	e.store.set("View")
	if _, err := e.svc.ListLinkInvites(t.Context()); !errors.Is(err, errFault) {
		t.Fatalf("list: %v", err)
	}
	e.store.set()
	e.svc = core.New(core.Deps{Store: e.store, Clock: e.clock, Random: &flakyRand{}})
	if _, _, err := e.svc.CreateLinkInvite(t.Context(), inviteOpts("z")); err == nil || !strings.Contains(err.Error(), "no randomness") {
		t.Fatalf("an invite without randomness: %v", err)
	}
}

func mustInvites(t *testing.T, e *linkEnv) []core.LinkInvite {
	t.Helper()
	is, err := e.svc.ListLinkInvites(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return is
}

// An accept makes the link: named by the invite, the peer's key, URL and
// /48, a fresh incarnation, pending (the invite was not bound); the
// invite is used; the answer has the incarnation and this server's /48.
func TestP7_2_AcceptLinkInvite(t *testing.T) {
	e := newLinkEnv(t)
	code := e.invite(t, inviteOpts("bob"))
	g, all := e.gen(t), e.notes.allCount()
	resp, why, err := e.svc.AcceptLinkInvite(t.Context(), bobKey, acceptReq(code))
	if err != nil || why != "" {
		t.Fatalf("accept: %q %v", why, err)
	}
	l := e.mustLink(t, "bob")
	if !l.Pending || l.PeerKey != bobKey || l.URL != bobURL || l.Prefix != bobPrefix || l.Incarnation == 0 || l.Incarnation != resp.Incarnation ||
		!resp.Pending || resp.Prefix != e.pool.IPv6 || resp.Validate() != nil {
		t.Fatalf("link %+v, answer %+v", l, resp)
	}
	if e.gen(t) != g+1 || e.notes.allCount() != all+1 || !e.logs.Has("pending until its key is confirmed") {
		t.Fatal("no generation bump, notification or log")
	}
	is, _ := e.svc.ListLinkInvites(t.Context())
	if !is[0].Used {
		t.Fatal("invite not used")
	}
	// Used: the second accept, even from bob, is refused, and says so.
	_, why, err = e.svc.AcceptLinkInvite(t.Context(), bobKey, acceptReq(code))
	if err != nil || !strings.Contains(why, "already used") {
		t.Fatalf("second accept: %q %v", why, err)
	}
}

// Refusals write nothing: an unknown ID and a wrong secret get the one
// fixed text, the rest a reason; the invite stays usable.
func TestP7_2_AcceptRefusals(t *testing.T) {
	e := newLinkEnv(t, func(d *core.Deps) { d.ReservedKeys = [][32]byte{aliceKey.Raw32()} })
	code := e.invite(t, inviteOpts("bob"))
	o := inviteOpts("carol")
	o.PeerKey = otherKey
	bound := e.invite(t, o)
	if _, err := e.svc.AddStaticLink(t.Context(), core.LinkOptions{Name: "dave", PeerKey: storetest.MachineKey(202), URL: "http://d", Prefix: netip.MustParsePrefix("fd88::/48")}); err != nil {
		t.Fatal(err)
	}
	mod := func(f func(*wire.LinkAcceptRequest)) wire.LinkAcceptRequest { r := acceptReq(code); f(&r); return r }
	g := e.gen(t)
	for name, c := range map[string]struct {
		peer keys.MachinePublic
		req  wire.LinkAcceptRequest
		want string
	}{
		"unknown ID":      {bobKey, mod(func(r *wire.LinkAcceptRequest) { r.InviteID = "0000000000000000" }), core.InviteRefused},
		"wrong secret":    {bobKey, mod(func(r *wire.LinkAcceptRequest) { r.Secret = make([]byte, 32) }), core.InviteRefused},
		"bound elsewhere": {bobKey, acceptReq(bound), "is for server key " + otherKey.String()},
		"own key":         {aliceKey, acceptReq(code), "this server's own key"},
		"a link's key":    {storetest.MachineKey(202), acceptReq(code), `link "dave" has peer key`},
		"private URL":     {bobKey, mod(func(r *wire.LinkAcceptRequest) { r.URL = "http://10.0.0.1:8080" }), "not a public address"},
		"loopback URL":    {bobKey, mod(func(r *wire.LinkAcceptRequest) { r.URL = "http://[::1]:8080" }), "not a public address"},
		"bad URL":         {bobKey, mod(func(r *wire.LinkAcceptRequest) { r.URL = "http://a/b" }), "URL"},
		"prefix overlap":  {bobKey, mod(func(r *wire.LinkAcceptRequest) { r.Prefix = netip.MustParsePrefix("fd88::/48") }), "overlaps link"},
		"own prefix":      {bobKey, mod(func(r *wire.LinkAcceptRequest) { r.Prefix = e.pool.IPv6 }), "overlaps this server's overlay"},
		"prefix not ULA":  {bobKey, mod(func(r *wire.LinkAcceptRequest) { r.Prefix = netip.MustParsePrefix("2001:db8::/48") }), "inside fd00::/8"},
	} {
		_, why, err := e.svc.AcceptLinkInvite(t.Context(), c.peer, c.req)
		if err != nil || !strings.Contains(why, c.want) {
			t.Errorf("%s: %q %v, want %q", name, why, err, c.want)
		}
	}
	if e.gen(t) != g || len(mustLinks(t, e)) != 1 {
		t.Fatal("a refusal wrote")
	}
	// The bound invite then works for its key, and the link is active at
	// once; the plain one still works for bob.
	resp, why, err := e.svc.AcceptLinkInvite(t.Context(), otherKey, wire.LinkAcceptRequest{InviteID: bound.IDText(), Secret: bound.Secret[:],
		URL: "https://carol.example", Prefix: otherPref})
	if err != nil || why != "" || resp.Pending || e.mustLink(t, "carol").Pending || !e.logs.Has("active (the invite was bound to its key)") {
		t.Fatalf("bound accept: %+v %q %v", resp, why, err)
	}
	if _, why, err := e.svc.AcceptLinkInvite(t.Context(), bobKey, acceptReq(code)); err != nil || why != "" {
		t.Fatalf("bob's accept after the refusals: %q %v", why, err)
	}
	// A private URL is fine with LinkAllowPrivate.
	p := newLinkEnv(t, func(d *core.Deps) { d.LinkAllowPrivate = true })
	code = p.invite(t, inviteOpts("bob"))
	r := acceptReq(code)
	r.URL = "http://127.0.0.1:8080"
	if _, why, err := p.svc.AcceptLinkInvite(t.Context(), bobKey, r); err != nil || why != "" {
		t.Fatalf("private URL allowed: %q %v", why, err)
	}
}

func mustLinks(t *testing.T, e *linkEnv) []core.Link {
	t.Helper()
	links, err := e.svc.Links(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return links
}

// Expiry is the inviter's clock only: an accept a nanosecond before the
// expiry works, one at it is refused.
func TestP7_2_AcceptExpiryOnInviterClock(t *testing.T) {
	e := newLinkEnv(t)
	code := e.invite(t, inviteOpts("bob"))
	e.clock.Advance(core.DefaultLinkInviteExpiry)
	if _, why, err := e.svc.AcceptLinkInvite(t.Context(), bobKey, acceptReq(code)); err != nil || !strings.Contains(why, "expired") {
		t.Fatalf("at the expiry: %q %v", why, err)
	}
	f := newLinkEnv(t)
	code = f.invite(t, inviteOpts("bob"))
	f.clock.Advance(core.DefaultLinkInviteExpiry - time.Nanosecond)
	if _, why, err := f.svc.AcceptLinkInvite(t.Context(), bobKey, acceptReq(code)); err != nil || why != "" {
		t.Fatalf("just before the expiry: %q %v", why, err)
	}
}

// Single use under concurrent accepts: of many servers accepting one
// code at once, exactly one gets the link.
func TestP7_2_ConcurrentAccepts(t *testing.T) {
	e := newLinkEnv(t)
	code := e.invite(t, inviteOpts("bob"))
	const n = 16
	var wg sync.WaitGroup
	whys := make([]string, n)
	for i := range n {
		wg.Go(func() {
			r := acceptReq(code)
			r.Prefix = netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfd, 0x10, byte(i)}), 48)
			var err error
			if _, whys[i], err = e.svc.AcceptLinkInvite(context.Background(), storetest.MachineKey(400+i), r); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	won := 0
	for _, why := range whys {
		switch {
		case why == "":
			won++
		case !strings.Contains(why, "already used"):
			t.Errorf("refusal %q", why)
		}
	}
	if won != 1 || len(mustLinks(t, e)) != 1 {
		t.Fatalf("%d accepts won, links %+v", won, mustLinks(t, e))
	}
}

func TestP7_2_AcceptStoreFailures(t *testing.T) {
	e := newLinkEnv(t)
	code := e.invite(t, inviteOpts("bob"))
	for _, op := range []string{"Update", "LinkInvite", "LinkTombstones", "Links", "Pool", "Nodes", "MarkLinkInviteUsed", "InsertLink", "BumpGeneration"} {
		e.store.set(op)
		if _, why, err := e.svc.AcceptLinkInvite(t.Context(), bobKey, acceptReq(code)); !errors.Is(err, errFault) || why != "" {
			t.Errorf("%s failing: %q %v", op, why, err)
		}
	}
	e.store.set()
	e.store.failAfter("Pool", 2) // the third read: the answer's prefix
	if _, why, err := e.svc.AcceptLinkInvite(t.Context(), bobKey, acceptReq(code)); !errors.Is(err, errFault) || why != "" {
		t.Errorf("the last Pool failing: %q %v", why, err)
	}
	e.store.failAfter("", 0)
	if len(mustLinks(t, e)) != 0 {
		t.Fatal("a failed accept left a link")
	}
	// Randomness failing for the incarnation.
	rnd := &flakyRand{ok: 1 << 30}
	r := newLinkEnv(t, func(d *core.Deps) { d.Random = rnd })
	code = r.invite(t, inviteOpts("bob"))
	rnd.ok = 0
	if _, _, err := r.svc.AcceptLinkInvite(t.Context(), bobKey, acceptReq(code)); err == nil || !strings.Contains(err.Error(), "no randomness") {
		t.Fatalf("no randomness for the incarnation: %v", err)
	}
}

// flakyRand serves ok reads from a SeqRand, then fails.
type flakyRand struct {
	ok  int
	seq storetest.SeqRand
}

func (r *flakyRand) Read(p []byte) (int, error) {
	if r.ok == 0 {
		return 0, errors.New("no randomness")
	}
	r.ok--
	return r.seq.Read(p)
}

// seqVals reads its values in turn (8 bytes each), then zeros.
type seqVals struct{ vals [][]byte }

func (r *seqVals) Read(p []byte) (int, error) {
	clear(p)
	if len(r.vals) > 0 {
		copy(p, r.vals[0])
		r.vals = r.vals[1:]
	}
	return len(p), nil
}

// A new incarnation is never zero nor a removed link's.
func TestP7_2_IncarnationSkipsTombstones(t *testing.T) {
	rnd := &seqVals{}
	e := newLinkEnv(t, func(d *core.Deps) { d.Random = rnd })
	if err := e.store.Update(t.Context(), func(tx core.Tx) error {
		return tx.InsertLinkTombstone(core.LinkTombstone{Incarnation: 7, PeerKey: bobKey, Name: "bob", Removed: t0})
	}); err != nil {
		t.Fatal(err)
	}
	rnd.vals = [][]byte{make([]byte, 40)} // the invite's ID and secret
	code := e.invite(t, inviteOpts("bob"))
	code.Secret = [32]byte{}
	rnd.vals = [][]byte{{0, 0, 0, 0, 0, 0, 0, 0}, {0, 0, 0, 0, 0, 0, 0, 7}, {0, 0, 0, 0, 0, 0, 0, 9}}
	resp, why, err := e.svc.AcceptLinkInvite(t.Context(), bobKey, acceptReq(code))
	if err != nil || why != "" || resp.Incarnation != 9 {
		t.Fatalf("accept: %+v %q %v", resp, why, err)
	}
}

// Confirming checks the full key: a wrong one leaves the link pending; the
// right one makes it active (once is enough; again changes nothing).
func TestP7_2_ConfirmLink(t *testing.T) {
	e := newLinkEnv(t)
	code := e.invite(t, inviteOpts("bob"))
	if _, _, err := e.svc.AcceptLinkInvite(t.Context(), bobKey, acceptReq(code)); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ConfirmLink(t.Context(), "bob", otherKey); !errors.Is(err, core.ErrInvalidLink) || !strings.Contains(err.Error(), "do not confirm") {
		t.Fatalf("wrong key: %v", err)
	}
	if !e.mustLink(t, "bob").Pending {
		t.Fatal("a wrong key confirmed the link")
	}
	if err := e.svc.ConfirmLink(t.Context(), "carol", bobKey); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("no such link: %v", err)
	}
	g := e.gen(t)
	for range 2 {
		if err := e.svc.ConfirmLink(t.Context(), "bob", bobKey); err != nil {
			t.Fatal(err)
		}
	}
	if e.mustLink(t, "bob").Pending || e.gen(t) != g+2 || !e.logs.Has("link bob: peer key "+bobKey.String()+" confirmed") {
		t.Fatal("not confirmed")
	}
}

// A pending link exchanges nothing: no export, no feed, no import, no
// netmap peers, no rules compiled; once confirmed it does.
func TestP7_2_PendingExchangesNothing(t *testing.T) {
	e := newLinkEnv(t)
	code := e.invite(t, inviteOpts("bob"))
	resp, _, err := e.svc.AcceptLinkInvite(t.Context(), bobKey, acceptReq(code))
	if err != nil {
		t.Fatal(err)
	}
	inc := resp.Incarnation
	if err := e.svc.SetLinkExports(t.Context(), "bob", []string{"tag:x"}); err != nil {
		t.Fatal(err)
	}
	for _, r := range []core.LinkRule{webRule, laptopRule} {
		if err := e.svc.AddLinkRule(t.Context(), "bob", r); err != nil {
			t.Fatal(err)
		}
	}
	lk := e.mustLink(t, "bob")
	if _, _, err := e.svc.ExportTo(t.Context(), bobKey, inc); !errors.Is(err, core.ErrNotAuthorized) {
		t.Fatalf("export of a pending link: %v", err)
	}
	k := &feedSink{}
	if err := e.svc.ServeLinkFeed(t.Context(), bobKey, inc, k); !errors.Is(err, core.ErrNotAuthorized) || len(k.all()) != 0 {
		t.Fatalf("feed of a pending link: %v, sent %v", err, k.all())
	}
	if _, err := e.svc.ImportLink(t.Context(), lk, []wire.LinkNode{linkNode(1)}); !errors.Is(err, core.ErrNotAuthorized) {
		t.Fatalf("import over a pending link: %v", err)
	}
	if err := e.svc.LinkContact(t.Context(), lk); !errors.Is(err, core.ErrNotAuthorized) {
		t.Fatalf("contact over a pending link: %v", err)
	}
	nm := e.mapOf(t, 2)
	if len(nm.Peers) != 2 || strings.Contains(fmt.Sprint(nm.PacketFilter), bobPrefix.Addr().String()) {
		t.Fatalf("pending link in node 2's netmap: %+v", nm)
	}
	if err := e.svc.ConfirmLink(t.Context(), "bob", bobKey); err != nil {
		t.Fatal(err)
	}
	lk.Pending = false
	if _, snap, err := e.svc.ExportTo(t.Context(), bobKey, inc); err != nil || len(snap) != 2 {
		t.Fatalf("export once confirmed: %+v %v", snap, err)
	}
	if _, err := e.svc.ImportLink(t.Context(), lk, []wire.LinkNode{linkNode(1)}); err != nil {
		t.Fatal(err)
	}
	if nm := e.mapOf(t, 2); len(nm.Peers) != 3 {
		t.Fatalf("node 2's netmap once confirmed: %+v", names(nm.Peers))
	}
}

// A removed link's incarnation is never accepted again: its peer's feed
// request gets Unlink (also when a new link to the same key exists), and
// an accepter refuses it.
func TestP7_2_TombstonesRefused(t *testing.T) {
	e := newLinkEnv(t)
	o := inviteOpts("bob")
	o.PeerKey = bobKey
	resp, _, err := e.svc.AcceptLinkInvite(t.Context(), bobKey, acceptReq(e.invite(t, o)))
	if err != nil {
		t.Fatal(err)
	}
	old := resp.Incarnation
	if err := e.svc.RemoveLink(t.Context(), "bob"); err != nil {
		t.Fatal(err)
	}
	unlinked := func(when string, inc uint64) {
		t.Helper()
		if _, _, err := e.svc.ExportTo(t.Context(), bobKey, inc); !errors.Is(err, core.ErrUnlinked) {
			t.Fatalf("%s: export: %v", when, err)
		}
		k := &feedSink{}
		if err := e.svc.ServeLinkFeed(t.Context(), bobKey, inc, k); err != nil || len(k.all()) != 1 || !k.all()[0].Unlink {
			t.Fatalf("%s: feed: %v, sent %+v", when, err, k.all())
		}
	}
	unlinked("removed", old)
	if !e.logs.Has("asked for a feed of a link this server removed") {
		t.Fatal("no log")
	}
	// Bob is invited again: the new link serves only its own incarnation.
	resp, _, err = e.svc.AcceptLinkInvite(t.Context(), bobKey, acceptReq(e.invite(t, o)))
	if err != nil || resp.Incarnation == old {
		t.Fatal(resp, err)
	}
	unlinked("invited again", old)
	if _, _, err := e.svc.ExportTo(t.Context(), bobKey, resp.Incarnation); err != nil {
		t.Fatalf("the new incarnation: %v", err)
	}
	// A static link and a feed with an incarnation (or the reverse).
	unlinked("static request on an invite link", 0)
	// The accepter's side refuses a tombstoned or zero incarnation.
	b := newLinkEnv(t)
	if err := b.store.Update(t.Context(), func(tx core.Tx) error {
		return tx.InsertLinkTombstone(core.LinkTombstone{Incarnation: old, PeerKey: aliceKey, Name: "alice", Removed: t0})
	}); err != nil {
		t.Fatal(err)
	}
	alice := core.LinkOptions{Name: "alice", PeerKey: aliceKey, URL: aliceURL, Prefix: otherPref}
	for _, inc := range []uint64{old, 0} {
		if _, err := b.svc.AddAcceptedLink(t.Context(), alice, inc, true); !errors.Is(err, core.ErrInvalidLink) {
			t.Fatalf("incarnation %d: %v", inc, err)
		}
	}
	for _, op := range []string{"LinkTombstones", "Links"} {
		b.store.set(op)
		if _, err := b.svc.AddAcceptedLink(t.Context(), alice, old+1, true); !errors.Is(err, errFault) {
			t.Fatalf("%s failing: %v", op, err)
		}
	}
	b.store.set()
	l, err := b.svc.AddAcceptedLink(t.Context(), alice, old+1, false)
	if err != nil || !l.Pending || l.Incarnation != old+1 || !b.mustLink(t, "alice").Pending {
		t.Fatalf("accepted link %+v %v", l, err)
	}
	// Tombstone reads failing.
	e.store.set("LinkTombstones")
	if _, _, err := e.svc.ExportTo(t.Context(), storetest.MachineKey(5), 0); !errors.Is(err, errFault) {
		t.Fatalf("export with tombstones failing: %v", err)
	}
	e.store.set("InsertLinkTombstone")
	if err := e.svc.RemoveLink(t.Context(), "bob"); !errors.Is(err, errFault) {
		t.Fatalf("remove with the tombstone failing: %v", err)
	}
	e.store.set("Links")
	if err := e.svc.RemoveLink(t.Context(), "bob"); !errors.Is(err, errFault) {
		t.Fatalf("remove with Links failing: %v", err)
	}
}

// The accepter checks what it can before dialing, the code's URL
// included.
func TestP7_2_CheckLinkAccept(t *testing.T) {
	const u = "https://inviter.example"
	e := newLinkEnv(t, func(d *core.Deps) { d.ReservedKeys = [][32]byte{aliceKey.Raw32()} })
	e.link(t, nil)
	p, err := e.svc.CheckLinkAccept(t.Context(), "alice", otherKey, u)
	if err != nil || p != e.pool.IPv6 {
		t.Fatalf("CheckLinkAccept = %v, %v", p, err)
	}
	for name, c := range map[string]struct {
		name string
		key  keys.MachinePublic
		url  string
	}{"bad name": {"A!", otherKey, u}, "taken name": {"bob", otherKey, u}, "taken key": {"carol", bobKey, u}, "own key": {"carol", aliceKey, u},
		"userinfo": {"carol", otherKey, "https://user@inviter.example"}, "path": {"carol", otherKey, "https://inviter.example/x"},
		"scheme": {"carol", otherKey, "ftp://inviter.example"}} {
		if _, err := e.svc.CheckLinkAccept(t.Context(), c.name, c.key, c.url); !errors.Is(err, core.ErrInvalidLink) {
			t.Errorf("%s: %v", name, err)
		}
	}
	e.store.set("Links")
	if _, err := e.svc.CheckLinkAccept(t.Context(), "alice", otherKey, u); !errors.Is(err, errFault) {
		t.Fatalf("Links failing: %v", err)
	}
}

func TestP7_2_Caller(t *testing.T) {
	e := newLinkEnv(t)
	c, err := e.svc.Caller(t.Context(), bobKey)
	if err != nil || c.Known || c.Invites {
		t.Fatalf("stranger, no invite: %+v %v", c, err)
	}
	e.link(t, nil)
	e.invite(t, inviteOpts("carol"))
	if c, _ := e.svc.Caller(t.Context(), bobKey); !c.Known || !c.Invites {
		t.Fatalf("linked, invite open: %+v", c)
	}
	e.clock.Advance(core.DefaultLinkInviteExpiry)
	if c, _ := e.svc.Caller(t.Context(), otherKey); c.Known || c.Invites {
		t.Fatalf("a stranger, invite expired: %+v", c)
	}
	// A removed link, static too, leaves a tombstone: its peer is known
	// (it is answered Unlink).
	if err := e.svc.RemoveLink(t.Context(), "bob"); err != nil {
		t.Fatal(err)
	}
	if c, _ := e.svc.Caller(t.Context(), bobKey); !c.Known {
		t.Fatalf("tombstoned: %+v", c)
	}
	for _, op := range []string{"View", "Links", "LinkTombstones", "LinkInvites"} {
		e.store.set(op)
		if _, err := e.svc.Caller(t.Context(), bobKey); !errors.Is(err, errFault) {
			t.Errorf("%s failing: %v", op, err)
		}
	}
}

func TestP7_2_LinkAddrRefused(t *testing.T) {
	for _, s := range []string{"0.0.0.0", "::", "127.0.0.1", "::1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "100.64.0.1", "169.254.1.1",
		"fe80::1", "fd00::1", "224.0.0.1", "ff02::1", "ff01::1", "0.1.2.3", "240.0.0.1", "255.255.255.255", "::ffff:10.0.0.1", "fe80::1%eth0",
		// Review fix round: protocol assignments, benchmarking, site-local,
		// and IPv6 forms that carry a refused IPv4 address (NAT64,
		// local-use NAT64 in each RFC 6052 layout, 6to4, IPv4-compatible).
		"192.0.0.192", "198.18.0.1", "198.19.255.255", "fec0::1", "64:ff9b::a9fe:a9fe", "64:ff9b::7f00:1", "64:ff9b::a00:1",
		"64:ff9b:1:a00:1::", "64:ff9b:1:a:1::", "64:ff9b:1:0:a:1::", "64:ff9b:1::a00:1", "2002:a00:1::1", "2002:a9fe:a9fe::", "::a00:1", "::7f00:1"} {
		if !core.LinkAddrRefused(netip.MustParseAddr(s)) {
			t.Errorf("%s allowed", s)
		}
	}
	for _, s := range []string{"203.0.113.7", "8.8.8.8", "2001:db8::1", "::ffff:203.0.113.7", "64:ff9b::808:808", "2002:808:808::1", "::808:808", "192.0.1.1"} {
		if core.LinkAddrRefused(netip.MustParseAddr(s)) {
			t.Errorf("%s refused", s)
		}
	}
	if !core.LinkAddrRefused(netip.Addr{}) {
		t.Error("the zero address allowed")
	}
}

// What a link imported is stored with its last contact; a feed that ends
// keeps it for the stale TTL from then; a keepalive keeps the feed live;
// an unlink drops it at once, in memory and in the store.
func TestP7_2_ImportsPersistAndUnlink(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, []string{"tag:x"}, webRule, laptopRule)
	lk := e.mustLink(t, "bob")
	e.importBob(t, linkNode(1), linkNode(2))
	st := e.statuses(t)
	if len(st) != 1 || st[0].Imported != 2 || st[0].Exported != 2 || !st[0].Contact.Equal(t0) {
		t.Fatalf("statuses %+v", st)
	}
	e.clock.Advance(time.Minute)
	if err := e.svc.LinkContact(t.Context(), lk); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(time.Minute)
	e.svc.LinkFeedEnded(lk)
	if st := e.statuses(t); !st[0].Contact.Equal(t0.Add(time.Minute)) || len(e.svc.Imported("bob")) != 2 {
		t.Fatalf("after the feed ended: %+v %v", st, names(e.svc.Imported("bob")))
	}
	// Another incarnation (a link changed under the feed): nothing.
	other := lk
	other.Incarnation = 5
	if err := e.svc.LinkContact(t.Context(), other); !errors.Is(err, core.ErrNotAuthorized) {
		t.Fatalf("contact over another incarnation: %v", err)
	}
	e.svc.LinkFeedEnded(other)
	if err := e.svc.Unlinked(t.Context(), other); err != nil || len(e.svc.Imported("bob")) != 2 {
		t.Fatalf("unlinked (another incarnation) %v: memory %v", err, e.svc.Imported("bob"))
	}
	e.importBob(t, linkNode(1))
	if err := e.svc.Unlinked(t.Context(), lk); err != nil || e.svc.Imported("bob") != nil || e.statuses(t)[0].Imported != 0 || !e.logs.Has("the peer removed the link") {
		t.Fatalf("unlinked: %v, %v %+v", err, e.svc.Imported("bob"), e.statuses(t))
	}
	// Store failures.
	e.importBob(t, linkNode(1))
	e.store.set("SetLinkContact")
	if err := e.svc.LinkContact(t.Context(), lk); !errors.Is(err, errFault) {
		t.Fatalf("contact with the store failing: %v", err)
	}
	e.store.set("SetLinkImports")
	if err := e.svc.Unlinked(t.Context(), lk); !errors.Is(err, errFault) || e.svc.Imported("bob") != nil {
		t.Fatalf("unlinked with the store failing: %v (memory dropped anyway: %v)", err, e.svc.Imported("bob"))
	}
	e.store.set("SetLinkImports")
	if _, err := e.svc.ImportLink(t.Context(), lk, make([]wire.LinkNode, core.DefaultLinkMaxImports+1)); !errors.Is(err, errFault) {
		t.Fatalf("refused snapshot with the store failing: %v", err)
	}
	for _, op := range []string{"View", "Links", "Pool", "Nodes", "LinkImports"} {
		e.store.set(op)
		if _, err := e.svc.LinkStatuses(t.Context()); !errors.Is(err, errFault) {
			t.Errorf("statuses with %s failing: %v", op, err)
		}
	}
}

func (e *linkEnv) statuses(t *testing.T) []core.LinkStatus {
	t.Helper()
	st, err := e.svc.LinkStatuses(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// runEnv is a linkEnv with Run going (fake clock) and a second Service,
// cli, on the same store.
type runEnv struct {
	*linkEnv
	stop func()
}

func newRunEnv(t *testing.T, e *linkEnv) *runEnv {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); e.svc.Run(ctx) }()
	r := &runEnv{linkEnv: e, stop: func() { cancel(); <-done }}
	t.Cleanup(r.stop)
	return r
}

// The stale TTL runs only while the feed is down, from the last contact:
// imports stay until it has passed, then go (memory and store).
func TestP7_2_StaleTTL(t *testing.T) {
	e := newLinkEnv(t, func(d *core.Deps) { d.LinkStaleTTL = time.Minute })
	e.link(t, []string{"tag:x"}, webRule, laptopRule)
	lk := e.mustLink(t, "bob")
	r := newRunEnv(t, e)
	e.importBob(t, linkNode(1))
	// Live: no expiry, however long.
	for range 3 {
		e.clock.Advance(time.Minute)
	}
	if e.svc.Imported("bob") == nil {
		t.Fatal("a live feed's imports expired")
	}
	// The last frame (a keepalive), then the feed ends.
	if err := e.svc.LinkContact(t.Context(), lk); err != nil {
		t.Fatal(err)
	}
	e.svc.LinkFeedEnded(lk)
	e.clock.Advance(59 * time.Second)
	time.Sleep(10 * time.Millisecond)
	if e.svc.Imported("bob") == nil {
		t.Fatal("expired before the TTL")
	}
	eventually(t, "the TTL to drop the imports", func() bool { e.clock.Advance(time.Second); return e.svc.Imported("bob") == nil })
	eventually(t, "the store to be cleared", func() bool { return e.statuses(t)[0].Imported == 0 })
	if !e.logs.Has("link bob: no contact for") {
		t.Fatal("no log")
	}
	// A store failure while clearing is logged; the memory drop stands.
	e.importBob(t, linkNode(1))
	e.svc.LinkFeedEnded(lk)
	e.store.set("LinkImports")
	eventually(t, "the TTL to drop the imports", func() bool { e.clock.Advance(time.Second); return e.svc.Imported("bob") == nil })
	eventually(t, "the failure to be logged", func() bool { return e.logs.Has("clearing the stale imports") })
	e.store.set()
	r.stop()
}

// A restarted server brings back what its links imported, as stored,
// while the last contact is within the TTL (and the TTL keeps counting
// from it); stale, pending or emptied links bring back nothing.
func TestP7_2_ImportsSurviveRestart(t *testing.T) {
	e := newLinkEnv(t, func(d *core.Deps) { d.LinkStaleTTL = time.Hour })
	e.link(t, []string{"tag:x"}, webRule, laptopRule)
	lk := e.mustLink(t, "bob")
	e.importBob(t, linkNode(1), linkNode(2))
	e.svc.LinkFeedEnded(lk)
	// carol: imported, but stale by the restart.
	if _, err := e.svc.AddStaticLink(t.Context(), core.LinkOptions{Name: "carol", PeerKey: otherKey, URL: "http://c", Prefix: otherPref}); err != nil {
		t.Fatal(err)
	}
	c1 := linkNode(1)
	c1.Addr, c1.NodeKey, c1.DiscoKey = netip.MustParseAddr("fd77::1"), storetest.NodeKey(3001), storetest.DiscoKey(3001)
	if err := e.store.Update(t.Context(), func(tx core.Tx) error {
		return tx.SetLinkImports("carol", core.LinkImports{Contact: t0.Add(-2 * time.Hour), Nodes: []wire.LinkNode{c1}})
	}); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(30 * time.Minute)
	restarted := func(mod func(*core.Deps)) *core.Service {
		d := core.Deps{Store: e.store, Clock: e.clock, Random: storetest.NewSeqRand(50), Logf: e.logs.Logf, Notifier: &recNotifier{}, LinkStaleTTL: time.Hour}
		if mod != nil {
			mod(&d)
		}
		return core.New(d)
	}
	s2 := restarted(nil)
	s2.SetDERPMap(wire.DERPMap{Regions: map[int]wire.DERPRegion{900: {ID: 900, Code: "a", Nodes: []wire.DERPNode{{Name: "a", HostName: "a", Scheme: "http", Port: 1, PublicKey: storetest.NodeKey(9)}}}}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s2.Run(ctx) }()
	eventually(t, "the stored imports to load", func() bool { e.clock.Advance(0); return len(s2.Imported("bob")) == 2 })
	if s2.Imported("carol") != nil || !e.logs.Has("link bob: 2 imported from the store") {
		t.Fatalf("carol %v", s2.Imported("carol"))
	}
	// 30 more minutes: the TTL from the stored contact.
	e.clock.Advance(29 * time.Minute)
	time.Sleep(10 * time.Millisecond)
	if s2.Imported("bob") == nil {
		t.Fatal("dropped before the TTL")
	}
	eventually(t, "the TTL", func() bool { e.clock.Advance(time.Second); return s2.Imported("bob") == nil })
	cancel()
	<-done

	// Loading fails: logged, nothing imported.
	e.importBob(t, linkNode(1))
	e.store.set("LinkImports")
	s3 := restarted(nil)
	ctx, cancel = context.WithCancel(context.Background())
	done = make(chan struct{})
	go func() { defer close(done); s3.Run(ctx) }()
	eventually(t, "the load failure to be logged", func() bool { e.clock.Advance(time.Second); return e.logs.Has("loading the links' stored imports") })
	cancel()
	<-done
	e.store.set()
	// A cap lowered since: the stored snapshot is over it and stays out.
	s4 := restarted(func(d *core.Deps) { d.LinkMaxImports = 1 })
	e.importBob(t, linkNode(1), linkNode(2))
	ctx, cancel = context.WithCancel(context.Background())
	done = make(chan struct{})
	go func() { defer close(done); s4.Run(ctx) }()
	eventually(t, "the refusal to be logged", func() bool { e.clock.Advance(time.Second); return e.logs.Has("the stored imports are refused") })
	cancel()
	<-done
	if s4.Imported("bob") != nil {
		t.Fatal("an over-cap stored snapshot loaded")
	}
	// Each read of the load failing (after the reload's own reads).
	for _, op := range []string{"Links", "Pool", "Nodes"} {
		n := countLogs(e, "loading the links' stored imports")
		e.store.failAfter(op, map[string]int{"Links": 1, "Pool": 0, "Nodes": 1}[op])
		s := restarted(nil)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); s.Run(ctx) }()
		eventually(t, op+" failing to be logged", func() bool {
			e.clock.Advance(time.Second)
			return countLogs(e, "loading the links' stored imports") > n
		})
		cancel()
		<-done
		e.store.failAfter("", 0)
	}
	e.store.set()
}

func countLogs(e *linkEnv, sub string) int {
	n := 0
	for _, l := range e.logs.Lines() {
		if strings.Contains(l, sub) {
			n++
		}
	}
	return n
}

// Two links holding one incarnation (two invites from servers one
// operator runs, both answered with the same incarnation, before accept
// refused that; or a database from then) are both removable: a
// tombstone is keyed by peer key and incarnation, and one already stored
// never fails a removal. An accept now refuses an incarnation a stored
// link holds.
func TestP7_2_DuplicateIncarnationRemovable(t *testing.T) {
	e := newLinkEnv(t)
	m1 := core.Link{Name: "m1", PeerKey: storetest.MachineKey(211), URL: bobURL, Prefix: netip.MustParsePrefix("fd71::/48"), Created: t0, Incarnation: 42}
	m2 := core.Link{Name: "m2", PeerKey: storetest.MachineKey(212), URL: bobURL, Prefix: netip.MustParsePrefix("fd72::/48"), Created: t0, Incarnation: 42}
	if err := e.store.Update(t.Context(), func(tx core.Tx) error {
		return errors.Join(tx.InsertLink(m1), tx.InsertLink(m2),
			// m2's own tombstone is there already (an earlier removal).
			tx.InsertLinkTombstone(core.LinkTombstone{Incarnation: 42, PeerKey: m2.PeerKey, Name: "m2", Removed: t0}))
	}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"m1", "m2"} {
		if err := e.svc.RemoveLink(t.Context(), name); err != nil {
			t.Fatalf("remove %s: %v", name, err)
		}
	}
	if links := mustLinks(t, e); len(links) != 0 {
		t.Fatalf("links left: %+v", links)
	}
	for _, k := range []keys.MachinePublic{m1.PeerKey, m2.PeerKey} {
		if _, _, err := e.svc.ExportTo(t.Context(), k, 42); !errors.Is(err, core.ErrUnlinked) {
			t.Fatalf("%s: %v", k, err)
		}
	}
	// An accept of an incarnation a stored link holds is refused.
	if _, err := e.svc.AddAcceptedLink(t.Context(), core.LinkOptions{Name: "m3", PeerKey: storetest.MachineKey(213), URL: bobURL, Prefix: otherPref}, 7, true); err != nil {
		t.Fatal(err)
	}
	_, err := e.svc.AddAcceptedLink(t.Context(), core.LinkOptions{Name: "m4", PeerKey: storetest.MachineKey(214), URL: bobURL, Prefix: netip.MustParsePrefix("fd74::/48")}, 7, true)
	if !errors.Is(err, core.ErrInvalidLink) || !strings.Contains(err.Error(), "held by link") {
		t.Fatalf("a held incarnation: %v", err)
	}
}

// Run's load of the stored imports leaves a link that imported over a
// live feed alone (it would install the stored copy with its feed down,
// so the TTL would run under a live feed); it checks every stored node as
// the wire does (stored rows are untrusted too) and drops a bad one with
// a reason; and it clears from the store imports already stale.
func TestP7_2_LoadImportsChecks(t *testing.T) {
	e := newLinkEnv(t, func(d *core.Deps) { d.LinkStaleTTL = 10 * time.Second })
	e.link(t, []string{"tag:x"}, webRule, laptopRule)
	// carol: stored, one valid node and one with a zero disco key.
	if _, err := e.svc.AddStaticLink(t.Context(), core.LinkOptions{Name: "carol", PeerKey: otherKey, URL: "http://c", Prefix: otherPref}); err != nil {
		t.Fatal(err)
	}
	c1, c2 := linkNode(1), linkNode(2)
	c1.Addr, c1.NodeKey, c1.DiscoKey = netip.MustParseAddr("fd77::1"), storetest.NodeKey(3001), storetest.DiscoKey(3001)
	c2.Addr, c2.NodeKey, c2.DiscoKey = netip.MustParseAddr("fd77::2"), storetest.NodeKey(3002), keys.DiscoPublic{}
	// dave: stale already.
	daveKey, davePref := storetest.MachineKey(202), netip.MustParsePrefix("fd78::/48")
	if _, err := e.svc.AddStaticLink(t.Context(), core.LinkOptions{Name: "dave", PeerKey: daveKey, URL: "http://d", Prefix: davePref}); err != nil {
		t.Fatal(err)
	}
	d1 := linkNode(1)
	d1.Addr, d1.NodeKey, d1.DiscoKey = netip.MustParseAddr("fd78::1"), storetest.NodeKey(4001), storetest.DiscoKey(4001)
	if err := e.store.Update(t.Context(), func(tx core.Tx) error {
		return errors.Join(tx.SetLinkImports("carol", core.LinkImports{Contact: t0, Nodes: []wire.LinkNode{c1, c2}}),
			tx.SetLinkImports("dave", core.LinkImports{Contact: t0.Add(-time.Minute), Nodes: []wire.LinkNode{d1}}))
	}); err != nil {
		t.Fatal(err)
	}
	// bob: imported over a live feed before Run's first reload.
	e.importBob(t, linkNode(1))
	newRunEnv(t, e)
	eventually(t, "carol's stored imports to load", func() bool { e.clock.Advance(0); return len(e.svc.Imported("carol")) == 1 })
	if e.svc.Imported("carol")[0].Online {
		t.Fatal("a node loaded from the store is online (its feed is down)")
	}
	if !e.logs.Has("link carol: 1 imported, 1 dropped (" + core.DropInvalid + ")") {
		t.Fatalf("no drop logged: %v", e.logs.Lines())
	}
	eventually(t, "dave's stale imports to be cleared from the store", func() bool {
		for _, st := range e.statuses(t) {
			if st.Name == "dave" {
				return st.Imported == 0
			}
		}
		return false
	})
	// bob's feed is live: the TTL does not run.
	for range 12 {
		e.clock.Advance(time.Second)
		time.Sleep(2 * time.Millisecond)
	}
	if e.svc.Imported("bob") == nil {
		t.Fatal("the load put a live feed's imports under the stale TTL")
	}
}

// Lines any stranger (a refused accept, while an invite is open) or a
// removed link's peer (its every redial) can drive go through throttles.
func TestP7_2_RefusalLinesThrottled(t *testing.T) {
	e := newLinkEnv(t)
	code := e.invite(t, inviteOpts("bob"))
	bad := acceptReq(code)
	bad.Secret = make([]byte, len(bad.Secret))
	for range 4 {
		if _, why, err := e.svc.AcceptLinkInvite(t.Context(), bobKey, bad); why != core.InviteRefused || err != nil {
			t.Fatal(why, err)
		}
	}
	// A proven secret with a refused prefix: the other refusal line.
	clash := acceptReq(code)
	clash.Prefix = e.pool.IPv6
	for range 4 {
		if _, why, err := e.svc.AcceptLinkInvite(t.Context(), bobKey, clash); why == "" || err != nil {
			t.Fatal(why, err)
		}
	}
	if n := countLogs(e, "accept from"); n != 4 { // failures 1, 2, 4 and 8
		t.Fatalf("%d refused-accept lines for 8 refusals: %v", n, e.logs.Lines())
	}
	if err := e.store.Update(t.Context(), func(tx core.Tx) error {
		return tx.InsertLinkTombstone(core.LinkTombstone{Incarnation: 3, PeerKey: otherKey, Name: "x", Removed: t0})
	}); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		if err := e.svc.ServeLinkFeed(t.Context(), otherKey, 3, &feedSink{}); err != nil {
			t.Fatal(err)
		}
	}
	if n := countLogs(e, "asked for a feed of a link this server removed"); n != 3 {
		t.Fatalf("%d tombstoned-feed lines for 4 feeds", n)
	}
}

// A snapshot equal to what the store holds rewrites nothing but the last
// contact (a hostile peer cannot force a full rewrite per snapshot).
func TestP7_2_UnchangedSnapshotNotRewritten(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, []string{"tag:x"}, webRule, laptopRule)
	e.importBob(t, linkNode(1), linkNode(2))
	e.store.failAfter("SetLinkImports", 0)
	defer e.store.failAfter("", 0)
	e.clock.Advance(time.Minute)
	e.importBob(t, linkNode(1), linkNode(2))
	if st := e.statuses(t); !st[0].Contact.Equal(t0.Add(time.Minute)) || st[0].Imported != 2 {
		t.Fatalf("statuses %+v", st)
	}
	if _, err := e.svc.ImportLink(t.Context(), core.Link{Name: "bob", PeerKey: bobKey}, []wire.LinkNode{linkNode(1)}); !errors.Is(err, errFault) {
		t.Fatalf("a changed snapshot was not written: %v", err)
	}
}

// Imported nodes go offline core.LinkOfflineGrace after their feed ends
// (Phase 3: at once before), unless a snapshot came meanwhile, so a feed
// that resyncs or redials at once pushes no netmap; they come back with
// the next snapshot, and come back offline from the store.
func TestP7_3_OfflineGraceWhenFeedEnds(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, []string{"tag:x"}, webRule, laptopRule)
	lk := e.mustLink(t, "bob")
	e.importBob(t, linkNode(1))
	if !e.svc.Imported("bob")[0].Online {
		t.Fatal("an online node imported offline")
	}
	n := e.notes.allCount()
	e.svc.LinkFeedEnded(lk)
	e.clock.Advance(core.LinkOfflineGrace - time.Millisecond)
	if im := e.svc.Imported("bob"); len(im) != 1 || !im[0].Online || e.notes.allCount() != n {
		t.Fatalf("within the grace: %+v", im)
	}
	e.clock.Advance(time.Millisecond)
	if im := e.svc.Imported("bob"); len(im) != 1 || im[0].Online {
		t.Fatalf("after the grace: %+v", im)
	}
	if e.notes.allCount() == n {
		t.Fatal("no netmap push for the nodes going offline")
	}
	e.importBob(t, linkNode(1))
	if !e.svc.Imported("bob")[0].Online {
		t.Fatal("still offline after a snapshot")
	}
	// A feed that comes back within the grace: nothing goes offline.
	e.svc.LinkFeedEnded(lk)
	e.clock.Advance(time.Second)
	e.importBob(t, linkNode(1))
	n = e.notes.allCount()
	e.clock.Advance(core.LinkOfflineGrace)
	if im := e.svc.Imported("bob"); !im[0].Online || e.notes.allCount() != n {
		t.Fatalf("a feed back within the grace: %+v", im)
	}
}

// An unlink heard by the dialer of an old incarnation leaves the imports
// of the link's current incarnation alone.
func TestP7_2_UnlinkedChecksIncarnation(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, []string{"tag:x"}, webRule, laptopRule)
	lk := e.mustLink(t, "bob")
	e.importBob(t, linkNode(1))
	old := lk
	old.Incarnation = 5
	if err := e.svc.Unlinked(t.Context(), old); err != nil {
		t.Fatal(err)
	}
	if e.svc.Imported("bob") == nil || e.logs.Has("the peer removed the link") {
		t.Fatal("an old incarnation's unlink dropped the current imports")
	}
	if st := e.statuses(t); st[0].Imported != 1 {
		t.Fatalf("the store lost the imports: %+v", st)
	}
}

// A removed static link (incarnation 0) leaves a tombstone too, so its
// peer's next feed request is answered Unlink rather than a silent close
// (it would keep the imports for the stale TTL); re-adding the link
// serves it again.
func TestP7_2_StaticLinkTombstone(t *testing.T) {
	e := newLinkEnv(t)
	e.link(t, []string{"tag:x"}, webRule, laptopRule)
	for range 2 { // removed twice: the second tombstone replaces the first
		if err := e.svc.RemoveLink(t.Context(), "bob"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := e.svc.ExportTo(t.Context(), bobKey, 0); !errors.Is(err, core.ErrUnlinked) {
			t.Fatalf("export to a removed static link's peer: %v", err)
		}
		k := &feedSink{}
		if err := e.svc.ServeLinkFeed(t.Context(), bobKey, 0, k); err != nil || len(k.all()) != 1 || !k.all()[0].Unlink {
			t.Fatalf("feed: %v, sent %+v", err, k.all())
		}
		e.link(t, []string{"tag:x"})
		if _, _, err := e.svc.ExportTo(t.Context(), bobKey, 0); err != nil {
			t.Fatalf("the re-added link: %v", err)
		}
	}
}

func (t faultTx) DeleteLinkTombstones(before time.Time) error {
	if err := t.f.failing("DeleteLinkTombstones"); err != nil {
		return err
	}
	return t.Tx.DeleteLinkTombstones(before)
}

// Run prunes, at its start and then every LinkPruneInterval, invites
// expired for LinkInviteKeep and tombstones older than LinkTombstoneTTL;
// newer ones stay. A store failure is logged through a throttle.
func TestP7_2_PruneLinkState(t *testing.T) {
	e := newLinkEnv(t)
	e.invite(t, inviteOpts("old"))
	e.clock.Advance(core.DefaultLinkInviteExpiry + core.LinkInviteKeep)
	e.invite(t, inviteOpts("new"))
	tomb := func(name string, removed time.Time) {
		t.Helper()
		if err := e.store.Update(t.Context(), func(tx core.Tx) error {
			return tx.InsertLinkTombstone(core.LinkTombstone{Incarnation: uint64(len(name)), PeerKey: otherKey, Name: name, Removed: removed})
		}); err != nil {
			t.Fatal(err)
		}
	}
	now := e.clock.Now()
	tomb("old", now.Add(-core.LinkTombstoneTTL-time.Second))
	tomb("newer", now.Add(-core.LinkTombstoneTTL+time.Hour))
	state := func() (invites []string, tombs []string) {
		if err := e.store.View(t.Context(), func(tx core.Tx) error {
			is, err := tx.LinkInvites()
			for _, i := range is {
				invites = append(invites, i.Name)
			}
			ts, err2 := tx.LinkTombstones()
			for _, x := range ts {
				tombs = append(tombs, x.Name)
			}
			return errors.Join(err, err2)
		}); err != nil {
			t.Fatal(err)
		}
		return invites, tombs
	}
	newRunEnv(t, e)
	eventually(t, "the first prune", func() bool {
		e.clock.Advance(0)
		is, ts := state()
		return fmt.Sprint(is, ts) == "[new] [newer]"
	})
	if !e.logs.Has("link: pruned 1 invites and 1 tombstones") {
		t.Fatalf("no log: %v", e.logs.Lines())
	}
	// "newer" passes the TTL in an hour: pruned at the next pass, not
	// at the next poll.
	e.clock.Advance(time.Hour - time.Second)
	time.Sleep(10 * time.Millisecond)
	if _, ts := state(); len(ts) != 1 {
		t.Fatal("pruned before the prune interval")
	}
	eventually(t, "the next prune", func() bool { e.clock.Advance(time.Minute); _, ts := state(); return len(ts) == 0 })
	// Failures, read or write, are logged.
	for _, op := range []string{"LinkInvites", "LinkTombstones", "DeleteLinkTombstones"} {
		tomb("again", e.clock.Now().Add(-core.LinkTombstoneTTL-time.Second))
		n := countLogs(e, "core: pruning the links' invites and tombstones")
		e.store.set(op)
		eventually(t, op+" failing to be logged", func() bool {
			e.clock.Advance(core.LinkPruneInterval)
			return countLogs(e, "core: pruning the links' invites and tombstones") > n
		})
		e.store.set()
		m := countLogs(e, "recovered after")
		eventually(t, "the recovery", func() bool { e.clock.Advance(core.LinkPruneInterval); return countLogs(e, "recovered after") > m })
	}
	// An invite revoked between the prune's read and its write (its
	// delete finds none) fails nothing: the rest is pruned.
	e.invite(t, inviteOpts("revoked"))
	e.clock.Advance(core.DefaultLinkInviteExpiry + core.LinkInviteKeep)
	tomb("late", e.clock.Now().Add(-core.LinkTombstoneTTL-time.Second))
	n := countLogs(e, "core: pruning the links' invites and tombstones")
	e.store.failErr = core.ErrNotFound
	e.store.set("DeleteLinkInvite")
	eventually(t, "the prune past a revoked invite", func() bool {
		e.clock.Advance(core.LinkPruneInterval)
		_, ts := state()
		return !strings.Contains(fmt.Sprint(ts), "late")
	})
	e.store.set()
	if countLogs(e, "core: pruning the links' invites and tombstones") != n {
		t.Fatalf("a revoked invite failed the prune: %v", e.logs.Lines())
	}
}

// Every refusal the read-only check finds (an unknown invite or a wrong
// secret, and also a used, expired or wrongly bound one) is answered
// without the store's write lock: no Update starts.
func TestP7_3_AcceptRefusedReadOnly(t *testing.T) {
	e := newLinkEnv(t)
	used := e.invite(t, inviteOpts("bob"))
	if _, why, err := e.svc.AcceptLinkInvite(t.Context(), bobKey, acceptReq(used)); err != nil || why != "" {
		t.Fatalf("accept: %q %v", why, err)
	}
	expired := e.invite(t, inviteOpts("dave"))
	e.clock.Advance(core.DefaultLinkInviteExpiry)
	o := inviteOpts("carol")
	o.PeerKey = otherKey
	bound := e.invite(t, o)
	for name, c := range map[string]struct {
		code wire.LinkInvite
		want string
	}{"used": {used, "already used"}, "bound elsewhere": {bound, "is for server key"}, "expired": {expired, "expired"}} {
		updated := false
		e.store.holdNext(func() { updated = true })
		if _, why, err := e.svc.AcceptLinkInvite(t.Context(), storetest.MachineKey(77), acceptReq(c.code)); err != nil || !strings.Contains(why, c.want) || updated {
			t.Errorf("%s: %q %v, an Update: %t", name, why, err, updated)
		}
		e.store.holdNext(nil)
	}
	// Used between the read and the write: the write's own check refuses
	// it, and stores nothing.
	raced := e.invite(t, inviteOpts("erin"))
	e.store.holdNext(func() {
		if err := e.store.Store.Update(t.Context(), func(tx core.Tx) error { return tx.MarkLinkInviteUsed(raced.IDText()) }); err != nil {
			t.Error(err)
		}
	})
	if _, why, err := e.svc.AcceptLinkInvite(t.Context(), storetest.MachineKey(77), acceptReq(raced)); err != nil || !strings.Contains(why, "already used") {
		t.Fatalf("used meanwhile: %q %v", why, err)
	}
	if len(mustLinks(t, e)) != 1 {
		t.Fatal("an accept of an invite used meanwhile stored a link")
	}
}
