package keychainid

import (
	"bytes"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
)

// store is a fake SecretStore. hook, when set, runs inside Put before the
// create (a racing writer).
type store struct {
	mu     sync.Mutex
	items  map[string][]byte
	puts   int
	getErr error
	putErr error
	hook   func(name string)
	// lie makes Put report "exists" without an item.
	lie bool
	// failSecondGet fails every Get after the first.
	failSecondGet bool
	gets          int
	// replaceErr and deleteErr fail Replace and Delete; deletes counts
	// Delete calls by name.
	replaceErr, deleteErr error
	deletes               map[string]int
	// handed holds every buffer Get returned and Put received, for the
	// zeroing check.
	handed [][]byte
}

func newStore() *store { return &store{items: map[string][]byte{}} }

func (s *store) Get(name string) ([]byte, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gets++
	if s.getErr != nil || (s.failSecondGet && s.gets > 1) {
		return nil, false, errors.Join(s.getErr, errors.New("keychain locked"))
	}
	v, ok := s.items[name]
	if !ok {
		return nil, false, nil
	}
	out := bytes.Clone(v)
	s.handed = append(s.handed, out)
	return out, true, nil
}

func (s *store) Put(name string, value []byte) (bool, error) {
	if s.hook != nil {
		s.hook(name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.puts++
	s.handed = append(s.handed, value)
	switch {
	case s.putErr != nil:
		return false, s.putErr
	case s.lie:
		return true, nil
	}
	if _, ok := s.items[name]; ok {
		return true, nil
	}
	s.items[name] = bytes.Clone(value)
	return false, nil
}

func (s *store) Replace(name string, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.handed = append(s.handed, value)
	if s.replaceErr != nil {
		return s.replaceErr
	}
	s.items[name] = bytes.Clone(value)
	return nil
}

func (s *store) Delete(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deletes == nil {
		s.deletes = map[string]int{}
	}
	s.deletes[name]++
	if s.deleteErr != nil {
		return s.deleteErr
	}
	delete(s.items, name)
	return nil
}

// zeroed fails t unless every buffer Get handed out and Put received is
// all zeros (keychainid's promise), and at least want were handed.
func (s *store) zeroed(t *testing.T, want int) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.handed) < want {
		t.Fatalf("%d buffers handed, want at least %d", len(s.handed), want)
	}
	for i, b := range s.handed {
		if len(b) == 0 || slices.ContainsFunc(b, func(c byte) bool { return c != 0 }) {
			t.Fatalf("buffer %d (%d bytes) not zeroed after Open", i, len(b))
		}
	}
}

func (s *store) snapshot() map[string][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.items)
}

func TestP4_DW_3_3_RoundTripAcrossOpens(t *testing.T) {
	s := newStore()
	a, err := Open(s)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Open(s)
	if err != nil {
		t.Fatal(err)
	}
	if a.MachinePublic() != b.MachinePublic() || a.NodePublic() != b.NodePublic() {
		t.Fatal("keys differ between Opens of one store")
	}
	if !a.MachinePrivate().Equal(b.MachinePrivate()) || !a.NodePrivate().Equal(b.NodePrivate()) {
		t.Fatal("private keys differ between Opens of one store")
	}
	if a.MachinePublic().IsZero() || a.NodePublic().IsZero() {
		t.Fatal("zero key")
	}
	if s.puts != 2 {
		t.Fatalf("Puts = %d, want 2 (one per item)", s.puts)
	}
	for name, typ := range map[string]string{MachineKeyItem: "machine", NodeKeyItem: "node"} {
		if v := string(s.items[name]); !strings.HasPrefix(v, `{"v":1,"type":"`+typ+`","key":"privkey:`) {
			t.Fatalf("item %s = %.30s..., want the typed envelope", name, v)
		}
	}
}

func TestP4_DW_3_3_DiscoDiffersBetweenOpens(t *testing.T) {
	s := newStore()
	a, _ := Open(s) // errors are covered elsewhere
	b, err := Open(s)
	if err != nil {
		t.Fatal(err)
	}
	if a.DiscoPublic() == b.DiscoPublic() || a.DiscoPrivate().Public() == b.DiscoPrivate().Public() {
		t.Fatal("disco key repeated across Opens")
	}
	if a.DiscoPublic().IsZero() {
		t.Fatal("zero disco key")
	}
}

func TestP4_DW_3_3_LostPutRaceUsesWinner(t *testing.T) {
	s := newStore()
	ws := newStore() // the other writer's items
	if _, err := Open(ws); err != nil {
		t.Fatal(err)
	}
	s.hook = func(name string) { // the other writer creates the item between our Get and Put
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, ok := s.items[name]; !ok {
			s.items[name] = bytes.Clone(ws.items[name])
		}
	}
	got, err := Open(s)
	if err != nil {
		t.Fatal(err)
	}
	want, err := Open(ws)
	if err != nil {
		t.Fatal(err)
	}
	if got.MachinePublic() != want.MachinePublic() || got.NodePublic() != want.NodePublic() {
		t.Fatal("the loser did not take the winner's keys")
	}
}

func TestP4_DW_3_3_CorruptOrWrongTypeErrorsAndStaysUntouched(t *testing.T) {
	nodeItem := func() []byte {
		s := newStore()
		if _, err := Open(s); err != nil {
			t.Fatal(err)
		}
		return s.items[NodeKeyItem]
	}()
	for name, tc := range map[string]struct {
		item []byte
		want string
	}{
		"corrupt":         {[]byte(`{"v":1,"type":"machine","key":"privkey:zz`), "corrupt item (not a lochness key envelope)"},
		"trailing":        {[]byte(`{"v":1,"type":"machine","key":"privkey:00"} {}`), "data after the envelope"},
		"node as machine": {nodeItem, "holds a node key, not a machine key"},
		"unknown type":    {[]byte(`{"v":1,"type":"privkey:abc","key":""}`), "holds an unknown type of key"},
		"version":         {[]byte(`{"v":2,"type":"machine","key":""}`), "unsupported item version 2"},
		"bad key":         {[]byte(`{"v":1,"type":"machine","key":"privkey:0123"}`), "bad key encoding"},
		"zero key":        {[]byte(`{"v":1,"type":"machine","key":"privkey:0000000000000000000000000000000000000000000000000000000000000000"}`), "bad key encoding"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStore()
			s.items[MachineKeyItem] = bytes.Clone(tc.item)
			before := s.snapshot()
			_, err := Open(s)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "refusing to replace it") {
				t.Fatalf("Open = %v, want %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "privkey:") {
				t.Fatalf("error echoes the item: %v", err)
			}
			if s.puts != 0 || !maps.EqualFunc(before, s.snapshot(), bytes.Equal) {
				t.Fatal("the item was touched")
			}
		})
	}
}

func TestP4_DW_3_3_GetErrorGeneratesNothing(t *testing.T) {
	s := newStore()
	s.getErr = errors.New("errSecInteractionNotAllowed")
	_, err := Open(s)
	if err == nil || !strings.Contains(err.Error(), "reading Keychain item lochness.machine") || !errors.Is(err, s.getErr) {
		t.Fatalf("Open = %v", err)
	}
	if s.puts != 0 || len(s.items) != 0 {
		t.Fatalf("Puts %d, items %d after a Get error", s.puts, len(s.items))
	}
}

func TestPutErrors(t *testing.T) {
	s := newStore()
	s.putErr = errors.New("errSecMissingEntitlement")
	if _, err := Open(s); err == nil || !strings.Contains(err.Error(), "creating Keychain item lochness.machine") || !errors.Is(err, s.putErr) {
		t.Fatalf("Open = %v", err)
	}

	s = newStore()
	s.lie = true
	if _, err := Open(s); err == nil || !strings.Contains(err.Error(), "reported to exist but is missing") {
		t.Fatalf("Open with a lying Put = %v", err)
	}

	s = newStore()
	s.lie, s.failSecondGet = true, true
	if _, err := Open(s); err == nil || !strings.Contains(err.Error(), "after losing its creation") {
		t.Fatalf("Open with a failing re-read = %v", err)
	}
}

func TestNodeItemErrorsAfterMachine(t *testing.T) {
	s := newStore()
	s.items[NodeKeyItem] = []byte("garbage")
	if _, err := Open(s); err == nil || !strings.Contains(err.Error(), "Keychain item lochness.node") {
		t.Fatalf("Open = %v", err)
	}
}

func TestPrivateKeysMatchPublic(t *testing.T) {
	st, err := Open(newStore())
	if err != nil {
		t.Fatal(err)
	}
	if st.MachinePrivate().IsZero() {
		t.Fatal("zero machine key")
	}
	if st.NodePrivate().Public().Raw32() != st.NodePublic().Raw32() {
		t.Fatal("node public key does not match the private key")
	}
}

func TestBuffersZeroedOnEveryPath(t *testing.T) {
	t.Run("created", func(t *testing.T) {
		s := newStore()
		if _, err := Open(s); err != nil {
			t.Fatal(err)
		}
		s.zeroed(t, 2) // two Puts
	})
	t.Run("loaded", func(t *testing.T) {
		s := newStore()
		if _, err := Open(s); err != nil {
			t.Fatal(err)
		}
		s.handed = nil
		if _, err := Open(s); err != nil {
			t.Fatal(err)
		}
		s.zeroed(t, 2) // two Gets
	})
	t.Run("lost race", func(t *testing.T) {
		s, ws := newStore(), newStore()
		if _, err := Open(ws); err != nil {
			t.Fatal(err)
		}
		s.hook = func(name string) {
			s.mu.Lock()
			defer s.mu.Unlock()
			if _, ok := s.items[name]; !ok {
				s.items[name] = bytes.Clone(ws.items[name])
			}
		}
		if _, err := Open(s); err != nil {
			t.Fatal(err)
		}
		s.zeroed(t, 4) // a refused Put and the winner's Get, per item
	})
	t.Run("put error", func(t *testing.T) {
		s := newStore()
		s.putErr = errors.New("errSecMissingEntitlement")
		if _, err := Open(s); err == nil {
			t.Fatal("Open succeeded")
		}
		s.zeroed(t, 1)
	})
	t.Run("decode error", func(t *testing.T) {
		s := newStore()
		s.items[MachineKeyItem] = []byte(`{"v":1,"type":"machine","key":"privkey:0123"}`)
		if _, err := Open(s); err == nil {
			t.Fatal("Open succeeded")
		}
		s.zeroed(t, 1)
	})
}

// keepKey is a privateKey that keeps the text it was given.
type keepKey struct{ text []byte }

func (k *keepKey) UnmarshalText(b []byte) error { k.text = b; return nil }
func (k *keepKey) IsZero() bool                 { return false }

func TestDecodeZeroesKeyText(t *testing.T) {
	var k keepKey
	if err := decode("item", typeMachine, []byte(`{"v":1,"type":"machine","key":"privkey:abcd"}`), &k); err != nil {
		t.Fatal(err)
	}
	if len(k.text) != len("privkey:abcd") || slices.ContainsFunc(k.text, func(c byte) bool { return c != 0 }) {
		t.Fatalf("key text %q not zeroed after decode", k.text)
	}
}
