package keychainid

import (
	"context"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sync"
	"sync/atomic"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/strictjson"
	"github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
)

// Keychain item names (the Swift side stores them as the account of one
// generic-password service in the shared access group).
const (
	MachineKeyItem = "lochness.machine"
	NodeKeyItem    = "lochness.node"
	// NodeNextItem is a node key staged by a rotation (core.KeyRotator):
	// created before the server is asked, copied over lochness.node once
	// the server granted it, then deleted.
	NodeNextItem = "lochness.node.next"
)

// Envelope types and version, as plan 1's key files.
const (
	typeMachine = "machine"
	typeNode    = "node"
	version     = 1
)

// SecretStore is the Keychain as keychainid needs it.
type SecretStore interface {
	// Get returns the item's value; found is false when there is none.
	Get(name string) (value []byte, found bool, err error)
	// Put creates the item unless it exists; exists reports that another
	// writer was first, and then nothing was written. Put must copy value:
	// keychainid zeroes it once Put returns.
	Put(name string, value []byte) (exists bool, err error)
	// Replace creates or overwrites the item. Replace must copy value:
	// keychainid zeroes it once Replace returns.
	Replace(name string, value []byte) error
	// Delete removes the item; deleting a missing item succeeds.
	Delete(name string) error
}

// envelope is the stored form of a key.
type envelope struct {
	V    int    `json:"v"`
	Type string `json:"type"`
	Key  string `json:"key"`
}

// Store holds the node's private keys. It implements core.Identity and
// core.KeyRotator; a committed rotation swaps the node key in memory
// atomically, so every adapter holding the Store reads the new key from
// then on.
type Store struct {
	s       SecretStore
	machine key.MachinePrivate
	node    atomic.Pointer[key.NodePrivate]
	disco   key.DiscoPrivate
	mu      sync.Mutex // serialises rotation steps
}

var (
	_ core.Identity   = (*Store)(nil)
	_ core.KeyRotator = (*Store)(nil)
)

// Open loads the machine and node keys from s, creating either item with
// a fresh key when it is missing, and generates a fresh disco key. When
// another writer creates an item first, its key is used. An item that is
// corrupt or holds another key type is an error and is never replaced; a
// failing Get generates nothing. Errors never hold item contents.
//
// A staged node key equal to lochness.node (a commit that replaced the
// item and stopped before deleting the staged one) is deleted; any other
// staged key is left for the core's start probe (core.KeyRotator).
func Open(s SecretStore) (*Store, error) {
	st := &Store{s: s}
	if err := loadOrCreate(s, MachineKeyItem, typeMachine, func() encoding.TextMarshaler { return key.NewMachine() }, &st.machine); err != nil {
		return nil, err
	}
	var node key.NodePrivate
	if err := loadOrCreate(s, NodeKeyItem, typeNode, func() encoding.TextMarshaler { return key.NewNode() }, &node); err != nil {
		return nil, err
	}
	st.node.Store(&node)
	st.disco = key.NewDisco()
	// An unreadable staged item is not an Open error: Pending reports it
	// to the core, which retries (as keystore does with node.next).
	next, data, found, _ := st.staged() // drop: Pending returns the same error to the core
	clear(data)
	if found && next.Equal(node) {
		if err := s.Delete(NodeNextItem); err != nil {
			return nil, fmt.Errorf("keychainid: deleting the promoted Keychain item %s: %w", NodeNextItem, err)
		}
	}
	return st, nil
}

// staged reads lochness.node.next: its key and its envelope (which the
// caller zeroes).
func (st *Store) staged() (k key.NodePrivate, data []byte, found bool, err error) {
	data, found, err = st.s.Get(NodeNextItem)
	if err != nil {
		return k, data, false, fmt.Errorf("keychainid: reading Keychain item %s: %w", NodeNextItem, err)
	}
	if !found {
		return k, data, false, nil
	}
	if err := decode(NodeNextItem, typeNode, data, &k); err != nil {
		return k, data, false, err
	}
	return k, data, true, nil
}

// RotateNodeKey implements core.KeyRotator: it creates lochness.node.next
// with a fresh key; lochness.node and the key in use are unchanged. A
// staged key already there (or created by another writer first) is
// refused with fs.ErrExist.
func (st *Store) RotateNodeKey(context.Context) (old, next keys.NodePublic, err error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	k := key.NewNode()
	text, _ := k.MarshalText()                                                      // drop: a key always marshals as text
	env, _ := json.Marshal(envelope{V: version, Type: typeNode, Key: string(text)}) // drop: an int and two strings always marshal
	clear(text)
	exists, err := st.s.Put(NodeNextItem, env)
	clear(env)
	switch {
	case err != nil:
		return old, next, fmt.Errorf("keychainid: creating Keychain item %s: %w", NodeNextItem, err)
	case exists:
		return old, next, fmt.Errorf("keychainid: Keychain item %s: a staged node key %w", NodeNextItem, fs.ErrExist)
	}
	return st.NodePublic(), tskey.FromNode(k.Public()), nil
}

// Pending implements core.KeyRotator: the key in lochness.node.next, if
// any.
func (st *Store) Pending(context.Context) (keys.NodePublic, bool, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	k, data, found, err := st.staged()
	clear(data)
	if !found {
		return keys.NodePublic{}, false, err
	}
	return tskey.FromNode(k.Public()), true, nil
}

// Commit implements core.KeyRotator: lochness.node is replaced by the
// staged key, which then takes over in memory, and lochness.node.next is
// deleted. Each step is safe to repeat after a crash.
func (st *Store) Commit(context.Context) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	next, data, found, err := st.staged()
	defer clear(data)
	if !found {
		if err != nil {
			return fmt.Errorf("keychainid: commit: %w", err)
		}
		return nil
	}
	if !next.Equal(*st.node.Load()) {
		if err := st.s.Replace(NodeKeyItem, data); err != nil {
			return fmt.Errorf("keychainid: commit: replacing Keychain item %s: %w", NodeKeyItem, err)
		}
		st.node.Store(&next)
	}
	if err := st.s.Delete(NodeNextItem); err != nil {
		return fmt.Errorf("keychainid: commit: deleting Keychain item %s: %w", NodeNextItem, err)
	}
	return nil
}

// Abort implements core.KeyRotator: lochness.node.next is deleted.
func (st *Store) Abort(context.Context) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if err := st.s.Delete(NodeNextItem); err != nil {
		return fmt.Errorf("keychainid: abort: deleting Keychain item %s: %w", NodeNextItem, err)
	}
	return nil
}

// privateKey is what a decoded key must support: *key.MachinePrivate and
// *key.NodePrivate.
type privateKey interface {
	encoding.TextUnmarshaler
	IsZero() bool
}

// loadOrCreate decodes item name into out, offering a fresh key first
// when there is none. Every buffer that held a key is zeroed.
func loadOrCreate(s SecretStore, name, typ string, fresh func() encoding.TextMarshaler, out privateKey) error {
	data, found, err := s.Get(name)
	if err != nil {
		return fmt.Errorf("keychainid: reading Keychain item %s: %w", name, err)
	}
	if !found {
		// Neither MarshalText of a tailscale private key nor json.Marshal
		// of a struct of strings and an int can fail.
		text, _ := fresh().MarshalText()                                           // drop: a key always marshals as text
		env, _ := json.Marshal(envelope{V: version, Type: typ, Key: string(text)}) // drop: an int and two strings always marshal
		clear(text)
		exists, err := s.Put(name, env)
		if err != nil {
			clear(env)
			return fmt.Errorf("keychainid: creating Keychain item %s: %w", name, err)
		}
		if !exists {
			data = env
		} else { // another writer won: use its key
			clear(env)
			if data, found, err = s.Get(name); err != nil {
				return fmt.Errorf("keychainid: reading Keychain item %s after losing its creation: %w", name, err)
			} else if !found {
				return fmt.Errorf("keychainid: Keychain item %s was reported to exist but is missing", name)
			}
		}
	}
	defer clear(data)
	return decode(name, typ, data, out)
}

// decode parses an item. Errors never echo its contents.
func decode(name, typ string, data []byte, out privateKey) error {
	refuse := func(why string) error {
		return fmt.Errorf("keychainid: Keychain item %s: %s; refusing to replace it (delete the item to generate a new %s key)", name, why, typ)
	}
	var env envelope
	if err := strictjson.Decode(data, &env); errors.Is(err, strictjson.ErrTrailing) {
		return refuse("corrupt item (data after the envelope)")
	} else if err != nil { // never wrapped: a syntax error can quote a key byte
		return refuse("corrupt item (not a lochness key envelope)")
	}
	if env.V != version {
		return refuse(fmt.Sprintf("unsupported item version %d", env.V))
	}
	if env.Type != typ {
		found := "an unknown type of" // never echo unrecognised content
		if env.Type == typeMachine || env.Type == typeNode {
			found = "a " + env.Type
		}
		return refuse(fmt.Sprintf("holds %s key, not a %s key", found, typ))
	}
	text := []byte(env.Key) // env.Key itself is a string and cannot be zeroed
	defer clear(text)
	if err := out.UnmarshalText(text); err != nil || out.IsZero() {
		return refuse("corrupt item (bad key encoding)")
	}
	return nil
}

// MachinePublic implements core.Identity.
func (s *Store) MachinePublic() keys.MachinePublic { return tskey.FromMachine(s.machine.Public()) }

// NodePublic implements core.Identity.
func (s *Store) NodePublic() keys.NodePublic { return tskey.FromNode(s.node.Load().Public()) }

// DiscoPublic implements core.Identity.
func (s *Store) DiscoPublic() keys.DiscoPublic { return tskey.FromDisco(s.disco.Public()) }

// MachinePrivate returns the machine private key, for adapters only.
func (s *Store) MachinePrivate() key.MachinePrivate { return s.machine }

// NodePrivate returns the node private key, for adapters only.
func (s *Store) NodePrivate() key.NodePrivate { return *s.node.Load() }

// DiscoPrivate returns this start's disco private key, for adapters only.
func (s *Store) DiscoPrivate() key.DiscoPrivate { return s.disco }
