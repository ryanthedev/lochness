package keystore

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/keyfile"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
)

// File names inside the state directory.
const (
	MachineKeyFile = "machine.key"
	NodeKeyFile    = "node.key"
	// NodeNextFile is a node key staged by a rotation (core.KeyRotator):
	// written before the server is asked, renamed over node.key once the
	// server granted it.
	NodeNextFile = "node.next"
)

// Store holds the node's private keys. It implements core.Identity and
// core.KeyRotator for the core and exposes the private keys to other
// adapters (control channel, WireGuard device, connection manager)
// through cmd/lochnessd's wiring. A committed rotation swaps the node key
// in memory atomically, so every adapter holding the Store reads the new
// key from then on.
type Store struct {
	dir     string
	machine key.MachinePrivate
	node    atomic.Pointer[key.NodePrivate]
	disco   key.DiscoPrivate
	mu      sync.Mutex // serialises rotation steps
}

var (
	_ core.Identity   = (*Store)(nil)
	_ core.KeyRotator = (*Store)(nil)
)

// removeFile is os.Remove; tests make it fail.
var removeFile = os.Remove

// Open loads the machine and node keys from dir, creating dir (0700) and
// either key file (0600) when missing, and generates a fresh disco key:
// DiscoPrivate has no serialisation, and peers learn the new key from the
// netmap. Concurrent first Opens of one dir agree on the keys. A key file
// that is corrupt, of the wrong type or readable by others is an error and
// is left untouched. An existing dir that group or others can write is
// refused too (they could plant or delete key files); one that is merely
// readable, such as 0755, is accepted, since the key files are 0600.
func Open(dir string) (*Store, error) {
	fi, err := os.Stat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		err = os.MkdirAll(dir, 0o700)
	case err == nil && fi.Mode().Perm()&0o022 != 0:
		err = fmt.Errorf("state directory %s has mode %#o, writable by group or others; fix with: chmod 700 %s",
			dir, fi.Mode().Perm(), dir)
	}
	if err != nil {
		return nil, fmt.Errorf("keystore: %w", err)
	}
	machine, err := keyfile.LoadOrCreateMachine(filepath.Join(dir, MachineKeyFile))
	if err != nil {
		return nil, fmt.Errorf("keystore: %w", err)
	}
	node, err := keyfile.LoadOrCreateNode(filepath.Join(dir, NodeKeyFile))
	if err != nil {
		return nil, fmt.Errorf("keystore: %w", err)
	}
	s := &Store{dir: dir, machine: machine, disco: key.NewDisco()}
	s.node.Store(&node)
	// A commit that renamed the staged key and crashed before removing it
	// left node.next equal to node.key: only the removal is left to do.
	if next, err := keyfile.LoadNode(s.nextPath()); err == nil && next.Equal(node) {
		if err := removeFile(s.nextPath()); err != nil {
			return nil, fmt.Errorf("keystore: removing the promoted staged key: %w", err)
		}
	}
	return s, nil
}

func (s *Store) nextPath() string { return filepath.Join(s.dir, NodeNextFile) }

// RotateNodeKey implements core.KeyRotator: it writes a fresh key to
// node.next (0600); node.key and the key in use are unchanged.
func (s *Store) RotateNodeKey(context.Context) (old, next keys.NodePublic, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := keyfile.CreateNode(s.nextPath())
	if err != nil {
		return old, next, fmt.Errorf("keystore: staging a new node key: %w", err)
	}
	return s.NodePublic(), tskey.FromNode(k.Public()), nil
}

// Pending implements core.KeyRotator: the key in node.next, if any.
func (s *Store) Pending(context.Context) (keys.NodePublic, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, err := keyfile.LoadNode(s.nextPath())
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return keys.NodePublic{}, false, nil
	case err != nil:
		return keys.NodePublic{}, false, fmt.Errorf("keystore: %w", err)
	}
	return tskey.FromNode(k.Public()), true, nil
}

// Commit implements core.KeyRotator: node.key is atomically replaced by
// the staged key, which then takes over in memory, and node.next is
// removed. Each step is safe to repeat after a crash.
func (s *Store) Commit(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next, err := keyfile.LoadNode(s.nextPath())
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("keystore: commit: %w", err)
	}
	if !next.Equal(*s.node.Load()) {
		if err := keyfile.ReplaceNode(filepath.Join(s.dir, NodeKeyFile), next); err != nil {
			return fmt.Errorf("keystore: commit: %w", err)
		}
		s.node.Store(&next)
	}
	if err := removeFile(s.nextPath()); err != nil {
		return fmt.Errorf("keystore: commit: removing %s: %w", NodeNextFile, err)
	}
	return nil
}

// Abort implements core.KeyRotator: node.next is removed.
func (s *Store) Abort(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := removeFile(s.nextPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("keystore: abort: %w", err)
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
