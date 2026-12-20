package core

import (
	"context"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
)

// KeyRotator is the node-key rotation port (keystore on the desktop,
// keychainid on iOS). A rotation is staged, then resolved with the
// server: RotateNodeKey writes a new key durably beside the current one,
// which stays in use (Identity.NodePublic) until Commit makes the staged
// key the current one, durably and in memory; Abort drops the staged key.
// A staged key survives a crash, so a start finds it through Pending and
// the Backend resolves it by asking the server (one Register probe with
// the staged key) before using either key.
type KeyRotator interface {
	// RotateNodeKey stages a fresh node key and returns the current
	// (old) and the staged (new) public keys. It fails while a key is
	// staged already.
	RotateNodeKey(ctx context.Context) (old, new keys.NodePublic, err error)
	// Pending reports the staged key, if any.
	Pending(ctx context.Context) (next keys.NodePublic, ok bool, err error)
	// Commit makes the staged key the current one. It is idempotent: a
	// commit interrupted after the key was promoted only finishes the
	// cleanup, and Commit with no staged key does nothing.
	Commit(ctx context.Context) error
	// Abort deletes the staged key, keeping the current one; with no
	// staged key it does nothing.
	Abort(ctx context.Context) error
}
