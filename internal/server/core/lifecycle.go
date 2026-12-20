package core

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/clock"
)

// noteExpiryLocked lowers nextExpiry to t (a zero t is never). heldMu.
func (s *Service) noteExpiryLocked(t time.Time) {
	if !t.IsZero() && (s.nextExpiry.IsZero() || t.Before(s.nextExpiry)) {
		s.nextExpiry = t
	}
}

// expiryDue reports whether the Clock has reached the earliest key expiry
// among the nodes held.
func (s *Service) expiryDue() bool {
	s.heldMu.Lock()
	defer s.heldMu.Unlock()
	return !s.nextExpiry.IsZero() && !s.clock.Now().Before(s.nextExpiry)
}

// ExpireNode makes node id's key expire now (ErrNotFound if there is no
// such node) and bumps the store generation, so a server running in
// another process notices. In this process the node's stream is closed,
// every other node is told and its relay connections are dropped, as for
// DeleteNode; the node needs a rotation (a new NodeKey and an auth key) to
// be served again.
func (s *Service) ExpireNode(ctx context.Context, id uint64) error {
	if err := s.setExpiry(ctx, id, func(n *Node, now time.Time) { n.KeyExpiry, n.NoExpiry = now, false }); err != nil {
		return fmt.Errorf("core: expire node %d: %w", id, err)
	}
	s.logf("expired node %d", id)
	return nil
}

// SetNodeExpiry sets when node id's key expires: at, or never when at is
// zero (expiry disabled for the node, also across rotations). An at not
// after the Clock's now expires the key at once, as ExpireNode does; a
// later at makes an expired node's key valid again. The store generation
// is bumped.
func (s *Service) SetNodeExpiry(ctx context.Context, id uint64, at time.Time) error {
	if err := s.setExpiry(ctx, id, func(n *Node, _ time.Time) { n.KeyExpiry, n.NoExpiry = at, at.IsZero() }); err != nil {
		return fmt.Errorf("core: set expiry of node %d: %w", id, err)
	}
	if at.IsZero() {
		s.logf("node %d: key expiry disabled", id)
	} else {
		s.logf("node %d: key expires at %s", id, at.UTC().Format(time.RFC3339))
	}
	return nil
}

// setExpiry is the admin expiry write, in DeleteNode's order: heldMu
// before the commit, held updated before it is released, and the
// notifications, stream close and relay eviction after.
func (s *Service) setExpiry(ctx context.Context, id uint64, set func(*Node, time.Time)) error {
	var n Node
	s.heldMu.Lock()
	now := s.clock.Now()
	err := s.store.Update(ctx, func(tx Tx) (err error) {
		if n, err = tx.NodeByID(id); err != nil {
			return err
		}
		set(&n, now)
		return errors.Join(tx.UpdateNode(n), tx.BumpGeneration())
	})
	expired := err == nil && n.Expired(now)
	if expired {
		for k, kid := range s.held {
			if kid == id {
				delete(s.held, k)
			}
		}
	} else if err == nil {
		s.held[n.NodeKey] = id
		s.noteExpiryLocked(n.KeyExpiry)
	}
	s.heldMu.Unlock()
	if err != nil {
		return err
	}
	if expired {
		s.removed([]heldNode{{id, n.NodeKey}})
	} else {
		s.notify.NotifyNodeChanged(id)
	}
	return nil
}

// streamEnded is the hub's ended hook: an ephemeral node whose stream
// ended gets its GC timer.
func (s *Service) streamEnded(id uint64) {
	var n Node
	err := s.store.View(context.Background(), func(tx Tx) (err error) {
		n, err = tx.NodeByID(id)
		return err
	})
	switch {
	case errors.Is(err, ErrNotFound): // deleted meanwhile
	case err != nil:
		// The node then stays until its next stream ends or the server
		// restarts; logged, as nothing else reports it.
		s.logf("core: ephemeral GC: reading node %d after its stream ended: %v", id, err)
	case n.Ephemeral:
		s.armEphemeral(id)
	}
}

// armOffline arms the GC timer of every ephemeral node in nodes (Run's
// first reload: nodes left over from an earlier run); armEphemeral skips
// those with a stream.
func (s *Service) armOffline(nodes []Node) {
	for _, n := range nodes {
		if n.Ephemeral {
			s.armEphemeral(n.ID)
		}
	}
}

// ephTimer is one armed GC timer; its address is the token gcEphemeral
// checks.
type ephTimer struct{ t clock.Timer }

// armEphemeral (re)starts node id's GC timer, unless Run has ended or the
// node has a stream. The stream check is under ephMu: OpenStream attaches
// before it cancels the timer (under ephMu), so a stream attached after
// the caller's store read either is seen here or cancels what is armed.
func (s *Service) armEphemeral(id uint64) {
	s.ephMu.Lock()
	defer s.ephMu.Unlock()
	if s.ephStopped || s.hub.hasStream(id) {
		return
	}
	if e, ok := s.eph[id]; ok {
		e.t.Stop()
	}
	e := &ephTimer{}
	s.eph[id] = e
	e.t = s.clock.AfterFunc(s.grace, func() { s.gcEphemeral(id, e) })
}

// cancelEphemeral stops node id's GC timer: it opened a stream.
func (s *Service) cancelEphemeral(id uint64) {
	s.ephMu.Lock()
	defer s.ephMu.Unlock()
	if e, ok := s.eph[id]; ok {
		e.t.Stop()
		delete(s.eph, id)
	}
}

// stopEphemeral stops every GC timer and waits for the GCs already
// running; none starts after it.
func (s *Service) stopEphemeral() {
	s.ephMu.Lock()
	s.ephStopped = true
	for id, e := range s.eph {
		e.t.Stop()
		delete(s.eph, id)
	}
	s.ephMu.Unlock()
	s.ephRunning.Wait()
}

// gcEphemeral is timer e's callback: it deletes ephemeral node id once
// its grace has passed without a new stream, unless e is stale (stopped
// or replaced after it fired) or Run has ended. It takes DeleteNode's
// lock order: heldMu (which every stream attach holds, so none can start
// meanwhile) before the check and the commit, the notifications after.
func (s *Service) gcEphemeral(id uint64, e *ephTimer) {
	s.ephMu.Lock()
	if s.ephStopped || s.eph[id] != e {
		s.ephMu.Unlock()
		return
	}
	delete(s.eph, id)
	s.ephRunning.Add(1) // under ephMu with ephStopped false: before stopEphemeral's Wait
	s.ephMu.Unlock()
	defer s.ephRunning.Done()
	var gone Node
	s.heldMu.Lock()
	if s.hub.hasStream(id) {
		s.heldMu.Unlock()
		return
	}
	err := s.store.Update(context.Background(), func(tx Tx) error {
		n, err := tx.NodeByID(id)
		if err != nil || !n.Ephemeral {
			return err
		}
		gone = n
		return errors.Join(tx.DeleteNode(id), tx.BumpGeneration())
	})
	if err == nil && gone.ID != 0 {
		for k, kid := range s.held {
			if kid == id {
				delete(s.held, k)
			}
		}
	}
	s.heldMu.Unlock()
	switch {
	case errors.Is(err, ErrNotFound): // deleted meanwhile
		return
	case err != nil:
		s.logf("core: ephemeral GC: deleting node %d: %v; retrying in %v", id, err, s.grace)
		s.armEphemeral(id)
		return
	case gone.ID == 0:
		return
	}
	s.logf("deleted ephemeral node %d: offline for %v", id, s.grace)
	s.removed([]heldNode{{id, gone.NodeKey}})
}

// Admin API key text: apiKeyPrefix, the 16-hex-digit ID, '-', and the
// 64-hex-digit secret, as pre-auth keys.
const apiKeyPrefix = "lnapi-"

// ErrBadAPIKey: an admin API key that is malformed, unknown, revoked or
// wrong. It tells the caller nothing more.
var ErrBadAPIKey = errors.New("invalid API key")

// CreateAPIKey makes an admin API key and returns its text, which holds
// the secret and is shown only now, and its stored form (the SHA-256 of
// the secret).
func (s *Service) CreateAPIKey(ctx context.Context) (string, APIKey, error) {
	var raw [idBytes + secretBytes]byte
	if _, err := io.ReadFull(s.random, raw[:]); err != nil {
		return "", APIKey{}, fmt.Errorf("core: create API key: %w", err)
	}
	id, secret := hex.EncodeToString(raw[:idBytes]), raw[idBytes:]
	k := APIKey{ID: id, Hash: sha256.Sum256(secret), Created: s.clock.Now()}
	if err := s.store.Update(ctx, func(tx Tx) error { return tx.InsertAPIKey(k) }); err != nil {
		return "", APIKey{}, fmt.Errorf("core: create API key: %w", err)
	}
	s.logf("created API key %s", id)
	return apiKeyPrefix + id + "-" + hex.EncodeToString(secret), k, nil
}

// ListAPIKeys returns every admin API key (hashes only) in creation order.
func (s *Service) ListAPIKeys(ctx context.Context) (ks []APIKey, err error) {
	err = s.store.View(ctx, func(tx Tx) error {
		ks, err = tx.APIKeys()
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("core: list API keys: %w", err)
	}
	return ks, nil
}

// RevokeAPIKey revokes admin API key id (ErrNotFound if there is none);
// it is refused from then on.
func (s *Service) RevokeAPIKey(ctx context.Context, id string) error {
	if err := s.store.Update(ctx, func(tx Tx) error { return tx.RevokeAPIKey(id) }); err != nil {
		return fmt.Errorf("core: revoke API key %s: %w", id, err)
	}
	s.logf("revoked API key %s", id)
	return nil
}

// CheckAPIKey returns the ID of the admin API key text, or ErrBadAPIKey
// for a key that is malformed, unknown, revoked or has the wrong secret
// (compared as a hash in constant time). Other errors are store failures.
func (s *Service) CheckAPIKey(ctx context.Context, text string) (string, error) {
	id, secret, ok := parseSecret(text, apiKeyPrefix)
	if !ok {
		return "", ErrBadAPIKey
	}
	var k APIKey
	err := s.store.View(ctx, func(tx Tx) (err error) {
		k, err = tx.APIKey(id)
		return err
	})
	switch {
	case errors.Is(err, ErrNotFound):
		return "", ErrBadAPIKey
	case err != nil:
		return "", fmt.Errorf("core: check API key: %w", err)
	}
	sum := sha256.Sum256(secret)
	if subtle.ConstantTimeCompare(sum[:], k.Hash[:]) != 1 || k.Revoked {
		return "", ErrBadAPIKey
	}
	return id, nil
}

// parseSecret splits key text "<prefix><id>-<secret>" into the 16-hex-digit
// ID and the 32-byte secret. Only the canonical (lowercase) text is
// accepted, so a key that differs in one character never decodes to the
// same secret.
func parseSecret(text, prefix string) (id string, secret []byte, ok bool) {
	id, secretHex, _ := strings.Cut(strings.TrimPrefix(text, prefix), "-")
	secret, _ = hex.DecodeString(secretHex) // drop: a bad secret decodes short or re-encodes differently, and is refused below
	ok = strings.HasPrefix(text, prefix) && len(id) == 2*idBytes && len(secret) == secretBytes &&
		hex.EncodeToString(secret) == secretHex
	return id, secret, ok
}
