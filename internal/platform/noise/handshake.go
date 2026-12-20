package noise

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"time"

	"go4.org/mem"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
	"tailscale.com/types/key"
)

// protocolName is the Noise protocol name, hashed into the initial state.
const protocolName = "Noise_IK_25519_ChaChaPoly_BLAKE2s"

const (
	// MaxMessageSize is the largest Noise message (ciphertext including the
	// 16-byte tag) on the wire, so one transport message carries at most
	// MaxMessageSize-16 = 65519 bytes of plaintext.
	MaxMessageSize = 65535

	keySize      = curve25519.PointSize
	tagSize      = chacha20poly1305.Overhead
	headerSize   = 2 // big-endian length before every message after msg1
	maxPlaintext = MaxMessageSize - tagSize
	// msg1 is e, s (encrypted, with tag) and an empty encrypted payload.
	msg1Size = keySize + keySize + tagSize + tagSize
	// msg2 is e and an empty encrypted payload.
	msg2Size = keySize + tagSize
)

// ErrHandshake matches every error returned by Initiate, its continuation
// and Respond. The cause (a failed decryption, a wrong length, an I/O, ctx
// or Rand error) is wrapped too. An initiator cannot tell a wrong expected
// server key from a tampered message: the responder can decrypt neither.
var ErrHandshake = errors.New("noise: handshake failed")

// ClientOptions configures the initiator.
type ClientOptions struct {
	Machine  key.MachinePrivate // our static key
	Server   key.MachinePublic  // the responder's expected static key
	Prologue []byte             // must equal the responder's
	Rand     io.Reader          // ephemeral key source; nil means crypto/rand
}

// ServerOptions configures the responder.
type ServerOptions struct {
	Key      key.MachinePrivate // our static key
	Prologue []byte             // must equal the initiator's
	Rand     io.Reader          // ephemeral key source; nil means crypto/rand
}

// Initiate starts a handshake from opts.Machine to opts.Server. It returns
// msg1 (exactly 96 bytes, sent by the caller however it likes, unframed)
// and finish, which reads the framed response msg2 from conn and returns
// the transport Conn. finish may be called once; ctx and conn ownership
// work as for Respond. msg1 carries no payload: it can be replayed, so
// application data waits for the transport.
func Initiate(opts ClientOptions) (msg1 []byte, finish func(ctx context.Context, conn net.Conn) (*Conn, error), err error) {
	if opts.Machine.IsZero() || opts.Server.IsZero() {
		return nil, nil, handshakeErr("zero machine or server key", nil)
	}
	e, err := newEphemeral(opts.Rand)
	if err != nil {
		return nil, nil, handshakeErr("ephemeral key", err)
	}
	rs := opts.Server.UntypedBytes()
	s := newSymmetric(opts.Prologue)
	s.mixHash(rs) // pre-message: <- s
	// -> e, es, s, ss
	msg1 = append(make([]byte, 0, msg1Size), e.pub[:]...)
	s.mixHash(e.pub[:])
	s.mixDH(e.priv[:], rs)
	msg1 = s.encryptAndHash(msg1, opts.Machine.Public().UntypedBytes())
	s.mixDH(opts.Machine.UntypedBytes(), rs)
	msg1 = s.encryptAndHash(msg1, nil)
	if s.err != nil {
		return nil, nil, handshakeErr("message 1", s.err)
	}

	used := false
	finish = func(ctx context.Context, conn net.Conn) (*Conn, error) {
		if used {
			return nil, handshakeErr("finish called twice", nil)
		}
		used = true
		var msg2 [msg2Size]byte
		if err := withContext(ctx, conn, func() error { return readMsg2(conn, &msg2) }); err != nil {
			return nil, handshakeErr("message 2", err)
		}
		// <- e, ee, se
		re := msg2[:keySize]
		s.mixHash(re)
		s.mixDH(e.priv[:], re)
		s.mixDH(opts.Machine.UntypedBytes(), re)
		s.decryptAndHash(nil, msg2[keySize:])
		if s.err != nil {
			return nil, handshakeErr("message 2", s.err)
		}
		tx, rx := s.split()
		return newConn(conn, opts.Server, s.h, rx, tx), nil
	}
	return msg1, finish, nil
}

// readMsg2 reads the framed msg2, refusing any length but msg2Size before
// reading the body.
func readMsg2(conn net.Conn, msg2 *[msg2Size]byte) error {
	var hdr [headerSize]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	if n := binary.BigEndian.Uint16(hdr[:]); n != msg2Size {
		return fmt.Errorf("length %d, want %d", n, msg2Size)
	}
	_, err := io.ReadFull(conn, msg2[:])
	return err
}

// Respond completes a handshake whose msg1 arrived out of band (Phase 6
// carries it in an HTTP header): it checks msg1, writes the framed msg2 on
// conn and returns the transport Conn, whose Peer is the initiator's
// static key. Nothing is written when msg1 is refused. On error the
// caller still owns conn and should close it.
//
// If ctx has a deadline it replaces conn's deadlines during the handshake
// I/O and they are cleared afterwards; otherwise conn's own deadlines apply
// and are left in place. Cancelling ctx aborts the I/O.
func Respond(ctx context.Context, conn net.Conn, msg1 []byte, opts ServerOptions) (*Conn, error) {
	if opts.Key.IsZero() {
		return nil, handshakeErr("zero server key", nil)
	}
	if len(msg1) != msg1Size {
		return nil, handshakeErr(fmt.Sprintf("message 1 is %d bytes, want %d", len(msg1), msg1Size), nil)
	}
	e, err := newEphemeral(opts.Rand)
	if err != nil {
		return nil, handshakeErr("ephemeral key", err)
	}
	priv := opts.Key.UntypedBytes()
	s := newSymmetric(opts.Prologue)
	s.mixHash(opts.Key.Public().UntypedBytes()) // pre-message: <- s
	// -> e, es, s, ss
	re := msg1[:keySize]
	s.mixHash(re)
	s.mixDH(priv, re)
	rs := s.decryptAndHash(make([]byte, 0, keySize), msg1[keySize:2*keySize+tagSize])
	s.mixDH(priv, rs)
	s.decryptAndHash(nil, msg1[2*keySize+tagSize:])
	// <- e, ee, se. Built before the single error check: once es and ss
	// succeeded, ee and se cannot fail (X25519 fails only on low-order
	// points, independently of the scalar), so one check covers both.
	frame := binary.BigEndian.AppendUint16(make([]byte, 0, headerSize+msg2Size), msg2Size)
	frame = append(frame, e.pub[:]...)
	s.mixHash(e.pub[:])
	s.mixDH(e.priv[:], re)
	s.mixDH(e.priv[:], rs)
	frame = s.encryptAndHash(frame, nil)
	if s.err != nil {
		return nil, handshakeErr("message 1", s.err)
	}
	if err := withContext(ctx, conn, func() error { _, err := conn.Write(frame); return err }); err != nil {
		return nil, handshakeErr("writing message 2", err)
	}
	rx, tx := s.split()
	return newConn(conn, key.MachinePublicFromRaw32(mem.B(rs)), s.h, rx, tx), nil
}

func handshakeErr(what string, cause error) error {
	if cause == nil {
		return fmt.Errorf("%w: %s", ErrHandshake, what)
	}
	return fmt.Errorf("%w: %s: %w", ErrHandshake, what, cause)
}

// longAgo is a deadline in the past, used to abort blocked I/O on cancel.
var longAgo = time.Unix(1, 0)

// withContext runs fn, which does I/O on conn, under ctx: a ctx deadline
// becomes conn's deadline and cancellation sets a past deadline. Deadlines
// are cleared afterwards only if withContext set one, so a caller's own
// conn deadlines survive a ctx without deadline or cancellation.
func withContext(ctx context.Context, conn net.Conn, fn func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	touched := false
	if dl, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(dl); err != nil {
			return err
		}
		touched = true
	}
	fired := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		conn.SetDeadline(longAgo) // an error means conn is unusable; fn fails anyway
		close(fired)
	})
	err := fn()
	if !stop() {
		<-fired // the past deadline is set; clear it below
		touched = true
	}
	if touched {
		conn.SetDeadline(time.Time{}) // best effort, as above
	}
	if err != nil && ctx.Err() != nil {
		return fmt.Errorf("%w: %w", context.Cause(ctx), err)
	}
	return err
}

// keypair is an X25519 ephemeral key pair.
type keypair struct{ priv, pub [keySize]byte }

// newEphemeral reads a private key from r (crypto/rand if nil) and derives
// its public key. key.NewMachine is not used: it reads crypto/rand itself.
func newEphemeral(r io.Reader) (keypair, error) {
	if r == nil {
		r = rand.Reader
	}
	var kp keypair
	if _, err := io.ReadFull(r, kp.priv[:]); err != nil {
		return keypair{}, err
	}
	copy(kp.pub[:], must(curve25519.X25519(kp.priv[:], curve25519.Basepoint)))
	return kp, nil
}

// symmetricState is the Noise SymmetricState plus its CipherState (k, n).
// The first DH or decryption failure latches in err and every later step
// becomes a no-op for DH/decrypt, so callers check err once per message.
type symmetricState struct {
	h, ck [blake2s.Size]byte
	k     [chacha20poly1305.KeySize]byte
	n     uint64
	err   error
}

func newSymmetric(prologue []byte) *symmetricState {
	// The protocol name is longer than HASHLEN, so h = HASH(name).
	s := &symmetricState{h: blake2s.Sum256([]byte(protocolName))}
	s.ck = s.h
	s.mixHash(prologue)
	return s
}

func (s *symmetricState) mixHash(data []byte) {
	s.h = blake2s.Sum256(append(s.h[:], data...))
}

// mixDH is MixKey(DH(priv, pub)). X25519 refuses low-order points (an
// all-zero result).
func (s *symmetricState) mixDH(priv, pub []byte) {
	if s.err != nil {
		return
	}
	dh, err := curve25519.X25519(priv, pub)
	if err != nil {
		s.err = err
		return
	}
	s.ck, s.k = hkdf2(s.ck[:], dh)
	s.n = 0
}

// encryptAndHash appends the encryption of plaintext to dst and mixes the
// ciphertext into h. In IK every encryption follows a MixKey, so k is set.
func (s *symmetricState) encryptAndHash(dst, plaintext []byte) []byte {
	nonce := nonceFor(s.n)
	out := newAEAD(s.k).Seal(dst, nonce[:], plaintext, s.h[:])
	s.n++
	s.mixHash(out[len(dst):])
	return out
}

// decryptAndHash appends the decryption of ciphertext to dst; on failure
// it latches err and returns nil.
func (s *symmetricState) decryptAndHash(dst, ciphertext []byte) []byte {
	if s.err != nil {
		return nil
	}
	nonce := nonceFor(s.n)
	out, err := newAEAD(s.k).Open(dst, nonce[:], ciphertext, s.h[:])
	if err != nil {
		s.err = err
		return nil
	}
	s.n++
	s.mixHash(ciphertext)
	return out
}

// split returns the initiator-to-responder and responder-to-initiator
// transport ciphers.
func (s *symmetricState) split() (c1, c2 cipher.AEAD) {
	k1, k2 := hkdf2(s.ck[:], nil)
	return newAEAD(k1), newAEAD(k2)
}

// hkdf2 is Noise's HKDF(ck, ikm) with two outputs: HMAC-BLAKE2s extract
// with ck as salt, then expand with empty info.
func hkdf2(ck, ikm []byte) (out1, out2 [32]byte) {
	r := hkdf.New(newHash, ikm, ck, nil)
	must(io.ReadFull(r, out1[:]))
	must(io.ReadFull(r, out2[:]))
	return out1, out2
}

// nonceFor is the ChaChaPoly nonce for counter n: 4 zero bytes and n in
// little-endian (Noise rev 34 section 12.3, as in WireGuard).
func nonceFor(n uint64) (nonce [chacha20poly1305.NonceSize]byte) {
	binary.LittleEndian.PutUint64(nonce[4:], n)
	return nonce
}

func newHash() hash.Hash { return must(blake2s.New256(nil)) } // fails only for keys > 32 bytes

func newAEAD(k [chacha20poly1305.KeySize]byte) cipher.AEAD { return must(chacha20poly1305.New(k[:])) } // fails only on key length

// must unwraps results of x/crypto calls whose error is impossible for the
// arguments given (fixed-size keys, nil MAC key, short HKDF output, the
// X25519 base point). A failure would be a programming error.
func must[T any](v T, err error) T {
	if err != nil {
		panic("noise: impossible crypto error: " + err.Error())
	}
	return v
}
