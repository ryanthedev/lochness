package noise

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"sync"
	"time"

	"tailscale.com/types/key"
)

// errProtocol marks a peer that broke the transport protocol: a frame
// shorter than the tag, a message that fails to decrypt (tampered,
// replayed, reordered, duplicated or after a dropped one) or an exhausted
// receive counter. Read closes the underlying conn on it.
var errProtocol = errors.New("noise: protocol violation")

// errExhausted is returned once a direction has used nonce 2^64-2; 2^64-1
// is reserved by the spec and there is no rekey in v1.
var errExhausted = errors.New("noise: nonce counter exhausted")

// frameBuf holds one framed message: header plus MaxMessageSize.
type frameBuf [headerSize + MaxMessageSize]byte

// bufPool lends message buffers to Read (only while a message is arriving
// or undelivered) and to Write (for one call), so an idle Conn holds none.
var bufPool = sync.Pool{New: func() any { return new(frameBuf) }}

var _ net.Conn = (*Conn)(nil)

// Conn is an established Noise transport over a net.Conn. Every message is
// a 2-byte big-endian length followed by the Noise message (ciphertext and
// tag, at most MaxMessageSize bytes). Write splits its input into messages
// of at most 65519 plaintext bytes; Read reassembles each message from the
// byte stream and returns the plaintexts in order, over as many calls as
// the caller's buffers need.
//
// Read and Write may run concurrently with each other. A read deadline
// that expires mid-message keeps the progress made, so a later Read
// resumes. Any other read error is returned by every later Read, and a
// protocol violation also closes the underlying conn. Any write error is
// returned by every later Write, since the peer's counter may be ahead.
type Conn struct {
	conn net.Conn
	peer key.MachinePublic
	hash [32]byte

	rx struct {
		sync.Mutex
		aead  cipher.AEAD
		n     uint64
		hdr   [headerSize]byte
		hdrN  int       // header bytes read so far
		buf   *frameBuf // nil while idle
		bodyN int       // message bytes read into buf so far
		plain []byte    // undelivered plaintext, inside buf
		err   error     // sticky
	}
	tx struct {
		sync.Mutex
		aead cipher.AEAD
		n    uint64
		err  error // sticky
	}
}

func newConn(conn net.Conn, peer key.MachinePublic, hash [32]byte, rx, tx cipher.AEAD) *Conn {
	c := &Conn{conn: conn, peer: peer, hash: hash}
	c.rx.aead, c.tx.aead = rx, tx
	return c
}

// Peer returns the other side's static key: the server key the initiator
// expected, or the initiator's machine key as authenticated by the
// handshake.
func (c *Conn) Peer() key.MachinePublic { return c.peer }

// HandshakeHash returns the final Noise handshake hash h, which is the same
// on both sides and unique to this session (a channel binding).
func (c *Conn) HandshakeHash() [32]byte { return c.hash }

// Read implements net.Conn.
func (c *Conn) Read(b []byte) (int, error) {
	c.rx.Lock()
	defer c.rx.Unlock()
	if c.rx.err != nil {
		return 0, c.rx.err
	}
	if len(b) == 0 {
		return 0, nil
	}
	for len(c.rx.plain) == 0 { // empty messages carry no data; read on
		if err := c.readMessage(); err != nil {
			return 0, c.readFailed(err)
		}
	}
	n := copy(b, c.rx.plain)
	c.rx.plain = c.rx.plain[n:]
	if len(c.rx.plain) == 0 {
		c.releaseRx()
	}
	return n, nil
}

// readMessage reads and decrypts one message into c.rx.plain. The buffer
// is taken from the pool only once the header has arrived.
func (c *Conn) readMessage() error {
	rx := &c.rx
	if err := c.fill(rx.hdr[:], &rx.hdrN); err != nil {
		return unexpectedEOF(err, rx.hdrN > 0)
	}
	size := int(binary.BigEndian.Uint16(rx.hdr[:]))
	if size < tagSize {
		return fmt.Errorf("%w: %d-byte message is shorter than its tag", errProtocol, size)
	}
	if rx.buf == nil {
		rx.buf = bufPool.Get().(*frameBuf)
	}
	if err := c.fill(rx.buf[:size], &rx.bodyN); err != nil {
		return unexpectedEOF(err, true)
	}
	rx.hdrN, rx.bodyN = 0, 0
	if rx.n == math.MaxUint64 {
		return fmt.Errorf("%w: %w", errProtocol, errExhausted)
	}
	nonce := nonceFor(rx.n)
	plain, err := rx.aead.Open(rx.buf[:0], nonce[:], rx.buf[:size], nil)
	rx.n++
	if err != nil {
		return fmt.Errorf("%w: message %d: %w", errProtocol, rx.n-1, err)
	}
	rx.plain = plain
	if len(plain) == 0 {
		c.releaseRx()
	}
	return nil
}

// fill reads into p[*have:] until p is full, recording progress in *have
// so that a Read interrupted by a deadline can resume.
func (c *Conn) fill(p []byte, have *int) error {
	for *have < len(p) {
		n, err := c.conn.Read(p[*have:])
		*have += n
		if err != nil && *have < len(p) {
			return err
		}
	}
	return nil
}

func unexpectedEOF(err error, mid bool) error {
	if mid && err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

// readFailed makes err sticky unless it is a deadline expiry, and closes
// the underlying conn on a protocol violation.
func (c *Conn) readFailed(err error) error {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return err
	}
	c.rx.err = err
	c.releaseRx()
	c.rx.aead = nil
	if errors.Is(err, errProtocol) {
		c.conn.Close() // the session is unusable; err already says why
	}
	return err
}

// releaseRx returns the read buffer to the pool.
func (c *Conn) releaseRx() {
	if c.rx.buf != nil {
		bufPool.Put(c.rx.buf)
	}
	c.rx.buf, c.rx.plain = nil, nil
}

// Write implements net.Conn. It sends len(b) bytes as ceil(len(b)/65519)
// messages, one underlying Write each.
func (c *Conn) Write(b []byte) (int, error) {
	c.tx.Lock()
	defer c.tx.Unlock()
	if c.tx.err != nil {
		return 0, c.tx.err
	}
	buf := bufPool.Get().(*frameBuf)
	defer bufPool.Put(buf)
	sent := 0
	for sent < len(b) {
		chunk := b[sent:min(len(b), sent+maxPlaintext)]
		if c.tx.n == math.MaxUint64 {
			c.tx.err = errExhausted
			return sent, c.tx.err
		}
		binary.BigEndian.PutUint16(buf[:], uint16(len(chunk)+tagSize))
		nonce := nonceFor(c.tx.n)
		frame := c.tx.aead.Seal(buf[:headerSize], nonce[:], chunk, nil)
		c.tx.n++
		if _, err := c.conn.Write(frame); err != nil {
			c.tx.err = err
			return sent, err
		}
		sent += len(chunk)
	}
	return sent, nil
}

// Close closes the underlying conn (unblocking Read and Write), then drops
// the cipher states and the read buffer.
func (c *Conn) Close() error {
	err := c.conn.Close()
	c.rx.Lock()
	if c.rx.err == nil {
		c.rx.err = net.ErrClosed
	}
	c.releaseRx()
	c.rx.aead = nil
	c.rx.Unlock()
	c.tx.Lock()
	if c.tx.err == nil {
		c.tx.err = net.ErrClosed
	}
	c.tx.aead = nil
	c.tx.Unlock()
	return err
}

func (c *Conn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr               { return c.conn.RemoteAddr() }
func (c *Conn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *Conn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }
