package noise

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/types/key"
)

var testPrologue = []byte("lochness test v1")

// privKey returns a machine key whose 32 bytes are all b.
func privKey(t testing.TB, b byte) key.MachinePrivate {
	t.Helper()
	var k key.MachinePrivate
	hex := strings.Repeat(string("0123456789abcdef"[b>>4])+string("0123456789abcdef"[b&15]), 32)
	if err := k.UnmarshalText([]byte("privkey:" + hex)); err != nil {
		t.Fatal(err)
	}
	return k
}

// fixedRand yields 32 copies of b, then EOF.
func fixedRand(b byte) io.Reader { return bytes.NewReader(bytes.Repeat([]byte{b}, 32)) }

func clientOpts(t testing.TB) ClientOptions {
	return ClientOptions{Machine: privKey(t, 0x11), Server: privKey(t, 0x22).Public(), Prologue: testPrologue, Rand: fixedRand(0xa1)}
}

func serverOpts(t testing.TB) ServerOptions {
	return ServerOptions{Key: privKey(t, 0x22), Prologue: testPrologue, Rand: fixedRand(0xb2)}
}

// fakeConn is a scripted net.Conn: Read drains r (io.EOF when nil or
// empty), Write records each call, and errors can be injected.
type fakeConn struct {
	mu          sync.Mutex
	r           io.Reader
	writes      [][]byte
	writeErr    error // returned by every Write
	deadlineErr error // returned by SetDeadline
	deadlines   []time.Time
	closed      bool
}

func (f *fakeConn) Read(b []byte) (int, error) {
	if f.r == nil {
		return 0, io.EOF
	}
	return f.r.Read(b)
}

func (f *fakeConn) Write(b []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	f.writes = append(f.writes, bytes.Clone(b))
	return len(b), nil
}

func (f *fakeConn) written() []byte { return bytes.Join(f.writes, nil) }

func (f *fakeConn) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

func (f *fakeConn) isClosed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

func (f *fakeConn) LocalAddr() net.Addr  { return &net.TCPAddr{Port: 1} }
func (f *fakeConn) RemoteAddr() net.Addr { return &net.TCPAddr{Port: 2} }
func (f *fakeConn) SetDeadline(t time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deadlines = append(f.deadlines, t)
	return f.deadlineErr
}
func (f *fakeConn) SetReadDeadline(time.Time) error  { return errors.New("read deadline") }
func (f *fakeConn) SetWriteDeadline(time.Time) error { return errors.New("write deadline") }

// errReader fails every Read.
type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

// golden runs the deterministic handshake over fake conns and returns
// msg1, the framed msg2 and both Conns (which still point at the fakes).
func golden(t testing.TB) (msg1, frame2 []byte, cli, srv *Conn) {
	t.Helper()
	msg1, finish, err := Initiate(clientOpts(t))
	if err != nil {
		t.Fatal(err)
	}
	sc := &fakeConn{}
	srv, err = Respond(context.Background(), sc, msg1, serverOpts(t))
	if err != nil {
		t.Fatal(err)
	}
	frame2 = sc.written()
	cli, err = finish(context.Background(), &fakeConn{r: bytes.NewReader(frame2)})
	if err != nil {
		t.Fatal(err)
	}
	return msg1, frame2, cli, srv
}

// pipePair runs a real handshake over net.Pipe and returns both ends.
func pipePair(t testing.TB) (cli, srv *Conn) {
	t.Helper()
	a, b := net.Pipe()
	opts := clientOpts(t)
	opts.Rand = nil
	msg1, finish, err := Initiate(opts)
	if err != nil {
		t.Fatal(err)
	}
	type res struct {
		c   *Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		so := serverOpts(t)
		so.Rand = nil
		c, err := Respond(context.Background(), b, msg1, so)
		ch <- res{c, err}
	}()
	cli, err = finish(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	r := <-ch
	if r.err != nil {
		t.Fatal(r.err)
	}
	t.Cleanup(func() { cli.Close(); r.c.Close() })
	return cli, r.c
}

// frames splits a byte stream of framed messages.
func frames(t testing.TB, b []byte) [][]byte {
	t.Helper()
	var out [][]byte
	for len(b) > 0 {
		if len(b) < headerSize {
			t.Fatalf("trailing %d bytes", len(b))
		}
		n := headerSize + int(binary.BigEndian.Uint16(b))
		out = append(out, b[:n])
		b = b[n:]
	}
	return out
}
