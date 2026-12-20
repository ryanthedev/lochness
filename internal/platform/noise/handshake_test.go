package noise

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"go4.org/mem"
	"tailscale.com/types/key"
)

// Golden transcript for clientOpts/serverOpts (keys 0x11.., 0x22..,
// ephemerals 0xa1.., 0xb2..). The interop module checks the same bytes
// against github.com/flynn/noise.
const (
	goldenMsg1   = "c306fb0ef2bf8b7f93bad98155fa37daec74db0c4cbeda6c6f1dba9d36558252f2013c7cdad891db1120e2b342d59855b3d359842c949ea67d840134ade3882673037dccae8fe6f504c7ab292bdb8b23e30cbd25f500f1b4f3ee4814612a93d0"
	goldenFrame2 = "0030db48257e1237976a74ad8cfedca00213408fe89ac6251f1b930245f242b5c31ad0f95e3dcdd9bfeb4ce7af050c37fbb0"
	goldenHash   = "8dd4c10a6bf30f8b46b316fd4d75af2450cfa6198e0c9c9e00363c2bcb81ad2d"
)

func TestDW_5_2_Golden(t *testing.T) {
	for run := range 3 {
		msg1, frame2, cli, srv := golden(t)
		if got := hex.EncodeToString(msg1); got != goldenMsg1 {
			t.Fatalf("run %d: msg1 = %s", run, got)
		}
		if got := hex.EncodeToString(frame2); got != goldenFrame2 {
			t.Fatalf("run %d: msg2 frame = %s", run, got)
		}
		if len(msg1) != 96 || len(frame2) != 2+48 {
			t.Fatalf("sizes %d, %d", len(msg1), len(frame2))
		}
		ch, sh := cli.HandshakeHash(), srv.HandshakeHash()
		if hex.EncodeToString(ch[:]) != goldenHash || ch != sh {
			t.Fatalf("run %d: hashes %x / %x", run, ch, sh)
		}
		if cli.Peer() != privKey(t, 0x22).Public() || srv.Peer() != privKey(t, 0x11).Public() {
			t.Fatal("wrong peer keys")
		}
	}
}

// countingReader counts bytes read through it.
type countingReader struct {
	r io.Reader
	n atomic.Int64
}

func (c *countingReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.n.Add(int64(n))
	return n, err
}

// The golden handshake reads its ephemerals from Options.Rand only:
// crypto/rand (which key.NewMachine and rand.Read go through) sees no read.
// With Rand nil, each side reads exactly one 32-byte key from crypto/rand.
func TestDW_5_2_EphemeralsOnlyFromRand(t *testing.T) {
	orig := rand.Reader
	t.Cleanup(func() { rand.Reader = orig })
	cr := &countingReader{r: orig}
	rand.Reader = cr

	co, so := clientOpts(t), serverOpts(t)
	cc, sc := &countingReader{r: co.Rand}, &countingReader{r: so.Rand}
	co.Rand, so.Rand = cc, sc
	msg1, finish, err := Initiate(co)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeConn{}
	if _, err := Respond(context.Background(), f, msg1, so); err != nil {
		t.Fatal(err)
	}
	if _, err := finish(context.Background(), &fakeConn{r: bytes.NewReader(f.written())}); err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(msg1) != goldenMsg1 {
		t.Fatal("not the golden transcript")
	}
	if got := cr.n.Load(); got != 0 {
		t.Fatalf("crypto/rand read %d bytes", got)
	}
	if cc.n.Load() != 32 || sc.n.Load() != 32 {
		t.Fatalf("Rand reads: client %d, server %d; want 32 each", cc.n.Load(), sc.n.Load())
	}

	co.Rand, so.Rand = nil, nil
	msg1, _, err = Initiate(co)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Respond(context.Background(), &fakeConn{}, msg1, so); err != nil {
		t.Fatal(err)
	}
	if got := cr.n.Load(); got != 64 {
		t.Fatalf("nil Rand: crypto/rand read %d bytes, want 64", got)
	}
}

func TestDW_5_2_TamperMsg1(t *testing.T) {
	// Every bit, including bit 7 of an ephemeral's last byte, which X25519
	// ignores: only the hash of the ephemeral catches that one.
	msg1, _, _, _ := golden(t)
	for i := range msg1 {
		for bit := range 8 {
			bad := bytes.Clone(msg1)
			bad[i] ^= 1 << bit
			f := &fakeConn{}
			_, err := Respond(context.Background(), f, bad, serverOpts(t))
			if !errors.Is(err, ErrHandshake) {
				t.Fatalf("byte %d bit %d flipped: err = %v", i, bit, err)
			}
			if len(f.writes) != 0 {
				t.Fatalf("byte %d bit %d flipped: responder wrote %d bytes", i, bit, len(f.written()))
			}
		}
	}
}

func TestDW_5_2_TamperMsg2(t *testing.T) {
	_, frame2, _, _ := golden(t)
	for i := range frame2 {
		for bit := range 8 {
			bad := bytes.Clone(frame2)
			bad[i] ^= 1 << bit
			_, finish, err := Initiate(clientOpts(t))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := finish(context.Background(), &fakeConn{r: bytes.NewReader(bad)}); !errors.Is(err, ErrHandshake) {
				t.Fatalf("byte %d bit %d flipped: err = %v", i, bit, err)
			}
		}
	}
}

func TestDW_5_2_WrongServerKey(t *testing.T) {
	co := clientOpts(t)
	co.Server = privKey(t, 0x33).Public() // the responder holds 0x22
	msg1, _, err := Initiate(co)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Respond(context.Background(), &fakeConn{}, msg1, serverOpts(t)); !errors.Is(err, ErrHandshake) {
		t.Fatalf("wrong server key: %v", err)
	}

	co = clientOpts(t)
	co.Prologue = []byte("other prologue")
	msg1, _, _ = Initiate(co)
	if _, err := Respond(context.Background(), &fakeConn{}, msg1, serverOpts(t)); !errors.Is(err, ErrHandshake) {
		t.Fatalf("prologue mismatch: %v", err)
	}
}

func TestDW_5_2_HandshakeLengths(t *testing.T) {
	msg1, frame2, _, _ := golden(t)
	for _, n := range []int{0, 95, 97} {
		m := make([]byte, n)
		copy(m, msg1)
		if _, err := Respond(context.Background(), &fakeConn{}, m, serverOpts(t)); !errors.Is(err, ErrHandshake) {
			t.Fatalf("msg1 of %d bytes: %v", n, err)
		}
	}
	for _, n := range []int{47, 49} {
		f := binary.BigEndian.AppendUint16(nil, uint16(n))
		f = append(f, frame2[2:]...)
		f = append(f, 0)
		_, finish, _ := Initiate(clientOpts(t))
		if _, err := finish(context.Background(), &fakeConn{r: bytes.NewReader(f)}); !errors.Is(err, ErrHandshake) {
			t.Fatalf("msg2 of %d bytes: %v", n, err)
		}
	}
}

func TestInitiateErrors(t *testing.T) {
	co := clientOpts(t)
	co.Machine = key.MachinePrivate{}
	if _, _, err := Initiate(co); !errors.Is(err, ErrHandshake) {
		t.Fatalf("zero machine key: %v", err)
	}
	co = clientOpts(t)
	co.Server = key.MachinePublic{}
	if _, _, err := Initiate(co); !errors.Is(err, ErrHandshake) {
		t.Fatalf("zero server key: %v", err)
	}
	co = clientOpts(t)
	randErr := errors.New("entropy gone")
	co.Rand = errReader{randErr}
	if _, _, err := Initiate(co); !errors.Is(err, ErrHandshake) || !errors.Is(err, randErr) {
		t.Fatalf("Rand failure: %v", err)
	}
	co = clientOpts(t)
	co.Rand = bytes.NewReader(make([]byte, 31))
	if _, _, err := Initiate(co); !errors.Is(err, ErrHandshake) || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("short Rand: %v", err)
	}
	// u = 1 is a low-order point: X25519 yields all zeros and refuses it.
	co = clientOpts(t)
	co.Server = key.MachinePublicFromRaw32(mem.B(append([]byte{1}, make([]byte, 31)...)))
	if _, _, err := Initiate(co); !errors.Is(err, ErrHandshake) {
		t.Fatalf("low-order server key: %v", err)
	}
}

func TestFinishErrors(t *testing.T) {
	_, frame2, _, _ := golden(t)
	run := func(ctx context.Context, conn net.Conn) error {
		t.Helper()
		_, finish, err := Initiate(clientOpts(t))
		if err != nil {
			t.Fatal(err)
		}
		_, err = finish(ctx, conn)
		if !errors.Is(err, ErrHandshake) {
			t.Fatalf("err = %v, want ErrHandshake", err)
		}
		return err
	}
	if err := run(context.Background(), &fakeConn{}); !errors.Is(err, io.EOF) {
		t.Fatalf("closed before msg2: %v", err)
	}
	if err := run(context.Background(), &fakeConn{r: bytes.NewReader(frame2[:20])}); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("peer closed mid msg2: %v", err)
	}
	// The responder's ephemeral is a low-order point.
	low := append(bytes.Clone(frame2[:2]), make([]byte, 48)...)
	if err := run(context.Background(), &fakeConn{r: bytes.NewReader(low)}); err == nil {
		t.Fatal("low-order responder ephemeral accepted")
	}

	_, finish, _ := Initiate(clientOpts(t))
	if _, err := finish(context.Background(), &fakeConn{r: bytes.NewReader(frame2)}); err != nil {
		t.Fatal(err)
	}
	if _, err := finish(context.Background(), &fakeConn{r: bytes.NewReader(frame2)}); !errors.Is(err, ErrHandshake) {
		t.Fatalf("second finish: %v", err)
	}
}

func TestRespondErrors(t *testing.T) {
	msg1, _, _, _ := golden(t)
	so := serverOpts(t)
	so.Key = key.MachinePrivate{}
	if _, err := Respond(context.Background(), &fakeConn{}, msg1, so); !errors.Is(err, ErrHandshake) {
		t.Fatalf("zero key: %v", err)
	}
	so = serverOpts(t)
	so.Rand = errReader{io.ErrClosedPipe}
	if _, err := Respond(context.Background(), &fakeConn{}, msg1, so); !errors.Is(err, io.ErrClosedPipe) || !errors.Is(err, ErrHandshake) {
		t.Fatalf("Rand failure: %v", err)
	}
	// Initiator ephemeral is a low-order point (all zeros).
	low := append(make([]byte, 32), msg1[32:]...)
	if _, err := Respond(context.Background(), &fakeConn{}, low, serverOpts(t)); !errors.Is(err, ErrHandshake) {
		t.Fatalf("low-order initiator ephemeral: %v", err)
	}
	writeErr := errors.New("broken pipe")
	if _, err := Respond(context.Background(), &fakeConn{writeErr: writeErr}, msg1, serverOpts(t)); !errors.Is(err, writeErr) || !errors.Is(err, ErrHandshake) {
		t.Fatalf("write failure: %v", err)
	}
}

func TestHandshakeContext(t *testing.T) {
	msg1, frame2, _, _ := golden(t)

	// Already cancelled: no I/O at all.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f := &fakeConn{}
	if _, err := Respond(ctx, f, msg1, serverOpts(t)); !errors.Is(err, context.Canceled) || len(f.writes) != 0 {
		t.Fatalf("cancelled ctx: %v, %d writes", err, len(f.writes))
	}

	// A ctx deadline is applied to the conn and cleared afterwards.
	dl := time.Now().Add(time.Hour)
	ctx, cancel = context.WithDeadline(context.Background(), dl)
	defer cancel()
	f = &fakeConn{}
	if _, err := Respond(ctx, f, msg1, serverOpts(t)); err != nil {
		t.Fatal(err)
	}
	if len(f.deadlines) != 2 || !f.deadlines[0].Equal(dl) || !f.deadlines[1].IsZero() {
		t.Fatalf("deadlines = %v", f.deadlines)
	}

	// Without a ctx deadline the conn's own deadlines are left alone.
	f = &fakeConn{}
	if _, err := Respond(context.Background(), f, msg1, serverOpts(t)); err != nil || len(f.deadlines) != 0 {
		t.Fatalf("background ctx: %v, deadlines %v", err, f.deadlines)
	}

	// SetDeadline failure.
	f = &fakeConn{deadlineErr: errors.New("bad fd")}
	if _, err := Respond(ctx, f, msg1, serverOpts(t)); !errors.Is(err, f.deadlineErr) {
		t.Fatalf("SetDeadline failure: %v", err)
	}

	// Cancelling ctx unblocks a finish waiting for msg2.
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	_, finish, _ := Initiate(clientOpts(t))
	ctx, cancel = context.WithCancel(context.Background())
	go func() {
		b.Write(frame2[:1]) // finish is now blocked mid-header
		cancel()
	}()
	if _, err := finish(ctx, a); !errors.Is(err, context.Canceled) || !errors.Is(err, os.ErrDeadlineExceeded) || !errors.Is(err, ErrHandshake) {
		t.Fatalf("cancel during finish: %v", err)
	}
	// The past deadline set on cancel was cleared again.
	go b.Write([]byte{1})
	var one [1]byte
	if _, err := a.Read(one[:]); err != nil {
		t.Fatalf("conn still has a deadline after cancel: %v", err)
	}

	// A ctx deadline that expires during finish.
	c, d := net.Pipe()
	defer c.Close()
	defer d.Close()
	_, finish, _ = Initiate(clientOpts(t))
	ctx, cancel = context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := finish(ctx, c); !errors.Is(err, os.ErrDeadlineExceeded) || !errors.Is(err, ErrHandshake) {
		t.Fatalf("deadline during finish: %v", err)
	}
}

func TestMustPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("must did not panic")
		}
	}()
	must(0, errors.New("boom"))
}

func TestNonceLittleEndian(t *testing.T) {
	got := nonceFor(0x0102030405060708)
	want := [12]byte{0, 0, 0, 0, 8, 7, 6, 5, 4, 3, 2, 1}
	if got != want {
		t.Fatalf("nonce = %x, want %x", got, want)
	}
}
