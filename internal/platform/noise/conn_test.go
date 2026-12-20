package noise

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"
)

// capture returns the frames cli writes for each of msgs.
func capture(t *testing.T, cli *Conn, msgs ...string) [][]byte {
	t.Helper()
	f := &fakeConn{}
	cli.conn = f
	for _, m := range msgs {
		if _, err := cli.Write([]byte(m)); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.writes) != len(msgs) {
		t.Fatalf("%d frames for %d writes", len(f.writes), len(msgs))
	}
	return f.writes
}

// feed points srv at a fake conn that yields frames, and returns it.
func feed(srv *Conn, frames ...[]byte) *fakeConn {
	f := &fakeConn{r: bytes.NewReader(bytes.Join(frames, nil))}
	srv.conn = f
	return f
}

func readString(t *testing.T, c *Conn) (string, error) {
	t.Helper()
	b := make([]byte, 100)
	n, err := c.Read(b)
	return string(b[:n]), err
}

func TestRoundTripPipe(t *testing.T) {
	cli, srv := pipePair(t)
	if cli.HandshakeHash() != srv.HandshakeHash() {
		t.Fatal("handshake hashes differ")
	}
	for _, dir := range []struct {
		name string
		w, r *Conn
	}{{"client->server", cli, srv}, {"server->client", srv, cli}} {
		data := make([]byte, 1<<20+12345)
		rand.Read(data)
		errc := make(chan error, 1)
		go func() { _, err := dir.w.Write(data); errc <- err }()
		got := make([]byte, len(data))
		if _, err := io.ReadFull(dir.r, got); err != nil {
			t.Fatalf("%s: %v", dir.name, err)
		}
		if err := <-errc; err != nil || !bytes.Equal(got, data) {
			t.Fatalf("%s: write err %v, equal %v", dir.name, err, bytes.Equal(got, data))
		}
	}
	if cli.LocalAddr() == nil || cli.RemoteAddr() == nil {
		t.Fatal("no addrs")
	}
	if err := cli.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := cli.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := cli.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
}

func TestDW_5_2_ShortFrame(t *testing.T) {
	for _, n := range []uint16{0, 15} {
		_, _, _, srv := golden(t)
		f := feed(srv, binary.BigEndian.AppendUint16(nil, n), make([]byte, n))
		if _, err := readString(t, srv); !errors.Is(err, errProtocol) {
			t.Fatalf("frame length %d: %v", n, err)
		}
		if !f.isClosed() {
			t.Fatalf("frame length %d: conn not closed", n)
		}
		if _, err := readString(t, srv); !errors.Is(err, errProtocol) {
			t.Fatalf("error not sticky: %v", err)
		}
	}
}

// A 16-byte message (empty plaintext) is valid and skipped; it holds no
// buffer.
func TestEmptyMessage(t *testing.T) {
	_, _, cli, srv := golden(t)
	f := &fakeConn{}
	cli.conn = f
	var buf [headerSize + tagSize]byte
	binary.BigEndian.PutUint16(buf[:], tagSize)
	nonce := nonceFor(0)
	empty := cli.tx.aead.Seal(buf[:headerSize], nonce[:], nil, nil)
	cli.tx.n++
	if _, err := cli.Write([]byte("after")); err != nil {
		t.Fatal(err)
	}
	feed(srv, empty, f.writes[0])
	if got, err := readString(t, srv); err != nil || got != "after" {
		t.Fatalf("got %q, %v", got, err)
	}
	if srv.rx.buf != nil {
		t.Fatal("buffer held after drain")
	}
}

func TestDW_5_2_WriteSplit(t *testing.T) {
	for _, tc := range []struct{ n, frames int }{{65519, 1}, {65520, 2}} {
		_, _, cli, srv := golden(t)
		f := &fakeConn{}
		cli.conn = f
		data := bytes.Repeat([]byte{7}, tc.n)
		if n, err := cli.Write(data); err != nil || n != tc.n {
			t.Fatalf("Write(%d) = %d, %v", tc.n, n, err)
		}
		if len(f.writes) != tc.frames {
			t.Fatalf("Write(%d): %d messages, want %d", tc.n, len(f.writes), tc.frames)
		}
		if got := binary.BigEndian.Uint16(f.writes[0]); got != MaxMessageSize || len(f.writes[0]) != 2+MaxMessageSize {
			t.Fatalf("first message %d bytes (frame %d)", got, len(f.writes[0]))
		}
		if tc.frames == 2 && len(f.writes[1]) != 2+1+16 {
			t.Fatalf("second frame %d bytes", len(f.writes[1]))
		}
		feed(srv, f.writes...)
		got := make([]byte, tc.n)
		if _, err := io.ReadFull(srv, got); err != nil || !bytes.Equal(got, data) {
			t.Fatalf("read back: %v", err)
		}
	}
}

func TestDW_5_3_ReplayedMsg1(t *testing.T) {
	// Record a real session's msg1 and its first transport message.
	co := clientOpts(t)
	co.Rand = nil
	msg1, finish, err := Initiate(co)
	if err != nil {
		t.Fatal(err)
	}
	sf := &fakeConn{}
	so := serverOpts(t)
	so.Rand = nil
	orig, err := Respond(context.Background(), sf, msg1, so)
	if err != nil {
		t.Fatal(err)
	}
	c, err := finish(context.Background(), &fakeConn{r: bytes.NewReader(sf.written())})
	if err != nil {
		t.Fatal(err)
	}
	first := capture(t, c, "register me")[0]
	feed(orig, first)
	if got, _ := readString(t, orig); got != "register me" {
		t.Fatal("original session cannot read its own message")
	}

	// The replayer sends msg1 to a fresh responder: it answers, with a
	// fresh ephemeral, so the replayer (who lacks the initiator's private
	// keys) gets a msg2 unlike the original...
	rf := &fakeConn{}
	replay, err := Respond(context.Background(), rf, msg1, so)
	if err != nil {
		t.Fatalf("fresh responder refused the replayed msg1: %v", err)
	}
	if bytes.Equal(rf.written(), sf.written()) || replay.HandshakeHash() == orig.HandshakeHash() {
		t.Fatal("replayed msg1 produced the same session")
	}
	// ...and the captured transport message fails to decrypt.
	f := feed(replay, first)
	if _, err := readString(t, replay); !errors.Is(err, errProtocol) || !f.isClosed() {
		t.Fatalf("replayed transport message: %v, closed %v", err, f.isClosed())
	}
}

func TestDW_5_3_TransportReplayReorderDrop(t *testing.T) {
	_, _, cli, _ := golden(t)
	fr := capture(t, cli, "m0", "m1", "m2")
	for _, tc := range []struct {
		name   string
		frames [][]byte
		good   int // messages read before the failure
	}{
		{"duplicated", [][]byte{fr[0], fr[0]}, 1},
		{"replayed later", [][]byte{fr[0], fr[1], fr[0]}, 2},
		{"reordered", [][]byte{fr[1], fr[0]}, 0},
		{"dropped", [][]byte{fr[0], fr[2]}, 1},
	} {
		_, _, _, srv := golden(t)
		f := feed(srv, tc.frames...)
		for i := range tc.good {
			if got, err := readString(t, srv); err != nil || got != "m"+string(rune('0'+i)) {
				t.Fatalf("%s: message %d = %q, %v", tc.name, i, got, err)
			}
		}
		if _, err := readString(t, srv); !errors.Is(err, errProtocol) {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if !f.isClosed() || srv.rx.buf != nil {
			t.Fatalf("%s: closed %v, buffer held %v", tc.name, f.isClosed(), srv.rx.buf != nil)
		}
	}
}

// blockingConn reports each Read it enters, then blocks in the pipe.
type blockingConn struct {
	net.Conn
	entered *sync.WaitGroup
	once    sync.Once
}

func (b *blockingConn) Read(p []byte) (int, error) {
	b.once.Do(b.entered.Done)
	return b.Conn.Read(p)
}

func memStats() runtime.MemStats {
	runtime.GC()
	runtime.GC() // a second cycle empties sync.Pool's victim cache
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m
}

// 1,000 Conns (both ends of 500 handshaked net.Pipe pairs) blocked in Read.
// The figure per Conn includes its share of the pipe and of the reader
// goroutine, so it bounds what an idle control stream costs; an eager
// MaxMessageSize read buffer alone would be 64 KiB.
func TestDW_5_5_IdleConnHeap(t *testing.T) {
	const pairs = 500
	conns := make([]*Conn, 0, 2*pairs)
	var entered sync.WaitGroup
	entered.Add(2 * pairs)
	before := memStats()
	for range pairs {
		a, b := net.Pipe()
		co, so := clientOpts(t), serverOpts(t)
		co.Rand, so.Rand = nil, nil
		msg1, finish, err := Initiate(co)
		if err != nil {
			t.Fatal(err)
		}
		type res struct {
			c   *Conn
			err error
		}
		done := make(chan res, 1)
		go func() {
			c, err := Respond(context.Background(), b, msg1, so)
			done <- res{c, err}
		}()
		cli, err := finish(context.Background(), a)
		if err != nil {
			t.Fatal(err)
		}
		r := <-done
		if r.err != nil {
			t.Fatal(r.err)
		}
		cli.conn = &blockingConn{Conn: a, entered: &entered}
		r.c.conn = &blockingConn{Conn: b, entered: &entered}
		conns = append(conns, cli, r.c)
	}
	for _, c := range conns {
		go c.Read(make([]byte, 1))
	}
	entered.Wait()
	after := memStats()
	n := int64(len(conns))
	perConn := (int64(after.HeapInuse) - int64(before.HeapInuse)) / n
	t.Logf("%d idle Conns: HeapInuse %d -> %d (%d bytes each), live objects (HeapAlloc) %d bytes each",
		n, before.HeapInuse, after.HeapInuse, perConn, (int64(after.HeapAlloc)-int64(before.HeapAlloc))/n)
	if perConn >= 4096 {
		t.Fatalf("%d bytes of heap per idle Conn, want < 4096", perConn)
	}
	for _, c := range conns {
		c.Close()
	}
}

func TestDW_5_5_SmallReads(t *testing.T) {
	_, _, cli, srv := golden(t)
	data := make([]byte, 70000) // two messages
	rand.Read(data)
	f := &fakeConn{}
	cli.conn = f
	if _, err := cli.Write(data); err != nil {
		t.Fatal(err)
	}
	feed(srv, f.writes...)
	var got []byte
	small := make([]byte, 7)
	for len(got) < len(data) {
		n, err := srv.Read(small)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, small[:n]...)
		midMessage := len(got) != maxPlaintext && len(got) != len(data)
		if midMessage != (srv.rx.buf != nil) {
			t.Fatalf("after %d bytes: buffer held = %v", len(got), srv.rx.buf != nil)
		}
	}
	if !bytes.Equal(got, data) {
		t.Fatal("data differs")
	}
	if n, err := srv.Read(nil); n != 0 || err != nil {
		t.Fatalf("Read(nil) = %d, %v", n, err)
	}
	if _, err := srv.Read(small); err != io.EOF {
		t.Fatalf("clean end: %v", err)
	}
	if _, err := srv.Read(small); err != io.EOF {
		t.Fatalf("EOF not sticky: %v", err)
	}
}

func TestReadPeerClosesMidMessage(t *testing.T) {
	_, _, cli, _ := golden(t)
	fr := capture(t, cli, "hello")[0]
	for _, cut := range []int{1, 2, 10} {
		_, _, _, srv := golden(t)
		f := feed(srv, fr[:cut])
		if _, err := readString(t, srv); err != io.ErrUnexpectedEOF {
			t.Fatalf("cut at %d: %v", cut, err)
		}
		if f.isClosed() || srv.rx.buf != nil {
			t.Fatal("I/O error closed the conn or kept the buffer")
		}
	}
}

// A read deadline mid-message is not fatal: the next Read resumes.
func TestReadDeadlineResumes(t *testing.T) {
	cli, srv := pipePair(t)
	raw := cli.conn
	fr := capture(t, cli, "resumed")[0]
	for _, cut := range []int{1, 5} {
		errc := make(chan error, 1)
		go func() { _, err := raw.Write(fr[:cut]); errc <- err }()
		srv.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if _, err := readString(t, srv); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("cut %d: %v", cut, err)
		}
		<-errc
		srv.SetReadDeadline(time.Time{})
		go raw.Write(fr[cut:])
		if got, err := readString(t, srv); err != nil || got != "resumed" {
			t.Fatalf("cut %d: resumed read %q, %v", cut, got, err)
		}
		fr = capture(t, cli, "resumed")[0]
	}
}

func TestNonceExhaustion(t *testing.T) {
	_, _, cli, srv := golden(t)
	cli.tx.n = math.MaxUint64 - 1
	f := &fakeConn{}
	cli.conn = f
	if _, err := cli.Write([]byte("last")); err != nil {
		t.Fatal(err)
	}
	if n, err := cli.Write([]byte("one too many")); n != 0 || !errors.Is(err, errExhausted) {
		t.Fatalf("tx exhaustion: %d, %v", n, err)
	}
	if _, err := cli.Write([]byte("x")); !errors.Is(err, errExhausted) {
		t.Fatalf("tx exhaustion not sticky: %v", err)
	}
	srv.rx.n = math.MaxUint64 - 1
	sf := feed(srv, f.writes[0], f.writes[0])
	if got, err := readString(t, srv); err != nil || got != "last" {
		t.Fatalf("last message: %q, %v", got, err)
	}
	if _, err := readString(t, srv); !errors.Is(err, errExhausted) || !sf.isClosed() {
		t.Fatalf("rx exhaustion: %v", err)
	}
}

func TestWriteErrors(t *testing.T) {
	_, _, cli, _ := golden(t)
	cli.conn = &fakeConn{writeErr: io.ErrClosedPipe}
	if n, err := cli.Write(make([]byte, 70000)); n != 0 || err != io.ErrClosedPipe {
		t.Fatalf("Write = %d, %v", n, err)
	}
	cli.conn = &fakeConn{}
	if _, err := cli.Write([]byte("x")); err != io.ErrClosedPipe {
		t.Fatalf("write error not sticky: %v", err)
	}

	// A failure on the second message reports the bytes already sent.
	_, _, cli, _ = golden(t)
	cli.conn = &failAfter{n: 1}
	if n, err := cli.Write(make([]byte, 70000)); n != maxPlaintext || err != io.ErrShortWrite {
		t.Fatalf("Write = %d, %v", n, err)
	}

	_, _, cli, _ = golden(t)
	f := &fakeConn{}
	cli.conn = f
	if n, err := cli.Write(nil); n != 0 || err != nil || len(f.writes) != 0 {
		t.Fatalf("empty Write = %d, %v, %d messages", n, err, len(f.writes))
	}
}

// failAfter accepts n Writes, then fails.
type failAfter struct {
	fakeConn
	n int
}

func (f *failAfter) Write(b []byte) (int, error) {
	if f.n == 0 {
		return 0, io.ErrShortWrite
	}
	f.n--
	return len(b), nil
}

func TestClose(t *testing.T) {
	cli, srv := pipePair(t)
	readErr := make(chan error, 1)
	go func() { _, err := readString(t, srv); readErr <- err }()
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-readErr; err == nil {
		t.Fatal("blocked Read not unblocked by Close")
	}
	if _, err := readString(t, srv); !errors.Is(err, io.ErrClosedPipe) && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Read after Close: %v", err)
	}
	if _, err := srv.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write after Close: %v", err)
	}
	if _, err := cli.Write([]byte("x")); err == nil {
		t.Fatal("peer Write succeeded after Close")
	}

	// Close drops undelivered plaintext and its buffer.
	_, _, c, s := golden(t)
	fr := capture(t, c, "undelivered message")
	feed(s, fr...)
	if _, err := s.Read(make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if s.rx.buf != nil || s.rx.plain != nil {
		t.Fatal("Close kept the read buffer")
	}
	if _, err := s.Read(make([]byte, 2)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Read after Close: %v", err)
	}
}

// Read and Write run concurrently on the same Conn (both directions at
// once), and Close unblocks a Write stuck on a peer that stopped reading.
func TestConcurrentReadWriteClose(t *testing.T) {
	cli, srv := pipePair(t)
	data := make([]byte, 300000)
	rand.Read(data)
	var wg sync.WaitGroup
	for _, c := range []*Conn{cli, srv} {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, err := c.Write(data); err != nil {
				t.Error(err)
			}
		}()
		go func() {
			defer wg.Done()
			got := make([]byte, len(data))
			if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, data) {
				t.Errorf("read: %v", err)
			}
		}()
	}
	wg.Wait()

	errc := make(chan error, 1)
	go func() { _, err := cli.Write(data); errc <- err }() // srv never reads
	time.Sleep(20 * time.Millisecond)
	cli.Close()
	if err := <-errc; err == nil {
		t.Fatal("Write blocked on a stalled peer was not unblocked by Close")
	}
}
