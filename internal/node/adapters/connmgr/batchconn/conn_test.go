package batchconn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/logtest"
)

var bg = context.Background()

func listen(t testing.TB, network string, o Options) Conn {
	t.Helper()
	c, err := Listen(bg, nil, network, 0, o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// loopback is c's address on the loopback interface of its family.
func loopback(c Conn) netip.AddrPort {
	ip := netip.MustParseAddr("127.0.0.1")
	if c.LocalAddr().Addr().Is6() {
		ip = netip.IPv6Loopback()
	}
	return netip.AddrPortFrom(ip, c.LocalAddr().Port())
}

func slots(n, size int) []Msg {
	msgs := make([]Msg, n)
	for i := range msgs {
		msgs[i].Buf = make([]byte, size)
	}
	return msgs
}

// readAll reads until want datagrams arrived (or 5 s passed).
func readAll(t *testing.T, c Conn, want int, size int) []Msg {
	t.Helper()
	var got []Msg
	deadline := time.Now().Add(5 * time.Second)
	for len(got) < want && time.Now().Before(deadline) {
		msgs := slots(128, size)
		n, err := c.ReadBatch(msgs)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, msgs[:n]...)
	}
	if len(got) != want {
		t.Fatalf("read %d datagrams, want %d", len(got), want)
	}
	return got
}

func TestListenRejects(t *testing.T) {
	for _, tc := range []struct {
		network string
		o       Options
		want    string
	}{
		{"tcp", Options{BatchSize: 1}, "not udp4 or udp6"},
		{"udp4", Options{}, "batch size 0"},
	} {
		if _, err := Listen(bg, nil, tc.network, 0, tc.o); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("Listen(%s, %+v) = %v, want %q", tc.network, tc.o, err, tc.want)
		}
	}
	// A ListenConfig whose Control fails makes ListenPacket fail.
	lc := &net.ListenConfig{Control: func(string, string, syscall.RawConn) error { return errors.New("no socket") }}
	if _, err := Listen(bg, lc, "udp4", 0, Options{BatchSize: 1}); err == nil || !strings.Contains(err.Error(), "no socket") {
		t.Errorf("Listen with failing Control = %v", err)
	}
}

// The ListenConfig is used: its Control runs for the socket.
func TestListenUsesListenConfig(t *testing.T) {
	var called atomic.Bool
	lc := &net.ListenConfig{Control: func(string, string, syscall.RawConn) error { called.Store(true); return nil }}
	c, err := Listen(bg, lc, "udp4", 0, Options{BatchSize: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !called.Load() || c.LocalAddr().Port() == 0 {
		t.Fatalf("Control called %v, local %v", called.Load(), c.LocalAddr())
	}
}

// Datagrams of mixed sizes and from two sources arrive with their sizes
// and source addresses, on IPv4 and IPv6.
func TestRoundTrip(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			var logs logtest.Recorder
			rx := listen(t, network, Options{BatchSize: 8, Readers: 2, Logf: logs.Logf})
			if lines := logs.Lines(); len(lines) != 1 || !strings.Contains(lines[0], "batch 8") {
				t.Fatalf("open log %q", lines)
			}
			a, b := listen(t, network, Options{BatchSize: 8}), listen(t, network, Options{BatchSize: 8})
			dst := loopback(rx)
			var out []Msg
			for i := range 6 {
				out = append(out, Msg{Buf: []byte(strings.Repeat("x", 10+i)), Addr: dst})
			}
			if n, err := a.WriteBatch(out[:3]); n != 3 || err != nil {
				t.Fatalf("WriteBatch = %d, %v", n, err)
			}
			if n, err := b.WriteBatch(out[3:]); n != 3 || err != nil {
				t.Fatalf("WriteBatch = %d, %v", n, err)
			}
			if n, err := a.WriteBatch(nil); n != 0 || err != nil {
				t.Fatalf("empty WriteBatch = %d, %v", n, err)
			}
			got := readAll(t, rx, 6, 2048)
			sizes := map[int]netip.AddrPort{}
			for _, m := range got {
				sizes[m.N] = m.Addr
			}
			for i := range 6 {
				src := loopback(a)
				if i >= 3 {
					src = loopback(b)
				}
				if sizes[10+i] != src {
					t.Errorf("datagram of %d bytes from %v, want %v", 10+i, sizes[10+i], src)
				}
			}
			if n, err := rx.ReadBatch(nil); n != 0 || err != nil {
				t.Fatalf("empty ReadBatch = %d, %v", n, err)
			}
		})
	}
}

// Close makes a blocked ReadBatch and later calls fail with net.ErrClosed.
func TestClose(t *testing.T) {
	c := listen(t, "udp4", Options{BatchSize: 4})
	errc := make(chan error, 1)
	go func() {
		_, err := c.ReadBatch(slots(4, 64))
		errc <- err
	}()
	time.Sleep(20 * time.Millisecond)
	c.Close()
	if err := <-errc; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("blocked ReadBatch after Close = %v", err)
	}
	if _, err := c.ReadBatch(slots(1, 64)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("ReadBatch after Close = %v", err)
	}
	if _, err := c.WriteBatch([]Msg{{Buf: []byte{1}, Addr: netip.MustParseAddrPort("127.0.0.1:9")}}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("WriteBatch after Close = %v", err)
	}
}

// Concurrent writers and readers (Options.Readers of them) share one
// socket; run with -race.
func TestConcurrent(t *testing.T) {
	rx := listen(t, "udp4", Options{BatchSize: 16, Readers: 3})
	tx := listen(t, "udp4", Options{BatchSize: 16})
	const writers, each = 4, 50
	var total atomic.Int64
	done := make(chan struct{})
	var once sync.Once // several readers may reach the total together
	var rwg sync.WaitGroup
	for range 3 {
		rwg.Add(1)
		go func() {
			defer rwg.Done()
			msgs := slots(16, 64)
			for {
				n, err := rx.ReadBatch(msgs)
				if err != nil {
					return
				}
				if total.Add(int64(n)) >= writers*each*9/10 {
					once.Do(func() { close(done) })
				}
			}
		}()
	}
	var wwg sync.WaitGroup
	for range writers {
		wwg.Add(1)
		go func() {
			defer wwg.Done()
			for range each {
				tx.WriteBatch([]Msg{{Buf: []byte("hello"), Addr: loopback(rx)}})
				time.Sleep(100 * time.Microsecond)
			}
		}()
	}
	wwg.Wait()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("received %d of %d", total.Load(), writers*each)
	}
	rx.Close()
	rwg.Wait()
}

// sender floods dst with size-byte datagrams in batches of batch until
// stop is closed. It allocates nothing per batch.
func sender(tb testing.TB, dst netip.AddrPort, size, batch int, stop <-chan struct{}) {
	tb.Helper()
	tx := listen(tb, "udp4", Options{BatchSize: batch})
	msgs := make([]Msg, batch)
	for i := range msgs {
		msgs[i] = Msg{Buf: make([]byte, size), Addr: dst}
		msgs[i].Buf[0] = 4
	}
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				tx.WriteBatch(msgs)
			}
		}
	}()
}

// BenchmarkReceive is the direct receive path below connmgr: one
// ReadBatch per op over a loopback UDP pair (0 allocs/op).
func BenchmarkReceive(b *testing.B) {
	rx := listen(b, "udp4", Options{BatchSize: 128})
	stop := make(chan struct{})
	defer close(stop)
	sender(b, loopback(rx), 1200, 64, stop)
	msgs := slots(128, 1<<16-1)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := rx.ReadBatch(msgs); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkPPS measures datagrams per second received for each batch size
// over loopback (on macOS: the single-read baseline).
func BenchmarkPPS(b *testing.B) {
	for _, batch := range []int{1, 8, 32, 128} {
		b.Run(fmt.Sprintf("batch=%d", batch), func(b *testing.B) {
			rx := listen(b, "udp4", Options{BatchSize: batch})
			stop := make(chan struct{})
			defer close(stop)
			sender(b, loopback(rx), 1200, min(batch, 64), stop)
			msgs := slots(batch, 1<<16-1)
			b.ReportAllocs()
			b.ResetTimer()
			start, pkts := time.Now(), 0
			for b.Loop() {
				n, err := rx.ReadBatch(msgs)
				if err != nil {
					b.Fatal(err)
				}
				pkts += n
			}
			b.ReportMetric(float64(pkts)/time.Since(start).Seconds(), "pps")
			b.ReportMetric(float64(pkts)/float64(b.N), "pkts/op")
		})
	}
}
