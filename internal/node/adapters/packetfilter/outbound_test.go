package packetfilter

import (
	"context"
	"errors"
	"os"
	"slices"
	"sync"
	"testing"
	"testing/synctest"

	"golang.zx2c4.com/wireguard/tun"
)

// blockingTUN's Read blocks until a batch is queued or it is closed, as
// a real TUN does while the OS sends nothing.
type blockingTUN struct {
	fakeTUN
	batches chan [][]byte
	errs    chan error
	shut    chan struct{}
	once    sync.Once
}

func newBlockingTUN() *blockingTUN {
	return &blockingTUN{batches: make(chan [][]byte, 4), errs: make(chan error, 1), shut: make(chan struct{})}
}

func (t *blockingTUN) Read(bufs [][]byte, sizes []int, off int) (int, error) {
	select {
	case b := <-t.batches:
		for i, p := range b {
			sizes[i] = copy(bufs[i][off:], p)
		}
		return len(b), nil
	case err := <-t.errs:
		return 0, err
	case <-t.shut:
		return 0, os.ErrClosed
	}
}

func (t *blockingTUN) Close() error { t.once.Do(func() { close(t.shut) }); return nil }

var _ tun.Device = (*blockingTUN)(nil)

// readBufs is a Read's buffers for n packets of up to size bytes.
func readBufs(n, size int) ([][]byte, []int) {
	b := make([][]byte, n)
	for i := range b {
		b[i] = make([]byte, offset+size)
	}
	return b, make([]int, n)
}

// DW-7.7 (seam): InjectOutbound hands a packet to the next Read, even
// while the OS sends nothing (the device's Read is blocked), past the
// LocalService and the flow table; the OS's own packets still go through
// both; Close stops the pump, after which Read reports the TUN closed.
func TestP3_DW_7_7_InjectOutbound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &svc{}
		f := New(Options{LocalService: s, OutboundInject: true, MTU: 1280})
		f.SetRules(enforce(), self)
		answer := ip4(self4, peerA, 17, 0, udp(40000, 53)) // to port 53: the service would take it if offered
		if err := f.InjectOutbound(answer); !errors.Is(err, ErrNoTUN) {
			t.Fatalf("before Wrap: %v", err)
		}
		dev := newBlockingTUN()
		w := f.Wrap(dev)
		defer w.Close() // drop: a t.Fatal must still end the pump and the reader
		got := make(chan [][]byte, 4)
		go func() {
			for {
				b, sizes := readBufs(4, 1280)
				n, err := w.Read(b, sizes, offset)
				if err != nil {
					got <- nil
					return
				}
				var out [][]byte
				for i := range n {
					out = append(out, slices.Clone(b[i][offset:offset+sizes[i]]))
				}
				got <- out
			}
		}()
		synctest.Wait() // the pump is blocked in the device's Read
		if err := f.InjectOutbound(answer); err != nil {
			t.Fatal(err)
		}
		if b := <-got; len(b) != 1 || !slices.Equal(b[0], answer) || s.out != 0 {
			t.Fatalf("read %v, service saw %d", b, s.out)
		}
		if st := f.Stats(); st.Flows != 0 {
			t.Fatalf("an injected packet recorded a flow: %+v", st)
		}
		// The OS's own packet: offered to the service, recorded as a flow.
		taken, query := ip4(self4, peerB, 17, 0, udp(40002, 53)), ip4(self4, peerB, 17, 0, udp(40001, 8080))
		dev.batches <- [][]byte{taken, query}
		if b := <-got; len(b) != 2 || len(b[0]) != 0 || !slices.Equal(b[1], query) || s.out != 1 || f.Stats().Flows != 1 {
			t.Fatalf("read %v, service saw %d, %+v", b, s.out, f.Stats())
		}
		dev.errs <- errors.New("transient")
		if b := <-got; b != nil {
			t.Fatalf("read %v, want the device error", b)
		}
		if err := w.Close(); err != nil || !dev.closed() {
			t.Fatalf("Close: %v", err)
		}
		b, sizes := readBufs(1, 64)
		if n, err := w.Read(b, sizes, offset); n != 0 || !errors.Is(err, os.ErrClosed) {
			t.Fatalf("Read after Close: %d %v", n, err)
		}
	})
}

func (t *blockingTUN) closed() bool {
	select {
	case <-t.shut:
		return true
	default:
		return false
	}
}

// Without OutboundInject, InjectOutbound is refused; a full queue is
// refused, never blocking; packets queued together come in one Read; an
// injected packet larger than the caller's buffer, or an OS packet
// larger than it, is dropped (size 0 keeps the OS batch's count).
func TestInjectOutboundLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		if err := New(Options{}).InjectOutbound([]byte{0x45}); !errors.Is(err, ErrNoOutboundInject) {
			t.Fatalf("off: %v", err)
		}
		f := New(Options{OutboundInject: true})
		dev := newBlockingTUN()
		w := f.Wrap(dev)
		defer func() {
			if err := w.Close(); err != nil {
				t.Error(err)
			}
		}()
		for range answerQueue {
			if err := f.InjectOutbound([]byte{0x45, 1}); err != nil {
				t.Fatal(err)
			}
		}
		if err := f.InjectOutbound([]byte{0x45}); !errors.Is(err, ErrOutboundFull) {
			t.Fatalf("full: %v", err)
		}
		b, sizes := readBufs(3, 64)
		if n, err := w.Read(b, sizes, offset); n != 3 || err != nil {
			t.Fatalf("Read %d %v", n, err)
		}
		for range answerQueue - 3 {
			b, sizes := readBufs(1, 64)
			if n, err := w.Read(b, sizes, offset); n != 1 || err != nil {
				t.Fatal(n, err)
			}
		}
		big := make([]byte, 100)
		big[0] = 0x45
		if err := f.InjectOutbound(big); err != nil {
			t.Fatal(err)
		}
		b, sizes = readBufs(2, 50)
		if n, err := w.Read(b, sizes, offset); n != 0 || err != nil {
			t.Fatalf("oversized injected packet: %d %v", n, err)
		}
		dev.batches <- [][]byte{big, {0x45, 2}}
		b, sizes = readBufs(2, 50)
		if n, err := w.Read(b, sizes, offset); n != 2 || err != nil || sizes[0] != 0 || sizes[1] != 2 {
			t.Fatalf("oversized OS packet: %d %v %v", n, err, sizes)
		}
		// An injected packet read while the pump waits in the device: the
		// deferred Close then ends the pump there.
		if err := f.InjectOutbound([]byte{0x45, 3}); err != nil {
			t.Fatal(err)
		}
		if n, err := w.Read(b, sizes, offset); n != 1 || err != nil {
			t.Fatalf("Read %d %v", n, err)
		}
		synctest.Wait()
	})
}

// A bulk sender filling the outbound queue (an in-tunnel TCP stack
// through InjectOutboundWait) never starves the non-blocking
// InjectOutbound (MagicDNS answers to peers): it has a queue of its own,
// and Read takes its packets first.
func TestInjectOutboundBesideBulk(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := New(Options{OutboundInject: true})
		w := f.Wrap(newBlockingTUN())
		defer w.Close()
		ctx := context.Background()
		for range outQueue {
			if err := f.InjectOutboundWait(ctx, []byte{0x45, 1}); err != nil {
				t.Fatal(err)
			}
		}
		answer := []byte{0x45, 2}
		if err := f.InjectOutbound(answer); err != nil {
			t.Fatalf("an answer beside a full bulk queue: %v", err)
		}
		b, sizes := readBufs(2, 64)
		if n, err := w.Read(b, sizes, offset); n != 2 || err != nil || !slices.Equal(b[0][offset:offset+sizes[0]], answer) {
			t.Fatalf("Read %d %v: first %x, want the answer first", n, err, b[0][offset:offset+sizes[0]])
		}
		synctest.Wait()
	})
}
