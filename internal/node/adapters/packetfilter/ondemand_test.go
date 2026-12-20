package packetfilter

import (
	"context"
	"errors"
	"os"
	"slices"
	"syscall"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// fileTUN is a TUN shaped like macOS utun: one packet per Read, a 4-byte
// address-family header before it (at offset-4), on a nonblocking
// datagram socket whose *os.File takes read deadlines, as wireguard-go's
// darwin NativeTun does. os is the socket's other end: what the OS would
// send (writes to it) and receive (reads from it).
type fileTUN struct {
	f  *os.File
	os *os.File
}

func newFileTUN(t testing.TB) *fileTUN {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range fds {
		if err := syscall.SetNonblock(fd, true); err != nil {
			t.Fatal(err)
		}
	}
	d := &fileTUN{f: os.NewFile(uintptr(fds[0]), "utun-shaped"), os: os.NewFile(uintptr(fds[1]), "os-side")}
	t.Cleanup(func() { d.f.Close(); d.os.Close() })
	return d
}

func (d *fileTUN) File() *os.File           { return d.f }
func (d *fileTUN) MTU() (int, error)        { return 1280, nil }
func (d *fileTUN) Name() (string, error)    { return "utun-shaped", nil }
func (d *fileTUN) Events() <-chan tun.Event { return nil }
func (d *fileTUN) BatchSize() int           { return 1 }
func (d *fileTUN) Close() error             { return d.f.Close() }

func (d *fileTUN) Read(bufs [][]byte, sizes []int, off int) (int, error) {
	n, err := d.f.Read(bufs[0][off-4:])
	if n < 4 {
		return 0, err
	}
	sizes[0] = n - 4
	return 1, err
}

func (d *fileTUN) Write(bufs [][]byte, off int) (int, error) {
	for i, b := range bufs {
		if _, err := d.f.Write(b[off-4:]); err != nil {
			return i, err
		}
	}
	return len(bufs), nil
}

// reader runs w.Read in a loop, sending each batch's packets (copied) to
// the channel it returns, nil once Read fails.
func reader(w tun.Device) <-chan [][]byte {
	got := make(chan [][]byte, 16)
	go func() {
		for {
			b, sizes := readBufs(1, 1280)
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
	return got
}

func recv(t *testing.T, got <-chan [][]byte) [][]byte {
	t.Helper()
	select {
	case b := <-got:
		return b
	case <-time.After(5 * time.Second):
		t.Fatal("no Read returned in 5 s")
		return nil
	}
}

// DW-1.1 (inject path, utun-shaped): with InjectOnDemand and no hold,
// injection is refused and Read reads the device directly; the first
// HoldOutbound wakes the Read parked in the device (no OS packet at all)
// so an injected packet comes out; the OS's packets still come out while
// held and after the release; after the last release injection is
// refused again.
func TestDW_1_1_HoldWakesParkedRead(t *testing.T) {
	f := New(Options{InjectOnDemand: true, MTU: 1280})
	dev := newFileTUN(t)
	w := f.Wrap(dev)
	if err := f.InjectOutbound([]byte{0x45}); !errors.Is(err, ErrNoOutboundInject) {
		t.Fatalf("no hold: %v", err)
	}
	got := reader(w)
	osPkt := ip4(self4, peerA, 17, 0, udp(40000, 9))
	if _, err := dev.os.Write(append([]byte{0, 0, 0, 2}, osPkt...)); err != nil {
		t.Fatal(err)
	}
	if b := recv(t, got); len(b) != 1 || !slices.Equal(b[0], osPkt) {
		t.Fatalf("direct read %v", b)
	}
	time.Sleep(20 * time.Millisecond) // let the reader park in the device
	release := f.HoldOutbound()
	answer := ip4(self4, peerA, 6, 0, tcp(22, 40000, 0x12))
	if err := f.InjectOutbound(answer); err != nil {
		t.Fatal(err)
	}
	if b := recv(t, got); len(b) != 1 || !slices.Equal(b[0], answer) {
		t.Fatalf("injected read %v", b)
	}
	if st := f.WakeStats(); st != (WakeStats{Woken: 1}) {
		t.Fatalf("wakes %+v", st)
	}
	inner := f.HoldOutbound()
	inner()
	inner() // idempotent: the outer hold still counts
	if err := f.InjectOutboundWait(context.Background(), answer); err != nil {
		t.Fatal(err)
	}
	if b := recv(t, got); len(b) != 1 || !slices.Equal(b[0], answer) {
		t.Fatalf("second injected read %v", b)
	}
	if _, err := dev.os.Write(append([]byte{0, 0, 0, 2}, osPkt...)); err != nil {
		t.Fatal(err)
	}
	if b := recv(t, got); len(b) != 1 || !slices.Equal(b[0], osPkt) {
		t.Fatalf("pumped OS read %v", b)
	}
	release()
	if err := f.InjectOutbound(answer); !errors.Is(err, ErrNoOutboundInject) {
		t.Fatalf("after release: %v", err)
	}
	// The pump's read still out takes this one; the next is direct again.
	for range 2 {
		if _, err := dev.os.Write(append([]byte{0, 0, 0, 2}, osPkt...)); err != nil {
			t.Fatal(err)
		}
		if b := recv(t, got); len(b) != 1 || !slices.Equal(b[0], osPkt) {
			t.Fatalf("OS read after release %v", b)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if b := recv(t, got); b != nil {
		t.Fatalf("read after Close %v", b)
	}
}

// InjectOutboundWait: refused with injection off (no hold) and before a
// TUN; waits while the queue is full until ctx ends or the TUN closes.
func TestInjectOutboundWait(t *testing.T) {
	f := New(Options{InjectOnDemand: true})
	ctx := context.Background()
	if err := f.InjectOutboundWait(ctx, []byte{0x45}); !errors.Is(err, ErrNoOutboundInject) {
		t.Fatalf("no hold: %v", err)
	}
	release := f.HoldOutbound() // before any TUN: nothing to wake
	defer release()
	if err := f.InjectOutboundWait(ctx, []byte{0x45}); !errors.Is(err, ErrNoTUN) {
		t.Fatalf("no TUN: %v", err)
	}
	w := f.Wrap(newBlockingTUN())
	for range outQueue {
		if err := f.InjectOutboundWait(ctx, []byte{0x45}); err != nil {
			t.Fatal(err)
		}
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if err := f.InjectOutboundWait(cctx, []byte{0x45}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("full queue, ctx ends: %v", err)
	}
	errc := make(chan error, 1)
	go func() { errc <- f.InjectOutboundWait(ctx, []byte{0x45}) }()
	time.Sleep(10 * time.Millisecond)
	w.Close()
	if err := <-errc; !errors.Is(err, ErrNoTUN) {
		t.Fatalf("full queue, TUN closed: %v", err)
	}
}

// regularFileTUN is a blockingTUN whose File is a regular file, which
// refuses read deadlines.
type regularFileTUN struct {
	*blockingTUN
	f *os.File
}

func (d regularFileTUN) File() *os.File { return d.f }

// A Hold on a TUN without a File (the userspace netstack), or whose File
// refuses deadlines, wakes nothing (counted as WakeFailed): the parked
// Read returns with the OS's next packet, then pumps. With OutboundInject
// the pump runs already: a hold wakes nothing and counts nothing.
func TestHoldWithoutFile(t *testing.T) {
	reg, err := os.CreateTemp(t.TempDir(), "regular")
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()
	rf := New(Options{InjectOnDemand: true})
	rw := rf.Wrap(regularFileTUN{newBlockingTUN(), reg})
	rf.HoldOutbound()()
	if st := rf.WakeStats(); st != (WakeStats{Failed: 1}) {
		t.Fatalf("regular file: wakes %+v", st)
	}
	rw.Close()
	always := New(Options{OutboundInject: true, InjectOnDemand: true})
	always.Wrap(newBlockingTUN())
	always.HoldOutbound()()
	if st := always.WakeStats(); st != (WakeStats{}) {
		t.Fatalf("always on: wakes %+v", st)
	}
	f := New(Options{InjectOnDemand: true, MTU: 1280})
	dev := newBlockingTUN()
	w := f.Wrap(dev)
	defer w.Close()
	got := reader(w)
	time.Sleep(10 * time.Millisecond) // parked in the device
	release := f.HoldOutbound()
	defer release()
	pkt := ip4(self4, peerA, 17, 0, udp(1, 2))
	if err := f.InjectOutbound(pkt); err != nil {
		t.Fatal(err)
	}
	dev.batches <- [][]byte{pkt}
	for range 2 {
		if b := recv(t, got); len(b) != 1 || !slices.Equal(b[0], pkt) {
			t.Fatalf("read %v", b)
		}
	}
	if st := f.WakeStats(); st != (WakeStats{Failed: 1}) {
		t.Fatalf("no File: wakes %+v", st)
	}
}

// DW-1.3 (chain): Chain offers each packet to its services in order, the
// first taker keeping it (MagicDNS first), skips nil services, and takes
// nothing when none does.
func TestDW_1_3_Chain(t *testing.T) {
	dnsSvc := &svc{}
	tcpSvc := &portSvc{port: 22}
	c := Chain(dnsSvc, nil, tcpSvc)
	q, ssh, other := ip4(self4, peerA, 17, 0, udp(40000, 53)), ip4(peerA, self4, 6, 0, tcp(40000, 22, syn)), ip4(peerA, self4, 6, 0, tcp(40000, 80, syn))
	if !c.Outbound(q) || !c.Inbound(q) || dnsSvc.out != 1 || dnsSvc.in != 1 || tcpSvc.n != 0 {
		t.Fatalf("DNS: %+v %+v", dnsSvc, tcpSvc)
	}
	if !c.Inbound(ssh) || c.Outbound(ssh) || tcpSvc.n != 1 {
		t.Fatalf("TCP 22: %+v", tcpSvc)
	}
	if c.Inbound(other) || c.Outbound(other) || Chain().Inbound(q) {
		t.Fatal("taken by no service")
	}
}

// portSvc takes inbound IPv4 TCP to port.
type portSvc struct {
	port uint16
	n    int
}

func (s *portSvc) Outbound([]byte) bool { return false }
func (s *portSvc) Inbound(pkt []byte) bool {
	if len(pkt) >= 24 && pkt[9] == 6 && dport(pkt) == s.port {
		s.n++
		return true
	}
	return false
}
