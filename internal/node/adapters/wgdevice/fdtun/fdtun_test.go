package fdtun

import (
	"errors"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

const wait = 5 * time.Second // the deadline of every wait on another goroutine

// fakes installs a createFromFile that hands out devs in order and
// returns real fds to attach (pipe ends, which dup accepts).
func fakes(t *testing.T, devs ...tun.Device) []int {
	t.Helper()
	saved := createFromFile
	t.Cleanup(func() { createFromFile = saved })
	var mu sync.Mutex
	createFromFile = func(f *os.File, mtu int) (tun.Device, error) {
		mu.Lock()
		defer mu.Unlock()
		if mtu != 0 {
			t.Errorf("createFromFile mtu = %d, want 0", mtu)
		}
		if err := f.SetReadDeadline(time.Time{}); err != nil { // pollable: non-blocking before os.NewFile
			t.Errorf("the dup is not in the poller: %v", err)
		}
		f.Close() // the fake owns the dup, as tun.CreateTUNFromFile would
		if len(devs) == 0 {
			t.Error("unexpected createFromFile")
			return nil, errors.New("no fake device left")
		}
		d := devs[0]
		devs = devs[1:]
		return d, nil
	}
	var fds []int
	for range 3 {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close(); w.Close() })
		fds = append(fds, int(r.Fd()), int(w.Fd()))
	}
	return fds
}

func packet() []byte {
	return tuntest.Ping(netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("100.64.0.1"))
}

func recv[T any](t *testing.T, c <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(wait):
		t.Fatalf("timed out waiting for %s", what)
		panic("unreachable")
	}
}

// waitClosed drains c until it is closed, failing t after wait.
func waitClosed[T any](t *testing.T, c <-chan T, what string) {
	t.Helper()
	deadline := time.After(wait)
	for {
		select {
		case _, ok := <-c:
			if !ok {
				return
			}
		case <-deadline:
			t.Fatalf("timed out waiting for %s to close", what)
		}
	}
}

// waitEvent reads c until want arrives, failing t when c closes first or
// after wait.
func waitEvent(t *testing.T, c <-chan tun.Event, want tun.Event) {
	t.Helper()
	deadline := time.After(wait)
	for {
		select {
		case ev, ok := <-c:
			if !ok {
				t.Fatalf("Events closed before %v", want)
			}
			if ev == want {
				return
			}
		case <-deadline:
			t.Fatalf("timed out waiting for event %v", want)
		}
	}
}

type readResult struct {
	n    int
	err  error
	data []byte
}

func readAsync(d tun.Device) <-chan readResult {
	ch := make(chan readResult, 1)
	go func() {
		bufs, sizes := [][]byte{make([]byte, 2048)}, []int{0}
		n, err := d.Read(bufs, sizes, 16)
		ch <- readResult{n, err, slices.Clone(bufs[0][16 : 16+sizes[0]])}
	}()
	return ch
}

// writeAsync writes one packet (a channel TUN's Write waits for its
// reader) and reports the error.
func writeAsync(d tun.Device, p []byte) <-chan error {
	ch := make(chan error, 1)
	go func() {
		n, err := d.Write([][]byte{p}, 0)
		if err == nil && n != 1 {
			err = errors.New("short write")
		}
		ch <- err
	}()
	return ch
}

func TestP4_DW_3_4_WriteBeforeAttachDrops(t *testing.T) {
	d := New(1280)
	defer d.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if n, err := d.Write([][]byte{packet(), packet(), packet()}, 0); n != 3 || err != nil {
			t.Errorf("Write = %d, %v; want 3, nil", n, err)
		}
	}()
	recv(t, done, "Write before attach")
	if got := d.Dropped(); got != 3 {
		t.Fatalf("Dropped = %d, want 3", got)
	}
	if mtu, err := d.MTU(); mtu != 1280 || err != nil {
		t.Fatalf("MTU = %d, %v", mtu, err)
	}
	if _, err := d.Name(); !errors.Is(err, errNotAttached) {
		t.Fatalf("Name before attach: %v", err)
	}
	if d.File() != nil || d.BatchSize() != 1 {
		t.Fatalf("File %v, BatchSize %d before attach", d.File(), d.BatchSize())
	}
}

func TestP4_DW_3_4_ReadBlockedUntilAttach(t *testing.T) {
	a := tuntest.NewChannelTUN()
	fds := fakes(t, a.TUN())
	d := New(1280)
	defer d.Close()
	res := readAsync(d)
	select {
	case r := <-res:
		t.Fatalf("Read returned before attach: %+v", r)
	default:
	}
	if err := d.Attach(fds[0]); err != nil {
		t.Fatal(err)
	}
	want := packet()
	a.Outbound <- want
	r := recv(t, res, "Read after attach")
	if r.n != 1 || r.err != nil || !slices.Equal(r.data, want) {
		t.Fatalf("Read = %d, %v, %x", r.n, r.err, r.data)
	}
	// Writes now reach the attached device.
	wrote := writeAsync(d, want)
	if got := recv(t, a.Inbound, "packet on the channel TUN"); !slices.Equal(got, want) {
		t.Fatalf("inbound %x", got)
	}
	if err := recv(t, wrote, "Write"); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if d.Dropped() != 0 {
		t.Fatalf("Dropped = %d", d.Dropped())
	}
	if name, err := d.Name(); name != "loopbackTun1" || err != nil {
		t.Fatalf("Name = %q, %v", name, err)
	}
	if mtu, _ := d.MTU(); mtu != tuntest.DefaultMTU {
		t.Fatalf("MTU after attach = %d", mtu)
	}
}

func TestP4_DW_3_4_CloseBeforeAttach(t *testing.T) {
	fds := fakes(t)
	d := New(1280)
	res := readAsync(d)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if r := recv(t, res, "Read across Close"); !errors.Is(r.err, os.ErrClosed) || r.n != 0 {
		t.Fatalf("Read = %d, %v", r.n, r.err)
	}
	if _, ok := <-d.Events(); ok {
		t.Fatal("Events not closed")
	}
	if _, err := d.Write([][]byte{packet()}, 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("Write after Close: %v", err)
	}
	if err := d.Attach(fds[0]); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("Attach after Close: %v", err)
	}
	if err := d.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if r := recv(t, readAsync(d), "Read after Close"); !errors.Is(r.err, os.ErrClosed) {
		t.Fatalf("Read after Close: %v", r.err)
	}
}

func TestP4_DW_3_4_AttachSameFdIsNoopOtherSwaps(t *testing.T) {
	a, b := tuntest.NewChannelTUN(), tuntest.NewChannelTUN()
	fds := fakes(t, a.TUN(), b.TUN())
	d := New(1280)
	defer d.Close()
	if err := d.Attach(fds[0]); err != nil {
		t.Fatal(err)
	}
	if ev := recv(t, d.Events(), "EventUp"); ev != tun.EventUp {
		t.Fatalf("first event %v, want EventUp", ev)
	}
	if err := d.Attach(fds[0]); err != nil { // the fakes would fail a second create
		t.Fatalf("Attach with the same fd: %v", err)
	}
	if err := d.Attach(fds[1]); err != nil {
		t.Fatal(err)
	}
	// a is closed by the swap: its event channel closes.
	waitClosed(t, a.TUN().Events(), "a's Events")
	want := packet()
	wrote := writeAsync(d, want)
	if got := recv(t, b.Inbound, "packet on b"); !slices.Equal(got, want) {
		t.Fatalf("b got %x", got)
	}
	if err := recv(t, wrote, "Write"); err != nil {
		t.Fatalf("Write: %v", err)
	}
	// EventUp follows the swap too (after a's forwarded events, if any).
	waitEvent(t, d.Events(), tun.EventUp)
}

func TestP4_DW_3_4_ReadBlockedOnOldDeviceAcrossSwap(t *testing.T) {
	a, b := tuntest.NewChannelTUN(), tuntest.NewChannelTUN()
	in := &gate{inner: a.TUN(), entered: make(chan struct{}, 4)}
	fds := fakes(t, in, b.TUN())
	d := New(1280)
	defer d.Close()
	if err := d.Attach(fds[0]); err != nil {
		t.Fatal(err)
	}
	res := readAsync(d)
	recv(t, in.entered, "Read on a")
	if err := d.Attach(fds[1]); err != nil { // closes a: its Read fails
		t.Fatal(err)
	}
	want := packet()
	b.Outbound <- want
	if r := recv(t, res, "Read after the swap"); r.err != nil || r.n != 1 || !slices.Equal(r.data, want) {
		t.Fatalf("Read = %d, %v, %x", r.n, r.err, r.data)
	}
}

func TestP4_DW_3_4_ErrorFromCurrentDeviceReachesCaller(t *testing.T) {
	boom := errors.New("boom")
	f := newFakeDev(t)
	f.readErr = boom
	fds := fakes(t, f)
	d := New(1280)
	defer d.Close()
	if err := d.Attach(fds[0]); err != nil {
		t.Fatal(err)
	}
	recv(t, d.Events(), "EventUp") // the forwarder is past its first send: Close finds it idle
	if r := recv(t, readAsync(d), "Read"); !errors.Is(r.err, boom) {
		t.Fatalf("Read = %v, want boom", r.err)
	}
	f.writeErr = boom
	if _, err := d.Write([][]byte{packet()}, 0); !errors.Is(err, boom) {
		t.Fatalf("Write = %v, want boom", err)
	}
}

func TestStaleErrorWithDataIsReturnedAsData(t *testing.T) {
	a := newFakeDev(t)
	a.block = make(chan struct{})
	a.readN, a.readErr = 1, errors.New("old device failing")
	b := newFakeDev(t)
	fds := fakes(t, a, b)
	d := New(1280)
	defer d.Close()
	if err := d.Attach(fds[0]); err != nil {
		t.Fatal(err)
	}
	res := readAsync(d)
	recv(t, a.entered, "Read on a")
	if err := d.Attach(fds[1]); err != nil {
		t.Fatal(err)
	}
	close(a.block)
	if r := recv(t, res, "Read"); r.n != 1 || r.err != nil {
		t.Fatalf("Read = %d, %v; want 1, nil", r.n, r.err)
	}
}

func TestReadErrorAfterCloseIsErrClosed(t *testing.T) {
	a := newFakeDev(t)
	a.block = make(chan struct{})
	a.readErr = errors.New("fd gone")
	fds := fakes(t, a)
	d := New(1280)
	if err := d.Attach(fds[0]); err != nil {
		t.Fatal(err)
	}
	res := readAsync(d)
	recv(t, a.entered, "Read on a")
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	close(a.block)
	if r := recv(t, res, "Read"); !errors.Is(r.err, os.ErrClosed) {
		t.Fatalf("Read = %v, want os.ErrClosed", r.err)
	}
}

func TestPassThroughAndCloseErrors(t *testing.T) {
	a, b := newFakeDev(t), newFakeDev(t)
	a.closeErr, b.closeErr = errors.New("a close"), errors.New("b close")
	fds := fakes(t, a, b)
	d := New(1280)
	if err := d.Attach(fds[0]); err != nil {
		t.Fatal(err)
	}
	if d.File() != a.file {
		t.Fatal("File not passed through")
	}
	if mtu, err := d.MTU(); mtu != 1400 || err != nil {
		t.Fatalf("MTU = %d, %v", mtu, err)
	}
	a.events <- tun.EventMTUUpdate
	if ev := recv(t, d.Events(), "EventUp"); ev != tun.EventUp {
		t.Fatalf("event %v", ev)
	}
	if ev := recv(t, d.Events(), "forwarded event"); ev != tun.EventMTUUpdate {
		t.Fatalf("event %v, want EventMTUUpdate", ev)
	}
	close(a.events) // a's forwarder ends with its channel
	err := d.Attach(fds[1])
	if err == nil || !errors.Is(err, a.closeErr) {
		t.Fatalf("swap with a failing close: %v", err)
	}
	if d.File() != b.file {
		t.Fatal("b not attached after the failed close of a")
	}
	if err := d.Close(); !errors.Is(err, b.closeErr) {
		t.Fatalf("Close = %v, want b's close error", err)
	}
	if a.closes != 1 || b.closes != 1 {
		t.Fatalf("closes a %d b %d, want 1 each", a.closes, b.closes)
	}
}

func TestForwarderGivesWayWhenEventsAreFull(t *testing.T) {
	a, b := newFakeDev(t), newFakeDev(t)
	fds := fakes(t, a, b)
	d := New(1280)
	if err := d.Attach(fds[0]); err != nil {
		t.Fatal(err)
	}
	for range eventBuffer + 1 { // nobody reads d.Events: a's forwarder blocks
		a.events <- tun.EventMTUUpdate
	}
	for deadline := time.Now().Add(wait); len(d.events) < eventBuffer; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("Events never filled")
		}
	}
	if err := d.Attach(fds[1]); err != nil { // b's forwarder blocks on EventUp
		t.Fatal(err)
	}
	if err := d.Close(); err != nil { // returns only once both forwarders stopped
		t.Fatal(err)
	}
}

// TestP4_DW_3_4_SwapForwardsNoOldEvents: an event the replaced device
// still holds (its EventDown on the way out) never follows the new
// device's EventUp, even when its forwarder was blocked on a full Events.
func TestP4_DW_3_4_SwapForwardsNoOldEvents(t *testing.T) {
	a, b := newFakeDev(t), newFakeDev(t)
	fds := fakes(t, a, b)
	d := New(1280)
	defer d.Close()
	if err := d.Attach(fds[0]); err != nil {
		t.Fatal(err)
	}
	for range eventBuffer { // EventUp + 9 fill Events; a's forwarder holds the 10th
		a.events <- tun.EventMTUUpdate
	}
	for deadline := time.Now().Add(wait); len(d.events) < eventBuffer || len(a.events) > 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a's forwarder never blocked")
		}
	}
	a.events <- tun.EventDown
	if err := d.Attach(fds[1]); err != nil { // returns once a's forwarder has given way
		t.Fatal(err)
	}
	var got []tun.Event
	for len(got) < eventBuffer+1 { // what Events held, then b's EventUp
		got = append(got, recv(t, d.Events(), "event"))
	}
	if slices.Contains(got, tun.EventDown) || got[len(got)-1] != tun.EventUp {
		t.Fatalf("events %v: want no EventDown and the new EventUp last", got)
	}
	select {
	case ev := <-d.Events():
		t.Fatalf("event %v after the new EventUp", ev)
	default:
	}
}

func TestAttachErrors(t *testing.T) {
	d := New(1280)
	defer d.Close()
	if err := d.Attach(-1); err == nil {
		t.Fatal("Attach(-1) succeeded")
	}
	fds := fakes(t)

	saved := setNonblock
	setNonblock = func(int, bool) error { return errors.New("no nonblock") }
	err := d.Attach(fds[0])
	setNonblock = saved
	if err == nil {
		t.Fatal("Attach with a failing SetNonblock succeeded")
	}

	createFromFile = func(*os.File, int) (tun.Device, error) { return nil, errors.New("not a utun") }
	if err := d.Attach(fds[0]); err == nil {
		t.Fatal("Attach with a failing create succeeded")
	}
	if _, err := d.Name(); !errors.Is(err, errNotAttached) {
		t.Fatalf("a failed Attach attached something: %v", err)
	}
}

// TestP4_DW_3_4_WireGuardOverUnattached: a wireguard-go device starts
// over an unattached Device and closes cleanly.
func TestP4_DW_3_4_WireGuardOverUnattached(t *testing.T) {
	base := runtime.NumGoroutine()
	d := New(1280)
	dev := device.NewDevice(d, nopBind{}, device.NewLogger(device.LogLevelSilent, ""))
	dev.Close()
	recv(t, dev.Wait(), "device closed")
	if _, ok := <-d.Events(); ok {
		t.Fatal("Events open after the device closed")
	}
	settle(t, base)
}

// TestP4_DW_3_4_SwapUnderLoad: wireguard-go's TUN reader blocked on
// device a sees a's failure after Attach(b) only as the next packet from
// b, and the device stays up.
func TestP4_DW_3_4_SwapUnderLoad(t *testing.T) {
	base := runtime.NumGoroutine()
	a, b := tuntest.NewChannelTUN(), tuntest.NewChannelTUN()
	ga := &gate{inner: a.TUN(), entered: make(chan struct{}, 4)}
	fds := fakes(t, ga, b.TUN())
	d := New(1280)
	sp := &spy{Device: d, entered: make(chan struct{}, 16), reads: make(chan readResult, 16)}
	dev := device.NewDevice(sp, nopBind{}, device.NewLogger(device.LogLevelSilent, ""))
	if err := d.Attach(fds[0]); err != nil {
		t.Fatal(err)
	}
	recv(t, ga.entered, "TUN reader blocked on a")
	if err := d.Attach(fds[1]); err != nil {
		t.Fatal(err)
	}
	b.Outbound <- packet()
	if r := recv(t, sp.reads, "read from b"); r.err != nil || r.n != 1 {
		t.Fatalf("TUN reader got %d, %v", r.n, r.err)
	}
	// The reader went back for more (its first entry is the Read that
	// spanned the swap): it did not close the device.
	recv(t, sp.entered, "first Read")
	recv(t, sp.entered, "next Read")
	select {
	case <-dev.Wait():
		t.Fatal("device closed by the swap")
	default:
	}
	dev.Close()
	recv(t, dev.Wait(), "device closed")
	settle(t, base)
}

// gate is a tun.Device that signals each Read it enters.
type gate struct {
	inner   tun.Device
	entered chan struct{}
}

func (g *gate) File() *os.File { return g.inner.File() }
func (g *gate) Read(b [][]byte, s []int, off int) (int, error) {
	g.entered <- struct{}{}
	return g.inner.Read(b, s, off)
}
func (g *gate) Write(b [][]byte, off int) (int, error) { return g.inner.Write(b, off) }
func (g *gate) MTU() (int, error)                      { return g.inner.MTU() }
func (g *gate) Name() (string, error)                  { return g.inner.Name() }
func (g *gate) Events() <-chan tun.Event               { return g.inner.Events() }
func (g *gate) Close() error                           { return g.inner.Close() }
func (g *gate) BatchSize() int                         { return g.inner.BatchSize() }

// spy wraps the Device under test, recording each Read entry and result.
type spy struct {
	*Device
	entered chan struct{}
	reads   chan readResult
}

func (s *spy) Read(b [][]byte, sizes []int, off int) (int, error) {
	s.entered <- struct{}{}
	n, err := s.Device.Read(b, sizes, off)
	if err == nil {
		s.reads <- readResult{n: n}
	}
	return n, err
}

// fakeDev is a scripted tun.Device.
type fakeDev struct {
	file     *os.File
	events   chan tun.Event
	entered  chan struct{}
	block    chan struct{} // nil: Read does not block
	readN    int
	readErr  error
	writeErr error
	closeErr error
	mu       sync.Mutex
	closes   int
}

func newFakeDev(t *testing.T) *fakeDev {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close(); w.Close() })
	return &fakeDev{file: r, events: make(chan tun.Event, 2*eventBuffer), entered: make(chan struct{}, 4)}
}

func (f *fakeDev) File() *os.File { return f.file }
func (f *fakeDev) Read([][]byte, []int, int) (int, error) {
	f.entered <- struct{}{}
	if f.block != nil {
		<-f.block
	}
	return f.readN, f.readErr
}
func (f *fakeDev) Write(b [][]byte, _ int) (int, error) {
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	return len(b), nil
}
func (f *fakeDev) MTU() (int, error)        { return 1400, nil }
func (f *fakeDev) Name() (string, error)    { return "utun9", nil }
func (f *fakeDev) Events() <-chan tun.Event { return f.events }
func (f *fakeDev) BatchSize() int           { return 1 }
func (f *fakeDev) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closes++
	return f.closeErr
}

// nopBind is a conn.Bind with no sockets.
type nopBind struct{}

func (nopBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) { return nil, port, nil }
func (nopBind) Close() error                                         { return nil }
func (nopBind) SetMark(uint32) error                                 { return nil }
func (nopBind) Send([][]byte, conn.Endpoint) error                   { return nil }
func (nopBind) ParseEndpoint(string) (conn.Endpoint, error)          { return nil, errors.New("no endpoints") }
func (nopBind) BatchSize() int                                       { return 1 }

// settle waits until no more than base goroutines run.
func settle(t *testing.T, base int) {
	t.Helper()
	deadline := time.Now().Add(wait)
	for runtime.NumGoroutine() > base && time.Now().Before(deadline) {
		runtime.Gosched()
		time.Sleep(time.Millisecond)
	}
	if g := runtime.NumGoroutine(); g > base {
		buf := make([]byte, 1<<20)
		t.Fatalf("%d goroutines, want at most %d:\n%s", g, base, buf[:runtime.Stack(buf, true)])
	}
}
