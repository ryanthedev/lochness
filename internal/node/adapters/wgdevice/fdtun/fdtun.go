package fdtun

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

// The OS calls Attach makes; tests replace them.
var (
	dup            = unix.Dup
	setNonblock    = unix.SetNonblock
	createFromFile = tun.CreateTUNFromFile
)

// eventBuffer is the capacity of Events: wireguard-go reads it all the
// time, so it only absorbs the moments before the reader starts.
const eventBuffer = 10

// Device is a tun.Device whose utun fd is attached later. It is safe for
// concurrent use.
type Device struct {
	mtu     int
	events  chan tun.Event
	ready   chan struct{} // closed by the first Attach
	closed  chan struct{} // closed by Close
	dropped atomic.Uint64

	mu    sync.Mutex
	inner *inner // nil until the first Attach
	gen   uint64 // bumped on every Attach that installs a device
	shut  bool
	fwd   sync.WaitGroup // event forwarders
}

// inner is one attached device and what forwards its events.
type inner struct {
	dev  tun.Device
	fd   int           // the fd given to Attach (not its dup)
	gen  uint64        // the Device generation it was installed at
	stop chan struct{} // closed when it stops being current
	done chan struct{} // closed when its forwarder has returned
}

var _ tun.Device = (*Device)(nil)

// New returns an unattached Device reporting mtu until Attach.
func New(mtu int) *Device {
	return &Device{
		mtu:    mtu,
		events: make(chan tun.Event, eventBuffer),
		ready:  make(chan struct{}),
		closed: make(chan struct{}),
	}
}

// Attach makes fd the device's utun. The Device keeps its own dup of fd
// (non-blocking, as wireguard-go's darwin TUN needs), so the caller still
// owns fd. Attach with the fd already attached does nothing; with another
// fd it swaps the inner device: the new one is installed first, then the
// old one is closed, and a Read blocked on the old one carries on with the
// new one. An EventUp follows every Attach that installs a device, and no
// event of a replaced device comes after it. If
// closing the replaced device fails, the new one stays attached and the
// error says so. Attach after Close fails.
func (d *Device) Attach(fd int) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case d.shut:
		return fmt.Errorf("fdtun: attach fd %d: %w", fd, os.ErrClosed)
	case d.inner != nil && d.inner.fd == fd:
		return nil
	}
	dev, err := open(fd)
	if err != nil {
		return err
	}
	old := d.inner
	d.gen++
	d.inner = &inner{dev: dev, fd: fd, gen: d.gen, stop: make(chan struct{}), done: make(chan struct{})}
	if old != nil { // the old forwarder ends before the new one starts: none of its events follow the new EventUp
		close(old.stop)
		<-old.done
	}
	d.fwd.Add(1)
	go d.forward(d.inner)
	if old == nil {
		close(d.ready)
		return nil
	}
	if err := old.dev.Close(); err != nil {
		return fmt.Errorf("fdtun: fd %d attached, but closing the utun of fd %d failed: %w", fd, old.fd, err)
	}
	return nil
}

// open makes a tun.Device of a non-blocking dup of fd.
func open(fd int) (tun.Device, error) {
	nfd, err := dup(fd)
	if err != nil {
		return nil, fmt.Errorf("fdtun: dup of fd %d: %w", fd, err)
	}
	// Non-blocking before os.NewFile: it registers the fd with the
	// runtime poller only when the flag is already set, and a blocking
	// utun read would fail where wireguard-go needs it to wait.
	if err := setNonblock(nfd, true); err != nil {
		_ = unix.Close(nfd) // drop: the error that matters is the one returned
		return nil, fmt.Errorf("fdtun: non-blocking fd %d: %w", fd, err)
	}
	f := os.NewFile(uintptr(nfd), "/dev/tun")
	dev, err := createFromFile(f, 0) // 0: the system set the MTU with the settings
	if err != nil {
		f.Close() // drop: a no-op when createFromFile closed it already
		return nil, fmt.Errorf("fdtun: utun of fd %d: %w", fd, err)
	}
	return dev, nil
}

// forward sends EventUp, then in's events, to d.events until in is no
// longer current (the replaced device's EventDown is not the tunnel's) or
// its channel closes. Every send gives way to stop: wireguard-go may be
// inside Close, holding the lock its event reader needs.
func (d *Device) forward(in *inner) {
	defer d.fwd.Done()
	defer close(in.done)
	send := func(ev tun.Event) bool {
		select {
		case d.events <- ev:
			return true
		case <-in.stop:
			return false
		}
	}
	if !send(tun.EventUp) {
		return
	}
	src := in.dev.Events()
	for {
		select {
		case ev, ok := <-src:
			if !ok || !send(ev) {
				return
			}
		case <-in.stop:
			return
		}
	}
}

// current waits for the first Attach and returns the attached device, or
// os.ErrClosed once d is closed.
func (d *Device) current() (*inner, error) {
	select {
	case <-d.ready:
	case <-d.closed:
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.shut {
		return nil, os.ErrClosed
	}
	return d.inner, nil
}

// stale reports whether d is still open with a device newer than in, so
// an error from in is the swap's, not the tunnel's.
func (d *Device) stale(in *inner) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.shut {
		return false, os.ErrClosed
	}
	return d.gen != in.gen, nil
}

// File implements tun.Device: the attached device's file, nil before.
func (d *Device) File() *os.File {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.inner == nil {
		return nil
	}
	return d.inner.dev.File()
}

// Read implements tun.Device. Before Attach it blocks until Attach or
// Close; after Close it fails with os.ErrClosed. An error from a device
// that has been swapped out is never returned: the read goes on with the
// current device.
func (d *Device) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	return d.do(func(dev tun.Device) (int, error) { return dev.Read(bufs, sizes, offset) })
}

// Write implements tun.Device. Before Attach the packets are dropped
// (Dropped counts them) and reported written, so wireguard-go neither
// blocks nor logs; after Close it fails with os.ErrClosed. A write that
// fails on a device swapped out meanwhile is retried on the current one.
func (d *Device) Write(bufs [][]byte, offset int) (int, error) {
	select {
	case <-d.ready:
	default:
		if d.isShut() {
			return 0, os.ErrClosed
		}
		d.dropped.Add(uint64(len(bufs)))
		return len(bufs), nil
	}
	return d.do(func(dev tun.Device) (int, error) { return dev.Write(bufs, offset) })
}

// do runs op on the current device, again on a newer one when it failed
// on one swapped out meanwhile. The lock is not held while op runs: a
// swap must not wait for a blocked Read.
func (d *Device) do(op func(tun.Device) (int, error)) (int, error) {
	for {
		in, err := d.current()
		if err != nil {
			return 0, err
		}
		n, err := op(in.dev)
		if err == nil {
			return n, nil
		}
		swapped, cerr := d.stale(in)
		switch {
		case cerr != nil:
			return n, cerr
		case !swapped:
			return n, err
		case n > 0:
			return n, nil
		}
	}
}

func (d *Device) isShut() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.shut
}

// MTU implements tun.Device: New's mtu before Attach, then the attached
// device's.
func (d *Device) MTU() (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.inner == nil {
		return d.mtu, nil
	}
	return d.inner.dev.MTU()
}

// errNotAttached is Name's error before Attach.
var errNotAttached = errors.New("fdtun: no utun attached yet")

// Name implements tun.Device: the attached device's name ("utunN"); it
// fails before Attach.
func (d *Device) Name() (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.inner == nil {
		return "", errNotAttached
	}
	return d.inner.dev.Name()
}

// Events implements tun.Device. It is closed by Close.
func (d *Device) Events() <-chan tun.Event { return d.events }

// BatchSize implements tun.Device. It is 1, the darwin utun's batch, and
// never changes, since wireguard-go reads it once.
func (d *Device) BatchSize() int { return 1 }

// Dropped is the number of packets Write dropped before Attach.
func (d *Device) Dropped() uint64 { return d.dropped.Load() }

// Close implements tun.Device: blocked and later calls fail with
// os.ErrClosed, the attached device is closed, and Events is closed once
// its forwarder has stopped. A second Close does nothing.
func (d *Device) Close() error {
	d.mu.Lock()
	if d.shut {
		d.mu.Unlock()
		return nil
	}
	d.shut = true
	close(d.closed)
	in := d.inner
	d.mu.Unlock()
	var err error
	if in != nil {
		close(in.stop)
		if cerr := in.dev.Close(); cerr != nil {
			err = fmt.Errorf("fdtun: closing the utun of fd %d: %w", in.fd, cerr)
		}
	}
	d.fwd.Wait()
	close(d.events)
	return err
}
