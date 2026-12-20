//go:build !ios

package linkmon

import (
	"cmp"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/node/core"
)

// Defaults for the zero Options fields.
const (
	DefaultPollInterval = 30 * time.Second
	DefaultSettle       = 200 * time.Millisecond
)

// The OS reads; tests replace them.
var (
	listInterfaces   = net.Interfaces
	interfaceAddrs   = (*net.Interface).Addrs
	defaultRoute     = defaultInterface // the default route's interface name ("" = none), and the route messages it skipped as unparsable
	openEvents       = openRouteSocket  // a reader of route-socket messages
	interfaceByIndex = net.InterfaceByIndex
	socket           = unix.Socket
)

// Options configure New.
type Options struct {
	// PollInterval spaces reads of the state when no route message comes
	// (0 = 30 s); Settle is how long after a route message more are
	// awaited before the state is read (0 = 200 ms), so one change makes
	// one read.
	PollInterval, Settle time.Duration
	Logf                 func(format string, args ...any) // nil = discard
	// Follow, when set, is called with each state before Changes holds
	// it (New's included), so what it records (cmd/lochnessd: the bypass
	// hook's default interface) is in place before the core reacts to
	// the change with new sockets.
	Follow func(core.LinkChange)
}

// Monitor watches the host's network state until Close. It implements
// core.LinkMonitor.
type Monitor struct {
	o      Options
	ch     chan core.LinkChange
	wake   chan struct{}
	stop   chan struct{}
	done   sync.WaitGroup
	events io.Closer // nil: polling only
	once   sync.Once

	snapFails lf.Changed  // failed state reads, logged when the error changes
	badRoutes lf.Failures // unparsable route messages: cumulative (the table is the kernel's; nothing recovers)
}

var _ core.LinkMonitor = (*Monitor)(nil)

// New reads the current state, which later changes are measured against
// and which Changes holds first, and starts watching. Without a route socket it polls only (logged).
func New(o Options) (*Monitor, error) {
	o.PollInterval = cmp.Or(o.PollInterval, DefaultPollInterval)
	o.Settle = cmp.Or(o.Settle, DefaultSettle)
	o.Logf = lf.Or(o.Logf)
	first, skipped, err := snapshot()
	if err != nil {
		return nil, err
	}
	m := &Monitor{o: o, ch: make(chan core.LinkChange, 1), wake: make(chan struct{}, 1), stop: make(chan struct{})}
	m.skipped(skipped)
	m.follow(first)
	m.ch <- first
	if ev, err := openEvents(); err != nil {
		o.Logf("linkmon: no route socket (%v); polling every %v", err, o.PollInterval)
	} else {
		m.events = ev
		m.done.Add(1)
		go m.read(ev)
	}
	m.done.Add(1)
	go m.loop(first)
	return m, nil
}

// Changes implements core.LinkMonitor: it holds the state New read, then
// after each change the newest state (an unread older one is replaced).
func (m *Monitor) Changes() <-chan core.LinkChange { return m.ch }

// Close stops watching and waits for the monitor's goroutines. Closing
// twice does nothing.
func (m *Monitor) Close() error {
	var err error
	m.once.Do(func() {
		close(m.stop)
		if m.events != nil {
			err = m.events.Close()
		}
		m.done.Wait()
	})
	return err
}

// read wakes the loop on every route-socket message until the socket
// fails or closes; after a failure the loop keeps polling.
func (m *Monitor) read(r io.Reader) {
	defer m.done.Done()
	buf := make([]byte, 64<<10)
	for {
		if _, err := r.Read(buf); err != nil {
			select {
			case <-m.stop:
			default:
				m.o.Logf("linkmon: route socket: %v; polling every %v", err, m.o.PollInterval)
			}
			return
		}
		select {
		case m.wake <- struct{}{}:
		default:
		}
	}
}

// loop reads the state on each wake (after Settle) and poll tick, and
// delivers it when it differs from last.
func (m *Monitor) loop(last core.LinkChange) {
	defer m.done.Done()
	poll := time.NewTicker(m.o.PollInterval)
	defer poll.Stop()
	for {
		select {
		case <-m.stop:
			return
		case <-poll.C:
		case <-m.wake:
			if !m.settle() {
				return
			}
		}
		cur, skipped, err := snapshot()
		if err != nil {
			if log, repeats := m.snapFails.Fail(err); log && repeats > 0 {
				m.o.Logf("linkmon: %v (the previous error repeated %d more times)", err, repeats)
			} else if log {
				m.o.Logf("linkmon: %v", err)
			}
			continue
		}
		if m.snapFails.Recover() {
			m.o.Logf("linkmon: snapshot ok again")
		}
		m.skipped(skipped)
		if cur.DefaultInterface == last.DefaultInterface && slices.Equal(cur.Addrs, last.Addrs) {
			continue
		}
		last = cur
		m.follow(cur)
		select { // only this goroutine sends: after the drain there is room
		case <-m.ch:
		default:
		}
		m.ch <- cur
	}
}

func (m *Monitor) follow(lc core.LinkChange) {
	if m.o.Follow != nil {
		m.o.Follow(lc)
	}
}

// skipped counts n route messages the state read could not parse, and
// logs at counts 1, 2, 4, ...: the same bad message in the table is seen
// again on every read.
func (m *Monitor) skipped(n int) {
	for range n {
		if total, log := m.badRoutes.Fail(); log {
			m.o.Logf("linkmon: skipped an unparsable route message (%d so far)", total)
		}
	}
}

// settle waits Settle after a wake and drops the wakes that came
// meanwhile (the read that follows covers them); false: m stopped.
func (m *Monitor) settle() bool {
	t := time.NewTimer(m.o.Settle)
	defer t.Stop()
	select {
	case <-m.stop:
		return false
	case <-t.C:
	}
	select {
	case <-m.wake:
	default:
	}
	return true
}

// snapshot is the host's state: the default route's interface and every
// address of every up interface (loopback included, link-local and
// multicast not: no connection a link change can break binds to those,
// and some interfaces flap them), sorted; and how many route messages
// the default-route read skipped as unparsable.
func snapshot() (core.LinkChange, int, error) {
	ifaces, err := listInterfaces()
	if err != nil {
		return core.LinkChange{}, 0, fmt.Errorf("listing interfaces: %w", err)
	}
	var lc core.LinkChange
	for i := range ifaces {
		if ifaces[i].Flags&net.FlagUp == 0 || ignoreInterface(ifaces[i].Name) {
			continue
		}
		addrs, err := interfaceAddrs(&ifaces[i])
		if err != nil {
			return core.LinkChange{}, 0, fmt.Errorf("addresses of %s: %w", ifaces[i].Name, err)
		}
		for _, a := range addrs {
			if p, ok := prefixOf(a); ok && !p.Addr().IsLinkLocalUnicast() && !p.Addr().IsMulticast() {
				lc.Addrs = append(lc.Addrs, p)
			}
		}
	}
	slices.SortFunc(lc.Addrs, comparePrefix)
	lc.Addrs = slices.Compact(lc.Addrs)
	def, skipped, err := defaultRoute()
	if err != nil {
		return core.LinkChange{}, 0, fmt.Errorf("default route: %w", err)
	}
	lc.DefaultInterface = def
	return lc, skipped, nil
}

// comparePrefix gives a total order on netip.Prefix (address, then prefix
// length) so slices.Compact deduplicates deterministically even when an
// interface carries the same address under multiple masks (e.g. /64 and /128).
func comparePrefix(x, y netip.Prefix) int {
	return cmp.Or(x.Addr().Compare(y.Addr()), cmp.Compare(x.Bits(), y.Bits()))
}

// ignoreInterface reports Apple-internal virtual interfaces whose ephemeral
// ULA addresses are not routable WAN/LAN endpoints and otherwise cause
// spurious link changes.
func ignoreInterface(name string) bool {
	for _, prefix := range []string{"ipsec", "awdl", "llw", "anpi"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// prefixOf converts an interface address (*net.IPNet) to a prefix.
func prefixOf(a net.Addr) (netip.Prefix, bool) {
	ipnet, ok := a.(*net.IPNet)
	if !ok {
		return netip.Prefix{}, false
	}
	ip, ok := netip.AddrFromSlice(ipnet.IP)
	ones, bits := ipnet.Mask.Size()
	if !ok || bits == 0 {
		return netip.Prefix{}, false
	}
	if ip.Is4In6() {
		ip = ip.Unmap()
		if bits == 128 {
			ones -= 96
		}
	}
	return netip.PrefixFrom(ip, ones), true
}

// interfaceName is the name of interface index idx ("" for 0: no default
// route).
func interfaceName(idx int) (string, error) {
	if idx == 0 {
		return "", nil
	}
	ifc, err := interfaceByIndex(idx)
	if err != nil {
		return "", err
	}
	return ifc.Name, nil
}
