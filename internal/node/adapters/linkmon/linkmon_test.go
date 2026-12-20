//go:build !ios

package linkmon

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/node/core"
)

// fakeHost is the state the OS seams report.
type fakeHost struct {
	mu      sync.Mutex
	addrs   map[string][]net.Addr // by interface name; "down" names are down
	def     string
	listErr error
	addrErr error
	defErr  error
	skipped int // unparsable route messages each default-route read reports
	reads   int
}

func (h *fakeHost) set(f func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	f()
}

// install makes the seams read h, and events come from the returned
// pipe's writer (nil openErr); restored at cleanup.
func (h *fakeHost) install(t *testing.T, openErr error) *io.PipeWriter {
	t.Helper()
	pr, pw := io.Pipe()
	ol, oa, od, oe := listInterfaces, interfaceAddrs, defaultRoute, openEvents
	t.Cleanup(func() { listInterfaces, interfaceAddrs, defaultRoute, openEvents = ol, oa, od, oe })
	listInterfaces = func() ([]net.Interface, error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.reads++
		var out []net.Interface
		for name := range h.addrs {
			flags := net.FlagUp
			if strings.HasPrefix(name, "down") {
				flags = 0
			}
			out = append(out, net.Interface{Name: name, Flags: flags})
		}
		slices.SortFunc(out, func(a, b net.Interface) int { return strings.Compare(a.Name, b.Name) })
		return out, h.listErr
	}
	interfaceAddrs = func(i *net.Interface) ([]net.Addr, error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.addrs[i.Name], h.addrErr
	}
	defaultRoute = func() (string, int, error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.def, h.skipped, h.defErr
	}
	openEvents = func() (io.ReadCloser, error) {
		if openErr != nil {
			return nil, openErr
		}
		return pr, nil
	}
	return pw
}

func ipnet(s string) net.Addr {
	ip, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	n.IP = ip
	return n
}

func pfxs(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// snapshot lists every address of up interfaces, IPv4 4-in-6 unmapped,
// sorted and without repeats, skipping link-local, multicast and
// non-IPNet addresses; it fails on any OS read error.
func TestSnapshot(t *testing.T) {
	h := &fakeHost{def: "eth0", addrs: map[string][]net.Addr{
		"eth0":  {ipnet("192.0.2.9/24"), ipnet("fe80::1/64"), ipnet("2001:db8::9/64"), &net.IPAddr{IP: net.ParseIP("192.0.2.77")}},
		"lo":    {ipnet("127.0.0.1/8"), ipnet("::1/128"), ipnet("192.0.2.9/24")},
		"down0": {ipnet("10.9.9.9/8")},
		"mc":    {ipnet("ff02::1/16"), &net.IPNet{IP: net.ParseIP("198.51.100.1"), Mask: net.CIDRMask(120, 128)}},
	}}
	h.install(t, nil)
	h.skipped = 2
	lc, skipped, err := snapshot()
	if err != nil || skipped != 2 {
		t.Fatal(skipped, err)
	}
	want := pfxs("127.0.0.1/8", "192.0.2.9/24", "198.51.100.1/24", "::1/128", "2001:db8::9/64")
	if lc.DefaultInterface != "eth0" || !slices.Equal(lc.Addrs, want) {
		t.Fatalf("snapshot %+v, want %v", lc, want)
	}
	for name, f := range map[string]func(){
		"list":    func() { h.listErr = errors.New("boom") },
		"addrs":   func() { h.listErr, h.addrErr = nil, errors.New("boom") },
		"default": func() { h.addrErr, h.defErr = nil, errors.New("boom") },
	} {
		h.set(f)
		if _, _, err := snapshot(); err == nil || !strings.Contains(err.Error(), "boom") {
			t.Fatalf("%s error: %v", name, err)
		}
	}
	if _, ok := prefixOf(&net.IPNet{IP: net.IP{1, 2, 3}, Mask: net.CIDRMask(8, 32)}); ok {
		t.Fatal("a 3-byte IP converted")
	}
	if _, ok := prefixOf(&net.IPNet{IP: net.ParseIP("192.0.2.1"), Mask: net.IPMask{255, 0, 255, 0}}); ok {
		t.Fatal("a non-canonical mask converted")
	}
}

// Changes holds the state New read first. A route message wakes the
// monitor: after Settle it reads the state and
// delivers it when it changed (messages during the settle make one
// read); an unread change is replaced by the newer one; a poll tick
// finds a change no message announced; an unchanged state and a failed
// read deliver nothing; Close stops it and is idempotent.
func TestMonitorEvents(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &fakeHost{def: "eth0", addrs: map[string][]net.Addr{"eth0": {ipnet("192.0.2.9/24")}}}
		events := h.install(t, nil)
		var logs logtest.Recorder
		m, err := New(Options{Logf: logs.Logf})
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		if lc := <-m.Changes(); lc.DefaultInterface != "eth0" || !slices.Equal(lc.Addrs, pfxs("192.0.2.9/24")) {
			t.Fatalf("first state %+v", lc)
		}
		send := func() { events.Write([]byte{1}) }
		h.set(func() { h.addrs["eth0"] = []net.Addr{ipnet("192.0.2.10/24")}; h.reads = 0 })
		send()
		send()
		synctest.Wait()
		select {
		case lc := <-m.Changes():
			t.Fatalf("delivered before Settle: %+v", lc)
		default:
		}
		time.Sleep(DefaultSettle)
		synctest.Wait()
		lc := <-m.Changes()
		if lc.DefaultInterface != "eth0" || !slices.Equal(lc.Addrs, pfxs("192.0.2.10/24")) || h.reads != 1 {
			t.Fatalf("change %+v after %d reads", lc, h.reads)
		}
		// Unchanged: nothing.
		send()
		time.Sleep(DefaultSettle)
		synctest.Wait()
		// Two changes unread: the newest wins.
		h.set(func() { h.def = "wlan0" })
		send()
		time.Sleep(DefaultSettle)
		h.set(func() { h.addrs["eth0"] = nil })
		send()
		time.Sleep(DefaultSettle)
		synctest.Wait()
		if lc := <-m.Changes(); lc.DefaultInterface != "wlan0" || len(lc.Addrs) != 0 {
			t.Fatalf("newest change %+v", lc)
		}
		select {
		case lc := <-m.Changes():
			t.Fatalf("an older change kept: %+v", lc)
		default:
		}
		// A failed read delivers nothing and is logged; a poll finds a
		// change without a message.
		h.set(func() { h.listErr = errors.New("boom") })
		send()
		time.Sleep(DefaultSettle)
		synctest.Wait()
		h.set(func() { h.listErr, h.def = nil, "eth1" })
		time.Sleep(DefaultPollInterval)
		synctest.Wait()
		if lc := <-m.Changes(); lc.DefaultInterface != "eth1" {
			t.Fatalf("polled change %+v", lc)
		}
		send()
		synctest.Wait()
		if err := m.Close(); err != nil { // during a settle wait
			t.Fatal(err)
		}
		m.Close()
		if !slices.Contains(logs.Lines(), "linkmon: listing interfaces: boom") {
			t.Fatalf("logs %q", logs.Lines())
		}
	})
}

// Without a route socket the monitor polls (and says so); a route socket
// that fails is logged and polling goes on; New fails when the first
// read fails.
func TestMonitorPollingFallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &fakeHost{addrs: map[string][]net.Addr{"eth0": {ipnet("192.0.2.9/24")}}}
		h.install(t, errors.New("no socket"))
		var logs logtest.Recorder
		m, err := New(Options{PollInterval: time.Second, Logf: logs.Logf})
		if err != nil {
			t.Fatal(err)
		}
		<-m.Changes() // the first state
		h.set(func() { h.addrs["eth0"] = nil })
		time.Sleep(time.Second)
		synctest.Wait()
		if lc := <-m.Changes(); len(lc.Addrs) != 0 {
			t.Fatalf("polled change %+v", lc)
		}
		m.Close()

		events := h.install(t, nil)
		m, err = New(Options{Logf: logs.Logf})
		if err != nil {
			t.Fatal(err)
		}
		events.CloseWithError(errors.New("socket broke"))
		synctest.Wait()
		m.Close()
		if l := logs.Lines(); !slices.Contains(l, "linkmon: no route socket (no socket); polling every 1s") || !slices.Contains(l, "linkmon: route socket: socket broke; polling every 30s") {
			t.Fatalf("logs %q", l)
		}

		h.set(func() { h.listErr = errors.New("boom") })
		if _, err := New(Options{}); err == nil {
			t.Fatal("New with a failing first read")
		}
	})
}

// A Monitor is a core.LinkMonitor whose channel is never nil.
func TestChangesNotNil(t *testing.T) {
	h := &fakeHost{addrs: map[string][]net.Addr{}}
	h.install(t, errors.New("no socket"))
	m, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	var lm core.LinkMonitor = m
	if lm.Changes() == nil {
		t.Fatal("nil channel")
	}
}

// interfaceName: 0 is no default route; an unknown index fails.
func TestInterfaceName(t *testing.T) {
	if n, err := interfaceName(0); n != "" || err != nil {
		t.Fatalf("index 0: %q %v", n, err)
	}
	ifs, err := net.Interfaces()
	if err != nil || len(ifs) == 0 {
		t.Skip("no interfaces")
	}
	if n, err := interfaceName(ifs[0].Index); n != ifs[0].Name || err != nil {
		t.Fatalf("index %d: %q %v", ifs[0].Index, n, err)
	}
	if _, err := interfaceName(1 << 30); err == nil {
		t.Fatal("unknown index")
	}
}

// On the real host (no privilege needed) New reads a state with at least
// a loopback address and a default interface that exists, if any.
func TestNewOnThisHost(t *testing.T) {
	m, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	lc := <-m.Changes()
	if !slices.ContainsFunc(lc.Addrs, func(p netip.Prefix) bool { return p.Addr().IsLoopback() }) {
		t.Fatalf("no loopback address in %+v", lc)
	}
	if lc.DefaultInterface != "" {
		if _, err := net.InterfaceByName(lc.DefaultInterface); err != nil {
			t.Fatalf("default interface %q: %v", lc.DefaultInterface, err)
		}
	}
}

// DW-12.2: five identical state-read failures log once; a different
// error logs again, saying how often the last one repeated; the first
// good read after them logs "snapshot ok again", once.
func TestP5_DW_12_2_SnapshotFailuresDeduped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &fakeHost{def: "eth0", addrs: map[string][]net.Addr{"eth0": {ipnet("192.0.2.9/24")}}}
		h.install(t, errors.New("no socket"))
		var logs logtest.Recorder
		m, err := New(Options{PollInterval: time.Second, Logf: logs.Logf})
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		tick := func(n int) {
			for range n {
				time.Sleep(time.Second)
				synctest.Wait()
			}
		}
		h.set(func() { h.listErr = errors.New("boom") })
		tick(5)
		h.set(func() { h.listErr = errors.New("bang") })
		tick(1)
		h.set(func() { h.listErr = nil })
		tick(2)
		want := []string{
			"linkmon: no route socket (no socket); polling every 1s",
			"linkmon: listing interfaces: boom",
			"linkmon: listing interfaces: bang (the previous error repeated 4 more times)",
			"linkmon: snapshot ok again",
		}
		if got := logs.Lines(); !slices.Equal(got, want) {
			t.Fatalf("logs\n%q\nwant\n%q", got, want)
		}
	})
}

// DW-12.2: a route message the default-route read cannot parse is
// counted, on New's read and on every later one, and logged at counts 1,
// 2, 4, ... (the same bad message is seen again on every read).
func TestP5_DW_12_2_UnparsableRouteCounted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &fakeHost{def: "eth0", skipped: 1, addrs: map[string][]net.Addr{"eth0": {ipnet("192.0.2.9/24")}}}
		h.install(t, errors.New("no socket"))
		var logs logtest.Recorder
		m, err := New(Options{PollInterval: time.Second, Logf: logs.Logf})
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		for range 4 {
			time.Sleep(time.Second)
			synctest.Wait()
		}
		if n := m.badRoutes.Total(); n != 5 {
			t.Fatalf("counted %d unparsable route messages, want 5", n)
		}
		var got []string
		for _, l := range logs.Lines() {
			if strings.Contains(l, "unparsable") {
				got = append(got, l)
			}
		}
		want := []string{
			"linkmon: skipped an unparsable route message (1 so far)",
			"linkmon: skipped an unparsable route message (2 so far)",
			"linkmon: skipped an unparsable route message (4 so far)",
		}
		if !slices.Equal(got, want) {
			t.Fatalf("logs %q, want %q", got, want)
		}
	})
}

// DW-7.3: Follow sees each state before Changes holds it (the first
// included), so the bypass hook's default interface is set before the
// core makes new sockets for the change.
func TestP3_DW_7_3_FollowBeforeChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &fakeHost{def: "eth0", addrs: map[string][]net.Addr{"eth0": {ipnet("192.0.2.9/24")}}}
		events := h.install(t, nil)
		var m *Monitor
		var followed []string
		follow := func(lc core.LinkChange) {
			if m != nil && len(m.ch) != 0 {
				t.Errorf("Changes held a state before Follow saw %+v", lc)
			}
			followed = append(followed, lc.DefaultInterface)
		}
		m, err := New(Options{Follow: follow})
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()
		if lc := <-m.Changes(); lc.DefaultInterface != "eth0" || !slices.Equal(followed, []string{"eth0"}) {
			t.Fatalf("first %+v, followed %q", lc, followed)
		}
		h.set(func() { h.def = "wlan0" })
		events.Write([]byte{1})
		time.Sleep(DefaultSettle)
		synctest.Wait()
		if lc := <-m.Changes(); lc.DefaultInterface != "wlan0" || !slices.Equal(followed, []string{"eth0", "wlan0"}) {
			t.Fatalf("change %+v, followed %q", lc, followed)
		}
	})
}

func TestSnapshotDeterministicSortAndIgnoresAppleInternal(t *testing.T) {
	perms := [][]net.Addr{
		{ipnet("2001:db8::1/64"), ipnet("2001:db8::1/128"), ipnet("2001:db8::1/64")},
		{ipnet("2001:db8::1/128"), ipnet("2001:db8::1/64"), ipnet("2001:db8::1/64")},
		{ipnet("2001:db8::1/64"), ipnet("2001:db8::1/64"), ipnet("2001:db8::1/128")},
	}
	h := &fakeHost{
		def: "en0",
		addrs: map[string][]net.Addr{
			"en0":    perms[0],
			"ipsec0": {ipnet("fd74:6572:6d6e:7573:c::1/64")},
			"awdl0":  {ipnet("fd56:9f46:389a::1/64")},
			"llw0":   {ipnet("fd30:95bf:208d::1/64")},
			"anpi0":  {ipnet("fd12:3456:789a::1/64")},
		},
	}
	h.install(t, nil)
	want := []netip.Prefix{netip.MustParsePrefix("2001:db8::1/64"), netip.MustParsePrefix("2001:db8::1/128")}
	for i, perm := range perms {
		h.set(func() { h.addrs["en0"] = perm })
		lc, _, err := snapshot()
		if err != nil {
			t.Fatalf("perm %d: %v", i, err)
		}
		if !slices.Equal(lc.Addrs, want) {
			t.Fatalf("perm %d: Addrs = %v, want %v", i, lc.Addrs, want)
		}
	}
}
